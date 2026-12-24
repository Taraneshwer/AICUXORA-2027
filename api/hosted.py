"""Stateless scan service for the public website.

The full API (`api.main`) keeps every scan in one shared database, so it must not be
public. This app exposes one WebSocket instead: a visitor streams a firmware image in,
the normal pipeline analyses it in a private temporary folder, and the result goes back
over the same connection. The image, the extracted files and the database are deleted
before the connection closes, and no visitor can see another visitor's scan.

Client messages: a JSON header, then binary chunks up to the announced size.
  {"op": "scan", "filename": str, "size": int}      followed by the firmware
  {"op": "compare", "size": int}                    followed by gzip JSON {"original", "updated"}
Server messages: {"type": "ready" | "queued" | "started"}, {"type": "received", "bytes"},
  {"type": "scan", "scan"}, {"type": "result", "size"} followed by gzip JSON chunks,
  {"type": "done"}, or {"type": "error", "detail"}.
"""

from __future__ import annotations

import asyncio
import errno
import gc
import gzip
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import time
import uuid
import zlib
from pathlib import Path
from typing import Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from api.database import ScanDatabase
from api.orchestrator import request_scan_cancellation, run_scan_pipeline
from api.report_gen import render_comparison_html_report, render_html_report
from engine.compare import compare_scans
from engine.utils import sanitize_filename, sha256_file

logger = logging.getLogger("aicuxora.hosted")

MAX_UPLOAD_MB = int(os.getenv("HOSTED_MAX_UPLOAD_MB", "64"))
MAX_COMPARE_BYTES = 8 * 1024 * 1024
MAX_COMPARE_JSON_BYTES = 16 * 1024 * 1024
RECEIVE_TIMEOUT_S = 45
QUEUE_CHECK_S = 2
TOTAL_TIMEOUT_S = int(os.getenv("HOSTED_TIMEOUT_S", "270"))  # the host closes connections after 300 s
MAX_VISITORS = 3
TOO_SLOW = "This took too long for the online scanner. Run FirmScope locally for this image."
CHUNK = 256 * 1024
ACTIVE = {"queued", "extracting", "scanning", "scoring"}
ALLOWED_ORIGINS = {
    o.strip()
    for o in os.getenv("CORS_ALLOW_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if o.strip()
}

app = FastAPI(title="FirmScope hosted scanner", docs_url=None, redoc_url=None, openapi_url=None)
_one_scan = asyncio.Semaphore(1)  # one scan at a time per instance: the engines need its CPU and memory
_visitors = 0


class Refused(Exception):
    """A problem to show to the visitor."""


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "max_upload_mb": MAX_UPLOAD_MB}


async def _receive_header(ws: WebSocket) -> dict[str, Any]:
    try:
        header = json.loads(await asyncio.wait_for(ws.receive_text(), RECEIVE_TIMEOUT_S))
        if not isinstance(header, dict) or type(header.get("size")) is not int:
            raise ValueError
    except (ValueError, KeyError):
        raise Refused("The request could not be read.") from None
    return header


async def _receive_body(ws: WebSocket, size: int, dest: Path, deadline: float) -> None:
    received = reported = 0
    with open(dest, "wb") as out:
        while received < size:
            if time.monotonic() > deadline:
                raise Refused(TOO_SLOW)
            try:
                chunk = await asyncio.wait_for(ws.receive_bytes(), RECEIVE_TIMEOUT_S)
            except KeyError:
                raise Refused("The upload could not be read.") from None
            received += len(chunk)
            if received > size:
                raise Refused("More data arrived than the file size that was announced.")
            out.write(chunk)
            if received - reported >= CHUNK or received == size:
                reported = received
                await ws.send_json({"type": "received", "bytes": received})


async def _send_result(ws: WebSocket, result: dict[str, Any]) -> None:
    body = await asyncio.to_thread(lambda: gzip.compress(json.dumps(result).encode(), 6))
    await ws.send_json({"type": "result", "size": len(body)})
    for start in range(0, len(body), CHUNK):
        await ws.send_bytes(body[start : start + CHUNK])
    await ws.send_json({"type": "done"})


async def _wait_for_turn(ws: WebSocket, deadline: float) -> None:
    """Take the scan lock. Sending while waiting is what reveals a visitor who has left."""
    while time.monotonic() < deadline:
        await ws.send_json({"type": "queued"})
        try:
            await asyncio.wait_for(_one_scan.acquire(), QUEUE_CHECK_S)
        except asyncio.TimeoutError:
            continue
        try:
            await ws.send_json({"type": "started"})
        except BaseException:
            _one_scan.release()
            raise
        return
    raise Refused("The online scanner is busy. Try again in a minute.")


async def _scan(ws: WebSocket, header: dict[str, Any], work: Path, deadline: float) -> None:
    size = header["size"]
    if size <= 0:
        raise Refused("The firmware file is empty.")
    if size > MAX_UPLOAD_MB * 1024 * 1024:
        raise Refused(f"The file is over the {MAX_UPLOAD_MB} MB limit of the online scanner.")
    (work / "upload").mkdir()
    target = work / "upload" / sanitize_filename(str(header.get("filename") or "firmware.bin"))
    await ws.send_json({"type": "ready"})
    await _receive_body(ws, size, target, deadline)
    await _wait_for_turn(ws, deadline)
    try:
        await _run_scan(ws, target, size, work, deadline)
    finally:
        _one_scan.release()


async def _run_scan(ws: WebSocket, target: Path, size: int, work: Path, deadline: float) -> None:

    db = ScanDatabase(work / "scan.db")
    scan_id = uuid.uuid4().hex[:12]
    db.create_scan(scan_id, target.name, await asyncio.to_thread(sha256_file, target), size)
    job = asyncio.create_task(asyncio.to_thread(run_scan_pipeline, scan_id, target, db, work / "extracts", True))
    try:
        while not job.done():
            await ws.send_json({"type": "scan", "scan": db.get_scan(scan_id)})
            if time.monotonic() > deadline:
                await _close_with_error(ws, TOO_SLOW)  # before the wait below, which can be long
                return
            await asyncio.wait({job}, timeout=1)
        await job
    finally:
        # The folder must not be removed while the pipeline still uses it. Asking repeatedly
        # covers a request that arrives before the pipeline has registered itself.
        while not job.done():
            request_scan_cancellation(scan_id)
            await asyncio.wait({job}, timeout=0.5)

    scan = db.get_scan(scan_id, include_findings=True)
    if not scan or scan["status"] in ACTIVE:
        raise Refused("The scan stopped before it finished.")
    await _send_result(
        ws,
        {"scan": scan, "sbom": db.get_sbom(scan_id), "report_html": await asyncio.to_thread(render_html_report, scan)},
    )


def _gunzip_limited(data: bytes) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = decoder.decompress(data, MAX_COMPARE_JSON_BYTES)
    if decoder.unconsumed_tail or not decoder.eof:
        raise ValueError("too large or incomplete")
    return out


async def _compare(ws: WebSocket, header: dict[str, Any], work: Path, deadline: float) -> None:
    size = header["size"]
    if not 0 < size <= MAX_COMPARE_BYTES:
        raise Refused("These scans are too large to compare online.")
    await ws.send_json({"type": "ready"})
    await _receive_body(ws, size, work / "pair.json.gz", deadline)

    def run() -> dict[str, Any]:
        pair = json.loads(_gunzip_limited((work / "pair.json.gz").read_bytes()))
        db = ScanDatabase(work / "compare.db")
        comparison_id = uuid.uuid4().hex[:12]
        # Outside an API there are no scan rows to reference, so only the saved shape is needed here.
        for key in ("original", "updated"):
            db.create_scan(pair[key]["id"], str(pair[key]["filename"]), "0" * 64, 0)
        comparison = db.save_comparison(comparison_id, compare_scans(pair["original"], pair["updated"]))
        summary = next(c for c in db.list_comparisons() if c["id"] == comparison_id)
        return {"comparison": comparison, "summary": summary, "report_html": render_comparison_html_report(comparison)}

    await _wait_for_turn(ws, deadline)
    try:
        result = await asyncio.to_thread(run)
    except Exception as exc:  # the input comes from the browser, so any shape is possible
        logger.warning("Comparison refused: %s", type(exc).__name__)
        raise Refused("These two scans could not be compared.") from None
    finally:
        _one_scan.release()
    await _send_result(ws, result)


@app.websocket("/ws")
async def scan_socket(ws: WebSocket) -> None:
    global _visitors
    if ws.headers.get("origin") not in ALLOWED_ORIGINS:
        await ws.close(code=1008)
        return
    await ws.accept()
    if _visitors >= MAX_VISITORS:
        await _close_with_error(ws, "The online scanner is busy. Try again in a minute.")
        return
    _visitors += 1
    deadline = time.monotonic() + TOTAL_TIMEOUT_S
    work = Path(tempfile.mkdtemp(prefix="firmscope-"))
    try:
        header = await _receive_header(ws)
        run = {"scan": _scan, "compare": _compare}.get(header.get("op"))
        if run is None:
            raise Refused("Unknown request.")
        await run(ws, header, work, deadline)
        await ws.close()
    except (WebSocketDisconnect, RuntimeError):
        logger.info("Visitor disconnected")
    except (Refused, asyncio.TimeoutError) as exc:
        detail = str(exc) if isinstance(exc, Refused) else "The upload stopped. Check your connection and try again."
        await _close_with_error(ws, detail)
    except Exception as exc:
        logger.exception("Hosted request failed")
        full = getattr(exc, "errno", None) == errno.ENOSPC or (
            isinstance(exc, sqlite3.OperationalError) and "disk is full" in str(exc)
        )
        await _close_with_error(
            ws,
            "This image unpacks to more than the online scanner can hold. Run FirmScope locally for it."
            if full
            else "The online scanner hit an unexpected error.",
        )
    finally:
        _visitors -= 1
        gc.collect()  # closes database handles that would keep the folder open
        shutil.rmtree(work, ignore_errors=True)


async def _close_with_error(ws: WebSocket, detail: str) -> None:
    try:
        await ws.send_json({"type": "error", "detail": detail})
        await ws.close()
    except (WebSocketDisconnect, RuntimeError):
        pass
