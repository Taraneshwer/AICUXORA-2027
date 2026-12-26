"""Scan service for the public website: stateless for guests, with a library for accounts.

The full API (`api.main`) keeps every scan in one shared database, so it must not be
public. This app exposes one WebSocket instead: a visitor streams a firmware image in,
the normal pipeline analyses it in a private temporary folder, and the result goes back
over the same connection. The image, the extracted files and the database are deleted
before the connection closes, and no visitor can see another visitor's scan.

With a hosted database (TURSO_DATABASE_URL and TURSO_AUTH_TOKEN), visitors can also have an
account: /api/auth/* and /api/library, reached through the website's own address. This socket is
on another address and gets no cookie, so a signed-in browser sends a single-use ticket from
POST /api/auth/ticket. The finished result is then also saved for that user, even if the browser
has gone. Close code 4000 means that the user cancelled the scan.

Client messages: a JSON header, then binary chunks up to the announced size.
  {"op": "scan", "filename": str, "size": int, "password"?: str, "ticket"?: str}  followed by the firmware
  {"op": "compare", "size": int, "ticket"?: str}  followed by gzip JSON {"original", "updated"}
Server messages: {"type": "ready" | "queued" | "started"}, {"type": "received", "bytes"},
  {"type": "scan", "scan"}, {"type": "result", "size"} followed by gzip JSON chunks,
  {"type": "done", "saved": bool}, or {"type": "error", "detail", "code"?, "retry_after"?}.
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

from api.auth import AuthSettings, install_auth, use_ticket
from api.config import (
    HOSTED_RATE_LIMIT_COMPARE,
    HOSTED_RATE_LIMIT_SCAN,
    HOSTED_RATE_LIMIT_SOCKETS,
    HOSTED_TRUST_FORWARDED_FOR,
)
from api.database import ScanDatabase, StoreUnavailable
from api.library import library_router, store_from_environment, summarize
from api.orchestrator import request_scan_cancellation, run_scan_pipeline
from api.rate_limit import SlidingWindowLimiter, client_address, message
from api.report_gen import render_comparison_html_report, render_html_report
from api.security import SecurityMiddleware
from engine.compare import compare_scans
from engine.intake import check_name, check_upload
from engine.utils import sanitize_filename, sha256_file

logger = logging.getLogger("aicuxora.hosted")

MAX_UPLOAD_MB = int(os.getenv("HOSTED_MAX_UPLOAD_MB", "64"))
MAX_COMPARE_BYTES = 8 * 1024 * 1024
MAX_COMPARE_JSON_BYTES = 16 * 1024 * 1024
RECEIVE_TIMEOUT_S = 45
QUEUE_CHECK_S = 2
TOTAL_TIMEOUT_S = int(os.getenv("HOSTED_TIMEOUT_S", "270"))  # the host closes connections after 300 s
MAX_VISITORS = 3
CANCELLED_BY_USER = 4000  # close code of the browser
MAX_HEADER_CHARS = 16 * 1024
MAX_COMPARE_ITEMS = 5000  # findings or components per scan; the largest demo scan has 254
TOO_SLOW = "This took too long for the online scanner. Run FirmScope locally for this image."
CHUNK = 256 * 1024
ACTIVE = {"queued", "extracting", "scanning", "scoring"}
ALLOWED_ORIGINS = {
    o.strip()
    for o in os.getenv(
        "CORS_ALLOW_ORIGINS",
        "https://firmscope-lac.vercel.app,https://firmscope-navy.vercel.app,http://localhost:5173,http://127.0.0.1:5173",
    ).split(",")
    if o.strip()
}

SITE_PREFIX = "/site/api/"


class SitePrefixMiddleware:
    """Serves /api/... as /site/api/...: Vercel keeps /api on a deployment for its own functions.

    It is the outermost layer, so the login gate and all other checks see the real /api path.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope["path"].startswith(SITE_PREFIX):
            cut = len(SITE_PREFIX) - len("/api/")
            scope = {**scope, "path": scope["path"][cut:], "raw_path": scope.get("raw_path", b"")[cut:]}
        await self.app(scope, receive, send)


app = FastAPI(title="FirmScope hosted scanner", docs_url=None, redoc_url=None, openapi_url=None)
store = store_from_environment()  # None without a hosted database: guests only
_accounts = AuthSettings(lambda: store, hosted=True, origins=ALLOWED_ORIGINS)
install_auth(app, _accounts)
app.include_router(library_router(_accounts))
app.add_middleware(SecurityMiddleware)  # after the login gate, so that it also covers its answers
app.add_middleware(SitePrefixMiddleware)  # last
_one_scan = asyncio.Semaphore(1)  # one scan at a time per instance: the engines need its CPU and memory
_visitors = 0
_open_sockets: dict[str, int] = {}  # per client; entries are removed when the count reaches 0
rate_limiter = SlidingWindowLimiter(
    {"scan": (HOSTED_RATE_LIMIT_SCAN, 600), "compare": (HOSTED_RATE_LIMIT_COMPARE, 600)}
)


class Refused(Exception):
    """A problem to show to the visitor."""

    def __init__(self, detail: str, code: str | None = None, retry_after: int | None = None) -> None:
        super().__init__(detail)
        self.code = code
        self.retry_after = retry_after


@app.get("/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "max_upload_mb": MAX_UPLOAD_MB}


async def _receive_header(ws: WebSocket) -> dict[str, Any]:
    try:
        text = await asyncio.wait_for(ws.receive_text(), RECEIVE_TIMEOUT_S)
        if len(text) > MAX_HEADER_CHARS:  # a name, a size and a password; nothing needs more
            raise ValueError
        header = json.loads(text)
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


async def _user_of_ticket(header: dict[str, Any]) -> str | None:
    """The user to save for, or None for a guest. A ticket that is not valid is refused."""
    ticket = header.pop("ticket", None)
    if ticket is None or store is None:
        return None
    try:
        user_id = await asyncio.to_thread(use_ticket, store, ticket)
        if user_id is None:
            raise Refused("Sign in again to save this result.", "login_required")
        if not await asyncio.to_thread(store.has_room, user_id):
            raise Refused("Your library is full. Delete a saved result first.", "library_full")
    except StoreUnavailable:
        return None  # scanning must not depend on the database; the result is reported as not saved
    return user_id


async def _save(user_id: str | None, kind: str, detail: dict[str, Any], summary: dict[str, Any]) -> bool:
    if user_id is None or store is None:
        return False
    try:
        return await asyncio.to_thread(store.save, user_id, kind, detail, summary)
    except StoreUnavailable:
        return False


async def _send_result(ws: WebSocket, result: dict[str, Any], saved: bool) -> None:
    body = await asyncio.to_thread(lambda: gzip.compress(json.dumps(result).encode(), 6))
    await ws.send_json({"type": "result", "size": len(body)})
    for start in range(0, len(body), CHUNK):
        await ws.send_bytes(body[start : start + CHUNK])
    await ws.send_json({"type": "done", "saved": saved})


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


async def _scan(ws: WebSocket, header: dict[str, Any], work: Path, deadline: float, user_id: str | None) -> None:
    size = header["size"]
    if size <= 0:
        raise Refused("The firmware file is empty.")
    if size > MAX_UPLOAD_MB * 1024 * 1024:
        raise Refused(f"The file is over the {MAX_UPLOAD_MB} MB limit of the online scanner.")
    filename = str(header.get("filename") or "firmware.bin")
    password = header.pop("password", None)  # memory only
    if password is not None and not isinstance(password, str):
        raise Refused("The request could not be read.")
    named = check_name(filename)
    if not named.ok:
        raise Refused(named.detail, named.code)
    (work / "upload").mkdir()
    target = work / "upload" / sanitize_filename(filename)
    await ws.send_json({"type": "ready"})
    await _receive_body(ws, size, target, deadline)
    intake = await asyncio.to_thread(check_upload, target, filename, password=password)
    if not intake.ok:
        raise Refused(intake.detail, intake.code)
    await _wait_for_turn(ws, deadline)
    try:
        await _run_scan(ws, target, size, work, deadline, password, user_id)
    finally:
        _one_scan.release()


async def _wait_for_close(ws: WebSocket) -> int:
    """Returns the close code once the browser has gone. Anything else it sends now is ignored."""
    try:
        while (message := await ws.receive())["type"] != "websocket.disconnect":
            pass
    except RuntimeError:  # the connection broke without a close message
        return 1006
    return message.get("code") or 1000


async def _run_scan(
    ws: WebSocket, target: Path, size: int, work: Path, deadline: float, password: str | None, user_id: str | None
) -> None:
    db = ScanDatabase(work / "scan.db")
    scan_id = uuid.uuid4().hex[:12]
    db.create_scan(scan_id, target.name, await asyncio.to_thread(sha256_file, target), size)
    job = asyncio.create_task(
        asyncio.to_thread(run_scan_pipeline, scan_id, target, db, work / "extracts", True, password=password)
    )
    closed = asyncio.create_task(_wait_for_close(ws))
    gone = False
    try:
        while not job.done():
            if not gone:
                try:
                    await ws.send_json({"type": "scan", "scan": db.get_scan(scan_id)})
                except (WebSocketDisconnect, RuntimeError):
                    await asyncio.wait({closed}, timeout=5)
                    gone = True
                if gone or closed.done():
                    gone = True
                    code = closed.result() if closed.done() else 1006
                    # The result of a signed-in user is still saved, unless the user cancelled.
                    if user_id is None or code == CANCELLED_BY_USER:
                        raise WebSocketDisconnect(code)
            if time.monotonic() > deadline:
                await _close_with_error(ws, TOO_SLOW)  # before the wait below, which can be long
                return
            await asyncio.wait({job} if gone else {job, closed}, timeout=1, return_when=asyncio.FIRST_COMPLETED)
        await job
    finally:
        closed.cancel()
        # The folder must not be removed while the pipeline still uses it. Asking repeatedly
        # covers a request that arrives before the pipeline has registered itself.
        while not job.done():
            request_scan_cancellation(scan_id)
            await asyncio.wait({job}, timeout=0.5)

    scan = db.get_scan(scan_id, include_findings=True)
    if not scan or scan["status"] in ACTIVE:
        raise Refused("The scan stopped before it finished.")
    cancelled = closed.done() and not closed.cancelled() and closed.result() == CANCELLED_BY_USER
    saved = await _save(None if cancelled else user_id, "scan", scan, summarize(scan))
    if gone:
        raise WebSocketDisconnect
    await _send_result(
        ws,
        {"scan": scan, "sbom": db.get_sbom(scan_id), "report_html": await asyncio.to_thread(render_html_report, scan)},
        saved,
    )


def _gunzip_limited(data: bytes) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = decoder.decompress(data, MAX_COMPARE_JSON_BYTES)
    if decoder.unconsumed_tail or not decoder.eof:
        raise ValueError("too large or incomplete")
    return out


async def _compare(ws: WebSocket, header: dict[str, Any], work: Path, deadline: float, user_id: str | None) -> None:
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
            if any(len(pair[key].get(part) or []) > MAX_COMPARE_ITEMS for part in ("findings", "components")):
                raise ValueError("too many entries")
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
    await _send_result(ws, result, await _save(user_id, "comparison", result["comparison"], result["summary"]))


@app.websocket("/ws")
async def scan_socket(ws: WebSocket) -> None:
    global _visitors
    if ws.headers.get("origin") not in ALLOWED_ORIGINS:
        await ws.close(code=1008)
        return
    await ws.accept()
    client = client_address(ws.scope, HOSTED_TRUST_FORWARDED_FOR)
    if HOSTED_RATE_LIMIT_SOCKETS > 0 and _open_sockets.get(client, 0) >= HOSTED_RATE_LIMIT_SOCKETS:
        await _close_with_error(ws, message(30), "rate_limited", 30)
        return
    if _visitors >= MAX_VISITORS:
        await _close_with_error(ws, "The online scanner is busy. Try again in a minute.")
        return
    _visitors += 1
    _open_sockets[client] = _open_sockets.get(client, 0) + 1
    deadline = time.monotonic() + TOTAL_TIMEOUT_S
    work = Path(tempfile.mkdtemp(prefix="firmscope-"))
    try:
        header = await _receive_header(ws)
        run = {"scan": _scan, "compare": _compare}.get(header.get("op"))
        if run is None:
            raise Refused("Unknown request.")
        retry_after = rate_limiter.hit(client, header["op"])
        if retry_after:
            raise Refused(message(retry_after), "rate_limited", retry_after)
        await run(ws, header, work, deadline, await _user_of_ticket(header))
        await ws.close()
    except (WebSocketDisconnect, RuntimeError):
        logger.info("Visitor disconnected")
    except (Refused, asyncio.TimeoutError) as exc:
        detail = str(exc) if isinstance(exc, Refused) else "The upload stopped. Check your connection and try again."
        await _close_with_error(ws, detail, getattr(exc, "code", None), getattr(exc, "retry_after", None))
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
        _open_sockets[client] -= 1
        if not _open_sockets[client]:
            del _open_sockets[client]
        gc.collect()  # closes database handles that would keep the folder open
        shutil.rmtree(work, ignore_errors=True)


async def _close_with_error(
    ws: WebSocket, detail: str, code: str | None = None, retry_after: int | None = None
) -> None:
    error: dict[str, Any] = {"type": "error", "detail": detail}
    if code:
        error["code"] = code
    if retry_after:
        error["retry_after"] = retry_after
    try:
        await ws.send_json(error)
        await ws.close()
    except (WebSocketDisconnect, RuntimeError):
        pass
