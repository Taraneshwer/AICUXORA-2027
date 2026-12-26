"""The public scan service: private, stateless, and limited to the project's own sites."""

from __future__ import annotations

import asyncio
import gzip
import io
import json
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from api import hosted

ORIGIN = {"Origin": "http://localhost:5173"}


@pytest.fixture
def client(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(hosted.tempfile, "tempdir", str(tmp_path))
    return TestClient(hosted.app)


def _left_behind(folder: Path) -> list[Path]:
    """What is still there once the service had time to clean up after its last message."""
    for _ in range(30):
        if not (left := list(folder.iterdir())):
            break
        time.sleep(0.1)
    return left


def _firmware(**extra: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in {"etc/passwd": "root:x:0:0:root:/root:/bin/sh\n", "bin/sh": "x", **extra}.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _request(client: TestClient, header: dict, body: bytes) -> tuple[list[dict], dict | None]:
    messages, data, result = [], b"", None
    with client.websocket_connect("/ws", headers=ORIGIN) as ws:
        ws.send_json({"size": len(body), **header})
        while True:
            msg = ws.receive_json()
            messages.append(msg)
            if msg["type"] == "ready":
                for i in range(0, len(body), 1000):
                    ws.send_bytes(body[i : i + 1000])
            elif msg["type"] == "result":
                while len(data) < msg["size"]:
                    data += ws.receive_bytes()
                result = json.loads(gzip.decompress(data))
            elif msg["type"] in ("done", "error"):
                return messages, result


def _scan(client: TestClient, body: bytes) -> dict:
    messages, result = _request(client, {"op": "scan", "filename": "../../fw.zip"}, body)
    assert messages[-1] == {"type": "done", "saved": False}, messages[-1]
    assert any(m["type"] == "scan" for m in messages)
    return result


def test_scan_and_compare_leave_nothing_behind(client, tmp_path: Path) -> None:
    old = _scan(client, _firmware(**{"etc/shadow": "root::0:0:99999:7:::\n"}))
    new = _scan(client, _firmware())
    assert old["scan"]["filename"] == "fw.zip"
    assert old["scan"]["findings"] and old["sbom"]["bomFormat"] == "CycloneDX" and "<html" in old["report_html"]

    pair = gzip.compress(json.dumps({"original": old["scan"], "updated": new["scan"]}).encode())
    messages, result = _request(client, {"op": "compare"}, pair)
    assert messages[-1] == {"type": "done", "saved": False}
    assert result["comparison"]["counts"]["resolved"] >= 1
    assert result["summary"]["id"] == result["comparison"]["id"]
    assert _left_behind(tmp_path) == []


@pytest.mark.parametrize(
    ("header", "detail"),
    [
        ({"op": "scan", "size": 0}, "empty"),
        ({"op": "scan", "size": hosted.MAX_UPLOAD_MB * 1024 * 1024 + 1}, "limit"),
        ({"op": "delete", "size": 1}, "Unknown"),
        ({"op": "scan", "size": "9"}, "could not be read"),
        ({"op": "compare", "size": 10**9}, "too large"),
    ],
)
def test_bad_requests_get_a_reason(client, tmp_path: Path, header: dict, detail: str) -> None:
    messages, _ = _request(client, header, b"")
    assert messages[-1]["type"] == "error" and detail in messages[-1]["detail"]
    assert _left_behind(tmp_path) == []


def test_more_data_than_announced_and_broken_pairs_are_refused(client) -> None:
    messages, _ = _request(client, {"op": "scan", "size": 10}, b"x" * 3000)
    assert "More data" in messages[-1]["detail"]
    messages, _ = _request(client, {"op": "compare"}, gzip.compress(b'{"original": 1}'))
    assert "could not be compared" in messages[-1]["detail"]


@pytest.mark.parametrize("headers", [{}, {"Origin": "https://evil.example"}])
def test_other_websites_cannot_connect(client, headers: dict) -> None:
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers=headers):
            pass


def test_the_full_api_is_not_exposed(client) -> None:
    for path in ("/api/scans", "/api/stats", "/docs", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_visitors_over_the_limit_are_told_to_wait(client, monkeypatch) -> None:
    monkeypatch.setattr(hosted, "MAX_VISITORS", 0)
    with client.websocket_connect("/ws", headers=ORIGIN) as ws:
        assert "busy" in ws.receive_json()["detail"]


def test_a_full_disk_is_explained(client, monkeypatch) -> None:
    def full(*_args, **_kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(hosted, "run_scan_pipeline", full)
    messages, _ = _request(client, {"op": "scan"}, _firmware())
    assert "unpacks to more" in messages[-1]["detail"]


class _GoneVisitor:
    """A socket whose other end has closed: every send fails."""

    async def send_json(self, _message) -> None:
        raise WebSocketDisconnect(1006)


def test_a_visitor_who_left_the_queue_gets_no_scan() -> None:
    async def wait() -> bool:
        with pytest.raises(WebSocketDisconnect):
            await hosted._wait_for_turn(_GoneVisitor(), time.monotonic() + 5)
        return hosted._one_scan.locked()

    assert asyncio.run(wait()) is False


def test_an_oversized_comparison_is_refused(client) -> None:
    bomb = gzip.compress(b'{"original": "' + b"x" * (hosted.MAX_COMPARE_JSON_BYTES + 1) + b'"}')
    messages, _ = _request(client, {"op": "compare"}, bomb)
    assert "could not be compared" in messages[-1]["detail"]
