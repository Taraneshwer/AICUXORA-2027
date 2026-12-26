"""API rate limiting: sliding window, client identity, bounded memory, both services."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import hosted
from api import main as api_main
from api.database import ScanDatabase
from api.rate_limit import ApiRateLimitMiddleware, SlidingWindowLimiter, client_address, normalise_route

ORIGIN = {"Origin": "http://localhost:5173"}


class Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_limit_retry_after_and_window_expiry() -> None:
    clock = Clock()
    limiter = SlidingWindowLimiter({"scan": (2, 60)}, clock=clock)
    assert limiter.check("scan", "a") == 0
    clock.now += 20
    assert limiter.check("scan", "a") == 0
    assert limiter.check("scan", "a") == 40
    clock.now += 39.5
    assert limiter.check("scan", "a") == 1
    clock.now += 0.5
    assert limiter.check("scan", "a") == 0  # the first hit left the window; refusals were not counted


def test_clients_and_groups_are_independent_and_zero_disables() -> None:
    limiter = SlidingWindowLimiter({"scan": (1, 60), "compare": (1, 60), "api": (0, 60)}, clock=Clock())
    assert limiter.check("scan", "a") == 0 and limiter.check("scan", "a") > 0
    assert limiter.check("scan", "b") == 0
    assert limiter.check("compare", "a") == 0
    assert all(limiter.check("api", "a") == 0 for _ in range(1000))


def test_memory_is_bounded_and_idle_clients_expire() -> None:
    clock = Clock()
    limiter = SlidingWindowLimiter({"scan": (5, 60)}, clock=clock, max_clients=100)
    for i in range(1000):
        limiter.check("scan", f"client-{i}")
    assert len(limiter) == 100
    clock.now += 61
    limiter.check("scan", "late")
    assert len(limiter) == 1


def test_only_the_vercel_header_is_read_and_only_behind_vercel() -> None:
    headers = [(b"x-forwarded-for", b"6.6.6.6"), (b"x-real-ip", b"7.7.7.7"), (b"x-vercel-forwarded-for", b"1.2.3.4")]
    scope = {"client": ("10.0.0.1", 5), "headers": headers}
    assert client_address(scope) == "10.0.0.1"
    assert client_address(scope, behind_vercel=True) == "1.2.3.4"
    assert client_address({**scope, "headers": headers[:2]}, behind_vercel=True) == "10.0.0.1"


def test_ipv6_clients_are_grouped_by_64() -> None:
    def key(address: str) -> str:
        return client_address({"client": (address, 1)})

    assert key("2001:db8:1:2::1") == key("2001:DB8:1:2:ffff:ffff:ffff:ffff") == key("2001:db8:1:2::9%eth0")
    assert key("2001:db8:1:3::1") != key("2001:db8:1:2::1")
    assert key("::ffff:10.0.0.1") == key("10.0.0.1") != key("10.0.0.2")


def test_peek_and_clear_for_failed_logins() -> None:
    limiter = SlidingWindowLimiter({"login": (2, 60)}, clock=Clock())
    assert limiter.peek("login", "alice") == 0 and len(limiter) == 0
    limiter.check("login", "alice")
    limiter.check("login", "alice")
    assert limiter.peek("login", "alice") == 60 and limiter.peek("login", "bob") == 0
    limiter.clear("login", "alice")
    assert limiter.check("login", "alice") == 0


def test_route_variants_share_one_bucket(monkeypatch) -> None:
    assert {normalise_route(p) for p in ("/api/scans", "/API/Scans/", "//api///scans//")} == {"/api/scans"}
    limiter = SlidingWindowLimiter({"scan": (1, 60)}, clock=Clock())
    seen: list[int] = []

    async def app(scope, receive, send) -> None:
        seen.append(200)

    async def send(message) -> None:
        if "status" in message:
            seen.append(message["status"])

    middleware = ApiRateLimitMiddleware(app, limiter)
    for path in ("/api/scans", "/API/SCANS", "/api//scans/"):
        scope = {"type": "http", "method": "POST", "path": path, "client": ("10.0.0.1", 1), "headers": []}
        asyncio.run(middleware(scope, None, send))
    assert seen == [200, 429, 429]


@pytest.fixture
def local(tmp_path: Path, monkeypatch, sign_in):
    monkeypatch.setattr(api_main, "db", ScanDatabase(tmp_path / "scans.db"))
    monkeypatch.setattr(api_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setitem(api_main.rate_limiter.rules, "scan", (2, 60))
    monkeypatch.setitem(api_main.rate_limiter.rules, "api", (3, 60))
    return sign_in(TestClient(api_main.app))


def test_local_api_returns_429_with_cors_and_ignores_forged_address(local: TestClient, tmp_path: Path) -> None:
    for i in range(3):
        assert local.get("/api/scans", headers={"X-Forwarded-For": f"1.1.1.{i}"}).status_code == 200
    refused = local.get("/api/scans", headers={"X-Forwarded-For": "2.2.2.2", **ORIGIN})
    assert refused.status_code == 429
    wait = int(refused.headers["retry-after"])
    assert refused.json() == {"detail": f"Too many requests. Try again in {wait} seconds.", "code": "rate_limited"}
    assert refused.headers["access-control-allow-origin"] == ORIGIN["Origin"]
    assert all(local.get("/api/health").status_code == 200 for _ in range(10))


def test_upload_limit_applies_before_the_body(local: TestClient, tmp_path: Path) -> None:
    for _ in range(2):
        assert local.post("/api/scans", files={"file": ("a.pdf", b"x")}).status_code == 415
    # An unreadable body would be a 400 if it were parsed.
    refused = local.post("/api/scans", content=b"not multipart", headers={"content-type": "multipart/form-data"})
    assert refused.status_code == 429 and refused.json()["code"] == "rate_limited"
    assert local.get("/api/scans").status_code == 200  # other group


def _first_reply(client: TestClient, op: str = "scan") -> dict:
    with client.websocket_connect("/ws", headers=ORIGIN) as ws:
        ws.send_json({"op": op, "filename": "fw.bin", "size": 10})
        return ws.receive_json()


def test_hosted_refuses_before_upload(monkeypatch) -> None:
    monkeypatch.setitem(hosted.rate_limiter.rules, "scan", (1, 600))
    client = TestClient(hosted.app)
    assert _first_reply(client)["type"] == "ready"
    refused = _first_reply(client)
    assert refused["type"] == "error" and refused["code"] == "rate_limited" and 0 < refused["retry_after"] <= 600
    assert _first_reply(client, "compare")["type"] == "ready"


def test_hosted_caps_open_sockets_per_client(monkeypatch) -> None:
    monkeypatch.setattr(hosted, "HOSTED_RATE_LIMIT_SOCKETS", 1)
    client = TestClient(hosted.app)
    with client.websocket_connect("/ws", headers=ORIGIN):
        with client.websocket_connect("/ws", headers=ORIGIN) as second:
            assert second.receive_json()["code"] == "rate_limited"
