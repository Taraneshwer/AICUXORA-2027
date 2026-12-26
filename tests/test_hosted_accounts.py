"""Accounts of the online scanner: HTTP database, tickets, saved results, separation between users."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import logging
import sqlite3
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from api import auth, hosted, libsql
from api.database import StoreUnavailable, sqlite_batch
from api.library import PRINT_HANDLER, LibraryStore

ORIGIN = {"Origin": "http://localhost:5173"}
PASSWORD = "a good test phrase"
DB_TOKEN = "database-token-that-must-stay-secret"


class FakeTurso(BaseHTTPRequestHandler):
    """The part of the libSQL HTTP protocol that the client uses, on top of SQLite."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_args) -> None:
        pass

    def do_POST(self) -> None:
        server = self.server
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        server.requests.append(body)
        status = server.fail.pop(0) if server.fail else 200
        if self.path != "/v2/pipeline" or self.headers["authorization"] != f"Bearer {DB_TOKEN}":
            status = 401
        with server.lock:
            answer = json.dumps(self._run(body["requests"][0]["batch"]["steps"])).encode() if status == 200 else b"{}"
        self.send_response(status)
        self.send_header("content-length", str(len(answer)))
        self.end_headers()
        self.wfile.write(answer)

    def _run(self, steps: list[dict]) -> dict:
        conn = sqlite3.connect(self.server.path, isolation_level=None)
        results, errors = [], []

        def holds(condition) -> bool:
            if condition is None:
                return True
            if condition["type"] == "not":
                return not holds(condition["cond"])
            return results[condition["step"]] is not None

        for step in steps:
            result = failure = None
            if holds(step.get("condition")):
                try:
                    cur = conn.execute(step["stmt"]["sql"], [libsql._decode(a) for a in step["stmt"].get("args", [])])
                    rows = [[self._value(v) for v in row] for row in cur.fetchall()]
                    result = {"cols": [], "rows": rows, "affected_row_count": max(cur.rowcount, 0), "last_insert_rowid": None}
                except sqlite3.Error as exc:
                    failure = {"message": str(exc), "code": "SQLITE"}
            results.append(result)
            errors.append(failure)
        conn.close()
        batch = {"type": "batch", "result": {"step_results": results, "step_errors": errors}}
        return {"baton": None, "base_url": None, "results": [{"type": "ok", "response": batch}]}

    @staticmethod
    def _value(value):
        encoded = libsql._encode(value)
        if encoded["type"] == "blob":
            encoded["base64"] = encoded["base64"].rstrip("=")
        return encoded


@pytest.fixture
def turso(tmp_path: Path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeTurso)
    server.path, server.requests, server.fail, server.lock = str(tmp_path / "remote.db"), [], [], threading.Lock()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.client = libsql.LibsqlClient(f"http://127.0.0.1:{server.server_port}", DB_TOKEN)
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture(params=["sqlite", "http"])
def store(request, tmp_path: Path, monkeypatch) -> LibraryStore:
    if request.param == "http":
        batch = request.getfixturevalue("turso").client.batch
    else:
        batch = sqlite_batch(lambda: sqlite3.connect(tmp_path / "accounts.db", timeout=30))
    made = LibraryStore(batch, limit_key=b"key")
    monkeypatch.setattr(hosted, "store", made)
    return made


def browser(name: str | None = None, address: str = "10.0.0.1") -> TestClient:
    client = TestClient(
        hosted.app, headers={"X-FirmScope": "1", **ORIGIN}, client=(address, 1), base_url="https://testserver"
    )
    if name:
        assert post(client, "register", name).status_code == 201
    return client


def post(client: TestClient, route: str, username: str = "alice", password: str = PASSWORD):
    return client.post(f"/api/auth/{route}", json={"username": username, "password": password})


def ticket(client: TestClient) -> str:
    return client.post("/api/auth/ticket").json()["ticket"]


def firmware(**extra: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, text in {"etc/passwd": "root:x:0:0:root:/root:/bin/sh\n", "bin/sh": "x", **extra}.items():
            zf.writestr(name, text)
    return buf.getvalue()


def request(header: dict, body: bytes) -> tuple[dict, dict | None]:
    data, result = b"", None
    with TestClient(hosted.app).websocket_connect("/ws", headers=ORIGIN) as ws:
        ws.send_json({"size": len(body), "filename": "fw.zip", **header})
        while True:
            message = ws.receive_json()
            if message["type"] == "ready":
                ws.send_bytes(body)
            elif message["type"] == "result":
                while len(data) < message["size"]:
                    data += ws.receive_bytes()
                result = json.loads(gzip.decompress(data))
            elif message["type"] in ("done", "error"):
                return message, result


def fake_scan(store: LibraryStore, client: TestClient, item_id: str, created: str = "2026-01-01") -> None:
    user_id = client.get("/api/auth/me").json()["user"]["id"]
    detail = {
        "id": item_id, "filename": f"{item_id}-secret.bin", "created_at": created, "status": "completed",
        "findings": [], "sbom": {"serial": f"{item_id}-secret"},
    }
    assert store.save(user_id, "scan", detail, {"id": item_id, "filename": detail["filename"], "created_at": created})


# --- The whole way ---------------------------------------------------------------------------------


def test_scan_compare_and_library(store: LibraryStore, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    alice = browser("alice")
    assert alice.get("/api/auth/me").json()["accounts"] is True
    assert alice.get("/api/auth/me").json()["login_required"] is False
    tickets = [ticket(alice) for _ in range(3)]
    done, old = request({"op": "scan", "ticket": tickets[0]}, firmware(**{"etc/shadow": "root::0:0:99999:7:::\n"}))
    assert done == {"type": "done", "saved": True}
    done, new = request({"op": "scan", "ticket": tickets[1]}, firmware())
    pair = gzip.compress(json.dumps({"original": old["scan"], "updated": new["scan"]}).encode())
    done, compared = request({"op": "compare", "ticket": tickets[2]}, pair)
    assert done == {"type": "done", "saved": True}
    comparison_id = compared["comparison"]["id"]

    listed = alice.get("/api/library")
    assert listed.headers["cache-control"] == "no-store" and listed.headers["content-encoding"] == "gzip"
    assert [s["id"] for s in listed.json()["scans"]] == [new["scan"]["id"], old["scan"]["id"]]
    summary = listed.json()["scans"][1]
    assert summary["mine"] and summary["risk_score"] == old["scan"]["risk_score"] and "findings" not in summary
    assert listed.json()["comparisons"] == [{**compared["summary"], "mine": True}]

    first = f"/api/library/{old['scan']['id']}"
    assert alice.get(first).json() == {"kind": "scan", "detail": old["scan"]}
    assert alice.get(f"{first}/sbom").json() == old["sbom"]
    assert alice.get(f"{first}/report?format=json").json() == old["scan"]
    assert alice.get(f"{first}/report?format=pdf").status_code == 422
    for path in (first, f"/api/library/{comparison_id}"):
        report = alice.get(f"{path}/report")
        policy = report.headers["content-security-policy"]
        assert "<html" in report.text and "default-src 'none'" in policy and PRINT_HANDLER in policy
        assert report.headers["cache-control"] == "no-store"
    assert alice.get(f"/api/library/{comparison_id}/sbom").status_code == 404

    assert alice.delete(first).json() == {"deleted": True}  # with its comparison
    left = alice.get("/api/library").json()
    assert [s["id"] for s in left["scans"]] == [new["scan"]["id"]] and left["comparisons"] == []
    session = alice.cookies[auth.COOKIE]
    for secret in (DB_TOKEN, PASSWORD, session, *tickets, "127.0.0.1:"):
        assert secret not in caplog.text


def test_the_print_hash_and_the_website_policy_agree() -> None:
    digest = base64.b64encode(hashlib.sha256(b"window.print()").digest()).decode()
    assert PRINT_HANDLER == f"'sha256-{digest}'"
    assert PRINT_HANDLER in (Path(__file__).parent.parent / "frontend" / "vercel.json").read_text(encoding="utf-8")


def test_cookies_are_secure_and_belong_to_the_website(store: LibraryStore) -> None:
    client = TestClient(hosted.app, headers={"X-FirmScope": "1", **ORIGIN})  # plain http inside the container
    for cookie in post(client, "register").headers.get_list("set-cookie"):
        flags = cookie.lower()
        assert "; secure" in flags and "httponly" in flags and "samesite=strict" in flags and "domain" not in flags


# --- Tickets ---------------------------------------------------------------------------------------


def test_tickets_work_once_and_for_a_minute(store: LibraryStore, monkeypatch) -> None:
    alice = browser("alice")
    used = ticket(alice)
    assert request({"op": "scan", "ticket": used}, firmware())[0]["saved"] is True
    for bad in (used, "x" * 43, "", 7, {"a": 1}, "\ud800"):
        answer, _ = request({"op": "scan", "ticket": bad}, firmware())
        assert (answer["type"], answer.get("code")) == ("error", "login_required"), bad
        hosted.rate_limiter.reset()
    late, now = ticket(alice), time.time()
    monkeypatch.setattr(auth.time, "time", lambda: now + 61)
    assert request({"op": "scan", "ticket": late}, firmware())[0]["code"] == "login_required"
    assert len(alice.get("/api/library").json()["scans"]) == 1
    assert browser().post("/api/auth/ticket").status_code == 401


def test_a_ticket_used_in_parallel_works_once(store: LibraryStore) -> None:
    from concurrent.futures import ThreadPoolExecutor

    value = ticket(browser("alice"))
    with ThreadPoolExecutor(8) as pool:
        users = list(pool.map(lambda _: auth.use_ticket(store, value), range(8)))
    assert len([u for u in users if u]) == 1


@pytest.mark.parametrize(("code", "kept"), [(1000, 1), (hosted.CANCELLED_BY_USER, 0)])
def test_result_is_kept_when_the_browser_closes_unless_cancelled(store, monkeypatch, code: int, kept: int) -> None:
    alice, body = browser("alice"), firmware()
    release, real = threading.Event(), hosted.run_scan_pipeline

    def slow(*args, **kwargs):
        release.wait(10)
        return real(*args, **kwargs)

    monkeypatch.setattr(hosted, "run_scan_pipeline", slow)
    with TestClient(hosted.app).websocket_connect("/ws", headers=ORIGIN) as ws:
        ws.send_json({"op": "scan", "size": len(body), "filename": "fw.zip", "ticket": ticket(alice)})
        while (kind := ws.receive_json()["type"]) != "scan":
            if kind == "ready":
                ws.send_bytes(body)
        ws.close(code)
        threading.Timer(1.5, release.set).start()
        for _ in range(100):  # leaving the block would end the server side of the socket
            if not hosted._visitors:
                break
            time.sleep(0.1)
        assert release.is_set() or code == hosted.CANCELLED_BY_USER
    assert len(alice.get("/api/library").json()["scans"]) == kept


def test_a_full_library_is_explained(store: LibraryStore, monkeypatch) -> None:
    monkeypatch.setattr("api.library.MAX_ITEMS", 1)
    alice, bob = browser("alice"), browser("bob")
    fake_scan(store, alice, "one")
    assert request({"op": "scan", "ticket": ticket(alice)}, firmware())[0]["code"] == "library_full"
    assert request({"op": "scan", "ticket": ticket(bob)}, firmware())[0]["saved"] is True
    user_id = alice.get("/api/auth/me").json()["user"]["id"]
    assert store.save(user_id, "scan", {"id": "two", "created_at": "x"}, {}) is False
    monkeypatch.setattr("api.library.MAX_ITEMS", 5)
    monkeypatch.setattr("api.library.MAX_ITEM_BYTES", 10)
    assert store.save(user_id, "scan", {"id": "two", "created_at": "x"}, {}) is False


def test_ids_from_the_browser_are_checked(store: LibraryStore) -> None:
    user_id = browser("alice").get("/api/auth/me").json()["user"]["id"]
    for bad in ("\ud800", "x" * 65, "a'b", 5, ["x"]):
        detail = {"id": "c", "created_at": "x", "original_scan_id": bad, "updated_scan_id": "ok"}
        assert store.save(user_id, "comparison", detail, {}) is False
    assert store.save(user_id, "comparison", {**detail, "original_scan_id": "fine"}, {}) is True


# --- Separation --------------------------------------------------------------------------------------


def _routes() -> list[tuple[str, APIRoute]]:
    def walk(routes):
        for route in routes:
            if isinstance(route, APIRoute):
                yield route
            elif hasattr(route, "original_router"):
                yield from walk(route.original_router.routes)

    found = [(m, r) for r in walk(hosted.app.routes) for m in sorted(r.methods)]
    assert len(found) >= 12 and {r.path for _, r in found if not r.path.startswith("/api/")} == {"/health"}
    return [(m, r) for m, r in found if r.path != "/health"]


def test_two_users_over_every_route(store: LibraryStore) -> None:
    alice, bob, guest = browser("alice"), browser("bob"), browser()
    fake_scan(store, alice, "shared")
    tried = 0
    for method, route in _routes():
        if route.path not in auth.PUBLIC_PATHS:
            answer = guest.request(method, route.path.replace("{item_id}", "shared"))
            assert (answer.status_code, answer.json()["code"]) == (401, "login_required"), route.path
        if "{item_id}" in route.path:
            theirs = bob.request(method, route.path.format(item_id="shared"))
            nobody = bob.request(method, route.path.format(item_id="unknown"))
            assert (theirs.status_code, theirs.text) == (nobody.status_code, nobody.text), route.path
            assert theirs.status_code == 404
            tried += 1
        elif method == "GET":
            assert "shared-secret" not in bob.get(route.path).text
    assert tried == 4
    assert bob.get("/api/library").json() == {"scans": [], "comparisons": []}
    fake_scan(store, bob, "shared", "2027")  # the same id in two libraries stays separate
    assert bob.delete("/api/library/shared").status_code == 200
    assert alice.get("/api/library/shared").status_code == 200


def test_changes_need_the_header_and_the_website(store: LibraryStore) -> None:
    alice = browser("alice")
    assert alice.post("/api/auth/ticket", headers={"Origin": "https://evil.example"}).json()["code"] == "csrf"
    assert alice.post("/api/auth/ticket", headers={"X-FirmScope": ""}).json()["code"] == "csrf"
    assert "access-control-allow-origin" not in alice.get("/api/library").headers


def test_the_gate_stays_on_if_local_login_is_turned_off(store: LibraryStore, monkeypatch) -> None:
    monkeypatch.setattr(auth, "REQUIRE_LOGIN", False)
    assert browser().get("/api/library").status_code == 401


def test_deleting_an_account_removes_the_library(store: LibraryStore) -> None:
    alice, bob = browser("alice"), browser("bob")
    fake_scan(store, alice, "one")
    fake_scan(store, bob, "two")
    old_id, unused = alice.get("/api/auth/me").json()["user"]["id"], ticket(alice)
    refused = alice.request("DELETE", "/api/auth/account", json={"password": "wrong wrong wrong"})
    assert (refused.status_code, refused.json()["code"]) == (401, "bad_credentials")
    assert alice.request("DELETE", "/api/auth/account", json={"password": PASSWORD}).json() == {"ok": True}
    assert alice.get("/api/library").status_code == 401
    assert auth.use_ticket(store, unused) is None
    again = browser("alice")
    assert again.get("/api/library").json() == {"scans": [], "comparisons": []}
    assert again.get("/api/library/one").status_code == 404
    assert len(bob.get("/api/library").json()["scans"]) == 1
    # A scan that was still running saves nothing for the deleted user.
    assert store.save(old_id, "scan", {"id": "late", "created_at": "x"}, {}) is False
    for table, column in store.USER_TABLES:
        assert store._batch((f"SELECT COUNT(*) FROM {table} WHERE {column} = ?", (old_id,)))[0][0] == [(0,)]


# --- Limits in the database -----------------------------------------------------------------------------


def test_limits_are_shared_and_a_known_browser_is_not_locked_out(store: LibraryStore, monkeypatch) -> None:
    alice = browser("alice")
    codes = [post(browser(), "login", password="wrong wrong wrong").status_code for _ in range(31)]
    assert codes == [401] * 30 + [429]
    another_instance = LibraryStore(store._batch, limit_key=b"key")
    monkeypatch.setattr(hosted, "store", another_instance)
    assert post(browser(), "login").status_code == 429
    assert post(alice, "login").status_code == 200  # same shared address, but a known browser
    assert browser("carol").get("/api/library").status_code == 200  # and other names go on


# --- Database problems -------------------------------------------------------------------------------------


GUEST = {"login_required": False, "accounts": False, "user": None}


def test_without_a_database_guests_scan_as_before(monkeypatch) -> None:
    monkeypatch.setattr(hosted, "store", None)
    client = browser()
    assert client.get("/api/auth/me").json() == GUEST
    assert post(client, "login").json()["code"] == "accounts_unavailable"
    assert client.get("/api/library").status_code in (401, 503)
    assert request({"op": "scan"}, firmware())[0] == {"type": "done", "saved": False}


def test_when_the_database_goes_down(turso, monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(hosted, "store", LibraryStore(turso.client.batch))
    alice = browser("alice")
    value = ticket(alice)
    turso.fail = [503] * 50
    assert alice.get("/api/auth/me").json() == GUEST
    for answer in (alice.get("/api/library"), post(alice, "login"), post(browser(), "register", "bob")):
        assert (answer.status_code, answer.json()["code"]) == (503, "accounts_unavailable")
    assert request({"op": "scan"}, firmware())[0] == {"type": "done", "saved": False}
    assert request({"op": "scan", "ticket": value}, firmware())[0] == {"type": "done", "saved": False}
    assert DB_TOKEN not in caplog.text and str(turso.server_port) not in caplog.text


def test_reads_are_retried_once_and_writes_never(turso) -> None:
    batch = turso.client.batch
    batch(("CREATE TABLE t (a, b, c, d, e)", ()))
    turso.requests.clear()
    turso.fail = [502]
    assert batch(("SELECT 1", ())) == [([(1,)], 0)]
    assert len(turso.requests) == 2
    turso.fail = [502]
    with pytest.raises(StoreUnavailable):
        batch(("INSERT INTO t (a) VALUES (1)", ()))
    assert len(turso.requests) == 3
    with pytest.raises(StoreUnavailable):  # answers at once while the database is down
        batch(("SELECT 1", ()))
    assert len(turso.requests) == 3


def test_values_and_transactions_over_http(turso) -> None:
    batch = turso.client.batch
    batch(("CREATE TABLE t (a, b, c, d, e)", ()))
    row = (None, 2**60, 1.5, "\u00fc'; DROP TABLE t; --", b"\x00\xff\x01\x02")
    batch(("INSERT INTO t VALUES (?, ?, ?, ?, ?)", row))
    assert batch(("SELECT * FROM t", ()))[0][0] == [row]
    with pytest.raises(StoreUnavailable) as failed:
        batch(("DELETE FROM t", ()), ("INSERT INTO missing VALUES (1)", ()))
    assert str(failed.value) == "" and failed.value.__suppress_context__
    assert len(batch(("SELECT * FROM t", ()))[0][0]) == 1  # rolled back, and the client still works
    with pytest.raises(StoreUnavailable):
        batch(("SELECT ?", ("\ud800",)))
    assert batch(("SELECT 1", ()))[0][0] == [(1,)]
    for sent in turso.requests:
        assert "DROP TABLE" not in " ".join(s["stmt"]["sql"] for s in sent["requests"][0]["batch"]["steps"])


def test_configuration(monkeypatch) -> None:
    for url, token, address in (
        ("libsql://db.example", "t", "https://db.example"),
        ("https://db.example", "t", "https://db.example"),
        ("http://db.example", "t", None),
        ("libsql://db.example", "", None),
        ("", "t", None),
    ):
        monkeypatch.setenv("TURSO_DATABASE_URL", url)
        monkeypatch.setenv("TURSO_AUTH_TOKEN", token)
        found = libsql.client_from_environment()
        assert (found and str(found[0]._http.base_url).rstrip("/")) == address


def test_the_website_prefix_passes_the_same_gate(store: LibraryStore) -> None:
    """Vercel answers /api itself on the scanner, so the website forwards to /site/api."""
    alice = browser("alice")
    assert alice.get("/site/api/auth/me").json()["user"]["username"] == "alice"
    stranger = browser()
    for path in ("/site/api/library", "/site/api/library/aaaaaaaaaaaa", "/site/api//library", "/site/api/site/api/library"):
        assert stranger.get(path).status_code in (401, 404), path
    assert stranger.get("/site/api/library").status_code == 401
    assert alice.post("/site/api/auth/logout", headers={"X-FirmScope": ""}).status_code == 403
    rewrite = json.loads((Path(__file__).parents[1] / "frontend" / "vercel.json").read_text(encoding="utf-8"))["rewrites"][0]
    assert rewrite["destination"].endswith(hosted.SITE_PREFIX + ":path*")
