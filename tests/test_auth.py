"""Accounts, sessions and separation between users of the local API."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from api import auth, orchestrator
from api import main as api_main
from api.database import ScanDatabase
from engine.models import Finding, ModuleExecutionRecord, ScanStatus

PASSWORD = "a good test phrase"
OTHER = "another fine phrase"
WRITE = {"X-FirmScope": "1"}


@pytest.fixture
def db(tmp_path: Path, monkeypatch) -> ScanDatabase:
    database = ScanDatabase(tmp_path / "scans.db")
    monkeypatch.setattr(api_main, "db", database)
    monkeypatch.setattr(api_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(api_main, "EXTRACTS_DIR", tmp_path / "extracts")
    monkeypatch.setattr(orchestrator, "EXTRACTS_DIR", tmp_path / "extracts")
    return database


def browser(address: str = "10.0.0.1", base_url: str = "http://testserver") -> TestClient:
    return TestClient(api_main.app, headers=WRITE, client=(address, 1234), base_url=base_url)


def post(client: TestClient, route: str, username: str = "alice", password: str = PASSWORD):
    return client.post(f"/api/auth/{route}", json={"username": username, "password": password})


def user_of(client: TestClient):
    return client.get("/api/auth/me").json()["user"]


def error(response) -> tuple[int, str]:
    body = response.json()
    assert set(body) == {"detail", "code"} and isinstance(body["detail"], str)
    return response.status_code, body["code"]


# --- Contract ----------------------------------------------------------------------------------


def test_account_life_cycle(db: ScanDatabase) -> None:
    client = browser()
    assert client.get("/api/auth/me").json() == {"login_required": True, "accounts": True, "user": None}
    created = post(client, "register", "Alice")
    assert created.status_code == 201 and created.json()["user"]["username"] == "alice"
    assert set(created.json()["user"]) == {"id", "username"}
    assert user_of(client) == created.json()["user"]
    assert error(post(browser(), "register", "ALICE")) == (409, "username_taken")

    assert client.post("/api/auth/logout").json() == {"ok": True}
    assert user_of(client) is None
    refused = client.get("/api/scans")
    assert refused.status_code == 401
    assert refused.json() == {"detail": "Sign in to continue.", "code": "login_required"}
    assert post(client, "login", "aLiCe").status_code == 200
    assert client.get("/api/scans").status_code == 200


def test_weak_passwords_and_invalid_input_are_refused(db: ScanDatabase) -> None:
    client = browser()
    for password in ("short", "x" * 129, "password123", "PassWord123", "1111111111111"):
        assert error(post(client, "register", "alice", password)) == (422, "weak_password")
    assert error(post(client, "register", "long-user-name", "Long-User-Name")) == (422, "weak_password")
    refused = client.post("/api/auth/login", json={"username": "alice", "password": ["my secret text"]})
    assert error(refused) == (422, "invalid_request") and "my secret text" not in refused.text


def test_unknown_user_and_wrong_password_look_the_same(db: ScanDatabase, monkeypatch) -> None:
    post(browser(), "register")
    checked = []
    real = auth._scrypt
    monkeypatch.setattr(auth, "_scrypt", lambda *a: checked.append(a[2:]) or real(*a))
    wrong = post(browser(), "login", "alice", OTHER)
    unknown = post(browser(), "login", "nobody", OTHER)
    invalid = post(browser(), "login", "n\u043ebody", OTHER)
    assert wrong.json() == unknown.json() == invalid.json()
    assert error(wrong) == error(unknown) == (401, "bad_credentials")
    assert len(checked) == 3 and len(set(checked)) == 1  # one hash with the same cost each time


# --- Passwords and names -------------------------------------------------------------------------


def test_long_names_and_passwords_are_never_cut(db: ScanDatabase) -> None:
    """The known bug: a 52-character name filled the hash input and any password was accepted."""
    name, password = "u" * 32, "p" * 64 + "q" * 63
    assert post(browser(), "register", name, password + "A").status_code == 201
    assert post(browser(), "login", name, password + "A").status_code == 200
    for wrong in (password + "B", password, password + "AA", password + "A" * 100):
        assert error(post(browser("10.0.0.2"), "login", name, wrong)) == (401, "bad_credentials")
    assert error(post(browser(), "register", "u" * 33)) == (422, "invalid_username")
    assert error(post(browser(), "register", "u" * 52)) == (422, "invalid_username")
    assert error(post(browser("10.0.0.3"), "login", "u" * 52, password + "A")) == (401, "bad_credentials")
    long = "x" * 200
    assert auth.verify_password(long, auth.hash_password(long))
    assert not auth.verify_password(long + "y", auth.hash_password(long))


@pytest.mark.parametrize(
    "name",
    [
        "\uff41dmin",  # full-width a
        "\u0430dmin",  # Cyrillic a
        "\u212aevin",  # Kelvin sign, which lower() turns into k
        "admi\u0301n",  # combining accent
        "adm\u200bin",  # zero-width space
        "ad\u00admin",  # soft hyphen
        "\u202eadmin",  # right-to-left override
        " admin",
        "admin ",
        "admin\n",
        "admin\x00",
        "ad min",
        "ad",
        "",
    ],
)
def test_look_alike_names_are_refused(db: ScanDatabase, name: str) -> None:
    assert error(post(browser(), "register", name)) == (422, "invalid_username")


def test_simultaneous_registrations_have_one_winner(db: ScanDatabase) -> None:
    db.create_scan("old", "old.bin", "0" * 64, 1)
    barrier = threading.Barrier(8)

    def create(name: str):
        barrier.wait()
        return db.accounts.create_user(name, "hash")

    with ThreadPoolExecutor(8) as pool:
        users = list(pool.map(create, ["admin", "Admin", "ADMIN", "aDmin"] * 2))
    assert len([u for u in users if u]) == 1


# --- Sessions ------------------------------------------------------------------------------------


def test_only_hashes_are_stored_and_nothing_is_logged(db: ScanDatabase, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    client = browser()
    answers = post(client, "register").text + post(client, "login").text + post(client, "login", password=OTHER).text
    token = client.cookies[auth.COOKIE]
    assert len(token) == 43 and re.fullmatch(r"[\w-]+", token)  # 32 random bytes, no payload
    with db._connect() as conn:
        dump = "\n".join(conn.iterdump())
        stored = conn.execute("SELECT password_hash FROM users").fetchone()[0]
    assert stored.startswith("scrypt$32768$8$1$")
    assert hashlib.sha256(token.encode()).hexdigest() in dump
    for secret in (PASSWORD, OTHER, token):
        assert secret not in dump and secret not in caplog.text
    assert stored not in caplog.text + answers and PASSWORD not in answers and token not in answers


def test_cookie_flags(db: ScanDatabase) -> None:
    cookies = post(browser(), "register").headers.get_list("set-cookie")
    assert len(cookies) == 2
    plain = cookies[0].lower()
    assert "httponly" in plain and "samesite=strict" in plain and "path=/" in plain
    assert "secure" not in plain and "domain" not in plain
    assert "; secure" in post(browser(base_url="https://testserver"), "login").headers["set-cookie"].lower()


def test_altered_cookies_are_simply_signed_out(db: ScanDatabase) -> None:
    client = browser()
    post(client, "register")
    token = client.cookies[auth.COOKIE]
    altered = [token[:-1] + ("A" if token[-1] != "A" else "B"), token[:-4], token + "A", token.swapcase(), "x", "%00", "a" * 4000]
    altered += [hashlib.sha256(token.encode()).hexdigest()]  # a leaked database does not give a session
    answers = {
        (r.status_code, r.text)
        for value in altered
        for r in [TestClient(api_main.app).get("/api/scans", headers={"Cookie": f"{auth.COOKIE}={value}"})]
    }
    assert answers == {(401, '{"detail":"Sign in to continue.","code":"login_required"}')}
    assert client.get("/api/scans").status_code == 200


def test_new_session_at_login_and_expiry(db: ScanDatabase, monkeypatch) -> None:
    client = browser()
    post(client, "register")
    first = client.cookies[auth.COOKIE]
    post(client, "login")
    assert client.cookies[auth.COOKIE] != first
    old = TestClient(api_main.app, cookies={auth.COOKIE: first})
    assert old.get("/api/scans").status_code == 401  # the replaced session has ended

    now = [auth.time.time()]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])
    for _ in range(15):  # used every 11 hours: alive until 7 days after login
        now[0] += 11 * 3600
        assert client.get("/api/scans").status_code == 200
    now[0] += 11 * 3600
    assert client.get("/api/scans").status_code == 401
    post(client, "login")
    now[0] += 12 * 3600 + 1
    assert client.get("/api/scans").status_code == 401  # idle


def test_password_change_ends_other_sessions(db: ScanDatabase) -> None:
    client, other = browser(), browser()
    post(client, "register")
    post(other, "login")

    def change(current: str, new: str):
        return client.post("/api/auth/password", json={"current": current, "new": new})

    assert error(change(OTHER, OTHER)) == (403, "bad_credentials")
    assert error(change(PASSWORD, "short")) == (422, "weak_password")
    assert other.get("/api/scans").status_code == 200
    assert change(PASSWORD, OTHER).status_code == 200
    assert other.get("/api/scans").status_code == 401
    assert client.get("/api/scans").status_code == 200
    assert post(other, "login").status_code == 401
    assert post(other, "login", password=OTHER).status_code == 200


def test_login_during_a_password_change_gets_no_session(db: ScanDatabase) -> None:
    user = db.accounts.create_user("alice", "old hash")
    assert db.accounts.change_password(user["id"], "old hash", "new hash", "")
    assert not db.accounts.create_session(user["id"], "old hash", "t", 1.0)
    assert not db.accounts.change_password(user["id"], "old hash", "third", "")


# --- Cross-site requests and guessing --------------------------------------------------------------


def test_changes_need_the_header_and_an_allowed_origin(db: ScanDatabase) -> None:
    client = browser()
    post(client, "register")
    body = {"username": "alice", "password": PASSWORD}
    assert error(TestClient(api_main.app).post("/api/auth/login", json=body)) == (403, "csrf")
    for origin in ("http://evil.example", "null", "http://localhost:5173.evil.example"):
        assert error(client.delete("/api/scans/x", headers={"Origin": origin})) == (403, "csrf")
        assert error(client.post("/api/auth/login", json=body, headers={"Origin": origin})) == (403, "csrf")
    assert client.delete("/api/scans/x", headers={"Origin": "http://localhost:5173"}).status_code == 404


def test_guessing_is_limited_and_ignores_forged_addresses(db: ScanDatabase, monkeypatch) -> None:
    now = [auth.time.time()]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])
    user = browser("6.6.6.6")
    post(user, "register")
    attacker = browser("6.6.6.6")
    for i in range(5):
        attacker.headers["X-Forwarded-For"] = f"1.1.1.{i}"
        attacker.headers["X-Vercel-Forwarded-For"] = f"1.1.1.{i}"
        assert post(attacker, "login", password=OTHER).status_code == 401
    refused = post(attacker, "login")  # even the right password now waits
    assert error(refused) == (429, "rate_limited") and 0 < int(refused.headers["retry-after"]) <= 300
    assert post(browser("10.0.0.9"), "login").status_code == 200  # the user is not locked out,
    assert post(user, "login").status_code == 200  # not even at the attacker's address
    now[0] += 300
    assert post(attacker, "login").status_code == 200


def test_guessing_from_many_addresses_does_not_lock_out_a_known_browser(db: ScanDatabase) -> None:
    user = browser("10.0.0.1")
    post(user, "register")
    codes = [post(browser(f"6.6.6.{i}"), "login", password=OTHER).status_code for i in range(32)]
    assert codes == [401] * 30 + [429] * 2
    assert post(user, "login").status_code == 200
    for _ in range(10):  # the known browser has a limit too
        assert post(user, "login", password=OTHER).status_code == 401
    assert post(user, "login").status_code == 429
    # A device cookie of one account does not help against another one.
    post(user, "register", "mallory")
    db.accounts.forget_attempts([])
    assert post(user, "login", "alice", OTHER).status_code == 429


def test_one_address_cannot_try_many_names(db: ScanDatabase) -> None:
    codes = [post(browser(), "login", f"user{i}").status_code for i in range(21)]
    assert codes == [401] * 20 + [429]
    with db._connect() as conn:
        assert "10.0.0.1" not in "\n".join(conn.iterdump())


def test_parallel_guesses_cannot_pass_the_limit_together(db: ScanDatabase) -> None:
    post(browser(), "register")
    with ThreadPoolExecutor(12) as pool:
        codes = list(pool.map(lambda _: post(browser("6.6.6.6"), "login", password=OTHER).status_code, range(12)))
    assert codes.count(401) <= 5 and set(codes) == {401, 429}


# --- Separation between users ------------------------------------------------------------------------


def _store_scan(db: ScanDatabase, scan_id: str, owner: str | None, score: int) -> None:
    db.create_scan(scan_id, f"{scan_id}-secret.bin", "a" * 64, 10, owner=owner)
    db.replace_findings(
        scan_id,
        [Finding(module="secret_scanner", type="key", severity="high", title=f"{scan_id}-secret finding", file="/etc/k",
                 evidence="x", recommendation="y")],
    )
    db.replace_module_executions(scan_id, [ModuleExecutionRecord(module="extractor", status="done")])
    db.update_scan(
        scan_id, status=ScanStatus.COMPLETED, extraction_status="extracted", risk_score=score, risk_rating="High",
        sbom={"bomFormat": "CycloneDX", "serial": f"{scan_id}-secret"}, components=[{"name": "busybox"}],
        summary={"score": score, "rating": "High", "assessment_status": "complete", "total_findings": 1},
    )


@pytest.fixture
def two_users(db: ScanDatabase, tmp_path: Path):
    alice, bob = browser(), browser()
    ids = [post(c, "register", n).json()["user"]["id"] for c, n in ((alice, "alice"), (bob, "bob"))]
    for scan_id in ("alice1", "alice2"):
        _store_scan(db, scan_id, ids[0], 70)
        (tmp_path / "uploads" / scan_id).mkdir(parents=True)
    _store_scan(db, "bob1", ids[1], 20)
    made = alice.post("/api/comparisons", json={"original_scan_id": "alice1", "updated_scan_id": "alice2"})
    assert made.status_code == 201, made.text
    return alice, bob, made.json()["id"]


def _api_routes() -> list[tuple[str, APIRoute]]:
    def walk(routes):
        for route in routes:
            if isinstance(route, APIRoute):
                yield route
            elif getattr(route, "routes", None):
                yield from walk(route.routes)
            elif hasattr(route, "original_router"):  # newer FastAPI keeps included routers nested
                yield from walk(route.original_router.routes)

    found = [(m, r) for r in walk(api_main.app.routes) for m in sorted(r.methods)]
    assert len(found) >= 23 and any(r.path == "/api/auth/password" for _, r in found)
    return found


def test_every_route_needs_a_session(two_users) -> None:
    anonymous = browser()
    for method, route in _api_routes():
        assert route.path.startswith("/api/"), f"{route.path} is outside the login gate"
        if route.path in auth.PUBLIC_PATHS:
            continue
        path = re.sub(r"\{\w+\}", "1", route.path)
        response = anonymous.request(method, path)
        assert error(response) == (401, "login_required"), f"{method} {route.path}"
    assert auth.PUBLIC_PATHS == {f"/api/{p}" for p in ("health", "auth/me", "auth/login", "auth/register", "auth/logout")}
    assert error(anonymous.get("/api/not-a-route")) == (401, "login_required")


def test_every_id_route_answers_as_if_a_foreign_id_did_not_exist(two_users, db: ScanDatabase, tmp_path: Path) -> None:
    alice, bob, comparison_id = two_users
    finding_id = db.get_scan("alice1", include_findings=True)["findings"][0]["id"]
    foreign = {"scan_id": "alice1", "comparison_id": comparison_id, "finding_id": str(finding_id)}
    unknown = {"scan_id": "zzzzzz", "comparison_id": "zzzzzz", "finding_id": str(finding_id)}
    tried = 0
    for method, route in _api_routes():
        names = re.findall(r"\{(\w+)\}", route.path)
        if not names:
            continue
        formats = ["html", "json", "pdf", "sbom"] if route.path.endswith("/report") else [None]
        if "comparison_id" in names and formats[0]:
            formats.remove("sbom")
        for fmt in formats:
            params = {"format": fmt} if fmt else {}
            theirs = bob.request(method, route.path.format(**foreign), params=params)
            nobody = bob.request(method, route.path.format(**unknown), params=params)
            assert theirs.status_code == nobody.status_code == 404, f"{method} {route.path}"
            assert theirs.text.replace(foreign[names[0]], "ID") == nobody.text.replace("zzzzzz", "ID")
            tried += 1
    assert tried >= 18
    # Nothing was cancelled, deleted or removed from disk, and the owner still sees everything.
    assert alice.get("/api/scans/alice1").json()["status"] == "completed"
    assert alice.get(f"/api/scans/alice1/findings/{finding_id}").status_code == 200
    assert alice.get(f"/api/comparisons/{comparison_id}").status_code == 200
    assert (tmp_path / "uploads" / "alice1").is_dir()


def test_a_foreign_running_scan_cannot_be_cancelled(two_users, db: ScanDatabase) -> None:
    _, bob, _ = two_users
    db.update_scan("alice1", status=ScanStatus.SCANNING)
    event = orchestrator.register_scan_cancel_token("alice1")
    try:
        assert bob.post("/api/scans/alice1/cancel").status_code == 404
        assert bob.delete("/api/scans/alice1").status_code == 404
        assert not event.is_set()
    finally:
        orchestrator.clear_scan_cancel_token("alice1")


def test_lists_and_statistics_cover_only_the_own_scans(two_users) -> None:
    alice, bob, _ = two_users
    for method, route in _api_routes():  # every list or total, including future ones
        if method == "GET" and "{" not in route.path:
            assert "alice" not in bob.get(route.path).text, route.path
    assert [s["id"] for s in bob.get("/api/scans").json()["scans"]] == ["bob1"]
    assert bob.get("/api/comparisons").json() == {"comparisons": []}
    mine, theirs = bob.get("/api/stats").json(), alice.get("/api/stats").json()
    assert [mine[k] for k in ("total_scans", "total_findings", "total_components", "total_comparisons")] == [1, 1, 1, 0]
    assert [theirs[k] for k in ("total_scans", "total_findings", "total_components", "total_comparisons")] == [2, 2, 2, 1]
    assert (mine["average_risk_score"], theirs["average_risk_score"]) == (20, 70)
    assert "owner_id" not in alice.get("/api/scans/alice1").text + alice.get("/api/scans").text


def test_both_scans_of_a_comparison_must_be_own(two_users) -> None:
    _, bob, _ = two_users
    for pair in (("bob1", "alice1"), ("alice1", "bob1"), ("alice1", "alice2")):
        body = dict(zip(("original_scan_id", "updated_scan_id"), pair))
        assert error(bob.post("/api/comparisons", json=body)) == (404, "not_found")


def test_uploads_belong_to_the_uploader_even_for_the_same_file(db: ScanDatabase, monkeypatch) -> None:
    monkeypatch.setattr(api_main, "run_scan_pipeline", lambda *a, **k: None)
    alice, bob = browser(), browser()
    firmware = b"\x27\x05\x19\x56" + bytes(range(256)) * 20
    ids = []
    for client, name in ((alice, "alice"), (bob, "bob")):
        post(client, "register", name)
        response = client.post("/api/scans", files={"file": ("fw.bin", firmware)})
        assert response.status_code == 202, response.text
        ids.append(response.json()["id"])
    assert ids[0] != ids[1] and all(re.fullmatch("[0-9a-f]{12}", i) for i in ids)
    for client, own in zip((alice, bob), ids):
        assert [s["id"] for s in client.get("/api/scans").json()["scans"]] == [own]


def test_deleting_an_account_removes_everything_of_it(two_users, db: ScanDatabase, tmp_path: Path) -> None:
    alice, bob, comparison_id = two_users
    (tmp_path / "extracts" / "alice1").mkdir(parents=True)
    old_id, session = user_of(alice)["id"], alice.cookies[auth.COOKIE]
    second = browser()
    post(second, "login")

    def delete(client: TestClient, password: str):
        return client.request("DELETE", "/api/auth/account", json={"password": password})

    assert error(delete(alice, OTHER)) == (401, "bad_credentials")
    assert error(delete(browser(), PASSWORD)) == (401, "login_required")
    assert alice.get("/api/scans/alice1").status_code == 200
    event = orchestrator.register_scan_cancel_token("alice1")
    done = delete(alice, PASSWORD)
    orchestrator.clear_scan_cancel_token("alice1")
    assert (done.status_code, done.json()) == (200, {"ok": True}) and event.is_set()
    assert auth.COOKIE not in alice.cookies
    assert second.get("/api/scans").status_code == 401
    assert TestClient(api_main.app, cookies={auth.COOKIE: session}).get("/api/scans").status_code == 401
    assert not (tmp_path / "uploads" / "alice1").exists() and not (tmp_path / "extracts" / "alice1").exists()
    with db._connect() as conn:
        dump = "\n".join(conn.iterdump())
    assert old_id not in dump and "alice1" not in dump and comparison_id not in dump

    again = browser()
    assert post(again, "register").json()["user"]["id"] != old_id  # the name is free
    assert again.get("/api/scans").json() == {"scans": []}
    assert again.get("/api/scans/alice1").status_code == 404
    assert [s["id"] for s in bob.get("/api/scans").json()["scans"]] == ["bob1"]
    assert db.create_scan("late", "x.bin", "0" * 64, 1, owner=old_id) is None  # an upload that was still running


def test_guessing_the_password_by_deleting_is_limited(db: ScanDatabase) -> None:
    client = browser()
    post(client, "register")
    codes = [client.request("DELETE", "/api/auth/account", json={"password": OTHER}).status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]


# --- Existing data and single-user mode -----------------------------------------------------------------


def test_old_database_goes_to_the_first_account(tmp_path: Path, monkeypatch) -> None:
    path = tmp_path / "old.db"
    database = ScanDatabase(path)
    _store_scan(database, "old1", None, 50)
    _store_scan(database, "old2", None, 60)
    database.save_comparison("cmp1", {"original_scan_id": "old1", "updated_scan_id": "old2"})
    with sqlite3.connect(path) as conn:  # back to the schema from before accounts
        for table in ("scans", "comparisons"):
            conn.execute(f"DROP INDEX idx_{table}_owner_id")
            conn.execute(f"ALTER TABLE {table} DROP COLUMN owner_id")
        for table in ("sessions", "users", "devices", "tickets", "attempts"):
            conn.execute(f"DROP TABLE {table}")
    for _ in range(3):
        migrated = ScanDatabase(path)
    monkeypatch.setattr(api_main, "db", migrated)
    first, second = browser(), browser()
    post(first, "register", "first")
    post(second, "register", "second")
    ScanDatabase(path)
    assert {s["id"] for s in first.get("/api/scans").json()["scans"]} == {"old1", "old2"}
    assert len(first.get("/api/scans/old1").json()["findings"]) == 1
    assert first.get("/api/comparisons/cmp1").status_code == 200
    assert second.get("/api/scans").json() == {"scans": []}
    assert second.get("/api/comparisons/cmp1").status_code == 404


def test_single_user_mode_works_without_login(db: ScanDatabase, monkeypatch) -> None:
    monkeypatch.setattr(auth, "REQUIRE_LOGIN", False)
    _store_scan(db, "one", None, 5)
    script = TestClient(api_main.app)
    assert script.get("/api/auth/me").json() == {"login_required": False, "accounts": False, "user": None}
    assert len(script.get("/api/scans").json()["scans"]) == 1
    assert error(script.delete("/api/scans/one", headers={"Origin": "http://evil.example"})) == (403, "csrf")
    assert script.delete("/api/scans/one").status_code == 200
    assert error(post(browser(), "register")) == (409, "login_disabled")


def test_api_key_stays_an_additional_gate(db: ScanDatabase, monkeypatch) -> None:
    monkeypatch.setattr(api_main, "API_KEY", "the-key")
    client = browser()
    assert error(post(client, "register")) == (401, "unauthorized")
    client.headers["X-API-Key"] = "the-key"
    assert post(client, "register").status_code == 201
    assert client.get("/api/scans").status_code == 200
    del client.headers["X-API-Key"]
    assert client.get("/api/scans").status_code == 401
    assert json.loads(client.get("/api/health").text)["status"] == "ok"
