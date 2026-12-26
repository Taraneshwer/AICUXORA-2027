"""Two-step sign-in, on the local database and on the online one."""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from api import auth, mfa
from tests.test_auth import PASSWORD, browser, db, error, post, user_of  # noqa: F401
from tests.test_hosted_accounts import browser as online_browser, store, turso  # noqa: F401

NOW = 1_800_000_000.0


@pytest.fixture
def clock(monkeypatch):
    """A clock the test can move; only the account code sees it."""
    state = {"now": NOW}

    class Time:
        time = staticmethod(lambda: state["now"])

    monkeypatch.setattr(auth, "time", Time)
    return state


def code(secret: str, clock) -> str:
    return mfa.code_at(secret, int(clock["now"] // 30))


def turn_on(client, clock) -> tuple[str, list[str]]:
    started = client.post("/api/auth/mfa/setup", json={"password": PASSWORD})
    assert started.status_code == 200, started.text
    secret = started.json()["secret"]
    done = client.post("/api/auth/mfa/enable", json={"code": code(secret, clock)})
    assert done.status_code == 200, done.text
    clock["now"] += 30
    return secret, done.json()["recovery_codes"]


def login(client, given: str = "", password: str = PASSWORD, name: str = "alice"):
    return client.post("/api/auth/login", json={"username": name, "password": password, "code": given})


def test_codes_match_the_standard() -> None:
    """RFC 6238, appendix B, SHA-1, last six digits."""
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    for at, expected in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (20000000000, "353130")):
        assert mfa.code_at(secret, at // 30) == expected
        assert mfa.matching_step(secret, expected, at) == at // 30
    for wrong in ("", "28708", "2870822", "abcdef", "\u0662\u0668\u0667\u0660\u0668\u0662"):
        assert mfa.matching_step(secret, wrong, 59) is None


def test_life_cycle(db, clock) -> None:
    client, other = browser(), browser()
    post(client, "register")
    login(other)
    assert client.get("/api/auth/mfa").json() == {"enabled": False, "recovery_codes_left": 0}
    assert error(client.post("/api/auth/mfa/setup", json={"password": "wrong password"})) == (403, "bad_credentials")
    # Setting up alone changes nothing.
    client.post("/api/auth/mfa/setup", json={"password": PASSWORD})
    assert login(browser()).status_code == 200
    secret, recovery = turn_on(client, clock)
    assert len(set(recovery)) == 10
    assert user_of(client) and user_of(other) is None  # other sessions end
    assert client.get("/api/auth/mfa").json() == {"enabled": True, "recovery_codes_left": 10}

    assert error(login(browser())) == (401, "mfa_required")
    assert error(login(browser(), password="wrong password", given=code(secret, clock))) == (401, "bad_credentials")
    assert error(login(browser(), "000000")) == (401, "bad_code")
    assert login(browser(), code(secret, clock)).status_code == 200

    clock["now"] += 30
    assert error(client.post("/api/auth/mfa/setup", json={"password": PASSWORD, "code": code(secret, clock)})) == (409, "mfa_enabled")
    clock["now"] += 30
    assert error(client.post("/api/auth/mfa/disable", json={"password": PASSWORD})) == (403, "mfa_required")
    assert client.post("/api/auth/mfa/disable", json={"password": PASSWORD, "code": code(secret, clock)}).status_code == 200
    assert login(browser()).status_code == 200


def test_a_code_works_once_also_in_parallel(db, clock) -> None:
    client = browser()
    post(client, "register")
    secret, _ = turn_on(client, clock)
    now = code(secret, clock)
    with ThreadPoolExecutor(4) as pool:
        answers = [r.status_code for r in pool.map(lambda _: login(browser(), now), range(4))]
    assert answers.count(200) == 1
    clock["now"] += 30
    assert error(login(browser(), now)) == (401, "bad_code")  # still inside the allowed drift, but used


def test_a_recovery_code_works_once_and_only_for_its_account(db, clock) -> None:
    alice, bob = browser(), browser()
    post(alice, "register")
    post(bob, "register", "bob")
    _, recovery = turn_on(alice, clock)
    turn_on(bob, clock)
    assert error(login(browser(), recovery[0], name="bob")) == (401, "bad_code")
    assert login(browser(), recovery[0].upper().replace("-", " ")).status_code == 200
    assert error(login(browser(), recovery[0])) == (401, "bad_code")
    assert alice.get("/api/auth/mfa").json()["recovery_codes_left"] == 9


def test_guessing_codes_is_limited_from_any_address(db, clock) -> None:
    client = browser()
    post(client, "register")
    secret, _ = turn_on(client, clock)
    answers = [login(browser(f"10.1.0.{i}"), f"{i:06d}").status_code for i in range(8)]
    assert answers[:5] == [401] * 5 and set(answers[5:]) == {429}
    assert login(browser("10.2.0.1"), code(secret, clock)).status_code == 429
    clock["now"] += 301
    assert login(browser("10.2.0.1"), code(secret, clock)).status_code == 200


def test_password_change_and_deletion_need_the_code(db, clock) -> None:
    client = browser()
    post(client, "register")
    secret, recovery = turn_on(client, clock)
    change = {"current": PASSWORD, "new": "another good phrase"}
    assert error(client.post("/api/auth/password", json=change)) == (403, "mfa_required")
    assert client.post("/api/auth/password", json={**change, "code": code(secret, clock)}).status_code == 200
    body = {"password": change["new"]}
    assert error(client.request("DELETE", "/api/auth/account", json=body)) == (403, "mfa_required")
    assert client.request("DELETE", "/api/auth/account", json={**body, "code": recovery[0]}).status_code == 200
    assert post(browser(), "register").status_code == 201  # nothing of the old account is left
    assert login(browser()).status_code == 200


def test_nothing_secret_is_logged_and_recovery_codes_are_hashed(db, clock, caplog) -> None:
    caplog.set_level("DEBUG")
    client = browser()
    user_id = post(client, "register").json()["user"]["id"]
    secret, recovery = turn_on(client, clock)
    stored = str(db.accounts._batch(("SELECT code_hash FROM recovery_codes WHERE user_id = ?", (user_id,))))
    assert secret not in caplog.text
    for one in recovery:
        assert one not in caplog.text and one not in stored and one.replace("-", "") not in stored


def test_online_accounts(store, clock) -> None:  # noqa: F811
    """The same rules over the online database, with SQLite and over HTTP."""
    client = online_browser("alice")
    secret, recovery = turn_on(client, clock)
    assert error(login(online_browser())) == (401, "mfa_required")
    now = code(secret, clock)
    assert login(online_browser(), now).status_code == 200
    assert error(login(online_browser(), now)) == (401, "bad_code")
    assert login(online_browser(), recovery[3]).status_code == 200
