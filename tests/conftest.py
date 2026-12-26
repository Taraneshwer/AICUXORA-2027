"""Shared test setup."""

from __future__ import annotations

import sys

import pytest


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """Every test starts with empty rate-limit counts; the limits themselves stay on."""
    for name in ("api.main", "api.hosted"):
        if name in sys.modules:
            sys.modules[name].rate_limiter.reset()
    yield


@pytest.fixture
def sign_in():
    """Registers a user through the API and leaves the client signed in, as the dashboard does.

    The first user of a test database also owns the scans that the test stored directly.
    """

    def _sign_in(client, username: str = "tester"):
        main = sys.modules["api.main"]
        assert main.db.db_path != main.DB_PATH, "use a temporary database, not the real one"
        client.headers["X-FirmScope"] = "1"
        response = client.post("/api/auth/register", json={"username": username, "password": "a good test phrase"})
        assert response.status_code == 201, response.text
        main.rate_limiter.reset()
        return client

    return _sign_in


@pytest.fixture
def signed_in(tmp_path, monkeypatch, sign_in):
    """A signed-in client of the local API with its own empty database."""
    from fastapi.testclient import TestClient

    from api import main
    from api.database import ScanDatabase

    monkeypatch.setattr(main, "db", ScanDatabase(tmp_path / "accounts.db"))
    return sign_in(TestClient(main.app))
