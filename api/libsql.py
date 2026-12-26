"""A small client for a hosted libSQL (Turso) database over its HTTP protocol.

`LibsqlClient.batch` has the same meaning as `api.database.sqlite_batch`: one atomic list of
statements in, (rows, affected row count) for each out. Values always travel as parameters.
The address and the token of the database never appear in a log or an error.
Protocol: POST /v2/pipeline (https://github.com/tursodatabase/libsql/blob/main/docs/HTTP_V2_SPEC.md).
"""

from __future__ import annotations

import base64
import logging
import os
import time
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx

from api.database import BatchResult, Statement, StoreUnavailable

logger = logging.getLogger("aicuxora.libsql")
for _name in ("httpx", "httpcore"):  # they log request addresses
    logging.getLogger(_name).setLevel(logging.WARNING)

DOWN_S = 10  # after a failure, answer at once for this long instead of waiting for time-outs


def _encode(value: Any) -> dict[str, Any]:
    if value is None:
        return {"type": "null"}
    if isinstance(value, int):  # also bool
        return {"type": "integer", "value": str(int(value))}
    if isinstance(value, float):
        return {"type": "float", "value": value}
    if isinstance(value, str):
        return {"type": "text", "value": value}
    if isinstance(value, bytes):
        return {"type": "blob", "base64": base64.b64encode(value).decode()}
    raise TypeError(f"unsupported SQL value: {type(value).__name__}")


def _decode(value: dict[str, Any]) -> Any:
    kind = value["type"]
    if kind == "null":
        return None
    if kind == "integer":
        return int(value["value"])
    if kind == "blob":
        text = value["base64"]
        return base64.b64decode(text + "=" * (-len(text) % 4))  # the server may leave the padding out
    return value["value"]


class LibsqlClient:
    def __init__(self, base_url: str, token: str, timeout: float = 8.0) -> None:
        self._http = httpx.Client(
            base_url=base_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=httpx.Timeout(timeout, connect=4.0),
            trust_env=False,
        )
        self._down_until = 0.0

    def batch(self, *statements: Statement) -> BatchResult:
        if time.monotonic() < self._down_until:
            raise StoreUnavailable
        # Only a pure read is repeated: a write may have been applied although its answer was lost.
        reads_only = all(sql.lstrip().upper().startswith("SELECT") for sql, _ in statements)
        for attempt in range(2 if reads_only else 1):
            try:
                return self._send(statements)
            except httpx.HTTPError as exc:
                failure = type(exc).__name__
            except (httpx.InvalidURL, ValueError, KeyError, TypeError, IndexError) as exc:
                # One bad statement or answer. The database is up, so other users are not cut off.
                logger.warning("The account database refused a request (%s)", type(exc).__name__)
                raise StoreUnavailable from None
        self._down_until = time.monotonic() + DOWN_S
        logger.warning("The account database did not answer (%s)", failure)
        raise StoreUnavailable from None

    def _send(self, statements: tuple[Statement, ...]) -> BatchResult:
        steps: list[dict[str, Any]] = [{"stmt": {"sql": "BEGIN IMMEDIATE", "want_rows": False}}]
        for sql, params in statements:
            steps.append({"stmt": {"sql": sql, "args": [_encode(p) for p in params], "want_rows": True}})
        steps.append({"stmt": {"sql": "COMMIT", "want_rows": False}})
        for i, step in enumerate(steps[1:]):
            step["condition"] = {"type": "ok", "step": i}
        commit = len(steps) - 1
        steps.append(
            {
                "stmt": {"sql": "ROLLBACK", "want_rows": False},
                "condition": {"type": "not", "cond": {"type": "ok", "step": commit}},
            }
        )
        answer = self._http.post(
            "/v2/pipeline", json={"requests": [{"type": "batch", "batch": {"steps": steps}}, {"type": "close"}]}
        )
        if answer.status_code >= 500:
            raise httpx.TransportError("server error")
        if answer.status_code != 200:
            raise ValueError("unexpected status")
        first = answer.json()["results"][0]
        if first["type"] != "ok":
            raise ValueError("refused")
        result = first["response"]["result"]
        if any(result["step_errors"][: commit + 1]) or result["step_results"][commit] is None:
            raise ValueError("a statement failed")
        return [
            ([tuple(_decode(v) for v in row) for row in r["rows"]], int(r["affected_row_count"]))
            for r in result["step_results"][1:commit]
        ]


def client_from_environment() -> Optional[tuple[LibsqlClient, str]]:
    """The client and its token, or None if no hosted database is configured (correctly)."""
    url, token = os.getenv("TURSO_DATABASE_URL", "").strip(), os.getenv("TURSO_AUTH_TOKEN", "").strip()
    if not url or not token:
        return None
    parts = urlsplit(url)
    if parts.scheme not in ("libsql", "https") or not parts.hostname:
        logger.warning("TURSO_DATABASE_URL is not a libsql:// or https:// address; accounts are off")
        return None
    return LibsqlClient(f"https://{parts.netloc}", token), token
