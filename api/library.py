"""Accounts of the online scanner: the saved results of each user, and the routes that read them.

Only finished results are stored, as compressed JSON. The firmware and archive passwords never are.
Every statement on a saved item names its user, so another user's id is the same as an unknown one.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import threading
from typing import Annotated, Any, Callable, Optional

from fastapi import APIRouter, Depends, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response

from api.auth import ApiError, AuthSettings, signed_in_user
from api.database import AccountStore, BatchResult
from api.libsql import client_from_environment
from api.report_gen import render_comparison_html_report, render_html_report

User = Annotated[str, Depends(signed_in_user)]
MAX_ITEMS = 50  # per user
MAX_ITEM_BYTES = 2 * 1024 * 1024  # compressed; the largest demo scan needs well under 100 KB
MAX_ANSWER_BYTES = 4 * 1024 * 1024  # compressed; the host refuses answers over 4.5 MB
ITEM_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
# The same fields that the dashboard leaves out of a summary (summarize in frontend/src/api/hosted.js).
DETAIL_ONLY = (
    "firmware_metadata", "components", "sbom", "binary_analysis", "ml_triage", "findings", "module_executions",
)
# Inline styles and the print button, window.print(), are all that a report needs.
PRINT_HANDLER = "'sha256-MguIPR6qNR8D3B+eAlK+bIRTZe8t3wkOY4B/56Me9FU='"
REPORT_CSP = (
    f"default-src 'none'; script-src 'unsafe-hashes' {PRINT_HANDLER}; style-src 'unsafe-inline'; img-src data:; "
    "font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class LibraryStore(AccountStore):
    """Accounts plus saved results. The tables are created at the first use."""

    USER_TABLES = (*AccountStore.USER_TABLES, ("library", "user_id"))
    SCHEMA = (
        *AccountStore.SCHEMA,
        """CREATE TABLE IF NOT EXISTS library (
            user_id TEXT NOT NULL,
            id TEXT NOT NULL,
            kind TEXT NOT NULL,
            created_at TEXT NOT NULL,
            original_scan_id TEXT,
            updated_scan_id TEXT,
            summary_json TEXT NOT NULL,
            detail_gz BLOB NOT NULL,
            PRIMARY KEY (user_id, id)
        )""",
    )

    def __init__(self, batch: Callable[..., BatchResult], limit_key: bytes = b"") -> None:
        self._ready = False
        self._setup = threading.Lock()

        def prepared(*statements: Any) -> BatchResult:
            if not self._ready:
                with self._setup:
                    if not self._ready:
                        batch(*((sql, ()) for sql in self.SCHEMA))
                        self._ready = True
            return batch(*statements)

        super().__init__(prepared, limit_key=limit_key)

    def has_room(self, user_id: str) -> bool:
        return self._batch(("SELECT COUNT(*) FROM library WHERE user_id = ?", (user_id,)))[0][0][0][0] < MAX_ITEMS

    def save(self, user_id: str, kind: str, detail: dict[str, Any], summary: dict[str, Any]) -> bool:
        """Store a finished result. False if it is too large or the user has no room left or is gone."""
        packed = gzip.compress(json.dumps(detail).encode(), 9)
        text = json.dumps({**summary, "mine": True})
        if len(packed) > MAX_ITEM_BYTES or len(text) > 64 * 1024:
            return False
        parents = [detail.get(k) for k in ("original_scan_id", "updated_scan_id")]  # None for a scan
        # These ids of a comparison come from the browser.
        if not all(p is None or (isinstance(p, str) and ITEM_ID.fullmatch(p)) for p in parents):
            return False
        saved = self._batch(
            (
                "INSERT INTO library "
                "(user_id, id, kind, created_at, original_scan_id, updated_scan_id, summary_json, detail_gz) "
                "SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM library WHERE user_id = ?) < ? "
                "AND EXISTS (SELECT 1 FROM users WHERE id = ?)",  # the account may be gone by now
                (
                    user_id, detail["id"], kind, detail["created_at"], *parents, text, packed,
                    user_id, MAX_ITEMS, user_id,
                ),
            )
        )
        return saved[0][1] == 1

    def summaries(self, user_id: str) -> dict[str, list[dict[str, Any]]]:
        rows = self._batch(
            ("SELECT kind, summary_json FROM library WHERE user_id = ? ORDER BY created_at DESC, id", (user_id,))
        )[0][0]
        return {f"{kind}s": [json.loads(text) for k, text in rows if k == kind] for kind in ("scan", "comparison")}

    def item(self, user_id: str, item_id: str) -> Optional[tuple[str, dict[str, Any]]]:
        rows = self._batch(
            ("SELECT kind, detail_gz FROM library WHERE user_id = ? AND id = ?", (user_id, item_id))
        )[0][0]
        return (rows[0][0], json.loads(gzip.decompress(rows[0][1]))) if rows else None

    def delete_item(self, user_id: str, item_id: str) -> bool:
        """A scan takes its comparisons with it."""
        results = self._batch(
            (
                "DELETE FROM library WHERE user_id = ? AND (original_scan_id = ? OR updated_scan_id = ?) "
                "AND EXISTS (SELECT 1 FROM library WHERE user_id = ? AND id = ? AND kind = 'scan')",
                (user_id, item_id, item_id, user_id, item_id),
            ),
            ("DELETE FROM library WHERE user_id = ? AND id = ?", (user_id, item_id)),
        )
        return results[1][1] == 1


def summarize(scan: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in scan.items() if k not in DETAIL_ONLY}


def store_from_environment() -> Optional[LibraryStore]:
    configured = client_from_environment()
    if configured is None:
        return None
    client, token = configured
    # Keyed with the database token, so the stored hashes of client addresses cannot be looked up.
    return LibraryStore(client.batch, limit_key=hashlib.sha256(b"firmscope limits " + token.encode()).digest())


def _packed(body: str | bytes, media_type: str, **headers: str) -> Response:
    """Always compressed, to stay below the answer size limit of the host."""
    packed = gzip.compress(body.encode() if isinstance(body, str) else body, 6)
    if len(packed) > MAX_ANSWER_BYTES:
        raise ApiError(413, "too_large", "This result is too large to open online.")
    names = {k.replace("_", "-"): v for k, v in headers.items()}
    return Response(packed, media_type=media_type, headers={"Content-Encoding": "gzip", **names})


def library_router(settings: AuthSettings) -> APIRouter:
    router = APIRouter(prefix="/api/library", tags=["library"])

    async def load(user_id: str, item_id: str) -> tuple[str, dict[str, Any]]:
        found = await run_in_threadpool(settings.store().item, user_id, item_id)
        if found is None:
            raise ApiError(404, "not_found", "Item not found.")
        return found

    def attachment(name: str) -> dict[str, str]:
        return {"Content_Disposition": f'attachment; filename="{name}"'}

    @router.get("")
    async def list_items(user_id: User) -> Response:
        items = await run_in_threadpool(settings.store().summaries, user_id)
        return await run_in_threadpool(_packed, json.dumps(items), "application/json")

    @router.get("/{item_id}")
    async def get_item(item_id: str, user_id: User) -> Response:
        kind, detail = await load(user_id, item_id)
        return await run_in_threadpool(_packed, json.dumps({"kind": kind, "detail": detail}), "application/json")

    @router.get("/{item_id}/report")
    async def get_report(
        item_id: str, user_id: User, format: str = Query(default="html", pattern="^(html|json)$")
    ) -> Response:
        kind, detail = await load(user_id, item_id)
        if format == "json":
            name = attachment(f"{'report' if kind == 'scan' else 'comparison'}-{detail['id']}.json")
            return await run_in_threadpool(_packed, json.dumps(detail, indent=2), "application/json", **name)
        render = render_html_report if kind == "scan" else render_comparison_html_report
        html = await run_in_threadpool(render, detail)
        return await run_in_threadpool(_packed, html, "text/html", Content_Security_Policy=REPORT_CSP)

    @router.get("/{item_id}/sbom")
    async def get_sbom(item_id: str, user_id: User) -> Response:
        _, detail = await load(user_id, item_id)
        if not detail.get("sbom"):
            raise ApiError(404, "not_found", "Item not found.")
        name = attachment(f"sbom-{detail['id']}.cdx.json")
        return await run_in_threadpool(_packed, json.dumps(detail["sbom"], indent=2), "application/json", **name)

    @router.delete("/{item_id}")
    async def delete_item(item_id: str, user_id: User) -> dict[str, bool]:
        if not await run_in_threadpool(settings.store().delete_item, user_id, item_id):
            raise ApiError(404, "not_found", "Item not found.")
        return {"deleted": True}

    return router
