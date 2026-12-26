"""M11 / Storage: Modular SQLite repository for scans, findings, metadata, SBOM, and validation.

Structured behind `BaseScanRepository` so PostgreSQL or another backend can be
integrated later without modifying the analysis engine or API handlers.

Accounts and sessions live in `AccountStore`, scans and comparisons in `ScanDatabase`. Both take
a connection factory and use plain SQLite SQL, so a hosted SQLite-compatible database can be used
later. The factory must return a connection that behaves like `sqlite3.Connection`: usable in a
`with` block that commits or rolls back, with rows readable by column name.

Ownership: every method that serves a user takes `owner`, the user id, and filters on it in SQL.
`owner=None` means no filter. Only the pipeline, the stateless online scanner and single-user
mode use that; `api.auth.current_owner` never returns None while login is required.
"""

from __future__ import annotations

import abc
import datetime
import json
import math
import sqlite3
import uuid
from pathlib import Path
from typing import Any, Callable, Optional

from engine.models import Finding, ModuleExecutionRecord, RiskSummary, ScanStatus


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


ConnectionFactory = Callable[[], sqlite3.Connection]


def _owned(owner: Optional[str], column: str = "owner_id") -> tuple[str, list[Any]]:
    """SQL condition and parameters that limit a query to one owner's rows."""
    return ("1 = 1", []) if owner is None else (f"{column} = ?", [owner])


Statement = tuple[str, tuple[Any, ...]]
BatchResult = list[tuple[list[Any], int]]


def sqlite_batch(connect: ConnectionFactory) -> Callable[..., BatchResult]:
    """Runs statements in one transaction and returns (rows, affected row count) for each."""

    def batch(*statements: Statement) -> BatchResult:
        with connect() as conn:
            results = []
            for sql, params in statements:
                cur = conn.execute(sql, params)
                results.append((cur.fetchall(), cur.rowcount))
            return results

    return batch


class StoreUnavailable(Exception):
    """The account database is not configured or does not answer. Carries no details on purpose."""


class AccountStore:
    """Users, sessions, login attempts and upload tickets.

    Passwords are held as scrypt hashes and every token as its SHA-256, never the originals.
    `batch` runs one atomic list of plain SQLite statements, none of which depends on a result
    inside the list, so the same SQL works over `sqlite_batch` and over `api.libsql` (HTTPS).
    `claim_tables` are the tables whose rows without an owner go to the first account.
    `limit_key` keys the hashes of client addresses in the attempts table.
    """

    SCHEMA = (
        """CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            created_at REAL NOT NULL,
            last_seen REAL NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)",
        """CREATE TABLE IF NOT EXISTS devices (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            created_at REAL NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS tickets (
            token_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            expires_at REAL NOT NULL
        )""",
        "CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, bucket TEXT NOT NULL, at REAL NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_attempts_bucket ON attempts(bucket, at)",
        """CREATE TABLE IF NOT EXISTS mfa (
            user_id TEXT PRIMARY KEY,
            secret TEXT NOT NULL,
            confirmed INTEGER NOT NULL DEFAULT 0,
            last_step INTEGER NOT NULL DEFAULT 0
        )""",
        """CREATE TABLE IF NOT EXISTS recovery_codes (
            code_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL
        )""",
    )

    USER_TABLES: tuple[tuple[str, str], ...] = (
        ("sessions", "user_id"),
        ("devices", "user_id"),
        ("tickets", "user_id"),
        ("mfa", "user_id"),
        ("recovery_codes", "user_id"),
    )

    def __init__(
        self,
        batch: Callable[..., BatchResult],
        claim_tables: tuple[str, ...] = (),
        limit_key: bytes = b"",
    ) -> None:
        self._batch = batch
        self._claim_tables = claim_tables
        self.limit_key = limit_key

    def ping(self) -> None:
        self._batch(("SELECT 1", ()))

    def init_schema(self) -> None:
        self._batch(*((sql, ()) for sql in self.SCHEMA))

    def create_user(self, username: str, password_hash: str) -> Optional[dict[str, str]]:
        """Create an account, or return None if the name is taken (decided by the UNIQUE constraint).

        Writes are serialised, so two simultaneous registrations cannot both count as the first.
        """
        user_id = uuid.uuid4().hex
        claim = (
            "UPDATE {} SET owner_id = ? WHERE owner_id IS NULL "
            "AND (SELECT COUNT(*) FROM users) = 1 AND EXISTS (SELECT 1 FROM users WHERE id = ?)"
        )
        results = self._batch(
            (
                "INSERT INTO users (id, username, password_hash, created_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT (username) DO NOTHING",
                (user_id, username, password_hash, _utc_now_iso()),
            ),
            *((claim.format(table), (user_id, user_id)) for table in self._claim_tables),
        )
        return {"id": user_id, "username": username} if results[0][1] == 1 else None

    def login_state(self, username: str, device_hash: str, device_since: float) -> tuple[Optional[dict[str, str]], bool]:
        """The account with its password hash (for verification only), and whether the device is known to it."""
        users, devices = self._batch(
            ("SELECT id, username, password_hash FROM users WHERE username = ?", (username,)),
            (
                "SELECT 1 FROM devices d JOIN users u ON u.id = d.user_id "
                "WHERE d.token_hash = ? AND u.username = ? AND d.created_at > ?",
                (device_hash, username, device_since),
            ),
        )
        user = dict(zip(("id", "username", "password_hash"), users[0][0])) if users[0] else None
        return user, bool(devices[0])

    def change_password(self, user_id: str, old_hash: str, new_hash: str, keep_token_hash: str) -> bool:
        """Replace the hash and end everything else that was signed in. False if it changed meanwhile."""
        changed = "EXISTS (SELECT 1 FROM users WHERE id = ? AND password_hash = ?)"
        results = self._batch(
            (
                "UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?",
                (new_hash, user_id, old_hash),
            ),
            (
                f"DELETE FROM sessions WHERE user_id = ? AND token_hash <> ? AND {changed}",
                (user_id, keep_token_hash, user_id, new_hash),
            ),
            *(
                (f"DELETE FROM {table} WHERE user_id = ? AND {changed}", (user_id, user_id, new_hash))
                for table in ("devices", "tickets")
            ),
        )
        return results[0][1] == 1

    def delete_user(self, user_id: str, password_hash: str) -> bool:
        """Delete the account and every row that belongs to it. False if the password changed meanwhile."""
        owned = [*self.USER_TABLES, *((table, "owner_id") for table in reversed(self._claim_tables))]
        checked = "EXISTS (SELECT 1 FROM users WHERE id = ? AND password_hash = ?)"
        results = self._batch(
            *(
                (f"DELETE FROM {table} WHERE {column} = ? AND {checked}", (user_id, user_id, password_hash))
                for table, column in owned
            ),
            ("DELETE FROM users WHERE id = ? AND password_hash = ?", (user_id, password_hash)),
        )
        return results[-1][1] == 1

    def create_session(
        self,
        user_id: str,
        password_hash: str,
        token_hash: str,
        now: float,
        previous_hash: str = "",
        device_hash: str = "",
    ) -> bool:
        """Replace the browser's session, but only if the password that was checked is still current."""
        results = self._batch(
            ("DELETE FROM sessions WHERE token_hash = ?", (previous_hash,)),
            (
                "INSERT INTO sessions (token_hash, user_id, created_at, last_seen) "
                "SELECT ?, id, ?, ? FROM users WHERE id = ? AND password_hash = ?",
                (token_hash, now, now, user_id, password_hash),
            ),
            (
                "INSERT INTO devices (token_hash, user_id, created_at) "
                "SELECT ?, user_id, ? FROM sessions WHERE token_hash = ? AND ? <> '' "
                "ON CONFLICT (token_hash) DO NOTHING",
                (device_hash, now, token_hash, device_hash),
            ),
        )
        return results[1][1] == 1

    def session_user(
        self, token_hash: str, now: float, idle_s: float, absolute_s: float, touch_s: float = 60
    ) -> Optional[dict[str, str]]:
        """The user of a live session. Its last use is recorded at most once per `touch_s`."""
        rows = self._batch(
            (
                "SELECT u.id, u.username, s.last_seen FROM sessions s JOIN users u ON u.id = s.user_id "
                "WHERE s.token_hash = ? AND s.last_seen > ? AND s.created_at > ?",
                (token_hash, now - idle_s, now - absolute_s),
            )
        )[0][0]
        if not rows:
            return None
        user_id, username, last_seen = rows[0]
        if now - last_seen > touch_s:
            self._batch(("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, token_hash)))
        return {"id": user_id, "username": username}

    def delete_session(self, token_hash: str) -> None:
        self._batch(("DELETE FROM sessions WHERE token_hash = ?", (token_hash,)))

    def delete_expired(self, now: float, idle_s: float, absolute_s: float, device_s: float) -> None:
        self._batch(
            ("DELETE FROM sessions WHERE last_seen <= ? OR created_at <= ?", (now - idle_s, now - absolute_s)),
            ("DELETE FROM devices WHERE created_at <= ?", (now - device_s,)),
            ("DELETE FROM tickets WHERE expires_at <= ?", (now,)),
        )

    def count_attempt(self, limits: list[tuple[str, int, float]], now: float) -> tuple[int, list[str]]:
        """Count one attempt in every (bucket, limit, window), or in none if one of them is full.

        Returns the seconds to wait (0 if allowed) and the ids to pass to `forget_attempts`.
        Counting and checking are one statement, so parallel attempts cannot pass together.
        """
        ids = [uuid.uuid4().hex for _ in limits]
        results = self._batch(
            ("DELETE FROM attempts WHERE at <= ?", (now - 3600,)),
            *(
                (
                    "INSERT INTO attempts (id, bucket, at) SELECT ?, ?, ? "
                    "WHERE (SELECT COUNT(*) FROM attempts WHERE bucket = ? AND at > ?) < ?",
                    (attempt, bucket, now, bucket, now - window, limit),
                )
                for attempt, (bucket, limit, window) in zip(ids, limits)
            ),
            *(
                ("SELECT MIN(at) FROM attempts WHERE bucket = ? AND at > ?", (bucket, now - window))
                for bucket, _, window in limits
            ),
        )[1:]
        waits = [
            max(1, math.ceil(window - (now - oldest[0][0][0])))
            for (_, _, window), inserted, oldest in zip(limits, results, results[len(limits) :])
            if inserted[1] != 1
        ]
        if not waits:
            return 0, ids
        self.forget_attempts(ids)
        return max(waits), []

    def forget_attempts(self, ids: list[str], bucket: str = "") -> None:
        marks = ", ".join("?" * len(ids)) or "''"
        self._batch((f"DELETE FROM attempts WHERE id IN ({marks}) OR bucket = ?", (*ids, bucket)))

    def create_ticket(self, token_hash: str, user_id: str, now: float, expires_at: float) -> None:
        self._batch(
            ("DELETE FROM tickets WHERE expires_at <= ?", (now,)),
            ("INSERT INTO tickets (token_hash, user_id, expires_at) VALUES (?, ?, ?)", (token_hash, user_id, expires_at)),
        )

    def mfa_state(self, user_id: str) -> tuple[Optional[str], bool, int]:
        """The secret (None if never set up), whether it is in use, and the recovery codes left."""
        rows, codes = self._batch(
            ("SELECT secret, confirmed FROM mfa WHERE user_id = ?", (user_id,)),
            ("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?", (user_id,)),
        )
        secret, confirmed = rows[0][0] if rows[0] else (None, 0)
        return secret, bool(confirmed), codes[0][0][0]

    def start_mfa(self, user_id: str, secret: str) -> bool:
        """Store a secret that is not in use yet. False if one is already in use."""
        return self._batch(
            (
                "INSERT INTO mfa (user_id, secret) VALUES (?, ?) "
                "ON CONFLICT (user_id) DO UPDATE SET secret = excluded.secret WHERE mfa.confirmed = 0",
                (user_id, secret),
            )
        )[0][1] == 1

    def confirm_mfa(self, user_id: str, secret: str, step: int, code_hashes: list[str], keep_token_hash: str) -> bool:
        """Turn it on, store the recovery codes and end every other session. False if it changed meanwhile."""
        values = " UNION ALL ".join("SELECT ? AS code_hash" for _ in code_hashes)
        on = "EXISTS (SELECT 1 FROM mfa WHERE user_id = ? AND secret = ? AND confirmed = 1)"
        results = self._batch(
            (
                "UPDATE mfa SET confirmed = 1, last_step = ? WHERE user_id = ? AND secret = ? AND confirmed = 0",
                (step, user_id, secret),
            ),
            (
                f"INSERT INTO recovery_codes (code_hash, user_id) SELECT code_hash, ? FROM ({values}) "
                f"WHERE {on} AND NOT EXISTS (SELECT 1 FROM recovery_codes WHERE user_id = ?)",
                (user_id, *code_hashes, user_id, secret, user_id),
            ),
            (f"DELETE FROM sessions WHERE user_id = ? AND token_hash <> ? AND {on}", (user_id, keep_token_hash, user_id, secret)),
        )
        return results[0][1] == 1

    def use_mfa_step(self, user_id: str, step: int) -> bool:
        """Accept a code's time step once. A replayed or older code returns False, also in parallel."""
        return self._batch(
            ("UPDATE mfa SET last_step = ? WHERE user_id = ? AND confirmed = 1 AND last_step < ?", (step, user_id, step))
        )[0][1] == 1

    def use_recovery_code(self, user_id: str, code_hash: str) -> bool:
        return self._batch(
            ("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?", (user_id, code_hash))
        )[0][1] == 1

    def stop_mfa(self, user_id: str) -> None:
        self._batch(
            ("DELETE FROM mfa WHERE user_id = ?", (user_id,)),
            ("DELETE FROM recovery_codes WHERE user_id = ?", (user_id,)),
        )

    def use_ticket(self, token_hash: str, now: float) -> Optional[str]:
        """The user id of a valid ticket, which is deleted in the same statement."""
        rows = self._batch(
            ("DELETE FROM tickets WHERE token_hash = ? AND expires_at > ? RETURNING user_id", (token_hash, now))
        )[0][0]
        return rows[0][0] if rows else None


class BaseScanRepository(abc.ABC):
    """Abstract storage contract to keep persistence database-agnostic."""

    @abc.abstractmethod
    def create_scan(
        self, scan_id: str, filename: str, sha256: str, file_size: int, owner: Optional[str] = None
    ) -> dict[str, Any]:
        ...

    @abc.abstractmethod
    def update_scan(self, scan_id: str, **fields: Any) -> None:
        ...

    @abc.abstractmethod
    def replace_findings(self, scan_id: str, findings: list[Finding]) -> None:
        ...

    @abc.abstractmethod
    def get_scan(
        self,
        scan_id: str,
        include_findings: bool = False,
        severity: Optional[str] = None,
        module: Optional[str] = None,
        owner: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        ...

    @abc.abstractmethod
    def list_scans(self, limit: int = 50, owner: Optional[str] = None) -> list[dict[str, Any]]:
        ...

    @abc.abstractmethod
    def delete_scan(self, scan_id: str, owner: Optional[str] = None) -> bool:
        ...


class ScanDatabase(BaseScanRepository):
    """Thread-safe SQLite repository with automatic forward-compatible schema migration."""

    def __init__(self, db_path: Path | str, connect: Optional[ConnectionFactory] = None) -> None:
        self.db_path = Path(db_path)
        self._connect = connect or self._connect_file
        if connect is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.accounts = AccountStore(sqlite_batch(self._connect), claim_tables=("scans", "comparisons"))
        self.init_schema()

    def _connect_file(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_size INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    progress_json TEXT NOT NULL DEFAULT '{}',
                    arch TEXT NOT NULL DEFAULT 'unknown',
                    file_count INTEGER NOT NULL DEFAULT 0,
                    extraction_tool TEXT NOT NULL DEFAULT 'none',
                    extraction_status TEXT NOT NULL DEFAULT 'queued',
                    firmware_format TEXT NOT NULL DEFAULT 'unknown',
                    entropy_avg REAL,
                    is_encrypted_or_packed INTEGER NOT NULL DEFAULT 0,
                    risk_score INTEGER,
                    risk_rating TEXT,
                    summary_json TEXT,
                    metadata_json TEXT,
                    components_json TEXT,
                    sbom_json TEXT,
                    binary_summary_json TEXT,
                    ml_triage_json TEXT,
                    duration_seconds REAL,
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    completed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    module TEXT NOT NULL,
                    type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    file TEXT NOT NULL,
                    evidence TEXT NOT NULL,
                    cve TEXT,
                    cvss REAL,
                    recommendation TEXT NOT NULL,
                    confidence REAL NOT NULL DEFAULT 0.8,
                    category TEXT,
                    classification TEXT,
                    needs_verification INTEGER NOT NULL DEFAULT 0,
                    cwe TEXT,
                    metadata_json TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS module_executions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL,
                    module TEXT NOT NULL,
                    status TEXT NOT NULL,
                    duration_ms REAL NOT NULL DEFAULT 0.0,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    error TEXT,
                    details_json TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS validation_runs (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    manifest_path TEXT,
                    summary_json TEXT NOT NULL,
                    results_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS comparisons (
                    id TEXT PRIMARY KEY,
                    original_scan_id TEXT NOT NULL,
                    updated_scan_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    comparable INTEGER NOT NULL DEFAULT 1,
                    risk_delta INTEGER,
                    risk_trend TEXT,
                    summary_json TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    FOREIGN KEY (original_scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                    FOREIGN KEY (updated_scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);
                CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at);
                CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
                CREATE INDEX IF NOT EXISTS idx_findings_module ON findings(module);
                CREATE INDEX IF NOT EXISTS idx_modexec_scan_id ON module_executions(scan_id);
                CREATE INDEX IF NOT EXISTS idx_comparisons_created_at ON comparisons(created_at);
                """
            )
            self._migrate_existing_columns(conn)
        self.accounts.init_schema()

    def _migrate_existing_columns(self, conn: sqlite3.Connection) -> None:
        """Add new columns transparently when opening an older SQLite database file."""
        scan_cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)").fetchall()}
        new_scan_cols = {
            "extraction_status": "TEXT NOT NULL DEFAULT 'queued'",
            "firmware_format": "TEXT NOT NULL DEFAULT 'unknown'",
            "metadata_json": "TEXT",
            "components_json": "TEXT",
            "sbom_json": "TEXT",
            "binary_summary_json": "TEXT",
            "ml_triage_json": "TEXT",
            "duration_seconds": "REAL",
        }
        for col, ddl in new_scan_cols.items():
            if col not in scan_cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col} {ddl}")

        finding_cols = {row["name"] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
        new_finding_cols = {
            "confidence": "REAL NOT NULL DEFAULT 0.8",
            "category": "TEXT",
            "classification": "TEXT",
            "needs_verification": "INTEGER NOT NULL DEFAULT 0",
            "cwe": "TEXT",
            "metadata_json": "TEXT",
        }
        for col, ddl in new_finding_cols.items():
            if col not in finding_cols:
                conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {ddl}")

        # Rows from before accounts existed keep NULL until the first account registers.
        for table in ("scans", "comparisons"):
            cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
            if "owner_id" not in cols:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN owner_id TEXT")
            conn.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_owner_id ON {table}(owner_id, created_at)")

    def create_scan(
        self,
        scan_id: str,
        filename: str,
        sha256: str,
        file_size: int,
        owner: Optional[str] = None,
    ) -> dict[str, Any]:
        initial_progress = {
            "extractor": "pending",
            "vuln_scanner": "pending",
            "yara_scanner": "pending",
            "secret_scanner": "pending",
            "binary_analyzer": "pending",
            "backdoor_detector": "pending",
            "ml_triage": "pending",
            "sbom_generator": "pending",
            "scoring": "pending",
        }
        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, filename, sha256, file_size, status, progress_json, created_at, owner_id)
                SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ? IS NULL OR EXISTS (SELECT 1 FROM users WHERE id = ?)
                """,
                (
                    scan_id,
                    filename,
                    sha256,
                    file_size,
                    ScanStatus.QUEUED.value,
                    json.dumps(initial_progress),
                    now,
                    owner,
                    owner,
                    owner,
                ),
            )
        return self.get_scan(scan_id)  # type: ignore[return-value]  # None if the owner was deleted meanwhile

    def update_scan(self, scan_id: str, **fields: Any) -> None:
        if not fields:
            return
        if "progress" in fields:
            fields["progress_json"] = json.dumps(fields.pop("progress"))
        if "summary" in fields:
            summary_obj = fields.pop("summary")
            if isinstance(summary_obj, RiskSummary):
                fields["summary_json"] = summary_obj.model_dump_json()
                fields["risk_score"] = summary_obj.score
                fields["risk_rating"] = summary_obj.rating
            elif isinstance(summary_obj, dict):
                fields["summary_json"] = json.dumps(summary_obj)
        for src_key, dst_col in (
            ("firmware_metadata", "metadata_json"),
            ("components", "components_json"),
            ("sbom", "sbom_json"),
            ("binary_summary", "binary_summary_json"),
            ("ml_triage", "ml_triage_json"),
        ):
            if src_key in fields:
                val = fields.pop(src_key)
                fields[dst_col] = json.dumps(val) if val is not None else None

        if "status" in fields and isinstance(fields["status"], ScanStatus):
            fields["status"] = fields["status"].value
        if "is_encrypted_or_packed" in fields:
            fields["is_encrypted_or_packed"] = int(bool(fields["is_encrypted_or_packed"]))
        if fields.get("status") in (
            ScanStatus.COMPLETED.value,
            ScanStatus.PARTIAL.value,
            ScanStatus.INCONCLUSIVE.value,
            ScanStatus.FAILED.value,
            ScanStatus.CANCELLED.value,
        ):
            fields.setdefault("completed_at", _utc_now_iso())

        allowed_cols = {
            "status",
            "progress_json",
            "arch",
            "file_count",
            "extraction_tool",
            "extraction_status",
            "firmware_format",
            "entropy_avg",
            "is_encrypted_or_packed",
            "risk_score",
            "risk_rating",
            "summary_json",
            "metadata_json",
            "components_json",
            "sbom_json",
            "binary_summary_json",
            "ml_triage_json",
            "duration_seconds",
            "error_message",
            "completed_at",
        }
        assignments = [f"{col} = ?" for col in fields if col in allowed_cols]
        values = [fields[col] for col in fields if col in allowed_cols]
        if not assignments:
            return
        values.append(scan_id)

        with self._connect() as conn:
            conn.execute(
                f"UPDATE scans SET {', '.join(assignments)} WHERE id = ?",
                values,
            )

    def fail_interrupted_scans(self) -> list[str]:
        """Close scans that were still running when the API stopped; nothing is working on them any more."""
        active = [s.value for s in (ScanStatus.QUEUED, ScanStatus.EXTRACTING, ScanStatus.SCANNING, ScanStatus.SCORING)]
        with self._connect() as conn:
            rows = conn.execute("SELECT id FROM scans WHERE status IN (?, ?, ?, ?)", active).fetchall()
        ids = [row["id"] for row in rows]
        for scan_id in ids:
            self.update_scan(
                scan_id,
                status=ScanStatus.FAILED,
                error_message="The scan was interrupted when the server stopped. Upload the firmware again.",
            )
        return ids

    def replace_findings(self, scan_id: str, findings: list[Finding]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            conn.executemany(
                """
                INSERT INTO findings
                    (scan_id, module, type, severity, title, file, evidence, cve, cvss, recommendation,
                     confidence, category, classification, needs_verification, cwe, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        str(f.module),
                        f.type,
                        str(f.severity),
                        f.title,
                        f.file,
                        f.evidence,
                        f.cve,
                        f.cvss,
                        f.recommendation,
                        float(f.confidence),
                        f.category,
                        f.classification,
                        int(bool(f.needs_verification)),
                        f.cwe,
                        json.dumps(f.metadata) if f.metadata else None,
                    )
                    for f in findings
                ],
            )

    def replace_module_executions(self, scan_id: str, records: list[ModuleExecutionRecord]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM module_executions WHERE scan_id = ?", (scan_id,))
            conn.executemany(
                """
                INSERT INTO module_executions
                    (scan_id, module, status, duration_ms, findings_count, error, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        r.module,
                        r.status,
                        float(r.duration_ms),
                        int(r.findings_count),
                        r.error,
                        json.dumps(r.details) if r.details else None,
                    )
                    for r in records
                ],
            )

    def get_module_executions(self, scan_id: str, owner: Optional[str] = None) -> list[dict[str, Any]]:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT module, status, duration_ms, findings_count, error, details_json "
                "FROM module_executions WHERE scan_id = ? "
                f"AND scan_id IN (SELECT id FROM scans WHERE {owned}) ORDER BY id ASC",
                (scan_id, *owner_params),
            ).fetchall()
        result = []
        for r in rows:
            item = dict(r)
            raw_details = item.pop("details_json", None)
            item["details"] = json.loads(raw_details) if raw_details else {}
            result.append(item)
        return result

    def _row_to_finding_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["needs_verification"] = bool(item.get("needs_verification", 0))
        raw_meta = item.pop("metadata_json", None)
        item["metadata"] = json.loads(raw_meta) if raw_meta else {}
        return item

    def _row_to_scan_dict(self, row: sqlite3.Row, include_blobs: bool = False) -> dict[str, Any]:
        data = dict(row)
        data.pop("owner_id", None)
        data["progress"] = json.loads(data.pop("progress_json") or "{}")
        summary_raw = data.pop("summary_json")
        risk_summary = json.loads(summary_raw) if summary_raw else None
        if isinstance(risk_summary, dict) and "assessment_status" not in risk_summary:
            # Backward-compatible migration for previously persisted scans
            st = data.get("status", "completed")
            risk_summary["assessment_status"] = (
                "failed" if st == "failed" else "inconclusive" if st == "inconclusive" else "partial" if st == "partial" else "complete"
            )
        data["risk_summary"] = risk_summary
        data["is_encrypted_or_packed"] = bool(data["is_encrypted_or_packed"])

        meta_raw = data.pop("metadata_json", None)
        comp_raw = data.pop("components_json", None)
        sbom_raw = data.pop("sbom_json", None)
        bin_raw = data.pop("binary_summary_json", None)
        ml_raw = data.pop("ml_triage_json", None)

        if include_blobs:
            data["firmware_metadata"] = json.loads(meta_raw) if meta_raw else None
            data["components"] = json.loads(comp_raw) if comp_raw else []
            data["sbom"] = json.loads(sbom_raw) if sbom_raw else None
            data["binary_analysis"] = json.loads(bin_raw) if bin_raw else None
            data["ml_triage"] = json.loads(ml_raw) if ml_raw else None
        return data

    def get_scan(
        self,
        scan_id: str,
        include_findings: bool = False,
        severity: Optional[str] = None,
        module: Optional[str] = None,
        owner: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            row = conn.execute(f"SELECT * FROM scans WHERE id = ? AND {owned}", (scan_id, *owner_params)).fetchone()
            if not row:
                return None
            scan = self._row_to_scan_dict(row, include_blobs=include_findings)
            if include_findings:
                query = (
                    "SELECT id, module, type, severity, title, file, evidence, cve, cvss, "
                    "recommendation, confidence, category, classification, needs_verification, "
                    "cwe, metadata_json FROM findings WHERE scan_id = ?"
                )
                params: list[Any] = [scan_id]
                if severity:
                    query += " AND severity = ?"
                    params.append(severity.lower())
                if module:
                    query += " AND module = ?"
                    params.append(module.lower())
                query += """
                    ORDER BY CASE severity
                        WHEN 'critical' THEN 0
                        WHEN 'high' THEN 1
                        WHEN 'medium' THEN 2
                        WHEN 'low' THEN 3
                        ELSE 4
                    END, COALESCE(cvss, 0) DESC
                """
                finding_rows = conn.execute(query, params).fetchall()
                scan["findings"] = [self._row_to_finding_dict(r) for r in finding_rows]
                scan["module_executions"] = self.get_module_executions(scan_id, owner=owner)
            return scan

    def get_finding(self, scan_id: str, finding_id: int, owner: Optional[str] = None) -> Optional[dict[str, Any]]:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, scan_id, module, type, severity, title, file, evidence, cve, cvss, "
                "recommendation, confidence, category, classification, needs_verification, cwe, metadata_json "
                "FROM findings WHERE scan_id = ? AND id = ? "
                f"AND scan_id IN (SELECT id FROM scans WHERE {owned})",
                (scan_id, finding_id, *owner_params),
            ).fetchone()
        return self._row_to_finding_dict(row) if row else None

    def get_sbom(self, scan_id: str, owner: Optional[str] = None) -> Optional[dict[str, Any]]:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT sbom_json FROM scans WHERE id = ? AND {owned}", (scan_id, *owner_params)
            ).fetchone()
        if not row or not row["sbom_json"]:
            return None
        return json.loads(row["sbom_json"])

    def list_scans(self, limit: int = 50, owner: Optional[str] = None) -> list[dict[str, Any]]:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM scans WHERE {owned} ORDER BY created_at DESC LIMIT ?",
                (*owner_params, limit),
            ).fetchall()
        return [self._row_to_scan_dict(row, include_blobs=False) for row in rows]

    def scan_ids(self, owner: str) -> list[str]:
        with self._connect() as conn:
            return [row["id"] for row in conn.execute("SELECT id FROM scans WHERE owner_id = ?", (owner,)).fetchall()]

    def delete_scan(self, scan_id: str, owner: Optional[str] = None) -> bool:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            cur = conn.execute(f"DELETE FROM scans WHERE id = ? AND {owned}", (scan_id, *owner_params))
            return cur.rowcount > 0

    def get_statistics(self, owner: Optional[str] = None) -> dict[str, Any]:
        """Compute aggregate detection statistics across the owner's stored scans."""
        owned, params = _owned(owner)
        in_scans = f"scan_id IN (SELECT id FROM scans WHERE {owned})"
        with self._connect() as conn:

            def rows(sql: str) -> list[sqlite3.Row]:
                return conn.execute(sql, params).fetchall()

            total_scans = rows(f"SELECT COUNT(*) FROM scans WHERE {owned}")[0][0]
            status_rows = rows(f"SELECT status, COUNT(*) AS cnt FROM scans WHERE {owned} GROUP BY status")
            sev_rows = rows(f"SELECT severity, COUNT(*) AS cnt FROM findings WHERE {in_scans} GROUP BY severity")
            mod_rows = rows(f"SELECT module, COUNT(*) AS cnt FROM findings WHERE {in_scans} GROUP BY module")
            avg_score = rows(f"SELECT AVG(risk_score) FROM scans WHERE risk_score IS NOT NULL AND {owned}")[0][0]
            total_findings = rows(f"SELECT COUNT(*) FROM findings WHERE {in_scans}")[0][0]
            comp_rows = rows(f"SELECT components_json FROM scans WHERE components_json IS NOT NULL AND {owned}")
            total_comparisons = rows(f"SELECT COUNT(*) FROM comparisons WHERE {owned}")[0][0]

        total_components = 0
        for row in comp_rows:
            try:
                parsed = json.loads(row["components_json"])
                if isinstance(parsed, list):
                    total_components += len(parsed)
            except Exception:
                continue

        return {
            "total_scans": total_scans,
            "scans_by_status": {r["status"]: r["cnt"] for r in status_rows},
            "total_findings": total_findings,
            "findings_by_severity": {r["severity"]: r["cnt"] for r in sev_rows},
            "findings_by_module": {r["module"]: r["cnt"] for r in mod_rows},
            "average_risk_score": round(float(avg_score), 2) if avg_score is not None else None,
            "total_components": total_components,
            "total_comparisons": total_comparisons,
        }

    def save_comparison(
        self, comparison_id: str, result: dict[str, Any], owner: Optional[str] = None
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        summary = {
            "original_filename": (result.get("original_scan") or {}).get("filename"),
            "updated_filename": (result.get("updated_scan") or {}).get("filename"),
            "original_score": (result.get("original_scan") or {}).get("risk_score"),
            "updated_score": (result.get("updated_scan") or {}).get("risk_score"),
            "risk_delta": result.get("risk_delta"),
            "risk_trend": result.get("risk_trend"),
            "comparable": bool(result.get("comparable", False)),
            "counts": result.get("counts") or {},
        }
        payload = {"id": comparison_id, "created_at": now, **result}
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO comparisons
                    (id, original_scan_id, updated_scan_id, created_at, comparable,
                     risk_delta, risk_trend, summary_json, result_json, owner_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    comparison_id,
                    result["original_scan_id"],
                    result["updated_scan_id"],
                    now,
                    int(bool(result.get("comparable", False))),
                    result.get("risk_delta"),
                    result.get("risk_trend"),
                    json.dumps(summary),
                    json.dumps(payload),
                    owner,
                ),
            )
        return payload

    def get_comparison(self, comparison_id: str, owner: Optional[str] = None) -> Optional[dict[str, Any]]:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT result_json FROM comparisons WHERE id = ? AND {owned}", (comparison_id, *owner_params)
            ).fetchone()
        if not row:
            return None
        return json.loads(row["result_json"])

    def list_comparisons(self, limit: int = 50, owner: Optional[str] = None) -> list[dict[str, Any]]:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT id, original_scan_id, updated_scan_id, created_at, comparable,
                       risk_delta, risk_trend, summary_json
                FROM comparisons
                WHERE {owned}
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (*owner_params, limit),
            ).fetchall()
        out = []
        for r in rows:
            summary = json.loads(r["summary_json"])
            out.append(
                {
                    "id": r["id"],
                    "original_scan_id": r["original_scan_id"],
                    "updated_scan_id": r["updated_scan_id"],
                    "created_at": r["created_at"],
                    "comparable": bool(r["comparable"]),
                    "risk_delta": r["risk_delta"],
                    "risk_trend": r["risk_trend"],
                    **summary,
                }
            )
        return out

    def delete_comparison(self, comparison_id: str, owner: Optional[str] = None) -> bool:
        owned, owner_params = _owned(owner)
        with self._connect() as conn:
            cur = conn.execute(f"DELETE FROM comparisons WHERE id = ? AND {owned}", (comparison_id, *owner_params))
            return cur.rowcount > 0

    def save_validation_run(
        self,
        run_id: str,
        manifest_path: Optional[str],
        summary: dict[str, Any],
        results: list[dict[str, Any]],
    ) -> dict[str, Any]:
        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO validation_runs (id, created_at, manifest_path, summary_json, results_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (run_id, now, manifest_path, json.dumps(summary), json.dumps(results)),
            )
        return {
            "id": run_id,
            "created_at": now,
            "manifest_path": manifest_path,
            "summary": summary,
            "results": results,
        }

    def list_validation_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, created_at, manifest_path, summary_json, results_json "
                "FROM validation_runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "id": r["id"],
                    "created_at": r["created_at"],
                    "manifest_path": r["manifest_path"],
                    "summary": json.loads(r["summary_json"]),
                    "results": json.loads(r["results_json"]),
                }
            )
        return out
