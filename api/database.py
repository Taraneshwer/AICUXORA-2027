"""M5: Lightweight SQLite storage for scan jobs and canonical findings."""

from __future__ import annotations

import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

from engine.models import Finding, RiskSummary, ScanStatus


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class ScanDatabase:
    """Thread-safe SQLite repository (opens a short-lived connection per operation)."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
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
                    entropy_avg REAL,
                    is_encrypted_or_packed INTEGER NOT NULL DEFAULT 0,
                    risk_score INTEGER,
                    risk_rating TEXT,
                    summary_json TEXT,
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
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
                """
            )

    def create_scan(
        self,
        scan_id: str,
        filename: str,
        sha256: str,
        file_size: int,
    ) -> dict[str, Any]:
        initial_progress = {
            "extractor": "pending",
            "vuln_scanner": "pending",
            "backdoor_detector": "pending",
            "secret_scanner": "pending",
            "scoring": "pending",
        }
        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (id, filename, sha256, file_size, status, progress_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    filename,
                    sha256,
                    file_size,
                    ScanStatus.QUEUED.value,
                    json.dumps(initial_progress),
                    now,
                ),
            )
        return self.get_scan(scan_id)  # type: ignore[return-value]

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
        if "status" in fields and isinstance(fields["status"], ScanStatus):
            fields["status"] = fields["status"].value
        if "is_encrypted_or_packed" in fields:
            fields["is_encrypted_or_packed"] = int(bool(fields["is_encrypted_or_packed"]))
        if fields.get("status") in (ScanStatus.COMPLETED.value, ScanStatus.FAILED.value):
            fields.setdefault("completed_at", _utc_now_iso())

        allowed_cols = {
            "status",
            "progress_json",
            "arch",
            "file_count",
            "extraction_tool",
            "entropy_avg",
            "is_encrypted_or_packed",
            "risk_score",
            "risk_rating",
            "summary_json",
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

    def replace_findings(self, scan_id: str, findings: list[Finding]) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            conn.executemany(
                """
                INSERT INTO findings
                    (scan_id, module, type, severity, title, file, evidence, cve, cvss, recommendation)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    )
                    for f in findings
                ],
            )

    def _row_to_scan_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["progress"] = json.loads(data.pop("progress_json") or "{}")
        summary_raw = data.pop("summary_json")
        data["risk_summary"] = json.loads(summary_raw) if summary_raw else None
        data["is_encrypted_or_packed"] = bool(data["is_encrypted_or_packed"])
        return data

    def get_scan(
        self,
        scan_id: str,
        include_findings: bool = False,
        severity: Optional[str] = None,
        module: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            scan = self._row_to_scan_dict(row)
            if include_findings:
                query = "SELECT module, type, severity, title, file, evidence, cve, cvss, recommendation FROM findings WHERE scan_id = ?"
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
                scan["findings"] = [dict(r) for r in finding_rows]
            return scan

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_scan_dict(row) for row in rows]

    def delete_scan(self, scan_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0
