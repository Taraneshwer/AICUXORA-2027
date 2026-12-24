"""M11 / Storage: Modular SQLite repository for scans, findings, metadata, SBOM, and validation.

Structured behind `BaseScanRepository` so PostgreSQL or another backend can be
integrated later without modifying the analysis engine or API handlers.
"""

from __future__ import annotations

import abc
import datetime
import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

from engine.models import Finding, ModuleExecutionRecord, RiskSummary, ScanStatus


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class BaseScanRepository(abc.ABC):
    """Abstract storage contract to keep persistence database-agnostic."""

    @abc.abstractmethod
    def create_scan(self, scan_id: str, filename: str, sha256: str, file_size: int) -> dict[str, Any]:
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
    ) -> Optional[dict[str, Any]]:
        ...

    @abc.abstractmethod
    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        ...

    @abc.abstractmethod
    def delete_scan(self, scan_id: str) -> bool:
        ...


class ScanDatabase(BaseScanRepository):
    """Thread-safe SQLite repository with automatic forward-compatible schema migration."""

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

    def get_module_executions(self, scan_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT module, status, duration_ms, findings_count, error, details_json "
                "FROM module_executions WHERE scan_id = ? ORDER BY id ASC",
                (scan_id,),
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
    ) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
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
                scan["module_executions"] = self.get_module_executions(scan_id)
            return scan

    def get_finding(self, scan_id: str, finding_id: int) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, scan_id, module, type, severity, title, file, evidence, cve, cvss, "
                "recommendation, confidence, category, classification, needs_verification, cwe, metadata_json "
                "FROM findings WHERE scan_id = ? AND id = ?",
                (scan_id, finding_id),
            ).fetchone()
        return self._row_to_finding_dict(row) if row else None

    def get_sbom(self, scan_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT sbom_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not row or not row["sbom_json"]:
            return None
        return json.loads(row["sbom_json"])

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [self._row_to_scan_dict(row, include_blobs=False) for row in rows]

    def delete_scan(self, scan_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return cur.rowcount > 0

    def check_connectivity(self) -> bool:
        """Verify live SQLite database connectivity."""
        try:
            with self._connect() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    def count_active_scans(self) -> int:
        """Return the number of scans currently queued or running."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM scans WHERE status IN ('queued', 'extracting', 'scanning', 'scoring')"
            ).fetchone()
        return int(row[0]) if row else 0

    def get_statistics(self) -> dict[str, Any]:
        """Compute aggregate detection statistics across stored scans."""
        with self._connect() as conn:
            total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            status_rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM scans GROUP BY status").fetchall()
            sev_rows = conn.execute("SELECT severity, COUNT(*) AS cnt FROM findings GROUP BY severity").fetchall()
            mod_rows = conn.execute("SELECT module, COUNT(*) AS cnt FROM findings GROUP BY module").fetchall()
            avg_score = conn.execute("SELECT AVG(risk_score) FROM scans WHERE risk_score IS NOT NULL").fetchone()[0]
            total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            comp_rows = conn.execute("SELECT components_json FROM scans WHERE components_json IS NOT NULL").fetchall()
            total_comparisons = conn.execute("SELECT COUNT(*) FROM comparisons").fetchone()[0]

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

    def save_comparison(self, comparison_id: str, result: dict[str, Any]) -> dict[str, Any]:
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
                     risk_delta, risk_trend, summary_json, result_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                ),
            )
        return payload

    def get_comparison(self, comparison_id: str) -> Optional[dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT result_json FROM comparisons WHERE id = ?", (comparison_id,)).fetchone()
        if not row:
            return None
        return json.loads(row["result_json"])

    def list_comparisons(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, original_scan_id, updated_scan_id, created_at, comparable,
                       risk_delta, risk_trend, summary_json
                FROM comparisons
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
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

    def delete_comparison(self, comparison_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM comparisons WHERE id = ?", (comparison_id,))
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
