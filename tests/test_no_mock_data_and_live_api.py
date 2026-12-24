"""Regression tests ensuring zero production mock/demo data and verifying live API & empty-DB contracts."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from api import main as api_main
from api.database import ScanDatabase
from engine.models import Finding, ModuleName, RiskSummary, ScanStatus, Severity

REPO_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = REPO_ROOT / "frontend"


def test_no_static_demo_or_mock_data_in_production_frontend() -> None:
    """Prevent regressions that re-introduce static demo datasets or DEMO_MODE into production builds."""
    assert not (FRONTEND_DIR / "public" / "demo").exists(), "frontend/public/demo must not exist"
    assert not (FRONTEND_DIR / "src" / "api" / "demo.js").exists(), "demo.js must not exist"
    assert not (FRONTEND_DIR / "src" / "api" / "hosted.js").exists(), "hosted.js must not exist"

    vercel_cfg = json.loads((FRONTEND_DIR / "vercel.json").read_text(encoding="utf-8"))
    assert "VITE_DEMO_MODE" not in vercel_cfg.get("buildCommand", "")

    forbidden_tokens = ("DEMO_MODE", "VITE_DEMO_MODE", "from \"./demo.js\"", "from './demo.js'", "Math.random(")
    for src_file in (FRONTEND_DIR / "src").rglob("*"):
        if src_file.is_file() and src_file.suffix in (".js", ".jsx", ".ts", ".tsx"):
            content = src_file.read_text(encoding="utf-8")
            for token in forbidden_tokens:
                assert token not in content, f"Forbidden token {token!r} found in {src_file}"


def test_empty_database_returns_honest_zero_stats_and_empty_lists(tmp_path: Path, monkeypatch) -> None:
    empty_db = ScanDatabase(tmp_path / "empty.db")
    monkeypatch.setattr(api_main, "db", empty_db)

    client = TestClient(api_main.app)

    stats = client.get("/api/stats")
    assert stats.status_code == 200
    sdata = stats.json()
    assert sdata["total_scans"] == 0
    assert sdata["total_findings"] == 0
    assert sdata["total_components"] == 0
    assert sdata["total_comparisons"] == 0
    assert sdata["average_risk_score"] is None
    assert sdata["scans_by_status"] == {}
    assert sdata["findings_by_severity"] == {}

    scans = client.get("/api/scans")
    assert scans.status_code == 200
    assert scans.json() == {"scans": []}

    comps = client.get("/api/comparisons")
    assert comps.status_code == 200
    assert comps.json() == {"comparisons": []}


def test_health_and_system_info_report_real_db_workers_and_resources(tmp_path: Path, monkeypatch) -> None:
    test_db = ScanDatabase(tmp_path / "health.db")
    monkeypatch.setattr(api_main, "db", test_db)

    client = TestClient(api_main.app)

    health = client.get("/api/health")
    assert health.status_code == 200
    hdata = health.json()
    assert hdata["status"] == "ok"
    assert hdata["database"]["connected"] is True
    assert hdata["database"]["engine"] == "sqlite"
    assert hdata["workers"]["active_scans"] == 0
    assert hdata["workers"]["max_workers"] >= 1
    assert hdata["checked_at"]

    info = client.get("/api/system/info")
    assert info.status_code == 200
    idata = info.json()
    assert idata["database"]["connected"] is True
    assert idata["workers"]["max_workers"] >= 1
    assert idata["resources"]["cpu_count"] >= 1
    assert idata["resources"]["disk_total_bytes"] > 0
    assert idata["resources"]["disk_free_bytes"] >= 0
    assert idata["checked_at"]


def test_sqlite_persistence_survives_restart_and_delete_cascades(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "persist.db"
    db1 = ScanDatabase(db_file)
    monkeypatch.setattr(api_main, "db", db1)

    done_prog = {
        "extractor": "done",
        "vuln_scanner": "done",
        "yara_scanner": "done",
        "secret_scanner": "done",
        "binary_analyzer": "done",
        "backdoor_detector": "done",
        "sbom_generator": "done",
        "scoring": "done",
    }
    for sid, fname, score in (("s1", "fw_v1.bin", 70), ("s2", "fw_v2.bin", 35)):
        db1.create_scan(sid, fname, sid.ljust(64, "0"), 2048)
        db1.update_scan(
            sid,
            status=ScanStatus.COMPLETED,
            progress=done_prog,
            extraction_status="extracted",
            arch="ARM",
            file_count=40,
            summary=RiskSummary(
                score=score,
                rating="High" if score >= 50 else "Medium",
                assessment_status="complete",
                total_findings=1,
                severity_counts={"critical": 0, "high": 1 if score >= 50 else 0, "medium": 0 if score >= 50 else 1, "low": 0, "info": 0},
            ),
            components=[{"name": "busybox", "version": "1.31.0" if sid == "s1" else "1.36.1", "type": "application"}],
        )
        db1.replace_findings(
            sid,
            [
                Finding(
                    module=ModuleName.VULN_SCANNER,
                    type="cve",
                    severity=Severity.HIGH if sid == "s1" else Severity.MEDIUM,
                    title=f"Finding for {sid}",
                    file="/bin/busybox",
                    evidence="evidence",
                    cve="CVE-2021-42380" if sid == "s1" else None,
                    metadata={"component": "busybox"},
                    recommendation="Upgrade",
                )
            ],
        )

    client = TestClient(api_main.app)
    comp = client.post("/api/comparisons", json={"original_scan_id": "s1", "updated_scan_id": "s2"})
    assert comp.status_code == 201
    comp_id = comp.json()["id"]

    # Simulate backend restart by opening a fresh ScanDatabase instance on the same file
    db2 = ScanDatabase(db_file)
    monkeypatch.setattr(api_main, "db", db2)

    assert len(client.get("/api/scans").json()["scans"]) == 2
    assert len(client.get("/api/comparisons").json()["comparisons"]) == 1
    assert client.get("/api/stats").json()["total_components"] == 2

    # Deleting scan s1 must remove s1 and cascade-delete the comparison referencing s1
    assert client.delete("/api/scans/s1").status_code == 200
    assert client.get("/api/scans/s1").status_code == 404
    assert client.get(f"/api/comparisons/{comp_id}").status_code == 404
    assert len(client.get("/api/scans").json()["scans"]) == 1
