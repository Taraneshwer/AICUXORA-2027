"""Integration tests for extended REST API endpoints, SBOM export, and M13 validation suite."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from api import main as api_main
from api import orchestrator
from api.database import ScanDatabase
from engine.validation.runner import run_validation_suite

MOCK_ROOTFS = Path(__file__).parent / "fixtures" / "mock_rootfs"


def _zip_mock_rootfs() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in MOCK_ROOTFS.rglob("*"):
            if file_path.is_file():
                arcname = Path("rootfs") / file_path.relative_to(MOCK_ROOTFS)
                zf.write(file_path, arcname.as_posix())
    return buf.getvalue()


def test_extended_api_endpoints_and_sbom_export(tmp_path: Path, monkeypatch, sign_in) -> None:
    test_db = ScanDatabase(tmp_path / "full_api.db")
    monkeypatch.setattr(api_main, "db", test_db)
    monkeypatch.setattr(api_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(api_main, "EXTRACTS_DIR", tmp_path / "extracts")
    monkeypatch.setattr(orchestrator, "EXTRACTS_DIR", tmp_path / "extracts")

    client = sign_in(TestClient(api_main.app))

    # System info & stats
    sys_resp = client.get("/api/system/info")
    assert sys_resp.status_code == 200
    sys_data = sys_resp.json()
    assert sys_data["application"] == "AICUXORA 2027"
    assert sys_data["cve_database"]["valid"] is True
    assert sys_data["yara"]["valid_groups"] == 10

    # Upload firmware
    upload = client.post(
        "/api/scans",
        files={"file": ("../weird name/iotgoat.zip", _zip_mock_rootfs(), "application/zip")},
    )
    assert upload.status_code == 202
    scan_id = upload.json()["id"]
    assert upload.json()["filename"] == "iotgoat.zip"

    # Progress endpoint
    prog = client.get(f"/api/scans/{scan_id}/progress")
    assert prog.status_code == 200
    assert prog.json()["status"] == "completed"
    assert prog.json()["extraction_status"] == "extracted"

    # Metadata endpoint
    meta = client.get(f"/api/scans/{scan_id}/metadata")
    assert meta.status_code == 200
    assert len(meta.json()["components"]) >= 4

    # Modules execution status & timing endpoint
    mods = client.get(f"/api/scans/{scan_id}/modules")
    assert mods.status_code == 200
    mod_names = {m["module"] for m in mods.json()["modules"]}
    assert {"extractor", "vuln_scanner", "yara_scanner", "secret_scanner", "binary_analyzer", "backdoor_detector", "scoring"} <= mod_names

    # SBOM download endpoint & report?format=sbom
    sbom_resp = client.get(f"/api/scans/{scan_id}/sbom")
    assert sbom_resp.status_code == 200
    assert sbom_resp.json()["bomFormat"] == "CycloneDX"
    assert len(sbom_resp.json()["components"]) >= 4

    sbom_rep = client.get(f"/api/scans/{scan_id}/report?format=sbom")
    assert sbom_rep.status_code == 200
    assert sbom_rep.json()["specVersion"] == "1.5"

    # Findings list & individual finding detail
    f_list = client.get(f"/api/scans/{scan_id}/findings")
    assert f_list.status_code == 200
    findings = f_list.json()["findings"]
    assert len(findings) >= 8
    first_id = findings[0]["id"]
    f_detail = client.get(f"/api/scans/{scan_id}/findings/{first_id}")
    assert f_detail.status_code == 200
    assert f_detail.json()["id"] == first_id

    # Redaction check across HTML & JSON reports
    html_rep = client.get(f"/api/scans/{scan_id}/report?format=html")
    assert html_rep.status_code == 200
    assert "AICUXORA 2027" in html_rep.text
    assert "Software Component Inventory" in html_rep.text
    assert "sK9vL2pQ8xR4mN7bW3zF6jH1cT5yD0gA9eU2wP8q" not in html_rep.text

    # Cancel already-completed scan returns cancelled=False cleanly
    cancel_resp = client.post(f"/api/scans/{scan_id}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["cancelled"] is False

    # Aggregate stats
    stats = client.get("/api/stats")
    assert stats.status_code == 200
    assert stats.json()["total_scans"] == 1
    assert stats.json()["total_findings"] >= 8

    # Temp extraction directory should have been cleaned up safely after scan
    assert not (tmp_path / "extracts" / scan_id).exists()


def test_api_key_guard_when_configured(tmp_path: Path, monkeypatch, sign_in) -> None:
    test_db = ScanDatabase(tmp_path / "auth.db")
    monkeypatch.setattr(api_main, "db", test_db)
    client = sign_in(TestClient(api_main.app))
    monkeypatch.setattr(api_main, "API_KEY", "test-secret-api-key")

    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/api/scans", headers={"X-API-Key": "test-secret-api-key"}).status_code == 200


def test_ground_truth_validation_runner_and_persistence(tmp_path: Path, monkeypatch, sign_in) -> None:
    import shutil

    test_db = ScanDatabase(tmp_path / "val.db")
    monkeypatch.setattr(api_main, "db", test_db)

    # Isolate base_dir so downloaded third-party binaries in git-ignored samples/ do not make unit tests non-deterministic
    isolated_root = tmp_path / "repo"
    shutil.copytree(MOCK_ROOTFS, isolated_root / "tests" / "fixtures" / "mock_rootfs")

    run = run_validation_suite(base_dir=isolated_root, db=test_db)
    summary = run["summary"]
    assert summary["samples_executed"] >= 1
    assert summary["true_positives"] >= 8
    assert summary["false_positives"] == 0
    assert summary["false_negatives"] == 0
    assert summary["precision"] == 1.0
    assert summary["recall"] == 1.0
    assert summary["f1_score"] == 1.0
    assert summary["extraction_success_rate"] == 1.0

    client = sign_in(TestClient(api_main.app))
    resp = client.get("/api/validation/runs")
    assert resp.status_code == 200
    assert len(resp.json()["runs"]) == 1
    assert resp.json()["runs"][0]["summary"]["f1_score"] == 1.0
