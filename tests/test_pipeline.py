"""End-to-end orchestrator, fault-isolation, and FastAPI smoke tests."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from api import main as api_main
from api import orchestrator
from api.database import ScanDatabase
from engine.models import ScanStatus

MOCK_ROOTFS = Path(__file__).parent / "fixtures" / "mock_rootfs"


def _zip_mock_rootfs() -> bytes:
    """Create an in-memory .zip firmware archive containing tests/fixtures/mock_rootfs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for file_path in MOCK_ROOTFS.rglob("*"):
            if file_path.is_file():
                arcname = Path("rootfs") / file_path.relative_to(MOCK_ROOTFS)
                zf.write(file_path, arcname.as_posix())
    return buf.getvalue()


def test_orchestrator_end_to_end(tmp_path: Path) -> None:
    db = ScanDatabase(tmp_path / "test_scans.db")
    scan_id = "testscan001"
    db.create_scan(scan_id=scan_id, filename="mock_rootfs", sha256="0" * 64, file_size=1234)

    orchestrator.run_scan_pipeline(
        scan_id=scan_id,
        target_path=MOCK_ROOTFS,
        db=db,
        extract_base_dir=tmp_path / "extracts",
    )

    result = db.get_scan(scan_id, include_findings=True)
    assert result is not None
    assert result["status"] == ScanStatus.COMPLETED.value
    assert result["risk_score"] is not None and result["risk_score"] >= 50
    assert result["risk_rating"] in ("High", "Critical")
    assert len(result["findings"]) >= 8
    assert all(state == "done" for state in result["progress"].values())


def test_orchestrator_fault_isolation(tmp_path: Path, monkeypatch) -> None:
    """If one analyzer crashes, sibling analyzers and scoring must still complete."""
    db = ScanDatabase(tmp_path / "fault_test.db")
    scan_id = "fault001"
    db.create_scan(scan_id=scan_id, filename="mock_rootfs", sha256="1" * 64, file_size=100)

    def _boom(_extraction):
        raise RuntimeError("Simulated M3 crash")

    monkeypatch.setattr(orchestrator.backdoor, "scan", _boom)

    orchestrator.run_scan_pipeline(
        scan_id=scan_id,
        target_path=MOCK_ROOTFS,
        db=db,
        extract_base_dir=tmp_path / "extracts",
    )

    result = db.get_scan(scan_id, include_findings=True)
    assert result is not None
    assert result["status"] == ScanStatus.PARTIAL.value
    assert result["progress"]["backdoor_detector"] == "error"
    assert result["progress"]["vuln_scanner"] == "done"
    assert result["progress"]["secret_scanner"] == "done"
    assert any(f["type"] == "module_error" for f in result["findings"])
    assert any(f["module"] == "vuln_scanner" for f in result["findings"])


def test_fastapi_upload_poll_report_delete(tmp_path: Path, monkeypatch, sign_in) -> None:
    test_db = ScanDatabase(tmp_path / "api_test.db")
    monkeypatch.setattr(api_main, "db", test_db)
    monkeypatch.setattr(api_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(api_main, "EXTRACTS_DIR", tmp_path / "extracts")
    monkeypatch.setattr(orchestrator, "EXTRACTS_DIR", tmp_path / "extracts")

    client = sign_in(TestClient(api_main.app))

    # 1. Health check
    health_resp = client.get("/api/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    # 2. Upload zipped mock_rootfs firmware
    fw_bytes = _zip_mock_rootfs()
    upload_resp = client.post(
        "/api/scans",
        files={"file": ("iotgoat-mock.zip", fw_bytes, "application/zip")},
    )
    assert upload_resp.status_code == 202
    scan_id = upload_resp.json()["id"]

    # 3. Poll scan detail (TestClient executes BackgroundTasks synchronously)
    detail_resp = client.get(f"/api/scans/{scan_id}")
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert detail["status"] == "completed"
    assert detail["risk_score"] >= 50
    assert len(detail["findings"]) >= 8

    # 4. HTML report (primary) + JSON report
    html_resp = client.get(f"/api/scans/{scan_id}/report?format=html")
    assert html_resp.status_code == 200
    assert "Firmware Security Assessment Report" in html_resp.text
    assert "iotgoat-mock.zip" in html_resp.text

    json_resp = client.get(f"/api/scans/{scan_id}/report?format=json")
    assert json_resp.status_code == 200
    assert json_resp.json()["id"] == scan_id

    # 5. List & Delete
    list_resp = client.get("/api/scans")
    assert list_resp.status_code == 200
    assert any(s["id"] == scan_id for s in list_resp.json()["scans"])

    del_resp = client.delete(f"/api/scans/{scan_id}")
    assert del_resp.status_code == 200
    assert del_resp.json()["deleted"] is True
