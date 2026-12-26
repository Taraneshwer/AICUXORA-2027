"""Tests for FirmScope Comparative Firmware Analysis Engine, API, Persistence, and Shellback Detection."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import main as api_main
from api.database import ScanDatabase
from engine import compare, extractor, yara_scanner
from engine.models import Finding, ModuleName, RiskSummary, ScanStatus, Severity
from tests.test_unit_modules import _make_minimal_elf


def _make_scan_dict(
    scan_id: str,
    filename: str = "fw.bin",
    status: str = "completed",
    extraction_status: str = "extracted",
    arch: str = "ARM",
    file_count: int = 100,
    score: int | None = 60,
    rating: str = "High",
    assessment_status: str = "complete",
    findings: list[dict] | None = None,
    components: list[dict] | None = None,
    module_executions: list[dict] | None = None,
    severity_counts: dict | None = None,
) -> dict:
    f_list = findings or []
    sev_counts = severity_counts or {
        "critical": sum(1 for f in f_list if f.get("severity") == "critical"),
        "high": sum(1 for f in f_list if f.get("severity") == "high"),
        "medium": sum(1 for f in f_list if f.get("severity") == "medium"),
        "low": sum(1 for f in f_list if f.get("severity") == "low"),
        "info": sum(1 for f in f_list if f.get("severity") == "info"),
    }
    return {
        "id": scan_id,
        "filename": filename,
        "sha256": scan_id.ljust(64, "a")[:64],
        "status": status,
        "extraction_status": extraction_status,
        "arch": arch,
        "file_count": file_count,
        "duration_seconds": 12.5,
        "risk_score": score,
        "risk_rating": rating,
        "risk_summary": {
            "score": score,
            "rating": rating,
            "assessment_status": assessment_status,
            "severity_counts": sev_counts,
            "total_findings": len(f_list),
        },
        "findings": f_list,
        "components": components or [],
        "module_executions": module_executions
        or [
            {"module": "vuln_scanner", "status": "done"},
            {"module": "yara_scanner", "status": "done"},
            {"module": "secret_scanner", "status": "done"},
            {"module": "binary_analyzer", "status": "done"},
            {"module": "backdoor_detector", "status": "done"},
        ],
        "progress": {},
        "created_at": "2026-12-24T00:00:00Z",
    }


def test_comparison_classifies_resolved_new_remaining_and_component_changes() -> None:
    orig = _make_scan_dict(
        "orig01",
        filename="router_v1.bin",
        score=82,
        rating="Critical",
        findings=[
            {
                "module": "vuln_scanner",
                "type": "cve",
                "category": "cve",
                "severity": "critical",
                "title": "Old Dropbear RCE",
                "file": "/usr/sbin/dropbear",
                "evidence": "Dropbear 2016.73",
                "cve": "CVE-2016-7406",
                "confidence": 0.9,
                "metadata": {"component": "dropbear"},
            },
            {
                "module": "backdoor_detector",
                "type": "empty_password",
                "category": "account_security",
                "severity": "critical",
                "title": "Account 'root' has an empty password in /etc/shadow",
                "file": "/etc/shadow",
                "evidence": "root:: (orig)",
                "confidence": 0.98,
            },
        ],
        components=[
            {"name": "dropbear", "version": "2016.73", "type": "application"},
            {"name": "busybox", "version": "1.30.1", "type": "application"},
        ],
    )
    upd = _make_scan_dict(
        "upd02",
        filename="router_v2.bin",
        score=54,
        rating="High",
        findings=[
            {
                "module": "backdoor_detector",
                "type": "empty_password",
                "category": "account_security",
                "severity": "critical",
                "title": "Account 'root' has an empty password in /etc/shadow",
                "file": "/etc/shadow",
                "evidence": "root:: (updated)",
                "confidence": 0.98,
            },
            {
                "module": "secret_scanner",
                "type": "private_key",
                "category": "private_key",
                "severity": "critical",
                "title": "Embedded PEM private key",
                "file": "/etc/ssl/new.key",
                "evidence": "-----BEGIN RSA PRIVATE KEY----- (redacted)",
                "confidence": 0.96,
            },
        ],
        components=[
            {"name": "dropbear", "version": "2022.83", "type": "application"},
            {"name": "busybox", "version": "1.30.1", "type": "application"},
            {"name": "openssl", "version": "3.0.12", "type": "library"},
        ],
    )

    res = compare.compare_scans(orig, upd)
    assert res["comparable"] is True
    assert res["risk_delta"] == -28
    assert res["risk_trend"] == "improved"
    assert res["counts"]["resolved"] == 1
    assert res["counts"]["new"] == 1
    assert res["counts"]["remaining"] == 1
    assert res["counts"]["unconfirmed"] == 0

    assert res["findings"]["resolved"][0]["cve"] == "CVE-2016-7406"
    assert res["findings"]["new"][0]["file"] == "/etc/ssl/new.key"
    rem = res["findings"]["remaining"][0]
    assert rem["original_evidence"] == "root:: (orig)"
    assert rem["updated_evidence"] == "root:: (updated)"

    assert len(res["component_changes"]["changed"]) == 1
    assert res["component_changes"]["changed"][0]["name"] == "dropbear"
    assert len(res["component_changes"]["added"]) == 1
    assert res["component_changes"]["unchanged_count"] == 1


def test_comparison_handles_duplicate_findings_and_path_normalization() -> None:
    orig = _make_scan_dict(
        "dup01",
        findings=[
            {
                "module": "vuln_scanner",
                "type": "cve",
                "severity": "high",
                "title": "OpenSSL Heartbleed A",
                "file": "/usr/lib/libssl.so.1.0.1",
                "evidence": "OpenSSL 1.0.1f",
                "cve": "CVE-2014-0160",
                "confidence": 0.7,
                "metadata": {"component": "openssl"},
            },
            {
                "module": "vuln_scanner",
                "type": "cve",
                "severity": "high",
                "title": "OpenSSL Heartbleed B (dup)",
                "file": "/usr/lib/libssl.so.1.0.1",
                "evidence": "OpenSSL 1.0.1f exact",
                "cve": "CVE-2014-0160",
                "confidence": 0.95,
                "metadata": {"component": "openssl"},
            },
        ],
    )
    upd = _make_scan_dict(
        "dup02",
        findings=[
            {
                "module": "vuln_scanner",
                "type": "cve",
                "severity": "high",
                "title": "Different Title Same CVE",
                "file": "/usr/lib/libssl.so.1.0.2",
                "evidence": "OpenSSL 1.0.1f",
                "cve": "CVE-2014-0160",
                "confidence": 0.9,
                "metadata": {"component": "openssl"},
            }
        ],
    )
    res = compare.compare_scans(orig, upd)
    assert res["counts"]["original_duplicates_collapsed"] == 1
    assert res["counts"]["remaining"] == 1
    assert res["counts"]["resolved"] == 0
    assert res["counts"]["new"] == 0


def test_incomplete_updated_scan_marks_absent_findings_unconfirmed_never_resolved() -> None:
    orig = _make_scan_dict(
        "inc01",
        score=80,
        findings=[
            {
                "module": "backdoor_detector",
                "type": "insecure_service",
                "severity": "critical",
                "title": "Telnet enabled",
                "file": "/etc/init.d/telnet",
                "evidence": "telnetd -l /bin/sh",
            }
        ],
    )
    # Updated scan is partial with 0 findings — MUST NOT classify Telnet as RESOLVED!
    upd_partial = _make_scan_dict(
        "inc02",
        status="partial",
        extraction_status="partial",
        assessment_status="partial",
        score=10,
        rating="Low",
        findings=[],
    )

    res = compare.compare_scans(orig, upd_partial)
    assert res["comparable"] is False
    assert res["counts"]["resolved"] == 0
    assert res["counts"]["unconfirmed"] == 1
    assert res["risk_delta"] is None
    assert res["risk_trend"] == "inconclusive"
    assert res["compatibility_warnings"]

    # Also test module failure in updated scan: secret_scanner errored -> absent secret is UNCONFIRMED
    orig_sec = _make_scan_dict(
        "mod01",
        findings=[
            {
                "module": "secret_scanner",
                "type": "private_key",
                "severity": "critical",
                "title": "Key",
                "file": "/etc/device.key",
                "evidence": "redacted",
            }
        ],
    )
    upd_mod_err = _make_scan_dict(
        "mod02",
        findings=[],
        module_executions=[
            {"module": "vuln_scanner", "status": "done"},
            {"module": "secret_scanner", "status": "error"},
        ],
    )
    res2 = compare.compare_scans(orig_sec, upd_mod_err)
    assert res2["counts"]["resolved"] == 0
    assert res2["counts"]["unconfirmed"] == 1


@pytest.mark.parametrize(
    ("updated_components", "expected"),
    [
        # Component still present, version unreadable -> cannot confirm the fix
        ([{"name": "dropbear", "version": None, "type": "application"}], "unconfirmed"),
        # Component present with a newer readable version -> resolved
        ([{"name": "dropbear", "version": "2022.83", "type": "application"}], "resolved"),
        # Component removed -> resolved
        ([{"name": "busybox", "version": None, "type": "application"}], "resolved"),
    ],
    ids=["unreadable_version", "updated_version", "removed_component"],
)
def test_absent_cve_classification_depends_on_component_version(
    updated_components: list[dict], expected: str
) -> None:
    orig = _make_scan_dict(
        "ver01",
        findings=[
            {
                "module": "vuln_scanner",
                "type": "cve",
                "severity": "critical",
                "title": "Old Dropbear RCE",
                "file": "/usr/sbin/dropbear",
                "evidence": "Dropbear 2016.73",
                "cve": "CVE-2016-7406",
                "metadata": {"component": "dropbear"},
            }
        ],
        components=[{"name": "dropbear", "version": "2016.73", "type": "application"}],
    )
    upd = _make_scan_dict("ver02", findings=[], components=updated_components)

    res = compare.compare_scans(orig, upd)
    other = "resolved" if expected == "unconfirmed" else "unconfirmed"
    assert res["counts"][expected] == 1
    assert res["counts"][other] == 0


def test_failed_and_self_comparison_rejected() -> None:
    good = _make_scan_dict("ok01")
    failed = _make_scan_dict("bad01", status="failed", extraction_status="failed", score=None, rating="Failed", assessment_status="failed")

    with pytest.raises(ValueError, match="failed"):
        compare.compare_scans(good, failed)
    with pytest.raises(ValueError, match="failed"):
        compare.compare_scans(failed, good)
    with pytest.raises(ValueError, match="itself"):
        compare.compare_scans(good, good)


def test_release_decision_precedence_rules() -> None:
    # Critical overrides low numeric score
    assert compare.compute_release_decision(
        _make_scan_dict("d1", score=20, severity_counts={"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0})
    )["decision"] == "HOLD RELEASE"
    # Score >= 75 -> HOLD RELEASE
    assert compare.compute_release_decision(
        _make_scan_dict("d2", score=75, severity_counts={"critical": 0, "high": 2, "medium": 0, "low": 0, "info": 0})
    )["decision"] == "HOLD RELEASE"
    # High or Medium or score 25-74 -> RELEASE WITH FIXES
    assert compare.compute_release_decision(
        _make_scan_dict("d3", score=15, severity_counts={"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0})
    )["decision"] == "RELEASE WITH FIXES"
    assert compare.compute_release_decision(
        _make_scan_dict("d4", score=30, severity_counts={"critical": 0, "high": 0, "medium": 0, "low": 3, "info": 0})
    )["decision"] == "RELEASE WITH FIXES"
    # Low only & < 25 -> READY TO RELEASE
    assert compare.compute_release_decision(
        _make_scan_dict("d5", score=8, severity_counts={"critical": 0, "high": 0, "medium": 0, "low": 2, "info": 1})
    )["decision"] == "READY TO RELEASE"
    # Partial / failed / inconclusive -> CANNOT DECIDE
    assert compare.compute_release_decision(
        _make_scan_dict("d6", status="partial", assessment_status="partial", score=10)
    )["decision"] == "CANNOT DECIDE"


def test_comparison_api_persistence_and_report_export(tmp_path: Path, monkeypatch, sign_in) -> None:
    db = ScanDatabase(tmp_path / "comp.db")
    monkeypatch.setattr(api_main, "db", db)

    done_progress = {
        "extractor": "done",
        "vuln_scanner": "done",
        "yara_scanner": "done",
        "secret_scanner": "done",
        "binary_analyzer": "done",
        "backdoor_detector": "done",
        "sbom_generator": "done",
        "scoring": "done",
    }

    # Seed two completed scans and one failed scan
    db.create_scan("scanA", "cam_v1.bin", "a" * 64, 1024)
    db.update_scan(
        "scanA",
        status=ScanStatus.COMPLETED,
        progress=done_progress,
        extraction_status="extracted",
        arch="ARM",
        file_count=50,
        summary=RiskSummary(
            score=78,
            rating="Critical",
            assessment_status="complete",
            total_findings=2,
            severity_counts={"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
        ),
        components=[{"name": "busybox", "version": "1.28.0", "type": "application"}],
    )
    db.replace_findings(
        "scanA",
        [
            Finding(
                module=ModuleName.VULN_SCANNER,
                type="cve",
                severity=Severity.HIGH,
                title="BusyBox CVE-2018-20679",
                file="/bin/busybox",
                evidence="BusyBox v1.28.0",
                cve="CVE-2018-20679",
                metadata={"component": "busybox"},
                recommendation="Upgrade BusyBox",
            ),
            Finding(
                module=ModuleName.BACKDOOR_DETECTOR,
                type="insecure_service",
                severity=Severity.CRITICAL,
                title="Telnet enabled",
                file="/etc/init.d/telnet",
                evidence="telnetd",
                recommendation="Disable telnet",
            ),
        ],
    )

    db.create_scan("scanB", "cam_v2.bin", "b" * 64, 1024)
    db.update_scan(
        "scanB",
        status=ScanStatus.COMPLETED,
        progress=done_progress,
        extraction_status="extracted",
        arch="ARM",
        file_count=52,
        summary=RiskSummary(
            score=40,
            rating="Medium",
            assessment_status="complete",
            total_findings=1,
            severity_counts={"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
        ),
        components=[{"name": "busybox", "version": "1.36.1", "type": "application"}],
    )
    db.replace_findings(
        "scanB",
        [
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="missing_binary_hardening",
                severity=Severity.MEDIUM,
                title="Missing PIE",
                file="/usr/sbin/httpd",
                evidence="PIE disabled",
                recommendation="Enable -fPIE",
            )
        ],
    )

    db.create_scan("scanFail", "corrupt.bin", "c" * 64, 128)
    db.update_scan("scanFail", status=ScanStatus.FAILED, extraction_status="failed", error_message="Encrypted")

    client = sign_in(TestClient(api_main.app))

    # Failed scan rejected with HTTP 400
    bad = client.post("/api/comparisons", json={"original_scan_id": "scanA", "updated_scan_id": "scanFail"})
    assert bad.status_code == 400

    # Valid comparison persisted with HTTP 201
    created = client.post("/api/comparisons", json={"original_scan_id": "scanA", "updated_scan_id": "scanB"})
    assert created.status_code == 201
    body = created.json()
    comp_id = body["id"]
    assert body["counts"]["resolved"] == 2
    assert body["counts"]["new"] == 1
    assert body["risk_delta"] == -38

    # List & Get
    listed = client.get("/api/comparisons")
    assert listed.status_code == 200
    assert len(listed.json()["comparisons"]) == 1

    fetched = client.get(f"/api/comparisons/{comp_id}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == comp_id

    # HTML & JSON comparison reports
    html_r = client.get(f"/api/comparisons/{comp_id}/report?format=html")
    assert html_r.status_code == 200
    assert "FirmScope" in html_r.text
    assert "cam_v1.bin" in html_r.text

    json_r = client.get(f"/api/comparisons/{comp_id}/report?format=json")
    assert json_r.status_code == 200
    assert json_r.json()["id"] == comp_id

    # Delete
    deleted = client.delete(f"/api/comparisons/{comp_id}")
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True
    assert client.get(f"/api/comparisons/{comp_id}").status_code == 404


def test_behavioral_shellback_backdoor_yara_detection_without_local_daemon_fp(tmp_path: Path) -> None:
    """Section 8 regression: YARA-BD-003 flags compact TCP bind-shell ELF as HIGH suspicious_indicator, not local hotplugd."""
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "usr" / "bin").mkdir(parents=True)
    (rootfs / "usr" / "sbin").mkdir(parents=True)
    (rootfs / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")

    # Compact bind-shell ELF matching shellback behavioral profile
    shellback_elf = (
        _make_minimal_elf(40, elf_class=1, little_endian=True)
        + b"\x00socket\x00htons\x00bind\x00listen\x00accept\x00dup2\x00execve\x00/bin/busybox\x00"
    )
    (rootfs / "usr" / "bin" / "shellback").write_bytes(shellback_elf)

    # Local UNIX/netlink daemon (like D-Link hotplugd) lacking network port/IP calls (htons/inet_*)
    local_daemon_elf = (
        _make_minimal_elf(40, elf_class=1, little_endian=True)
        + b"\x00socket\x00bind\x00connect\x00dup2\x00execve\x00/bin/sh\x00"
    )
    (rootfs / "usr" / "sbin" / "hotplugd").write_bytes(local_daemon_elf)

    ext = extractor.extract(str(rootfs), str(tmp_path / "ext"))
    hits = yara_scanner.scan(ext, enabled_groups=["01_backdoors"])
    bd3 = [h for h in hits if h.metadata.get("rule_id") == "YARA-BD-003"]
    assert len(bd3) == 1
    assert bd3[0].file == "/usr/bin/shellback"
    assert str(bd3[0].severity) == "high"
    assert bd3[0].needs_verification is True
    assert bd3[0].classification == "suspicious_indicator"
