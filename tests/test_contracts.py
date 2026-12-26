"""Day-1 contract validation tests.

Ensures every module (M1-M4) adheres to the canonical Finding schema and fixed
function signatures defined in engine/models.py and CONTRIBUTING.md.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from engine import backdoor, extractor, scoring, secrets, vuln_scanner
from engine.models import ExtractionResult, Finding, ModuleName, RiskSummary, Severity

MOCK_ROOTFS = Path(__file__).parent / "fixtures" / "mock_rootfs"
VALID_SEVERITIES = {s.value for s in Severity}
VALID_MODULES = {m.value for m in ModuleName}


def _assert_valid_findings(findings: list[Finding], expected_module: str) -> None:
    assert isinstance(findings, list), "Analyzer must return a list"
    for item in findings:
        assert isinstance(item, Finding), f"Expected Finding, got {type(item)}"
        payload = item.model_dump()
        assert payload["module"] == expected_module
        assert payload["module"] in VALID_MODULES
        assert payload["severity"] in VALID_SEVERITIES
        assert isinstance(payload["type"], str) and payload["type"]
        assert isinstance(payload["title"], str) and payload["title"]
        assert isinstance(payload["file"], str) and payload["file"]
        assert isinstance(payload["evidence"], str) and len(payload["evidence"]) <= 300
        assert payload["cve"] is None or isinstance(payload["cve"], str)
        assert payload["cvss"] is None or (0.0 <= payload["cvss"] <= 10.0)
        assert isinstance(payload["recommendation"], str) and payload["recommendation"]


def test_fixed_module_signatures() -> None:
    assert "firmware_path" in inspect.signature(extractor.extract).parameters
    assert "output_dir" in inspect.signature(extractor.extract).parameters
    assert "extraction" in inspect.signature(vuln_scanner.scan).parameters
    assert "extraction" in inspect.signature(backdoor.scan).parameters
    assert "extraction" in inspect.signature(secrets.scan).parameters
    assert "findings" in inspect.signature(scoring.calculate_risk).parameters


def test_finding_schema_truncation() -> None:
    long_evidence = "A" * 500
    finding = Finding(
        module=ModuleName.BACKDOOR_DETECTOR,
        type="test_type",
        severity=Severity.HIGH,
        title="Long evidence test",
        file="etc\\shadow",
        evidence=long_evidence,
        recommendation="Fix it",
    )
    assert len(finding.evidence) <= 300
    assert finding.evidence.endswith("(truncated)")
    assert finding.file == "etc/shadow"


def test_m1_extractor_contract(tmp_path: Path) -> None:
    result = extractor.extract(str(MOCK_ROOTFS), str(tmp_path))
    assert isinstance(result, ExtractionResult)
    assert result.rootfs_path is not None
    assert Path(result.rootfs_path).is_dir()
    assert result.file_count >= 7
    assert any(path.endswith("/etc/passwd") for path in result.file_list)
    _assert_valid_findings(result.findings, ModuleName.EXTRACTOR.value)


def test_m2_vuln_scanner_contract(tmp_path: Path) -> None:
    extraction = extractor.extract(str(MOCK_ROOTFS), str(tmp_path))
    findings = vuln_scanner.scan(extraction)
    _assert_valid_findings(findings, ModuleName.VULN_SCANNER.value)
    # Deterministic demo check: mock_rootfs contains IoTGoat versions covered by data/cve_db.json
    cves = {f.cve for f in findings if f.cve}
    assert len(cves) >= 3, f"Expected deterministic CVE hits on mock_rootfs, got: {cves}"


def test_m3_backdoor_contract(tmp_path: Path) -> None:
    extraction = extractor.extract(str(MOCK_ROOTFS), str(tmp_path))
    findings = backdoor.scan(extraction)
    _assert_valid_findings(findings, ModuleName.BACKDOOR_DETECTOR.value)
    finding_types = {f.type for f in findings}
    assert "extra_uid_zero" in finding_types
    assert "empty_password" in finding_types or "weak_password_hash" in finding_types
    assert "insecure_service" in finding_types


def test_m4_secrets_and_scoring_contract(tmp_path: Path) -> None:
    extraction = extractor.extract(str(MOCK_ROOTFS), str(tmp_path))
    secret_findings = secrets.scan(extraction)
    _assert_valid_findings(secret_findings, ModuleName.SECRET_SCANNER.value)
    assert any(f.type == "private_key" for f in secret_findings)

    all_findings = (
        extraction.findings
        + vuln_scanner.scan(extraction)
        + backdoor.scan(extraction)
        + secret_findings
    )
    summary = scoring.calculate_risk(all_findings)
    assert isinstance(summary, RiskSummary)
    assert 0 <= summary.score <= 100
    assert summary.rating in {"Critical", "High", "Medium", "Low"}
    assert summary.total_findings == len(all_findings)
    assert summary.score >= 50, "Vulnerable mock_rootfs should score at least High"
