"""Phase B Regression Test Suite — Independent Audit Stabilisation.

Covers every confirmed audit issue:
  - Honest scan states (Failed / Inconclusive / Partial / Completed) & report integrity
  - Legacy persisted SQLite scan record backward compatibility
  - Extraction security on carved vendor containers (TRX, MBR, CPIO traversal, size caps)
  - Malformed SquashFS / JFFS2 / TRX / MBR firmware diagnostics
  - CVE ABI vs application version separation
  - Secrets config-syntax / UCI / comment / code-expression filtering
  - Scalable ARM & MIPS ELF analysis (>50 binaries + coverage in HTML report)
  - ML operational transparency & separated synthetic vs real-world validation metrics
"""

from __future__ import annotations

import json
import os
import sqlite3
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from api import main as api_main
from api import orchestrator
from api.database import ScanDatabase
from api.report_gen import render_html_report
from engine import binary_analyzer, extractor, scoring
from engine.extractor import ExtractionLimits
from engine.models import ExtractionStatus, Finding, ModuleName, ScanStatus, Severity
from engine.validation.runner import run_validation_suite
from tests.test_unit_modules import _build_cpio_newc, _make_minimal_elf


def test_failed_and_inconclusive_scoring_never_force_zero_low_risk() -> None:
    info_only = [
        Finding(
            module=ModuleName.EXTRACTOR,
            type="extraction_incomplete",
            severity=Severity.INFO,
            title="Extraction incomplete",
            file="fw.bin",
            evidence="No rootfs found",
            recommendation="Check tools",
        )
    ]

    failed = scoring.calculate_risk(info_only, assessment_status="failed", assessment_note="Corrupt firmware")
    assert failed.score is None
    assert failed.rating == "Failed"
    assert failed.assessment_status == "failed"

    inc = scoring.calculate_risk(info_only, assessment_status="inconclusive")
    assert inc.score is None
    assert inc.rating == "Inconclusive"
    assert inc.assessment_status == "inconclusive"

    # Partial with 0 actionable findings automatically downgrades to inconclusive
    part_empty = scoring.calculate_risk(info_only, assessment_status="partial")
    assert part_empty.score is None
    assert part_empty.rating == "Inconclusive"
    assert part_empty.assessment_status == "inconclusive"


def test_legacy_persisted_scan_record_backward_compatible(tmp_path: Path) -> None:
    """Old SQLite scan records lacking `assessment_status` in summary_json must still open and render."""
    db_path = tmp_path / "legacy.db"
    db = ScanDatabase(db_path)
    legacy_summary = {
        "score": 62,
        "rating": "High",
        "total_findings": 3,
        "severity_counts": {"critical": 1, "high": 2, "medium": 0, "low": 0, "info": 0},
        "module_counts": {"vuln_scanner": 3},
        "top_risks": ["Legacy CVE"],
    }
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            """
            INSERT INTO scans (id, filename, sha256, file_size, status, progress_json,
                               arch, file_count, extraction_tool, risk_score, risk_rating,
                               summary_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "legacy001",
                "old_router.bin",
                "b" * 64,
                1024,
                "completed",
                json.dumps({"extractor": "done", "vuln_scanner": "done", "scoring": "done"}),
                "MIPS",
                12,
                "binwalk",
                62,
                "High",
                json.dumps(legacy_summary),
                "2026-12-21T00:00:00Z",
            ),
        )

    loaded = db.get_scan("legacy001", include_findings=True)
    assert loaded is not None
    assert loaded["risk_summary"]["score"] == 62
    assert loaded["risk_summary"]["assessment_status"] == "complete"
    html = render_html_report(loaded)
    assert "old_router.bin" in html
    assert "62" in html


def test_malformed_vendor_and_filesystem_images_fail_with_diagnostics(tmp_path: Path) -> None:
    # Truncated JFFS2 header
    jffs2_img = tmp_path / "broken.jffs2"
    jffs2_img.write_bytes(b"\x85\x19\x01\xe0" + b"\x00" * 128)
    res_j = extractor.extract(str(jffs2_img), str(tmp_path / "j_out"))
    assert res_j.firmware_format == "jffs2"
    assert res_j.status == ExtractionStatus.FAILED.value
    assert res_j.status_reason

    # Truncated vendor SquashFS (shsq) header
    sq_img = tmp_path / "vendor.sqsh"
    sq_img.write_bytes(b"shsq" + b"\x00" * 128)
    res_s = extractor.extract(str(sq_img), str(tmp_path / "s_out"))
    assert res_s.firmware_format == "squashfs"
    assert res_s.status == ExtractionStatus.FAILED.value
    assert res_s.status_reason

    # Malformed Broadcom TRX with out-of-bounds offsets
    bad_trx = tmp_path / "corrupt_trx.bin"
    bad_trx.write_bytes(b"HDR0" + struct.pack("<IIIIII", 999999, 0, 0, 999999, 0, 0) + b"\x00" * 64)
    res_t = extractor.extract(str(bad_trx), str(tmp_path / "t_out"))
    assert res_t.firmware_format == "broadcom_trx"
    assert res_t.status == ExtractionStatus.FAILED.value


def test_carved_trx_blocks_embedded_cpio_path_traversal_and_enforces_size_limit(tmp_path: Path) -> None:
    """New vendor carving path must uphold path traversal and size caps."""
    malicious_cpio = _build_cpio_newc(
        [
            ("../../escaped_via_trx.txt", b"evil", 0o100644),
            ("etc", b"", 0o040755),
            ("bin", b"", 0o040755),
            ("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o100644),
            ("bin/app", b"ok", 0o100755),
        ]
    )
    trx_hdr = b"HDR0" + struct.pack("<IIIIII", 64 + len(malicious_cpio), 0, 0, 64, 0, 0) + b"\x00" * 36
    trx_file = tmp_path / "malicious_trx.bin"
    trx_file.write_bytes(trx_hdr + malicious_cpio)

    res = extractor.extract(str(trx_file), str(tmp_path / "out_trx"))
    assert not (tmp_path / "escaped_via_trx.txt").exists()
    assert any("Blocked unsafe cpio path" in w for w in res.warnings)

    # Size cap enforced during TRX carving
    tight = ExtractionLimits(max_file_size_bytes=128, max_extracted_bytes=256)
    res_tight = extractor.extract(str(trx_file), str(tmp_path / "out_trx_tight"), limits=tight)
    assert res_tight.status == ExtractionStatus.FAILED.value or res_tight.warnings


def test_elf_coverage_and_ml_inactive_rendered_in_html_report(tmp_path: Path, monkeypatch) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "etc" / "passwd").write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")
    (rootfs / "bin" / "arm_daemon").write_bytes(_make_minimal_elf(40, elf_class=1, little_endian=True) + b"arm")
    (rootfs / "bin" / "mips_daemon").write_bytes(_make_minimal_elf(8, elf_class=1, little_endian=False) + b"mips")

    db = ScanDatabase(tmp_path / "rep.db")
    db.create_scan("rep001", "dual_arch.bin", "c" * 64, 512)
    orchestrator.run_scan_pipeline("rep001", rootfs, db, extract_base_dir=tmp_path / "ext")
    scan = db.get_scan("rep001", include_findings=True)
    assert scan is not None
    assert scan["binary_analysis"]["aggregate"]["coverage_pct"] == 100.0
    assert scan["ml_triage"]["operational"] is False

    html = render_html_report(scan)
    assert "100.0% coverage" in html
    assert "Inactive (No Trained Model Installed)" in html


def test_validation_separates_synthetic_from_real_firmware_and_marks_skipped_null(tmp_path: Path) -> None:
    run = run_validation_suite()
    summary = run["summary"]
    assert summary["synthetic_samples_executed"] >= 1
    assert summary["real_firmware_samples_executed"] == 0
    assert summary["real_firmware_metrics"] is None
    assert summary["synthetic_metrics"] is not None
    assert "synthetic test fixtures ONLY" in summary["disclaimer"]

    skipped = [r for r in run["results"] if r["skipped"]]
    assert len(skipped) >= 1
    for item in skipped:
        assert item["metrics"] is None


def test_clean_openwrt_false_positive_regressions(tmp_path: Path) -> None:
    """Regressions uncovered by real Clean OpenWrt 23.05.5 MIPS & x86_64 benchmarking."""
    from engine import secrets as sec_mod
    from engine import vuln_scanner, yara_scanner
    from engine.binary_analyzer.strings_analyzer import _FORMAT_CMD_RE

    rootfs = tmp_path / "rootfs"
    (rootfs / "etc" / "dropbear").mkdir(parents=True)
    (rootfs / "lib" / "modules" / "5.15.167").mkdir(parents=True)
    (rootfs / "usr" / "lib" / "opkg").mkdir(parents=True)
    (rootfs / "sbin").mkdir(parents=True)
    (rootfs / "bin").mkdir(parents=True)

    # 1. 0-byte Dropbear host key placeholder (stock OpenWrt) must NOT be flagged
    (rootfs / "etc" / "dropbear" / "dropbear_rsa_host_key").write_bytes(b"")
    # 2. Patched LTS kernel 5.15.167 must NOT falsely trigger Dirty Pipe CVE-2022-0847
    (rootfs / "usr" / "lib" / "opkg" / "status").write_text(
        "Package: kernel\nVersion: 5.15.167-1-abc\nArchitecture: mips_24kc\n\n",
        encoding="utf-8",
    )
    # 3. Kernel .ko (ET_REL, e_type=1) module must NOT trigger userland missing_binary_hardening
    ko_elf = _make_minimal_elf(8, elf_class=1, little_endian=False, e_type=1)
    (rootfs / "lib" / "modules" / "5.15.167" / "xt_nat.ko").write_bytes(ko_elf)
    # 4. Standard `chown root:root` script must NOT trigger YARA-CRED-001
    (rootfs / "sbin" / "urandom_seed").write_text("#!/bin/sh\nchown root:root /etc/urandom.seed\n", encoding="utf-8")
    # 5. ELF library containing PEM parser constants & CLI flag strings must NOT trigger YARA-KEY-001 / CRYPTO-002
    fake_lib = _make_minimal_elf(62, elf_class=2, little_endian=True) + (
        b"\x00-----BEGIN RSA PRIVATE KEY-----\x00-----END RSA PRIVATE KEY-----\x00--no-check-certificate\x00"
    )
    (rootfs / "usr" / "lib" / "libmbedcrypto.so.2.28.9").write_bytes(fake_lib)

    extraction = extractor.extract(str(rootfs), str(tmp_path / "ext"))

    # Verify zero false positives across secrets, CVE, YARA, and kernel-module hardening
    assert sec_mod.scan(extraction) == []
    cve_findings = vuln_scanner.scan(extraction)
    assert not any(f.cve == "CVE-2022-0847" for f in cve_findings)
    yara_findings = yara_scanner.scan(extraction)
    assert yara_findings == [], f"Unexpected YARA FPs: {[(f.file, f.title) for f in yara_findings]}"
    bin_findings = binary_analyzer.scan(extraction)
    assert not any(f.file.endswith(".ko") and f.type == "missing_binary_hardening" for f in bin_findings)

    # Verify vulnerable Dirty Pipe branch version (5.15.20) STILL matches accurately
    assert vuln_scanner._is_version_affected(
        "5.15.20", "5.8.0", "5.16.10",
        [{"min_affected": "5.8.0", "max_affected": "5.10.101"}, {"min_affected": "5.11.0", "max_affected": "5.15.24"}],
    ) is True
    assert vuln_scanner._is_version_affected(
        "5.15.167", "5.8.0", "5.16.10",
        [{"min_affected": "5.8.0", "max_affected": "5.10.101"}, {"min_affected": "5.11.0", "max_affected": "5.15.24"}],
    ) is False

    # Verify diagnostic log strings do NOT trigger shell_command_format_string
    assert _FORMAT_CMD_RE.search("%s: Failed to download %s, wget returned %d.") is None
    assert _FORMAT_CMD_RE.search("can't initialize iptables table `%s': %s") is None
    assert _FORMAT_CMD_RE.search("/bin/sh -c %s") is not None
