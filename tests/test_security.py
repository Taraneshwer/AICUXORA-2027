"""Security & robustness tests: path traversal, symlinks, archive bombs, timeouts, malformed inputs."""

from __future__ import annotations

import io
import os
import tarfile
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from api import main as api_main
from api import orchestrator
from api.database import ScanDatabase
from engine import binary_analyzer, extractor, yara_scanner
from engine.extractor import ExtractionLimits
from engine.models import ExtractionStatus, ScanStatus


def test_path_traversal_blocked_in_zip_and_tar(tmp_path: Path) -> None:
    # 1. Malicious ZIP with traversal and absolute paths
    zip_path = tmp_path / "traversal.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../../escaped_zip.txt", "pwned")
        zf.writestr("/etc/absolute_zip.txt", "pwned")
        zf.writestr("rootfs/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
        zf.writestr("rootfs/bin/sh", "placeholder")

    out_zip = tmp_path / "out_zip"
    res_zip = extractor.extract(str(zip_path), str(out_zip))
    assert not (tmp_path / "escaped_zip.txt").exists()
    assert any("Blocked unsafe zip path" in w for w in res_zip.warnings)
    assert res_zip.status == ExtractionStatus.EXTRACTED.value

    # 2. Malicious TAR with traversal & escaping symlink
    tar_path = tmp_path / "traversal.tar"
    with tarfile.open(tar_path, "w") as tf:
        bad = tarfile.TarInfo(name="../../escaped_tar.txt")
        bad.size = 4
        tf.addfile(bad, io.BytesIO(b"evil"))

        sym = tarfile.TarInfo(name="rootfs/etc/escape_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "../../../../etc/passwd"
        tf.addfile(sym)

        good1 = tarfile.TarInfo(name="rootfs/etc/passwd")
        good1.size = 5
        tf.addfile(good1, io.BytesIO(b"root:"))

        good2 = tarfile.TarInfo(name="rootfs/bin/app")
        good2.size = 3
        tf.addfile(good2, io.BytesIO(b"bin"))

    out_tar = tmp_path / "out_tar"
    res_tar = extractor.extract(str(tar_path), str(out_tar))
    assert not (tmp_path / "escaped_tar.txt").exists()
    assert not (out_tar / "rootfs" / "etc" / "escape_link").exists()
    assert any("Blocked unsafe" in w for w in res_tar.warnings)


def test_archive_bomb_and_file_count_limits(tmp_path: Path) -> None:
    # High-compression zeros zip exceeding configured max_extracted_bytes limit
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("rootfs/etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
        zf.writestr("rootfs/bin/huge.bin", b"\x00" * (2 * 1024 * 1024))

    tight_limits = ExtractionLimits(
        max_extracted_bytes=256 * 1024,
        max_file_size_bytes=512 * 1024,
        max_file_count=50,
    )
    res = extractor.extract(str(bomb_zip), str(tmp_path / "out_bomb"), limits=tight_limits)
    assert res.total_extracted_bytes <= 256 * 1024
    assert res.warnings or res.status in (ExtractionStatus.PARTIAL.value, ExtractionStatus.FAILED.value)


def test_malformed_archives_and_encrypted_firmware_fail_cleanly(tmp_path: Path) -> None:
    # Corrupt zip
    bad_zip = tmp_path / "corrupt.zip"
    bad_zip.write_bytes(b"PK\x03\x04CORRUPTED_GARBAGE_BYTES_NOT_VALID_ZIP")
    res_corrupt = extractor.extract(str(bad_zip), str(tmp_path / "out_corrupt"))
    assert res_corrupt.status == ExtractionStatus.FAILED.value
    assert res_corrupt.rootfs_path is None
    assert res_corrupt.status_reason

    # High-entropy encrypted blob must fail extraction AND fail orchestrator scan (never clean pass!)
    enc_fw = tmp_path / "encrypted.bin"
    enc_fw.write_bytes(os.urandom(256 * 1024))
    res_enc = extractor.extract(str(enc_fw), str(tmp_path / "out_enc"))
    assert res_enc.is_encrypted_or_packed is True
    assert res_enc.status == ExtractionStatus.FAILED.value

    db = ScanDatabase(tmp_path / "sec_scans.db")
    db.create_scan("enc001", "encrypted.bin", "f" * 64, 256 * 1024)
    orchestrator.run_scan_pipeline("enc001", enc_fw, db, extract_base_dir=tmp_path / "orch_ext")
    scan = db.get_scan("enc001", include_findings=True)
    assert scan is not None
    assert scan["status"] == ScanStatus.FAILED.value
    assert scan["extraction_status"] == ExtractionStatus.FAILED.value
    assert scan["risk_score"] is None
    assert scan["risk_rating"] == "Failed"
    assert scan["error_message"]


def test_dlink_shrs_encrypted_and_trx_embedded_carving(tmp_path: Path) -> None:
    """Regression: D-Link SHRS fails honestly (never 0/Low); Broadcom TRX carves embedded rootfs safely."""
    import struct
    from api.report_gen import render_html_report
    from tests.test_unit_modules import _build_cpio_newc, _make_minimal_elf

    # 1. D-Link SHRS encrypted image -> FAILED, score=None, rating="Failed", HTML never shows "0/100 Low Risk"
    shrs = tmp_path / "DIR868L_encrypted.bin"
    shrs.write_bytes(b"SHRS" + os.urandom(65536))
    db = ScanDatabase(tmp_path / "shrs.db")
    db.create_scan("shrs01", shrs.name, "a" * 64, shrs.stat().st_size)
    orchestrator.run_scan_pipeline("shrs01", shrs, db, extract_base_dir=tmp_path / "shrs_ext")
    scan = db.get_scan("shrs01", include_findings=True)
    assert scan is not None
    assert scan["status"] == ScanStatus.FAILED.value
    assert scan["firmware_format"] == "dlink_shrs_encrypted"
    assert scan["risk_score"] is None
    assert scan["risk_rating"] == "Failed"
    html = render_html_report(scan)
    assert "Risk Assessment Unavailable" in html
    assert "Low Risk" not in html

    # 2. Broadcom TRX header wrapping an embedded CPIO rootfs at offset 64 -> carved & extracted!
    cpio_payload = _build_cpio_newc(
        [
            ("etc", b"", 0o040755),
            ("bin", b"", 0o040755),
            ("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o100644),
            ("bin/busybox", _make_minimal_elf(8, elf_class=1, little_endian=True), 0o100755),
        ]
    )
    trx_header = b"HDR0" + struct.pack("<IIIIII", 64 + len(cpio_payload), 0, 0, 64, 0, 0) + b"\x00" * 36
    trx_img = tmp_path / "dvrf_style.bin"
    trx_img.write_bytes(trx_header + cpio_payload)
    res_trx = extractor.extract(str(trx_img), str(tmp_path / "trx_out"))
    assert res_trx.firmware_format == "broadcom_trx"
    assert res_trx.status == ExtractionStatus.EXTRACTED.value
    assert res_trx.has_usable_rootfs is True
    assert res_trx.arch == "MIPSEL"
    assert "/etc/passwd" in res_trx.file_list

    # 3. MBR disk image containing an embedded CPIO partition at LBA 1 (offset 512)
    mbr = bytearray(512)
    # Partition 1: boot=0x80, type=0x83 (Linux), lba_start=1, sectors=ceil(len/512)
    sectors = (len(cpio_payload) + 511) // 512
    mbr[446:462] = struct.pack("<BBBBBBBBII", 0x80, 0, 0, 0, 0x83, 0, 0, 0, 1, sectors)
    mbr[510:512] = b"\x55\xaa"
    mbr_img = tmp_path / "iotgoat_style.img"
    mbr_img.write_bytes(bytes(mbr) + cpio_payload)
    res_mbr = extractor.extract(str(mbr_img), str(tmp_path / "mbr_out"))
    assert res_mbr.firmware_format == "mbr_disk_image"
    assert res_mbr.status == ExtractionStatus.EXTRACTED.value
    assert res_mbr.has_usable_rootfs is True
    assert "/bin/busybox" in res_mbr.file_list


def test_partial_extraction_without_rootfs_marked_inconclusive_or_partial(tmp_path: Path) -> None:
    from api.report_gen import render_html_report

    # Case 1: Loose benign files without rootfs -> INCONCLUSIVE (never 0 / Low Risk!)
    partial_zip = tmp_path / "loose_files.zip"
    with zipfile.ZipFile(partial_zip, "w") as zf:
        zf.writestr("notes/readme.txt", "just a text blob without rootfs")

    db = ScanDatabase(tmp_path / "partial.db")
    db.create_scan("part001", "loose_files.zip", "e" * 64, partial_zip.stat().st_size)
    orchestrator.run_scan_pipeline("part001", partial_zip, db, extract_base_dir=tmp_path / "part_ext")
    scan = db.get_scan("part001", include_findings=True)
    assert scan is not None
    assert scan["extraction_status"] == ExtractionStatus.PARTIAL.value
    assert scan["status"] == ScanStatus.INCONCLUSIVE.value
    assert scan["risk_score"] is None
    assert scan["risk_rating"] == "Inconclusive"
    assert scan["risk_summary"]["assessment_status"] == "inconclusive"
    html = render_html_report(scan)
    assert "Inconclusive" in html
    assert "Low Risk" not in html

    # Case 2: Partial extraction without rootfs that DOES uncover a real finding -> PARTIAL (lower-bound score)
    partial_finding_zip = tmp_path / "loose_with_key.zip"
    with zipfile.ZipFile(partial_finding_zip, "w") as zf:
        zf.writestr("config/app.conf", "aws_access_key_id=AKIAIOSFODNN7EXAMPLE\n")

    db.create_scan("part002", "loose_with_key.zip", "d" * 64, partial_finding_zip.stat().st_size)
    orchestrator.run_scan_pipeline("part002", partial_finding_zip, db, extract_base_dir=tmp_path / "part_ext2")
    scan2 = db.get_scan("part002", include_findings=True)
    assert scan2 is not None
    assert scan2["extraction_status"] == ExtractionStatus.PARTIAL.value
    assert scan2["status"] == ScanStatus.PARTIAL.value
    assert scan2["risk_score"] is not None and scan2["risk_score"] > 0
    assert scan2["risk_summary"]["assessment_status"] == "partial"


def test_extraction_timeout_enforced(tmp_path: Path) -> None:
    zip_path = tmp_path / "many.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for idx in range(30):
            zf.writestr(f"rootfs/etc/f{idx}.conf", "hello=world\n")
        zf.writestr("rootfs/bin/app", "x")

    # Zero-second timeout forces immediate timeout check
    res = extractor.extract(
        str(zip_path),
        str(tmp_path / "out_timeout"),
        limits=ExtractionLimits(timeout=0),
    )
    assert res.status in (ExtractionStatus.FAILED.value, ExtractionStatus.PARTIAL.value)


def test_malformed_elf_handled_without_crash(tmp_path: Path) -> None:
    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "bin" / "broken_elf").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\xff" * 40)

    ext = extractor.extract(str(rootfs), str(tmp_path / "ext"))
    findings, reports, agg = binary_analyzer.analyze_firmware_binaries(ext)
    assert agg["total_elf_binaries_analyzed"] == 1
    assert reports[0]["parse_warnings"]


def test_invalid_yara_rule_isolated_from_valid_rules(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "01_broken.yar").write_text("rule Broken { condition: INVALID SYNTAX !!! }", encoding="utf-8")
    (rules_dir / "02_valid.yar").write_text(
        'rule Valid_Marker { meta: id="T-1" category="test" severity="low" description="ok" recommendation="none" '
        'strings: $a = "TEST_YARA_MARKER_123" condition: $a }',
        encoding="utf-8",
    )

    mgr = yara_scanner.YaraRuleManager(rules_dir=rules_dir)
    st = mgr.get_status()
    assert st["valid_groups"] == 1
    assert len(st["invalid_groups"]) == 1

    rootfs = tmp_path / "rootfs"
    (rootfs / "etc").mkdir(parents=True)
    (rootfs / "bin").mkdir(parents=True)
    (rootfs / "etc" / "marker.conf").write_text("TEST_YARA_MARKER_123", encoding="utf-8")
    ext = extractor.extract(str(rootfs), str(tmp_path / "ext"))
    hits = yara_scanner.scan(ext, rules_dir=rules_dir)
    assert len(hits) == 1 and "Valid Marker" in hits[0].title


def test_api_upload_size_and_empty_validation(tmp_path: Path, monkeypatch, sign_in) -> None:
    test_db = ScanDatabase(tmp_path / "sec_api.db")
    monkeypatch.setattr(api_main, "db", test_db)
    monkeypatch.setattr(api_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(api_main, "EXTRACTS_DIR", tmp_path / "extracts")
    monkeypatch.setattr(api_main, "MAX_UPLOAD_BYTES", 1024)

    client = sign_in(TestClient(api_main.app))

    # Empty upload -> 400
    empty_resp = client.post("/api/scans", files={"file": ("empty.bin", b"", "application/octet-stream")})
    assert empty_resp.status_code == 400

    # Oversized upload -> 413
    big_resp = client.post("/api/scans", files={"file": ("huge.bin", b"A" * 2048, "application/octet-stream")})
    assert big_resp.status_code == 413
