"""M1: Firmware Extraction Engine.

Unpacks firmware images using unblob (primary) or binwalk (fallback), locates the
root filesystem, identifies CPU architecture, computes Shannon entropy, and lists files.
"""

from __future__ import annotations

import os
import tarfile
import zipfile
from pathlib import Path
from typing import Optional

from engine.models import ExtractionResult, Finding, ModuleName, Severity
from engine.utils import (
    command_exists,
    detect_elf_arch,
    file_entropy,
    is_elf_file,
    iter_rootfs_files,
    run_cmd,
)

HIGH_ENTROPY_THRESHOLD = 7.5


def _score_rootfs_candidate(directory: Path) -> int:
    """Score how likely a directory is to be a Linux/embedded root filesystem."""
    markers = {"etc": 4, "bin": 3, "usr": 3, "sbin": 2, "lib": 2, "var": 1, "www": 1}
    score = 0
    try:
        entries = {entry.name for entry in directory.iterdir() if entry.is_dir()}
    except OSError:
        return 0
    for marker, weight in markers.items():
        if marker in entries:
            score += weight
    # Require at least /etc and one executable/system folder to reduce false hits
    if "etc" not in entries or not (entries & {"bin", "usr", "sbin"}):
        return 0
    return score


def find_rootfs(search_root: Path) -> Optional[Path]:
    """Locate the most probable root filesystem directory inside an extraction tree."""
    best_dir: Optional[Path] = None
    best_score = 0

    if _score_rootfs_candidate(search_root) > 0:
        best_dir = search_root
        best_score = _score_rootfs_candidate(search_root)

    for dirpath, dirnames, _ in os.walk(search_root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        candidate = Path(dirpath)
        score = _score_rootfs_candidate(candidate)
        if score > best_score:
            best_score = score
            best_dir = candidate
    return best_dir


def detect_architecture(rootfs_path: Path) -> str:
    """Detect firmware CPU architecture via `file` on busybox/ELFs with pure-Python ELF fallback."""
    candidates: list[Path] = []
    for preferred in ("bin/busybox", "sbin/init", "bin/sh", "usr/bin/dropbear"):
        p = rootfs_path / preferred
        if p.is_file() and not p.is_symlink():
            candidates.append(p)

    # Also inspect first few ELF executables in standard binary directories
    for bin_dir in ("bin", "sbin", "usr/bin", "usr/sbin", "lib"):
        d = rootfs_path / bin_dir
        if not d.is_dir():
            continue
        try:
            for item in d.iterdir():
                if len(candidates) >= 15:
                    break
                if item.is_file() and not item.is_symlink() and is_elf_file(item):
                    candidates.append(item)
        except OSError:
            continue

    for binary in candidates:
        elf_arch = detect_elf_arch(binary)
        if elf_arch:
            return elf_arch
        if command_exists("file"):
            rc, stdout, _ = run_cmd(["file", "-b", str(binary)], timeout=10)
            if rc == 0 and stdout:
                lower = stdout.lower()
                if "aarch64" in lower or "arm aarch64" in lower:
                    return "AArch64"
                if "arm" in lower:
                    return "ARM"
                if "mips" in lower:
                    return "MIPSEL" if "lsb" in lower else "MIPS"
                if "x86-64" in lower or "x86_64" in lower:
                    return "x86_64"
                if "intel 80386" in lower or "x86" in lower:
                    return "x86"
                if "powerpc" in lower:
                    return "PowerPC"

    return "unknown"


def _try_standard_archive_extract(firmware_path: Path, out_dir: Path) -> Optional[str]:
    """Fallback extractor for standard .tar/.tar.gz/.zip firmware bundles."""
    try:
        if tarfile.is_tarfile(firmware_path):
            with tarfile.open(firmware_path, "r:*") as tf:
                # Filter unsafe absolute or traversal paths
                safe_members = [
                    m for m in tf.getmembers()
                    if not m.name.startswith("/") and ".." not in Path(m.name).parts
                ]
                tf.extractall(path=out_dir, members=safe_members)
            return "tarfile"
        if zipfile.is_zipfile(firmware_path):
            with zipfile.ZipFile(firmware_path, "r") as zf:
                for info in zf.infolist():
                    if not info.filename.startswith("/") and ".." not in Path(info.filename).parts:
                        zf.extract(info, out_dir)
            return "zipfile"
    except Exception:
        return None
    return None


def extract(
    firmware_path: str,
    output_dir: str,
    timeout: int = 120,
) -> ExtractionResult:
    """Extract a firmware image (or inspect an already-extracted rootfs directory).

    Args:
        firmware_path: Path to firmware image file OR pre-extracted directory.
        output_dir: Working directory where extraction outputs are placed.
        timeout: Hard timeout in seconds per extraction tool (default: 120).

    Returns:
        ExtractionResult conforming to engine.models.ExtractionResult.
    """
    fw_path = Path(firmware_path).resolve()
    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    findings: list[Finding] = []

    if not fw_path.exists():
        raise FileNotFoundError(f"Firmware target not found: {fw_path}")

    # Fast path: target is already a directory (e.g., tests/fixtures/mock_rootfs or manual unpack)
    if fw_path.is_dir():
        rootfs = find_rootfs(fw_path) or fw_path
        file_list = [rel for rel, _ in iter_rootfs_files(rootfs)]
        arch = detect_architecture(rootfs)
        return ExtractionResult(
            firmware_path=str(fw_path),
            extract_dir=str(fw_path),
            rootfs_path=str(rootfs),
            arch=arch,
            file_count=len(file_list),
            file_list=file_list,
            entropy_avg=None,
            is_encrypted_or_packed=False,
            extraction_tool="directory",
            findings=findings,
        )

    # 1. Measure firmware Shannon entropy (works cross-platform, no matplotlib dependency)
    avg_entropy = file_entropy(fw_path)
    is_high_entropy = avg_entropy >= HIGH_ENTROPY_THRESHOLD

    # 2. Attempt extraction: unblob -> binwalk -> tar/zip fallback
    # TODO (M1): Add binwalk -E section entropy parsing and multi-stage squashfs/jffs2 tuning.
    extraction_tool = "none"
    rootfs: Optional[Path] = None

    if command_exists("unblob"):
        unblob_out = out_dir / "unblob"
        unblob_out.mkdir(parents=True, exist_ok=True)
        rc, _, _ = run_cmd(
            ["unblob", "--extract-dir", str(unblob_out), str(fw_path)],
            timeout=timeout,
        )
        if rc == 0:
            extraction_tool = "unblob"
            rootfs = find_rootfs(unblob_out)

    if rootfs is None and command_exists("binwalk"):
        binwalk_out = out_dir / "binwalk"
        binwalk_out.mkdir(parents=True, exist_ok=True)
        rc, _, _ = run_cmd(
            ["binwalk", "-Me", "-C", str(binwalk_out), str(fw_path)],
            timeout=timeout,
        )
        if rc == 0:
            extraction_tool = "binwalk"
            rootfs = find_rootfs(binwalk_out)

    if rootfs is None:
        archive_out = out_dir / "archive"
        archive_out.mkdir(parents=True, exist_ok=True)
        archive_tool = _try_standard_archive_extract(fw_path, archive_out)
        if archive_tool:
            extraction_tool = archive_tool
            rootfs = find_rootfs(archive_out) or archive_out

    # 3. Emit info finding if image appears encrypted/packed or could not be unpacked
    if is_high_entropy:
        findings.append(
            Finding(
                module=ModuleName.EXTRACTOR,
                type="encrypted_or_packed_firmware",
                severity=Severity.INFO,
                title="High-entropy firmware image (possibly encrypted or compressed)",
                file=fw_path.name,
                evidence=f"Average Shannon entropy = {avg_entropy:.3f}/8.0 (threshold {HIGH_ENTROPY_THRESHOLD})",
                cve=None,
                cvss=None,
                recommendation="Verify whether firmware is encrypted or packed with a proprietary header before static filesystem analysis.",
            )
        )

    if rootfs is None:
        findings.append(
            Finding(
                module=ModuleName.EXTRACTOR,
                type="extraction_incomplete",
                severity=Severity.INFO,
                title="Root filesystem could not be automatically extracted",
                file=fw_path.name,
                evidence=f"Tried unblob/binwalk/archive tools (tool_used={extraction_tool}, entropy={avg_entropy:.3f})",
                cve=None,
                cvss=None,
                recommendation="Run inside WSL2/Docker with unblob & binwalk installed, or inspect custom firmware headers manually.",
            )
        )
        return ExtractionResult(
            firmware_path=str(fw_path),
            extract_dir=str(out_dir),
            rootfs_path=None,
            arch="unknown",
            file_count=0,
            file_list=[],
            entropy_avg=avg_entropy,
            is_encrypted_or_packed=is_high_entropy,
            extraction_tool=extraction_tool,
            findings=findings,
        )

    file_list = [rel for rel, _ in iter_rootfs_files(rootfs)]
    arch = detect_architecture(rootfs)

    return ExtractionResult(
        firmware_path=str(fw_path),
        extract_dir=str(out_dir),
        rootfs_path=str(rootfs),
        arch=arch,
        file_count=len(file_list),
        file_list=file_list,
        entropy_avg=avg_entropy,
        is_encrypted_or_packed=is_high_entropy,
        extraction_tool=extraction_tool,
        findings=findings,
    )
