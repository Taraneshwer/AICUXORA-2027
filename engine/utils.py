"""Shared safety, subprocess, ELF, entropy, and path utilities for AICUXORA 2027."""

from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import struct
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Iterator, Optional

ELF_MAGIC = b"\x7fELF"

# Standard ELF e_machine values -> normalized architecture names
_ELF_MACHINE_MAP = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86_64",
    183: "ARM64",
    243: "RISC-V",
}

_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def command_exists(binary: str) -> bool:
    """Return True if an external CLI binary is available on PATH."""
    return shutil.which(binary) is not None


def detect_available_tools() -> dict[str, bool]:
    """Inspect host/container for external firmware analysis binaries and Python libraries."""
    tools: dict[str, bool] = {
        "unblob": command_exists("unblob"),
        "binwalk": command_exists("binwalk"),
        "unsquashfs": command_exists("unsquashfs"),
        "sasquatch": command_exists("sasquatch"),
        "jefferson": command_exists("jefferson"),
        "ubireader": command_exists("ubireader_extract_files"),
        "cpio": command_exists("cpio"),
        "debugfs": command_exists("debugfs"),
        "7z": command_exists("7z"),
        "file": command_exists("file"),
        "strings": command_exists("strings"),
        "checksec": command_exists("checksec"),
        "r2": command_exists("r2") or command_exists("radare2"),
        "ghidra": command_exists("analyzeHeadless"),
    }
    python_pkgs = {
        "lief": "lief",
        "pyelftools": "elftools",
        "yara": "yara",
        "cryptography": "cryptography",
        "scikit_learn": "sklearn",
        "xgboost": "xgboost",
        "r2pipe": "r2pipe",
        "weasyprint": "weasyprint",
    }
    for label, mod_name in python_pkgs.items():
        try:
            __import__(mod_name)
            tools[label] = True
        except Exception:
            tools[label] = False
    return tools


def run_cmd(
    cmd: list[str],
    timeout: int = 120,
    cwd: Optional[str] = None,
) -> tuple[int, str, str]:
    """Run an external command safely without a shell and with a hard timeout."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(cmd)}"
    except Exception as exc:
        return 1, "", str(exc)


def sanitize_filename(filename: str, fallback: str = "firmware.bin") -> str:
    """Return a safe basename stripped of directory components and unsafe characters."""
    base = Path(filename.replace("\\", "/")).name.strip()
    if not base or base in (".", ".."):
        return fallback
    cleaned = _SAFE_FILENAME_RE.sub("_", base).lstrip(".")
    if not cleaned:
        return fallback
    return cleaned[:180]


def validate_path_within(base_dir: Path, target: Path) -> bool:
    """Return True iff target resolves strictly within base_dir."""
    try:
        base_resolved = base_dir.resolve()
        target_resolved = target.resolve()
        target_resolved.relative_to(base_resolved)
        return True
    except (ValueError, OSError):
        return False


def check_disk_space(path: str | Path, min_free_bytes: int = 100 * 1024 * 1024) -> tuple[bool, int]:
    """Check whether sufficient free disk space is available at path."""
    target = Path(path)
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        usage = shutil.disk_usage(target)
        return usage.free >= min_free_bytes, usage.free
    except OSError:
        return True, 0


def sha256_file(path: str | Path) -> str:
    """Compute SHA-256 hex digest of a file in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0 bits/byte) for a byte sequence."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def file_entropy(path: str | Path, max_bytes: int = 16 * 1024 * 1024) -> float:
    """Compute average block Shannon entropy for a firmware file."""
    block_size = 65536
    entropies: list[float] = []
    read_total = 0
    with open(path, "rb") as handle:
        while read_total < max_bytes:
            chunk = handle.read(block_size)
            if not chunk:
                break
            entropies.append(shannon_entropy(chunk))
            read_total += len(chunk)
    if not entropies:
        return 0.0
    return round(sum(entropies) / len(entropies), 3)


def block_entropy_profile(
    path: str | Path,
    num_sections: int = 16,
    max_bytes: int = 32 * 1024 * 1024,
) -> tuple[float, list[dict[str, Any]]]:
    """Compute average entropy and a compact section-by-section entropy profile."""
    file_path = Path(path)
    size = file_path.stat().st_size
    if size == 0:
        return 0.0, []

    scan_size = min(size, max_bytes)
    section_size = max(4096, math.ceil(scan_size / max(1, num_sections)))
    sections: list[dict[str, Any]] = []
    offset = 0

    with open(file_path, "rb") as handle:
        while offset < scan_size:
            chunk = handle.read(min(section_size, scan_size - offset))
            if not chunk:
                break
            ent = round(shannon_entropy(chunk), 3)
            classification = (
                "high_entropy_encrypted_or_compressed"
                if ent >= 7.5
                else "compressed_or_code"
                if ent >= 6.0
                else "structured_data_or_text"
                if ent >= 2.0
                else "padding_or_sparse"
            )
            sections.append(
                {
                    "offset": offset,
                    "size": len(chunk),
                    "entropy": ent,
                    "classification": classification,
                }
            )
            offset += len(chunk)

    avg = round(sum(s["entropy"] for s in sections) / len(sections), 3) if sections else 0.0
    return avg, sections


def is_elf_file(path: str | Path) -> bool:
    """Return True if path is a regular file starting with the ELF magic header."""
    try:
        with open(path, "rb") as handle:
            return handle.read(4) == ELF_MAGIC
    except OSError:
        return False


def detect_elf_arch(path: str | Path) -> Optional[str]:
    """Parse ELF header directly in pure Python as a cross-platform arch detector."""
    try:
        with open(path, "rb") as handle:
            header = handle.read(20)
        if len(header) < 20 or header[:4] != ELF_MAGIC:
            return None
        ei_data = header[5]  # 1 = little-endian, 2 = big-endian
        if ei_data not in (1, 2):
            return None
        endian = "<" if ei_data == 1 else ">"
        e_machine = struct.unpack(f"{endian}H", header[18:20])[0]
        arch = _ELF_MACHINE_MAP.get(e_machine)
        if arch == "MIPS" and ei_data == 1:
            return "MIPSEL"
        return arch
    except OSError:
        return None


def extract_strings(
    path: str | Path,
    min_len: int = 4,
    max_bytes: int = 4 * 1024 * 1024,
) -> list[str]:
    """Extract printable ASCII strings from a file (uses `strings` CLI if present, else Python)."""
    file_path = Path(path)
    if not file_path.is_file():
        return []

    if command_exists("strings") and file_path.stat().st_size <= max_bytes:
        rc, stdout, _ = run_cmd(["strings", "-n", str(min_len), str(file_path)], timeout=20)
        if rc == 0 and stdout:
            return stdout.splitlines()

    try:
        with open(file_path, "rb") as handle:
            raw = handle.read(max_bytes)
        pattern = _PRINTABLE_RE if min_len == 4 else re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
        return [match.decode("ascii", errors="ignore") for match in pattern.findall(raw)]
    except OSError:
        return []


def to_rootfs_relpath(rootfs_path: str | Path, file_path: str | Path) -> str:
    """Normalize a file path inside rootfs to POSIX form starting with '/'."""
    rel = os.path.relpath(str(file_path), str(rootfs_path)).replace("\\", "/")
    if rel.startswith(".."):
        return "/" + Path(file_path).name
    return "/" + rel.lstrip("./")


def safe_resolve_in_rootfs(rootfs_path: str | Path, rel_path: str) -> Optional[Path]:
    """Resolve a relative path inside rootfs without escaping via symlink or '..'."""
    try:
        root = Path(rootfs_path).resolve()
        candidate = (root / rel_path.lstrip("/\\")).resolve()
        candidate.relative_to(root)
        if not candidate.exists():
            return None
        return candidate
    except (ValueError, OSError):
        return None


def iter_rootfs_files(
    rootfs_path: str | Path,
    max_files: int = 50000,
    max_size_bytes: Optional[int] = None,
) -> Iterator[tuple[str, Path]]:
    """Safely iterate regular non-symlink files inside rootfs, yielding (rel_posix_path, abs_path)."""
    root = Path(rootfs_path).resolve()
    if not root.is_dir():
        return

    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Prune symlinked or unreadable directories (including WSL LXSS reparse points on Windows)
        safe_dirs = []
        for d in sorted(dirnames):
            dpath = Path(dirpath) / d
            try:
                if not dpath.is_symlink() and dpath.is_dir():
                    safe_dirs.append(d)
            except OSError:
                continue
        dirnames[:] = safe_dirs

        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            try:
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                if max_size_bytes is not None and fpath.stat().st_size > max_size_bytes:
                    continue
            except OSError:
                continue
            rel = to_rootfs_relpath(root, fpath)
            yield rel, fpath
            count += 1
            if count >= max_files:
                return


def redact_secret(value: str, visible_prefix: int = 6, visible_suffix: int = 4) -> str:
    """Redact the interior of a secret token while preserving enough context for proof."""
    cleaned = value.strip()
    if len(cleaned) <= visible_prefix + visible_suffix + 4:
        prefix = cleaned[: min(3, len(cleaned))]
        return f"{prefix}**** (redacted)"
    return f"{cleaned[:visible_prefix]}...****...{cleaned[-visible_suffix:]} (redacted)"


_CRYPT_HASH_RE = re.compile(r"(\$(?:1|2[abxy]?|5|6|y|apr1)\$)[^\s:'\"]+")
_USER_PASSWORD_OPT_RE = re.compile(
    r"""(?<![\w-])(-u|--user)([ \t=]*)(?![ \t=])(?:(["'])([^:"'\n]*):(?!/)[^"'\n]*\3|([^\s:"'-](?:(?!=(?:-u|--user))[^\s:"'])*):(?!/)[^\s;&|]+)"""
)
_URL_PASSWORD_RE = re.compile(r"(://[^/\s:@'\"]+):[^/\s@'\"]+@")
_PASSWORD_OPT_RE = re.compile(
    r"""(--(?:ftp-|http-|proxy-)?password(?:[ \t]*=[ \t]*|[ \t]+))(?!["']?%)("[^"\n]*"?|'[^'\n]*'?|[^\s;&|]+)"""
)


def mask_credentials(text: str) -> str:
    """Mask crypt hashes, `-u user:password` and `--password` options and URL passwords in a text snippet."""
    text = _CRYPT_HASH_RE.sub(r"\1... (hash redacted)", text)
    text = _USER_PASSWORD_OPT_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(4) or m.group(5)}:(redacted)", text
    )
    text = _PASSWORD_OPT_RE.sub(r"\1(redacted)", text)
    return _URL_PASSWORD_RE.sub(r"\1:(redacted)@", text)
