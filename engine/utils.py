"""Shared safety, subprocess, ELF, entropy, and path utilities for M1-M5."""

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
from typing import Iterator, Optional

ELF_MAGIC = b"\x7fELF"

# Standard ELF e_machine values -> normalized architecture names
_ELF_MACHINE_MAP = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")


def command_exists(binary: str) -> bool:
    """Return True if an external CLI binary is available on PATH."""
    return shutil.which(binary) is not None


def detect_available_tools() -> dict[str, bool]:
    """Inspect host/container for external firmware analysis binaries and optional Python libs."""
    tools = {
        "unblob": command_exists("unblob"),
        "binwalk": command_exists("binwalk"),
        "file": command_exists("file"),
        "strings": command_exists("strings"),
        "checksec": command_exists("checksec"),
        "r2": command_exists("r2") or command_exists("radare2"),
    }
    for pkg in ("lief", "cryptography", "weasyprint"):
        try:
            __import__(pkg)
            tools[pkg] = True
        except Exception:
            tools[pkg] = False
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
    root = Path(rootfs_path).resolve()
    candidate = (root / rel_path.lstrip("/\\")).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    if not candidate.exists():
        return None
    return candidate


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
        # Prune symlinked directories to avoid traversal loops
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if max_size_bytes is not None:
                try:
                    if fpath.stat().st_size > max_size_bytes:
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
        return cleaned[:4] + "**** (redacted)"
    return f"{cleaned[:visible_prefix]}...****...{cleaned[-visible_suffix:]} (redacted)"
