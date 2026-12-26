"""M1: Advanced Firmware Extraction Engine.

Identifies firmware formats and embedded signatures, detects bootloaders and kernels,
safely unpacks nested archives and embedded filesystems with strict security limits
(path traversal, symlink/hardlink safety, archive-bomb protection, recursion depth,
disk-space monitoring, and timeouts), locates rootfs, detects architecture, and
produces structured extraction status and entropy analysis.
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import errno
import os
import re
import shutil
import stat
import struct
import tarfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from engine import intake
from engine.models import (
    ExtractionResult,
    ExtractionStatus,
    Finding,
    FindingClassification,
    ModuleName,
    Severity,
)
from engine.utils import (
    block_entropy_profile,
    check_disk_space,
    command_exists,
    detect_elf_arch,
    is_elf_file,
    iter_rootfs_files,
    run_cmd,
    sha256_file,
    to_rootfs_relpath,
    validate_path_within,
)

HIGH_ENTROPY_THRESHOLD = 7.5
MAX_SCAN_SIGNATURES_BYTES = 32 * 1024 * 1024
MAX_EMBEDDED_CARVES = 4
_RAW_BLOB_EXTENSIONS = {".squashfs", ".sqsh", ".jffs2", ".ubi", ".ubifs", ".cramfs", ".lzma", ".xz", ".gz", ".bz2", ".bin", ".img", ".trx"}


@dataclass
class ExtractionLimits:
    """Hard security & resource caps enforced during firmware extraction."""

    max_extracted_bytes: int = 1024 * 1024 * 1024  # 1 GiB
    max_file_size_bytes: int = 512 * 1024 * 1024  # 512 MiB (accommodates sparse x86/ARM .img images like IoTGoat)
    max_file_count: int = 50000
    max_recursion_depth: int = 4
    min_free_disk_bytes: int = 100 * 1024 * 1024  # 100 MiB
    max_compression_ratio: float = 100.0
    timeout: int = 120


@dataclass
class _ExtractionBudget:
    limits: ExtractionLimits
    extracted_bytes: int = 0
    extracted_files: int = 0
    limit_hit: Optional[str] = None
    incomplete: Optional[str] = None  # content is known to be missing, for a reason other than a limit
    warnings: list[str] = None  # type: ignore[assignment]
    file_permissions: dict[str, int] = None  # type: ignore[assignment]
    start_time: float = 0.0
    password: Optional[str] = field(default=None, repr=False)  # memory only

    def __post_init__(self) -> None:
        if self.warnings is None:
            self.warnings = []
        if self.file_permissions is None:
            self.file_permissions = {}
        if self.start_time == 0.0:
            self.start_time = time.monotonic()

    def check_timeout(self) -> bool:
        if time.monotonic() - self.start_time > self.limits.timeout:
            self.limit_hit = f"Extraction timed out after {self.limits.timeout}s"
            return True
        return False

    def reserve_file(self, size: int) -> bool:
        if self.extracted_files >= self.limits.max_file_count:
            self.limit_hit = f"Maximum file count limit ({self.limits.max_file_count}) reached"
            return False
        if size > self.limits.max_file_size_bytes:
            self.incomplete = f"a file of {size} bytes is over the size limit and was skipped"
            self.warnings.append(
                f"Skipped oversized file ({size} bytes > {self.limits.max_file_size_bytes} bytes limit)"
            )
            return False
        if self.extracted_bytes + size > self.limits.max_extracted_bytes:
            self.limit_hit = f"Maximum extracted size limit ({self.limits.max_extracted_bytes} bytes) reached"
            return False
        return True

    def record_file(self, size: int) -> None:
        self.extracted_files += 1
        self.extracted_bytes += max(0, size)


# Known embedded firmware signatures: (name, magic_bytes, category)
_SIGNATURES: list[tuple[str, bytes, str]] = [
    # Vendor firmware container headers
    ("Broadcom TRX Header", b"HDR0", "vendor_container"),
    ("D-Link SHRS Encrypted Header", b"SHRS", "encrypted_container"),
    ("SEAMA Firmware Header", b"\x5e\xa3\xa4\x17", "vendor_container"),
    ("Netgear CHK Header", b"\x2a\x23\x24\x5e", "vendor_container"),
    ("SquashFS (LE)", b"hsqs", "filesystem"),
    ("SquashFS (BE)", b"sqsh", "filesystem"),
    ("SquashFS (LZMA/Non-std)", b"shsq", "filesystem"),
    ("SquashFS (qshs)", b"qshs", "filesystem"),
    ("CramFS (LE)", b"\x45\x3d\xcd\x28", "filesystem"),
    ("CramFS (BE)", b"\x28\xcd\x3d\x45", "filesystem"),
    ("UBI Erase Counter Header", b"UBI#", "filesystem"),
    ("UBIFS Superblock", b"\x31\x18\x10\x06", "filesystem"),
    ("JFFS2 Node (LE)", b"\x85\x19\x01\xe0", "filesystem"),
    ("JFFS2 Node (BE)", b"\x19\x85\xe0\x01", "filesystem"),
    ("U-Boot Legacy uImage", b"\x27\x05\x19\x56", "kernel_or_bootloader"),
    ("Flattened Device Tree (FDT/FIT)", b"\xd0\x0d\xfe\xed", "bootloader_or_dtb"),
    ("GZIP Archive", b"\x1f\x8b\x08", "archive"),
    ("XZ Archive", b"\xfd\x37\x7a\x58\x5a\x00", "archive"),
    ("BZIP2 Archive", b"BZh", "archive"),
    ("ZIP Archive", b"PK\x03\x04", "archive"),
    ("CPIO (newc)", b"070701", "archive"),
    ("CPIO (crc)", b"070702", "archive"),
    ("ELF Binary", b"\x7fELF", "binary"),
]

_BOOTLOADER_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    ("U-Boot", re.compile(rb"U-Boot\s+(\d{4}\.\d{2}[^\x00\r\n]{0,40})")),
    ("RedBoot", re.compile(rb"RedBoot(?:\(tm\))?[^\x00\r\n]{0,40}")),
    ("Broadcom CFE", re.compile(rb"CFE version\s+[^\x00\r\n]{0,40}")),
    ("Barebox", re.compile(rb"barebox\s+\d{4}\.\d{2}[^\x00\r\n]{0,40}")),
    ("GRUB", re.compile(rb"GNU GRUB\s+version\s+[^\x00\r\n]{0,40}")),
]

_KERNEL_BANNER_RE = re.compile(rb"Linux version (\d+\.\d+\.\d+[^\x00\r\n]{0,80})")


def identify_firmware_format(firmware_path: Path) -> str:
    """Identify the primary container/filesystem format from file header magic bytes."""
    if firmware_path.is_dir():
        return "directory"
    try:
        with open(firmware_path, "rb") as handle:
            head = handle.read(2048)
    except OSError:
        return "unknown"

    if len(head) < 4:
        return "raw_binary"

    # Check exact header signatures first
    if head[:4] == b"SHRS":
        return "dlink_shrs_encrypted"
    if head[:4] == b"HDR0":
        return "broadcom_trx"
    if head[:4] == b"\x5e\xa3\xa4\x17":
        return "seama"
    if head[:4] == b"\x2a\x23\x24\x5e":
        return "netgear_chk"
    if head[:4] in (b"hsqs", b"sqsh", b"shsq", b"qshs"):
        return "squashfs"
    if head[:4] == b"UBI#" or head[:4] == b"\x31\x18\x10\x06":
        return "ubifs"
    if head[:2] in (b"\x85\x19", b"\x19\x85"):
        return "jffs2"
    if head[:4] in (b"\x45\x3d\xcd\x28", b"\x28\xcd\x3d\x45"):
        return "cramfs"
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        return "ext_fs"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if head[:6] == b"\xfd\x37\x7a\x58\x5a\x00":
        return "xz"
    if head[:3] == b"BZh":
        return "bzip2"
    if head[:6] in (b"070701", b"070702", b"070707"):
        return "cpio"
    if len(head) >= 265 and head[257:262] == b"ustar":
        return "tar"
    if head[:4] == b"\x27\x05\x19\x56":
        return "uimage"
    if head[:4] == b"\xd0\x0d\xfe\xed":
        return "fit_fdt"
    if head[:4] == b"\x7fELF":
        return "elf"
    if _has_valid_mbr_partitions(head):
        return "mbr_disk_image"

    suffix = firmware_path.suffix.lower()
    if suffix in (".tar", ".tgz", ".tbz2", ".txz"):
        return "tar"
    if suffix in (".bin", ".img", ".trx", ".chk", ".fw", ".rom"):
        return f"raw_firmware ({suffix.lstrip('.')})"
    return "raw_binary"


def scan_firmware_signatures(firmware_path: Path) -> tuple[list[dict[str, Any]], Optional[str], Optional[dict[str, Any]]]:
    """Scan firmware image for embedded headers, bootloaders, and Linux kernel metadata."""
    if not firmware_path.is_file():
        return [], None, None

    try:
        with open(firmware_path, "rb") as handle:
            data = handle.read(MAX_SCAN_SIGNATURES_BYTES)
    except OSError:
        return [], None, None

    signatures: list[dict[str, Any]] = []
    seen_sig_types: dict[str, int] = {}

    for sig_name, magic, category in _SIGNATURES:
        pos = 0
        hits_for_sig = 0
        while hits_for_sig < 3:
            idx = data.find(magic, pos)
            if idx == -1:
                break
            # Filter noisy 3-byte matches (BZh, GZIP) unless plausible
            if sig_name == "BZIP2 Archive" and (idx + 3 >= len(data) or data[idx + 3 : idx + 4] not in b"123456789"):
                pos = idx + 1
                continue
            signatures.append(
                {
                    "offset": idx,
                    "offset_hex": hex(idx),
                    "type": sig_name,
                    "category": category,
                }
            )
            seen_sig_types[sig_name] = seen_sig_types.get(sig_name, 0) + 1
            hits_for_sig += 1
            pos = idx + max(len(magic), 512)

    # Check EXT2/3/4 superblock magic at offset 1080
    if len(data) >= 1082 and data[1080:1082] == b"\x53\xef":
        signatures.append(
            {
                "offset": 1080,
                "offset_hex": hex(1080),
                "type": "EXT2/3/4 Filesystem Superblock",
                "category": "filesystem",
            }
        )

    signatures.sort(key=lambda s: s["offset"])

    # Bootloader identification
    bootloader: Optional[str] = None
    for bl_name, pattern in _BOOTLOADER_PATTERNS:
        m = pattern.search(data)
        if m:
            snippet = m.group(0).decode("ascii", errors="ignore").strip()
            bootloader = f"{bl_name} ({snippet[:80]})"
            break

    # Kernel identification (uImage header or Linux version banner)
    kernel_info: Optional[dict[str, Any]] = None
    uimage_idx = data.find(b"\x27\x05\x19\x56")
    if uimage_idx != -1 and uimage_idx + 64 <= len(data):
        hdr = data[uimage_idx : uimage_idx + 64]
        try:
            _, _, timestamp, data_size, load_addr, ep_addr, _, os_id, arch_id, img_type, comp_id = struct.unpack(
                ">IIIIIIIBBBB", hdr[:32]
            )
            img_name = hdr[32:64].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
            uimage_arch_map = {2: "ARM", 5: "MIPS", 7: "PowerPC", 3: "x86", 22: "ARM64"}
            uimage_type_map = {2: "kernel", 3: "ramdisk", 4: "multi", 5: "firmware"}
            kernel_info = {
                "format": "uImage",
                "offset": uimage_idx,
                "name": img_name or "uImage",
                "data_size": data_size,
                "arch": uimage_arch_map.get(arch_id, f"id_{arch_id}"),
                "image_type": uimage_type_map.get(img_type, f"id_{img_type}"),
                "load_address": hex(load_addr),
                "entry_point": hex(ep_addr),
                "compression_id": comp_id,
                "timestamp": timestamp,
            }
        except struct.error:
            pass

    km = _KERNEL_BANNER_RE.search(data)
    if km:
        banner = km.group(0).decode("ascii", errors="ignore").strip()
        version = km.group(1).decode("ascii", errors="ignore").split()[0]
        if kernel_info is None:
            kernel_info = {}
        kernel_info["version"] = version
        kernel_info["banner"] = banner[:160]

    return signatures[:50], bootloader, kernel_info


def _is_safe_member_name(name: str) -> bool:
    """Reject absolute paths, Windows drive letters, null bytes, and path traversal."""
    if not name or "\x00" in name:
        return False
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        return False
    # Windows drive letter like C:/...
    if len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha():
        return False
    parts = [p for p in normalized.split("/") if p]
    if any(part == ".." for part in parts):
        return False
    return True


def _safe_extract_tar(archive_path: Path, out_dir: Path, budget: _ExtractionBudget) -> bool:
    """Safely extract TAR (plain/gz/bz2/xz) enforcing traversal, symlink, and size caps."""
    try:
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                if budget.check_timeout() or budget.limit_hit:
                    break
                name = member.name
                while name.startswith("./"):
                    name = name[2:]
                if not name or name == ".":
                    continue
                if not _is_safe_member_name(name):
                    budget.warnings.append(f"Blocked unsafe tar path: {member.name!r}")
                    continue

                dest = (out_dir / name).resolve()
                if not validate_path_within(out_dir, dest):
                    budget.warnings.append(f"Blocked escaping tar path: {member.name!r}")
                    continue

                if member.issym() or member.islnk():
                    # Never materialize symlinks/hardlinks that could escape extraction sandbox
                    link_target = member.linkname
                    if link_target.startswith("/") or ".." in Path(link_target.replace("\\", "/")).parts:
                        budget.warnings.append(
                            f"Blocked unsafe link '{member.name}' -> '{link_target}'"
                        )
                    continue

                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    continue

                if member.isdir():
                    dest.mkdir(parents=True, exist_ok=True)
                    continue

                if not member.isfile():
                    continue

                if not budget.reserve_file(member.size):
                    if budget.limit_hit:
                        break
                    continue

                dest.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    continue
                written = 0
                with src, open(dest, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > budget.limits.max_file_size_bytes or (
                            budget.extracted_bytes + written > budget.limits.max_extracted_bytes
                        ):
                            budget.limit_hit = "Archive bomb or max extracted size exceeded during tar extraction"
                            break
                        dst.write(chunk)
                if budget.limit_hit:
                    try:
                        dest.unlink(missing_ok=True)
                    except OSError:
                        pass
                    break
                budget.record_file(written)
                # Preserve POSIX mode bits (SUID/SGID/world-writable) in metadata for permission auditing
                rel_key = "/" + name.replace("\\", "/").lstrip("/")
                budget.file_permissions[rel_key] = member.mode & 0o7777
            if not budget.limit_hit:
                # tarfile stops silently at a cut or damaged header; a complete archive ends in a zero block.
                tf.fileobj.seek(tf.offset)
                if tf.fileobj.read(512) != b"\x00" * 512:
                    budget.incomplete = "the TAR archive is truncated or has a damaged header"
        return True
    except (tarfile.TarError, OSError, EOFError, lzma.LZMAError, *zlib_or_bz2_errors()):
        return False


def zlib_or_bz2_errors() -> tuple[type[BaseException], ...]:
    import zlib

    return (zlib.error, ValueError)


def _safe_extract_zip(archive_path: Path, out_dir: Path, budget: _ExtractionBudget) -> bool:
    """Safely extract ZIP archives with path traversal, symlink, and zip-bomb protection."""
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if budget.check_timeout() or budget.limit_hit:
                    break
                name = info.filename
                if not name or name.endswith("/"):
                    clean = name.rstrip("/")
                    if clean and _is_safe_member_name(clean):
                        dest_dir = (out_dir / clean).resolve()
                        if validate_path_within(out_dir, dest_dir):
                            dest_dir.mkdir(parents=True, exist_ok=True)
                    continue

                if not _is_safe_member_name(name):
                    budget.warnings.append(f"Blocked unsafe zip path: {name!r}")
                    continue

                locked = bool(info.flag_bits & 0x1)
                if locked and not budget.password:
                    budget.incomplete = "ZIP archive contains password-protected entries that could not be read"
                    budget.warnings.append(f"Skipped password-protected zip entry: {name!r}")
                    continue

                # Detect Unix symlink stored in zip external_attr
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == stat.S_IFLNK:
                    budget.warnings.append(f"Blocked symlink entry in zip: {name!r}")
                    continue

                # Zip-bomb compression ratio check for large claimed uncompressed sizes
                if info.compress_size > 0 and info.file_size > 10 * 1024 * 1024:
                    ratio = info.file_size / info.compress_size
                    if ratio > budget.limits.max_compression_ratio:
                        budget.limit_hit = (
                            f"Blocked potential zip bomb '{name}' (ratio {ratio:.1f}x > "
                            f"{budget.limits.max_compression_ratio}x)"
                        )
                        break

                if not budget.reserve_file(info.file_size):
                    if budget.limit_hit:
                        break
                    continue

                dest = (out_dir / name).resolve()
                if not validate_path_within(out_dir, dest):
                    budget.warnings.append(f"Blocked escaping zip path: {name!r}")
                    continue

                dest.parent.mkdir(parents=True, exist_ok=True)
                written = 0
                try:
                    seconds_left = int(budget.limits.timeout - (time.monotonic() - budget.start_time))
                    source = intake.open_zip_entry(zf, info, archive_path, budget.password, seconds_left)
                    with source as src, open(dest, "wb") as dst:
                        while True:
                            chunk = src.read(65536)
                            if not chunk:
                                break
                            written += len(chunk)
                            if written > budget.limits.max_file_size_bytes or (
                                budget.extracted_bytes + written > budget.limits.max_extracted_bytes
                            ):
                                budget.limit_hit = "Archive bomb or max extracted size exceeded during zip extraction"
                                break
                            dst.write(chunk)
                except (RuntimeError, zipfile.BadZipFile, NotImplementedError, *zlib_or_bz2_errors()):
                    if not locked:
                        raise
                    dest.unlink(missing_ok=True)
                    budget.incomplete = "a password-protected ZIP entry could not be decrypted"
                    budget.warnings.append(f"Could not decrypt zip entry: {name!r}")
                    continue
                if budget.limit_hit:
                    try:
                        dest.unlink(missing_ok=True)
                    except OSError:
                        pass
                    break
                budget.record_file(written)
                perm_bits = (info.external_attr >> 16) & 0o7777
                if perm_bits:
                    rel_key = "/" + name.replace("\\", "/").lstrip("/")
                    budget.file_permissions[rel_key] = perm_bits
        return True
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return False


def _safe_extract_locked_7z(archive_path: Path, out_dir: Path, budget: _ExtractionBudget) -> bool:
    """Unpack a password-protected 7z after checking its listing against the usual guards."""
    limits = budget.limits
    rc, entries, _ = intake.list_7z(archive_path, budget.password, limits.timeout)
    if rc != 0:
        return False
    sizes = [int(e.get("Size") or 0) for e in entries]
    if len(entries) > limits.max_file_count or sum(sizes) > limits.max_extracted_bytes or (
        max(sizes, default=0) > limits.max_file_size_bytes
    ):
        budget.limit_hit = "Archive bomb or max extracted size exceeded in a 7z listing"
        return False
    for entry in entries:
        is_link = any(part.startswith("l") and len(part) == 10 for part in entry.get("Attributes", "").split())
        if is_link or not _is_safe_member_name(entry["Path"]):
            budget.warnings.append(f"Blocked unsafe 7z entry: {entry['Path']!r}")
            return False
    out_dir.mkdir(parents=True, exist_ok=True)
    rc, _, _ = intake.run_7z(["x", "-y", f"-o{out_dir}", str(archive_path)], budget.password, limits.timeout)
    _sanitize_extracted_tree(out_dir, budget)
    return rc == 0


def _safe_extract_cpio(archive_path: Path, out_dir: Path, budget: _ExtractionBudget) -> bool:
    """Pure-Python safe CPIO (SVR4 newc 070701 / crc 070702) extractor."""
    try:
        data = archive_path.read_bytes()
    except OSError:
        return False

    if len(data) < 110 or data[:6] not in (b"070701", b"070702"):
        return False

    pos = 0
    extracted_any = False
    reached_trailer = False
    while pos + 110 <= len(data):
        if budget.check_timeout() or budget.limit_hit:
            break
        magic = data[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            break
        try:
            mode = int(data[pos + 14 : pos + 22], 16)
            filesize = int(data[pos + 54 : pos + 62], 16)
            namesize = int(data[pos + 94 : pos + 102], 16)
        except ValueError:
            break

        name_start = pos + 110
        name_end = name_start + namesize
        if name_end > len(data):
            break
        raw_name = data[name_start:name_end].rstrip(b"\x00").decode("utf-8", errors="replace")

        if raw_name == "TRAILER!!!":
            reached_trailer = True
            break

        data_start = (name_end + 3) & ~3
        data_end = data_start + filesize
        if data_end > len(data):
            break
        pos = (data_end + 3) & ~3

        clean_name = raw_name
        while clean_name.startswith("./"):
            clean_name = clean_name[2:]
        if not clean_name or clean_name == ".":
            continue
        if not _is_safe_member_name(clean_name):
            budget.warnings.append(f"Blocked unsafe cpio path: {raw_name!r}")
            continue

        file_type = stat.S_IFMT(mode)
        dest = (out_dir / clean_name).resolve()
        if not validate_path_within(out_dir, dest):
            budget.warnings.append(f"Blocked escaping cpio path: {raw_name!r}")
            continue

        if file_type == stat.S_IFDIR:
            dest.mkdir(parents=True, exist_ok=True)
            extracted_any = True
            continue
        if file_type == stat.S_IFLNK:
            continue
        if file_type != stat.S_IFREG and file_type != 0:
            continue

        if not budget.reserve_file(filesize):
            if budget.limit_hit:
                break
            continue

        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data[data_start:data_end])
        budget.record_file(filesize)
        budget.file_permissions["/" + clean_name.replace("\\", "/").lstrip("/")] = mode & 0o7777
        extracted_any = True

    if not reached_trailer and not budget.limit_hit:
        budget.incomplete = "the CPIO archive is truncated or has a damaged header"
    return extracted_any


def _note_full_disk(exc: Exception, budget: _ExtractionBudget) -> None:
    """A full disk is our limit, not a damaged image."""
    if getattr(exc, "errno", None) == errno.ENOSPC:
        budget.limit_hit = "The scanner ran out of disk space while unpacking"


def _write_sparse(dst: Any, data: bytes) -> None:
    """Write data, leaving zero blocks as holes: disk images are mostly empty space.

    Call ``dst.truncate()`` after the last write so that a trailing hole keeps its length.
    """
    for start in range(0, len(data), 65536):
        block = data[start : start + 65536]
        if block.count(0) == len(block):
            dst.seek(len(block), os.SEEK_CUR)
        else:
            dst.write(block)


def _safe_decompress_gzip_stream(
    src_path: Path,
    dst_path: Path,
    budget: _ExtractionBudget,
) -> bool:
    """Safely decompress a gzip stream, ignoring trailing vendor metadata (e.g., OpenWrt fwtool trailer)."""
    import zlib

    written = 0
    decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
            while True:
                if budget.check_timeout():
                    break
                raw_chunk = src.read(65536)
                if not raw_chunk:
                    break
                out = decomp.decompress(raw_chunk, budget.limits.max_file_size_bytes - written + 1)
                if out:
                    written += len(out)
                    if written > budget.limits.max_file_size_bytes or (
                        budget.extracted_bytes + written > budget.limits.max_extracted_bytes
                    ):
                        budget.limit_hit = "Decompression bomb or max size limit exceeded"
                        break
                    _write_sparse(dst, out)
                if decomp.eof:
                    # Stop cleanly at gzip EOF (ignores trailing OpenWrt/vendor signature metadata)
                    break
            if not budget.limit_hit:
                tail = decomp.flush()
                if tail:
                    written += len(tail)
                    if written > budget.limits.max_file_size_bytes or (
                        budget.extracted_bytes + written > budget.limits.max_extracted_bytes
                    ):
                        budget.limit_hit = "Decompression bomb or max size limit exceeded"
                    else:
                        _write_sparse(dst, tail)
            dst.truncate()
        if budget.limit_hit:
            dst_path.unlink(missing_ok=True)
            return False
        if not decomp.eof:
            budget.incomplete = "the GZIP stream is truncated"
        return written > 0
    except Exception as exc:
        dst_path.unlink(missing_ok=True)
        _note_full_disk(exc, budget)
        return False


def _safe_decompress_stream(
    src_path: Path,
    dst_path: Path,
    opener: Any,
    budget: _ExtractionBudget,
) -> bool:
    """Safely decompress gzip/bzip2/xz stream with strict output size limits."""
    if opener is gzip.open:
        return _safe_decompress_gzip_stream(src_path, dst_path, budget)
    written = 0
    try:
        with opener(src_path, "rb") as src, open(dst_path, "wb") as dst:
            while True:
                if budget.check_timeout():
                    break
                chunk = src.read(65536)
                if not chunk:
                    break
                written += len(chunk)
                if written > budget.limits.max_file_size_bytes or (
                    budget.extracted_bytes + written > budget.limits.max_extracted_bytes
                ):
                    budget.limit_hit = "Decompression bomb or max size limit exceeded"
                    break
                _write_sparse(dst, chunk)
            dst.truncate()
        if budget.limit_hit:
            dst_path.unlink(missing_ok=True)
            return False
        return written > 0
    except Exception as exc:
        dst_path.unlink(missing_ok=True)
        _note_full_disk(exc, budget)
        return False


def _has_valid_mbr_partitions(head: bytes) -> bool:
    """Return True if the first 512 bytes contain a valid MBR signature and at least one partition entry."""
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return False
    for idx in range(4):
        entry = head[446 + idx * 16 : 462 + idx * 16]
        boot_flag, part_type = entry[0], entry[4]
        lba_start, sectors = struct.unpack("<II", entry[8:16])
        if boot_flag in (0x00, 0x80) and part_type != 0x00 and lba_start > 0 and sectors > 0:
            return True
    return False


def _parse_mbr_partitions(image_path: Path) -> list[tuple[int, int, int]]:
    """Return list of (byte_offset, byte_length, part_type) for valid MBR partitions."""
    try:
        file_size = image_path.stat().st_size
        with open(image_path, "rb") as handle:
            head = handle.read(512)
    except OSError:
        return []
    if not _has_valid_mbr_partitions(head):
        return []
    parts: list[tuple[int, int, int]] = []
    for idx in range(4):
        entry = head[446 + idx * 16 : 462 + idx * 16]
        part_type = entry[4]
        lba_start, sectors = struct.unpack("<II", entry[8:16])
        if part_type == 0 or lba_start == 0 or sectors == 0:
            continue
        offset = lba_start * 512
        length = sectors * 512
        if offset < file_size:
            parts.append((offset, min(length, file_size - offset), part_type))
    return parts


def _parse_trx_offsets(image_path: Path) -> list[int]:
    """Parse Broadcom TRX header partition offsets (up to 3 offsets at bytes 16..28)."""
    try:
        file_size = image_path.stat().st_size
        with open(image_path, "rb") as handle:
            hdr = handle.read(28)
    except OSError:
        return []
    if len(hdr) < 28 or hdr[:4] != b"HDR0":
        return []
    offsets = struct.unpack("<III", hdr[16:28])
    return sorted({off for off in offsets if 28 <= off < file_size})


def _is_escaping_symlink(root_dir: Path, link_path: Path) -> tuple[bool, bool]:
    """Classify a symlink as (is_escaping_relative, is_rootfs_absolute).

    Avoids false-positive warnings on benign embedded rootfs symlinks like
    `/bin/sh -> /bin/busybox` while still detecting relative `..` escapes out of root_dir.
    """
    try:
        raw_target = os.readlink(link_path)
    except OSError:
        return False, False
    norm_target = raw_target.replace("\\", "/")
    if norm_target.startswith("/"):
        return False, True
    try:
        resolved = (link_path.parent / raw_target).resolve()
        resolved.relative_to(root_dir.resolve())
        return False, False
    except (ValueError, OSError):
        return True, False


def _make_tree_readable(root_dir: Path) -> None:
    """Add owner read (and folder access) bits, so files stored as mode 000 are scanned and can be deleted."""
    def grant(path: str, bits: int) -> None:
        try:
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            if mode & bits != bits:
                os.chmod(path, mode | bits)
        except OSError:
            pass

    grant(str(root_dir), 0o700)
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        for names, bits in ((dirnames, 0o700), (filenames, 0o400)):
            for name in names:
                path = os.path.join(dirpath, name)
                if not os.path.islink(path):
                    grant(path, bits)


def _sanitize_extracted_tree(root_dir: Path, budget: _ExtractionBudget) -> None:
    """Remove escaping symlinks and verify file count/size caps after external tool extraction.

    When a root filesystem is located inside `root_dir`, symlink sanitization still covers
    the entire tree, while file-count and extracted-size limits are evaluated against the
    identified rootfs only (so non-rootfs boot/carve artifacts do not falsely trip limits).
    """
    _make_tree_readable(root_dir)
    rootfs = find_rootfs(root_dir)
    count_root = rootfs.resolve() if rootfs is not None else root_dir.resolve()
    total_files = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        for d in list(dirnames):
            dpath = Path(dirpath) / d
            if dpath.is_symlink():
                escaping_rel, is_abs = _is_escaping_symlink(root_dir, dpath)
                if escaping_rel:
                    budget.warnings.append(f"Removed escaping symlink directory: {dpath.name}")
                    try:
                        dpath.unlink()
                    except OSError:
                        pass
                elif is_abs:
                    # Neutralize absolute rootfs symlink quietly so no tool can follow it onto host OS
                    try:
                        dpath.unlink()
                    except OSError:
                        pass
                dirnames.remove(d)
        in_counted_root = validate_path_within(count_root, Path(dirpath).resolve())
        for f in filenames:
            fpath = Path(dirpath) / f
            if fpath.is_symlink():
                escaping_rel, is_abs = _is_escaping_symlink(root_dir, fpath)
                if escaping_rel:
                    budget.warnings.append(f"Removed escaping symlink file: {fpath.name}")
                    try:
                        fpath.unlink()
                    except OSError:
                        pass
                elif is_abs:
                    try:
                        fpath.unlink()
                    except OSError:
                        pass
                continue
            if not in_counted_root:
                continue
            try:
                sz = fpath.stat().st_size
            except OSError:
                continue
            total_files += 1
            total_bytes += sz
            if total_files > budget.limits.max_file_count:
                budget.limit_hit = f"Extracted file count exceeded limit ({budget.limits.max_file_count})"
                return
            if total_bytes > budget.limits.max_extracted_bytes:
                budget.limit_hit = f"Extracted size exceeded limit ({budget.limits.max_extracted_bytes} bytes)"
                return

    budget.extracted_files = max(budget.extracted_files, total_files)
    budget.extracted_bytes = max(budget.extracted_bytes, total_bytes)


def _score_rootfs_candidate(directory: Path) -> int:
    """Score how likely a directory is to be a Linux/embedded root filesystem."""
    markers = {"etc": 4, "bin": 3, "usr": 3, "sbin": 2, "lib": 2, "var": 1, "www": 1, "dev": 1, "proc": 1}
    score = 0
    entries: set[str] = set()
    try:
        for entry in directory.iterdir():
            try:
                if entry.is_dir() and not entry.is_symlink():
                    entries.add(entry.name)
            except OSError:
                continue
    except OSError:
        return 0
    for marker, weight in markers.items():
        if marker in entries:
            score += weight
    if "etc" not in entries or not (entries & {"bin", "usr", "sbin"}):
        return 0
    return score


def _has_populated_layout(directory: Path) -> bool:
    """True if `etc` and at least one of `bin`/`usr`/`sbin` hold something.

    Some unpack tools flatten an image (e.g. binwalk's `7z e`), leaving every file in one
    folder next to empty `etc`, `bin` and so on. Those names alone score like a real rootfs.
    """
    def populated(name: str) -> bool:
        path = directory / name
        try:
            return not path.is_symlink() and path.is_dir() and any(path.iterdir())
        except OSError:
            return False

    return populated("etc") and any(populated(name) for name in ("bin", "usr", "sbin"))


def find_rootfs(search_root: Path) -> Optional[Path]:
    """Locate the most probable root filesystem directory inside an extraction tree.

    A candidate with a populated layout beats an empty shell; then the higher marker score
    wins, and a tie keeps the first one found.
    """
    best_dir: Optional[Path] = None
    best_rank = (False, 0)
    score = _score_rootfs_candidate(search_root)
    if score > 0:
        best_dir, best_rank = search_root, (_has_populated_layout(search_root), score)

    for dirpath, dirnames, _ in os.walk(search_root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        candidate = Path(dirpath)
        score = _score_rootfs_candidate(candidate)
        if score > 0:
            rank = (_has_populated_layout(candidate), score)
            if rank > best_rank:
                best_dir, best_rank = candidate, rank
    return best_dir


def detect_architecture(rootfs_path: Path, fallback_arch: str = "unknown") -> str:
    """Detect firmware CPU architecture via ELF headers with `file` CLI fallback."""
    candidates: list[Path] = []
    for preferred in ("bin/busybox", "sbin/init", "bin/sh", "usr/bin/dropbear", "usr/sbin/uhttpd"):
        p = rootfs_path / preferred
        try:
            if p.is_file() and not p.is_symlink():
                candidates.append(p)
        except OSError:
            continue

    for bin_dir in ("bin", "sbin", "usr/bin", "usr/sbin", "lib", "usr/lib"):
        d = rootfs_path / bin_dir
        if not d.is_dir():
            continue
        try:
            for item in sorted(d.iterdir()):
                if len(candidates) >= 20:
                    break
                try:
                    if item.is_file() and not item.is_symlink() and is_elf_file(item):
                        candidates.append(item)
                except OSError:
                    continue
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
                if "aarch64" in lower or "arm64" in lower:
                    return "ARM64"
                if "arm" in lower:
                    return "ARM"
                if "mips" in lower:
                    return "MIPSEL" if "lsb" in lower else "MIPS"
                if "x86-64" in lower or "x86_64" in lower:
                    return "x86_64"
                if "intel 80386" in lower or "80386" in lower or "x86" in lower:
                    return "x86"
                if "powerpc" in lower:
                    return "PowerPC"

    return fallback_arch


def _extract_carved_slice(
    src_path: Path,
    offset: int,
    length: int,
    slice_path: Path,
    budget: _ExtractionBudget,
) -> bool:
    """Safely carve a bounded byte range [offset, offset+length) into slice_path."""
    if offset < 0 or length <= 0:
        return False
    if length > budget.limits.max_file_size_bytes:
        budget.warnings.append(
            f"Skipped carving embedded region at {hex(offset)} ({length} bytes exceeds file size limit)"
        )
        return False
    if budget.extracted_bytes + length > budget.limits.max_extracted_bytes:
        budget.limit_hit = "Maximum extracted size limit reached while carving embedded region"
        return False
    try:
        with open(src_path, "rb") as src, open(slice_path, "wb") as dst:
            src.seek(offset)
            remaining = length
            while remaining > 0:
                if budget.check_timeout():
                    slice_path.unlink(missing_ok=True)
                    return False
                chunk = src.read(min(65536, remaining))
                if not chunk:
                    break
                _write_sparse(dst, chunk)
                remaining -= len(chunk)
            dst.truncate()
        return slice_path.is_file() and slice_path.stat().st_size > 0
    except OSError as exc:
        slice_path.unlink(missing_ok=True)
        _note_full_disk(exc, budget)
        budget.incomplete = f"the region at offset {hex(offset)} could not be copied ({exc.strerror})"
        return False


def _only_unextracted_blobs(directory: Path) -> bool:
    """Return True if a directory contains ONLY raw container/compressed blobs and no analyzable files."""
    files = list(iter_rootfs_files(directory, max_files=100))
    if not files:
        return True
    for _, fpath in files:
        if fpath.stat().st_size == 0:
            continue
        if fpath.suffix.lower() not in _RAW_BLOB_EXTENSIONS:
            return False
    return True


_SQUASHFS_MAGICS = {b"hsqs": "<", b"shsq": "<", b"sqsh": ">", b"qshs": ">"}
_MAX_SQUASHFS_CHECKS = 4


def _squashfs_offsets(image_path: Path) -> list[int]:
    """Offsets of plausible SquashFS superblocks inside a wrapper image."""
    try:
        data = image_path.read_bytes()
    except OSError:
        return []
    offsets: list[int] = []
    for magic, order in _SQUASHFS_MAGICS.items():
        pos = data.find(magic)
        while pos != -1:
            if pos + 48 <= len(data):
                block_size = struct.unpack_from(order + "I", data, pos + 12)[0]
                block_log = struct.unpack_from(order + "H", data, pos + 22)[0]
                major, minor = struct.unpack_from(order + "HH", data, pos + 28)
                if (major == 4 and 12 <= block_log <= 20 and block_size == 1 << block_log) or (
                    major in (2, 3) and minor <= 1
                ):
                    offsets.append(pos)
            pos = data.find(magic, pos + 1)
    return sorted(offsets)


def _check_squashfs_integrity(image_path: Path, work_dir: Path, budget: _ExtractionBudget) -> None:
    """Mark the extraction incomplete if an embedded SquashFS cannot be fully unpacked.

    General-purpose extractors (binwalk, 7z) do not report a failed or partial SquashFS
    unpack, so each embedded filesystem is unpacked once more into a throwaway folder.
    """
    tools = [t for t in ("unsquashfs", "sasquatch") if command_exists(t)]
    if not tools or not image_path.is_file():
        return
    for offset in _squashfs_offsets(image_path)[:_MAX_SQUASHFS_CHECKS]:
        if budget.limit_hit or budget.check_timeout():
            return
        scratch = work_dir / f"_verify_{offset:x}"
        scratch.mkdir(parents=True, exist_ok=True)
        try:
            slice_file = scratch / "image.sqfs"
            if not _extract_carved_slice(image_path, offset, image_path.stat().st_size - offset, slice_file, budget):
                continue
            for tool in tools:
                rc, _, _ = run_cmd([tool, "-d", str(scratch / f"{tool}-root"), str(slice_file)], timeout=budget.limits.timeout)
                if rc in (0, 2):
                    break
            else:
                budget.incomplete = (
                    f"the SquashFS filesystem at offset {hex(offset)} is damaged or unsupported "
                    "and may only be partly unpacked"
                )
        finally:
            shutil.rmtree(scratch, ignore_errors=True)


def _extract_recursive(
    target_path: Path,
    out_dir: Path,
    budget: _ExtractionBudget,
    depth: int = 0,
    signatures: Optional[list[dict[str, Any]]] = None,
) -> tuple[str, bool]:
    """Attempt layered extraction using stdlib, offset-carving, and Linux firmware tools."""
    if depth > budget.limits.max_recursion_depth or budget.check_timeout() or budget.limit_hit:
        if depth > budget.limits.max_recursion_depth:
            budget.warnings.append(f"Reached max recursion depth ({budget.limits.max_recursion_depth})")
        return "none", False

    fmt = identify_firmware_format(target_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    tool_used = "none"
    extracted = False

    # 0. Encrypted vendor wrapper (e.g., D-Link SHRS) — fail honestly instead of guessing
    if fmt == "dlink_shrs_encrypted":
        budget.warnings.append(
            "Detected D-Link SHRS encrypted firmware header; decryption key is required before static extraction."
        )
        return "none", False

    # 1. Pure-Python safe handlers for standard archives, CPIO, MBR disk images, & Broadcom TRX
    with open(target_path, "rb") as handle:
        is_7z = handle.read(6) == intake.SEVENZIP_MAGIC
    if is_7z and intake.is_locked_7z(target_path):
        # Never fall through to the general tools: they would stop to ask for a password.
        if budget.password and _safe_extract_locked_7z(target_path, out_dir / "7z-locked", budget):
            tool_used, extracted = "7z_password", True
        else:
            budget.incomplete = "the password-protected 7z archive could not be opened"
            return "none", False
    elif fmt == "zip" or zipfile.is_zipfile(target_path):
        if _safe_extract_zip(target_path, out_dir, budget):
            tool_used, extracted = "zipfile", True
        elif fmt == "zip":
            budget.incomplete = "the ZIP archive could not be read completely"
    elif fmt == "tar" or (fmt in ("gzip", "bzip2", "xz") and tarfile.is_tarfile(target_path)):
        if _safe_extract_tar(target_path, out_dir, budget):
            tool_used, extracted = "tarfile", True
        else:
            budget.incomplete = "the TAR archive could not be read completely"
    elif fmt == "cpio":
        if _safe_extract_cpio(target_path, out_dir, budget):
            tool_used, extracted = "cpio_py", True
    elif fmt == "mbr_disk_image":
        parts = _parse_mbr_partitions(target_path)

        def _mbr_partition_priority(part: tuple[int, int, int]) -> tuple[int, int]:
            p_off, _, p_type = part
            try:
                with open(target_path, "rb") as fh:
                    fh.seek(p_off)
                    magic = fh.read(4)
            except OSError:
                magic = b""
            # 0: SquashFS magic, 1: Linux (0x83), 2: FAT/EFI boot partitions, 3: everything else
            if magic in (b"hsqs", b"sqsh", b"shsq", b"qshs"):
                return (0, p_off)
            if p_type == 0x83:
                return (1, p_off)
            if p_type in (0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E, 0x0F, 0xEF):
                return (2, p_off)
            return (3, p_off)

        ordered_parts = sorted(parts, key=_mbr_partition_priority)
        for p_idx, (p_off, p_len, _) in enumerate(ordered_parts[:MAX_EMBEDDED_CARVES]):
            if budget.check_timeout() or budget.limit_hit:
                break
            slice_file = out_dir / f"_mbr_part_{p_idx}.img"
            if _extract_carved_slice(target_path, p_off, p_len, slice_file, budget):
                sub_dir = out_dir / f"mbr_part_{p_idx}"
                sub_tool, sub_ok = _extract_recursive(slice_file, sub_dir, budget, depth + 1)
                slice_file.unlink(missing_ok=True)
                if sub_ok:
                    extracted = True
                    tool_used = f"mbr+{sub_tool}" if tool_used == "none" else f"{tool_used}+{sub_tool}"
                    if find_rootfs(out_dir) is not None:
                        break
    elif fmt == "broadcom_trx":
        trx_offsets = _parse_trx_offsets(target_path)
        fw_size = target_path.stat().st_size
        for t_idx, off in enumerate(trx_offsets[:MAX_EMBEDDED_CARVES]):
            if budget.check_timeout() or budget.limit_hit:
                break
            next_off = trx_offsets[t_idx + 1] if t_idx + 1 < len(trx_offsets) else fw_size
            slice_file = out_dir / f"_trx_part_{t_idx}.bin"
            if _extract_carved_slice(target_path, off, next_off - off, slice_file, budget):
                sub_dir = out_dir / f"trx_part_{t_idx}"
                sub_tool, sub_ok = _extract_recursive(slice_file, sub_dir, budget, depth + 1)
                slice_file.unlink(missing_ok=True)
                if sub_ok:
                    extracted = True
                    tool_used = f"trx+{sub_tool}" if tool_used == "none" else f"{tool_used}+{sub_tool}"
                    if find_rootfs(out_dir) is not None:
                        break
    elif fmt in ("gzip", "bzip2", "xz"):
        opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[fmt]
        inner_name = target_path.stem or "decompressed.bin"
        inner_path = out_dir / inner_name
        if _safe_decompress_stream(target_path, inner_path, opener, budget):
            tool_used, extracted = f"{fmt}_py", True
            if depth + 1 <= budget.limits.max_recursion_depth:
                nested_dir = out_dir / "_nested"
                sub_tool, sub_ok = _extract_recursive(inner_path, nested_dir, budget, depth + 1)
                if sub_ok:
                    tool_used = f"{tool_used}+{sub_tool}"
                    if find_rootfs(nested_dir) is not None:
                        inner_path.unlink(missing_ok=True)
        elif not budget.limit_hit:
            budget.incomplete = f"the {fmt.upper()} stream is damaged"

    # 2. Filesystem-specific external tools (Linux / WSL2 / Docker)
    if not extracted and fmt == "squashfs":
        sq_errors: list[str] = []
        for sq_tool in ("unsquashfs", "sasquatch"):
            if command_exists(sq_tool):
                sq_out = out_dir / f"{sq_tool}-root"
                cmd = [sq_tool, "-no-xattrs", "-d", str(sq_out), str(target_path)] if sq_tool == "unsquashfs" else [sq_tool, "-d", str(sq_out), str(target_path)]
                rc, _, stderr = run_cmd(cmd, timeout=budget.limits.timeout)
                # Note: unprivileged unsquashfs exits with rc=2 when skipping /dev/* character device nodes
                # while successfully extracting all regular files.
                if rc in (0, 2) and sq_out.exists() and not _only_unextracted_blobs(sq_out):
                    tool_used, extracted = sq_tool, True
                    _sanitize_extracted_tree(sq_out, budget)
                    break
                if rc == 124:
                    budget.limit_hit = stderr
                    break
                sq_errors.append(f"{sq_tool}(rc={rc}): {(stderr or '').strip()[:100]}")
        if not extracted and not budget.limit_hit:
            missing_note = " (sasquatch not installed for vendor-modified SquashFS)" if not command_exists("sasquatch") else ""
            budget.warnings.append(f"SquashFS extraction failed{missing_note}: {'; '.join(sq_errors) or 'no extractor installed'}")

    if not extracted and fmt == "jffs2":
        if command_exists("jefferson"):
            jf_out = out_dir / "jffs2-root"
            rc, _, stderr = run_cmd(["jefferson", "-d", str(jf_out), str(target_path)], timeout=budget.limits.timeout)
            if rc == 0 and jf_out.exists() and not _only_unextracted_blobs(jf_out):
                tool_used, extracted = "jefferson", True
                _sanitize_extracted_tree(jf_out, budget)
            elif rc == 124:
                budget.limit_hit = stderr
            else:
                budget.warnings.append(f"JFFS2 extraction via jefferson failed (rc={rc}): {(stderr or '').strip()[:120]}")
        else:
            budget.warnings.append("JFFS2 filesystem detected, but 'jefferson' extractor is not installed.")

    if not extracted and fmt == "ubifs":
        if command_exists("ubireader_extract_files"):
            ubi_out = out_dir / "ubifs-root"
            rc, _, stderr = run_cmd(
                ["ubireader_extract_files", "-o", str(ubi_out), str(target_path)],
                timeout=budget.limits.timeout,
            )
            if rc == 0 and ubi_out.exists() and not _only_unextracted_blobs(ubi_out):
                tool_used, extracted = "ubireader", True
                _sanitize_extracted_tree(ubi_out, budget)
            elif rc == 124:
                budget.limit_hit = stderr
            else:
                budget.warnings.append(f"UBIFS extraction failed (rc={rc}): {(stderr or '').strip()[:120]}")
        else:
            budget.warnings.append("UBIFS/UBI filesystem detected, but 'ubireader_extract_files' is not installed.")

    if not extracted and fmt == "ext_fs":
        if command_exists("debugfs"):
            ext_out = out_dir / "ext-root"
            ext_out.mkdir(parents=True, exist_ok=True)
            rc, _, stderr = run_cmd(
                ["debugfs", "-R", f"rdump / {ext_out}", str(target_path)],
                timeout=budget.limits.timeout,
            )
            if rc == 0 and not _only_unextracted_blobs(ext_out):
                tool_used, extracted = "debugfs", True
                _sanitize_extracted_tree(ext_out, budget)
            elif rc == 124:
                budget.limit_hit = stderr
        if not extracted and command_exists("7z") and not budget.limit_hit:
            ext_out = out_dir / "ext-7z"
            ext_out.mkdir(parents=True, exist_ok=True)
            rc, _, _ = run_cmd(["7z", "x", "-y", f"-o{ext_out}", str(target_path)], timeout=budget.limits.timeout)
            if rc == 0 and not _only_unextracted_blobs(ext_out):
                tool_used, extracted = "7z", True
                _sanitize_extracted_tree(ext_out, budget)

    if not extracted and fmt == "cramfs":
        if command_exists("cramfsck"):
            cr_out = out_dir / "cramfs-root"
            rc, _, stderr = run_cmd(["cramfsck", "-x", str(cr_out), str(target_path)], timeout=budget.limits.timeout)
            if rc == 0 and cr_out.exists():
                tool_used, extracted = "cramfsck", True
                _sanitize_extracted_tree(cr_out, budget)
            elif rc == 124:
                budget.limit_hit = stderr

    # 3. General-purpose firmware extractors (unblob -> binwalk -> 7z)
    if not extracted and command_exists("unblob") and not budget.limit_hit:
        unblob_out = out_dir / "unblob"
        unblob_out.mkdir(parents=True, exist_ok=True)
        rc, _, stderr = run_cmd(
            ["unblob", "--extract-dir", str(unblob_out), str(target_path)],
            timeout=budget.limits.timeout,
        )
        if rc == 0 and not _only_unextracted_blobs(unblob_out):
            tool_used, extracted = "unblob", True
            _sanitize_extracted_tree(unblob_out, budget)
        elif rc == 124:
            budget.limit_hit = stderr

    if not extracted and command_exists("binwalk") and not budget.limit_hit:
        binwalk_out = out_dir / "binwalk"
        binwalk_out.mkdir(parents=True, exist_ok=True)
        prev_files = budget.extracted_files
        prev_bytes = budget.extracted_bytes
        rc, _, stderr = run_cmd(
            ["binwalk", "-Me", f"--depth={budget.limits.max_recursion_depth}", "-C", str(binwalk_out), str(target_path)],
            timeout=budget.limits.timeout,
        )
        if rc == 124:
            budget.limit_hit = stderr
        elif rc == 0:
            _sanitize_extracted_tree(binwalk_out, budget)
            if budget.limit_hit and find_rootfs(binwalk_out) is None:
                hit_reason = budget.limit_hit
                shutil.rmtree(binwalk_out, ignore_errors=True)
                budget.extracted_files = prev_files
                budget.extracted_bytes = prev_bytes
                budget.limit_hit = None
                budget.warnings.append(
                    f"Discarded binwalk output after hitting resource limit without finding a rootfs ({hit_reason}); continuing extraction."
                )
            elif find_rootfs(binwalk_out) is not None or not _only_unextracted_blobs(binwalk_out):
                tool_used, extracted = "binwalk", True
        else:
            shutil.rmtree(binwalk_out, ignore_errors=True)

    if not extracted and command_exists("7z") and not budget.limit_hit:
        sz_out = out_dir / "7z"
        sz_out.mkdir(parents=True, exist_ok=True)
        rc, _, _ = run_cmd(["7z", "x", "-y", f"-o{sz_out}", str(target_path)], timeout=budget.limits.timeout)
        if rc == 0 and not _only_unextracted_blobs(sz_out):
            tool_used, extracted = "7z", True
            _sanitize_extracted_tree(sz_out, budget)

    if extracted and tool_used in ("unblob", "binwalk", "7z"):
        if fmt == "squashfs":
            budget.incomplete = "the SquashFS tools failed and only a fallback tool could unpack the image"
        else:
            _check_squashfs_integrity(target_path, out_dir, budget)

    # 4. Bounded embedded-offset carving when a vendor header wraps an embedded filesystem/archive.
    # Never carve raw bytes inside an archive (ZIP/TAR/CPIO) that was already unpacked.
    unpacked_archive = extracted and tool_used in ("zipfile", "tarfile", "cpio_py", "7z_password")
    if (
        not unpacked_archive
        and find_rootfs(out_dir) is None
        and depth + 1 <= budget.limits.max_recursion_depth
        and not budget.limit_hit
    ):
        sigs = signatures if signatures is not None else scan_firmware_signatures(target_path)[0]
        fw_size = target_path.stat().st_size if target_path.is_file() else 0
        carvable = [
            s
            for s in sigs
            if s.get("offset", 0) > 0
            and s.get("category") in ("filesystem", "archive")
            and "BZIP2" not in s.get("type", "")
        ]
        # Prefer SquashFS signatures first, then other filesystems (JFFS2/CramFS/UBIFS/EXT), then archives
        carvable.sort(
            key=lambda s: (
                0 if "SquashFS" in s.get("type", "") else (1 if s.get("category") == "filesystem" else 2),
                s["offset"],
            )
        )
        for c_idx, sig in enumerate(carvable[:MAX_EMBEDDED_CARVES]):
            if budget.check_timeout() or budget.limit_hit:
                break
            off = int(sig["offset"])
            slice_len = fw_size - off
            if slice_len <= 0:
                continue
            slice_file = out_dir / f"_carved_{c_idx}_{hex(off)}.bin"
            if _extract_carved_slice(target_path, off, slice_len, slice_file, budget):
                sub_dir = out_dir / f"carved_{c_idx}_{hex(off)}"
                incomplete_before = budget.incomplete
                sub_tool, sub_ok = _extract_recursive(slice_file, sub_dir, budget, depth + 1)
                slice_file.unlink(missing_ok=True)
                if not sub_ok:
                    budget.incomplete = incomplete_before  # a chance signature match, not a real archive
                if sub_ok:
                    extracted = True
                    tool_used = f"carve+{sub_tool}" if tool_used == "none" else f"{tool_used}+carve+{sub_tool}"
                    if find_rootfs(out_dir) is not None:
                        break

    # 5. Nested container extraction if rootfs not yet visible (including vendor .bin/.img inside unpacked archives)
    if extracted and find_rootfs(out_dir) is None and depth + 1 <= budget.limits.max_recursion_depth and not budget.limit_hit:
        _nested_formats = {
            "zip",
            "tar",
            "gzip",
            "bzip2",
            "xz",
            "cpio",
            "squashfs",
            "jffs2",
            "ubifs",
            "cramfs",
            "ext_fs",
            "mbr_disk_image",
            "broadcom_trx",
            "seama",
            "netgear_chk",
            "uimage",
            "fit_fdt",
            "dlink_shrs_encrypted",
        }
        _vendor_fw_suffixes = {".bin", ".img", ".trx", ".chk", ".fw", ".rom", ".seama"}
        nested_candidates: list[Path] = []
        for _, fpath in iter_rootfs_files(out_dir, max_files=500):
            inner_fmt = identify_firmware_format(fpath)
            if (
                inner_fmt in _nested_formats
                or inner_fmt.startswith("raw_firmware")
                or fpath.suffix.lower() in _vendor_fw_suffixes
            ):
                nested_candidates.append(fpath)
            if len(nested_candidates) >= MAX_EMBEDDED_CARVES * 2:
                break
        # Try largest firmware images first (e.g. main .bin inside a release ZIP before tiny metadata files)
        nested_candidates.sort(key=lambda p: p.stat().st_size if p.is_file() else 0, reverse=True)
        for idx, nested_file in enumerate(nested_candidates[:MAX_EMBEDDED_CARVES]):
            if budget.limit_hit or budget.check_timeout():
                break
            nested_out = out_dir / f"_nested_{depth + 1}_{idx}"
            sub_tool, sub_ok = _extract_recursive(nested_file, nested_out, budget, depth + 1)
            if sub_ok and sub_tool != "none":
                tool_used = f"{tool_used}+{sub_tool}"
                if find_rootfs(out_dir) is not None:
                    break

    return tool_used, extracted


def _remap_permissions_to_rootfs(
    raw_perms: dict[str, int],
    extract_dir: Path,
    rootfs: Path,
) -> dict[str, int]:
    """Normalize captured archive permissions to rootfs-relative POSIX paths."""
    remapped: dict[str, int] = {}
    try:
        prefix = "/" + os.path.relpath(str(rootfs), str(extract_dir)).replace("\\", "/").strip("./")
    except ValueError:
        prefix = "/"
    for rel_key, mode in raw_perms.items():
        norm = "/" + rel_key.lstrip("/")
        if prefix != "/" and norm.startswith(prefix + "/"):
            remapped[norm[len(prefix) :]] = mode
        else:
            remapped[norm] = mode
    return remapped


def extract(
    firmware_path: str,
    output_dir: str,
    timeout: int = 120,
    limits: Optional[ExtractionLimits] = None,
    *,
    password: Optional[str] = None,
) -> ExtractionResult:
    """Extract a firmware image (or inspect an already-extracted rootfs directory).

    Preserves the canonical M1 signature `extract(firmware_path, output_dir, timeout=120)`.
    """
    t0 = time.monotonic()
    fw_path = Path(firmware_path).resolve()
    out_dir = Path(output_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    findings: list[Finding] = []

    if not fw_path.exists():
        raise FileNotFoundError(f"Firmware target not found: {fw_path}")

    eff_limits = limits or ExtractionLimits(timeout=timeout)
    if limits is None:
        eff_limits.timeout = timeout

    # Fast path: target is already a directory (e.g., tests/fixtures/mock_rootfs or manual unpack)
    if fw_path.is_dir():
        rootfs = find_rootfs(fw_path) or fw_path
        file_list = [rel for rel, _ in iter_rootfs_files(rootfs, max_files=eff_limits.max_file_count)]
        total_bytes = sum(
            (rootfs / rel.lstrip("/")).stat().st_size
            for rel in file_list
            if (rootfs / rel.lstrip("/")).is_file()
        )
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
            status=ExtractionStatus.EXTRACTED if file_list else ExtractionStatus.FAILED,
            status_reason=None if file_list else "Directory contains no files.",
            has_usable_rootfs=bool(file_list),
            firmware_format="directory",
            total_extracted_bytes=total_bytes,
            extraction_duration_s=round(time.monotonic() - t0, 3),
        )

    # Disk space safety check
    has_space, free_bytes = check_disk_space(out_dir, eff_limits.min_free_disk_bytes)
    if not has_space:
        reason = (
            f"Insufficient disk space ({free_bytes // (1024 * 1024)} MiB free; "
            f"requires >= {eff_limits.min_free_disk_bytes // (1024 * 1024)} MiB)"
        )
        findings.append(
            Finding(
                module=ModuleName.EXTRACTOR,
                type="extraction_failed",
                severity=Severity.INFO,
                title="Firmware extraction aborted due to low disk space",
                file=fw_path.name,
                evidence=reason,
                classification=FindingClassification.INFORMATIONAL.value,
                recommendation="Free disk space in the workspace volume and retry the scan.",
            )
        )
        return ExtractionResult(
            firmware_path=str(fw_path),
            extract_dir=str(out_dir),
            rootfs_path=None,
            arch="unknown",
            file_count=0,
            file_list=[],
            extraction_tool="none",
            findings=findings,
            status=ExtractionStatus.FAILED,
            status_reason=reason,
            firmware_format=identify_firmware_format(fw_path),
            extraction_duration_s=round(time.monotonic() - t0, 3),
        )

    # 1. Identify format, hash, signatures, bootloader, kernel, and entropy profile
    fw_sha256 = sha256_file(fw_path)
    fw_format = identify_firmware_format(fw_path)
    signatures, bootloader, kernel_info = scan_firmware_signatures(fw_path)
    avg_entropy, entropy_sections = block_entropy_profile(fw_path)
    is_high_entropy = avg_entropy >= HIGH_ENTROPY_THRESHOLD or fw_format == "dlink_shrs_encrypted"

    # 2. Safe layered extraction
    budget = _ExtractionBudget(limits=eff_limits, password=password)
    extraction_tool, extracted_ok = _extract_recursive(fw_path, out_dir, budget, depth=0, signatures=signatures)

    # Emit security warnings for blocked traversal/links vs informational tool diagnostics
    for warn in budget.warnings[:10]:
        is_sec_block = warn.startswith(("Blocked", "Removed escaping"))
        findings.append(
            Finding(
                module=ModuleName.EXTRACTOR,
                type="extraction_security_warning" if is_sec_block else "extraction_diagnostic",
                severity=Severity.MEDIUM if is_sec_block else Severity.INFO,
                title=(
                    "Suspicious or unsafe archive entry blocked during extraction"
                    if is_sec_block
                    else "Firmware extraction tool diagnostic"
                ),
                file=fw_path.name,
                evidence=warn,
                classification=(
                    FindingClassification.SUSPICIOUS_INDICATOR.value
                    if is_sec_block
                    else FindingClassification.INFORMATIONAL.value
                ),
                recommendation=(
                    "Inspect the firmware container for path traversal, symlink escape, or malformed archive structures."
                    if is_sec_block
                    else "Run inside Docker or WSL2 with full Linux extraction utilities (sasquatch, jefferson, ubi_reader, unsquashfs, binwalk)."
                ),
            )
        )

    if is_high_entropy:
        findings.append(
            Finding(
                module=ModuleName.EXTRACTOR,
                type="encrypted_or_packed_firmware",
                severity=Severity.INFO,
                title="High-entropy firmware image (possibly encrypted or compressed)",
                file=fw_path.name,
                evidence=f"Average Shannon entropy = {avg_entropy:.3f}/8.0 (threshold {HIGH_ENTROPY_THRESHOLD})",
                classification=FindingClassification.INFORMATIONAL.value,
                recommendation="Verify whether firmware is encrypted or packed with a proprietary header before static filesystem analysis.",
            )
        )

    # 3. Locate rootfs and evaluate extraction integrity & status
    rootfs = find_rootfs(out_dir) if extracted_ok else None
    all_extracted = [rel for rel, _ in iter_rootfs_files(out_dir, max_files=eff_limits.max_file_count)]

    if rootfs is not None:
        # Once a rootfs is found, count only its files/bytes towards the extraction limit.
        file_list: list[str] = []
        rootfs_bytes = 0
        for rel, fpath in iter_rootfs_files(rootfs, max_files=eff_limits.max_file_count + 1):
            if len(file_list) >= eff_limits.max_file_count:
                budget.limit_hit = f"Extracted file count exceeded limit ({eff_limits.max_file_count})"
                break
            file_list.append(rel)
            try:
                rootfs_bytes += fpath.stat().st_size
            except OSError:
                pass
        if rootfs_bytes > eff_limits.max_extracted_bytes:
            budget.limit_hit = f"Extracted size exceeded limit ({eff_limits.max_extracted_bytes} bytes)"
        elif (
            budget.limit_hit
            # Only the "Extracted ..." limits are re-measured above for the rootfs alone. Any other
            # limit (zip bomb, reader size/count cap, timeout) means content was left out.
            and budget.limit_hit.startswith("Extracted ")
            and len(file_list) <= eff_limits.max_file_count
            and rootfs_bytes <= eff_limits.max_extracted_bytes
        ):
            budget.limit_hit = None

        fallback_arch = (kernel_info or {}).get("arch", "unknown")
        arch = detect_architecture(rootfs, fallback_arch=fallback_arch)
        if budget.limit_hit or budget.incomplete:
            status = ExtractionStatus.PARTIAL
            status_reason = (
                f"Root filesystem found, but extraction hit safety limit: {budget.limit_hit}"
                if budget.limit_hit
                else f"Root filesystem found, but extraction was incomplete: {budget.incomplete}"
            )
            findings.append(
                Finding(
                    module=ModuleName.EXTRACTOR,
                    type="extraction_partial",
                    severity=Severity.INFO,
                    title="Firmware extraction completed only partially",
                    file=fw_path.name,
                    evidence=status_reason,
                    classification=FindingClassification.INFORMATIONAL.value,
                    recommendation="Unpack the unreadable parts manually (password, damaged filesystem or size limit) and scan again.",
                )
            )
        else:
            status = ExtractionStatus.EXTRACTED
            status_reason = None

        perms = _remap_permissions_to_rootfs(budget.file_permissions, out_dir, rootfs)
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
            status=status,
            status_reason=status_reason,
            has_usable_rootfs=True,
            firmware_format=fw_format,
            signatures=signatures,
            bootloader=bootloader,
            kernel_info=kernel_info,
            entropy_sections=entropy_sections,
            total_extracted_bytes=rootfs_bytes,
            extraction_duration_s=round(time.monotonic() - t0, 3),
            sha256=fw_sha256,
            warnings=budget.warnings,
            file_permissions=perms,
        )

    # Partial case: analyzable files were extracted, but no standard Linux rootfs was found
    if extracted_ok and all_extracted and not _only_unextracted_blobs(out_dir):
        reason = (
            budget.limit_hit
            or budget.incomplete
            or "Files were extracted, but no standard Linux root filesystem (/etc + /bin|/sbin|/usr) was identified."
        )
        findings.append(
            Finding(
                module=ModuleName.EXTRACTOR,
                type="extraction_incomplete",
                severity=Severity.INFO,
                title="No standard root filesystem identified (partial extraction)",
                file=fw_path.name,
                evidence=f"Extracted {len(all_extracted)} file(s) via {extraction_tool}; format={fw_format}; {reason}",
                classification=FindingClassification.INFORMATIONAL.value,
                recommendation="Inspect extracted blobs manually or run inside Linux/WSL2/Docker with squashfs-tools, unblob, and binwalk.",
            )
        )
        arch = detect_architecture(out_dir, fallback_arch=(kernel_info or {}).get("arch", "unknown"))
        return ExtractionResult(
            firmware_path=str(fw_path),
            extract_dir=str(out_dir),
            rootfs_path=str(out_dir),
            arch=arch,
            file_count=len(all_extracted),
            file_list=all_extracted,
            entropy_avg=avg_entropy,
            is_encrypted_or_packed=is_high_entropy,
            extraction_tool=extraction_tool,
            findings=findings,
            status=ExtractionStatus.PARTIAL,
            status_reason=reason,
            firmware_format=fw_format,
            signatures=signatures,
            bootloader=bootloader,
            kernel_info=kernel_info,
            entropy_sections=entropy_sections,
            total_extracted_bytes=budget.extracted_bytes,
            extraction_duration_s=round(time.monotonic() - t0, 3),
            sha256=fw_sha256,
            warnings=budget.warnings,
            file_permissions=budget.file_permissions,
        )

    # Failed case: nothing usable extracted
    if budget.limit_hit or budget.incomplete:
        reason = budget.limit_hit or budget.incomplete
    elif fw_format == "dlink_shrs_encrypted" or (is_high_entropy and fw_format.startswith("raw_")):
        wrapper = "D-Link SHRS header, " if fw_format == "dlink_shrs_encrypted" else ""
        reason = (
            f"This firmware looks encrypted ({wrapper}entropy={avg_entropy:.3f}/8.0) and nothing could be unpacked. "
            "It cannot be read without the maker's key. This is not a safe result."
        )
    elif is_high_entropy:
        reason = (
            f"Firmware image appears encrypted or strongly compressed (entropy={avg_entropy:.3f}/8.0) "
            f"and could not be extracted (format={fw_format})."
        )
    else:
        diag = f" Diagnostics: {'; '.join(budget.warnings[:3])}" if budget.warnings else ""
        reason = (
            f"No usable root filesystem or extractable container found (format={fw_format}, "
            f"tool_used={extraction_tool}). Linux extraction utilities (unblob/binwalk/unsquashfs/sasquatch/jefferson) may be required.{diag}"
        )

    findings.append(
        Finding(
            module=ModuleName.EXTRACTOR,
            type="extraction_incomplete",
            severity=Severity.INFO,
            title="Root filesystem could not be automatically extracted",
            file=fw_path.name,
            evidence=reason,
            classification=FindingClassification.INFORMATIONAL.value,
            recommendation="Run inside WSL2/Docker with unblob, binwalk, and squashfs-tools installed, or check whether the firmware is encrypted.",
        )
    )
    return ExtractionResult(
        firmware_path=str(fw_path),
        extract_dir=str(out_dir),
        rootfs_path=None,
        arch=(kernel_info or {}).get("arch", "unknown"),
        file_count=0,
        file_list=[],
        entropy_avg=avg_entropy,
        is_encrypted_or_packed=is_high_entropy,
        extraction_tool=extraction_tool,
        findings=findings,
        status=ExtractionStatus.FAILED,
        status_reason=reason,
        firmware_format=fw_format,
        signatures=signatures,
        bootloader=bootloader,
        kernel_info=kernel_info,
        entropy_sections=entropy_sections,
        total_extracted_bytes=0,
        extraction_duration_s=round(time.monotonic() - t0, 3),
        sha256=fw_sha256,
        warnings=budget.warnings,
    )
