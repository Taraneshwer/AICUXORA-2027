"""Upload intake: refuse files that are not firmware, and open password-protected archives.

A password is held in memory only. It reaches 7z on standard input, never as a process
argument, and no function here logs it or puts it into a message.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

SUPPORTED_EXTENSIONS: tuple[str, ...] = (
    ".bin", ".img", ".image", ".fw", ".rom", ".trx", ".chk", ".seama",
    ".squashfs", ".sqsh", ".sqfs", ".jffs2", ".ubi", ".ubifs", ".cramfs",
    ".cpio", ".tar", ".tgz", ".tbz2", ".txz", ".gz", ".bz2", ".xz", ".lzma", ".zst", ".zip", ".7z",
    ".dav", ".pak", ".upd",
)

SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"
_HEAD_BYTES = 8192
_ACCEPTED = "FirmScope accepts firmware images (such as .bin, .img, .trx) and archives (such as .zip, .tar, .gz, .7z)."
_AES_METHOD = 99
_PASSWORD_TEST_TIMEOUT_S = 120


@dataclass(frozen=True)
class IntakeResult:
    ok: bool
    code: Optional[str] = None
    detail: Optional[str] = None


_OK = IntakeResult(True)


def _unsupported(what: str) -> IntakeResult:
    return IntakeResult(False, "unsupported_format", f"{what}; {_ACCEPTED}")


def _base_name(filename: str) -> str:
    return Path(str(filename).replace("\\", "/")).name.strip()


def check_name(filename: str) -> IntakeResult:
    """Name check only. A name without an extension is decided later by its content."""
    suffix = Path(_base_name(filename)).suffix.lower()
    if not suffix or suffix in SUPPORTED_EXTENSIONS:
        return _OK
    shown = suffix if len(suffix) <= 12 and suffix.isprintable() else "of this kind"
    return _unsupported(f"Files {shown} are not supported")


def _is_pe_program(path: Path, head: bytes) -> bool:
    if head[:2] != b"MZ" or len(head) < 64:
        return False
    with open(path, "rb") as handle:
        handle.seek(int.from_bytes(head[60:64], "little"))
        return handle.read(4) == b"PE\x00\x00"


def _is_mp3_stream(head: bytes) -> bool:
    """Three MPEG-1 layer III frames in a row (MP3 data with no ID3 tag)."""
    bitrates = (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0)
    offset = 0
    for _ in range(3):
        frame = head[offset : offset + 4]
        if len(frame) < 4 or frame[0] != 0xFF or frame[1] not in (0xFA, 0xFB):
            return False
        bitrate, rate = bitrates[frame[2] >> 4], (44100, 48000, 32000, 0)[(frame[2] >> 2) & 3]
        if not bitrate or not rate:
            return False
        offset += 144000 * bitrate // rate + ((frame[2] >> 1) & 1)
    return True


def _foreign_type(path: Path, head: bytes) -> Optional[str]:
    """Name the file when its first bytes show it is something other than firmware."""
    if head.startswith(b"%PDF-"):
        return "a PDF document"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "a PNG picture"
    if head.startswith(b"\xff\xd8\xff"):
        return "a JPEG picture"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "a GIF picture"
    if head[:4] == b"RIFF" and head[8:12] in (b"WEBP", b"WAVE", b"AVI "):
        return "a picture, audio or video file"
    if head[:2] == b"BM" and head[6:10] == b"\x00" * 4 and head[14:18] in [
        bytes((n, 0, 0, 0)) for n in (12, 40, 52, 56, 108, 124)
    ]:
        return "a BMP picture"
    if head[4:8] == b"ftyp":
        return "an MP4 or other media file"
    media = (b"ID3\x02", b"ID3\x03", b"ID3\x04", b"OggS\x00", b"fLaC\x00", b"FLV\x01", b"\x1a\x45\xdf\xa3")
    if head.startswith(media) or _is_mp3_stream(head):
        return "an audio or video file"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "an old Microsoft Office or other OLE document"
    if _is_pe_program(path, head):
        return "a Windows program"
    if head.startswith(b"PK\x03\x04"):
        return _foreign_zip(path)
    return None


def _foreign_zip(path: Path) -> Optional[str]:
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except Exception:  # damaged archives are reported by the scan
        return None
    if "[Content_Types].xml" in names:
        return "a Microsoft Office document"
    if "AndroidManifest.xml" in names:
        return "an Android app (APK)"
    if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
        return "a Java archive (JAR)"
    if ("mimetype" in names and "META-INF/manifest.xml" in names) or "META-INF/container.xml" in names:
        return "an office document or e-book"
    return None


def _has_known_signature(path: Path, head: bytes) -> bool:
    from engine.extractor import identify_firmware_format

    if head.startswith((SEVENZIP_MAGIC, b"\x28\xb5\x2f\xfd", b"\x5d\x00\x00", b"PK\x05\x06")):
        return True
    fmt = identify_firmware_format(path)
    return fmt != "elf" and not fmt.startswith("raw_")


def _looks_like_text(data: bytes) -> bool:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        data = data[2:].replace(b"\x00", b"")
    if not data or b"\x00" in data:
        return False
    if sum(1 for b in data if b < 32 and b not in (9, 10, 12, 13, 27)) > len(data) // 100:
        return False
    # A sample can start or end inside a character, so up to three bytes are dropped at each end.
    for start in range(4):
        for end in range(4):
            try:
                data[start : len(data) - end].decode("utf-8")
                return True
            except UnicodeDecodeError:
                continue
    # Single-byte encodings (old web pages): accept only when it is visibly markup.
    return data.lstrip()[:1] == b"<"


def _is_text_file(path: Path, head: bytes) -> bool:
    """Text at the start, middle and end. A text header in front of binary data is not text."""
    if not _looks_like_text(head):
        return False
    size = path.stat().st_size
    if size <= len(head):
        return True
    with open(path, "rb") as handle:
        for offset in (size // 2, max(0, size - _HEAD_BYTES)):
            handle.seek(offset)
            if not _looks_like_text(handle.read(_HEAD_BYTES)):
                return False
    return True


def check_upload(path: str | Path, filename: str, *, password: Optional[str] = None) -> IntakeResult:
    """Decide whether an uploaded file may be scanned."""
    named = check_name(filename)
    if not named.ok:
        return named
    path = Path(path)
    with open(path, "rb") as handle:
        head = handle.read(_HEAD_BYTES)
    if not head:
        return _unsupported("This file is empty")
    foreign = _foreign_type(path, head)
    if foreign:
        return _unsupported(f"This file is {foreign}, not firmware")
    if not _has_known_signature(path, head):
        if _is_text_file(path, head):
            return _unsupported("This file is a text or HTML file, not firmware")
        if not Path(_base_name(filename)).suffix:
            return _unsupported("This file has no extension and no recognised firmware or archive signature")
    if head.startswith(b"PK\x03\x04"):
        return _check_zip_password(path, password)
    if head.startswith(SEVENZIP_MAGIC):
        return _check_7z_password(path, password)
    return _OK


# --- Passwords -----------------------------------------------------------------------------


def _usable(password: Optional[str]) -> bool:
    return bool(password) and not any(c in password for c in "\r\n\x00")


def _password_refusal(password: Optional[str]) -> IntakeResult:
    if not password:
        return IntakeResult(False, "password_required", "This archive is password-protected; enter its password to scan it.")
    return IntakeResult(False, "wrong_password", "The password for this archive is wrong.")


def sevenzip_path() -> Optional[str]:
    return shutil.which("7z")


def _start_7z(args: list[str], password: Optional[str], stderr: int = subprocess.DEVNULL) -> subprocess.Popen:
    """Run 7z, answering its password prompt on standard input."""
    exe = sevenzip_path()
    if not exe:
        raise RuntimeError("7z is not installed")
    proc = subprocess.Popen(
        [exe, *args],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr,
        env={**os.environ, "LC_ALL": "C.UTF-8"},
        # Without a controlling terminal, 7z reads the password from standard input.
        start_new_session=os.name == "posix",
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        proc.stdin.write((password or "").encode("utf-8", "replace") + b"\n")
        proc.stdin.close()
    except OSError:
        pass
    return proc


def run_7z(args: list[str], password: Optional[str], timeout: int) -> tuple[int, str, str]:
    proc = _start_7z(args, password, subprocess.PIPE)
    proc.stdin = None
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return 124, "", "7z timed out"
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


class SevenZipStream:
    """One archive entry decrypted by 7z. read() fails at the end if 7z rejected the data."""

    def __init__(self, archive: Path, name: str, password: Optional[str], timeout: int) -> None:
        self._proc = _start_7z(["x", "-so", "-spd", str(archive), "--", name], password)
        self._timer = threading.Timer(max(1, timeout), self._proc.kill)
        self._timer.start()

    def read(self, size: int) -> bytes:
        chunk = self._proc.stdout.read(size)
        if not chunk and self._proc.wait() != 0:
            raise RuntimeError("7z could not decrypt this entry")
        return chunk

    def __enter__(self) -> "SevenZipStream":
        return self

    def __exit__(self, *_: object) -> None:
        self._timer.cancel()
        if self._proc.poll() is None:
            self._proc.kill()
        self._proc.stdout.close()
        self._proc.wait()


def open_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, archive: Path, password: Optional[str], timeout: int):
    """Open one ZIP entry: plain and ZipCrypto with zipfile, AES with 7z."""
    if info.compress_type == _AES_METHOD:
        return SevenZipStream(archive, info.filename, password, timeout)
    secret = password.encode("utf-8", "replace") if password and info.flag_bits & 0x1 else None
    return zf.open(info, "r", pwd=secret)


def _check_zip_password(path: Path, password: Optional[str]) -> IntakeResult:
    try:
        with zipfile.ZipFile(path) as zf:
            locked = [i for i in zf.infolist() if i.flag_bits & 0x1 and not i.is_dir()]
            if not locked:
                return _OK
            if not _usable(password):
                return _password_refusal(password)
            probe = min(locked, key=lambda i: (i.file_size == 0, i.file_size))
            if probe.compress_type == _AES_METHOD:
                if not sevenzip_path():
                    return _unsupported("This ZIP uses AES encryption, which cannot be opened without 7z on this server")
                rc, _, _ = run_7z(["t", "-spd", str(path), "--", probe.filename], password, _PASSWORD_TEST_TIMEOUT_S)
                return _OK if rc == 0 else _password_refusal(password)
            try:
                # Read it all: ZipCrypto's quick check lets 1 wrong password in 256 through, the CRC does not.
                with open_zip_entry(zf, probe, path, password, _PASSWORD_TEST_TIMEOUT_S) as src:
                    while src.read(65536):
                        pass
            except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
                return _password_refusal(password)
    except (zipfile.BadZipFile, OSError, NotImplementedError, ValueError):
        return _OK  # not readable as a ZIP: the scan reports that
    return _OK


def list_7z(path: Path, password: Optional[str], timeout: int) -> tuple[int, list[dict[str, str]], str]:
    """Return (exit code, entries, error text) of a 7z technical listing."""
    rc, out, err = run_7z(["l", "-slt", str(path)], password, timeout)
    entries: list[dict[str, str]] = []
    for line in out.replace("\r\n", "\n").partition("\n----------")[2].splitlines():
        key, sep, value = line.partition(" = ")
        if key == "Path" and sep:
            entries.append({"Path": value})
        elif sep and entries:
            entries[-1][key] = value
    return rc, entries, err


def is_locked_7z(path: Path, timeout: int = _PASSWORD_TEST_TIMEOUT_S) -> bool:
    if not sevenzip_path():
        return False
    rc, entries, err = list_7z(path, None, timeout)
    if rc != 0:
        return "password" in err.lower()
    return any(e.get("Encrypted") == "+" for e in entries)


def _check_7z_password(path: Path, password: Optional[str]) -> IntakeResult:
    if not is_locked_7z(path):
        return _OK
    if not _usable(password):
        return _password_refusal(password)
    rc, entries, _ = list_7z(path, password, _PASSWORD_TEST_TIMEOUT_S)
    if rc != 0:
        return _password_refusal(password)
    locked = [e for e in entries if e.get("Encrypted") == "+"]
    if locked:
        probe = min(locked, key=lambda e: int(e.get("Size") or 0))
        rc, _, _ = run_7z(["t", "-spd", str(path), "--", probe["Path"]], password, _PASSWORD_TEST_TIMEOUT_S)
    return _OK if rc == 0 else _password_refusal(password)
