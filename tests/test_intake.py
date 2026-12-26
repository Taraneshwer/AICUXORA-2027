"""Upload intake: unsupported files are refused, and archive passwords stay in memory."""

from __future__ import annotations

import io
import json
import logging
import shutil
import struct
import subprocess
import tarfile
import zipfile
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import hosted, orchestrator
from api import main as api_main
from api.database import ScanDatabase
from api.report_gen import render_html_report
from engine.extractor import extract
from engine.intake import SUPPORTED_EXTENSIONS, check_name, check_upload

PASSWORD = "Zx9-pass-7Qm!kv"
ORIGIN = {"Origin": "http://localhost:5173"}
FILES = {"etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n", "etc/shadow": b"root::0:0:99999:7:::\n", "bin/sh": b"x" * 64}
RAW = bytes(range(256)) * 64
needs_7z = pytest.mark.skipif(not shutil.which("7z"), reason="7z is not installed")


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _zipcrypto(files: dict[str, bytes], password: str) -> bytes:
    """A stored ZIP with traditional PKWARE encryption (zipfile can read it but not write it)."""
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        table.append(c)

    def encrypt(data: bytes) -> bytes:
        keys = [0x12345678, 0x23456789, 0x34567890]

        def update(byte: int) -> None:
            keys[0] = (keys[0] >> 8) ^ table[(keys[0] ^ byte) & 0xFF]
            keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
            keys[2] = (keys[2] >> 8) ^ table[(keys[2] ^ (keys[1] >> 24)) & 0xFF]

        for byte in password.encode():
            update(byte)
        out = bytearray()
        for byte in data:
            t = keys[2] | 2
            out.append(byte ^ (((t * (t ^ 1)) >> 8) & 0xFF))
            update(byte)
        return bytes(out)

    body, central = b"", b""
    for name, data in files.items():
        crc, raw = zlib.crc32(data), name.encode()
        payload = encrypt(bytes(11) + bytes([crc >> 24]) + data)
        fields = struct.pack("<HHHHHIIIHH", 20, 1, 0, 0, 0x21, crc, len(payload), len(data), len(raw), 0)
        central += b"PK\x01\x02" + struct.pack("<H", 20) + fields + struct.pack("<HHHII", 0, 0, 0, 0, len(body)) + raw
        body += b"PK\x03\x04" + fields + raw + payload
    end = struct.pack("<HHHHIIH", 0, 0, len(files), len(files), len(central), len(body), 0)
    return body + central + b"PK\x05\x06" + end


def _sevenzip(tmp_path: Path, name: str, *options: str) -> bytes:
    source = tmp_path / f"src-{name}"
    for rel, data in FILES.items():
        (source / rel).parent.mkdir(parents=True, exist_ok=True)
        (source / rel).write_bytes(data)
    target = tmp_path / name
    subprocess.run(["7z", "a", f"-p{PASSWORD}", *options, str(target), "."], cwd=source, check=True, capture_output=True)
    return target.read_bytes()


def _check(tmp_path: Path, name: str, data: bytes, password: str | None = None):
    path = tmp_path / "upload"
    path.write_bytes(data)
    return check_upload(path, name, password=password)


def _pe() -> bytes:
    return b"MZ" + bytes(58) + struct.pack("<I", 128) + bytes(64) + b"PE\x00\x00" + bytes(200)


NOT_FIRMWARE = {
    "pdf": b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + RAW,
    "png": b"\x89PNG\r\n\x1a\n" + RAW,
    "jpeg": b"\xff\xd8\xff\xe0" + RAW,
    "gif": b"GIF89a" + RAW,
    "webp": b"RIFF\x00\x00\x00\x00WEBP" + RAW,
    "bmp": b"BM" + struct.pack("<IIII", 1000, 0, 54, 40) + RAW,
    "mp4": b"\x00\x00\x00\x18ftypisom" + RAW,
    "mp3": b"ID3\x03\x00" + RAW,
    "ole": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + RAW,
    "docx": _zip({"[Content_Types].xml": b"<x/>", "word/document.xml": b"<x/>"}),
    "apk": _zip({"AndroidManifest.xml": b"x", "classes.dex": b"x"}),
    "jar": _zip({"META-INF/MANIFEST.MF": b"x", "A.class": b"x"}),
    "exe": _pe(),
    "html": b"<!DOCTYPE html><html><body>Download failed</body></html>\n",
    "text": "Release notes: caf\u00e9\n".encode() * 2000,
}


@pytest.mark.parametrize("kind", sorted(NOT_FIRMWARE))
@pytest.mark.parametrize("name", ["firmware.bin", "firmware.zip"])
def test_content_that_is_not_firmware_is_refused_whatever_its_name(tmp_path: Path, kind: str, name: str) -> None:
    result = _check(tmp_path, name, NOT_FIRMWARE[kind])
    assert (result.ok, result.code) == (False, "unsupported_format")
    assert "FirmScope accepts" in result.detail


@pytest.mark.parametrize("name", ["a.pdf", "a.docx", "a.exe", "a.apk", "a.html", "a.txt", "a.png", "a.mp4", "a.rar"])
def test_unsupported_names_are_refused(tmp_path: Path, name: str) -> None:
    assert check_name(name).code == "unsupported_format"
    assert _check(tmp_path, name, RAW).code == "unsupported_format"


@pytest.mark.parametrize("extension", SUPPORTED_EXTENSIONS)
def test_every_supported_extension_accepts_unknown_binary(tmp_path: Path, extension: str) -> None:
    assert _check(tmp_path, f"router{extension.upper()}", RAW).ok


def test_accepted_content(tmp_path: Path) -> None:
    assert _check(tmp_path, "openwrt-23.05.5-squashfs-sysupgrade.bin", b"\x27\x05\x19\x56" + RAW).ok
    assert _check(tmp_path, "IoTGoat-x86.img.gz", b"\x1f\x8b\x08\x00" + RAW).ok
    assert _check(tmp_path, "release.zip", _zip(FILES)).ok
    assert _check(tmp_path, "firmware", b"hsqs" + RAW).ok
    assert _check(tmp_path, "vendor.bin", b"HEADER v1.0 model X\n" * 600 + RAW * 4).ok
    assert _check(tmp_path, "firmware", RAW).code == "unsupported_format"


def test_zipcrypto_password(tmp_path: Path) -> None:
    data = _zipcrypto(FILES, PASSWORD)
    assert _check(tmp_path, "fw.zip", data).code == "password_required"
    assert _check(tmp_path, "fw.zip", data, "nope").code == "wrong_password"
    assert _check(tmp_path, "fw.zip", data, PASSWORD).ok

    (tmp_path / "fw.zip").write_bytes(data)
    result = extract(str(tmp_path / "fw.zip"), str(tmp_path / "out"), password=PASSWORD)
    assert str(result.status) == "extracted"
    assert sorted(result.file_list) == sorted("/" + n for n in FILES)
    assert PASSWORD not in result.model_dump_json()

    locked = extract(str(tmp_path / "fw.zip"), str(tmp_path / "out2"))
    assert str(locked.status) == "failed" and "password" in locked.status_reason


def test_path_guard_applies_to_encrypted_entries(tmp_path: Path) -> None:
    (tmp_path / "fw.zip").write_bytes(_zipcrypto({**FILES, "../escape": b"x"}, PASSWORD))
    result = extract(str(tmp_path / "fw.zip"), str(tmp_path / "out"), password=PASSWORD)
    assert not (tmp_path / "escape").exists()
    assert any("unsafe zip path" in w for w in result.warnings)


@needs_7z
@pytest.mark.parametrize(
    ("name", "options"),
    [("aes.zip", ("-tzip", "-mem=AES256")), ("solid.7z", ()), ("hidden-names.7z", ("-mhe=on",))],
)
def test_aes_zip_and_7z_passwords(tmp_path: Path, name: str, options: tuple[str, ...]) -> None:
    data = _sevenzip(tmp_path, name, *options)
    assert _check(tmp_path, name, data).code == "password_required"
    assert _check(tmp_path, name, data, "nope").code == "wrong_password"
    assert _check(tmp_path, name, data, PASSWORD).ok

    result = extract(str(tmp_path / name), str(tmp_path / "out"), password=PASSWORD)
    assert str(result.status) == "extracted", result.status_reason
    assert sorted(result.file_list) == sorted("/" + n for n in FILES)
    assert PASSWORD not in result.model_dump_json()

    locked = extract(str(tmp_path / name), str(tmp_path / "out2"))
    assert str(locked.status) != "extracted" and "password" in locked.status_reason


def test_maker_encrypted_firmware_says_it_is_not_safe(tmp_path: Path) -> None:
    import random

    (tmp_path / "fw.bin").write_bytes(b"SHRS" + random.Random(1).randbytes(200_000))
    result = extract(str(tmp_path / "fw.bin"), str(tmp_path / "out"))
    assert str(result.status) == "failed"
    for phrase in ("looks encrypted", "maker's key", "not a safe result"):
        assert phrase in result.status_reason


@pytest.fixture
def local(tmp_path: Path, monkeypatch, sign_in):
    database = ScanDatabase(tmp_path / "scans.db")
    monkeypatch.setattr(api_main, "db", database)
    monkeypatch.setattr(api_main, "UPLOADS_DIR", tmp_path / "uploads")
    monkeypatch.setattr(orchestrator, "EXTRACTS_DIR", tmp_path / "extracts")
    return sign_in(TestClient(api_main.app))


def _files_holding(folder: Path, secret: str) -> list[Path]:
    return [p for p in folder.rglob("*") if p.is_file() and secret.encode() in p.read_bytes()]


def test_local_api_refusals_and_password(local: TestClient, tmp_path: Path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    encrypted = _zipcrypto(FILES, PASSWORD)

    def post(name: str, data: bytes, password: str | None = None):
        form = {"password": password} if password else {}
        return local.post("/api/scans", files={"file": (name, data)}, data=form)

    for response, status, code in (
        (post("manual.bin", NOT_FIRMWARE["pdf"]), 415, "unsupported_format"),
        (post("fw.zip", encrypted), 422, "password_required"),
        (post("fw.zip", encrypted, "Wrong-guess-41"), 422, "wrong_password"),
    ):
        assert response.status_code == status
        assert response.json()["code"] == code and response.json()["detail"]
    assert not list((tmp_path / "uploads").iterdir())
    assert local.get("/api/scans").json()["scans"] == []

    accepted = post("fw.zip", encrypted, PASSWORD)
    assert accepted.status_code == 202, accepted.text
    scan_id = accepted.json()["id"]
    scan = local.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] == "completed", scan.get("error_message")
    report = local.get(f"/api/scans/{scan_id}/report?format=html").text
    for text in (accepted.text, json.dumps(scan), report, caplog.text):
        assert PASSWORD not in text
    assert "Wrong-guess-41" not in caplog.text
    assert _files_holding(tmp_path, PASSWORD) == []


def _hosted_scan(client: TestClient, header: dict, body: bytes) -> list[dict]:
    messages = []
    with client.websocket_connect("/ws", headers=ORIGIN) as ws:
        ws.send_json({"op": "scan", "size": len(body), **header})
        while True:
            msg = ws.receive_json()
            messages.append(msg)
            if msg["type"] == "ready":
                ws.send_bytes(body)
            elif msg["type"] == "result":
                received = 0
                while received < msg["size"]:
                    received += len(ws.receive_bytes())
            elif msg["type"] in ("done", "error"):
                return messages


def test_hosted_refusals_and_password(tmp_path: Path, monkeypatch, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setattr(hosted.tempfile, "tempdir", str(tmp_path))
    client = TestClient(hosted.app)
    encrypted = _zipcrypto(FILES, PASSWORD)

    early = _hosted_scan(client, {"filename": "photo.png"}, RAW)
    assert [m["type"] for m in early] == ["error"] and early[0]["code"] == "unsupported_format"

    for name, body, password, code in (
        ("fw.bin", NOT_FIRMWARE["docx"], None, "unsupported_format"),
        ("fw.zip", encrypted, None, "password_required"),
        ("fw.zip", encrypted, "nope", "wrong_password"),
    ):
        hosted.rate_limiter.reset()
        messages = _hosted_scan(client, {"filename": name, **({"password": password} if password else {})}, body)
        assert messages[-1]["type"] == "error" and messages[-1]["code"] == code
        assert not any(m["type"] == "queued" for m in messages)

    hosted.rate_limiter.reset()
    rendered: list[str] = []
    monkeypatch.setattr(hosted, "render_html_report", lambda scan: rendered.append(render_html_report(scan)) or rendered[-1])
    messages = _hosted_scan(client, {"filename": "fw.zip", "password": PASSWORD}, encrypted)
    assert messages[-1] == {"type": "done", "saved": False}, messages[-1]
    for text in (json.dumps(messages), rendered[0], caplog.text):
        assert PASSWORD not in text


def test_tar_is_accepted_by_content(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        member = tarfile.TarInfo("etc/passwd")
        member.size = 5
        tf.addfile(member, io.BytesIO(b"root\n"))
    assert _check(tmp_path, "rootfs", buf.getvalue()).ok
