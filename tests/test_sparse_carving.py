"""Skipping zero blocks saves disk space and must not change a single byte."""

import errno
import gzip
import lzma
import os
from pathlib import Path

import pytest

from engine import extractor


@pytest.mark.parametrize("tail", [b"", b"\0" * 200_000, b"end"])
def test_sparse_copies_are_identical(tmp_path: Path, tail: bytes) -> None:
    data = os.urandom(70_000) + b"\0" * 300_000 + b"x" + b"\0" * 65_536 + tail
    src, out = tmp_path / "src", tmp_path / "out"
    budget = extractor._ExtractionBudget(extractor.ExtractionLimits())

    src.write_bytes(data)
    assert extractor._extract_carved_slice(src, 10, len(data) - 10, out, budget)
    assert out.read_bytes() == data[10:]
    for opener, packed in ((gzip.open, gzip.compress(data)), (lzma.open, lzma.compress(data))):
        src.write_bytes(packed)
        assert extractor._safe_decompress_stream(src, out, opener, budget)
        assert out.read_bytes() == data


def test_a_full_disk_is_not_reported_as_a_damaged_image(tmp_path: Path, monkeypatch) -> None:
    def full(*_args):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(extractor, "_write_sparse", full)
    src = tmp_path / "image.bin.gz"
    src.write_bytes(gzip.compress(b"data" * 1000))
    result = extractor.extract(str(src), str(tmp_path / "out"))
    assert result.status == "failed"
    assert "disk space" in result.status_reason
