"""M13: Ground-truth validation manifest models and loader."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal, Optional

from pydantic import BaseModel, Field

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "validation_manifest.json"

SampleCategory = Literal[
    "vulnerable",
    "clean",
    "arm",
    "mips",
    "encrypted",
    "partial",
    "custom_seeded",
]


class FindingMatcher(BaseModel):
    """Describes an expected (or forbidden) finding in a ground-truth sample."""

    label: str
    module: Optional[str] = None
    type: Optional[str] = None
    cve: Optional[str] = None
    file_contains: Optional[str] = None
    title_contains: Optional[str] = None


SampleOrigin = Literal["synthetic", "real_firmware"]


class ValidationSample(BaseModel):
    """A single labelled firmware image or rootfs directory in the validation manifest."""

    id: str
    name: str
    path: str
    sample_origin: SampleOrigin = "real_firmware"
    categories: list[SampleCategory] = Field(default_factory=list)
    optional: bool = False
    expected_extraction_status: str = "extracted"
    expected_arch: Optional[str] = None
    expected_findings: list[FindingMatcher] = Field(default_factory=list)
    forbidden_findings: list[FindingMatcher] = Field(default_factory=list)
    notes: Optional[str] = None


class ValidationManifest(BaseModel):
    version: str = "1.0.0"
    description: str = ""
    samples: list[ValidationSample] = Field(default_factory=list)


def load_manifest(path: Optional[str | Path] = None) -> ValidationManifest:
    manifest_path = Path(path) if path else DEFAULT_MANIFEST_PATH
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    return ValidationManifest.model_validate(data)
