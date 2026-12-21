"""Shared Pydantic data contracts for the Firmware Analyser.

ALL analysis modules (M1-M4), the backend orchestrator (M5), and the frontend (M6)
rely on these models. Do not change field names or severity enums without team sign-off.
"""

from __future__ import annotations

from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ModuleName(str, Enum):
    EXTRACTOR = "extractor"
    VULN_SCANNER = "vuln_scanner"
    BACKDOOR_DETECTOR = "backdoor_detector"
    SECRET_SCANNER = "secret_scanner"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    EXTRACTING = "extracting"
    SCANNING = "scanning"
    SCORING = "scoring"
    COMPLETED = "completed"
    FAILED = "failed"


class Finding(BaseModel):
    """Canonical finding contract emitted by every analysis module."""

    model_config = ConfigDict(use_enum_values=True)

    module: ModuleName = Field(..., description="Originating analysis module")
    type: str = Field(..., min_length=1, max_length=80, description="Snake-case finding type")
    severity: Severity = Field(..., description="Severity level: critical|high|medium|low|info")
    title: str = Field(..., min_length=1, max_length=200, description="Concise human-readable title")
    file: str = Field(..., min_length=1, description="Normalized rootfs path or firmware filename")
    evidence: str = Field(..., description="Short proof snippet (max 300 chars; secrets redacted)")
    cve: Optional[str] = Field(default=None, description="Optional CVE ID, e.g. CVE-2021-42374")
    cvss: Optional[float] = Field(default=None, ge=0.0, le=10.0, description="Optional CVSS v3 score")
    recommendation: str = Field(..., min_length=1, description="Actionable remediation advice")

    @field_validator("evidence")
    @classmethod
    def truncate_evidence(cls, value: str) -> str:
        cleaned = " ".join(value.replace("\r", " ").replace("\n", " ").split())
        if len(cleaned) > 300:
            return cleaned[:285] + "... (truncated)"
        return cleaned

    @field_validator("file")
    @classmethod
    def normalize_file_path(cls, value: str) -> str:
        return value.replace("\\", "/")


class ExtractionResult(BaseModel):
    """Output contract of M1 (extractor.py) passed to M2, M3, M4, and M5."""

    firmware_path: str
    extract_dir: str
    rootfs_path: Optional[str] = None
    arch: str = "unknown"
    file_count: int = 0
    file_list: list[str] = Field(default_factory=list)
    entropy_avg: Optional[float] = None
    is_encrypted_or_packed: bool = False
    extraction_tool: str = "none"
    findings: list[Finding] = Field(default_factory=list)


class RiskSummary(BaseModel):
    """Output contract of M4 (scoring.py) consumed by M5 API/Reports and M6 UI."""

    score: int = Field(..., ge=0, le=100)
    rating: Literal["Critical", "High", "Medium", "Low"]
    total_findings: int = Field(..., ge=0)
    severity_counts: dict[str, int] = Field(
        default_factory=lambda: {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
    )
    module_counts: dict[str, int] = Field(default_factory=dict)
    top_risks: list[str] = Field(default_factory=list)
