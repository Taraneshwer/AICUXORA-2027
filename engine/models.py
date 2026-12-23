"""Shared Pydantic v2 data contracts for AICUXORA 2027 Firmware Security Analyser.

All analysis modules, the backend orchestrator, API, and frontend rely on these
models. Backward-compatible optional fields have defaults so existing callers
and the React dashboard continue to work seamlessly.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal, Optional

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
    YARA_SCANNER = "yara_scanner"
    BINARY_ANALYZER = "binary_analyzer"
    ML_TRIAGE = "ml_triage"
    SBOM_GENERATOR = "sbom_generator"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    EXTRACTING = "extracting"
    SCANNING = "scanning"
    SCORING = "scoring"
    COMPLETED = "completed"
    PARTIAL = "partial"
    INCONCLUSIVE = "inconclusive"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ExtractionStatus(str, Enum):
    QUEUED = "queued"
    EXTRACTING = "extracting"
    EXTRACTED = "extracted"
    PARTIAL = "partial"
    FAILED = "failed"


class FindingClassification(str, Enum):
    CONFIRMED_VULNERABILITY = "confirmed_vulnerability"
    SECURITY_WEAKNESS = "security_weakness"
    SUSPICIOUS_INDICATOR = "suspicious_indicator"
    REQUIRES_VERIFICATION = "requires_verification"
    INFORMATIONAL = "informational"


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

    # Extended metadata fields (backward-compatible defaults)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0, description="Detection confidence (0.0-1.0)")
    category: Optional[str] = Field(default=None, description="Logical finding category")
    classification: Optional[str] = Field(
        default=None,
        description="confirmed_vulnerability|security_weakness|suspicious_indicator|requires_verification|informational",
    )
    needs_verification: bool = Field(
        default=False,
        description="True when vendor backports or contextual evidence require manual verification",
    )
    cwe: Optional[str] = Field(default=None, description="Optional CWE identifier")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Structured module-specific metadata")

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


class ComponentInfo(BaseModel):
    """Fingerprinted software component discovered inside firmware."""

    name: str
    version: Optional[str] = None
    component_type: str = "application"  # application | library | operating-system | firmware
    architecture: str = "unknown"
    source_file: str
    detection_method: str = "string_pattern"
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    cpe: Optional[str] = None
    purl: Optional[str] = None
    license: Optional[str] = None
    package_release: Optional[str] = None
    cves: list[str] = Field(default_factory=list)


class ExtractionResult(BaseModel):
    """Output contract of M1 (extractor.py) passed to downstream analyzers and orchestrator."""

    model_config = ConfigDict(use_enum_values=True)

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

    # Extended extraction metadata (backward-compatible defaults)
    status: ExtractionStatus = Field(default=ExtractionStatus.EXTRACTED)
    status_reason: Optional[str] = None
    has_usable_rootfs: bool = False
    firmware_format: str = "unknown"
    signatures: list[dict[str, Any]] = Field(default_factory=list)
    bootloader: Optional[str] = None
    kernel_info: Optional[dict[str, Any]] = None
    entropy_sections: list[dict[str, Any]] = Field(default_factory=list)
    total_extracted_bytes: int = 0
    extraction_duration_s: float = 0.0
    sha256: Optional[str] = None
    warnings: list[str] = Field(default_factory=list)
    file_permissions: dict[str, int] = Field(default_factory=dict)


class ModuleExecutionRecord(BaseModel):
    """Tracks execution status, timing, and diagnostics for a single pipeline module."""

    module: str
    status: Literal["pending", "running", "done", "skipped", "error"] = "pending"
    duration_ms: float = 0.0
    findings_count: int = 0
    error: Optional[str] = None
    details: dict[str, Any] = Field(default_factory=dict)


class RiskSummary(BaseModel):
    """Output contract of M9 (scoring.py) consumed by API, Reports, and UI."""

    score: Optional[int] = Field(default=None, ge=0, le=100)
    rating: Literal["Critical", "High", "Medium", "Low", "Inconclusive", "Failed"]
    assessment_status: Literal["complete", "partial", "inconclusive", "failed"] = "complete"
    assessment_note: Optional[str] = None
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

    # Extended explainable scoring outputs (backward-compatible defaults)
    module_contributions: dict[str, float] = Field(default_factory=dict)
    category_counts: dict[str, int] = Field(default_factory=dict)
    explanation: list[str] = Field(default_factory=list)
    prioritized_remediation: list[dict[str, Any]] = Field(default_factory=list)
    deduplicated_count: int = 0
    scoring_version: str = "2.0"
