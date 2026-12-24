"""Central configuration for AICUXORA 2027 FastAPI backend and analysis pipeline."""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
WORKSPACE_DIR = Path(os.getenv("FIRMWARE_WORKSPACE_DIR", str(REPO_ROOT / "workspace")))
UPLOADS_DIR = WORKSPACE_DIR / "uploads"
EXTRACTS_DIR = WORKSPACE_DIR / "extracts"
TEMPLATES_DIR = REPO_ROOT / "reports" / "templates"
DB_PATH = Path(os.getenv("FIRMWARE_DB_PATH", str(DATA_DIR / "scans.db")))

EXTRACTION_TIMEOUT = int(os.getenv("EXTRACTION_TIMEOUT", "120"))
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "200"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
MAX_EXTRACTED_MB = int(os.getenv("MAX_EXTRACTED_MB", "1024"))
MAX_EXTRACTED_BYTES = MAX_EXTRACTED_MB * 1024 * 1024
MAX_EXTRACTED_FILES = int(os.getenv("MAX_EXTRACTED_FILES", "50000"))
MAX_RECURSION_DEPTH = int(os.getenv("MAX_RECURSION_DEPTH", "4"))
MAX_ELF_BINARIES = int(os.getenv("MAX_ELF_BINARIES", "500"))
MAX_DEEP_ELF_BINARIES = int(os.getenv("MAX_DEEP_ELF_BINARIES", "150"))
ELF_ANALYSIS_TIME_BUDGET_S = int(os.getenv("ELF_ANALYSIS_TIME_BUDGET_S", "45"))
MAX_WORKERS = max(1, min(8, int(os.getenv("SCAN_MAX_WORKERS", "4"))))
CLEANUP_EXTRACTS_AFTER_SCAN = os.getenv("CLEANUP_EXTRACTS_AFTER_SCAN", "true").lower() in ("1", "true", "yes")

# Optional deployment access control (unset = open for local development)
API_KEY = os.getenv("AICUXORA_API_KEY", "").strip() or None
CORS_ALLOW_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOW_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if origin.strip()
]


def ensure_runtime_dirs() -> None:
    """Create runtime storage directories if they do not exist."""
    for directory in (DATA_DIR, WORKSPACE_DIR, UPLOADS_DIR, EXTRACTS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
