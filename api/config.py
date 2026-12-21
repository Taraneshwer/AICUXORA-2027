"""Central configuration for the FastAPI backend and scan pipeline."""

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


def ensure_runtime_dirs() -> None:
    """Create runtime storage directories if they do not exist."""
    for directory in (DATA_DIR, WORKSPACE_DIR, UPLOADS_DIR, EXTRACTS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
