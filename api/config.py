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
# Accounts. Only an explicit "false" turns login off, which shows every scan to every visitor.
REQUIRE_LOGIN = os.getenv("FIRMSCOPE_REQUIRE_LOGIN", "true").strip().lower() not in ("0", "false", "no")
# Secure flag of the session cookie: "auto" follows the request. Set "true" behind an HTTPS proxy.
COOKIE_SECURE = {"true": True, "1": True, "false": False, "0": False}.get(
    os.getenv("FIRMSCOPE_COOKIE_SECURE", "auto").strip().lower()
)
CORS_ALLOW_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOW_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
    if origin.strip()
]

# Rate limits per client address (0 disables). Local API: per minute. Online scanner: per 10 minutes.
RATE_LIMIT_SCAN_PER_MIN = int(os.getenv("RATE_LIMIT_SCAN_PER_MIN", "10"))
RATE_LIMIT_COMPARE_PER_MIN = int(os.getenv("RATE_LIMIT_COMPARE_PER_MIN", "30"))
RATE_LIMIT_API_PER_MIN = int(os.getenv("RATE_LIMIT_API_PER_MIN", "300"))
HOSTED_RATE_LIMIT_SCAN = int(os.getenv("HOSTED_RATE_LIMIT_SCAN", "20"))
HOSTED_RATE_LIMIT_COMPARE = int(os.getenv("HOSTED_RATE_LIMIT_COMPARE", "40"))
HOSTED_RATE_LIMIT_SOCKETS = int(os.getenv("HOSTED_RATE_LIMIT_SOCKETS", "8"))
# Only the online scanner reads this. Turn it on only behind Vercel, which sets
# x-vercel-forwarded-for itself; on Vercel (VERCEL is set) it is on by default.
HOSTED_TRUST_FORWARDED_FOR = os.getenv(
    "HOSTED_TRUST_FORWARDED_FOR", "true" if os.getenv("VERCEL") else "false"
).lower() in ("1", "true", "yes")
# Online, per client address: failed logins in 5 minutes and new accounts in 10 minutes (0 disables).
# Wide on purpose: behind the website's rewrite, many visitors may arrive with one address.
HOSTED_LOGIN_LIMIT_ADDRESS = int(os.getenv("HOSTED_LOGIN_LIMIT_ADDRESS", "300"))
HOSTED_REGISTER_LIMIT_ADDRESS = int(os.getenv("HOSTED_REGISTER_LIMIT_ADDRESS", "100"))


def ensure_runtime_dirs() -> None:
    """Create runtime storage directories if they do not exist."""
    for directory in (DATA_DIR, WORKSPACE_DIR, UPLOADS_DIR, EXTRACTS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
