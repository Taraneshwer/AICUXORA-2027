"""M11: AICUXORA 2027 Firmware Security Analyser FastAPI REST Application."""

from __future__ import annotations

import ctypes
import datetime
import logging
import os
import platform
import shutil
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import BackgroundTasks, Depends, FastAPI, File, Header, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from api.config import (
    API_KEY,
    CORS_ALLOW_ORIGINS,
    DB_PATH,
    EXTRACTION_TIMEOUT,
    EXTRACTS_DIR,
    MAX_EXTRACTED_FILES,
    MAX_EXTRACTED_MB,
    MAX_RECURSION_DEPTH,
    MAX_UPLOAD_BYTES,
    MAX_UPLOAD_MB,
    MAX_WORKERS,
    UPLOADS_DIR,
    WORKSPACE_DIR,
    ensure_runtime_dirs,
)
from api.database import ScanDatabase
from api.orchestrator import request_scan_cancellation, run_scan_pipeline
from api.report_gen import render_comparison_html_report, render_html_report, render_pdf_report_optional
from engine.compare import compare_scans
from engine.cve_updater import get_cve_db_info
from engine.ml_triage.model_manager import ModelManager
from engine.models import ScanStatus
from engine.utils import detect_available_tools, sanitize_filename, sha256_file
from engine.yara_scanner import YaraRuleManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("aicuxora.api")

ensure_runtime_dirs()
db = ScanDatabase(DB_PATH)


def _verify_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    """Optional API key guard enabled only when AICUXORA_API_KEY env var is configured."""
    if API_KEY and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key header.")


class HealthResponse(BaseModel):
    status: str
    version: str
    tools: dict[str, bool]
    checked_at: str
    database: dict[str, Any]
    workers: dict[str, int]


class CancelResponse(BaseModel):
    scan_id: str
    cancelled: bool
    status: str


class DeleteResponse(BaseModel):
    deleted: bool
    scan_id: str


class ComparisonRequest(BaseModel):
    original_scan_id: str
    updated_scan_id: str


class DeleteComparisonResponse(BaseModel):
    deleted: bool
    comparison_id: str


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    for scan_id in db.fail_interrupted_scans():
        logger.warning("Scan %s was interrupted by a restart and is marked failed.", scan_id)
        shutil.rmtree(EXTRACTS_DIR / scan_id, ignore_errors=True)
    yield


app = FastAPI(
    lifespan=_lifespan,
    title="FirmScope Firmware Security Assessment API",
    version="2.0.0",
    description="Offline-first IoT and embedded firmware static security assessment and comparative vulnerability analysis REST API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOW_ORIGINS,
    allow_credentials=True if "*" not in CORS_ALLOW_ORIGINS else False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _collect_memory_metrics() -> tuple[Optional[int], Optional[int], Optional[float]]:
    """Read real host/container memory usage without external dependencies. Returns (total, used, pct) or Nones."""
    # Linux /proc/meminfo
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            values: dict[str, int] = {}
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].endswith(":"):
                    values[parts[0][:-1]] = int(parts[1]) * 1024
            total = values.get("MemTotal")
            avail = values.get("MemAvailable", values.get("MemFree"))
            if total and avail is not None and total > 0:
                used = max(0, total - avail)
                return total, used, round((used / total) * 100.0, 1)
        except Exception:
            pass

    # Windows GlobalMemoryStatusEx via ctypes
    if os.name == "nt":
        try:
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                total = int(stat.ullTotalPhys)
                used = max(0, total - int(stat.ullAvailPhys))
                pct = round((used / total) * 100.0, 1) if total > 0 else None
                return total, used, pct
        except Exception:
            pass

    return None, None, None


def _collect_system_resources() -> dict[str, Any]:
    """Collect real OS CPU, memory, and workspace disk metrics; return None for anything unavailable."""
    cpu_count = os.cpu_count()
    cpu_load_1m: Optional[float] = None
    if hasattr(os, "getloadavg"):
        try:
            cpu_load_1m = round(os.getloadavg()[0], 2)
        except OSError:
            cpu_load_1m = None

    mem_total, mem_used, mem_pct = _collect_memory_metrics()

    disk_total: Optional[int] = None
    disk_used: Optional[int] = None
    disk_free: Optional[int] = None
    disk_pct: Optional[float] = None
    try:
        usage = shutil.disk_usage(WORKSPACE_DIR if WORKSPACE_DIR.exists() else Path("."))
        disk_total = usage.total
        disk_used = usage.used
        disk_free = usage.free
        disk_pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else None
    except OSError:
        pass

    return {
        "cpu_count": cpu_count,
        "cpu_load_1m": cpu_load_1m,
        "memory_total_bytes": mem_total,
        "memory_used_bytes": mem_used,
        "memory_used_percent": mem_pct,
        "disk_total_bytes": disk_total,
        "disk_used_bytes": disk_used,
        "disk_free_bytes": disk_free,
        "disk_used_percent": disk_pct,
    }


@app.get("/api/health", response_model=HealthResponse)
def health_check() -> dict[str, Any]:
    db_ok = db.check_connectivity()
    active_scans = db.count_active_scans() if db_ok else 0
    return {
        "status": "ok" if db_ok else "degraded",
        "version": "2.0.0",
        "tools": detect_available_tools(),
        "checked_at": _utc_now_iso(),
        "database": {"connected": db_ok, "engine": "sqlite"},
        "workers": {"active_scans": active_scans, "max_workers": MAX_WORKERS},
    }


@app.get("/api/system/info", dependencies=[Depends(_verify_api_key)])
def system_info() -> dict[str, Any]:
    """Return host runtime details, live resources, DB/worker status, tool availability, CVE DB, YARA, and ML status."""
    db_ok = db.check_connectivity()
    active_scans = db.count_active_scans() if db_ok else 0
    return {
        "application": "AICUXORA 2027",
        "product_name": "FirmScope",
        "tagline": "Intelligent Firmware Security Assessment & Comparative Analysis.",
        "version": "2.0.0",
        "checked_at": _utc_now_iso(),
        "database": {"connected": db_ok, "engine": "sqlite"},
        "workers": {"active_scans": active_scans, "max_workers": MAX_WORKERS},
        "resources": _collect_system_resources(),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "limits": {
            "max_upload_mb": MAX_UPLOAD_MB,
            "max_extracted_mb": MAX_EXTRACTED_MB,
            "max_extracted_files": MAX_EXTRACTED_FILES,
            "max_recursion_depth": MAX_RECURSION_DEPTH,
            "extraction_timeout_s": EXTRACTION_TIMEOUT,
        },
        "tools": detect_available_tools(),
        "cve_database": get_cve_db_info(),
        "yara": YaraRuleManager().get_status(),
        "ml_triage": ModelManager().get_status(),
    }


@app.get("/api/stats", dependencies=[Depends(_verify_api_key)])
def detection_statistics() -> dict[str, Any]:
    """Return aggregate scan and detection statistics across all persisted scans."""
    return db.get_statistics()


@app.get("/api/validation/runs", dependencies=[Depends(_verify_api_key)])
def list_validation_runs(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
    """Return stored ground-truth validation benchmark runs."""
    return {"runs": db.list_validation_runs(limit=limit)}


@app.post("/api/scans", status_code=202, dependencies=[Depends(_verify_api_key)])
async def create_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
) -> dict[str, Any]:
    """Validate and upload a firmware image, then enqueue background static analysis."""
    if not file.filename or not file.filename.strip():
        raise HTTPException(status_code=400, detail="Uploaded file must have a filename.")

    safe_name = sanitize_filename(file.filename)
    scan_id = uuid.uuid4().hex[:12]
    upload_dir = UPLOADS_DIR / scan_id
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest_path = upload_dir / safe_name

    total_bytes = 0
    try:
        with open(dest_path, "wb") as out_file:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_BYTES:
                    out_file.close()
                    shutil.rmtree(upload_dir, ignore_errors=True)
                    raise HTTPException(
                        status_code=413,
                        detail=f"Firmware file exceeds maximum allowed size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB).",
                    )
                out_file.write(chunk)
    finally:
        await file.close()

    if total_bytes == 0:
        shutil.rmtree(upload_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail="Uploaded firmware file is empty (0 bytes).")

    digest = sha256_file(dest_path)
    scan_record = db.create_scan(
        scan_id=scan_id,
        filename=safe_name,
        sha256=digest,
        file_size=total_bytes,
    )
    logger.info("Queued scan %s for '%s' (%d bytes, sha256=%s)", scan_id, safe_name, total_bytes, digest[:12])
    background_tasks.add_task(run_scan_pipeline, scan_id, dest_path, db)
    return scan_record


@app.get("/api/scans", dependencies=[Depends(_verify_api_key)])
def list_scans(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    return {"scans": db.list_scans(limit=limit)}


@app.get("/api/scans/{scan_id}", dependencies=[Depends(_verify_api_key)])
def get_scan(
    scan_id: str,
    severity: Optional[str] = Query(default=None),
    module: Optional[str] = Query(default=None),
) -> dict[str, Any]:
    scan = db.get_scan(scan_id, include_findings=True, severity=severity, module=module)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return scan


@app.post("/api/scans/{scan_id}/cancel", response_model=CancelResponse, dependencies=[Depends(_verify_api_key)])
def cancel_scan(scan_id: str) -> dict[str, Any]:
    """Request cancellation of a queued or running scan."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

    active = {ScanStatus.QUEUED.value, ScanStatus.EXTRACTING.value, ScanStatus.SCANNING.value, ScanStatus.SCORING.value}
    if scan["status"] not in active:
        return {"scan_id": scan_id, "cancelled": False, "status": scan["status"]}

    signalled = request_scan_cancellation(scan_id)
    if not signalled and scan["status"] == ScanStatus.QUEUED.value:
        db.update_scan(scan_id, status=ScanStatus.CANCELLED, error_message="Scan cancelled before execution.")
        return {"scan_id": scan_id, "cancelled": True, "status": ScanStatus.CANCELLED.value}

    return {"scan_id": scan_id, "cancelled": True, "status": "cancelling"}


@app.get("/api/scans/{scan_id}/progress", dependencies=[Depends(_verify_api_key)])
def get_scan_progress(scan_id: str) -> dict[str, Any]:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return {
        "scan_id": scan["id"],
        "status": scan["status"],
        "extraction_status": scan.get("extraction_status"),
        "progress": scan["progress"],
        "duration_seconds": scan.get("duration_seconds"),
        "error_message": scan.get("error_message"),
    }


@app.get("/api/scans/{scan_id}/metadata", dependencies=[Depends(_verify_api_key)])
def get_scan_metadata(scan_id: str) -> dict[str, Any]:
    scan = db.get_scan(scan_id, include_findings=True)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return {
        "scan_id": scan["id"],
        "filename": scan["filename"],
        "sha256": scan["sha256"],
        "file_size": scan["file_size"],
        "arch": scan["arch"],
        "firmware_format": scan.get("firmware_format"),
        "extraction_tool": scan["extraction_tool"],
        "extraction_status": scan.get("extraction_status"),
        "file_count": scan["file_count"],
        "entropy_avg": scan["entropy_avg"],
        "is_encrypted_or_packed": scan["is_encrypted_or_packed"],
        "firmware_metadata": scan.get("firmware_metadata"),
        "components": scan.get("components", []),
        "binary_analysis": scan.get("binary_analysis"),
        "ml_triage": scan.get("ml_triage"),
    }


@app.get("/api/scans/{scan_id}/modules", dependencies=[Depends(_verify_api_key)])
def get_scan_modules(scan_id: str) -> dict[str, Any]:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return {
        "scan_id": scan_id,
        "status": scan["status"],
        "modules": db.get_module_executions(scan_id),
    }


@app.get("/api/scans/{scan_id}/sbom", dependencies=[Depends(_verify_api_key)])
def get_scan_sbom(scan_id: str) -> JSONResponse:
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    sbom_doc = db.get_sbom(scan_id)
    if sbom_doc is None:
        raise HTTPException(status_code=404, detail=f"SBOM not available for scan '{scan_id}'.")
    return JSONResponse(
        content=sbom_doc,
        headers={"Content-Disposition": f'attachment; filename="sbom-{scan_id}.cdx.json"'},
    )


@app.get("/api/scans/{scan_id}/findings", dependencies=[Depends(_verify_api_key)])
def list_scan_findings(
    scan_id: str,
    severity: Optional[str] = Query(default=None),
    module: Optional[str] = Query(default=None),
) -> dict[str, Any]:
    scan = db.get_scan(scan_id, include_findings=True, severity=severity, module=module)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return {"scan_id": scan_id, "count": len(scan["findings"]), "findings": scan["findings"]}


@app.get("/api/scans/{scan_id}/findings/{finding_id}", dependencies=[Depends(_verify_api_key)])
def get_finding_detail(scan_id: str, finding_id: int) -> dict[str, Any]:
    finding = db.get_finding(scan_id, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found for scan '{scan_id}'.")
    return finding


@app.get("/api/scans/{scan_id}/report", dependencies=[Depends(_verify_api_key)])
def get_scan_report(
    scan_id: str,
    format: str = Query(default="html", pattern="^(html|json|pdf|sbom)$"),
) -> Response:
    scan = db.get_scan(scan_id, include_findings=True)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

    if format == "sbom":
        sbom_doc = scan.get("sbom") or db.get_sbom(scan_id)
        if not sbom_doc:
            raise HTTPException(status_code=404, detail=f"SBOM not available for scan '{scan_id}'.")
        return JSONResponse(
            content=sbom_doc,
            headers={"Content-Disposition": f'attachment; filename="sbom-{scan_id}.cdx.json"'},
        )

    if format == "json":
        return JSONResponse(
            content=scan,
            headers={"Content-Disposition": f'attachment; filename="report-{scan_id}.json"'},
        )

    html = render_html_report(scan)
    if format == "pdf":
        pdf_bytes = render_pdf_report_optional(html)
        if pdf_bytes is not None:
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="report-{scan_id}.pdf"'},
            )
        return HTMLResponse(
            content=html,
            headers={
                "X-Report-Fallback": "html-print",
                "Content-Disposition": f'inline; filename="report-{scan_id}.html"',
            },
        )

    return HTMLResponse(
        content=html,
        headers={"Content-Disposition": f'inline; filename="report-{scan_id}.html"'},
    )


@app.delete("/api/scans/{scan_id}", response_model=DeleteResponse, dependencies=[Depends(_verify_api_key)])
def delete_scan(scan_id: str) -> dict[str, Any]:
    request_scan_cancellation(scan_id)
    deleted = db.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    shutil.rmtree(UPLOADS_DIR / scan_id, ignore_errors=True)
    shutil.rmtree(EXTRACTS_DIR / scan_id, ignore_errors=True)
    return {"deleted": True, "scan_id": scan_id}


@app.post("/api/comparisons", status_code=201, dependencies=[Depends(_verify_api_key)])
def create_comparison(req: ComparisonRequest) -> dict[str, Any]:
    """Compare two persisted firmware scans and save the comparative vulnerability analysis."""
    orig = db.get_scan(req.original_scan_id, include_findings=True)
    if not orig:
        raise HTTPException(status_code=404, detail=f"Original scan '{req.original_scan_id}' not found.")
    upd = db.get_scan(req.updated_scan_id, include_findings=True)
    if not upd:
        raise HTTPException(status_code=404, detail=f"Updated scan '{req.updated_scan_id}' not found.")

    try:
        result = compare_scans(orig, upd)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    comparison_id = uuid.uuid4().hex[:12]
    return db.save_comparison(comparison_id, result)


@app.get("/api/comparisons", dependencies=[Depends(_verify_api_key)])
def list_comparisons(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    """List saved firmware comparisons."""
    return {"comparisons": db.list_comparisons(limit=limit)}


@app.get("/api/comparisons/{comparison_id}", dependencies=[Depends(_verify_api_key)])
def get_comparison(comparison_id: str) -> dict[str, Any]:
    """Retrieve a persisted firmware comparison by ID."""
    comp = db.get_comparison(comparison_id)
    if not comp:
        raise HTTPException(status_code=404, detail=f"Comparison '{comparison_id}' not found.")
    return comp


@app.get("/api/comparisons/{comparison_id}/report", dependencies=[Depends(_verify_api_key)])
def get_comparison_report(
    comparison_id: str,
    format: str = Query(default="html", pattern="^(html|json|pdf)$"),
) -> Response:
    """Export a saved firmware comparison report in HTML, JSON, or optional PDF."""
    comp = db.get_comparison(comparison_id)
    if not comp:
        raise HTTPException(status_code=404, detail=f"Comparison '{comparison_id}' not found.")

    if format == "json":
        return JSONResponse(
            content=comp,
            headers={"Content-Disposition": f'attachment; filename="comparison-{comparison_id}.json"'},
        )

    html = render_comparison_html_report(comp)
    if format == "pdf":
        pdf_bytes = render_pdf_report_optional(html)
        if pdf_bytes is not None:
            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={"Content-Disposition": f'attachment; filename="comparison-{comparison_id}.pdf"'},
            )
        return HTMLResponse(
            content=html,
            headers={
                "X-Report-Fallback": "html-print",
                "Content-Disposition": f'inline; filename="comparison-{comparison_id}.html"',
            },
        )
    return HTMLResponse(
        content=html,
        headers={"Content-Disposition": f'inline; filename="comparison-{comparison_id}.html"'},
    )


@app.delete("/api/comparisons/{comparison_id}", response_model=DeleteComparisonResponse, dependencies=[Depends(_verify_api_key)])
def delete_comparison(comparison_id: str) -> dict[str, Any]:
    """Delete a persisted firmware comparison."""
    deleted = db.delete_comparison(comparison_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Comparison '{comparison_id}' not found.")
    return {"deleted": True, "comparison_id": comparison_id}
