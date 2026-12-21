"""M5: Firmware Analyser FastAPI application."""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path
from typing import Optional

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response

from api.config import DB_PATH, EXTRACTS_DIR, MAX_UPLOAD_BYTES, UPLOADS_DIR, ensure_runtime_dirs
from api.database import ScanDatabase
from api.orchestrator import run_scan_pipeline
from api.report_gen import render_html_report, render_pdf_report_optional
from engine.utils import detect_available_tools, sha256_file

ensure_runtime_dirs()
db = ScanDatabase(DB_PATH)

app = FastAPI(
    title="Firmware Analyser API",
    version="1.0.0",
    description="Offline-first IoT/embedded firmware security scanner API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "tools": detect_available_tools(),
    }


@app.post("/api/scans", status_code=202)
async def create_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
) -> dict:
    """Upload a firmware image and trigger the background analysis pipeline."""
    if not file.filename:
        raise HTTPException(status_code=400, detail="Uploaded file must have a filename.")

    safe_name = Path(file.filename).name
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

    digest = sha256_file(dest_path)
    scan_record = db.create_scan(
        scan_id=scan_id,
        filename=safe_name,
        sha256=digest,
        file_size=total_bytes,
    )
    background_tasks.add_task(run_scan_pipeline, scan_id, dest_path, db)
    return scan_record


@app.get("/api/scans")
def list_scans(limit: int = Query(default=50, ge=1, le=200)) -> dict:
    return {"scans": db.list_scans(limit=limit)}


@app.get("/api/scans/{scan_id}")
def get_scan(
    scan_id: str,
    severity: Optional[str] = Query(default=None),
    module: Optional[str] = Query(default=None),
) -> dict:
    scan = db.get_scan(scan_id, include_findings=True, severity=severity, module=module)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    return scan


@app.get("/api/scans/{scan_id}/report")
def get_scan_report(
    scan_id: str,
    format: str = Query(default="html", pattern="^(html|json|pdf)$"),
) -> Response:
    scan = db.get_scan(scan_id, include_findings=True)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")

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
        # Graceful fallback: serve print-ready HTML with an explicit header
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


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str) -> dict:
    deleted = db.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found.")
    shutil.rmtree(UPLOADS_DIR / scan_id, ignore_errors=True)
    shutil.rmtree(EXTRACTS_DIR / scan_id, ignore_errors=True)
    return {"deleted": True, "scan_id": scan_id}
