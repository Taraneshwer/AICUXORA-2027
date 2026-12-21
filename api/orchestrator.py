"""M5: Fault-isolated parallel scan pipeline orchestrator.

Execution order:
  1. M1 Extractor (`engine.extractor.extract`)
  2. Parallel fan-out: M2 (`vuln_scanner`), M3 (`backdoor`), M4 (`secrets`)
  3. Schema validation & M4 Risk Scoring (`scoring.calculate_risk`)
  4. Persist results to SQLite
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable

from api.config import EXTRACTION_TIMEOUT, EXTRACTS_DIR
from api.database import ScanDatabase
from engine import backdoor, extractor, scoring, secrets, vuln_scanner
from engine.models import ExtractionResult, Finding, ModuleName, ScanStatus, Severity

logger = logging.getLogger(__name__)


def _run_module_safely(
    name: str,
    fn: Callable[[ExtractionResult], list[Finding]],
    extraction: ExtractionResult,
) -> tuple[str, list[Finding], str | None]:
    """Run an individual analyzer module so an exception never aborts sibling modules."""
    try:
        raw_findings = fn(extraction)
        validated = [Finding.model_validate(item) for item in raw_findings]
        return name, validated, None
    except Exception as exc:
        logger.exception("Analyzer module %s failed: %s", name, exc)
        return name, [], str(exc)


def run_scan_pipeline(
    scan_id: str,
    target_path: str | Path,
    db: ScanDatabase,
    extract_base_dir: Path | None = None,
) -> None:
    """Execute the full M1 -> (M2 || M3 || M4) -> Scoring pipeline for a scan job."""
    progress = {
        "extractor": "running",
        "vuln_scanner": "pending",
        "backdoor_detector": "pending",
        "secret_scanner": "pending",
        "scoring": "pending",
    }
    db.update_scan(scan_id, status=ScanStatus.EXTRACTING, progress=progress)

    extract_dir = (extract_base_dir or EXTRACTS_DIR) / scan_id
    extract_dir.mkdir(parents=True, exist_ok=True)

    # --- Stage 1: M1 Extraction ---
    try:
        extraction = extractor.extract(
            str(target_path),
            str(extract_dir),
            timeout=EXTRACTION_TIMEOUT,
        )
        progress["extractor"] = "done"
        db.update_scan(
            scan_id,
            status=ScanStatus.SCANNING,
            progress=progress,
            arch=extraction.arch,
            file_count=extraction.file_count,
            extraction_tool=extraction.extraction_tool,
            entropy_avg=extraction.entropy_avg,
            is_encrypted_or_packed=extraction.is_encrypted_or_packed,
        )
    except Exception as exc:
        logger.exception("M1 extraction failed for scan %s: %s", scan_id, exc)
        progress["extractor"] = "error"
        db.update_scan(
            scan_id,
            status=ScanStatus.FAILED,
            progress=progress,
            error_message=f"Extraction failed: {exc}",
        )
        return

    all_findings: list[Finding] = [Finding.model_validate(f) for f in extraction.findings]

    # --- Stage 2: Parallel M2, M3, M4 ---
    module_jobs: dict[str, Callable[[ExtractionResult], list[Finding]]] = {
        "vuln_scanner": vuln_scanner.scan,
        "backdoor_detector": backdoor.scan,
        "secret_scanner": secrets.scan,
    }

    for mod_name in module_jobs:
        progress[mod_name] = "running"
    db.update_scan(scan_id, progress=progress)

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {
            pool.submit(_run_module_safely, mod_name, fn, extraction): mod_name
            for mod_name, fn in module_jobs.items()
        }
        for future in as_completed(futures):
            mod_name, mod_findings, error_msg = future.result()
            if error_msg:
                progress[mod_name] = "error"
                all_findings.append(
                    Finding(
                        module=ModuleName(mod_name),
                        type="module_error",
                        severity=Severity.INFO,
                        title=f"Module '{mod_name}' encountered a runtime error",
                        file=Path(target_path).name,
                        evidence=error_msg,
                        recommendation="Check backend logs and ensure required Linux dependencies are installed.",
                    )
                )
            else:
                progress[mod_name] = "done"
                all_findings.extend(mod_findings)
            db.update_scan(scan_id, progress=progress)

    # --- Stage 3: M4 Risk Scoring ---
    progress["scoring"] = "running"
    db.update_scan(scan_id, status=ScanStatus.SCORING, progress=progress)

    try:
        summary = scoring.calculate_risk(all_findings)
        progress["scoring"] = "done"
        db.replace_findings(scan_id, all_findings)
        db.update_scan(
            scan_id,
            status=ScanStatus.COMPLETED,
            progress=progress,
            summary=summary,
        )
    except Exception as exc:
        logger.exception("Scoring failed for scan %s: %s", scan_id, exc)
        progress["scoring"] = "error"
        db.update_scan(
            scan_id,
            status=ScanStatus.FAILED,
            progress=progress,
            error_message=f"Risk scoring failed: {exc}",
        )
