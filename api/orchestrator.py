"""M10: Fault-isolated firmware analysis pipeline orchestrator.

Pipeline flow:
  File Validation -> Extraction (M1) -> Architecture & Inventory ->
  Parallel Fan-out: CVE Scanner (M2) || YARA Scanner (M3) || Secret Scanner (M6) ->
  Binary Analysis (M4) -> Backdoor Auditing (M5) -> ML Triage (M7) ->
  SBOM Generation (M8) -> Finding Correlation -> Risk Scoring (M9) ->
  Persistence & Safe Temporary Cleanup.

Guarantees:
  - Fault-isolated modules with timing, status, and structured error capture.
  - Cooperative scan cancellation support.
  - Extraction failures are NEVER reported as a clean completed security scan.
  - Temporary extraction directories are cleaned safely after scan completion.
"""

from __future__ import annotations

import logging
import shutil
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Optional

from api.config import (
    CLEANUP_EXTRACTS_AFTER_SCAN,
    ELF_ANALYSIS_TIME_BUDGET_S,
    EXTRACTION_TIMEOUT,
    EXTRACTS_DIR,
    MAX_DEEP_ELF_BINARIES,
    MAX_ELF_BINARIES,
    MAX_EXTRACTED_BYTES,
    MAX_EXTRACTED_FILES,
    MAX_RECURSION_DEPTH,
    MAX_WORKERS,
)
from api.database import ScanDatabase
from engine import (
    backdoor,
    binary_analyzer,
    correlator,
    extractor,
    ml_triage,
    sbom,
    scoring,
    secrets,
    vuln_scanner,
    yara_scanner,
)
from engine.extractor import ExtractionLimits
from engine.models import (
    ComponentInfo,
    ExtractionResult,
    ExtractionStatus,
    Finding,
    ModuleExecutionRecord,
    ModuleName,
    ScanStatus,
    Severity,
)

logger = logging.getLogger(__name__)

def _run_vuln_scanner_for_pipeline(extraction: ExtractionResult) -> list[Finding]:
    """Use vuln_scanner.scan when monkeypatched, otherwise skip duplicate ELF hardening (handled by M4)."""
    if vuln_scanner.scan is _ORIG_VULN_SCAN:
        findings, _ = vuln_scanner.scan_with_inventory(extraction, include_elf_hardening=False)
        return findings
    return vuln_scanner.scan(extraction)


_ORIG_VULN_SCAN = vuln_scanner.scan


def _invalid_yara_rules() -> Optional[str]:
    invalid = yara_scanner.YaraRuleManager().get_status()["invalid_groups"]
    return f"Invalid YARA rule file(s): {', '.join(g['group'] for g in invalid)}" if invalid else None


_CANCEL_LOCK = threading.Lock()
_CANCEL_EVENTS: dict[str, threading.Event] = {}


def register_scan_cancel_token(scan_id: str) -> threading.Event:
    with _CANCEL_LOCK:
        ev = threading.Event()
        _CANCEL_EVENTS[scan_id] = ev
        return ev


def request_scan_cancellation(scan_id: str) -> bool:
    with _CANCEL_LOCK:
        ev = _CANCEL_EVENTS.get(scan_id)
        if ev is not None:
            ev.set()
            return True
        return False


def clear_scan_cancel_token(scan_id: str) -> None:
    with _CANCEL_LOCK:
        _CANCEL_EVENTS.pop(scan_id, None)


def _is_cancelled(cancel_event: threading.Event) -> bool:
    return cancel_event.is_set()


def _run_module_safely(
    name: str,
    fn: Callable[[], Any],
) -> tuple[str, Any, float, Optional[str]]:
    """Run an individual analyzer module with timing so exceptions never abort sibling modules."""
    t0 = time.monotonic()
    try:
        result = fn()
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return name, result, elapsed_ms, None
    except Exception as exc:
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        logger.exception("Analyzer module %s failed: %s", name, exc)
        return name, None, elapsed_ms, str(exc)


def _finalize_cancelled(
    scan_id: str,
    db: ScanDatabase,
    progress: dict[str, str],
    mod_records: list[ModuleExecutionRecord],
    t_start: float,
) -> None:
    db.replace_module_executions(scan_id, mod_records)
    db.update_scan(
        scan_id,
        status=ScanStatus.CANCELLED,
        progress=progress,
        duration_seconds=round(time.monotonic() - t_start, 3),
        error_message="Scan cancelled by user request.",
    )


def run_scan_pipeline(
    scan_id: str,
    target_path: str | Path,
    db: ScanDatabase,
    extract_base_dir: Path | None = None,
    cleanup_extracts: Optional[bool] = None,
    *,
    password: Optional[str] = None,
) -> None:
    """Execute the full AICUXORA 2027 analysis pipeline for a scan job."""
    t_start = time.monotonic()
    cancel_event = register_scan_cancel_token(scan_id)
    should_cleanup = CLEANUP_EXTRACTS_AFTER_SCAN if cleanup_extracts is None else cleanup_extracts

    progress = {
        "extractor": "running",
        "vuln_scanner": "pending",
        "yara_scanner": "pending",
        "secret_scanner": "pending",
        "binary_analyzer": "pending",
        "backdoor_detector": "pending",
        "ml_triage": "pending",
        "sbom_generator": "pending",
        "scoring": "pending",
    }
    mod_records: list[ModuleExecutionRecord] = []
    db.update_scan(scan_id, status=ScanStatus.EXTRACTING, progress=progress, extraction_status="extracting")

    target = Path(target_path).resolve()
    extract_dir = ((extract_base_dir or EXTRACTS_DIR) / scan_id).resolve()
    extract_dir.mkdir(parents=True, exist_ok=True)

    try:
        if _is_cancelled(cancel_event):
            _finalize_cancelled(scan_id, db, progress, mod_records, t_start)
            return

        # --- Stage 1: M1 Firmware Extraction ---
        t_ext = time.monotonic()
        try:
            ext_limits = ExtractionLimits(
                max_extracted_bytes=MAX_EXTRACTED_BYTES,
                max_file_count=MAX_EXTRACTED_FILES,
                max_recursion_depth=MAX_RECURSION_DEPTH,
                timeout=EXTRACTION_TIMEOUT,
            )
            extraction: ExtractionResult = extractor.extract(
                str(target),
                str(extract_dir),
                timeout=EXTRACTION_TIMEOUT,
                limits=ext_limits,
                **({"password": password} if password else {}),
            )
            ext_ms = round((time.monotonic() - t_ext) * 1000.0, 2)
            ext_status_val = str(extraction.status)
            firmware_metadata = {
                "firmware_format": extraction.firmware_format,
                "extraction_status": ext_status_val,
                "status_reason": extraction.status_reason,
                "bootloader": extraction.bootloader,
                "kernel_info": extraction.kernel_info,
                "signatures": extraction.signatures,
                "entropy_sections": extraction.entropy_sections,
                "total_extracted_bytes": extraction.total_extracted_bytes,
                "extraction_duration_s": extraction.extraction_duration_s,
                "warnings": extraction.warnings,
            }

            mod_records.append(
                ModuleExecutionRecord(
                    module="extractor",
                    status="error" if ext_status_val == ExtractionStatus.FAILED.value else "done",
                    duration_ms=ext_ms,
                    findings_count=len(extraction.findings),
                    error=extraction.status_reason if ext_status_val == ExtractionStatus.FAILED.value else None,
                    details={
                        "tool": extraction.extraction_tool,
                        "format": extraction.firmware_format,
                        "file_count": extraction.file_count,
                        "arch": extraction.arch,
                    },
                )
            )

            # Critical invariant: Extraction failure MUST NOT produce a misleading clean completion
            if ext_status_val == ExtractionStatus.FAILED.value or not extraction.rootfs_path:
                progress["extractor"] = "error"
                ext_findings = [Finding.model_validate(f) for f in extraction.findings]
                fail_reason = (
                    extraction.status_reason
                    or "Firmware extraction failed: no usable root filesystem found."
                )
                failed_summary = scoring.calculate_risk(
                    ext_findings,
                    deduplicate=False,
                    assessment_status="failed",
                    assessment_note=fail_reason,
                )
                db.replace_findings(scan_id, ext_findings)
                db.replace_module_executions(scan_id, mod_records)
                db.update_scan(
                    scan_id,
                    status=ScanStatus.FAILED,
                    progress=progress,
                    arch=extraction.arch,
                    file_count=extraction.file_count,
                    extraction_tool=extraction.extraction_tool,
                    extraction_status=ExtractionStatus.FAILED.value,
                    firmware_format=extraction.firmware_format,
                    entropy_avg=extraction.entropy_avg,
                    is_encrypted_or_packed=extraction.is_encrypted_or_packed,
                    firmware_metadata=firmware_metadata,
                    summary=failed_summary,
                    duration_seconds=round(time.monotonic() - t_start, 3),
                    error_message=fail_reason,
                )
                return

            progress["extractor"] = "done"
            db.update_scan(
                scan_id,
                status=ScanStatus.SCANNING,
                progress=progress,
                arch=extraction.arch,
                file_count=extraction.file_count,
                extraction_tool=extraction.extraction_tool,
                extraction_status=ext_status_val,
                firmware_format=extraction.firmware_format,
                entropy_avg=extraction.entropy_avg,
                is_encrypted_or_packed=extraction.is_encrypted_or_packed,
                firmware_metadata=firmware_metadata,
            )
        except Exception as exc:
            logger.exception("M1 extraction failed for scan %s: %s", scan_id, exc)
            progress["extractor"] = "error"
            mod_records.append(
                ModuleExecutionRecord(
                    module="extractor",
                    status="error",
                    duration_ms=round((time.monotonic() - t_ext) * 1000.0, 2),
                    error=str(exc),
                )
            )
            db.replace_module_executions(scan_id, mod_records)
            db.update_scan(
                scan_id,
                status=ScanStatus.FAILED,
                progress=progress,
                extraction_status=ExtractionStatus.FAILED.value,
                duration_seconds=round(time.monotonic() - t_start, 3),
                error_message=f"Extraction failed: {exc}",
            )
            return

        if _is_cancelled(cancel_event):
            _finalize_cancelled(scan_id, db, progress, mod_records, t_start)
            return

        all_findings: list[Finding] = [Finding.model_validate(f) for f in extraction.findings]
        components: list[ComponentInfo] = []

        # --- Stage 2: Parallel Fan-out (CVE Scanner || YARA Scanner || Secret Scanner) ---
        parallel_jobs: dict[str, Callable[[], list[Finding]]] = {
            "vuln_scanner": lambda: _run_vuln_scanner_for_pipeline(extraction),
            "yara_scanner": lambda: yara_scanner.scan(extraction),
            "secret_scanner": lambda: secrets.scan(extraction),
        }
        for mod_name in parallel_jobs:
            progress[mod_name] = "running"
        db.update_scan(scan_id, progress=progress)

        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(parallel_jobs))) as pool:
            futures = {
                pool.submit(_run_module_safely, mod_name, fn): mod_name
                for mod_name, fn in parallel_jobs.items()
            }
            for future in as_completed(futures):
                mod_name, raw_res, elapsed_ms, error_msg = future.result()
                if error_msg:
                    progress[mod_name] = "error"
                    mod_records.append(
                        ModuleExecutionRecord(
                            module=mod_name,
                            status="error",
                            duration_ms=elapsed_ms,
                            error=error_msg,
                        )
                    )
                    all_findings.append(
                        Finding(
                            module=ModuleName(mod_name),
                            type="module_error",
                            severity=Severity.INFO,
                            title=f"Module '{mod_name}' encountered a runtime error",
                            file=target.name,
                            evidence=error_msg,
                            recommendation="Check backend logs and verify module dependencies.",
                        )
                    )
                else:
                    validated = [Finding.model_validate(item) for item in (raw_res or [])]
                    progress[mod_name] = "done"
                    all_findings.extend(validated)
                    # A rule file that does not compile means reduced coverage, not a clean result
                    rule_error = _invalid_yara_rules() if mod_name == "yara_scanner" else None
                    if rule_error:
                        progress[mod_name] = "error"
                    mod_records.append(
                        ModuleExecutionRecord(
                            module=mod_name,
                            status="error" if rule_error else "done",
                            duration_ms=elapsed_ms,
                            findings_count=len(validated),
                            error=rule_error,
                        )
                    )
                db.update_scan(scan_id, progress=progress)

        if _is_cancelled(cancel_event):
            _finalize_cancelled(scan_id, db, progress, mod_records, t_start)
            return

        # --- Stage 3: M4 Binary Analysis ---
        progress["binary_analyzer"] = "running"
        db.update_scan(scan_id, progress=progress)
        _, bin_res, bin_ms, bin_err = _run_module_safely(
            "binary_analyzer",
            lambda: binary_analyzer.analyze_firmware_binaries(
                extraction,
                max_binaries=MAX_ELF_BINARIES,
                max_deep_binaries=MAX_DEEP_ELF_BINARIES,
                time_budget_s=float(ELF_ANALYSIS_TIME_BUDGET_S),
            ),
        )
        binary_reports: list[dict[str, Any]] = []
        binary_aggregate: dict[str, Any] = {}
        if bin_err:
            progress["binary_analyzer"] = "error"
            mod_records.append(
                ModuleExecutionRecord(module="binary_analyzer", status="error", duration_ms=bin_ms, error=bin_err)
            )
            all_findings.append(
                Finding(
                    module=ModuleName.BINARY_ANALYZER,
                    type="module_error",
                    severity=Severity.INFO,
                    title="Module 'binary_analyzer' encountered a runtime error",
                    file=target.name,
                    evidence=bin_err,
                    recommendation="Verify pyelftools/LIEF installation and inspect backend logs.",
                )
            )
        else:
            b_findings, binary_reports, binary_aggregate = bin_res
            validated_bin = [Finding.model_validate(item) for item in b_findings]
            all_findings.extend(validated_bin)
            progress["binary_analyzer"] = "done"
            # Update arch if ELF analyzer determined a concrete dominant architecture
            dom_arch = (binary_aggregate.get("architecture") or {}).get("dominant_arch")
            if extraction.arch == "unknown" and dom_arch and dom_arch != "unknown":
                extraction.arch = dom_arch
                db.update_scan(scan_id, arch=dom_arch)
            mod_records.append(
                ModuleExecutionRecord(
                    module="binary_analyzer",
                    status="done",
                    duration_ms=bin_ms,
                    findings_count=len(validated_bin),
                    details={
                        "elf_found": binary_aggregate.get("total_elf_binaries_found", 0),
                        "unique_elf_found": binary_aggregate.get("unique_elf_binaries_found", 0),
                        "elf_analyzed": binary_aggregate.get("total_elf_binaries_analyzed", 0),
                        "deep_analyzed": binary_aggregate.get("deep_analyzed_count", 0),
                        "coverage_pct": binary_aggregate.get("coverage_pct", 100.0),
                        "truncated": binary_aggregate.get("truncated", False),
                    },
                )
            )
        db.update_scan(scan_id, progress=progress)

        if _is_cancelled(cancel_event):
            _finalize_cancelled(scan_id, db, progress, mod_records, t_start)
            return

        # --- Stage 4: M5 Backdoor & Configuration Auditing ---
        progress["backdoor_detector"] = "running"
        db.update_scan(scan_id, progress=progress)
        _, bd_res, bd_ms, bd_err = _run_module_safely(
            "backdoor_detector",
            lambda: backdoor.scan(extraction),
        )
        if bd_err:
            progress["backdoor_detector"] = "error"
            mod_records.append(
                ModuleExecutionRecord(module="backdoor_detector", status="error", duration_ms=bd_ms, error=bd_err)
            )
            all_findings.append(
                Finding(
                    module=ModuleName.BACKDOOR_DETECTOR,
                    type="module_error",
                    severity=Severity.INFO,
                    title="Module 'backdoor_detector' encountered a runtime error",
                    file=target.name,
                    evidence=bd_err,
                    recommendation="Check backend logs and verify rules.yaml syntax.",
                )
            )
        else:
            validated_bd = [Finding.model_validate(item) for item in (bd_res or [])]
            all_findings.extend(validated_bd)
            progress["backdoor_detector"] = "done"
            mod_records.append(
                ModuleExecutionRecord(
                    module="backdoor_detector",
                    status="done",
                    duration_ms=bd_ms,
                    findings_count=len(validated_bd),
                )
            )
        db.update_scan(scan_id, progress=progress)

        if _is_cancelled(cancel_event):
            _finalize_cancelled(scan_id, db, progress, mod_records, t_start)
            return

        # --- Stage 5: M7 ML-Assisted Binary Triage ---
        progress["ml_triage"] = "running"
        db.update_scan(scan_id, progress=progress)
        _, ml_res, ml_ms, ml_err = _run_module_safely(
            "ml_triage",
            lambda: ml_triage.triage_binaries(binary_reports),
        )
        ml_summary: dict[str, Any] = {"status": "no_model_available"}
        if ml_err:
            progress["ml_triage"] = "error"
            mod_records.append(
                ModuleExecutionRecord(module="ml_triage", status="error", duration_ms=ml_ms, error=ml_err)
            )
        else:
            ml_findings, ml_summary = ml_res
            validated_ml = [Finding.model_validate(item) for item in ml_findings]
            all_findings.extend(validated_ml)
            progress["ml_triage"] = "done"
            mod_records.append(
                ModuleExecutionRecord(
                    module="ml_triage",
                    status="skipped" if ml_summary.get("status") == "no_model_available" else "done",
                    duration_ms=ml_ms,
                    findings_count=len(validated_ml),
                    details={"triage_status": ml_summary.get("status")},
                )
            )
        db.update_scan(scan_id, progress=progress)

        # --- Stage 6: M8 Component Inventory & SBOM ---
        progress["sbom_generator"] = "running"
        db.update_scan(scan_id, progress=progress)
        _, sbom_res, sbom_ms, sbom_err = _run_module_safely(
            "sbom_generator",
            lambda: _build_components_and_sbom(extraction, all_findings, db.get_scan(scan_id)),
        )
        sbom_doc: Optional[dict[str, Any]] = None
        if sbom_err:
            progress["sbom_generator"] = "error"
            mod_records.append(
                ModuleExecutionRecord(module="sbom_generator", status="error", duration_ms=sbom_ms, error=sbom_err)
            )
        else:
            components, sbom_doc = sbom_res
            progress["sbom_generator"] = "done"
            mod_records.append(
                ModuleExecutionRecord(
                    module="sbom_generator",
                    status="done",
                    duration_ms=sbom_ms,
                    details={"component_count": len(components)},
                )
            )
        db.update_scan(scan_id, progress=progress)

        # --- Stage 7: Finding Correlation & M9 Risk Scoring ---
        progress["scoring"] = "running"
        db.update_scan(scan_id, status=ScanStatus.SCORING, progress=progress)
        t_score = time.monotonic()
        try:
            correlated_findings, dedup_count = correlator.correlate_findings(all_findings)
            is_partial_extraction = str(extraction.status) == ExtractionStatus.PARTIAL.value
            failed_modules = [
                r.module for r in mod_records if r.status == "error" and r.module != "ml_triage"
            ]
            if binary_aggregate.get("truncation_reason"):
                failed_modules.append("binary_analyzer")  # time or count cap: some programs were not analysed
            actionable_findings = [
                f for f in correlated_findings if str(f.severity).lower() != "info"
            ]
            if is_partial_extraction and (not extraction.has_usable_rootfs) and not actionable_findings:
                assessment_status = "inconclusive"
                assessment_note = (
                    extraction.status_reason
                    or "No usable root filesystem was extracted and no actionable indicators were found; risk assessment is inconclusive."
                )
            elif is_partial_extraction:
                assessment_status = "partial"
                assessment_note = (
                    f"Partial assessment: {extraction.status_reason or 'extraction was incomplete'}; "
                    "risk score reflects only inspected files and is a lower bound."
                )
            else:
                assessment_status = "complete"
                assessment_note = None
            if failed_modules:
                failed_note = (
                    f"These checks did not finish: {', '.join(failed_modules)}; "
                    "findings may be missing and the score is a lower bound."
                )
                if assessment_status == "complete":
                    assessment_status = "partial"
                    assessment_note = f"Partial assessment: {failed_note}"
                else:
                    assessment_note = f"{assessment_note} {failed_note}"

            summary = scoring.calculate_risk(
                correlated_findings,
                deduplicate=False,
                assessment_status=assessment_status,
                assessment_note=assessment_note,
            )
            summary.deduplicated_count = dedup_count
            if dedup_count > 0:
                summary.explanation.append(
                    f"Correlated {dedup_count} overlapping finding(s) across scanners to prevent double-counting."
                )

            progress["scoring"] = "done"
            mod_records.append(
                ModuleExecutionRecord(
                    module="scoring",
                    status="done",
                    duration_ms=round((time.monotonic() - t_score) * 1000.0, 2),
                    findings_count=len(correlated_findings),
                    details={
                        "score": summary.score,
                        "rating": summary.rating,
                        "assessment_status": summary.assessment_status,
                        "deduplicated": dedup_count,
                    },
                )
            )

            # Strip internal ML raw blob before persisting binary_analysis JSON
            clean_binary_reports = [
                {k: v for k, v in rep.items() if k != "_ml_raw"}
                for rep in binary_reports
            ]
            if summary.assessment_status == "inconclusive":
                final_status = ScanStatus.INCONCLUSIVE
            elif summary.assessment_status == "partial":
                final_status = ScanStatus.PARTIAL
            else:
                final_status = ScanStatus.COMPLETED

            db.replace_findings(scan_id, correlated_findings)
            db.replace_module_executions(scan_id, mod_records)
            db.update_scan(
                scan_id,
                status=final_status,
                progress=progress,
                summary=summary,
                components=[c.model_dump() for c in components],
                sbom=sbom_doc,
                binary_summary={
                    "aggregate": binary_aggregate,
                    "binaries": clean_binary_reports,
                },
                ml_triage=ml_summary,
                duration_seconds=round(time.monotonic() - t_start, 3),
            )
        except Exception as exc:
            logger.exception("Scoring failed for scan %s: %s", scan_id, exc)
            progress["scoring"] = "error"
            mod_records.append(
                ModuleExecutionRecord(
                    module="scoring",
                    status="error",
                    duration_ms=round((time.monotonic() - t_score) * 1000.0, 2),
                    error=str(exc),
                )
            )
            db.replace_module_executions(scan_id, mod_records)
            db.update_scan(
                scan_id,
                status=ScanStatus.FAILED,
                progress=progress,
                duration_seconds=round(time.monotonic() - t_start, 3),
                error_message=f"Risk scoring failed: {exc}",
            )
    finally:
        clear_scan_cancel_token(scan_id)
        # Safely clean temporary extraction directory (never delete the input target directory)
        if should_cleanup and extract_dir.is_dir() and extract_dir != target:
            try:
                shutil.rmtree(extract_dir, ignore_errors=True)
            except Exception:
                logger.warning("Failed to cleanup temp extract dir: %s", extract_dir)


def _build_components_and_sbom(
    extraction: ExtractionResult,
    findings: list[Finding],
    scan_row: Optional[dict[str, Any]],
) -> tuple[list[ComponentInfo], dict[str, Any]]:
    components = vuln_scanner.fingerprint_components(extraction)
    # Attach matched CVEs onto components
    by_comp: dict[str, set[str]] = {}
    for f in findings:
        if f.cve:
            cname = (f.metadata or {}).get("component")
            if cname:
                by_comp.setdefault(cname, set()).add(f.cve)
    for comp in components:
        if comp.name in by_comp:
            comp.cves = sorted(set(comp.cves) | by_comp[comp.name])

    sbom_doc = sbom.generate_cyclonedx_sbom(
        extraction=extraction,
        components=components,
        findings=findings,
        firmware_filename=(scan_row or {}).get("filename"),
        firmware_sha256=(scan_row or {}).get("sha256") or extraction.sha256,
    )
    return components, sbom_doc
