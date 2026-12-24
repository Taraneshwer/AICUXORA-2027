"""M13: Ground-truth firmware validation and benchmarking runner."""

from __future__ import annotations

import json
import tempfile
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from api.config import EXTRACTS_DIR, REPO_ROOT
from api.database import ScanDatabase
from engine import (
    backdoor,
    binary_analyzer,
    correlator,
    extractor,
    secrets,
    vuln_scanner,
    yara_scanner,
)
from engine.models import ExtractionStatus, Finding
from engine.validation.manifest import (
    DEFAULT_MANIFEST_PATH,
    FindingMatcher,
    ValidationManifest,
    ValidationSample,
    load_manifest,
)
from engine.validation.metrics import aggregate_validation_results, compute_classification_metrics


def _matches_finding(matcher: FindingMatcher, finding: Finding) -> bool:
    if matcher.module and str(finding.module).lower() != matcher.module.lower():
        return False
    if matcher.type and finding.type.lower() != matcher.type.lower():
        return False
    if matcher.cve and (finding.cve or "").upper() != matcher.cve.upper():
        return False
    if matcher.file_contains and matcher.file_contains.lower() not in finding.file.lower():
        return False
    if matcher.title_contains and matcher.title_contains.lower() not in finding.title.lower():
        return False
    return True


def evaluate_sample(sample: ValidationSample, base_dir: Path) -> dict[str, Any]:
    """Run the full static analysis pipeline on a single labelled sample and score matches."""
    target = (base_dir / sample.path).resolve()
    if not target.exists():
        return {
            "sample_id": sample.id,
            "name": sample.name,
            "sample_origin": sample.sample_origin,
            "categories": list(sample.categories),
            "skipped": True,
            "reason": f"Sample path not present locally: {sample.path}",
            "metrics": None,
        }

    t0 = time.monotonic()
    # Unpack on the workspace disk like the API does: the container's /tmp is too small for full disk images
    EXTRACTS_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"val_{sample.id}_", dir=EXTRACTS_DIR) as tmp_dir:
        extraction = extractor.extract(str(target), tmp_dir)
        findings: list[Finding] = list(extraction.findings)
        if str(extraction.status) != ExtractionStatus.FAILED.value and extraction.rootfs_path:
            findings.extend(vuln_scanner.scan(extraction))
            findings.extend(yara_scanner.scan(extraction))
            findings.extend(binary_analyzer.scan(extraction))
            findings.extend(backdoor.scan(extraction))
            findings.extend(secrets.scan(extraction))

        correlated, _ = correlator.correlate_findings(findings)
        duration_s = round(time.monotonic() - t0, 3)

    tp = 0
    fn = 0
    matched_expected: list[str] = []
    missed_expected: list[str] = []

    for exp in sample.expected_findings:
        if any(_matches_finding(exp, f) for f in correlated):
            tp += 1
            matched_expected.append(exp.label)
        else:
            fn += 1
            missed_expected.append(exp.label)

    fp = 0
    tn = 0
    triggered_forbidden: list[str] = []
    for forb in sample.forbidden_findings:
        if any(_matches_finding(forb, f) for f in correlated):
            fp += 1
            triggered_forbidden.append(forb.label)
        else:
            tn += 1

    mod_counts = Counter(str(f.module) for f in correlated)
    return {
        "sample_id": sample.id,
        "name": sample.name,
        "sample_origin": sample.sample_origin,
        "categories": list(sample.categories),
        "skipped": False,
        "duration_s": duration_s,
        "expected_extraction_status": sample.expected_extraction_status,
        "actual_extraction_status": str(extraction.status),
        "extraction_status_matched": str(extraction.status) == sample.expected_extraction_status,
        "expected_arch": sample.expected_arch,
        "actual_arch": extraction.arch,
        "arch_matched": (sample.expected_arch is None or extraction.arch == sample.expected_arch),
        "total_findings": len(correlated),
        "module_finding_counts": dict(mod_counts),
        "matched_expected": matched_expected,
        "missed_expected": missed_expected,
        "triggered_forbidden": triggered_forbidden,
        "metrics": compute_classification_metrics(tp, fp, tn, fn),
    }


def run_validation_suite(
    manifest_path: Optional[str | Path] = None,
    base_dir: Optional[Path] = None,
    db: Optional[ScanDatabase] = None,
) -> dict[str, Any]:
    """Execute validation benchmarks across all samples in a ground-truth manifest."""
    mpath = Path(manifest_path) if manifest_path else DEFAULT_MANIFEST_PATH
    manifest: ValidationManifest = load_manifest(mpath)
    root = base_dir or REPO_ROOT

    sample_results = [evaluate_sample(sample, root) for sample in manifest.samples]
    summary = aggregate_validation_results(sample_results)
    run_id = uuid.uuid4().hex[:12]

    if db is not None:
        return db.save_validation_run(
            run_id=run_id,
            manifest_path=str(mpath),
            summary=summary,
            results=sample_results,
        )

    return {
        "id": run_id,
        "manifest_path": str(mpath),
        "summary": summary,
        "results": sample_results,
    }


if __name__ == "__main__":
    report = run_validation_suite()
    print(json.dumps(report, indent=2))
