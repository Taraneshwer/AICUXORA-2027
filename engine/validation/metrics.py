"""M13: Detection accuracy and benchmarking metrics computation.

Explicitly separates synthetic fixture validation from real-world firmware
validation so synthetic test scores are NEVER represented as real-world accuracy.
"""

from __future__ import annotations

from typing import Any, Optional


def compute_classification_metrics(
    tp: int,
    fp: int,
    tn: int,
    fn: int,
) -> dict[str, Any]:
    """Compute precision, recall, F1 score, and raw confusion counts."""
    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0 if (fp == 0 and fn == 0) else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0 if (fn == 0 and fp == 0) else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def _aggregate_subset(executed: list[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not executed:
        return None
    tp = sum(r["metrics"]["true_positives"] for r in executed if r.get("metrics"))
    fp = sum(r["metrics"]["false_positives"] for r in executed if r.get("metrics"))
    tn = sum(r["metrics"]["true_negatives"] for r in executed if r.get("metrics"))
    fn = sum(r["metrics"]["false_negatives"] for r in executed if r.get("metrics"))
    ext_expected_ok = [r for r in executed if r.get("expected_extraction_status") == "extracted"]
    ext_matched = sum(1 for r in executed if r.get("extraction_status_matched"))
    ext_success_rate = (
        round(
            sum(1 for r in ext_expected_ok if r.get("actual_extraction_status") == "extracted")
            / len(ext_expected_ok),
            4,
        )
        if ext_expected_ok
        else 1.0
    )
    durations = [r["duration_s"] for r in executed if r.get("duration_s") is not None]
    out = compute_classification_metrics(tp, fp, tn, fn)
    out.update(
        {
            "samples_executed": len(executed),
            "extraction_status_accuracy": round(ext_matched / len(executed), 4),
            "extraction_success_rate": ext_success_rate,
            "avg_scan_duration_s": round(sum(durations) / len(durations), 3) if durations else 0.0,
        }
    )
    return out


def aggregate_validation_results(sample_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate per-sample validation results separating synthetic vs real-world firmware."""
    executed = [r for r in sample_results if not r.get("skipped")]
    synthetic_exec = [r for r in executed if r.get("sample_origin") == "synthetic"]
    real_exec = [r for r in executed if r.get("sample_origin", "real_firmware") == "real_firmware"]

    tp = sum(r["metrics"]["true_positives"] for r in executed if r.get("metrics"))
    fp = sum(r["metrics"]["false_positives"] for r in executed if r.get("metrics"))
    tn = sum(r["metrics"]["true_negatives"] for r in executed if r.get("metrics"))
    fn = sum(r["metrics"]["false_negatives"] for r in executed if r.get("metrics"))

    ext_expected_ok = [r for r in executed if r.get("expected_extraction_status") == "extracted"]
    ext_matched = sum(1 for r in executed if r.get("extraction_status_matched"))
    ext_success_rate = (
        round(
            sum(1 for r in ext_expected_ok if r.get("actual_extraction_status") == "extracted")
            / len(ext_expected_ok),
            4,
        )
        if ext_expected_ok
        else 1.0
    )

    durations = [r["duration_s"] for r in executed if r.get("duration_s") is not None]
    per_module: dict[str, dict[str, int]] = {}
    for r in executed:
        for mod, cnt in (r.get("module_finding_counts") or {}).items():
            entry = per_module.setdefault(mod, {"total_findings": 0, "samples_with_hits": 0})
            entry["total_findings"] += int(cnt)
            if cnt > 0:
                entry["samples_with_hits"] += 1

    disclaimer = (
        "No real-world firmware images were executed in this run; metrics reflect synthetic test fixtures ONLY and do NOT represent real-world detection accuracy."
        if not real_exec
        else f"Executed {len(real_exec)} real-world firmware sample(s) and {len(synthetic_exec)} synthetic fixture(s)."
    )

    overall = compute_classification_metrics(tp, fp, tn, fn)
    overall.update(
        {
            "samples_total": len(sample_results),
            "samples_executed": len(executed),
            "samples_skipped": len(sample_results) - len(executed),
            "synthetic_samples_executed": len(synthetic_exec),
            "real_firmware_samples_executed": len(real_exec),
            "synthetic_metrics": _aggregate_subset(synthetic_exec),
            "real_firmware_metrics": _aggregate_subset(real_exec),
            "disclaimer": disclaimer,
            "extraction_status_accuracy": round(ext_matched / len(executed), 4) if executed else 0.0,
            "extraction_success_rate": ext_success_rate,
            "avg_scan_duration_s": round(sum(durations) / len(durations), 3) if durations else 0.0,
            "per_module_stats": per_module,
        }
    )
    return overall
