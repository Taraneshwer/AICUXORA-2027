"""M7: Explainable ML-assisted suspicious binary predictor.

Gracefully returns `no_model_available` when no trained model artifact is installed,
keeping the rest of the firmware analysis pipeline 100% operational.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any, Optional

from engine.ml_triage.feature_extractor import (
    FEATURE_NAMES,
    extract_binary_features,
    feature_dict_to_vector,
)
from engine.ml_triage.model_manager import ModelManager
from engine.models import Finding, FindingClassification, ModuleName, Severity


def _explain_prediction(
    model: Any,
    feature_names: list[str],
    raw_vector: list[float],
    top_k: int = 4,
) -> list[dict[str, Any]]:
    """Produce human-readable top contributing features using scaler z-scores and model importances."""
    import numpy as np  # type: ignore

    vec = np.asarray(raw_vector, dtype=float)
    z_scores = vec
    if hasattr(model, "named_steps") and "scaler" in model.named_steps:
        try:
            z_scores = model.named_steps["scaler"].transform(vec.reshape(1, -1))[0]
        except Exception:
            z_scores = vec

    importances = np.ones(len(feature_names), dtype=float)
    clf = model.named_steps.get("clf") if hasattr(model, "named_steps") else model
    if hasattr(clf, "feature_importances_"):
        try:
            imp = np.asarray(clf.feature_importances_, dtype=float)
            if len(imp) == len(feature_names):
                importances = imp
        except Exception:
            pass

    contributions = []
    for idx, name in enumerate(feature_names):
        impact = abs(float(z_scores[idx])) * float(importances[idx])
        contributions.append(
            {
                "feature": name,
                "value": round(float(raw_vector[idx]), 4),
                "z_score": round(float(z_scores[idx]), 3),
                "impact": round(impact, 4),
            }
        )
    contributions.sort(key=lambda item: item["impact"], reverse=True)
    return contributions[:top_k]


def triage_binaries(
    binary_reports: list[dict[str, Any]],
    models_dir: Optional[str | Path] = None,
) -> tuple[list[Finding], dict[str, Any]]:
    """Run ML triage over parsed ELF binary reports if a trained model is installed.

    Returns:
        (findings, triage_summary)
    """
    manager = ModelManager(models_dir=models_dir)
    model, metadata = manager.load_active_model()

    if model is None or metadata is None:
        return [], {
            "status": "no_model_available",
            "infrastructure_implemented": True,
            "operational": False,
            "model_version": None,
            "binaries_evaluated": 0,
            "flagged_count": 0,
            "predictions": [],
            "note": "No trained ML triage model is installed; ML detection is inactive and all findings come from static analysis.",
        }

    if not binary_reports:
        return [], {
            "status": "no_elf_binaries",
            "infrastructure_implemented": True,
            "operational": True,
            "model_version": metadata.get("version"),
            "algorithm": metadata.get("algorithm"),
            "binaries_evaluated": 0,
            "flagged_count": 0,
            "predictions": [],
        }

    import numpy as np  # type: ignore

    feature_names: list[str] = metadata.get("feature_names") or FEATURE_NAMES
    threshold = float(metadata.get("threshold", 0.65))
    model_kind = str(metadata.get("model_kind", "supervised_classifier"))

    findings: list[Finding] = []
    predictions: list[dict[str, Any]] = []

    for report in binary_reports:
        f_dict = extract_binary_features(report)
        vec = feature_dict_to_vector(f_dict, feature_names)
        X = np.asarray([vec], dtype=float)

        if model_kind == "unsupervised_anomaly":
            raw_decision = float(model.decision_function(X)[0])
            # Map IsolationForest decision score (negative = anomalous) to [0, 1]
            suspicion_score = round(1.0 / (1.0 + math.exp(4.0 * raw_decision)), 4)
            is_suspicious = suspicion_score >= threshold
        elif hasattr(model, "predict_proba"):
            suspicion_score = round(float(model.predict_proba(X)[0][1]), 4)
            is_suspicious = suspicion_score >= threshold
        else:
            pred = int(model.predict(X)[0])
            suspicion_score = 1.0 if pred == 1 else 0.0
            is_suspicious = pred == 1

        confidence = round(min(0.95, max(0.5, abs(suspicion_score - 0.5) * 2.0)), 3)
        top_features = _explain_prediction(model, feature_names, vec)

        pred_entry = {
            "file": report.get("file", "unknown"),
            "arch": report.get("arch", "unknown"),
            "suspicion_score": suspicion_score,
            "confidence": confidence,
            "flagged": is_suspicious,
            "top_features": top_features,
        }
        predictions.append(pred_entry)

        if is_suspicious:
            reasons = ", ".join(f"{tf['feature']}={tf['value']}" for tf in top_features[:3])
            findings.append(
                Finding(
                    module=ModuleName.ML_TRIAGE,
                    type="ml_suspicious_binary",
                    severity=Severity.MEDIUM if suspicion_score >= 0.8 else Severity.LOW,
                    title=f"ML Triage flagged unusual ELF binary (score={suspicion_score:.2f})",
                    file=report.get("file", "unknown"),
                    evidence=f"Model {metadata.get('algorithm')} v{metadata.get('version')} score={suspicion_score:.2f}; key features: {reasons}",
                    cvss=None,
                    confidence=confidence,
                    category="ml_triage",
                    classification=FindingClassification.REQUIRES_VERIFICATION.value,
                    needs_verification=True,
                    recommendation="Prioritize this binary for manual reverse-engineering review; ML triage is an investigative indicator, not a confirmed vulnerability.",
                    metadata={
                        "model_version": metadata.get("version"),
                        "algorithm": metadata.get("algorithm"),
                        "suspicion_score": suspicion_score,
                        "top_features": top_features,
                    },
                )
            )

    predictions.sort(key=lambda p: p["suspicion_score"], reverse=True)
    return findings, {
        "status": "completed",
        "infrastructure_implemented": True,
        "operational": True,
        "model_version": metadata.get("version"),
        "algorithm": metadata.get("algorithm"),
        "model_kind": model_kind,
        "binaries_evaluated": len(predictions),
        "flagged_count": sum(1 for p in predictions if p["flagged"]),
        "predictions": predictions[:50],
    }
