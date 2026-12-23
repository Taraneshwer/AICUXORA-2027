"""M7: Model training and comparative selection (Random Forest, XGBoost, Isolation Forest).

This module NEVER fabricates training data or accuracy metrics. Callers must supply
an actual labelled (or benign-baseline for Isolation Forest) dataset of extracted
ELF feature vectors to train and evaluate candidate models.
"""

from __future__ import annotations

from typing import Any, Optional

from engine.ml_triage.evaluation import evaluate_binary_classifier
from engine.ml_triage.feature_extractor import FEATURE_NAMES


def build_candidate_models(random_state: int = 42) -> dict[str, Any]:
    """Instantiate normalized candidate pipelines for evaluation."""
    from sklearn.ensemble import IsolationForest, RandomForestClassifier  # type: ignore
    from sklearn.pipeline import Pipeline  # type: ignore
    from sklearn.preprocessing import StandardScaler  # type: ignore

    candidates: dict[str, Any] = {
        "random_forest": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=150,
                        max_depth=12,
                        class_weight="balanced",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "isolation_forest": Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    IsolationForest(
                        n_estimators=150,
                        contamination="auto",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
    }

    try:
        from xgboost import XGBClassifier  # type: ignore

        candidates["xgboost"] = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "clf",
                    XGBClassifier(
                        n_estimators=120,
                        max_depth=6,
                        learning_rate=0.1,
                        eval_metric="logloss",
                        random_state=random_state,
                    ),
                ),
            ]
        )
    except Exception:
        pass

    return candidates


def train_and_select_model(
    X: list[list[float]],
    y: Optional[list[int]] = None,
    feature_names: Optional[list[str]] = None,
    test_size: float = 0.25,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train candidate models on real data, evaluate them, and select the best model."""
    import numpy as np  # type: ignore
    from sklearn.model_selection import train_test_split  # type: ignore

    names = feature_names or FEATURE_NAMES
    X_arr = np.asarray(X, dtype=float)
    if X_arr.ndim != 2 or X_arr.shape[0] < 6:
        raise ValueError("Training requires at least 6 feature samples in a 2D array.")

    candidates = build_candidate_models(random_state=random_state)

    # Unsupervised mode (benign firmware binaries only -> Isolation Forest)
    if y is None or len(set(y)) < 2:
        model = candidates["isolation_forest"]
        model.fit(X_arr)
        return {
            "selected_name": "isolation_forest",
            "model": model,
            "model_kind": "unsupervised_anomaly",
            "feature_names": names,
            "metrics": {"samples": int(X_arr.shape[0]), "note": "Unsupervised fit (no dual-class labels provided)"},
            "all_evaluations": {},
        }

    y_arr = np.asarray(y, dtype=int)
    stratify = y_arr if min(int((y_arr == 0).sum()), int((y_arr == 1).sum())) >= 2 else None
    X_train, X_val, y_train, y_val = train_test_split(
        X_arr, y_arr, test_size=test_size, random_state=random_state, stratify=stratify
    )

    evaluations: dict[str, dict[str, Any]] = {}
    trained_models: dict[str, Any] = {}

    for name, pipe in candidates.items():
        if name == "isolation_forest":
            benign_train = X_train[y_train == 0]
            if len(benign_train) < 3:
                continue
            pipe.fit(benign_train)
            raw_pred = pipe.predict(X_val)  # -1 anomaly -> 1 suspicious, 1 normal -> 0
            y_pred = [1 if p == -1 else 0 for p in raw_pred]
            scores = (-pipe.decision_function(X_val)).tolist()
            evaluations[name] = evaluate_binary_classifier(y_val.tolist(), y_pred, scores)
            trained_models[name] = pipe
        else:
            pipe.fit(X_train, y_train)
            y_pred = pipe.predict(X_val).tolist()
            y_prob = pipe.predict_proba(X_val)[:, 1].tolist() if hasattr(pipe, "predict_proba") else None
            evaluations[name] = evaluate_binary_classifier(y_val.tolist(), y_pred, y_prob)
            trained_models[name] = pipe

    best_name = max(
        evaluations.keys(),
        key=lambda k: (evaluations[k].get("f1_score", 0.0), evaluations[k].get("precision", 0.0)),
    )
    return {
        "selected_name": best_name,
        "model": trained_models[best_name],
        "model_kind": "unsupervised_anomaly" if best_name == "isolation_forest" else "supervised_classifier",
        "feature_names": names,
        "metrics": evaluations[best_name],
        "all_evaluations": evaluations,
    }
