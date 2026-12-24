"""M7: Model persistence, versioning, and metadata management."""

from __future__ import annotations

import datetime
import json
from pathlib import Path
from typing import Any, Optional

DEFAULT_MODELS_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "models" / "ml_triage"


class ModelManager:
    """Manages versioned ML triage model artifacts and JSON metadata sidecars."""

    def __init__(self, models_dir: Optional[str | Path] = None) -> None:
        self.models_dir = Path(models_dir) if models_dir else DEFAULT_MODELS_DIR

    def save_model(
        self,
        model: Any,
        version: str,
        algorithm: str,
        model_kind: str,
        feature_names: list[str],
        metrics: dict[str, Any],
        dataset_description: str,
        threshold: float = 0.65,
        set_active: bool = True,
    ) -> dict[str, Any]:
        import joblib  # type: ignore

        ver_dir = self.models_dir / version
        ver_dir.mkdir(parents=True, exist_ok=True)
        model_path = ver_dir / "model.joblib"
        meta_path = ver_dir / "metadata.json"

        metadata = {
            "version": version,
            "algorithm": algorithm,
            "model_kind": model_kind,
            "feature_names": feature_names,
            "threshold": threshold,
            "metrics": metrics,
            "dataset_description": dataset_description,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "model_file": str(model_path.name),
        }
        joblib.dump(model, model_path)
        meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

        if set_active:
            active_file = self.models_dir / "active.json"
            active_file.write_text(json.dumps({"active_version": version}, indent=2), encoding="utf-8")
        return metadata

    def get_active_version(self) -> Optional[str]:
        active_file = self.models_dir / "active.json"
        if active_file.is_file():
            try:
                data = json.loads(active_file.read_text(encoding="utf-8"))
                ver = data.get("active_version")
                if ver and (self.models_dir / ver / "model.joblib").is_file():
                    return str(ver)
            except Exception:
                return None
        return None

    def load_active_model(self) -> tuple[Optional[Any], Optional[dict[str, Any]]]:
        """Load the active trained model and its metadata, or (None, None) if unavailable."""
        ver = self.get_active_version()
        if not ver:
            return None, None
        ver_dir = self.models_dir / ver
        model_path = ver_dir / "model.joblib"
        meta_path = ver_dir / "metadata.json"
        if not model_path.is_file() or not meta_path.is_file():
            return None, None
        try:
            import joblib  # type: ignore

            model = joblib.load(model_path)
            metadata = json.loads(meta_path.read_text(encoding="utf-8"))
            return model, metadata
        except Exception:
            return None, None

    def get_status(self) -> dict[str, Any]:
        """Return ML subsystem status without crashing when no model is installed."""
        sklearn_ok = False
        try:
            import sklearn  # noqa: F401
            import joblib  # noqa: F401

            sklearn_ok = True
        except Exception:
            pass

        ver = self.get_active_version()
        metadata = None
        if ver:
            meta_path = self.models_dir / ver / "metadata.json"
            if meta_path.is_file():
                try:
                    metadata = json.loads(meta_path.read_text(encoding="utf-8"))
                except Exception:
                    metadata = None

        is_operational = bool(sklearn_ok and ver and metadata)
        return {
            "infrastructure_implemented": True,
            "ml_runtime_available": sklearn_ok,
            "model_loaded": bool(ver and metadata),
            "operational": is_operational,
            "active_version": ver,
            "models_dir": str(self.models_dir),
            "metadata": metadata,
            "note": (
                "Active trained ML triage model ready."
                if is_operational
                else "ML triage infrastructure is implemented, but no trained model is installed (operational=false). Static analysis operates independently."
            ),
        }
