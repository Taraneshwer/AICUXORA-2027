"""M13: Ground-truth validation and benchmarking package."""

from engine.validation.manifest import FindingMatcher, ValidationManifest, ValidationSample, load_manifest
from engine.validation.metrics import aggregate_validation_results, compute_classification_metrics
from engine.validation.runner import evaluate_sample, run_validation_suite

__all__ = [
    "FindingMatcher",
    "ValidationManifest",
    "ValidationSample",
    "aggregate_validation_results",
    "compute_classification_metrics",
    "evaluate_sample",
    "load_manifest",
    "run_validation_suite",
]
