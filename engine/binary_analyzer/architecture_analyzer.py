"""M4: Architecture aggregation and cross-binary consistency analyzer."""

from __future__ import annotations

from collections import Counter
from typing import Any

from engine.binary_analyzer.elf_parser import ELFAnalysis
from engine.models import Finding, FindingClassification, ModuleName, Severity


def analyze_architectures(analyses: list[ELFAnalysis]) -> tuple[dict[str, Any], list[Finding]]:
    """Aggregate ELF architectures and flag unexpected mixed-architecture binaries."""
    findings: list[Finding] = []
    if not analyses:
        return {"dominant_arch": "unknown", "distribution": {}, "mixed_architectures": False}, findings

    arch_counts = Counter(a.arch for a in analyses if a.arch and a.arch != "unknown")
    endian_counts = Counter(a.endianness for a in analyses if a.endianness != "unknown")
    class_counts = Counter(a.elf_class for a in analyses if a.elf_class != "unknown")

    dominant_arch = arch_counts.most_common(1)[0][0] if arch_counts else "unknown"
    mixed = len(arch_counts) > 1

    # Flag unexpected outlier architectures (excluding benign ARM/ARM64 or x86/x86_64 multilib pairs)
    compatible_pairs = {frozenset({"ARM", "ARM64"}), frozenset({"x86", "x86_64"}), frozenset({"PowerPC", "PowerPC64"})}
    if mixed and frozenset(arch_counts.keys()) not in compatible_pairs:
        outliers = [a for a in analyses if a.arch != dominant_arch and a.arch != "unknown"]
        if outliers:
            sample_files = ", ".join(f"{o.file} ({o.arch})" for o in outliers[:5])
            findings.append(
                Finding(
                    module=ModuleName.BINARY_ANALYZER,
                    type="mixed_architecture_binaries",
                    severity=Severity.INFO,
                    title=f"Unexpected mixed ELF architectures detected (primary: {dominant_arch})",
                    file=outliers[0].file,
                    evidence=f"Distribution={dict(arch_counts)}; outliers: {sample_files}",
                    confidence=0.85,
                    category="binary_architecture",
                    classification=FindingClassification.INFORMATIONAL.value,
                    recommendation="Verify whether binaries compiled for a different architecture belong to a co-processor or were left over from build tooling.",
                )
            )

    summary = {
        "dominant_arch": dominant_arch,
        "distribution": dict(arch_counts),
        "endianness": dict(endian_counts),
        "elf_classes": dict(class_counts),
        "mixed_architectures": mixed,
        "total_elf_binaries": len(analyses),
    }
    return summary, findings
