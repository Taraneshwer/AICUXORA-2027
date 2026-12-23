"""M4: Shared library dependency analyzer across ELF binaries in rootfs."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from engine.binary_analyzer.elf_parser import ELFAnalysis
from engine.models import Finding, FindingClassification, ModuleName, Severity

_LEGACY_LIBS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^lib(?:ssl|crypto)\.so\.(0\.9\.|1\.0\.)", re.IGNORECASE), "End-of-life OpenSSL 0.9.x/1.0.x shared library"),
    (re.compile(r"^libuClibc-0\.9\.", re.IGNORECASE), "Legacy uClibc 0.9.x C library"),
]


def analyze_dependencies(
    analyses: list[ELFAnalysis],
    rootfs: Path,
    file_list: list[str],
) -> tuple[dict[str, Any], list[Finding]]:
    """Map DT_NEEDED library dependencies and flag legacy cryptographic library linkages."""
    available_lib_names = {Path(p).name for p in file_list}
    dep_map: dict[str, list[str]] = {}
    missing_libs: set[str] = set()
    legacy_hits: dict[str, list[str]] = {}

    for analysis in analyses:
        if not analysis.shared_libraries:
            continue
        dep_map[analysis.file] = list(analysis.shared_libraries)
        for lib in analysis.shared_libraries:
            if available_lib_names and lib not in available_lib_names:
                missing_libs.add(lib)
            for pattern, desc in _LEGACY_LIBS:
                if pattern.match(lib):
                    legacy_hits.setdefault(f"{lib} ({desc})", []).append(analysis.file)

    findings: list[Finding] = []
    for lib_label, consumers in legacy_hits.items():
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="legacy_shared_library",
                severity=Severity.MEDIUM,
                title=f"Binaries linked against legacy library: {lib_label}",
                file=consumers[0],
                evidence=f"Linked by {len(consumers)} binary/binaries: {', '.join(consumers[:5])}",
                cvss=5.3,
                confidence=0.85,
                category="binary_dependencies",
                classification=FindingClassification.SECURITY_WEAKNESS.value,
                recommendation="Upgrade the underlying library to a supported release and rebuild dependent binaries.",
                metadata={"library": lib_label, "consumers": consumers[:20]},
            )
        )

    summary = {
        "binaries_with_deps": len(dep_map),
        "unique_libraries": sorted({lib for libs in dep_map.values() for lib in libs}),
        "missing_from_rootfs": sorted(missing_libs)[:30],
    }
    return summary, findings
