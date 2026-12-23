"""M4: Advanced ELF and Binary Analysis Subsystem.

Coordinates ELF parsing, architecture analysis, hardening evaluation, contextual
function analysis, strings inspection, and shared library dependency mapping.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from engine.binary_analyzer.architecture_analyzer import analyze_architectures
from engine.binary_analyzer.dependency_analyzer import analyze_dependencies
from engine.binary_analyzer.elf_parser import ELFAnalysis, parse_elf
from engine.binary_analyzer.function_analyzer import analyze_functions
from engine.binary_analyzer.hardening_analyzer import analyze_hardening
from engine.binary_analyzer.strings_analyzer import analyze_binary_strings
from engine.models import ExtractionResult, Finding
from engine.utils import is_elf_file, iter_rootfs_files


def analyze_firmware_binaries(
    extraction: ExtractionResult,
    max_binaries: int = 50,
    max_file_size_bytes: int = 16 * 1024 * 1024,
) -> tuple[list[Finding], list[dict[str, Any]], dict[str, Any]]:
    """Run complete static ELF analysis across extracted firmware rootfs.

    Returns:
        (findings, binary_reports, aggregate_summary)
    """
    if not extraction.rootfs_path:
        return [], [], {"total_elf_binaries": 0}
    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return [], [], {"total_elf_binaries": 0}

    parsed_list: list[ELFAnalysis] = []
    binary_reports: list[dict[str, Any]] = []
    findings: list[Finding] = []

    # Prioritize standard binary directories first, then libraries
    elf_candidates: list[tuple[str, Path]] = []
    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=max_file_size_bytes):
        if is_elf_file(abs_path):
            elf_candidates.append((rel_path, abs_path))

    def _priority(item: tuple[str, Path]) -> tuple[int, str]:
        p = item[0]
        if p.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")):
            return (0, p)
        if p.startswith(("/www/", "/opt/")):
            return (1, p)
        return (2, p)

    elf_candidates.sort(key=_priority)

    for rel_path, abs_path in elf_candidates[:max_binaries]:
        parsed = parse_elf(rel_path, abs_path)
        if parsed is None:
            continue
        parsed_list.append(parsed)

        hardening_info, h_findings = analyze_hardening(parsed)
        func_info, f_findings = analyze_functions(parsed, hardening_info)
        str_info, s_findings = analyze_binary_strings(parsed)

        findings.extend(h_findings)
        findings.extend(f_findings)
        findings.extend(s_findings)

        report_entry = parsed.to_summary_dict()
        report_entry["hardening"] = hardening_info
        report_entry["functions"] = func_info
        report_entry["strings_stats"] = {
            "string_count": str_info["string_count"],
            "avg_length": str_info["avg_length"],
            "url_count": len(str_info["urls"]),
            "command_template_count": len(str_info["command_templates"]),
        }
        # Attach parsed section/symbol statistics for ML feature extraction
        report_entry["_ml_raw"] = {
            "section_entropies": [s.entropy for s in parsed.sections],
            "wx_section_count": len(hardening_info["wx_sections"]),
            "imported_functions": parsed.imported_functions,
            "exported_functions": parsed.exported_functions,
            "shared_libraries": parsed.shared_libraries,
            "strings_info": str_info,
        }
        binary_reports.append(report_entry)

    arch_summary, arch_findings = analyze_architectures(parsed_list)
    dep_summary, dep_findings = analyze_dependencies(parsed_list, rootfs, extraction.file_list)
    findings.extend(arch_findings)
    findings.extend(dep_findings)

    aggregate = {
        "architecture": arch_summary,
        "dependencies": dep_summary,
        "total_elf_binaries_found": len(elf_candidates),
        "total_elf_binaries_analyzed": len(parsed_list),
    }
    return findings, binary_reports, aggregate


def scan(
    extraction: ExtractionResult,
    max_binaries: int = 50,
) -> list[Finding]:
    """Run M4 binary analysis and return canonical Finding list."""
    findings, _, _ = analyze_firmware_binaries(extraction, max_binaries=max_binaries)
    return findings
