"""M4: Scalable Two-Tier ELF and Binary Analysis Subsystem.

Tier 1 (High-Coverage Fast Pass): Parses ELF headers, architecture, hardening
  (NX/PIE/Canary/RELRO/W+X/RPATH), imported functions, and shared-library
  dependencies across up to `max_binaries` unique ELFs (default 500), deduplicating
  identical binary copies by SHA-256 and prioritizing network-facing daemons/CGI.
Tier 2 (Risk-Prioritized Deep Pass): Runs full string extraction and detailed
  command-template inspection on up to `max_deep_binaries` highest-priority ELFs
  within a bounded wall-clock time budget.

Coverage statistics are always returned and an informational notice is emitted
whenever analysis is bounded/truncated so binaries are never silently skipped.
"""

from __future__ import annotations

import stat
import time
from pathlib import Path
from typing import Any, Optional

from engine.binary_analyzer.architecture_analyzer import analyze_architectures
from engine.binary_analyzer.dependency_analyzer import analyze_dependencies
from engine.binary_analyzer.elf_parser import ELFAnalysis, parse_elf
from engine.binary_analyzer.function_analyzer import analyze_functions
from engine.binary_analyzer.hardening_analyzer import analyze_hardening
from engine.binary_analyzer.strings_analyzer import analyze_binary_strings
from engine.models import (
    ExtractionResult,
    Finding,
    FindingClassification,
    ModuleName,
    Severity,
)
from engine.utils import is_elf_file, iter_rootfs_files, sha256_file

# High-exposure embedded daemons & network-facing binaries prioritized first
_HIGH_PRIORITY_BINARIES = {
    "httpd", "uhttpd", "lighttpd", "nginx", "apache2", "boa", "goahead", "mini_httpd",
    "dropbear", "sshd", "telnetd", "utelnetd", "dnsmasq", "miniupnpd", "upnpd",
    "hostapd", "wpa_supplicant", "pppd", "vsftpd", "ftpd", "bftpd", "proftpd",
    "smbd", "nmbd", "snmpd", "tftpd", "gdbserver", "busybox", "init", "login",
}


def _binary_priority_key(
    item: tuple[str, Path],
    file_permissions: dict[str, int],
) -> tuple[int, str]:
    rel_path, abs_path = item
    fname = abs_path.name.lower()
    mode = file_permissions.get(rel_path, 0)
    is_suid = bool(mode & (stat.S_ISUID | stat.S_ISGID))
    is_shared_lib = fname.endswith(".so") or ".so." in fname

    if fname in _HIGH_PRIORITY_BINARIES or "/cgi-bin/" in rel_path or is_suid:
        return (0, rel_path)
    if (not is_shared_lib) and rel_path.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/www/", "/opt/")):
        return (1, rel_path)
    if not is_shared_lib:
        return (2, rel_path)
    return (3, rel_path)


def analyze_firmware_binaries(
    extraction: ExtractionResult,
    max_binaries: int = 500,
    max_deep_binaries: int = 150,
    time_budget_s: float = 45.0,
    max_file_size_bytes: int = 16 * 1024 * 1024,
) -> tuple[list[Finding], list[dict[str, Any]], dict[str, Any]]:
    """Run scalable two-tier static ELF analysis across extracted firmware rootfs.

    Returns:
        (findings, binary_reports, aggregate_summary)
    """
    t0 = time.monotonic()
    if not extraction.rootfs_path:
        return [], [], {
            "total_elf_binaries_found": 0,
            "unique_elf_binaries_found": 0,
            "total_elf_binaries_analyzed": 0,
            "deep_analyzed_count": 0,
            "skipped_count": 0,
            "coverage_pct": 100.0,
            "truncated": False,
            "truncation_reason": None,
        }
    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return [], [], {
            "total_elf_binaries_found": 0,
            "unique_elf_binaries_found": 0,
            "total_elf_binaries_analyzed": 0,
            "deep_analyzed_count": 0,
            "skipped_count": 0,
            "coverage_pct": 100.0,
            "truncated": False,
            "truncation_reason": None,
        }

    # 1. Discover all ELF files inside rootfs
    elf_candidates: list[tuple[str, Path]] = []
    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=max_file_size_bytes):
        if is_elf_file(abs_path):
            elf_candidates.append((rel_path, abs_path))

    elf_candidates.sort(key=lambda item: _binary_priority_key(item, extraction.file_permissions))

    # 2. Deduplicate identical binary copies (e.g., BusyBox multi-call duplicates) by (size, sha256)
    unique_candidates: list[tuple[str, Path]] = []
    seen_hashes: set[tuple[int, str]] = set()
    duplicate_count = 0
    for rel_path, abs_path in elf_candidates:
        try:
            key = (abs_path.stat().st_size, sha256_file(abs_path))
        except OSError:
            continue
        if key in seen_hashes:
            duplicate_count += 1
            continue
        seen_hashes.add(key)
        unique_candidates.append((rel_path, abs_path))

    parsed_list: list[ELFAnalysis] = []
    binary_reports: list[dict[str, Any]] = []
    findings: list[Finding] = []
    deep_analyzed = 0
    truncation_reason: Optional[str] = None

    for idx, (rel_path, abs_path) in enumerate(unique_candidates):
        if idx >= max_binaries:
            truncation_reason = f"Reached configured ELF analysis cap ({max_binaries} unique binaries)"
            break
        if time_budget_s > 0 and (time.monotonic() - t0) > time_budget_s:
            truncation_reason = f"Reached ELF analysis time budget ({time_budget_s:.0f}s)"
            break

        parsed = parse_elf(rel_path, abs_path)
        if parsed is None:
            continue
        parsed_list.append(parsed)

        hardening_info, h_findings = analyze_hardening(parsed)
        func_info, f_findings = analyze_functions(parsed, hardening_info)
        findings.extend(h_findings)
        findings.extend(f_findings)

        # Tier 2: deep strings analysis on prioritized executables up to max_deep_binaries
        if deep_analyzed < max_deep_binaries:
            str_info, s_findings = analyze_binary_strings(parsed)
            findings.extend(s_findings)
            deep_analyzed += 1
            deep_inspected = True
        else:
            str_info = {"string_count": 0, "avg_length": 0.0, "urls": [], "command_templates": [], "compilers": parsed.compiler_info}
            deep_inspected = False

        report_entry = parsed.to_summary_dict()
        report_entry["hardening"] = hardening_info
        report_entry["functions"] = func_info
        report_entry["deep_inspected"] = deep_inspected
        report_entry["strings_stats"] = {
            "string_count": str_info["string_count"],
            "avg_length": str_info["avg_length"],
            "url_count": len(str_info["urls"]),
            "command_template_count": len(str_info["command_templates"]),
        }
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

    total_unique = len(unique_candidates)
    analyzed_count = len(parsed_list)
    skipped_count = max(0, total_unique - analyzed_count)
    coverage_pct = round((analyzed_count / total_unique) * 100.0, 1) if total_unique > 0 else 100.0
    truncated = skipped_count > 0

    if truncated:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="binary_analysis_coverage_limit",
                severity=Severity.INFO,
                title=f"ELF binary analysis covered {analyzed_count}/{total_unique} unique binaries ({coverage_pct}%)",
                file=Path(extraction.firmware_path).name,
                evidence=(
                    f"Analyzed {analyzed_count} of {total_unique} unique ELF binaries "
                    f"({len(elf_candidates)} total including {duplicate_count} duplicate copies); "
                    f"skipped {skipped_count}. Reason: {truncation_reason or 'resource limit'}"
                ),
                confidence=1.0,
                category="binary_coverage",
                classification=FindingClassification.INFORMATIONAL.value,
                recommendation="Increase MAX_ELF_BINARIES or ELF_ANALYSIS_TIME_BUDGET_S to inspect remaining lower-priority binaries.",
            )
        )

    aggregate = {
        "architecture": arch_summary,
        "dependencies": dep_summary,
        "total_elf_binaries_found": len(elf_candidates),
        "unique_elf_binaries_found": total_unique,
        "duplicate_elf_copies_deduplicated": duplicate_count,
        "total_elf_binaries_analyzed": analyzed_count,
        "deep_analyzed_count": deep_analyzed,
        "skipped_count": skipped_count,
        "coverage_pct": coverage_pct,
        "truncated": truncated,
        "truncation_reason": truncation_reason,
    }
    return findings, binary_reports, aggregate


def scan(
    extraction: ExtractionResult,
    max_binaries: int = 500,
) -> list[Finding]:
    """Run M4 binary analysis and return canonical Finding list."""
    findings, _, _ = analyze_firmware_binaries(extraction, max_binaries=max_binaries)
    return findings
