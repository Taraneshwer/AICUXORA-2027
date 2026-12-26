"""M4: Static strings analyzer for ELF binaries."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from engine.binary_analyzer.elf_parser import ELFAnalysis
from engine.models import Finding, FindingClassification, ModuleName, Severity
from engine.utils import extract_strings, mask_credentials

_FORMAT_CMD_RE = re.compile(
    r"^(?:/bin/(?:ba|a|da)?sh\s+-c|(?:/(?:usr/)?s?bin/)?(?:telnetd|iptables|wget|curl|tftp|chmod))\s+[^\n]{0,80}%s"
)
_URL_RE = re.compile(r"https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]*)?")
_COMPILER_STR_RE = re.compile(r"(GCC:\s*\((?:(?!GCC:)[^)])+\)\s*[\d.]+|clang version [\d.]+)")


def analyze_binary_strings(analysis: ELFAnalysis) -> tuple[dict[str, Any], list[Finding]]:
    """Inspect printable strings in an ELF binary for suspicious command templates and metadata."""
    lines = extract_strings(Path(analysis.abs_path), min_len=6, max_bytes=2 * 1024 * 1024)
    if not lines:
        return {"string_count": 0, "avg_length": 0.0, "urls": [], "command_templates": []}, []

    urls: list[str] = []
    cmd_templates: list[str] = []
    compilers: list[str] = list(analysis.compiler_info)

    for line in lines:
        if len(urls) < 10:
            for u in _URL_RE.findall(line):
                u = mask_credentials(u)
                if u not in urls:
                    urls.append(u)
        if len(cmd_templates) < 5 and _FORMAT_CMD_RE.search(line):
            template = mask_credentials(line)[:140]
            if template not in cmd_templates:
                cmd_templates.append(template)
        if len(compilers) < 3:
            cm = _COMPILER_STR_RE.search(line)
            if cm and cm.group(1) not in compilers:
                compilers.append(cm.group(1))

    if compilers and not analysis.compiler_info:
        analysis.compiler_info = compilers

    avg_len = round(sum(len(s) for s in lines) / len(lines), 2)
    findings: list[Finding] = []

    if cmd_templates:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="shell_command_format_string",
                severity=Severity.MEDIUM,
                title="Format-string shell command template detected in ELF binary",
                file=analysis.file,
                evidence=f"Template(s): {cmd_templates[0]}",
                cvss=5.5,
                confidence=0.7,
                category="binary_strings",
                classification=FindingClassification.REQUIRES_VERIFICATION.value,
                needs_verification=True,
                cwe="CWE-78",
                recommendation="Audit where this format string is populated to ensure untrusted input cannot inject shell metacharacters.",
                metadata={"templates": cmd_templates},
            )
        )

    stats = {
        "string_count": len(lines),
        "avg_length": avg_len,
        "urls": urls,
        "command_templates": cmd_templates,
        "compilers": compilers,
    }
    return stats, findings
