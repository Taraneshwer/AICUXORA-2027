"""M4: Contextual imported-function analyzer for ELF binaries.

Deliberately differentiates between security weaknesses, suspicious indicators,
and items requiring manual verification. NEVER reports bare `strcpy` or `system`
imports as confirmed vulnerabilities without contextual evidence.
"""

from __future__ import annotations

from typing import Any

from engine.binary_analyzer.elf_parser import ELFAnalysis
from engine.models import Finding, FindingClassification, ModuleName, Severity

UNSAFE_MEMORY_FUNCS = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf", "mktemp"}
CRITICAL_UNSAFE_FUNCS = {"gets", "mktemp"}
COMMAND_EXEC_FUNCS = {"system", "popen", "execve", "execl", "execlp", "execvp", "execv"}
NETWORK_FUNCS = {"socket", "connect", "bind", "listen", "accept", "recv", "recvfrom", "recvmsg", "send", "sendto"}
INJECTION_OR_ANTIDEBUG_FUNCS = {"ptrace", "mprotect", "dlopen", "dlsym", "memfd_create"}
WEAK_CRYPTO_FUNCS = {"MD5_Init", "MD5", "DES_ecb_encrypt", "DES_set_key", "RC4", "RC4_set_key"}


def analyze_functions(
    analysis: ELFAnalysis,
    hardening: dict[str, Any],
) -> tuple[dict[str, Any], list[Finding]]:
    """Evaluate imported functions in context of binary hardening and network exposure."""
    imported = set(analysis.imported_functions)
    unsafe_mem = sorted(imported & UNSAFE_MEMORY_FUNCS)
    crit_unsafe = sorted(imported & CRITICAL_UNSAFE_FUNCS)
    cmd_exec = sorted(imported & COMMAND_EXEC_FUNCS)
    net_funcs = sorted(imported & NETWORK_FUNCS)
    suspicious_sys = sorted(imported & INJECTION_OR_ANTIDEBUG_FUNCS)
    weak_crypto = sorted(imported & WEAK_CRYPTO_FUNCS)

    summary = {
        "unsafe_memory_imports": unsafe_mem,
        "command_exec_imports": cmd_exec,
        "network_imports": net_funcs,
        "suspicious_system_imports": suspicious_sys,
        "weak_crypto_imports": weak_crypto,
    }
    findings: list[Finding] = []

    # 1. Inherently unsafe APIs (`gets` / `mktemp`) -> security_weakness
    if crit_unsafe:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="unsafe_api_usage",
                severity=Severity.MEDIUM,
                title=f"Binary imports inherently unsafe C function(s): {', '.join(crit_unsafe)}",
                file=analysis.file,
                evidence=f"Imported unsafe symbol(s): {', '.join(crit_unsafe)} (unbounded buffer/temp race risk)",
                cvss=5.3,
                confidence=0.85,
                category="binary_functions",
                classification=FindingClassification.SECURITY_WEAKNESS.value,
                needs_verification=True,
                cwe="CWE-242",
                recommendation="Replace gets() with fgets() and mktemp() with mkstemp(), and audit call sites.",
                metadata={"imports": crit_unsafe},
            )
        )

    # 2. Network-facing binary importing shell/command execution APIs -> requires manual verification
    if cmd_exec and net_funcs:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="network_command_exec_surface",
                severity=Severity.MEDIUM,
                title="Network-capable binary imports shell/command execution functions",
                file=analysis.file,
                evidence=(
                    f"Command exec imports={cmd_exec[:4]}; network imports={net_funcs[:4]}. "
                    f"Requires manual dataflow review for command injection."
                ),
                cvss=5.0,
                confidence=0.65,
                category="binary_functions",
                classification=FindingClassification.REQUIRES_VERIFICATION.value,
                needs_verification=True,
                cwe="CWE-78",
                recommendation="Audit call sites of system()/popen()/exec* to verify no untrusted network input reaches shell commands.",
                metadata={"command_exec": cmd_exec, "network": net_funcs},
            )
        )

    # 3. Unsafe string ops combined with missing memory protections -> security weakness needing review
    non_crit_unsafe = [fn for fn in unsafe_mem if fn not in CRITICAL_UNSAFE_FUNCS]
    lacks_protections = (not hardening.get("nx", True)) or (not hardening.get("canary", True))
    if non_crit_unsafe and lacks_protections and net_funcs:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="unhardened_unsafe_string_ops",
                severity=Severity.LOW,
                title="Network binary uses unsafe string functions without full memory hardening",
                file=analysis.file,
                evidence=(
                    f"Imports {non_crit_unsafe[:5]} with NX={hardening.get('nx')}, "
                    f"Canary={hardening.get('canary')} (requires manual verification)"
                ),
                cvss=3.7,
                confidence=0.6,
                category="binary_functions",
                classification=FindingClassification.REQUIRES_VERIFICATION.value,
                needs_verification=True,
                cwe="CWE-120",
                recommendation="Enable stack canaries and NX, and migrate strcpy/strcat/sprintf calls to bounded alternatives (strlcpy/snprintf).",
                metadata={"unsafe_memory": non_crit_unsafe},
            )
        )

    # 4. Weak cryptographic primitives imported
    if weak_crypto:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="weak_crypto_import",
                severity=Severity.LOW,
                title=f"Binary imports deprecated cryptographic primitive(s): {', '.join(weak_crypto[:4])}",
                file=analysis.file,
                evidence=f"Weak crypto symbols: {', '.join(weak_crypto[:6])}",
                cvss=3.7,
                confidence=0.75,
                category="cryptography",
                classification=FindingClassification.SECURITY_WEAKNESS.value,
                needs_verification=True,
                cwe="CWE-327",
                recommendation="Verify whether weak primitives (MD5/DES/RC4) are used for security-critical operations and migrate to SHA-256/AES-GCM.",
            )
        )

    return summary, findings
