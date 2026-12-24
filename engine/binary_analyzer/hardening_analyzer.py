"""M4: ELF security hardening analyzer (NX, PIE, Stack Canary, RELRO, RPATH, W+X, debug)."""

from __future__ import annotations

from typing import Any

from engine.binary_analyzer.elf_parser import ELFAnalysis
from engine.models import Finding, FindingClassification, ModuleName, Severity

_CANARY_SYMBOLS = {"__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local"}


def evaluate_hardening(analysis: ELFAnalysis) -> dict[str, Any]:
    """Compute security hardening posture dictionary for a parsed ELF binary."""
    # NX: PT_GNU_STACK present and NOT executable (if absent, conservative False)
    gnu_stacks = [s for s in analysis.segments if s.seg_type == "PT_GNU_STACK"]
    has_nx = bool(gnu_stacks) and not any(s.executable for s in gnu_stacks)

    # PIE: ET_DYN with DF_1_PIE or interpreter (shared libraries without interp are DSOs, not PIE executables)
    is_shared_lib = analysis.file.endswith(".so") or ".so." in analysis.file
    is_kernel_module = analysis.file.endswith(".ko") or analysis.elf_type == "ET_REL"
    has_pie = analysis.elf_type == "ET_DYN" and (analysis.has_pie_flag or analysis.interpreter is not None or is_shared_lib)

    # Stack canary
    imported_set = set(analysis.imported_functions)
    has_canary = bool(imported_set & _CANARY_SYMBOLS)

    # RELRO
    has_gnu_relro = any(s.seg_type == "PT_GNU_RELRO" for s in analysis.segments)
    if has_gnu_relro and analysis.has_bind_now:
        relro_mode = "full"
    elif has_gnu_relro:
        relro_mode = "partial"
    else:
        relro_mode = "none"

    # Unusual writable + executable sections or segments
    wx_sections = [s.name for s in analysis.sections if s.writable and s.executable]
    wx_segments = [s.seg_type for s in analysis.segments if s.writable and s.executable and s.seg_type == "PT_LOAD"]

    # Insecure RPATH / RUNPATH (relative paths, empty, /tmp, /var/tmp)
    insecure_rpaths = [
        p for p in (analysis.rpath + analysis.runpath)
        if p in (".", "./") or not p.startswith("/") or p.startswith(("/tmp", "/var/tmp", "/dev/shm"))
    ]

    return {
        "nx": has_nx,
        "pie": has_pie,
        "canary": has_canary,
        "relro": relro_mode,
        "is_shared_lib": is_shared_lib,
        "is_kernel_module": is_kernel_module,
        "rpath": analysis.rpath,
        "runpath": analysis.runpath,
        "insecure_rpaths": insecure_rpaths,
        "wx_sections": wx_sections,
        "wx_segments": wx_segments,
        "has_debug_symbols": analysis.has_debug_symbols,
        "is_stripped": analysis.is_stripped,
    }


def analyze_hardening(analysis: ELFAnalysis) -> tuple[dict[str, Any], list[Finding]]:
    """Emit structured security weakness findings for missing ELF protections."""
    posture = evaluate_hardening(analysis)
    findings: list[Finding] = []

    if analysis.parser_backend == "raw_fallback":
        return posture, findings

    # 1. Missing binary hardening (only report userland executables — skip .so DSOs and .ko ET_REL kernel modules)
    if not posture["is_shared_lib"] and not posture["is_kernel_module"]:
        missing: list[str] = []
        if not posture["nx"]:
            missing.append("NX")
        if not posture["pie"]:
            missing.append("PIE")
        if not posture["canary"]:
            missing.append("Canary")
        if posture["relro"] == "none":
            missing.append("RELRO")

        if missing:
            sev = Severity.MEDIUM if ("NX" in missing or "Canary" in missing) else Severity.LOW
            findings.append(
                Finding(
                    module=ModuleName.BINARY_ANALYZER,
                    type="missing_binary_hardening",
                    severity=sev,
                    title=f"Missing ELF hardening protections ({', '.join(missing)})",
                    file=analysis.file,
                    evidence=(
                        f"NX={posture['nx']}, PIE={posture['pie']}, "
                        f"Canary={posture['canary']}, RELRO={posture['relro']}"
                    ),
                    cvss=4.3 if sev == Severity.MEDIUM else 2.5,
                    confidence=0.92,
                    category="binary_hardening",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    cwe="CWE-693",
                    recommendation="Recompile binary with -fstack-protector-strong, -fPIE -pie, -Wl,-z,relro,-z,now, and non-executable stack.",
                    metadata={"hardening": posture},
                )
            )

    # 2. Writable + Executable sections or LOAD segments
    if posture["wx_sections"] or posture["wx_segments"]:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="executable_writable_memory",
                severity=Severity.MEDIUM,
                title="ELF binary contains writable and executable (W+X) section or segment",
                file=analysis.file,
                evidence=f"W+X sections={posture['wx_sections']}, W+X segments={posture['wx_segments']}",
                cvss=5.5,
                confidence=0.9,
                category="binary_hardening",
                classification=FindingClassification.SECURITY_WEAKNESS.value,
                cwe="CWE-119",
                recommendation="Eliminate W+X memory mappings to enforce W^X memory protection.",
            )
        )

    # 3. Insecure RPATH / RUNPATH
    if posture["insecure_rpaths"]:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="insecure_rpath",
                severity=Severity.HIGH,
                title="ELF binary contains insecure RPATH/RUNPATH search directory",
                file=analysis.file,
                evidence=f"Insecure RPATH/RUNPATH entries: {', '.join(posture['insecure_rpaths'])}",
                cvss=7.0,
                confidence=0.9,
                category="binary_hardening",
                classification=FindingClassification.SECURITY_WEAKNESS.value,
                cwe="CWE-426",
                recommendation="Remove relative or world-writable directories from DT_RPATH / DT_RUNPATH during linking.",
            )
        )

    # 4. Debug symbols left in firmware binary
    if posture["has_debug_symbols"]:
        findings.append(
            Finding(
                module=ModuleName.BINARY_ANALYZER,
                type="debug_symbols_present",
                severity=Severity.LOW,
                title="DWARF debug symbols retained in firmware binary",
                file=analysis.file,
                evidence="ELF contains .debug* sections exposing internal symbols and source metadata",
                cvss=2.0,
                confidence=0.95,
                category="binary_hardening",
                classification=FindingClassification.INFORMATIONAL.value,
                recommendation="Strip debug sections (strip --strip-debug) from production firmware builds.",
            )
        )

    return posture, findings
