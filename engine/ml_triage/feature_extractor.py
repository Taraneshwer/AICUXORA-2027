"""M7: Deterministic static ELF feature extraction for ML-assisted binary triage."""

from __future__ import annotations

import math
from typing import Any

FEATURE_NAMES: list[str] = [
    "size_log10",
    "arch_id",
    "is_64bit",
    "is_big_endian",
    "imported_count",
    "exported_count",
    "section_count",
    "segment_count",
    "max_section_entropy",
    "mean_section_entropy",
    "wx_section_count",
    "library_count",
    "string_count",
    "avg_string_len",
    "network_import_count",
    "cmd_exec_import_count",
    "unsafe_mem_import_count",
    "has_debug_symbols",
    "is_stripped",
    "hardening_score",
]

_ARCH_ENCODING: dict[str, float] = {
    "unknown": 0.0,
    "ARM": 1.0,
    "ARM64": 2.0,
    "MIPS": 3.0,
    "MIPSEL": 4.0,
    "x86": 5.0,
    "x86_64": 6.0,
    "PowerPC": 7.0,
    "PowerPC64": 8.0,
    "RISC-V": 9.0,
}


def extract_binary_features(binary_report: dict[str, Any]) -> dict[str, float]:
    """Convert a structured M4 binary analysis report into a normalized numerical feature dict."""
    size_bytes = max(1, int(binary_report.get("size_bytes", 1)))
    arch = str(binary_report.get("arch", "unknown"))
    elf_class = str(binary_report.get("elf_class", "unknown"))
    endian = str(binary_report.get("endianness", "unknown"))

    ml_raw = binary_report.get("_ml_raw") or {}
    entropies = ml_raw.get("section_entropies") or []
    max_ent = float(max(entropies)) if entropies else float(binary_report.get("max_section_entropy", 0.0))
    mean_ent = float(sum(entropies) / len(entropies)) if entropies else max_ent

    hardening = binary_report.get("hardening") or {}
    h_score = (
        int(bool(hardening.get("nx")))
        + int(bool(hardening.get("pie")))
        + int(bool(hardening.get("canary")))
        + int(hardening.get("relro") in ("partial", "full"))
    )

    funcs = binary_report.get("functions") or {}
    strings_stats = binary_report.get("strings_stats") or {}

    return {
        "size_log10": round(math.log10(size_bytes), 4),
        "arch_id": _ARCH_ENCODING.get(arch, 0.0),
        "is_64bit": 1.0 if elf_class == "ELF64" else 0.0,
        "is_big_endian": 1.0 if endian == "big" else 0.0,
        "imported_count": float(binary_report.get("imported_count", 0)),
        "exported_count": float(binary_report.get("exported_count", 0)),
        "section_count": float(binary_report.get("section_count", 0)),
        "segment_count": float(binary_report.get("segment_count", 0)),
        "max_section_entropy": round(max_ent, 4),
        "mean_section_entropy": round(mean_ent, 4),
        "wx_section_count": float(ml_raw.get("wx_section_count", len(hardening.get("wx_sections", [])))),
        "library_count": float(len(binary_report.get("shared_libraries", []))),
        "string_count": float(strings_stats.get("string_count", 0)),
        "avg_string_len": float(strings_stats.get("avg_length", 0.0)),
        "network_import_count": float(len(funcs.get("network_imports", []))),
        "cmd_exec_import_count": float(len(funcs.get("command_exec_imports", []))),
        "unsafe_mem_import_count": float(len(funcs.get("unsafe_memory_imports", []))),
        "has_debug_symbols": 1.0 if binary_report.get("has_debug_symbols") else 0.0,
        "is_stripped": 1.0 if binary_report.get("is_stripped", True) else 0.0,
        "hardening_score": float(h_score),
    }


def feature_dict_to_vector(feature_dict: dict[str, float], feature_names: list[str] | None = None) -> list[float]:
    """Serialize feature dict to ordered list matching feature_names."""
    names = feature_names or FEATURE_NAMES
    return [float(feature_dict.get(name, 0.0)) for name in names]
