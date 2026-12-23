"""M4: ELF binary parser using pyelftools/LIEF with pure-Python fallback.

NEVER executes extracted firmware binaries. Strictly performs static parsing of
ELF headers, sections, segments, symbols, imports, exports, dynamic dependencies,
RPATH/RUNPATH, compiler notes, and optional Radare2 / Ghidra headless hooks.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from engine.utils import command_exists, is_elf_file, run_cmd, shannon_entropy

logger = logging.getLogger(__name__)

_MACHINE_NORMALIZE = {
    "EM_386": "x86",
    "EM_X86_64": "x86_64",
    "EM_ARM": "ARM",
    "EM_AARCH64": "ARM64",
    "EM_MIPS": "MIPS",
    "EM_PPC": "PowerPC",
    "EM_PPC64": "PowerPC64",
    "EM_RISCV": "RISC-V",
}

_RAW_MACHINE_MAP = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "x86_64",
    183: "ARM64",
    243: "RISC-V",
}


@dataclass
class ELFSectionInfo:
    name: str
    section_type: str
    size: int
    offset: int
    flags: int
    writable: bool
    executable: bool
    alloc: bool
    entropy: float


@dataclass
class ELFSegmentInfo:
    seg_type: str
    flags: int
    readable: bool
    writable: bool
    executable: bool
    filesz: int
    memsz: int


@dataclass
class ELFAnalysis:
    file: str
    abs_path: str
    size_bytes: int
    arch: str = "unknown"
    elf_class: str = "unknown"
    endianness: str = "unknown"
    elf_type: str = "unknown"
    entry_point: int = 0
    interpreter: Optional[str] = None
    is_stripped: bool = True
    has_debug_symbols: bool = False
    compiler_info: list[str] = field(default_factory=list)
    rpath: list[str] = field(default_factory=list)
    runpath: list[str] = field(default_factory=list)
    shared_libraries: list[str] = field(default_factory=list)
    imported_functions: list[str] = field(default_factory=list)
    exported_functions: list[str] = field(default_factory=list)
    sections: list[ELFSectionInfo] = field(default_factory=list)
    segments: list[ELFSegmentInfo] = field(default_factory=list)
    has_bind_now: bool = False
    has_pie_flag: bool = False
    parser_backend: str = "none"
    parse_warnings: list[str] = field(default_factory=list)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "size_bytes": self.size_bytes,
            "arch": self.arch,
            "elf_class": self.elf_class,
            "endianness": self.endianness,
            "elf_type": self.elf_type,
            "entry_point": hex(self.entry_point),
            "interpreter": self.interpreter,
            "is_stripped": self.is_stripped,
            "has_debug_symbols": self.has_debug_symbols,
            "compiler_info": self.compiler_info,
            "rpath": self.rpath,
            "runpath": self.runpath,
            "shared_libraries": self.shared_libraries,
            "imported_count": len(self.imported_functions),
            "exported_count": len(self.exported_functions),
            "section_count": len(self.sections),
            "segment_count": len(self.segments),
            "max_section_entropy": round(max((s.entropy for s in self.sections), default=0.0), 3),
            "parser_backend": self.parser_backend,
            "parse_warnings": self.parse_warnings,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_with_pyelftools(rel_path: str, abs_path: Path) -> Optional[ELFAnalysis]:
    try:
        from elftools.elf.dynamic import DynamicSection  # type: ignore
        from elftools.elf.elffile import ELFFile  # type: ignore
        from elftools.elf.sections import SymbolTableSection  # type: ignore
    except Exception:
        return None

    size_bytes = abs_path.stat().st_size
    analysis = ELFAnalysis(
        file=rel_path,
        abs_path=str(abs_path),
        size_bytes=size_bytes,
        parser_backend="pyelftools",
    )

    try:
        with open(abs_path, "rb") as handle:
            elf = ELFFile(handle)
            hdr = elf.header
            analysis.elf_class = f"ELF{elf.elfclass}"
            analysis.endianness = "little" if elf.little_endian else "big"
            analysis.elf_type = str(hdr["e_type"])
            analysis.entry_point = int(hdr["e_entry"])

            raw_machine = str(hdr["e_machine"])
            arch = _MACHINE_NORMALIZE.get(raw_machine, raw_machine)
            if arch == "MIPS" and elf.little_endian:
                arch = "MIPSEL"
            analysis.arch = arch

            imported: set[str] = set()
            exported: set[str] = set()
            libs: list[str] = []

            # Segments (also parse PT_DYNAMIC tags & dynsym directly so `sstrip`'d ELFs with e_shnum==0 work!)
            for seg in elf.iter_segments():
                p_type = str(seg["p_type"])
                p_flags = int(seg["p_flags"])
                analysis.segments.append(
                    ELFSegmentInfo(
                        seg_type=p_type,
                        flags=p_flags,
                        readable=bool(p_flags & 0x4),
                        writable=bool(p_flags & 0x2),
                        executable=bool(p_flags & 0x1),
                        filesz=int(seg["p_filesz"]),
                        memsz=int(seg["p_memsz"]),
                    )
                )
                if p_type == "PT_INTERP":
                    try:
                        interp = seg.data().rstrip(b"\x00").decode("ascii", errors="ignore")
                        if interp:
                            analysis.interpreter = interp
                    except Exception:
                        pass
                elif p_type == "PT_DYNAMIC":
                    try:
                        for tag in seg.iter_tags():
                            t_name = tag.entry.d_tag
                            if t_name == "DT_NEEDED":
                                val = getattr(tag, "needed", None)
                                if val and val not in libs:
                                    libs.append(val)
                            elif t_name == "DT_RPATH":
                                val = getattr(tag, "rpath", None)
                                if val:
                                    for p in val.split(":"):
                                        if p and p not in analysis.rpath:
                                            analysis.rpath.append(p)
                            elif t_name == "DT_RUNPATH":
                                val = getattr(tag, "runpath", None)
                                if val:
                                    for p in val.split(":"):
                                        if p and p not in analysis.runpath:
                                            analysis.runpath.append(p)
                            elif t_name == "DT_BIND_NOW":
                                analysis.has_bind_now = True
                            elif t_name == "DT_FLAGS" and (int(tag.entry.d_val) & 0x8):
                                analysis.has_bind_now = True
                            elif t_name == "DT_FLAGS_1":
                                val_int = int(tag.entry.d_val)
                                if val_int & 0x1:  # DF_1_NOW
                                    analysis.has_bind_now = True
                                if val_int & 0x08000000:  # DF_1_PIE
                                    analysis.has_pie_flag = True
                    except Exception:
                        pass
                    try:
                        for sym in seg.iter_symbols():
                            name = sym.name
                            if not name:
                                continue
                            shndx = sym["st_shndx"]
                            bind = sym["st_info"]["bind"]
                            if shndx == "SHN_UNDEF":
                                imported.add(name)
                            elif bind in ("STB_GLOBAL", "STB_WEAK"):
                                exported.add(name)
                    except Exception:
                        pass

            # Sections
            for sec in elf.iter_sections():
                sec_name = sec.name or ""
                sec_size = int(sec["sh_size"])
                sec_flags = int(sec["sh_flags"])
                sec_offset = int(sec["sh_offset"])

                sec_entropy = 0.0
                if sec_size > 0 and sec["sh_type"] != "SHT_NOBITS" and sec_size <= 16 * 1024 * 1024:
                    try:
                        sec_data = sec.data()
                        sec_entropy = round(shannon_entropy(sec_data), 3)
                    except Exception:
                        sec_entropy = 0.0

                analysis.sections.append(
                    ELFSectionInfo(
                        name=sec_name,
                        section_type=str(sec["sh_type"]),
                        size=sec_size,
                        offset=sec_offset,
                        flags=sec_flags,
                        writable=bool(sec_flags & 0x1),
                        alloc=bool(sec_flags & 0x2),
                        executable=bool(sec_flags & 0x4),
                        entropy=sec_entropy,
                    )
                )

                if sec_name.startswith(".debug"):
                    analysis.has_debug_symbols = True
                if sec_name == ".symtab":
                    analysis.is_stripped = False
                if sec_name == ".comment" and sec_size <= 65536:
                    try:
                        raw_comment = sec.data()
                        parts = [
                            p.decode("ascii", errors="ignore").strip()
                            for p in raw_comment.split(b"\x00")
                            if p.strip()
                        ]
                        analysis.compiler_info.extend(parts[:5])
                    except Exception:
                        pass

                if isinstance(sec, DynamicSection):
                    for tag in sec.iter_tags():
                        t_name = tag.entry.d_tag
                        if t_name == "DT_NEEDED":
                            val = getattr(tag, "needed", None)
                            if val and val not in libs:
                                libs.append(val)
                        elif t_name == "DT_RPATH":
                            val = getattr(tag, "rpath", None)
                            if val:
                                for p in val.split(":"):
                                    if p and p not in analysis.rpath:
                                        analysis.rpath.append(p)
                        elif t_name == "DT_RUNPATH":
                            val = getattr(tag, "runpath", None)
                            if val:
                                for p in val.split(":"):
                                    if p and p not in analysis.runpath:
                                        analysis.runpath.append(p)
                        elif t_name == "DT_BIND_NOW":
                            analysis.has_bind_now = True
                        elif t_name == "DT_FLAGS" and (int(tag.entry.d_val) & 0x8):
                            analysis.has_bind_now = True
                        elif t_name == "DT_FLAGS_1":
                            val_int = int(tag.entry.d_val)
                            if val_int & 0x1:  # DF_1_NOW
                                analysis.has_bind_now = True
                            if val_int & 0x08000000:  # DF_1_PIE
                                analysis.has_pie_flag = True

                if isinstance(sec, SymbolTableSection):
                    for sym in sec.iter_symbols():
                        name = sym.name
                        if not name:
                            continue
                        shndx = sym["st_shndx"]
                        bind = sym["st_info"]["bind"]
                        if shndx == "SHN_UNDEF":
                            imported.add(name)
                        elif bind in ("STB_GLOBAL", "STB_WEAK"):
                            exported.add(name)

            analysis.shared_libraries = libs
            analysis.imported_functions = sorted(imported)
            analysis.exported_functions = sorted(exported)
            return analysis
    except Exception as exc:
        analysis.parse_warnings.append(f"pyelftools parse error: {exc}")
        return _parse_fallback_header(rel_path, abs_path, prior_warnings=analysis.parse_warnings)


def _parse_fallback_header(
    rel_path: str,
    abs_path: Path,
    prior_warnings: Optional[list[str]] = None,
) -> Optional[ELFAnalysis]:
    """Minimal pure-Python ELF header parser for malformed/truncated ELF binaries."""
    warnings = list(prior_warnings or [])
    try:
        raw = abs_path.read_bytes()
    except OSError:
        return None
    if len(raw) < 20 or raw[:4] != b"\x7fELF":
        return None

    ei_class = raw[4]
    ei_data = raw[5]
    if ei_data not in (1, 2):
        warnings.append("Invalid ELF endianness byte")
        return ELFAnalysis(
            file=rel_path,
            abs_path=str(abs_path),
            size_bytes=len(raw),
            parser_backend="raw_fallback",
            parse_warnings=warnings,
        )

    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack(f"{endian}HH", raw[16:20])
    arch = _RAW_MACHINE_MAP.get(e_machine, f"unknown_{e_machine}")
    if arch == "MIPS" and ei_data == 1:
        arch = "MIPSEL"
    type_map = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
    entry = 0
    if ei_class == 1 and len(raw) >= 28:
        entry = struct.unpack(f"{endian}I", raw[24:28])[0]
    elif ei_class == 2 and len(raw) >= 32:
        entry = struct.unpack(f"{endian}Q", raw[24:32])[0]

    return ELFAnalysis(
        file=rel_path,
        abs_path=str(abs_path),
        size_bytes=len(raw),
        arch=arch,
        elf_class="ELF32" if ei_class == 1 else ("ELF64" if ei_class == 2 else "unknown"),
        endianness="little" if ei_data == 1 else "big",
        elf_type=type_map.get(e_type, str(e_type)),
        entry_point=entry,
        parser_backend="raw_fallback",
        parse_warnings=warnings,
    )


def parse_elf(rel_path: str, abs_path: Path) -> Optional[ELFAnalysis]:
    """Parse an ELF binary safely using pyelftools with fallback."""
    if not abs_path.is_file() or not is_elf_file(abs_path):
        return None
    result = _parse_with_pyelftools(rel_path, abs_path)
    if result is not None:
        return result
    return _parse_fallback_header(rel_path, abs_path)


def optional_r2_analysis(abs_path: Path) -> Optional[dict[str, Any]]:
    """Optional Radare2 (`r2pipe`) static binary inspection. Never mandatory."""
    if not (command_exists("r2") or command_exists("radare2")):
        return None
    try:
        import r2pipe  # type: ignore

        r2 = r2pipe.open(str(abs_path), flags=["-2"])
        try:
            info = r2.cmdj("ij") or {}
            imports = r2.cmdj("iij") or []
            return {
                "backend": "radare2",
                "bin": info.get("bin", {}),
                "import_count": len(imports),
            }
        finally:
            r2.quit()
    except Exception:
        return None


def optional_ghidra_available() -> bool:
    """Return True if Ghidra's analyzeHeadless is available on PATH (strictly optional)."""
    return command_exists("analyzeHeadless")
