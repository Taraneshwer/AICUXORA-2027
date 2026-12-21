"""M2: Vulnerability Scanner.

Fingerprints embedded component versions from extracted files, matches them against
the offline local `data/cve_db.json`, and checks ELF binary hardening protections
(NX, PIE, Stack Canary, RELRO) via `lief` or `checksec`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from packaging.version import InvalidVersion, Version

from engine.models import ExtractionResult, Finding, ModuleName, Severity
from engine.utils import command_exists, extract_strings, is_elf_file, iter_rootfs_files, run_cmd

DEFAULT_CVE_DB = Path(__file__).resolve().parent.parent / "data" / "cve_db.json"

# Regex patterns to extract (component_name, version_string) from binary strings
COMPONENT_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("busybox", re.compile(r"BusyBox v(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("openssl", re.compile(r"OpenSSL\s+(\d+\.\d+\.\d+[a-z]?)", re.IGNORECASE)),
    ("dropbear", re.compile(r"dropbear[_ ](\d{4}\.\d+)", re.IGNORECASE)),
    ("dnsmasq", re.compile(r"dnsmasq[- ](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("lighttpd", re.compile(r"lighttpd/(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("linux_kernel", re.compile(r"Linux version (\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("curl", re.compile(r"libcurl/(\d+\.\d+\.\d+)|curl (\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("miniupnpd", re.compile(r"MiniUPnPd/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("hostapd", re.compile(r"hostapd v(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("uhttpd", re.compile(r"uhttpd[- ](\d{4}\.\d+)", re.IGNORECASE)),
]

# File basenames & directories prioritized for version fingerprinting
_TARGET_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/lib/", "/usr/lib/", "/boot/")


def _normalize_version(raw: str) -> Optional[Version]:
    """Convert version strings including OpenSSL letter suffixes (e.g. 1.0.2o -> 1.0.2.15)."""
    cleaned = raw.strip()
    match = re.fullmatch(r"(\d+(?:\.\d+)*)([a-z])", cleaned, re.IGNORECASE)
    if match:
        base, letter = match.group(1), match.group(2).lower()
        cleaned = f"{base}.{ord(letter) - ord('a') + 1}"
    try:
        return Version(cleaned)
    except InvalidVersion:
        return None


def _is_version_affected(detected: str, min_affected: Optional[str], max_affected: Optional[str]) -> bool:
    v_det = _normalize_version(detected)
    if v_det is None:
        return False
    if min_affected:
        v_min = _normalize_version(min_affected)
        if v_min is not None and v_det < v_min:
            return False
    if max_affected:
        v_max = _normalize_version(max_affected)
        if v_max is not None and v_det > v_max:
            return False
    return True


def _load_cve_db(cve_db_path: Optional[str]) -> dict:
    path = Path(cve_db_path) if cve_db_path else DEFAULT_CVE_DB
    if not path.is_file():
        return {"components": {}}
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _fingerprint_components(rootfs: Path) -> list[tuple[str, str, str]]:
    """Scan likely binaries/libraries for component versions. Returns [(component, version, rel_path)]."""
    detected: dict[tuple[str, str], str] = {}

    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=8 * 1024 * 1024):
        if not (rel_path.startswith(_TARGET_DIRS) or is_elf_file(abs_path)):
            continue
        lines = extract_strings(abs_path, min_len=6, max_bytes=2 * 1024 * 1024)
        if not lines:
            continue
        blob = "\n".join(lines)
        for comp_name, regex in COMPONENT_PATTERNS:
            for match in regex.finditer(blob):
                version = next((g for g in match.groups() if g), None)
                if version and (comp_name, version) not in detected:
                    detected[(comp_name, version)] = rel_path

    return [(comp, ver, path) for (comp, ver), path in detected.items()]


def _check_elf_hardening_lief(abs_path: Path) -> Optional[dict[str, bool]]:
    """Inspect ELF binary protections via LIEF if installed."""
    try:
        import lief  # type: ignore
    except Exception:
        return None

    try:
        binary = lief.parse(str(abs_path))
        if binary is None or not isinstance(binary, lief.ELF.Binary):
            return None
        has_nx = bool(binary.has_nx)
        has_pie = bool(binary.is_pie)
        imported = {sym.name for sym in binary.imported_symbols}
        has_canary = "__stack_chk_fail" in imported or "__stack_chk_guard" in imported
        has_relro = any(seg.type == lief.ELF.Segment.TYPE.GNU_RELRO for seg in binary.segments)
        return {
            "NX": has_nx,
            "PIE": has_pie,
            "Canary": has_canary,
            "RELRO": has_relro,
        }
    except Exception:
        return None


def _check_elf_hardening(rootfs: Path, max_binaries: int = 25) -> list[Finding]:
    """Check binary hardening protections on ELF executables inside rootfs."""
    findings: list[Finding] = []
    checked = 0

    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=10 * 1024 * 1024):
        if checked >= max_binaries:
            break
        if not rel_path.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")):
            continue
        if not is_elf_file(abs_path):
            continue

        protections = _check_elf_hardening_lief(abs_path)
        if protections is None and command_exists("checksec"):
            # Fallback to checksec CLI if installed on Linux/WSL2
            rc, stdout, _ = run_cmd(["checksec", f"--file={abs_path}"], timeout=10)
            if rc == 0 and stdout:
                lower = stdout.lower()
                protections = {
                    "NX": "nx enabled" in lower,
                    "PIE": "pie enabled" in lower,
                    "Canary": "canary found" in lower,
                    "RELRO": "full relro" in lower or "partial relro" in lower,
                }

        if protections is None:
            continue

        checked += 1
        missing = [name for name, enabled in protections.items() if not enabled]
        if missing:
            severity = Severity.MEDIUM if ("NX" in missing or "Canary" in missing) else Severity.LOW
            findings.append(
                Finding(
                    module=ModuleName.VULN_SCANNER,
                    type="missing_binary_hardening",
                    severity=severity,
                    title=f"Missing ELF hardening protections ({', '.join(missing)})",
                    file=rel_path,
                    evidence=f"Protections status: {protections}",
                    cve=None,
                    cvss=4.3 if severity == Severity.MEDIUM else 2.5,
                    recommendation="Recompile embedded binaries with -fstack-protector-strong, -fPIE -pie, -Wl,-z,relro,-z,now, and NX enabled.",
                )
            )
    return findings


def scan(
    extraction: ExtractionResult,
    cve_db_path: Optional[str] = None,
) -> list[Finding]:
    """Run vulnerability fingerprinting, offline CVE matching, and ELF hardening checks.

    TODO (M2):
    - Expand COMPONENT_PATTERNS for additional embedded libraries (uClibc, musl, php, boa, nginx).
    - Add package-manager metadata parsing (/usr/lib/opkg/status on OpenWrt) for exact package versions!
    - Enrich data/cve_db.json with any additional CVEs found in OWASP IoTGoat / DVRF.
    """
    if not extraction.rootfs_path:
        return []

    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return []

    cve_db = _load_cve_db(cve_db_path)
    components_db: dict[str, list[dict]] = cve_db.get("components", {})
    findings: list[Finding] = []
    seen_cves: set[tuple[str, str]] = set()

    # 1. Fingerprint component versions and match against local CVE DB
    detected_components = _fingerprint_components(rootfs)
    for comp_name, version, rel_path in detected_components:
        entries = components_db.get(comp_name, [])
        for entry in entries:
            if _is_version_affected(version, entry.get("min_affected"), entry.get("max_affected")):
                cve_id = entry["cve"]
                key = (comp_name, cve_id)
                if key in seen_cves:
                    continue
                seen_cves.add(key)
                findings.append(
                    Finding(
                        module=ModuleName.VULN_SCANNER,
                        type="known_cve",
                        severity=Severity(entry.get("severity", "medium")),
                        title=f"{entry['title']} ({comp_name} {version})",
                        file=rel_path,
                        evidence=f"Detected {comp_name} version {version} (affected <= {entry.get('max_affected', 'unknown')})",
                        cve=cve_id,
                        cvss=entry.get("cvss"),
                        recommendation=entry.get("recommendation", f"Upgrade {comp_name} to a patched release."),
                    )
                )

    # 2. Binary hardening checks (ELF NX/PIE/Canary/RELRO)
    findings.extend(_check_elf_hardening(rootfs))

    return findings
