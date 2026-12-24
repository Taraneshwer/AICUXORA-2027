"""M2: Advanced Static Vulnerability Scanner & Component Fingerprinter.

Identifies embedded software components via binary strings, ELF metadata, shared
library SONAMEs, and package manager manifests (/usr/lib/opkg/status, dpkg, apk,
os-release), matches them against the offline local CVE database with semantic
version comparison and vendor backport awareness, and checks ELF hardening.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from packaging.version import InvalidVersion, Version

from engine.cve_updater import DEFAULT_CVE_DB, load_cve_db
from engine.models import (
    ComponentInfo,
    ExtractionResult,
    Finding,
    FindingClassification,
    ModuleName,
    Severity,
)
from engine.utils import (
    command_exists,
    detect_elf_arch,
    extract_strings,
    is_elf_file,
    iter_rootfs_files,
    run_cmd,
    safe_resolve_in_rootfs,
)

# Regex patterns to extract (component_name, version_string, component_type) from binary strings
COMPONENT_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("busybox", re.compile(r"BusyBox v(\d+\.\d+\.\d+)", re.IGNORECASE), "application"),
    ("openssl", re.compile(r"OpenSSL\s+(\d+\.\d+\.\d+[a-z]?)", re.IGNORECASE), "library"),
    ("dropbear", re.compile(r"dropbear[_ ](\d{4}\.\d+)", re.IGNORECASE), "application"),
    ("dnsmasq", re.compile(r"dnsmasq[- ](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE), "application"),
    ("lighttpd", re.compile(r"lighttpd/(\d+\.\d+\.\d+)", re.IGNORECASE), "application"),
    # The lookbehind skips names such as "pptp-linux version 1.1.0", which is not the kernel.
    ("linux_kernel", re.compile(r"(?<![-\w])Linux version (\d+\.\d+\.\d+)", re.IGNORECASE), "operating-system"),
    ("curl", re.compile(r"libcurl/(\d+\.\d+\.\d+)|curl (\d+\.\d+\.\d+)", re.IGNORECASE), "library"),
    ("miniupnpd", re.compile(r"MiniUPnPd/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE), "application"),
    ("hostapd", re.compile(r"hostapd v(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE), "application"),
    ("uhttpd", re.compile(r"uhttpd[- ](\d{4}\.\d+)", re.IGNORECASE), "application"),
    ("nginx", re.compile(r"nginx/(\d+\.\d+\.\d+)", re.IGNORECASE), "application"),
    ("zlib", re.compile(r"inflate (\d+\.\d+\.\d+) Copyright|deflate (\d+\.\d+\.\d+) Copyright", re.IGNORECASE), "library"),
    ("wpa_supplicant", re.compile(r"wpa_supplicant v(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE), "application"),
    ("sqlite", re.compile(r"SQLite version (\d+\.\d+\.\d+)", re.IGNORECASE), "library"),
    ("samba", re.compile(r"Samba (\d+\.\d+\.\d+)", re.IGNORECASE), "application"),
    ("libssh", re.compile(r"libssh[-_/](\d+\.\d+\.\d+)", re.IGNORECASE), "library"),
    ("php", re.compile(r"PHP/(\d+\.\d+\.\d+)", re.IGNORECASE), "application"),
    ("boa", re.compile(r"Boa/(\d+\.\d+\.\d+[a-z0-9]*)", re.IGNORECASE), "application"),
    ("goahead", re.compile(r"GoAhead-Webs/(\d+\.\d+\.\d+)", re.IGNORECASE), "application"),
    ("pppd", re.compile(r"pppd (\d+\.\d+\.\d+)", re.IGNORECASE), "application"),
    ("musl", re.compile(r"musl libc[^\n]{0,30}Version (\d+\.\d+\.\d+)", re.IGNORECASE), "library"),
]

# Shared libraries whose filename encodes an ABI/SONAME (NOT an upstream release version).
# Detected for component/SBOM inventory ONLY — NEVER matched against CVEs by ABI number.
_SHARED_LIB_ABI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openssl", re.compile(r"lib(?:ssl|crypto)\.so\.(\d+\.\d+(?:\.\d+[a-z]?)?)$", re.IGNORECASE)),
    ("curl", re.compile(r"libcurl\.so\.(\d+(?:\.\d+)*)$", re.IGNORECASE)),
    ("sqlite", re.compile(r"libsqlite3\.so\.(\d+(?:\.\d+)*)$", re.IGNORECASE)),
    ("libssh", re.compile(r"libssh\.so\.(\d+(?:\.\d+)*)$", re.IGNORECASE)),
    ("zlib", re.compile(r"libz\.so\.(\d+(?:\.\d+)?)$", re.IGNORECASE)),
]

# Shared libraries whose full 3-part filename strictly reflects upstream release version
# (still treated as lower-confidence and flagged needs_verification unless corroborated).
_SHARED_LIB_RELEASE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("zlib", re.compile(r"libz\.so\.(\d+\.\d+\.\d+)$", re.IGNORECASE)),
]

# Program filenames that prove a component is present even when no version string can be read.
# Inventory ONLY (version=None), so they never trigger CVE matches.
_PROGRAM_FILENAMES: dict[str, tuple[str, str]] = {
    "busybox": ("busybox", "application"),
    "dropbear": ("dropbear", "application"),
    "dropbearmulti": ("dropbear", "application"),
    "dnsmasq": ("dnsmasq", "application"),
    "lighttpd": ("lighttpd", "application"),
    "miniupnpd": ("miniupnpd", "application"),
    "hostapd": ("hostapd", "application"),
    "wpad": ("hostapd", "application"),
    "uhttpd": ("uhttpd", "application"),
    "nginx": ("nginx", "application"),
    "wpa_supplicant": ("wpa_supplicant", "application"),
    "smbd": ("samba", "application"),
    "openssl": ("openssl", "application"),
    "curl": ("curl", "application"),
    "sqlite3": ("sqlite", "application"),
    "boa": ("boa", "application"),
    "goahead": ("goahead", "application"),
    "pppd": ("pppd", "application"),
}

# Map distro package names to canonical CVE DB component names
_PACKAGE_NAME_MAP: dict[str, tuple[str, str]] = {
    "busybox": ("busybox", "application"),
    "libopenssl": ("openssl", "library"),
    "libopenssl1.1": ("openssl", "library"),
    "libopenssl3": ("openssl", "library"),
    "openssl-util": ("openssl", "application"),
    "openssl": ("openssl", "library"),
    "dropbear": ("dropbear", "application"),
    "dnsmasq": ("dnsmasq", "application"),
    "dnsmasq-full": ("dnsmasq", "application"),
    "lighttpd": ("lighttpd", "application"),
    "kernel": ("linux_kernel", "operating-system"),
    "linux": ("linux_kernel", "operating-system"),
    "curl": ("curl", "application"),
    "libcurl": ("curl", "library"),
    "libcurl4": ("curl", "library"),
    "miniupnpd": ("miniupnpd", "application"),
    "hostapd": ("hostapd", "application"),
    "hostapd-common": ("hostapd", "application"),
    "wpad": ("hostapd", "application"),
    "wpad-basic": ("hostapd", "application"),
    "uhttpd": ("uhttpd", "application"),
    "nginx": ("nginx", "application"),
    "zlib": ("zlib", "library"),
    "zlib1g": ("zlib", "library"),
    "wpa-supplicant": ("wpa_supplicant", "application"),
    "wpa_supplicant": ("wpa_supplicant", "application"),
    "libsqlite3": ("sqlite", "library"),
    "sqlite3": ("sqlite", "library"),
    "samba36-server": ("samba", "application"),
    "samba4-server": ("samba", "application"),
    "samba": ("samba", "application"),
    "libssh": ("libssh", "library"),
}

_COMPONENT_CPE_TEMPLATES: dict[str, str] = {
    "busybox": "cpe:2.3:a:busybox:busybox:{version}:*:*:*:*:*:*:*",
    "openssl": "cpe:2.3:a:openssl:openssl:{version}:*:*:*:*:*:*:*",
    "dropbear": "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:{version}:*:*:*:*:*:*:*",
    "dnsmasq": "cpe:2.3:a:thekelleys:dnsmasq:{version}:*:*:*:*:*:*:*",
    "lighttpd": "cpe:2.3:a:lighttpd:lighttpd:{version}:*:*:*:*:*:*:*",
    "linux_kernel": "cpe:2.3:o:linux:linux_kernel:{version}:*:*:*:*:*:*:*",
    "curl": "cpe:2.3:a:haxx:curl:{version}:*:*:*:*:*:*:*",
    "miniupnpd": "cpe:2.3:a:miniupnp_project:miniupnpd:{version}:*:*:*:*:*:*:*",
    "hostapd": "cpe:2.3:a:w1.fi:hostapd:{version}:*:*:*:*:*:*:*",
    "uhttpd": "cpe:2.3:a:openwrt:uhttpd:{version}:*:*:*:*:*:*:*",
    "nginx": "cpe:2.3:a:f5:nginx:{version}:*:*:*:*:*:*:*",
    "zlib": "cpe:2.3:a:zlib:zlib:{version}:*:*:*:*:*:*:*",
    "wpa_supplicant": "cpe:2.3:a:w1.fi:wpa_supplicant:{version}:*:*:*:*:*:*:*",
    "sqlite": "cpe:2.3:a:sqlite:sqlite:{version}:*:*:*:*:*:*:*",
    "samba": "cpe:2.3:a:samba:samba:{version}:*:*:*:*:*:*:*",
    "libssh": "cpe:2.3:a:libssh:libssh:{version}:*:*:*:*:*:*:*",
}

_TARGET_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/lib/", "/usr/lib/", "/boot/")
_VENDOR_PATCH_SUFFIX_RE = re.compile(r"(-r\d+|-\d+(?:\.\d+)?|ubuntu|deb\d+|openwrt|backport|patched)", re.IGNORECASE)


def _normalize_version(raw: str) -> Optional[Version]:
    """Convert version strings including OpenSSL letter suffixes (e.g. 1.0.2o -> 1.0.2.15)."""
    cleaned = raw.strip()
    # Strip vendor revision suffix (e.g. 1.1.1k-r3 -> 1.1.1k)
    cleaned = re.split(r"[-+~]", cleaned, maxsplit=1)[0]
    match = re.fullmatch(r"(\d+(?:\.\d+)*)([a-z])", cleaned, re.IGNORECASE)
    if match:
        base, letter = match.group(1), match.group(2).lower()
        cleaned = f"{base}.{ord(letter) - ord('a') + 1}"
    try:
        return Version(cleaned)
    except InvalidVersion:
        return None


def _is_version_affected(
    detected: str,
    min_affected: Optional[str],
    max_affected: Optional[str],
    affected_branches: Optional[list[dict[str, str]]] = None,
) -> bool:
    v_det = _normalize_version(detected)
    if v_det is None:
        return False
    if affected_branches:
        for branch in affected_branches:
            b_min = _normalize_version(branch["min_affected"]) if branch.get("min_affected") else None
            b_max = _normalize_version(branch["max_affected"]) if branch.get("max_affected") else None
            if (b_min is None or v_det >= b_min) and (b_max is None or v_det <= b_max):
                return True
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


def _build_cpe(comp_name: str, version: Optional[str]) -> Optional[str]:
    if not version:
        return None
    template = _COMPONENT_CPE_TEMPLATES.get(comp_name)
    if not template:
        return None
    clean_ver = re.split(r"[-+~]", version.strip(), maxsplit=1)[0]
    return template.format(version=clean_ver)


def _parse_deb_or_opkg_status(rootfs: Path, rel_path: str, default_arch: str) -> list[ComponentInfo]:
    """Parse OpenWrt opkg or Debian dpkg status manifests for exact package versions & licenses."""
    status_file = safe_resolve_in_rootfs(rootfs, rel_path)
    if not status_file or not status_file.is_file():
        return []

    components: list[ComponentInfo] = []
    try:
        content = status_file.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []

    for stanza in re.split(r"\r?\n\r?\n+", content):
        fields: dict[str, str] = {}
        for line in stanza.splitlines():
            if ":" in line and not line.startswith((" ", "\t")):
                k, v = line.split(":", 1)
                fields[k.strip().lower()] = v.strip()
        pkg = fields.get("package", "").strip().lower()
        full_ver = fields.get("version", "").strip()
        raw_ver = re.sub(r"^\d+:", "", full_ver)  # Debian epoch ("1:2.73") is not part of the upstream version
        if not pkg or not raw_ver:
            continue

        canonical_name, comp_type = _PACKAGE_NAME_MAP.get(pkg, (pkg, "application"))
        # Separate upstream version from vendor package release suffix
        upstream_ver = re.split(r"[-+~]", raw_ver, maxsplit=1)[0]
        pkg_release = full_ver if raw_ver != upstream_ver else None
        pkg_arch = fields.get("architecture") or default_arch
        license_val = fields.get("license") or None

        components.append(
            ComponentInfo(
                name=canonical_name,
                version=upstream_ver,
                component_type=comp_type,
                architecture=pkg_arch,
                source_file=rel_path,
                detection_method="package_manifest",
                confidence=0.95,
                cpe=_build_cpe(canonical_name, upstream_ver),
                purl=f"pkg:generic/{canonical_name}@{upstream_ver}",
                license=license_val,
                package_release=pkg_release,
            )
        )
    return components


def _parse_os_release(rootfs: Path, default_arch: str) -> list[ComponentInfo]:
    """Extract OS/firmware distribution info from /etc/os-release or /etc/openwrt_release."""
    components: list[ComponentInfo] = []
    for rel_path in ("/etc/os-release", "/usr/lib/os-release", "/etc/openwrt_release"):
        fpath = safe_resolve_in_rootfs(rootfs, rel_path)
        if not fpath or not fpath.is_file():
            continue
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        kv: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip().strip("\"'")
        name = kv.get("ID") or kv.get("DISTRIB_ID") or kv.get("NAME")
        version = kv.get("VERSION_ID") or kv.get("DISTRIB_RELEASE")
        if name:
            norm = name.lower().replace(" ", "_")
            components.append(
                ComponentInfo(
                    name=norm,
                    version=version,
                    component_type="operating-system",
                    architecture=kv.get("DISTRIB_ARCH") or default_arch,
                    source_file=rel_path,
                    detection_method="os_release",
                    confidence=0.95,
                    purl=f"pkg:generic/{norm}@{version}" if version else None,
                    package_release=kv.get("DISTRIB_REVISION"),
                )
            )
    return components


def fingerprint_components(extraction: ExtractionResult) -> list[ComponentInfo]:
    """Discover embedded software components from manifests, shared libs, and binary strings."""
    if not extraction.rootfs_path:
        return []
    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return []

    by_key: dict[tuple[str, Optional[str]], ComponentInfo] = {}

    def _register(comp: ComponentInfo) -> None:
        key = (comp.name, comp.version)
        existing = by_key.get(key)
        if existing is None or comp.confidence > existing.confidence:
            by_key[key] = comp

    # 1. Package manifests & OS release metadata (highest fidelity)
    for manifest_path in ("/usr/lib/opkg/status", "/var/lib/dpkg/status", "/var/lib/opkg/status"):
        for comp in _parse_deb_or_opkg_status(rootfs, manifest_path, extraction.arch):
            _register(comp)
    for comp in _parse_os_release(rootfs, extraction.arch):
        _register(comp)

    # 2. Binary strings & shared library fingerprinting
    presence_only: dict[str, ComponentInfo] = {}

    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=8 * 1024 * 1024):
        fname = abs_path.name
        # Shared libraries encoding ABI/SONAME (e.g. libcurl.so.4.8.0, libsqlite3.so.0.8.6, libssl.so.1.1):
        # record presence for inventory ONLY (version=None) so ABI numbers never trigger false-positive CVEs.
        for comp_name, lib_re in _SHARED_LIB_ABI_PATTERNS:
            m = lib_re.match(fname)
            if m and comp_name not in presence_only:
                abi_ver = m.group(1)
                arch = detect_elf_arch(abs_path) or extraction.arch
                presence_only[comp_name] = ComponentInfo(
                    name=comp_name,
                    version=None,
                    component_type="library",
                    architecture=arch,
                    source_file=rel_path,
                    detection_method="shared_library_abi",
                    confidence=0.60,
                    package_release=f"abi:{abi_ver}",
                )

        # Shared libraries whose 3-part filename reliably encodes upstream version (e.g., libz.so.1.2.12)
        for comp_name, lib_re in _SHARED_LIB_RELEASE_PATTERNS:
            m = lib_re.match(fname)
            if m:
                ver = m.group(1)
                arch = detect_elf_arch(abs_path) or extraction.arch
                _register(
                    ComponentInfo(
                        name=comp_name,
                        version=ver,
                        component_type="library",
                        architecture=arch,
                        source_file=rel_path,
                        detection_method="shared_library_filename",
                        confidence=0.60,
                        cpe=_build_cpe(comp_name, ver),
                        purl=f"pkg:generic/{comp_name}@{ver}",
                    )
                )

        program = _PROGRAM_FILENAMES.get(fname.lower())
        if program and program[0] not in presence_only and is_elf_file(abs_path):
            presence_only[program[0]] = ComponentInfo(
                name=program[0],
                version=None,
                component_type=program[1],
                architecture=detect_elf_arch(abs_path) or extraction.arch,
                source_file=rel_path,
                detection_method="program_filename",
                confidence=0.50,
            )

        if not (rel_path.startswith(_TARGET_DIRS) or is_elf_file(abs_path)):
            continue

        lines = extract_strings(abs_path, min_len=6, max_bytes=2 * 1024 * 1024)
        if not lines:
            continue
        blob = "\n".join(lines)
        elf_arch = detect_elf_arch(abs_path) or extraction.arch

        for comp_name, regex, comp_type in COMPONENT_PATTERNS:
            for match in regex.finditer(blob):
                version = next((g for g in match.groups() if g), None)
                if version:
                    _register(
                        ComponentInfo(
                            name=comp_name,
                            version=version,
                            component_type=comp_type,
                            architecture=elf_arch,
                            source_file=rel_path,
                            detection_method="binary_string",
                            confidence=0.80,
                            cpe=_build_cpe(comp_name, version),
                            purl=f"pkg:generic/{comp_name}@{version}",
                        )
                    )

    # Only include presence-only entries when no actual release version was identified for that component
    resolved_names = {c.name for c in by_key.values() if c.version is not None}
    for comp_name, presence_comp in presence_only.items():
        if comp_name not in resolved_names:
            _register(presence_comp)

    # Prefer higher-fidelity manifest/binary_string detections over filename-only heuristics for the same component
    strong_methods = {"package_manifest", "binary_string", "os_release"}
    strong_names = {c.name for c in by_key.values() if c.detection_method in strong_methods and c.version}
    filtered = [
        c
        for c in by_key.values()
        if not (c.detection_method == "shared_library_filename" and c.name in strong_names)
    ]

    return sorted(filtered, key=lambda c: (c.name, c.version or ""))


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
                    confidence=0.9,
                    category="binary_hardening",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    recommendation="Recompile embedded binaries with -fstack-protector-strong, -fPIE -pie, -Wl,-z,relro,-z,now, and NX enabled.",
                )
            )
    return findings


def scan_with_inventory(
    extraction: ExtractionResult,
    cve_db_path: Optional[str] = None,
    include_elf_hardening: bool = True,
) -> tuple[list[Finding], list[ComponentInfo]]:
    """Run fingerprinting & CVE matching and return both findings and enriched ComponentInfo list."""
    if not extraction.rootfs_path:
        return [], []

    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return [], []

    cve_db = load_cve_db(cve_db_path or DEFAULT_CVE_DB)
    components_db: dict[str, list[dict]] = cve_db.get("components", {})
    if not components_db:
        raise RuntimeError("CVE database is missing or has no components")
    findings: list[Finding] = []
    seen_cves: set[tuple[str, str]] = set()

    detected_components = fingerprint_components(extraction)

    # Check if firmware carries distro/vendor release indicators (backport awareness)
    has_distro_release = any(
        c.detection_method == "os_release" for c in detected_components
    )

    for comp in detected_components:
        if not comp.version or comp.detection_method == "shared_library_abi":
            continue
        entries = components_db.get(comp.name, [])
        has_vendor_suffix = bool(
            comp.package_release and _VENDOR_PATCH_SUFFIX_RE.search(comp.package_release)
        )

        for entry in entries:
            if not _is_version_affected(
                comp.version,
                entry.get("min_affected"),
                entry.get("max_affected"),
                entry.get("affected_branches"),
            ):
                continue
            cve_id = entry["cve"]
            key = (comp.name, cve_id)
            if key in seen_cves:
                continue
            seen_cves.add(key)

            if cve_id not in comp.cves:
                comp.cves.append(cve_id)

            # Account for vendor backports and filename-only uncertainty
            needs_verif = (
                has_vendor_suffix
                or comp.detection_method == "shared_library_filename"
                or (comp.detection_method == "binary_string" and has_distro_release)
            )
            classification = (
                FindingClassification.REQUIRES_VERIFICATION.value
                if needs_verif
                else FindingClassification.CONFIRMED_VULNERABILITY.value
            )
            confidence = round(comp.confidence * (0.75 if needs_verif else 0.95), 2)

            fixed_ver = entry.get("fixed_version")
            ver_note = f" (fixed in {fixed_ver})" if fixed_ver else ""
            backport_note = (
                f" [vendor release '{comp.package_release}' detected — verify whether patch was backported]"
                if has_vendor_suffix
                else (" [verify vendor backports]" if needs_verif else "")
            )
            evidence = (
                f"Detected {comp.name} {comp.version} via {comp.detection_method} "
                f"(affected <= {entry.get('max_affected', 'unknown')}{ver_note}){backport_note}"
            )
            rec = entry.get("recommendation", f"Upgrade {comp.name} to a patched release.")
            if needs_verif:
                rec = f"{rec} Confirm whether the firmware vendor backported the fix for {cve_id}."

            findings.append(
                Finding(
                    module=ModuleName.VULN_SCANNER,
                    type="known_cve",
                    severity=Severity(entry.get("severity", "medium")),
                    title=f"{entry['title']} ({comp.name} {comp.version})",
                    file=comp.source_file,
                    evidence=evidence,
                    cve=cve_id,
                    cvss=entry.get("cvss"),
                    recommendation=rec,
                    confidence=confidence,
                    category="cve",
                    classification=classification,
                    needs_verification=needs_verif,
                    metadata={
                        "component": comp.name,
                        "detected_version": comp.version,
                        "package_release": comp.package_release,
                        "fixed_version": fixed_ver,
                        "cpe": comp.cpe or entry.get("cpe"),
                        "vendor_advisory": entry.get("vendor_advisory"),
                        "detection_method": comp.detection_method,
                    },
                )
            )

    if include_elf_hardening:
        findings.extend(_check_elf_hardening(rootfs))

    return findings, detected_components


def scan(
    extraction: ExtractionResult,
    cve_db_path: Optional[str] = None,
) -> list[Finding]:
    """Run M2 vulnerability fingerprinting, offline CVE matching, and ELF hardening checks.

    Preserves the canonical signature `scan(extraction, cve_db_path=None) -> list[Finding]`.
    """
    findings, _ = scan_with_inventory(extraction, cve_db_path=cve_db_path, include_elf_hardening=True)
    return findings
