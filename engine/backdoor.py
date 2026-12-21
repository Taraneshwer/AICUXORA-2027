"""M3: Backdoor & Weak-Configuration Detector.

Audits /etc/passwd and /etc/shadow, scans init/service configs against `data/rules.yaml`,
and inspects binaries for suspicious backdoor markers and hardcoded external IP addresses.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Optional

import yaml

from engine.models import ExtractionResult, Finding, ModuleName, Severity
from engine.utils import (
    extract_strings,
    is_elf_file,
    iter_rootfs_files,
    safe_resolve_in_rootfs,
)

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "rules.yaml"

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SERVICE_CONFIG_PREFIXES = (
    "/etc/init.d/",
    "/etc/rc",
    "/etc/inittab",
    "/etc/inetd.conf",
    "/etc/xinetd.d/",
    "/etc/config/",
    "/etc/ssh/",
    "/etc/dropbear/",
)


def _load_rules(rules_path: Optional[str]) -> dict:
    path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
    if not path.is_file():
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _try_crack_password(password_hash: str, wordlist: list[str]) -> Optional[str]:
    """Attempt to match a shadow hash against a small default-password wordlist."""
    try:
        from passlib.hash import des_crypt, md5_crypt, sha256_crypt, sha512_crypt
    except Exception:
        return None

    verifier = None
    if password_hash.startswith("$1$"):
        verifier = md5_crypt
    elif password_hash.startswith("$5$"):
        verifier = sha256_crypt
    elif password_hash.startswith("$6$"):
        verifier = sha512_crypt
    elif len(password_hash) == 13 and not password_hash.startswith(("$", "!", "*")):
        verifier = des_crypt

    if verifier is None:
        return None

    for candidate in wordlist:
        try:
            if verifier.verify(str(candidate), password_hash):
                return str(candidate)
        except Exception:
            continue
    return None


def _audit_accounts(rootfs: Path, default_passwords: list[str]) -> list[Finding]:
    """Audit /etc/passwd and /etc/shadow for backdoor UID-0 users, empty passwords, and weak hashes."""
    findings: list[Finding] = []

    passwd_file = safe_resolve_in_rootfs(rootfs, "/etc/passwd")
    if passwd_file and passwd_file.is_file():
        try:
            for line in passwd_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.strip().split(":")
                if len(parts) < 7:
                    continue
                username, pw_field, uid, _, _, _, shell = parts[:7]
                if uid == "0" and username != "root":
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="extra_uid_zero",
                            severity=Severity.CRITICAL,
                            title=f"Unauthorized UID 0 (root-equivalent) account '{username}'",
                            file="/etc/passwd",
                            evidence=line.strip(),
                            cve=None,
                            cvss=9.8,
                            recommendation=f"Remove undocumented UID 0 account '{username}' or downgrade its privileges.",
                        )
                    )
                if pw_field == "" and not shell.endswith(("false", "nologin")):
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="empty_password",
                            severity=Severity.CRITICAL,
                            title=f"Account '{username}' has empty password field in /etc/passwd",
                            file="/etc/passwd",
                            evidence=line.strip(),
                            cve=None,
                            cvss=9.8,
                            recommendation=f"Set a strong password or lock account '{username}'.",
                        )
                    )
        except OSError:
            pass

    shadow_file = safe_resolve_in_rootfs(rootfs, "/etc/shadow")
    if shadow_file and shadow_file.is_file():
        try:
            for line in shadow_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = line.strip().split(":")
                if len(parts) < 2:
                    continue
                username, pw_hash = parts[0], parts[1]
                if pw_hash in ("*", "!", "!!", "!*", "x"):
                    continue

                if pw_hash == "":
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="empty_password",
                            severity=Severity.CRITICAL,
                            title=f"Account '{username}' has an empty password in /etc/shadow",
                            file="/etc/shadow",
                            evidence=f"{username}:: (empty password hash)",
                            cve=None,
                            cvss=9.8,
                            recommendation=f"Lock account '{username}' or enforce a strong password on first boot.",
                        )
                    )
                    continue

                cracked = _try_crack_password(pw_hash, default_passwords)
                if cracked is not None:
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="hardcoded_credential",
                            severity=Severity.CRITICAL,
                            title=f"Account '{username}' uses weak/default password ('{cracked}')",
                            file="/etc/shadow",
                            evidence=f"{username}:{pw_hash[:24]}... (cracked default password)",
                            cve=None,
                            cvss=9.8,
                            recommendation=f"Remove default password for '{username}' and force unique credential setup on first boot.",
                        )
                    )
                elif pw_hash.startswith("$1$") or (len(pw_hash) == 13 and not pw_hash.startswith("$")):
                    algo = "MD5 ($1$)" if pw_hash.startswith("$1$") else "legacy DES"
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="weak_password_hash",
                            severity=Severity.HIGH if username != "root" else Severity.CRITICAL,
                            title=f"Account '{username}' uses weak {algo} password hash",
                            file="/etc/shadow",
                            evidence=f"{username}:{pw_hash[:28]}... (truncated)",
                            cve=None,
                            cvss=9.1 if username == "root" else 7.5,
                            recommendation="Migrate password hashing to SHA-512 ($6$) or yescrypt and eliminate static default hashes.",
                        )
                    )
        except OSError:
            pass

    return findings


def _audit_services(rootfs: Path, service_rules: list[dict]) -> list[Finding]:
    """Scan init scripts and service configs against rules.yaml service_rules."""
    findings: list[Finding] = []
    compiled = [
        (rule, re.compile(rule["pattern"], re.MULTILINE))
        for rule in service_rules
        if rule.get("pattern")
    ]
    seen: set[tuple[str, str]] = set()

    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=512 * 1024):
        if not rel_path.startswith(_SERVICE_CONFIG_PREFIXES):
            continue
        try:
            content = abs_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for rule, regex in compiled:
            match = regex.search(content)
            if not match:
                continue
            key = (rule["id"], rel_path)
            if key in seen:
                continue
            seen.add(key)
            # Grab surrounding line as evidence
            line_start = content.rfind("\n", 0, match.start()) + 1
            line_end = content.find("\n", match.end())
            snippet = content[line_start : (line_end if line_end != -1 else len(content))].strip()
            findings.append(
                Finding(
                    module=ModuleName.BACKDOOR_DETECTOR,
                    type=rule.get("type", "insecure_service"),
                    severity=Severity(rule.get("severity", "high")),
                    title=rule["title"],
                    file=rel_path,
                    evidence=snippet,
                    cve=None,
                    cvss=rule.get("cvss"),
                    recommendation=rule.get("recommendation", "Disable insecure service or harden configuration."),
                )
            )
    return findings


def _is_suspicious_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    # Ignore common version-like false positives (e.g., 0.x.x.x or 1.x.x.x)
    first_octet = int(ip_str.split(".")[0])
    if first_octet in (0, 1, 2, 127, 255):
        return False
    return True


def _audit_suspicious_binaries(rootfs: Path, backdoor_strings: list[dict], max_binaries: int = 40) -> list[Finding]:
    """Inspect binaries for backdoor markers and hardcoded external IP addresses."""
    findings: list[Finding] = []
    compiled = [
        (rule, re.compile(rule["pattern"]))
        for rule in backdoor_strings
        if rule.get("pattern")
    ]
    checked = 0
    seen: set[tuple[str, str]] = set()

    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=5 * 1024 * 1024):
        if checked >= max_binaries:
            break
        if not (rel_path.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")) or is_elf_file(abs_path)):
            continue
        checked += 1
        lines = extract_strings(abs_path, min_len=6, max_bytes=1 * 1024 * 1024)
        if not lines:
            continue
        blob = "\n".join(lines)

        for rule, regex in compiled:
            match = regex.search(blob)
            if not match:
                continue
            key = (rule["id"], rel_path)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    module=ModuleName.BACKDOOR_DETECTOR,
                    type="suspicious_binary_string",
                    severity=Severity(rule.get("severity", "high")),
                    title=rule["title"],
                    file=rel_path,
                    evidence=f"Matched indicator: {match.group(0)}",
                    cve=None,
                    cvss=rule.get("cvss"),
                    recommendation=rule.get("recommendation", "Audit binary for undocumented backdoor logic."),
                )
            )

        # Flag hardcoded external IPs (limit to first 2 unique IPs per binary to avoid noise)
        found_ips: list[str] = []
        for ip_match in _IPV4_RE.findall(blob):
            if ip_match not in found_ips and _is_suspicious_public_ip(ip_match):
                found_ips.append(ip_match)
            if len(found_ips) >= 2:
                break
        if found_ips:
            findings.append(
                Finding(
                    module=ModuleName.BACKDOOR_DETECTOR,
                    type="hardcoded_ip",
                    severity=Severity.MEDIUM,
                    title="Hardcoded external IP address found in binary",
                    file=rel_path,
                    evidence=f"Hardcoded IP(s): {', '.join(found_ips)}",
                    cve=None,
                    cvss=5.3,
                    recommendation="Verify whether external IP endpoints are legitimate telemetry/C2 endpoints and replace hardcoded IPs with authenticated TLS hostnames.",
                )
            )
    return findings


def scan(
    extraction: ExtractionResult,
    rules_path: Optional[str] = None,
) -> list[Finding]:
    """Run M3 backdoor and weak-configuration detection against extracted rootfs.

    TODO (M3):
    - Add optional radare2 (`r2pipe`) analysis for hardcoded strcmp() password checks in top daemons.
    - Expand `data/rules.yaml` with OpenWrt UCI / LuCI specific misconfigurations.
    - Check cron jobs (`/etc/crontabs/*`) and setuid binaries for persistence backdoors.
    """
    if not extraction.rootfs_path:
        return []

    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return []

    rules = _load_rules(rules_path)
    findings: list[Finding] = []
    findings.extend(_audit_accounts(rootfs, rules.get("default_passwords", [])))
    findings.extend(_audit_services(rootfs, rules.get("service_rules", [])))
    findings.extend(_audit_suspicious_binaries(rootfs, rules.get("backdoor_strings", [])))
    return findings
