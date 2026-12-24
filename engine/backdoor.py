"""M5: Backdoor & Configuration Auditing Engine.

Performs five structured audit layers on extracted firmware filesystems:
  1. Account auditing (/etc/passwd, /etc/shadow, UID 0, empty/default/weak hashes, suspicious users)
  2. Service auditing (Telnet, FTP, TFTP, gdbserver, Dropbear/SSH configs, bind shells)
  3. Persistence auditing (/etc/init.d, /etc/rc*, /etc/inittab, /etc/cron*, /etc/crontabs, systemd)
  4. Permission auditing (world-writable sensitive files, unexpected SUID/SGID, insecure key perms)
  5. Network indicator auditing (context-aware hardcoded external IPs, suspicious URLs/domains)
"""

from __future__ import annotations

import ipaddress
import os
import re
import stat
from pathlib import Path
from typing import Optional

import yaml

from engine.models import (
    ExtractionResult,
    Finding,
    FindingClassification,
    ModuleName,
    Severity,
)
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
    "/etc/vsftpd",
    "/etc/systemd/system/",
)
_PERSISTENCE_PREFIXES = (
    "/etc/init.d/",
    "/etc/rc",
    "/etc/inittab",
    "/etc/cron",
    "/etc/crontabs/",
    "/etc/profile",
    "/etc/systemd/system/",
    "/etc/hotplug.d/",
)
_PERSISTENCE_PATTERNS: list[tuple[str, re.Pattern[str], Severity, str, str]] = [
    (
        "remote_download_exec",
        re.compile(r"(?:wget|curl)\s+[^\n]{4,160}\|\s*(?:ba|a|da)?sh", re.IGNORECASE),
        Severity.CRITICAL,
        "Startup/cron script downloads and executes remote shell payload",
        "Remove remote download-and-execute hooks from startup/cron scripts and enforce signed updates.",
    ),
    (
        "reverse_shell_persistence",
        re.compile(r"(/dev/tcp/\d|mkfifo\s+/tmp/|python[23]?\s+-c[^\n]*socket|bash\s+-i\s+>&)", re.IGNORECASE),
        Severity.CRITICAL,
        "Potential reverse shell command found in persistence script",
        "Audit startup/cron scripts immediately and remove unauthorized remote shell persistence.",
    ),
    (
        "ld_preload_persistence",
        re.compile(r"/etc/ld\.so\.preload|LD_PRELOAD\s*=", re.IGNORECASE),
        Severity.HIGH,
        "LD_PRELOAD hijacking indicator in startup/profile configuration",
        "Verify whether LD_PRELOAD is legitimate; unauthorized library preloading enables stealthy rootkits.",
    ),
    (
        "authorized_keys_injection",
        re.compile(r">>\s*(?:/root/\.ssh/authorized_keys|/etc/dropbear/authorized_keys)", re.IGNORECASE),
        Severity.HIGH,
        "Startup script appends static SSH key to authorized_keys",
        "Remove hardcoded SSH key injection from boot scripts and manage authorized keys securely.",
    ),
]

_SUSPICIOUS_USERNAMES = {"backdoor", "iotbackdoor", "support", "factory", "debug", "maint", "telnet", "service"}
_SYSTEM_NO_LOGIN_ACCOUNTS = {"daemon", "nobody", "www-data", "bin", "sys", "sync", "mail", "ftp"}
_INTERACTIVE_SHELLS = ("/sh", "/ash", "/bash", "/zsh", "/dash")
_BENIGN_PUBLIC_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}
_EXPECTED_SUID_NAMES = {"su", "sudo", "passwd", "ping", "ping6", "mount", "umount", "busybox", "chsh", "newgrp"}
_SENSITIVE_PERM_PATHS = (
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/sudoers",
    "/etc/inittab",
    "/etc/init.d/",
    "/etc/crontabs/",
    "/etc/cron",
    "/etc/ssh/",
    "/etc/dropbear/",
    "/etc/ssl/private/",
)


def _load_rules(rules_path: Optional[str]) -> dict:
    path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
    if not path.is_file():
        raise FileNotFoundError(f"Detection rules file not found: {path}")
    with open(path, "r", encoding="utf-8") as handle:
        rules = yaml.safe_load(handle)
    missing = [k for k in ("default_passwords", "service_rules", "backdoor_strings") if not (rules or {}).get(k)]
    if missing:
        raise ValueError(f"Detection rules file {path} has no {', '.join(missing)}")
    return rules


_LOCKED_PASSWORD_FIELDS = ("", "x", "*", "!", "!!", "!*")
_CRYPT_HASH_RE = re.compile(r"(\$(?:1|2[abxy]?|5|6|y|apr1)\$)[^\s:'\"]+")
_USER_PASSWORD_OPT_RE = re.compile(
    r"""(?<![\w-])(-u|--user)([ \t=]*)(?:(["'])([^:"'\n]*):(?!/)[^"'\n]*\3|([^\s:"'-][^\s:"']*):(?!/)[^\s;&|]+)"""
)
_URL_PASSWORD_RE = re.compile(r"(://[^/\s:@'\"]+):[^/\s@'\"]+@")


def _mask_hash(pw_field: str) -> str:
    """Replace a password hash, keeping only the algorithm marker (e.g. $1$)."""
    locked = pw_field[: len(pw_field) - len(pw_field.lstrip("!*"))]
    body = pw_field[len(locked):]
    marker = re.match(r"\$[^$]*\$", body)
    return f"{locked}{marker.group(0)}... (hash redacted)" if marker else f"{locked}(hash redacted)"


def _mask_passwd_line(line: str) -> str:
    parts = line.split(":")
    if parts[1] not in _LOCKED_PASSWORD_FIELDS:
        parts[1] = _mask_hash(parts[1])
    return ":".join(parts)


def _mask_credentials(text: str) -> str:
    """Mask crypt hashes, `-u user:password` options and URL passwords in a text snippet."""
    text = _CRYPT_HASH_RE.sub(r"\1... (hash redacted)", text)
    text = _USER_PASSWORD_OPT_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(4) or m.group(5)}:(redacted)", text
    )
    return _URL_PASSWORD_RE.sub(r"\1:(redacted)@", text)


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
    """Audit /etc/passwd and /etc/shadow for UID 0, empty passwords, weak hashes, and suspicious users."""
    findings: list[Finding] = []

    passwd_file = safe_resolve_in_rootfs(rootfs, "/etc/passwd")
    if passwd_file and passwd_file.is_file():
        try:
            for line in passwd_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split(":")
                if len(parts) < 7:
                    continue
                username, pw_field, uid, _, _, _, shell = parts[:7]
                has_interactive_shell = shell.endswith(_INTERACTIVE_SHELLS)

                if uid == "0" and username != "root":
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="extra_uid_zero",
                            severity=Severity.CRITICAL,
                            title=f"Unauthorized UID 0 (root-equivalent) account '{username}'",
                            file="/etc/passwd",
                            evidence=_mask_passwd_line(stripped),
                            cve=None,
                            cvss=9.8,
                            confidence=0.98,
                            category="account_security",
                            classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
                            cwe="CWE-798",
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
                            evidence=_mask_passwd_line(stripped),
                            cve=None,
                            cvss=9.8,
                            confidence=0.95,
                            category="account_security",
                            classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
                            cwe="CWE-258",
                            recommendation=f"Set a strong password or lock account '{username}'.",
                        )
                    )
                if username.lower() in _SUSPICIOUS_USERNAMES and has_interactive_shell and uid != "0":
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="suspicious_user_account",
                            severity=Severity.MEDIUM,
                            title=f"Suspicious interactive account '{username}' configured in /etc/passwd",
                            file="/etc/passwd",
                            evidence=_mask_passwd_line(stripped),
                            cvss=6.0,
                            confidence=0.75,
                            category="account_security",
                            classification=FindingClassification.SUSPICIOUS_INDICATOR.value,
                            needs_verification=True,
                            recommendation=f"Verify whether account '{username}' is required; remove factory/debug/support accounts in production.",
                        )
                    )
                if username.lower() in _SYSTEM_NO_LOGIN_ACCOUNTS and has_interactive_shell:
                    findings.append(
                        Finding(
                            module=ModuleName.BACKDOOR_DETECTOR,
                            type="system_account_shell",
                            severity=Severity.MEDIUM,
                            title=f"System account '{username}' assigned interactive login shell ({shell})",
                            file="/etc/passwd",
                            evidence=_mask_passwd_line(stripped),
                            cvss=5.5,
                            confidence=0.85,
                            category="account_security",
                            classification=FindingClassification.SECURITY_WEAKNESS.value,
                            recommendation=f"Change login shell for '{username}' to /sbin/nologin or /bin/false.",
                        )
                    )
        except OSError:
            pass

    shadow_file = safe_resolve_in_rootfs(rootfs, "/etc/shadow")
    if shadow_file and shadow_file.is_file():
        try:
            for line in shadow_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                parts = stripped.split(":")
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
                            confidence=0.98,
                            category="account_security",
                            classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
                            cwe="CWE-258",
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
                            title=f"Account '{username}' uses weak/default password",
                            file="/etc/shadow",
                            evidence=f"{username}:{_mask_hash(pw_hash)} (matched default credential wordlist)",
                            cve=None,
                            cvss=9.8,
                            confidence=0.99,
                            category="account_security",
                            classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
                            cwe="CWE-798",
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
                            evidence=f"{username}:{_mask_hash(pw_hash)}",
                            cve=None,
                            cvss=9.1 if username == "root" else 7.5,
                            confidence=0.95,
                            category="account_security",
                            classification=FindingClassification.SECURITY_WEAKNESS.value,
                            cwe="CWE-916",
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

        # Strip purely commented lines to avoid false positives on example configs
        active_lines = [ln for ln in content.splitlines() if not ln.lstrip().startswith("#")]
        active_text = "\n".join(active_lines)

        for rule, regex in compiled:
            match = regex.search(active_text)
            if not match:
                continue
            key = (rule["id"], rel_path)
            if key in seen:
                continue
            seen.add(key)
            line_start = active_text.rfind("\n", 0, match.start()) + 1
            line_end = active_text.find("\n", match.end())
            snippet = active_text[line_start : (line_end if line_end != -1 else len(active_text))].strip()
            findings.append(
                Finding(
                    module=ModuleName.BACKDOOR_DETECTOR,
                    type=rule.get("type", "insecure_service"),
                    severity=Severity(rule.get("severity", "high")),
                    title=rule["title"],
                    file=rel_path,
                    evidence=_mask_credentials(snippet),
                    cve=None,
                    cvss=rule.get("cvss"),
                    confidence=0.88,
                    category="service_configuration",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    recommendation=rule.get("recommendation", "Disable insecure service or harden configuration."),
                )
            )
    return findings


def _audit_persistence(rootfs: Path) -> list[Finding]:
    """Audit startup scripts, crontabs, rc files, and systemd units for persistence hooks."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=512 * 1024):
        if not rel_path.startswith(_PERSISTENCE_PREFIXES):
            continue
        if is_elf_file(abs_path):
            continue
        try:
            content = abs_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        active_text = "\n".join(ln for ln in content.splitlines() if not ln.lstrip().startswith("#"))
        for pat_id, regex, sev, title, rec in _PERSISTENCE_PATTERNS:
            match = regex.search(active_text)
            if not match:
                continue
            key = (pat_id, rel_path)
            if key in seen:
                continue
            seen.add(key)
            line_start = active_text.rfind("\n", 0, match.start()) + 1
            line_end = active_text.find("\n", match.end())
            snippet = active_text[line_start : (line_end if line_end != -1 else len(active_text))].strip()
            findings.append(
                Finding(
                    module=ModuleName.BACKDOOR_DETECTOR,
                    type="suspicious_persistence",
                    severity=sev,
                    title=title,
                    file=rel_path,
                    evidence=_mask_credentials(snippet),
                    cvss=9.0 if sev == Severity.CRITICAL else 7.5,
                    confidence=0.82,
                    category="persistence",
                    classification=FindingClassification.SUSPICIOUS_INDICATOR.value,
                    needs_verification=True,
                    recommendation=rec,
                )
            )
    return findings


def _audit_permissions(rootfs: Path, recorded_perms: dict[str, int]) -> list[Finding]:
    """Audit file permissions for world-writable sensitive files and unexpected SUID/SGID binaries."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    # Combine archive-preserved POSIX mode bits with live filesystem stat bits (on POSIX OS)
    modes: dict[str, int] = dict(recorded_perms)
    if os.name == "posix":
        for rel_path, abs_path in iter_rootfs_files(rootfs, max_files=10000):
            if rel_path not in modes:
                try:
                    modes[rel_path] = stat.S_IMODE(abs_path.stat().st_mode)
                except OSError:
                    continue

    for rel_path, mode in sorted(modes.items()):
        # 1. World-writable sensitive files (o+w -> 0o002)
        if mode & 0o002:
            is_sensitive = any(
                rel_path == p or rel_path.startswith(p) for p in _SENSITIVE_PERM_PATHS
            ) or rel_path.endswith((".key", ".pem", ".sh", ".conf"))
            if is_sensitive and ("world_writable", rel_path) not in seen:
                seen.add(("world_writable", rel_path))
                sev = Severity.HIGH if rel_path in ("/etc/passwd", "/etc/shadow", "/etc/sudoers") or rel_path.endswith(".key") else Severity.MEDIUM
                findings.append(
                    Finding(
                        module=ModuleName.BACKDOOR_DETECTOR,
                        type="world_writable_sensitive_file",
                        severity=sev,
                        title="World-writable permissions on sensitive file",
                        file=rel_path,
                        evidence=f"POSIX mode 0o{mode:04o} grants write permission to all users (o+w)",
                        cvss=7.8 if sev == Severity.HIGH else 5.5,
                        confidence=0.95,
                        category="file_permissions",
                        classification=FindingClassification.SECURITY_WEAKNESS.value,
                        cwe="CWE-732",
                        recommendation=f"Restrict permissions on {rel_path} (e.g., chmod 0644 or 0600 for private keys/shadow).",
                    )
                )

        # 2. World-readable private keys
        if (rel_path.endswith((".key", ".pem")) and "private" in rel_path.lower()) and (mode & 0o004):
            if ("readable_key", rel_path) not in seen:
                seen.add(("readable_key", rel_path))
                findings.append(
                    Finding(
                        module=ModuleName.BACKDOOR_DETECTOR,
                        type="insecure_key_permissions",
                        severity=Severity.MEDIUM,
                        title="Private key file is world-readable",
                        file=rel_path,
                        evidence=f"POSIX mode 0o{mode:04o} allows non-root users to read private key material",
                        cvss=5.5,
                        confidence=0.9,
                        category="file_permissions",
                        classification=FindingClassification.SECURITY_WEAKNESS.value,
                        cwe="CWE-732",
                        recommendation="Restrict private key permissions to 0600 owned by root or the dedicated service account.",
                    )
                )

        # 3. Unexpected SUID / SGID binaries
        if mode & (stat.S_ISUID | stat.S_ISGID):
            fname = Path(rel_path).name
            if fname not in _EXPECTED_SUID_NAMES and ("suid_sgid", rel_path) not in seen:
                seen.add(("suid_sgid", rel_path))
                bit_label = "SUID/SGID" if (mode & stat.S_ISUID and mode & stat.S_ISGID) else ("SUID" if mode & stat.S_ISUID else "SGID")
                findings.append(
                    Finding(
                        module=ModuleName.BACKDOOR_DETECTOR,
                        type="unexpected_suid_binary",
                        severity=Severity.MEDIUM,
                        title=f"Unexpected {bit_label} bit set on '{fname}'",
                        file=rel_path,
                        evidence=f"POSIX mode 0o{mode:04o} ({bit_label} enabled)",
                        cvss=6.5,
                        confidence=0.8,
                        category="file_permissions",
                        classification=FindingClassification.REQUIRES_VERIFICATION.value,
                        needs_verification=True,
                        cwe="CWE-250",
                        recommendation=f"Verify whether {rel_path} genuinely requires {bit_label} privileges; remove privileged bits if unnecessary.",
                    )
                )

    return findings


def _is_suspicious_public_ip(ip_str: str) -> bool:
    if ip_str in _BENIGN_PUBLIC_IPS:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    first_octet = int(ip_str.split(".")[0])
    if first_octet in (0, 1, 2, 127, 255):
        return False
    return True


def _audit_suspicious_binaries(rootfs: Path, backdoor_strings: list[dict], max_binaries: int = 200) -> list[Finding]:
    """Inspect binaries for backdoor markers and context-aware hardcoded external IP addresses."""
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
                    evidence=f"Matched indicator: {_mask_credentials(match.group(0))}",
                    cve=None,
                    cvss=rule.get("cvss"),
                    confidence=0.88,
                    category="backdoor_indicator",
                    classification=FindingClassification.SUSPICIOUS_INDICATOR.value,
                    recommendation=rule.get("recommendation", "Audit binary for undocumented backdoor logic."),
                )
            )

        # Flag hardcoded external IPs with context (requires manual verification)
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
                    evidence=f"Hardcoded IP(s): {', '.join(found_ips)} (requires manual context review)",
                    cve=None,
                    cvss=5.3,
                    confidence=0.65,
                    category="network_indicator",
                    classification=FindingClassification.REQUIRES_VERIFICATION.value,
                    needs_verification=True,
                    recommendation="Verify whether external IP endpoints are legitimate telemetry/vendor endpoints and replace hardcoded IPs with authenticated TLS hostnames.",
                )
            )
    return findings


def scan(
    extraction: ExtractionResult,
    rules_path: Optional[str] = None,
) -> list[Finding]:
    """Run M5 backdoor, account, service, persistence, permission, and network indicator audits.

    Preserves the canonical signature `scan(extraction, rules_path=None) -> list[Finding]`.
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
    findings.extend(_audit_persistence(rootfs))
    findings.extend(_audit_permissions(rootfs, extraction.file_permissions))
    findings.extend(_audit_suspicious_binaries(rootfs, rules.get("backdoor_strings", [])))
    return findings
