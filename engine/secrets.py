"""M4: Secret Scanner.

Detects embedded private keys, weak/expired X.509 certificates, API tokens,
hardcoded credentials, and high-entropy secrets in firmware configuration and script files.
"""

from __future__ import annotations

import datetime
import re
from pathlib import Path
from typing import Optional

import yaml

from engine.models import ExtractionResult, Finding, ModuleName, Severity
from engine.utils import is_elf_file, iter_rootfs_files, redact_secret, shannon_entropy

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "rules.yaml"

_TEXT_EXTENSIONS = {
    ".conf", ".cfg", ".ini", ".json", ".yaml", ".yml", ".xml", ".env",
    ".sh", ".ash", ".lua", ".php", ".py", ".js", ".cgi", ".key", ".pem",
    ".crt", ".cer", ".properties", ".txt",
}
_SKIP_PATHS = {"/etc/shadow", "/etc/shadow-", "/etc/passwd", "/etc/passwd-"}

_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"(?i)(secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|signing[_-]?key)"
    r"\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-]{20,128})[\"']?"
)
_MIN_SECRET_ENTROPY = 4.3


def _load_secret_rules(rules_path: Optional[str]) -> list[dict]:
    path = Path(rules_path) if rules_path else DEFAULT_RULES_PATH
    if not path.is_file():
        return []
    with open(path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return data.get("secret_rules", [])


def _is_candidate_file(rel_path: str, abs_path: Path) -> bool:
    if rel_path in _SKIP_PATHS:
        return False
    if is_elf_file(abs_path):
        return False
    suffix = abs_path.suffix.lower()
    if suffix in _TEXT_EXTENSIONS:
        return True
    if rel_path.startswith(("/etc/", "/www/", "/opt/", "/root/")):
        return True
    return False


def _inspect_x509_cert(rel_path: str, content_bytes: bytes) -> list[Finding]:
    """Inspect PEM X.509 certificates for expiration or weak RSA keys if `cryptography` is installed."""
    if b"BEGIN CERTIFICATE" not in content_bytes:
        return []
    try:
        from cryptography import x509  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import rsa  # type: ignore
    except Exception:
        return []

    findings: list[Finding] = []
    try:
        cert = x509.load_pem_x509_certificate(content_bytes)
        now = datetime.datetime.now(datetime.timezone.utc)
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
            tzinfo=datetime.timezone.utc
        )
        if not_after < now:
            findings.append(
                Finding(
                    module=ModuleName.SECRET_SCANNER,
                    type="expired_certificate",
                    severity=Severity.LOW,
                    title="Expired X.509 certificate embedded in firmware",
                    file=rel_path,
                    evidence=f"Subject={cert.subject.rfc4514_string()}, Expired={not_after.date()}",
                    cve=None,
                    cvss=3.1,
                    recommendation="Rotate expired certificates and implement automated certificate lifecycle updates.",
                )
            )
        pub_key = cert.public_key()
        if isinstance(pub_key, rsa.RSAPublicKey) and pub_key.key_size < 2048:
            findings.append(
                Finding(
                    module=ModuleName.SECRET_SCANNER,
                    type="weak_certificate_key",
                    severity=Severity.MEDIUM,
                    title=f"Weak RSA certificate key size ({pub_key.key_size}-bit)",
                    file=rel_path,
                    evidence=f"RSA key size is {pub_key.key_size} bits (minimum recommended: 2048)",
                    cve=None,
                    cvss=5.9,
                    recommendation="Regenerate device certificates using RSA >= 2048-bit or ECDSA P-256.",
                )
            )
    except Exception:
        return []
    return findings


def scan(
    extraction: ExtractionResult,
    rules_path: Optional[str] = None,
) -> list[Finding]:
    """Scan extracted firmware files for private keys, certificates, tokens, and high-entropy secrets.

    TODO (M4):
    - Add PKCS#12 (.p12/.pfx) and Java Keystore (.jks) file detection.
    - Add Wi-Fi PSK detection in OpenWrt `/etc/config/wireless` files.
    - Tune entropy allowlist for base64 icons/fonts or firmware update signatures.
    """
    if not extraction.rootfs_path:
        return []

    rootfs = Path(extraction.rootfs_path)
    if not rootfs.is_dir():
        return []

    rules = _load_secret_rules(rules_path)
    compiled_rules = [
        (rule, re.compile(rule["pattern"], re.MULTILINE))
        for rule in rules
        if rule.get("pattern")
    ]

    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    for rel_path, abs_path in iter_rootfs_files(rootfs, max_size_bytes=512 * 1024):
        if not _is_candidate_file(rel_path, abs_path):
            continue

        try:
            raw_bytes = abs_path.read_bytes()
        except OSError:
            continue

        # Skip binary files containing null bytes
        if b"\x00" in raw_bytes[:2048]:
            continue

        findings.extend(_inspect_x509_cert(rel_path, raw_bytes))
        text = raw_bytes.decode("utf-8", errors="ignore")

        # 1. Pattern-based secret rules from data/rules.yaml
        for rule, regex in compiled_rules:
            match = regex.search(text)
            if not match:
                continue
            key = (rule["id"], rel_path)
            if key in seen:
                continue
            seen.add(key)

            raw_match = match.group(0).strip()
            if rule.get("type") == "private_key":
                evidence = f"{raw_match} ... (key material redacted)"
            elif match.lastindex and match.lastindex >= 2:
                evidence = f"{match.group(1)}={redact_secret(match.group(2))}"
            else:
                evidence = redact_secret(raw_match)

            findings.append(
                Finding(
                    module=ModuleName.SECRET_SCANNER,
                    type=rule.get("type", "hardcoded_secret"),
                    severity=Severity(rule.get("severity", "high")),
                    title=rule["title"],
                    file=rel_path,
                    evidence=evidence,
                    cve=None,
                    cvss=rule.get("cvss"),
                    recommendation=rule.get("recommendation", "Remove embedded secret and provision securely."),
                )
            )

        # 2. High-entropy secret assignment check
        for ent_match in _ENTROPY_ASSIGNMENT_RE.finditer(text):
            key_name, candidate_val = ent_match.group(1), ent_match.group(2)
            entropy = shannon_entropy(candidate_val.encode("utf-8"))
            if entropy >= _MIN_SECRET_ENTROPY:
                dedup_key = (f"entropy:{key_name.lower()}", rel_path)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                findings.append(
                    Finding(
                        module=ModuleName.SECRET_SCANNER,
                        type="high_entropy_secret",
                        severity=Severity.HIGH,
                        title=f"High-entropy secret value assigned to '{key_name}'",
                        file=rel_path,
                        evidence=f"{key_name}={redact_secret(candidate_val)} (entropy={entropy:.2f})",
                        cve=None,
                        cvss=7.5,
                        recommendation="Rotate the exposed token and move secret provisioning out of static firmware files.",
                    )
                )

    return findings
