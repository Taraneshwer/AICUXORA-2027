"""M6: Secret & Cryptographic Analysis Engine.

Detects embedded private keys (with structural PEM validation), SSH/PKCS12/JKS
keystores, X.509 certificate issues (expiration, weak RSA/EC key sizes, weak
signature algorithms), weak TLS/crypto configurations, API tokens, cloud
credentials, Wi-Fi PSKs, SNMP communities, and context-aware high-entropy secrets.
All exposed secret values are strictly redacted in findings, logs, and reports.
"""

from __future__ import annotations

import datetime
import re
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
from engine.utils import is_elf_file, iter_rootfs_files, redact_secret, shannon_entropy

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "data" / "rules.yaml"

_TEXT_EXTENSIONS = {
    ".conf", ".cfg", ".ini", ".json", ".yaml", ".yml", ".xml", ".env",
    ".sh", ".ash", ".lua", ".php", ".py", ".js", ".cgi", ".key", ".pem",
    ".crt", ".cer", ".properties", ".txt", ".pub",
}
_KEYSTORE_EXTENSIONS = {".p12", ".pfx", ".jks", ".keystore", ".bks"}
_SKIP_PATHS = {"/etc/shadow", "/etc/shadow-", "/etc/passwd", "/etc/passwd-"}

_PEM_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY)-----\s*"
    r"([A-Za-z0-9+/=\r\n\s:-]{24,})"
    r"-----END \1-----",
    re.MULTILINE,
)

_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"(?i)(secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|signing[_-]?key)"
    r"\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-]{20,128})[\"']?"
)
_MIN_SECRET_ENTROPY = 4.3
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,64}$")
_PLACEHOLDER_SUBSTRINGS = ("example", "placeholder", "changeme", "your_", "dummy", "xxxxxx", "00000000")

_WEAK_CRYPTO_CONFIG_PATTERNS: list[tuple[str, re.Pattern[str], Severity, str, str]] = [
    (
        "weak_tls_protocol",
        re.compile(r"(?i)(ssl_protocols|ssl\.use-sslv[23]|SSLProtocol|TLSProtocol)[^\n]*(SSLv2|SSLv3|TLSv1(?:\.0)?\b|enable\s*=\s*\"?enable\"?)"),
        Severity.MEDIUM,
        "Deprecated SSL/TLS protocol enabled in service configuration",
        "Disable SSLv2, SSLv3, and TLS 1.0/1.1; require TLS 1.2 or TLS 1.3.",
    ),
    (
        "weak_cipher_suite",
        re.compile(r"(?i)(ssl_ciphers|ssl\.cipher-list|SSLCipherSuite|Ciphers)\s*[:=\s]+[^\n]*(RC4|DES-CBC|3DES|EXPORT|NULL|MD5|arcfour)"),
        Severity.MEDIUM,
        "Weak or deprecated cipher suite configured",
        "Remove RC4, DES, 3DES, MD5, NULL, and EXPORT ciphers; prefer AES-GCM and ChaCha20-Poly1305.",
    ),
]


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


def _is_likely_placeholder(value: str) -> bool:
    low = value.lower()
    if len(set(low)) <= 4:
        return True
    if _UUID_RE.match(value):
        return True
    # Note: do not discard AWS/synthetic keys matched by explicit rules; this is only for entropy heuristic
    return any(tok in low for tok in _PLACEHOLDER_SUBSTRINGS)


def _validate_pem_private_key(text: str) -> Optional[str]:
    """Distinguish an actual PEM private key block from a harmless header string reference."""
    match = _PEM_KEY_BLOCK_RE.search(text)
    if not match:
        return None
    key_type = match.group(1)
    body = re.sub(r"\s+", "", match.group(2))
    # Require plausible base64/PEM body content (not just a single short comment)
    if len(body) < 32:
        return None
    return f"-----BEGIN {key_type}-----"


def _inspect_x509_cert(rel_path: str, content_bytes: bytes) -> list[Finding]:
    """Inspect PEM X.509 certificates for expiration, weak key size, and weak signature algorithms."""
    if b"BEGIN CERTIFICATE" not in content_bytes or b"END CERTIFICATE" not in content_bytes:
        return []
    try:
        from cryptography import x509  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import ec, rsa  # type: ignore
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
                    confidence=0.98,
                    category="cryptography",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    cwe="CWE-298",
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
                    confidence=0.98,
                    category="cryptography",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    cwe="CWE-326",
                    recommendation="Regenerate device certificates using RSA >= 2048-bit or ECDSA P-256.",
                )
            )
        elif isinstance(pub_key, ec.EllipticCurvePublicKey) and pub_key.key_size < 224:
            findings.append(
                Finding(
                    module=ModuleName.SECRET_SCANNER,
                    type="weak_certificate_key",
                    severity=Severity.MEDIUM,
                    title=f"Weak EC certificate key size ({pub_key.key_size}-bit)",
                    file=rel_path,
                    evidence=f"EC curve key size is {pub_key.key_size} bits (minimum recommended: 256-bit P-256)",
                    cve=None,
                    cvss=5.9,
                    confidence=0.98,
                    category="cryptography",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    cwe="CWE-326",
                    recommendation="Regenerate device certificates using ECDSA P-256 or Ed25519.",
                )
            )

        sig_algo = getattr(cert.signature_hash_algorithm, "name", "") if cert.signature_hash_algorithm else ""
        if sig_algo.lower() in ("md5", "sha1"):
            findings.append(
                Finding(
                    module=ModuleName.SECRET_SCANNER,
                    type="weak_certificate_signature",
                    severity=Severity.MEDIUM,
                    title=f"X.509 certificate signed with deprecated hash algorithm ({sig_algo.upper()})",
                    file=rel_path,
                    evidence=f"Signature hash algorithm: {sig_algo.upper()}",
                    cvss=5.3,
                    confidence=0.98,
                    category="cryptography",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    cwe="CWE-328",
                    recommendation="Re-sign device certificates with SHA-256 or stronger.",
                )
            )
    except Exception:
        return []
    return findings


def _check_binary_keystores(rel_path: str, abs_path: Path) -> Optional[Finding]:
    """Flag embedded PKCS#12, JKS, or Dropbear/SSH host private key files."""
    suffix = abs_path.suffix.lower()
    fname = abs_path.name.lower()

    if suffix in _KEYSTORE_EXTENSIONS:
        return Finding(
            module=ModuleName.SECRET_SCANNER,
            type="embedded_keystore",
            severity=Severity.HIGH,
            title=f"Embedded cryptographic keystore file ({suffix}) found in firmware",
            file=rel_path,
            evidence=f"Keystore file '{abs_path.name}' ({abs_path.stat().st_size} bytes)",
            cvss=7.5,
            confidence=0.9,
            category="cryptography",
            classification=FindingClassification.SECURITY_WEAKNESS.value,
            cwe="CWE-321",
            recommendation="Remove static keystores from firmware images and provision unique per-device key material at boot.",
        )

    if fname.startswith("dropbear_") and fname.endswith("_host_key"):
        return Finding(
            module=ModuleName.SECRET_SCANNER,
            type="embedded_ssh_host_key",
            severity=Severity.CRITICAL,
            title="Static Dropbear SSH private host key embedded in firmware",
            file=rel_path,
            evidence=f"Dropbear binary host key '{abs_path.name}' (key material redacted)",
            cvss=8.5,
            confidence=0.95,
            category="private_key",
            classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
            cwe="CWE-321",
            recommendation="Delete static SSH host keys from firmware builds and generate unique keys on first boot.",
        )
    return None


def scan(
    extraction: ExtractionResult,
    rules_path: Optional[str] = None,
) -> list[Finding]:
    """Scan extracted firmware files for private keys, certs, crypto weaknesses, tokens, and secrets.

    Preserves the canonical signature `scan(extraction, rules_path=None) -> list[Finding]`.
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
        ks_finding = _check_binary_keystores(rel_path, abs_path)
        if ks_finding is not None:
            findings.append(ks_finding)
            continue

        if not _is_candidate_file(rel_path, abs_path):
            continue

        try:
            raw_bytes = abs_path.read_bytes()
        except OSError:
            continue

        if b"\x00" in raw_bytes[:2048]:
            continue

        findings.extend(_inspect_x509_cert(rel_path, raw_bytes))
        text = raw_bytes.decode("utf-8", errors="ignore")

        # 1. Pattern-based secret rules from data/rules.yaml
        for rule, regex in compiled_rules:
            rule_id = rule["id"]
            if rule_id == "pem_private_key":
                # Structurally validate actual PEM private key block to prevent false positives
                validated_hdr = _validate_pem_private_key(text)
                if not validated_hdr:
                    continue
                key = (rule_id, rel_path)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        module=ModuleName.SECRET_SCANNER,
                        type="private_key",
                        severity=Severity.CRITICAL,
                        title=rule["title"],
                        file=rel_path,
                        evidence=f"{validated_hdr} ... (key material redacted)",
                        cve=None,
                        cvss=rule.get("cvss", 9.1),
                        confidence=0.96,
                        category="private_key",
                        classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
                        cwe="CWE-321",
                        recommendation=rule.get("recommendation", "Remove embedded private key from firmware."),
                    )
                )
                continue

            match = regex.search(text)
            if not match:
                continue
            key = (rule_id, rel_path)
            if key in seen:
                continue
            seen.add(key)

            raw_match = match.group(0).strip()
            if match.lastindex and match.lastindex >= 2:
                evidence = f"{match.group(1)}={redact_secret(match.group(2))}"
            elif match.lastindex == 1:
                evidence = redact_secret(match.group(1))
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
                    confidence=0.88,
                    category="secret",
                    classification=FindingClassification.CONFIRMED_VULNERABILITY.value,
                    cwe="CWE-798",
                    recommendation=rule.get("recommendation", "Remove embedded secret and provision securely."),
                )
            )

        # 2. Weak cryptographic configurations in text configs
        active_text = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        for cfg_id, cfg_re, sev, title, rec in _WEAK_CRYPTO_CONFIG_PATTERNS:
            m = cfg_re.search(active_text)
            if not m:
                continue
            key = (cfg_id, rel_path)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    module=ModuleName.SECRET_SCANNER,
                    type=cfg_id,
                    severity=sev,
                    title=title,
                    file=rel_path,
                    evidence=m.group(0).strip(),
                    cvss=5.9,
                    confidence=0.85,
                    category="cryptography",
                    classification=FindingClassification.SECURITY_WEAKNESS.value,
                    cwe="CWE-327",
                    recommendation=rec,
                )
            )

        # 3. Context-aware high-entropy secret assignment check
        for ent_match in _ENTROPY_ASSIGNMENT_RE.finditer(text):
            key_name, candidate_val = ent_match.group(1), ent_match.group(2)
            if _is_likely_placeholder(candidate_val):
                continue
            # Ignore pure lowercase hex checksums unless explicitly named api_key/secret/token
            if _HEX_ONLY_RE.match(candidate_val) and "key" not in key_name.lower() and "secret" not in key_name.lower():
                continue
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
                        confidence=0.82,
                        category="secret",
                        classification=FindingClassification.SUSPICIOUS_INDICATOR.value,
                        needs_verification=True,
                        cwe="CWE-798",
                        recommendation="Rotate the exposed token and move secret provisioning out of static firmware files.",
                    )
                )

    return findings
