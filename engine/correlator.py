"""Finding correlation and deduplication across analysis modules.

Prevents double-counting when multiple independent detection layers (e.g., regex
secret scanner + YARA rules, or M2 ELF hardening + M4 binary analyzer) detect the
same underlying issue on the same file.
"""

from __future__ import annotations

from engine.models import Finding

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _correlation_key(finding: Finding) -> tuple[str, ...]:
    """Build a canonical deduplication key capturing semantically identical findings."""
    norm_file = finding.file.lower()
    if finding.cve:
        return ("cve", finding.cve.upper(), norm_file)

    ftype = finding.type.lower()
    fcat = (finding.category or "").lower()

    # Correlate PEM private key hits between secret_scanner and yara_scanner
    if ftype == "private_key" or (
        ftype == "yara_private_keys_and_certificates" and "private key" in finding.title.lower()
    ):
        return ("private_key", norm_file)

    # Correlate missing ELF hardening between M2 vuln_scanner and M4 binary_analyzer
    if ftype == "missing_binary_hardening":
        return ("missing_binary_hardening", norm_file)

    # Correlate vendor backdoor markers (e.g., xmhdipc) between backdoor_detector and yara_scanner
    if ftype in ("suspicious_binary_string", "yara_backdoor_detection") and "xmhdipc" in finding.evidence.lower():
        return ("backdoor_xmhdipc", norm_file)

    # Correlate netcat bind/reverse shells across backdoor_detector and yara_scanner
    if ftype in ("backdoor_shell", "yara_backdoor_detection") and ("nc " in finding.evidence.lower() or "netcat" in finding.title.lower()):
        return ("netcat_shell", norm_file)

    # Correlate Pa55w0rd / hardcoded credential YARA vs backdoor/secret detector on same file
    if fcat == "embedded_credentials" and "pa55w0rd" in finding.evidence.lower():
        return ("pa55w0rd", norm_file)
    if ftype == "suspicious_binary_string" and "pa55w0rd" in finding.evidence.lower():
        return ("pa55w0rd", norm_file)

    # Default: exact (module, type, file, title)
    return ("exact", str(finding.module), ftype, norm_file, finding.title.lower())


def correlate_findings(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Deduplicate and merge overlapping findings across scanners.

    Returns:
        (correlated_findings, deduplicated_count)
    """
    grouped: dict[tuple[str, ...], list[Finding]] = {}
    order: list[tuple[str, ...]] = []

    for finding in findings:
        key = _correlation_key(finding)
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(finding)

    merged: list[Finding] = []
    dedup_count = 0

    for key in order:
        bucket = grouped[key]
        if len(bucket) == 1:
            merged.append(bucket[0])
            continue

        dedup_count += len(bucket) - 1
        # Keep the highest-severity, highest-CVSS, highest-confidence finding as primary
        bucket.sort(
            key=lambda f: (
                _SEVERITY_RANK.get(str(f.severity).lower(), 0),
                f.cvss or 0.0,
                f.confidence,
                0 if str(f.module) == "yara_scanner" else 1,  # prefer domain-specific primary when tied
            ),
            reverse=True,
        )
        primary = bucket[0].model_copy(deep=True)
        other_modules = sorted({str(f.module) for f in bucket if str(f.module) != str(primary.module)})
        if other_modules:
            primary.metadata = dict(primary.metadata)
            primary.metadata["corroborated_by"] = other_modules
            primary.metadata["correlated_count"] = len(bucket)
            # Multi-engine corroboration increases confidence slightly
            primary.confidence = round(min(0.99, primary.confidence + 0.05), 2)
        merged.append(primary)

    return merged, dedup_count
