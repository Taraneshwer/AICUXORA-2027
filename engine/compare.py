"""FirmScope Comparative Firmware Vulnerability Analysis Engine.

Compares two persisted firmware scan records (original vs. updated) without
re-extracting or rescanning firmware images.

Classifies every finding across both scans into:
  - RESOLVED: Previously detected issue is no longer present, AND the updated
    scan completed with sufficient comparable coverage to confirm resolution.
  - NEW: Finding exists in the updated scan but not in the original scan.
  - REMAINING: Finding exists in both scans (preserves original and updated evidence).
  - UNCONFIRMED: Finding is absent from the updated scan, but insufficient
    coverage/completion exists to confirm whether it was actually resolved.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from engine.cve_updater import get_cve_db_info
from engine.vuln_scanner import _normalize_version
from engine.yara_scanner import YaraRuleManager

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_KERNEL_VER_RE = re.compile(r"/lib/modules/\d+\.\d+\.\d+(?!\d)[^/]*/")
_SO_VER_RE = re.compile(r"(\.so)(?:\.\d+)+$")
_ACCOUNT_IN_TITLE_RE = re.compile(r"Account\s+'([^']+)'", re.IGNORECASE)
# Finding types where one file can hold several different findings of the same type
_TITLE_KEYED_TYPES = {
    "insecure_service", "debug_service", "backdoor_shell", "suspicious_persistence", "suspicious_binary_string",
    "hardcoded_secret", "default_credential", "api_token", "cloud_credential", "high_entropy_secret",
    "wifi_credential", "legacy_shared_library",
}
_INCOMPLETE_STATUSES = {"failed", "inconclusive", "partial", "cancelled", "queued", "extracting", "scanning", "scoring"}


def compute_release_decision(scan: dict[str, Any]) -> dict[str, str]:
    """Canonical FirmScope release decision derived strictly from real scan data.

    Rules (Critical takes precedence):
      - CANNOT DECIDE: scan failed, inconclusive, partial, or lacks complete assessment
      - HOLD RELEASE: any Critical finding OR score >= 75
      - RELEASE WITH FIXES: any High or Medium finding OR score in 25..74
      - READY TO RELEASE: no findings above Low and score < 25
    """
    status = str(scan.get("status") or "").lower()
    summary = scan.get("risk_summary") or {}
    assess_status = str(summary.get("assessment_status") or "").lower()
    raw_score = summary.get("score") if isinstance(summary.get("score"), (int, float)) else scan.get("risk_score")

    if status in _INCOMPLETE_STATUSES or (assess_status and assess_status != "complete") or raw_score is None:
        return {
            "decision": "CANNOT DECIDE",
            "key": "cannot_decide",
            "reason": f"Scan status is {status.upper() or 'INCOMPLETE'}; incomplete analysis cannot certify firmware safety.",
        }

    score = int(round(float(raw_score)))
    sev = summary.get("severity_counts") or {}
    critical = int(sev.get("critical") or 0)
    high = int(sev.get("high") or 0)
    medium = int(sev.get("medium") or 0)

    if critical > 0 or score >= 75:
        reasons = []
        if critical > 0:
            reasons.append(f"{critical} Critical finding{'s' if critical != 1 else ''}")
        if score >= 75:
            reasons.append(f"risk score {score}/100 (>= 75)")
        return {
            "decision": "HOLD RELEASE",
            "key": "hold_release",
            "reason": f"Release blocked due to {' and '.join(reasons)}.",
        }

    if high > 0 or medium > 0 or (25 <= score <= 74):
        reasons = []
        if high > 0:
            reasons.append(f"{high} High")
        if medium > 0:
            reasons.append(f"{medium} Medium")
        if 25 <= score <= 74:
            reasons.append(f"risk score {score}/100")
        return {
            "decision": "RELEASE WITH FIXES",
            "key": "release_with_fixes",
            "reason": f"Remediation required prior to production ({', '.join(reasons)}).",
        }

    return {
        "decision": "READY TO RELEASE",
        "key": "ready_to_release",
        "reason": f"Complete assessment with 0 Critical/High/Medium findings and low risk score ({score}/100).",
    }


def _normalize_file_path(file_path: str) -> str:
    """Normalize firmware-relative paths across kernel/library minor version bumps."""
    norm = (file_path or "").strip().replace("\\", "/")
    if not norm:
        return ""
    norm = _KERNEL_VER_RE.sub("/lib/modules/<kver>/", norm)
    norm = _SO_VER_RE.sub(r"\1", norm)
    return norm.lower()


def normalize_finding_identity(finding: dict[str, Any]) -> str:
    """Compute a stable, normalized identity key for cross-version finding matching.

    Uses CVE ID, finding type, normalized file path, component identity, rule ID,
    and category rather than relying exclusively on finding titles.
    """
    meta = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
    cve = (finding.get("cve") or "").strip().upper()
    norm_file = _normalize_file_path(finding.get("file") or "")
    ftype = (finding.get("type") or "").strip().lower()
    category = (finding.get("category") or finding.get("module") or "").strip().lower()
    component = str(meta.get("component") or "").strip().lower()

    # 1. CVE-backed vulnerability: match on (cve, component or normalized file)
    if cve:
        anchor = component or norm_file or ftype
        return f"cve::{cve}::{anchor}"

    # 2. YARA rule match: match on (rule_id, normalized file)
    rule_id = str(meta.get("rule_id") or meta.get("rule_name") or "").strip().lower()
    if rule_id:
        return f"yara::{rule_id}::{norm_file}"

    # 3. Account findings in /etc/passwd or /etc/shadow: include account name so distinct accounts don't collide
    if ftype in ("extra_uid_zero", "empty_password", "hardcoded_credential", "weak_password_hash", "suspicious_user_account", "system_account_shell"):
        m = _ACCOUNT_IN_TITLE_RE.search(finding.get("title") or "")
        acct = m.group(1).lower() if m else (finding.get("evidence") or "").split(":", 1)[0].strip().lower()
        return f"acct::{ftype}::{norm_file}::{acct}"

    # 4. General finding: (category, type, normalized file, component)
    extra = component or str(meta.get("cwe") or finding.get("cwe") or "").strip().lower()
    if ftype in _TITLE_KEYED_TYPES:
        title = (finding.get("title") or "").strip().lower()
        if ftype == "legacy_shared_library":  # the only one of these titles that carries a version
            title = re.sub(r"\d+(?:\.\d+)*[a-z]?", "#", title)
        extra = f"{extra}::{title}"
    return f"{category}::{ftype}::{norm_file}::{extra}"


def _deduplicate_by_identity(findings: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], int]:
    """Deduplicate findings within a single scan by normalized identity.

    Keeps the highest-severity (then highest-confidence) representative and tracks duplicates collapsed.
    """
    indexed: dict[str, dict[str, Any]] = {}
    duplicates = 0

    for item in findings:
        key = normalize_finding_identity(item)
        if key not in indexed:
            copy = dict(item)
            copy["_duplicate_count"] = 1
            indexed[key] = copy
            continue

        duplicates += 1
        existing = indexed[key]
        existing["_duplicate_count"] = existing.get("_duplicate_count", 1) + 1
        new_rank = SEVERITY_ORDER.get(str(item.get("severity", "info")).lower(), 4)
        old_rank = SEVERITY_ORDER.get(str(existing.get("severity", "info")).lower(), 4)
        new_conf = float(item.get("confidence") or 0.0)
        old_conf = float(existing.get("confidence") or 0.0)
        if (new_rank < old_rank) or (new_rank == old_rank and new_conf > old_conf):
            dup_count = existing["_duplicate_count"]
            replacement = dict(item)
            replacement["_duplicate_count"] = dup_count
            indexed[key] = replacement

    return indexed, duplicates


def _module_status_map(scan: dict[str, Any]) -> dict[str, str]:
    statuses: dict[str, str] = {}
    for mod in scan.get("module_executions") or []:
        if isinstance(mod, dict) and mod.get("module"):
            statuses[str(mod["module"])] = str(mod.get("status") or "unknown").lower()
    for k, v in (scan.get("progress") or {}).items():
        statuses.setdefault(str(k), str(v).lower())
    return statuses


def _compare_components(
    orig_components: list[dict[str, Any]],
    upd_components: list[dict[str, Any]],
) -> dict[str, Any]:
    """Diff detected software components between original and updated firmware."""
    def _index(comps: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for c in comps:
            name = str(c.get("name") or "").strip().lower()
            if not name:
                continue
            if name not in out or float(c.get("confidence") or 0) > float(out[name].get("confidence") or 0):
                out[name] = c
        return out

    o_map = _index(orig_components)
    u_map = _index(upd_components)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged = 0

    for name in sorted(set(o_map) | set(u_map)):
        o = o_map.get(name)
        u = u_map.get(name)
        if o is None and u is not None:
            added.append({
                "name": u.get("name"),
                "version": u.get("version"),
                "type": u.get("component_type") or u.get("type"),
                "source_file": u.get("source_file"),
            })
        elif u is None and o is not None:
            removed.append({
                "name": o.get("name"),
                "version": o.get("version"),
                "type": o.get("component_type") or o.get("type"),
                "source_file": o.get("source_file"),
            })
        elif o is not None and u is not None:
            o_ver = str(o.get("version") or "unknown")
            u_ver = str(u.get("version") or "unknown")
            if o_ver != u_ver:
                changed.append({
                    "name": u.get("name") or o.get("name"),
                    "original_version": o_ver,
                    "updated_version": u_ver,
                    "type": u.get("component_type") or u.get("type") or o.get("component_type") or o.get("type"),
                })
            else:
                unchanged += 1

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged_count": unchanged,
        "original_total": len(o_map),
        "updated_total": len(u_map),
    }


def _extract_compact_finding(
    finding: dict[str, Any],
    classification: str,
    identity_key: str,
    original_evidence: Optional[str] = None,
    updated_evidence: Optional[str] = None,
    comparison_note: Optional[str] = None,
) -> dict[str, Any]:
    return {
        "identity": identity_key,
        "classification": classification,
        "module": finding.get("module"),
        "type": finding.get("type"),
        "category": finding.get("category"),
        "severity": finding.get("severity"),
        "title": finding.get("title"),
        "file": finding.get("file"),
        "cve": finding.get("cve"),
        "cvss": finding.get("cvss"),
        "confidence": finding.get("confidence"),
        "needs_verification": bool(finding.get("needs_verification", False)),
        "recommendation": finding.get("recommendation"),
        "original_evidence": original_evidence,
        "updated_evidence": updated_evidence,
        "comparison_note": comparison_note,
    }


def _version_unknown(scan: dict[str, Any], finding: dict[str, Any]) -> bool:
    """True when the finding's component is still present but no copy has a readable version."""
    name = str((finding.get("metadata") or {}).get("component") or "").strip().lower()
    copies = [c for c in scan.get("components") or [] if str(c.get("name") or "").strip().lower() == name]
    return bool(name and copies) and not any(_normalize_version(str(c.get("version") or "")) for c in copies)


def compare_scans(
    original_scan: dict[str, Any],
    updated_scan: dict[str, Any],
) -> dict[str, Any]:
    """Compare two persisted firmware scans and return structured comparative analysis.

    Raises ValueError if either scan failed, was cancelled, or has not finished executing.
    """
    orig_status = str(original_scan.get("status") or "").lower()
    upd_status = str(updated_scan.get("status") or "").lower()

    if original_scan.get("id") == updated_scan.get("id"):
        raise ValueError("Cannot compare a scan with itself; select two distinct scans.")

    for label, st, sid in (
        ("Original", orig_status, original_scan.get("id")),
        ("Updated", upd_status, updated_scan.get("id")),
    ):
        if st in ("failed", "cancelled"):
            raise ValueError(f"{label} scan '{sid}' has status '{st}' and cannot be compared.")
        if st in ("queued", "extracting", "scanning", "scoring"):
            raise ValueError(f"{label} scan '{sid}' is still in progress ('{st}'); wait for completion.")

    compatibility_warnings: list[str] = []

    orig_complete = (
        orig_status == "completed"
        and str(original_scan.get("extraction_status") or "extracted").lower() == "extracted"
        and str((original_scan.get("risk_summary") or {}).get("assessment_status", "complete")).lower() == "complete"
    )
    upd_complete = (
        upd_status == "completed"
        and str(updated_scan.get("extraction_status") or "extracted").lower() == "extracted"
        and str((updated_scan.get("risk_summary") or {}).get("assessment_status", "complete")).lower() == "complete"
    )

    if not orig_complete:
        compatibility_warnings.append(
            f"Original scan '{original_scan.get('filename')}' is incomplete (status={orig_status}); baseline coverage may be missing findings."
        )
    if not upd_complete:
        compatibility_warnings.append(
            f"Updated scan '{updated_scan.get('filename')}' is incomplete (status={upd_status}); missing findings are marked UNCONFIRMED rather than RESOLVED."
        )

    orig_arch = str(original_scan.get("arch") or "unknown")
    upd_arch = str(updated_scan.get("arch") or "unknown")
    if orig_arch != "unknown" and upd_arch != "unknown" and orig_arch != upd_arch:
        compatibility_warnings.append(
            f"Architecture mismatch ({orig_arch} vs. {upd_arch}); confirm both scans belong to the same firmware lineage."
        )

    orig_files = int(original_scan.get("file_count") or 0)
    upd_files = int(updated_scan.get("file_count") or 0)
    coverage_drop = orig_files >= 20 and upd_files < max(5, int(orig_files * 0.25))
    if coverage_drop:
        compatibility_warnings.append(
            f"Updated scan extracted significantly fewer files ({upd_files} vs. {orig_files}); absent findings cannot be confirmed as resolved."
        )

    orig_mods = _module_status_map(original_scan)
    upd_mods = _module_status_map(updated_scan)

    # Exclude purely informational extraction diagnostic items from vulnerability diffing
    def _comparable_findings(scan: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            f for f in (scan.get("findings") or [])
            if f.get("module") != "extractor"
        ]

    orig_map, orig_dups = _deduplicate_by_identity(_comparable_findings(original_scan))
    upd_map, upd_dups = _deduplicate_by_identity(_comparable_findings(updated_scan))

    resolved: list[dict[str, Any]] = []
    remaining: list[dict[str, Any]] = []
    new_findings: list[dict[str, Any]] = []
    unconfirmed: list[dict[str, Any]] = []

    for key, orig_f in orig_map.items():
        if key in upd_map:
            upd_f = upd_map[key]
            remaining.append(
                _extract_compact_finding(
                    upd_f,
                    classification="REMAINING",
                    identity_key=key,
                    original_evidence=orig_f.get("evidence"),
                    updated_evidence=upd_f.get("evidence"),
                )
            )
            continue

        # Absent in updated scan: strictly verify coverage before marking RESOLVED
        mod = str(orig_f.get("module") or "")
        upd_mod_st = upd_mods.get(mod)
        mod_ok_in_updated = upd_mod_st in (None, "done") or (mod not in upd_mods and upd_complete)
        if not upd_complete:
            reason = f"Updated scan status is '{upd_status}'; cannot confirm resolution without complete extraction and analysis."
            unconfirmed.append(
                _extract_compact_finding(
                    orig_f,
                    classification="UNCONFIRMED",
                    identity_key=key,
                    original_evidence=orig_f.get("evidence"),
                    updated_evidence=None,
                    comparison_note=reason,
                )
            )
        elif coverage_drop:
            reason = f"Updated scan extracted only {upd_files} files vs. {orig_files} in baseline; insufficient coverage to confirm resolution."
            unconfirmed.append(
                _extract_compact_finding(
                    orig_f,
                    classification="UNCONFIRMED",
                    identity_key=key,
                    original_evidence=orig_f.get("evidence"),
                    updated_evidence=None,
                    comparison_note=reason,
                )
            )
        elif not mod_ok_in_updated:
            reason = f"Analyzer module '{mod}' did not complete in updated scan (status={upd_mod_st})."
            unconfirmed.append(
                _extract_compact_finding(
                    orig_f,
                    classification="UNCONFIRMED",
                    identity_key=key,
                    original_evidence=orig_f.get("evidence"),
                    updated_evidence=None,
                    comparison_note=reason,
                )
            )
        elif orig_f.get("cve") and _version_unknown(updated_scan, orig_f):
            unconfirmed.append(
                _extract_compact_finding(
                    orig_f,
                    classification="UNCONFIRMED",
                    identity_key=key,
                    original_evidence=orig_f.get("evidence"),
                    updated_evidence=None,
                    comparison_note="Component is still present but its version could not be read.",
                )
            )
        else:
            resolved.append(
                _extract_compact_finding(
                    orig_f,
                    classification="RESOLVED",
                    identity_key=key,
                    original_evidence=orig_f.get("evidence"),
                    updated_evidence=None,
                    comparison_note="No longer detected in completed updated firmware scan.",
                )
            )

    for key, upd_f in upd_map.items():
        if key not in orig_map:
            note = (
                "Newly detected in updated scan (baseline scan was incomplete; verify whether pre-existing)."
                if not orig_complete
                else "Newly introduced or newly detected in updated firmware."
            )
            new_findings.append(
                _extract_compact_finding(
                    upd_f,
                    classification="NEW",
                    identity_key=key,
                    original_evidence=None,
                    updated_evidence=upd_f.get("evidence"),
                    comparison_note=note,
                )
            )

    # Sort each bucket by severity then title
    def _sort_key(item: dict[str, Any]) -> tuple[int, str, str]:
        return (SEVERITY_ORDER.get(str(item.get("severity", "info")).lower(), 4), str(item.get("title") or ""), str(item.get("file") or ""))

    resolved.sort(key=_sort_key)
    new_findings.sort(key=_sort_key)
    remaining.sort(key=_sort_key)
    unconfirmed.sort(key=_sort_key)

    orig_score = (original_scan.get("risk_summary") or {}).get("score")
    if orig_score is None:
        orig_score = original_scan.get("risk_score")
    upd_score = (updated_scan.get("risk_summary") or {}).get("score")
    if upd_score is None:
        upd_score = updated_scan.get("risk_score")

    comparable_scores = orig_complete and upd_complete and isinstance(orig_score, (int, float)) and isinstance(upd_score, (int, float))
    risk_delta = int(round(upd_score - orig_score)) if comparable_scores else None
    if risk_delta is None:
        risk_trend = "inconclusive"
    elif risk_delta < 0:
        risk_trend = "improved"
    elif risk_delta > 0:
        risk_trend = "regressed"
    else:
        risk_trend = "unchanged"

    orig_decision = compute_release_decision(original_scan)
    upd_decision = compute_release_decision(updated_scan)
    component_changes = _compare_components(
        original_scan.get("components") or [],
        updated_scan.get("components") or [],
    )

    recommendations: list[str] = []
    new_crit_high = [f for f in new_findings if f.get("severity") in ("critical", "high")]
    if new_crit_high:
        recommendations.append(
            f"Address {len(new_crit_high)} newly introduced Critical/High finding(s) in the updated firmware before release."
        )
    if unconfirmed:
        recommendations.append(
            f"Re-verify {len(unconfirmed)} UNCONFIRMED finding(s): updated firmware extraction, module coverage or component version detection was insufficient to confirm remediation."
        )
    rem_crit = [f for f in remaining if f.get("severity") == "critical"]
    if rem_crit:
        recommendations.append(
            f"Remediate {len(rem_crit)} persistent Critical finding(s) that remain unresolved across both firmware versions."
        )
    if resolved and not new_crit_high and risk_trend == "improved":
        recommendations.append(
            f"{len(resolved)} finding(s) from the original were not detected in the updated firmware, and the risk score "
            f"is {abs(risk_delta or 0)} point(s) lower. Confirm important fixes against vendor release notes."
        )
    if not recommendations:
        recommendations.append("Review remaining medium/low findings and continue tracking regressions across firmware releases.")

    cve_info = get_cve_db_info()
    yara_status = YaraRuleManager().get_status()

    return {
        "original_scan_id": original_scan["id"],
        "updated_scan_id": updated_scan["id"],
        "original_scan": {
            "id": original_scan["id"],
            "filename": original_scan.get("filename"),
            "sha256": original_scan.get("sha256"),
            "status": orig_status,
            "extraction_status": original_scan.get("extraction_status"),
            "arch": orig_arch,
            "file_count": orig_files,
            "duration_seconds": original_scan.get("duration_seconds"),
            "risk_score": orig_score,
            "risk_rating": (original_scan.get("risk_summary") or {}).get("rating") or original_scan.get("risk_rating"),
            "severity_counts": (original_scan.get("risk_summary") or {}).get("severity_counts") or {},
            "release_decision": orig_decision,
            "created_at": original_scan.get("created_at"),
        },
        "updated_scan": {
            "id": updated_scan["id"],
            "filename": updated_scan.get("filename"),
            "sha256": updated_scan.get("sha256"),
            "status": upd_status,
            "extraction_status": updated_scan.get("extraction_status"),
            "arch": upd_arch,
            "file_count": upd_files,
            "duration_seconds": updated_scan.get("duration_seconds"),
            "risk_score": upd_score,
            "risk_rating": (updated_scan.get("risk_summary") or {}).get("rating") or updated_scan.get("risk_rating"),
            "severity_counts": (updated_scan.get("risk_summary") or {}).get("severity_counts") or {},
            "release_decision": upd_decision,
            "created_at": updated_scan.get("created_at"),
        },
        "comparable": orig_complete and upd_complete and not coverage_drop,
        "compatibility_warnings": compatibility_warnings,
        "risk_delta": risk_delta,
        "risk_trend": risk_trend,
        "counts": {
            "resolved": len(resolved),
            "new": len(new_findings),
            "remaining": len(remaining),
            "unconfirmed": len(unconfirmed),
            "original_duplicates_collapsed": orig_dups,
            "updated_duplicates_collapsed": upd_dups,
        },
        "findings": {
            "resolved": resolved,
            "new": new_findings,
            "remaining": remaining,
            "unconfirmed": unconfirmed,
        },
        "component_changes": component_changes,
        "recommendations": recommendations,
        "scanner_versions": {
            "platform": "FirmScope / AICUXORA 2027 v2.0.0",
            "cve_database_version": cve_info.get("version"),
            "yara_valid_groups": yara_status.get("valid_groups"),
            "original_modules": orig_mods,
            "updated_modules": upd_mods,
        },
    }
