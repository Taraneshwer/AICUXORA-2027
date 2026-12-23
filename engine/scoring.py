"""M9: Advanced Explainable Risk Scoring Engine.

Aggregates deduplicated findings from all analysis modules into a transparent,
configurable 0-100 risk score, overall classification (Critical/High/Medium/Low),
per-module risk contributions, score explanation, and prioritized remediation.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional

from engine.correlator import correlate_findings
from engine.models import Finding, RiskSummary


@dataclass
class ScoringConfig:
    """Configurable risk scoring weights, caps, and exploitability modifiers."""

    severity_weights: dict[str, float] = field(
        default_factory=lambda: {
            "critical": 24.0,
            "high": 12.0,
            "medium": 5.0,
            "low": 1.5,
            "info": 0.0,
        }
    )
    severity_caps: dict[str, float] = field(
        default_factory=lambda: {
            "critical": 58.0,
            "high": 32.0,
            "medium": 18.0,
            "low": 8.0,
            "info": 0.0,
        }
    )
    exploitability_bonus_max: float = 10.0
    use_confidence_scaling: bool = True
    version: str = "2.0"


DEFAULT_SCORING_CONFIG = ScoringConfig()

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

# Preserve module-level constants for backward compatibility
SEVERITY_WEIGHTS = DEFAULT_SCORING_CONFIG.severity_weights
SEVERITY_CAPS = DEFAULT_SCORING_CONFIG.severity_caps


def _finding_weight(finding: Finding, cfg: ScoringConfig) -> float:
    sev = str(finding.severity).lower()
    base = cfg.severity_weights.get(sev, 0.0)
    if base <= 0.0:
        return 0.0

    # Mild CVSS modulation (0.9x - 1.15x)
    cvss_factor = 1.0
    if finding.cvss is not None:
        cvss_factor = 0.85 + (finding.cvss / 10.0) * 0.30

    # Confidence modulation (0.75x - 1.0x) so uncertain indicators don't dominate confirmed issues
    conf_factor = 1.0
    if cfg.use_confidence_scaling:
        conf_factor = 0.75 + 0.25 * max(0.0, min(1.0, finding.confidence))

    return base * cvss_factor * conf_factor


def calculate_risk(
    findings: list[Finding],
    config: Optional[ScoringConfig] = None,
    deduplicate: bool = True,
    assessment_status: str = "complete",
    assessment_note: Optional[str] = None,
) -> RiskSummary:
    """Compute explainable overall risk score and summary statistics.

    Preserves canonical signature `calculate_risk(findings: list[Finding]) -> RiskSummary`.
    Never forces a numerical 0 / Low Risk score for failed or inconclusive scans.
    """
    cfg = config or DEFAULT_SCORING_CONFIG

    # Avoid double-counting overlapping findings during score computation
    if deduplicate:
        scored_findings, dedup_count = correlate_findings(findings)
    else:
        scored_findings, dedup_count = list(findings), 0

    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    module_counter: Counter[str] = Counter()
    category_counter: Counter[str] = Counter()

    # Track counts on the passed-in findings list for consistent UI totals
    for finding in findings:
        sev = str(finding.severity).lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        module_counter[str(finding.module)] += 1
        category_counter[finding.category or finding.type] += 1

    actionable_count = (
        severity_counts["critical"]
        + severity_counts["high"]
        + severity_counts["medium"]
        + severity_counts["low"]
    )

    # Normalize assessment_status; a partial scan with zero actionable findings cannot be declared "Low Risk"
    eff_status = assessment_status if assessment_status in ("complete", "partial", "inconclusive", "failed") else "complete"
    if eff_status == "partial" and actionable_count == 0:
        eff_status = "inconclusive"

    if eff_status in ("inconclusive", "failed"):
        rating = "Failed" if eff_status == "failed" else "Inconclusive"
        default_note = (
            "Firmware extraction or analysis failed; risk score is unavailable and device MUST NOT be assumed safe."
            if eff_status == "failed"
            else "Analysis was inconclusive (firmware could not be sufficiently unpacked or inspected); risk score is unavailable and device MUST NOT be assumed safe."
        )
        note = assessment_note or default_note
        return RiskSummary(
            score=None,
            rating=rating,
            assessment_status=eff_status,  # type: ignore[arg-type]
            assessment_note=note,
            total_findings=len(findings),
            severity_counts=severity_counts,
            module_counts=dict(module_counter),
            top_risks=[],
            module_contributions={},
            category_counts=dict(category_counter),
            explanation=[note],
            prioritized_remediation=[],
            deduplicated_count=dedup_count,
            scoring_version=cfg.version,
        )

    # Compute capped severity contributions and proportional per-module breakdown
    sev_raw: dict[str, float] = {k: 0.0 for k in severity_counts}
    mod_sev_raw: dict[str, dict[str, float]] = {}

    for finding in scored_findings:
        sev = str(finding.severity).lower()
        if sev not in sev_raw:
            continue
        w = _finding_weight(finding, cfg)
        sev_raw[sev] += w
        mod = str(finding.module)
        mod_sev_raw.setdefault(mod, {k: 0.0 for k in severity_counts})[sev] += w

    raw_total = 0.0
    module_contributions: dict[str, float] = {}
    explanation: list[str] = []

    if eff_status == "partial":
        partial_note = (
            assessment_note
            or "Partial assessment: extraction or analysis was incomplete; score reflects only inspected artifacts and is a lower bound."
        )
        explanation.append(partial_note)

    for sev in ("critical", "high", "medium", "low"):
        cap = cfg.severity_caps[sev]
        uncapped = sev_raw[sev]
        capped = min(uncapped, cap)
        if capped > 0:
            raw_total += capped
            explanation.append(
                f"{sev.capitalize()} findings contributed {capped:.1f} pts (cap {cap:.0f})."
            )
            # Allocate capped points proportionally across contributing modules
            for mod, m_map in mod_sev_raw.items():
                if m_map[sev] > 0 and uncapped > 0:
                    share = capped * (m_map[sev] / uncapped)
                    module_contributions[mod] = round(module_contributions.get(mod, 0.0) + share, 2)

    # Exploitability / attack-surface interaction bonus (up to +10 pts)
    has_high_or_crit_cve = any(
        f.cve and str(f.severity).lower() in ("critical", "high") for f in scored_findings
    )
    has_exposed_service_or_backdoor = any(
        f.type in ("insecure_service", "backdoor_shell", "extra_uid_zero", "empty_password", "hardcoded_credential")
        for f in scored_findings
    )
    has_exposed_key_or_cloud_cred = any(
        f.type in ("private_key", "cloud_credential", "embedded_ssh_host_key") for f in scored_findings
    )

    bonus = 0.0
    if has_high_or_crit_cve and has_exposed_service_or_backdoor:
        bonus += 6.0
        explanation.append(
            "Attack-surface compound bonus (+6.0 pts): high/critical CVEs coexist with exposed network/auth weaknesses."
        )
    if has_exposed_key_or_cloud_cred and has_exposed_service_or_backdoor:
        bonus += 4.0
        explanation.append(
            "Credential exposure bonus (+4.0 pts): static private keys/cloud credentials coexist with weak access controls."
        )
    bonus = min(bonus, cfg.exploitability_bonus_max)
    raw_total += bonus

    if dedup_count > 0:
        explanation.append(
            f"Correlated {dedup_count} overlapping finding(s) across scanners to prevent double-counting."
        )

    score = int(round(min(100.0, max(0.0, raw_total))))

    if score >= 75:
        rating = "Critical"
    elif score >= 50:
        rating = "High"
    elif score >= 25:
        rating = "Medium"
    else:
        rating = "Low"

    if not explanation:
        explanation.append("No actionable security findings above informational level were detected.")

    # Top 5 highest-impact unique finding titles + prioritized remediation roadmap
    ranked = sorted(
        scored_findings,
        key=lambda f: (
            SEVERITY_RANK.get(str(f.severity).lower(), 0),
            f.cvss or 0.0,
            f.confidence,
        ),
        reverse=True,
    )
    top_risks: list[str] = []
    prioritized_remediation: list[dict[str, Any]] = []
    seen_remediations: set[str] = set()

    for item in ranked:
        if str(item.severity).lower() == "info":
            continue
        if item.title not in top_risks and len(top_risks) < 5:
            top_risks.append(item.title)
        rec_key = item.recommendation.strip().lower()
        if rec_key not in seen_remediations and len(prioritized_remediation) < 8:
            seen_remediations.add(rec_key)
            prioritized_remediation.append(
                {
                    "priority": len(prioritized_remediation) + 1,
                    "severity": str(item.severity).lower(),
                    "title": item.title,
                    "file": item.file,
                    "cve": item.cve,
                    "recommendation": item.recommendation,
                }
            )

    return RiskSummary(
        score=score,
        rating=rating,
        assessment_status=eff_status,  # type: ignore[arg-type]
        assessment_note=assessment_note if eff_status == "partial" else None,
        total_findings=len(findings),
        severity_counts=severity_counts,
        module_counts=dict(module_counter),
        top_risks=top_risks,
        module_contributions=module_contributions,
        category_counts=dict(category_counter),
        explanation=explanation,
        prioritized_remediation=prioritized_remediation,
        deduplicated_count=dedup_count,
        scoring_version=cfg.version,
    )
