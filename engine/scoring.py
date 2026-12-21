"""M4: Risk Scoring Engine.

Aggregates findings from all modules (M1-M4) into an explainable 0-100 risk score,
overall rating (Critical / High / Medium / Low), severity breakdown, and top risks.
"""

from __future__ import annotations

from collections import Counter

from engine.models import Finding, RiskSummary

# Transparent, explainable weights & per-severity caps
SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 25.0,
    "high": 12.0,
    "medium": 5.0,
    "low": 1.5,
    "info": 0.0,
}

SEVERITY_CAPS: dict[str, float] = {
    "critical": 60.0,
    "high": 35.0,
    "medium": 20.0,
    "low": 10.0,
    "info": 0.0,
}

SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def calculate_risk(findings: list[Finding]) -> RiskSummary:
    """Compute overall device risk score and summary statistics from validated findings.

    TODO (M4):
    - Optionally add exploitability bonus when both a critical CVE and exposed service coexist.
    - Expose category-level sub-scores (e.g., Auth, Network, Crypto, Patch Level) if needed for UI charts.
    """
    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }
    module_counter: Counter[str] = Counter()

    for finding in findings:
        sev = str(finding.severity).lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        module_counter[str(finding.module)] += 1

    raw_score = 0.0
    for sev, count in severity_counts.items():
        contribution = min(count * SEVERITY_WEIGHTS[sev], SEVERITY_CAPS[sev])
        raw_score += contribution

    score = int(round(min(100.0, max(0.0, raw_score))))

    if score >= 75:
        rating = "Critical"
    elif score >= 50:
        rating = "High"
    elif score >= 25:
        rating = "Medium"
    else:
        rating = "Low"

    # Top 5 highest-impact unique finding titles sorted by severity then CVSS
    ranked = sorted(
        findings,
        key=lambda f: (SEVERITY_RANK.get(str(f.severity).lower(), 0), f.cvss or 0.0),
        reverse=True,
    )
    top_risks: list[str] = []
    for item in ranked:
        if item.title not in top_risks and str(item.severity).lower() != "info":
            top_risks.append(item.title)
        if len(top_risks) >= 5:
            break

    return RiskSummary(
        score=score,
        rating=rating,
        total_findings=len(findings),
        severity_counts=severity_counts,
        module_counts=dict(module_counter),
        top_risks=top_risks,
    )
