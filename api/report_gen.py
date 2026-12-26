"""M12: Standalone HTML, JSON, SBOM, and optional PDF report generator."""

from __future__ import annotations

import json
from typing import Any, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from api.config import TEMPLATES_DIR
from engine.compare import compute_release_decision
from engine.standards import owasp_iot

_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def render_html_report(scan: dict[str, Any]) -> str:
    """Render a standalone, print-to-PDF-ready HTML security assessment report."""
    template = _jinja_env.get_template("report.html")
    findings = scan.get("findings", [])
    status = str(scan.get("status") or "completed").lower()
    raw_summary = scan.get("risk_summary")
    if raw_summary is not None:
        summary = dict(raw_summary)
        summary.setdefault(
            "assessment_status",
            "failed" if status == "failed" else "inconclusive" if status == "inconclusive" else "partial" if status == "partial" else "complete",
        )
    else:
        # NEVER fabricate 0 / Low Risk when a scan failed, was cancelled, or is inconclusive
        if status == "failed":
            rating = "Failed"
            assess = "failed"
            note = scan.get("error_message") or "Scan failed; risk assessment unavailable."
        else:
            rating = "Inconclusive"
            assess = "inconclusive"
            note = scan.get("error_message") or "Scan did not complete full analysis; risk assessment unavailable."
        summary = {
            "score": None,
            "rating": rating,
            "assessment_status": assess,
            "assessment_note": note,
            "total_findings": len(findings),
            "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "module_counts": {},
            "module_contributions": {},
            "top_risks": [],
            "explanation": [note],
            "prioritized_remediation": [],
            "deduplicated_count": 0,
        }
    grouped_findings = {
        "cve": [f for f in findings if f.get("module") == "vuln_scanner" and f.get("cve")],
        "backdoor": [f for f in findings if f.get("module") == "backdoor_detector"],
        "secret": [f for f in findings if f.get("module") == "secret_scanner"],
        "yara": [f for f in findings if f.get("module") == "yara_scanner"],
        "binary": [f for f in findings if f.get("module") == "binary_analyzer" or (f.get("module") == "vuln_scanner" and not f.get("cve"))],
        "ml": [f for f in findings if f.get("module") == "ml_triage"],
        "extractor": [f for f in findings if f.get("module") == "extractor"],
    }
    release_decision = compute_release_decision(scan)
    owasp_counts: dict[tuple[str, str], int] = {}
    for finding in findings:
        label = owasp_iot(finding)
        if label:
            key = (label["id"], label["name"])
            owasp_counts[key] = owasp_counts.get(key, 0) + 1
    return template.render(
        scan=scan,
        summary=summary,
        release_decision=release_decision,
        findings=findings,
        owasp_iot=owasp_iot,
        owasp_summary=sorted(owasp_counts.items(), key=lambda item: int(item[0][0][1:])),
        grouped_findings=grouped_findings,
        components=scan.get("components") or [],
        binary_analysis=scan.get("binary_analysis") or {},
        ml_triage=scan.get("ml_triage") or {},
        module_executions=scan.get("module_executions") or [],
    )


def render_comparison_html_report(comparison: dict[str, Any]) -> str:
    """Render a standalone, print-to-PDF-ready HTML firmware comparison report."""
    template = _jinja_env.get_template("comparison_report.html")
    return template.render(comp=comparison, owasp_iot=owasp_iot)


def render_json_report(scan: dict[str, Any]) -> str:
    """Serialize full structured scan report as formatted JSON."""
    return json.dumps(scan, indent=2)


def render_pdf_report_optional(html_content: str) -> Optional[bytes]:
    """Optional PDF rendering via WeasyPrint. Returns None if unavailable."""
    try:
        import weasyprint  # type: ignore

        return weasyprint.HTML(string=html_content).write_pdf()
    except Exception:
        return None
