"""M12: Standalone HTML, JSON, SBOM, and optional PDF report generator."""

from __future__ import annotations

import json
from typing import Any, Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from api.config import TEMPLATES_DIR

_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def render_html_report(scan: dict[str, Any]) -> str:
    """Render a standalone, print-to-PDF-ready HTML security assessment report."""
    template = _jinja_env.get_template("report.html")
    findings = scan.get("findings", [])
    summary = scan.get("risk_summary") or {
        "score": 0,
        "rating": "Low",
        "total_findings": len(findings),
        "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "module_counts": {},
        "module_contributions": {},
        "top_risks": [],
        "explanation": [],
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
    return template.render(
        scan=scan,
        summary=summary,
        findings=findings,
        grouped_findings=grouped_findings,
        components=scan.get("components") or [],
        binary_analysis=scan.get("binary_analysis") or {},
        ml_triage=scan.get("ml_triage") or {},
        module_executions=scan.get("module_executions") or [],
    )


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
