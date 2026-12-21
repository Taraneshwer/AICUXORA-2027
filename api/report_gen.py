"""M5 (assisted by M1): Standalone HTML-first report generator (+ JSON & optional PDF)."""

from __future__ import annotations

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
    summary = scan.get("risk_summary") or {
        "score": 0,
        "rating": "Low",
        "total_findings": len(scan.get("findings", [])),
        "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
        "module_counts": {},
        "top_risks": [],
    }
    return template.render(scan=scan, summary=summary, findings=scan.get("findings", []))


def render_pdf_report_optional(html_content: str) -> Optional[bytes]:
    """Optional stretch PDF rendering via WeasyPrint. Returns None if unavailable."""
    try:
        import weasyprint  # type: ignore

        return weasyprint.HTML(string=html_content).write_pdf()
    except Exception:
        return None
