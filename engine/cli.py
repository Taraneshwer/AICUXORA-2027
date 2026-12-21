"""Standalone CLI runner for testing M1-M4 modules without the FastAPI server or UI.

Usage:
    python -m engine.cli tests/fixtures/mock_rootfs --module all
    python -m engine.cli samples/IoTGoat-x86.img --module backdoor --json-out workspace/out.json
"""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from engine import backdoor, extractor, scoring, secrets, vuln_scanner
from engine.models import Finding


def main() -> int:
    parser = argparse.ArgumentParser(description="Firmware Analyser Standalone CLI")
    parser.add_argument("target", help="Path to firmware image or extracted rootfs directory")
    parser.add_argument(
        "--module",
        choices=["all", "extractor", "vuln_scanner", "backdoor", "secrets"],
        default="all",
        help="Module to execute (default: all)",
    )
    parser.add_argument("--work-dir", default=None, help="Directory for extraction artifacts")
    parser.add_argument("--json-out", default=None, help="Optional path to write full JSON output")
    args = parser.parse_args()

    work_dir = args.work_dir or tempfile.mkdtemp(prefix="fw_cli_")
    extraction = extractor.extract(args.target, work_dir)
    print(
        f"[M1] Extraction: tool={extraction.extraction_tool} arch={extraction.arch} "
        f"files={extraction.file_count} rootfs={extraction.rootfs_path}"
    )

    findings: list[Finding] = list(extraction.findings)
    if args.module in ("all", "vuln_scanner"):
        m2 = vuln_scanner.scan(extraction)
        print(f"[M2] Vulnerability Scanner: {len(m2)} finding(s)")
        findings.extend(m2)
    if args.module in ("all", "backdoor"):
        m3 = backdoor.scan(extraction)
        print(f"[M3] Backdoor Detector: {len(m3)} finding(s)")
        findings.extend(m3)
    if args.module in ("all", "secrets"):
        m4 = secrets.scan(extraction)
        print(f"[M4] Secret Scanner: {len(m4)} finding(s)")
        findings.extend(m4)

    summary = scoring.calculate_risk(findings)
    print(
        f"\n=== Risk Summary ===\n"
        f"Score: {summary.score}/100 ({summary.rating})\n"
        f"Severity counts: {summary.severity_counts}\n"
        f"Total findings: {summary.total_findings}\n"
    )
    for idx, finding in enumerate(findings, start=1):
        cve_tag = f" [{finding.cve}]" if finding.cve else ""
        print(f"  {idx:02d}. [{finding.severity.upper():8s}] ({finding.module}) {finding.title}{cve_tag}")
        print(f"      File: {finding.file} | Evidence: {finding.evidence}")

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "extraction": extraction.model_dump(exclude={"file_list"}),
            "risk_summary": summary.model_dump(),
            "findings": [f.model_dump() for f in findings],
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\n[+] JSON report written to {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
