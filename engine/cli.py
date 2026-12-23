"""Standalone CLI runner for AICUXORA 2027 firmware analysis engine.

Usage:
    python -m engine.cli tests/fixtures/mock_rootfs --module all
    python -m engine.cli samples/IoTGoat-x86.img --module all --json-out workspace/out.json --sbom-out workspace/sbom.json
"""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from engine import (
    backdoor,
    binary_analyzer,
    correlator,
    extractor,
    ml_triage,
    sbom,
    scoring,
    secrets,
    vuln_scanner,
    yara_scanner,
)
from engine.models import Finding


def main() -> int:
    parser = argparse.ArgumentParser(description="AICUXORA 2027 Firmware Analyser Standalone CLI")
    parser.add_argument("target", help="Path to firmware image or extracted rootfs directory")
    parser.add_argument(
        "--module",
        choices=[
            "all",
            "extractor",
            "vuln_scanner",
            "yara",
            "binary",
            "backdoor",
            "secrets",
            "ml_triage",
            "sbom",
        ],
        default="all",
        help="Module to execute (default: all)",
    )
    parser.add_argument("--work-dir", default=None, help="Directory for extraction artifacts")
    parser.add_argument("--json-out", default=None, help="Optional path to write full JSON output")
    parser.add_argument("--sbom-out", default=None, help="Optional path to write CycloneDX JSON SBOM")
    args = parser.parse_args()

    work_dir = args.work_dir or tempfile.mkdtemp(prefix="aicuxora_cli_")
    extraction = extractor.extract(args.target, work_dir)
    print(
        f"[M1] Extraction: status={extraction.status} format={extraction.firmware_format} "
        f"tool={extraction.extraction_tool} arch={extraction.arch} "
        f"files={extraction.file_count} rootfs={extraction.rootfs_path}"
    )

    findings: list[Finding] = list(extraction.findings)
    binary_reports = []
    components = []
    sbom_doc = None

    if args.module in ("all", "vuln_scanner", "sbom"):
        m2, components = vuln_scanner.scan_with_inventory(extraction)
        print(f"[M2] Vulnerability Scanner: {len(m2)} finding(s), {len(components)} component(s)")
        if args.module != "sbom":
            findings.extend(m2)
    if args.module in ("all", "yara"):
        m3 = yara_scanner.scan(extraction)
        print(f"[M3] YARA Scanner: {len(m3)} finding(s)")
        findings.extend(m3)
    if args.module in ("all", "binary", "ml_triage"):
        m4, binary_reports, _ = binary_analyzer.analyze_firmware_binaries(extraction)
        print(f"[M4] Binary Analyzer: {len(m4)} finding(s), {len(binary_reports)} ELF(s) analyzed")
        if args.module != "ml_triage":
            findings.extend(m4)
    if args.module in ("all", "backdoor"):
        m5 = backdoor.scan(extraction)
        print(f"[M5] Backdoor Auditor: {len(m5)} finding(s)")
        findings.extend(m5)
    if args.module in ("all", "secrets"):
        m6 = secrets.scan(extraction)
        print(f"[M6] Secret Scanner: {len(m6)} finding(s)")
        findings.extend(m6)
    if args.module in ("all", "ml_triage"):
        m7, ml_summary = ml_triage.triage_binaries(binary_reports)
        print(f"[M7] ML Triage: status={ml_summary.get('status')} findings={len(m7)}")
        findings.extend(m7)
    if args.module in ("all", "sbom"):
        sbom_doc = sbom.generate_cyclonedx_sbom(extraction, components, findings)
        print(f"[M8] SBOM Generator: {len(sbom_doc['components'])} component(s), {len(sbom_doc['vulnerabilities'])} vuln(s)")

    correlated, dedup_count = correlator.correlate_findings(findings)
    summary = scoring.calculate_risk(correlated, deduplicate=False)
    summary.deduplicated_count = dedup_count
    print(
        f"\n=== Risk Summary ===\n"
        f"Score: {summary.score}/100 ({summary.rating})\n"
        f"Severity counts: {summary.severity_counts}\n"
        f"Total findings: {summary.total_findings} (deduplicated: {dedup_count})\n"
    )
    for idx, finding in enumerate(correlated, start=1):
        cve_tag = f" [{finding.cve}]" if finding.cve else ""
        print(f"  {idx:02d}. [{str(finding.severity).upper():8s}] ({finding.module}) {finding.title}{cve_tag}")
        print(f"      File: {finding.file} | Evidence: {finding.evidence}")

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "extraction": extraction.model_dump(exclude={"file_list"}),
            "risk_summary": summary.model_dump(),
            "components": [c.model_dump() for c in components],
            "findings": [f.model_dump() for f in correlated],
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\n[+] JSON report written to {out_path}")

    if args.sbom_out and sbom_doc is not None:
        sbom_path = Path(args.sbom_out)
        sbom_path.parent.mkdir(parents=True, exist_ok=True)
        sbom_path.write_text(json.dumps(sbom_doc, indent=2), encoding="utf-8")
        print(f"[+] CycloneDX SBOM written to {sbom_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
