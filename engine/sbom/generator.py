"""M8: CycloneDX 1.5-compatible Software Bill of Materials (SBOM) generator.

Builds a structured component inventory and vulnerability-to-component mapping
from actually fingerprinted firmware components. Never fabricates component
versions or licenses.
"""

from __future__ import annotations

import datetime
import uuid
from typing import Any, Optional

from engine.models import ComponentInfo, ExtractionResult, Finding


def generate_cyclonedx_sbom(
    extraction: ExtractionResult,
    components: list[ComponentInfo],
    findings: list[Finding],
    firmware_filename: Optional[str] = None,
    firmware_sha256: Optional[str] = None,
) -> dict[str, Any]:
    """Generate a CycloneDX 1.5 JSON SBOM document."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    fw_name = firmware_filename or extraction.firmware_path.replace("\\", "/").split("/")[-1]
    fw_hash = firmware_sha256 or extraction.sha256

    cdx_components: list[dict[str, Any]] = []
    comp_ref_by_name: dict[str, list[str]] = {}

    for idx, comp in enumerate(components, start=1):
        bom_ref = f"comp-{idx}-{comp.name}"
        comp_ref_by_name.setdefault(comp.name, []).append(bom_ref)

        cdx_type = comp.component_type if comp.component_type in (
            "application", "framework", "library", "container", "operating-system", "device", "firmware", "file"
        ) else "application"

        entry: dict[str, Any] = {
            "type": cdx_type,
            "bom-ref": bom_ref,
            "name": comp.name,
            "properties": [
                {"name": "aicuxora:architecture", "value": comp.architecture},
                {"name": "aicuxora:source_file", "value": comp.source_file},
                {"name": "aicuxora:detection_method", "value": comp.detection_method},
                {"name": "aicuxora:confidence", "value": f"{comp.confidence:.2f}"},
            ],
        }
        if comp.version:
            entry["version"] = comp.version
        if comp.cpe:
            entry["cpe"] = comp.cpe
        if comp.purl:
            entry["purl"] = comp.purl
        if comp.license:
            entry["licenses"] = [{"license": {"name": comp.license}}]
        if comp.package_release:
            entry["properties"].append({"name": "aicuxora:package_release", "value": comp.package_release})

        cdx_components.append(entry)

    # Map CVE findings to affected component bom-refs
    cdx_vulns: list[dict[str, Any]] = []
    seen_vuln_ids: set[str] = set()
    for finding in findings:
        if not finding.cve or finding.cve in seen_vuln_ids:
            continue
        seen_vuln_ids.add(finding.cve)
        comp_name = (finding.metadata or {}).get("component")
        affects = [{"ref": ref} for ref in comp_ref_by_name.get(comp_name, [])] if comp_name else []

        rating_entry: dict[str, Any] = {"severity": str(finding.severity).lower()}
        if finding.cvss is not None:
            rating_entry["score"] = finding.cvss
            rating_entry["method"] = "CVSSv3"

        vuln_obj: dict[str, Any] = {
            "id": finding.cve,
            "description": finding.title,
            "ratings": [rating_entry],
            "recommendation": finding.recommendation,
            "affects": affects,
        }
        if finding.needs_verification:
            vuln_obj["analysis"] = {
                "state": "in_triage",
                "detail": "Vendor backport or build context requires manual verification.",
            }
        cdx_vulns.append(vuln_obj)

    fw_component: dict[str, Any] = {
        "type": "firmware",
        "bom-ref": "firmware-root",
        "name": fw_name,
        "properties": [
            {"name": "aicuxora:architecture", "value": extraction.arch},
            {"name": "aicuxora:format", "value": extraction.firmware_format},
            {"name": "aicuxora:extraction_status", "value": str(extraction.status)},
        ],
    }
    if fw_hash:
        fw_component["hashes"] = [{"alg": "SHA-256", "content": fw_hash}]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": [
                {
                    "vendor": "AICUXORA 2027",
                    "name": "AICUXORA Firmware Security Analyser",
                    "version": "2.0.0",
                }
            ],
            "component": fw_component,
        },
        "components": cdx_components,
        "vulnerabilities": cdx_vulns,
    }
