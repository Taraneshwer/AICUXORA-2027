"""M2: Offline-first CVE database management, validation, and optional NVD updater.

Scanning NEVER requires internet access or an API key. Online NVD v2.0 updates are
strictly optional and triggered explicitly by an administrator or CLI command.
"""

from __future__ import annotations

import datetime
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional

DEFAULT_CVE_DB = Path(__file__).resolve().parent.parent / "data" / "cve_db.json"
NVD_API_V2_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def load_cve_db(cve_db_path: Optional[str | Path] = None) -> dict[str, Any]:
    """Load local offline CVE database JSON safely."""
    path = Path(cve_db_path) if cve_db_path else DEFAULT_CVE_DB
    if not path.is_file():
        return {"metadata": {"version": "0.0.0", "update_status": "missing"}, "components": {}}
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("CVE database root must be a JSON object")
    return data


def validate_cve_db(db_data: dict[str, Any]) -> dict[str, Any]:
    """Validate structure and entries of a local CVE database."""
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(db_data, dict):
        return {"valid": False, "errors": ["Root must be a dict"], "warnings": [], "component_count": 0, "cve_count": 0}

    meta = db_data.get("metadata")
    if not isinstance(meta, dict):
        warnings.append("Missing 'metadata' object in CVE database")
    components = db_data.get("components")
    if not isinstance(components, dict):
        errors.append("Missing or invalid 'components' mapping in CVE database")
        return {"valid": False, "errors": errors, "warnings": warnings, "component_count": 0, "cve_count": 0}

    cve_count = 0
    for comp_name, entries in components.items():
        if not isinstance(entries, list):
            errors.append(f"Component '{comp_name}' entries must be a list")
            continue
        for idx, entry in enumerate(entries):
            if not isinstance(entry, dict):
                errors.append(f"{comp_name}[{idx}] must be an object")
                continue
            cve_id = entry.get("cve")
            if not cve_id or not isinstance(cve_id, str) or not cve_id.startswith("CVE-"):
                errors.append(f"{comp_name}[{idx}] has invalid CVE ID: {cve_id!r}")
            sev = str(entry.get("severity", "")).lower()
            if sev not in VALID_SEVERITIES:
                errors.append(f"{comp_name}[{idx}] ({cve_id}) has invalid severity: {sev!r}")
            cvss = entry.get("cvss")
            if cvss is not None and (not isinstance(cvss, (int, float)) or not (0.0 <= float(cvss) <= 10.0)):
                errors.append(f"{comp_name}[{idx}] ({cve_id}) has invalid CVSS: {cvss!r}")
            if not entry.get("title"):
                errors.append(f"{comp_name}[{idx}] ({cve_id}) missing title")
            if not entry.get("max_affected") and not entry.get("min_affected"):
                warnings.append(f"{comp_name}[{idx}] ({cve_id}) has no version range bounds")
            cve_count += 1

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "component_count": len(components),
        "cve_count": cve_count,
    }


def get_cve_db_info(cve_db_path: Optional[str | Path] = None) -> dict[str, Any]:
    """Return metadata, version, timestamp, and validation summary for the local CVE DB."""
    path = Path(cve_db_path) if cve_db_path else DEFAULT_CVE_DB
    if not path.is_file():
        return {
            "path": str(path),
            "exists": False,
            "valid": False,
            "version": "none",
            "last_updated": None,
            "update_status": "missing",
            "component_count": 0,
            "cve_count": 0,
        }
    try:
        data = load_cve_db(path)
        validation = validate_cve_db(data)
        meta = data.get("metadata", {})
        return {
            "path": str(path),
            "exists": True,
            "valid": validation["valid"],
            "version": meta.get("version", "unknown"),
            "schema_version": meta.get("schema_version", 1),
            "last_updated": meta.get("last_updated"),
            "source": meta.get("source", "local"),
            "update_status": meta.get("update_status", "offline_ready"),
            "component_count": validation["component_count"],
            "cve_count": validation["cve_count"],
            "errors": validation["errors"],
            "warnings": validation["warnings"],
        }
    except Exception as exc:
        return {
            "path": str(path),
            "exists": True,
            "valid": False,
            "version": "error",
            "update_status": f"corrupt: {exc}",
            "component_count": 0,
            "cve_count": 0,
        }


def save_cve_db_atomic(db_data: dict[str, Any], target_path: Optional[str | Path] = None) -> None:
    """Validate and atomically write a CVE database JSON file."""
    validation = validate_cve_db(db_data)
    if not validation["valid"]:
        raise ValueError(f"Refusing to save invalid CVE DB: {validation['errors'][:3]}")

    path = Path(target_path) if target_path else DEFAULT_CVE_DB
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="cve_db_", suffix=".json", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(db_data, handle, indent=2)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def update_from_nvd_optional(
    components: list[str],
    cve_db_path: Optional[str | Path] = None,
    api_key: Optional[str] = None,
    results_per_component: int = 10,
    timeout: int = 20,
) -> dict[str, Any]:
    """Optional online NVD API v2.0 updater (strictly explicit; never called during scans).

    Fetches recent CVE records matching component keywords and merges entries that
    contain explicit CPE version bounds into the local database.
    """
    import urllib.parse
    import urllib.request

    path = Path(cve_db_path) if cve_db_path else DEFAULT_CVE_DB
    db_data = load_cve_db(path)
    db_components = db_data.setdefault("components", {})
    key = api_key or os.getenv("NVD_API_KEY")

    added = 0
    errors: list[str] = []

    for comp in components:
        comp_key = comp.lower().strip()
        existing_cves = {e.get("cve") for e in db_components.get(comp_key, [])}
        params = urllib.parse.urlencode(
            {"keywordSearch": comp_key, "resultsPerPage": str(results_per_component)}
        )
        req = urllib.request.Request(f"{NVD_API_V2_URL}?{params}")
        req.add_header("User-Agent", "AICUXORA-2027-Firmware-Analyser/2.0")
        if key:
            req.add_header("apiKey", key)

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            errors.append(f"{comp_key}: {exc}")
            continue

        for item in payload.get("vulnerabilities", []):
            cve_obj = item.get("cve", {})
            cve_id = cve_obj.get("id")
            if not cve_id or cve_id in existing_cves:
                continue

            # Extract CVSS v3.1 / v3.0 score
            metrics = cve_obj.get("metrics", {})
            cvss_score = None
            severity = "medium"
            for metric_key in ("cvssMetricV31", "cvssMetricV30"):
                m_list = metrics.get(metric_key)
                if m_list:
                    cvss_data = m_list[0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    sev_raw = str(cvss_data.get("baseSeverity", "MEDIUM")).lower()
                    if sev_raw in VALID_SEVERITIES:
                        severity = sev_raw
                    break

            # Extract English description
            desc = ""
            for d in cve_obj.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break

            # Extract CPE version range if present
            min_aff: Optional[str] = None
            max_aff: Optional[str] = None
            cpe_uri: Optional[str] = None
            for cfg in cve_obj.get("configurations", []):
                for node in cfg.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        criteria = match.get("criteria", "")
                        if match.get("vulnerable") and comp_key in criteria.lower():
                            cpe_uri = criteria
                            min_aff = match.get("versionStartIncluding") or min_aff
                            max_aff = match.get("versionEndIncluding") or match.get("versionEndExcluding") or max_aff
                            break

            if not max_aff:
                continue

            entry = {
                "cve": cve_id,
                "cpe": cpe_uri,
                "min_affected": min_aff,
                "max_affected": max_aff,
                "severity": severity,
                "cvss": cvss_score,
                "title": (desc[:160].strip() or f"{comp_key} vulnerability {cve_id}"),
                "recommendation": f"Review {cve_id} advisory and upgrade {comp_key} to a patched release.",
            }
            db_components.setdefault(comp_key, []).append(entry)
            existing_cves.add(cve_id)
            added += 1

    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta = db_data.setdefault("metadata", {})
    meta["last_updated"] = now
    meta["update_status"] = "updated_partial" if errors else "updated_nvd"

    if added > 0 or not errors:
        save_cve_db_atomic(db_data, path)

    return {
        "added": added,
        "errors": errors,
        "last_updated": now,
        "status": meta["update_status"],
    }
