"""Standards labels derived from findings when they are shown, never stored with a scan."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

_DATA_PATH = Path(__file__).resolve().parents[1] / "data" / "owasp_iot.json"


@lru_cache(maxsize=1)
def _load() -> dict[str, Any]:
    with open(_DATA_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)


def owasp_iot(finding: dict) -> dict | None:
    """Return the OWASP IoT Top 10 (2018) category of a finding, or None if none fits.

    The first rule matching module and type wins. A rule's optional pattern is searched,
    ignoring case, in the title and YARA rule id.
    """
    data = _load()
    module, ftype = finding.get("module"), finding.get("type")
    metadata = finding.get("metadata")
    rule_id = metadata.get("rule_id") if isinstance(metadata, dict) else None
    text = " ".join(v for v in (finding.get("title"), rule_id) if isinstance(v, str))
    for rule in data["rules"]:
        if rule["module"] != module or rule["type"] != ftype:
            continue
        if "pattern" in rule and not re.search(rule["pattern"], text, re.IGNORECASE):
            continue
        return {"id": rule["category"], "name": data["categories"][rule["category"]]}
    return None
