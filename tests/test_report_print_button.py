"""The website's security policy must allow the reports' Print button, and no other inline script."""

import base64
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_print_button_is_the_only_inline_script_the_website_allows():
    headers = json.loads((ROOT / "frontend/vercel.json").read_text(encoding="utf-8"))["headers"][0]["headers"]
    policy = next(h["value"] for h in headers if h["key"] == "Content-Security-Policy")
    script_src = re.search(r"script-src ([^;]+)", policy).group(1).split()

    handlers = set()
    for name in ("report.html", "comparison_report.html"):
        html = (ROOT / "reports/templates" / name).read_text(encoding="utf-8")
        found = re.findall(r'\son[a-z]+="([^"]*)"', html)
        assert found, f"{name} has no print button"
        handlers.update(found)

    hashes = {f"'sha256-{base64.b64encode(hashlib.sha256(h.encode()).digest()).decode()}'" for h in handlers}
    assert set(script_src) == {"'self'", "'unsafe-hashes'"} | hashes
