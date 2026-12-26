"""OWASP IoT Top 10 (2018) labels: derived on display, identical in Python and JavaScript."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from api.report_gen import render_comparison_html_report, render_html_report
from engine.compare import compare_scans
from engine.standards import owasp_iot

ROOT = Path(__file__).resolve().parents[1]
SCANS = sorted((ROOT / "frontend/public/demo/scans").glob("*/scan.json"))

# No category fits these honestly, so they carry no label.
UNMAPPED = {
    ("backdoor_detector", "hardcoded_ip"),
    ("binary_analyzer", "debug_symbols_present"),
    ("binary_analyzer", "missing_binary_hardening"),
    ("binary_analyzer", "network_command_exec_surface"),
    ("binary_analyzer", "shell_command_format_string"),
    ("binary_analyzer", "unhardened_unsafe_string_ops"),
    ("binary_analyzer", "unsafe_api_usage"),
    ("binary_analyzer", "weak_crypto_import"),
    ("extractor", "encrypted_or_packed_firmware"),
    ("yara_scanner", "yara_suspicious_command_execution"),
}


def _scan(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _reference_findings():
    return [f for path in SCANS for f in _scan(path)["findings"]]


def test_data_files_are_identical():
    original = ROOT / "data/owasp_iot.json"
    assert original.read_bytes() == (ROOT / "frontend/src/utils/owasp_iot.json").read_bytes()
    data = json.loads(original.read_text(encoding="utf-8"))
    assert list(data["categories"]) == [f"I{i}" for i in range(1, 11)]
    assert all(rule["category"] in data["categories"] for rule in data["rules"])


def test_every_reference_finding_type_is_mapped_or_listed_as_unmapped():
    findings = _reference_findings()
    assert findings
    for f in findings:
        key = (f["module"], f["type"])
        assert (owasp_iot(f) is None) == (key in UNMAPPED), (key, f["title"])


def test_findings_without_type_do_not_crash():
    assert owasp_iot({}) is None
    assert owasp_iot({"module": "secret_scanner", "title": None, "metadata": None}) is None


def test_python_and_javascript_agree():
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    findings = _reference_findings() + [
        {},
        {"module": "backdoor_detector", "type": "debug_service", "title": "Unauthenticated root console shell"},
        {"module": "backdoor_detector", "type": "insecure_service", "title": "SSH configuration permits empty passwords"},
        {"module": "yara_scanner", "type": "yara_debug_interfaces", "metadata": {"rule_id": "YARA-DBG-002"}},
    ]
    script = (
        f"import {{ owaspIot }} from {json.dumps((ROOT / 'frontend/src/utils/owasp.js').as_uri())};"
        "let s = ''; process.stdin.setEncoding('utf8');"
        "process.stdin.on('data', (c) => (s += c));"
        "process.stdin.on('end', () => console.log(JSON.stringify(JSON.parse(s).map(owaspIot))));"
    )
    done = subprocess.run(
        [node, "--input-type=module", "-e", script],
        input=json.dumps(findings), capture_output=True, text=True, encoding="utf-8", check=True,
    )
    assert json.loads(done.stdout) == [owasp_iot(f) for f in findings]


def test_reports_show_the_label_and_stay_escaped():
    finding = {
        "module": "secret_scanner", "type": "private_key", "severity": "critical",
        "title": "<script>alert(1)</script>", "file": "/etc/key", "evidence": "x",
        "recommendation": "y", "cve": None, "cvss": None,
    }
    scan = {"id": "a", "filename": "fw.bin", "status": "completed", "findings": [finding]}
    label = "OWASP IoT I1: Weak, Guessable, or Hardcoded Passwords"
    comparison = compare_scans({**scan, "id": "b", "findings": []}, scan)
    for html in (render_html_report(scan), render_comparison_html_report(comparison)):
        assert label in html
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;" in html
