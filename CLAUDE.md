# CLAUDE.md — Firmware Analyser Team & AI Coding Contract

This file aligns every teammate (M1–M6) and AI coding assistant working on this repository. Read this before editing any module.

## 1. Project Summary
Lightweight, offline-first IoT/embedded firmware security analyser built in Python (FastAPI + modular analysis engine) and React + Vite + Tailwind (plain JSX). Target demo firmware: **OWASP IoTGoat**, **DVRF**, and a clean **OpenWrt** image as control.

## 2. Hard Rules (Do Not Break)
1. **Never break the `Finding` schema** in `engine/models.py`. Every analyzer MUST return `list[Finding]`.
2. **Never break the fixed module function signatures**:
   - `engine.extractor.extract(firmware_path: str, output_dir: str, timeout: int = 120) -> ExtractionResult`
   - `engine.vuln_scanner.scan(extraction: ExtractionResult, cve_db_path: str | None = None) -> list[Finding]`
   - `engine.backdoor.scan(extraction: ExtractionResult, rules_path: str | None = None) -> list[Finding]`
   - `engine.secrets.scan(extraction: ExtractionResult, rules_path: str | None = None) -> list[Finding]`
   - `engine.scoring.calculate_risk(findings: list[Finding]) -> RiskSummary`
3. **Offline-first:** Do not make runtime HTTP requests to NVD/OSV or external APIs during scans. All CVE data lives in `data/cve_db.json` and all detection rules live in `data/rules.yaml`.
4. **Path safety:** Always use `engine.utils.iter_rootfs_files()` or resolve paths inside `extraction.rootfs_path` without following symlinks outside the rootfs. Quote all shell paths (`"$VAR"`).
5. **Graceful degradation:** If an optional Linux binary (`unblob`, `binwalk`, `file`, `strings`, `r2`, `checksec`) is missing, fall back cleanly instead of crashing.
6. **Redact secrets in `evidence`:** Truncate evidence to ≤ 300 chars and mask sensitive key/token interiors.
7. **Always run tests before committing:**
   ```bash
   pytest -q
   ```

## 3. Canonical `Finding` Contract
```json
{
  "module": "backdoor_detector",
  "type": "hardcoded_credential",
  "severity": "critical",
  "title": "Root account with weak password hash",
  "file": "/etc/shadow",
  "evidence": "root:$1$abc... (truncated)",
  "cve": null,
  "cvss": 9.8,
  "recommendation": "Remove default root password; force change on first boot"
}
```
- Allowed `module`: `"extractor" | "vuln_scanner" | "backdoor_detector" | "secret_scanner"`
- Allowed `severity`: `"critical" | "high" | "medium" | "low" | "info"`
- `file`: normalized rootfs path starting with `/` (e.g. `/etc/shadow`) or firmware basename.

## 4. Team Ownership Map
| Member | Files Owned |
|---|---|
| **M1** | `engine/extractor.py`, `Dockerfile`, `scripts/setup_wsl.sh`, `samples/`, assists M5 on `reports/templates/report.html` |
| **M2** | `engine/vuln_scanner.py`, `data/cve_db.json` |
| **M3** | `engine/backdoor.py`, `data/rules.yaml` (accounts/services/backdoor sections) |
| **M4** | `engine/secrets.py`, `engine/scoring.py`, `data/rules.yaml` (secrets section) |
| **M5** | `api/` (`main.py`, `config.py`, `database.py`, `orchestrator.py`, `report_gen.py`), `reports/templates/report.html`, `README.md` |
| **M6** | `frontend/` (React + Vite + Tailwind JSX — no TypeScript required) |
| **All-Hands (Day 4)** | `docs/`, PPT, demo video, end-to-end QA |

## 5. Useful Commands
```bash
# Run contract & pipeline tests (works on Windows & Linux in < 2s)
pytest -v

# Run standalone engine CLI on the synthetic mock_rootfs (no firmware download needed)
python -m engine.cli tests/fixtures/mock_rootfs --module all

# Run standalone engine CLI on a real firmware image (inside WSL2 / Linux / Docker)
python -m engine.cli samples/IoTGoat-x86.img --module all --json-out workspace/result.json

# Run FastAPI backend
uvicorn api.main:app --reload --port 8000

# Run React + Vite frontend
cd frontend && npm install && npm run dev
```

## 6. Environment Notes
- Analysis tools (`unblob`, `binwalk`, `file`, `strings`, `radare2`) must run on **Linux (WSL2 Ubuntu or Docker)**.
- Primary report format is **print-ready HTML** (`GET /api/scans/{id}/report?format=html`) with browser "Print to PDF" support. WeasyPrint PDF is optional.
- Recommend cloning the repo into a space-free folder name (e.g. `aicuxora-2027`) to avoid quoting issues in WSL/shell scripts.
