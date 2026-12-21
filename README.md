# Firmware Analyser

Lightweight, offline-first IoT and embedded firmware security analyser inspired by **EMBA** and **FACT**. Upload a firmware image (`.bin`, `.img`, `.squashfs`, `.tar`, etc.) or scan an extracted root filesystem to uncover outdated CVEs, backdoors, weak credentials, insecure services, embedded private keys/secrets, and an overall device risk score.

## Architecture Overview

See [ARCHITECTURE.md](ARCHITECTURE.md) for system diagrams, module contracts, and team ownership, and [CLAUDE.md](CLAUDE.md) for development rules.

- **M1 (`engine/extractor.py`)** — Unpacks firmware via `unblob` → `binwalk` fallback, locates rootfs, detects CPU architecture, computes Shannon entropy.
- **M2 (`engine/vuln_scanner.py`)** — Fingerprints embedded component versions, matches offline `data/cve_db.json` (pre-seeded for OWASP IoTGoat & DVRF), checks ELF hardening (`lief` / `checksec`).
- **M3 (`engine/backdoor.py`)** — Audits `/etc/passwd` & `/etc/shadow`, scans init/startup configs via `data/rules.yaml`, flags suspicious backdoor strings & hardcoded IPs.
- **M4 (`engine/secrets.py`, `engine/scoring.py`)** — Finds private keys, certificates, API tokens, and high-entropy secrets; aggregates all findings into a `0–100` risk score.
- **M5 (`api/`, `reports/`)** — FastAPI REST service, parallel background orchestrator, SQLite store, and print-ready HTML/JSON report generator.
- **M6 (`frontend/`)** — React + Vite + Tailwind CSS dashboard (drag-and-drop upload, live scan progress, SVG risk gauge, filterable findings table, report viewer/export).

---

## Quick Start

> **Tip for Windows users:** Firmware unpacking (`unblob`, `binwalk`) works best in **WSL2 (Ubuntu)** or **Docker**. We also recommend cloning into a directory without spaces (e.g. `aicuxora-2027`).

### Option A — Local Development (Python + Node)

1. **Install Python dependencies:**
   ```bash
   python -m venv .venv
   # Linux/WSL:
   source .venv/bin/activate
   # Windows PowerShell:
   # .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **(Linux / WSL2 only) Install firmware analysis tools:**
   ```bash
   bash scripts/setup_wsl.sh
   ```

3. **Run the verification test suite (runs in < 2s using `mock_rootfs`):**
   ```bash
   pytest -v
   ```

4. **Start the backend API:**
   ```bash
   uvicorn api.main:app --reload --host 0.0.0.0 --port 8000
   ```
   API docs available at `http://localhost:8000/docs`.

5. **Start the frontend dashboard:**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   Open `http://localhost:5173`.

### Option B — Docker Compose (Zero-Setup Linux Toolchain)

```bash
docker compose up --build
```
- Backend API: `http://localhost:8000`
- Frontend Dashboard: `http://localhost:5173`

---

## Standalone Engine CLI

Every module can be tested independently without starting the API or UI:

```bash
# Test full pipeline on the included synthetic rootfs
python -m engine.cli tests/fixtures/mock_rootfs --module all

# Test a single module (extractor | vuln_scanner | backdoor | secrets)
python -m engine.cli tests/fixtures/mock_rootfs --module backdoor

# Scan a real firmware image and export JSON
python -m engine.cli samples/IoTGoat-x86.img --module all --json-out workspace/iotgoat.json
```

## Recommended Test Firmware (`samples/` — git-ignored)

1. **OWASP IoTGoat** — Intentionally vulnerable OpenWrt-based firmware (hardcoded creds, backdoor, old components).
2. **DVRF (Damn Vulnerable Router Firmware)** — Classic MIPS embedded target.
3. **Clean OpenWrt image** — Control image to demonstrate low false-positive rates.
