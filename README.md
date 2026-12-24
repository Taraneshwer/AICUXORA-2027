# FirmScope — Intelligent IoT Firmware Security Assessment & Comparative Analysis Platform

**FirmScope** *(built on the AICUXORA 2027 offline static analysis engine)* is an offline-first IoT and embedded firmware security platform that identifies vulnerabilities, suspicious backdoor indicators, exposed credentials, insecure configurations, vulnerable software components, and cross-version security regressions.

Supported target categories: **CCTV cameras, DVR/NVR systems, routers, IP cameras, IoT devices, and embedded Linux systems.**

> **Security invariant:** FirmScope performs **static analysis only** and **never executes extracted firmware binaries** on the host machine. Suspicious indicators and upstream CVE version matches are explicitly labeled when manual verification is required.

---

## Core Modules

| Module | Path | Capabilities |
|---|---|---|
| **M1 — Firmware Extraction** | `engine/extractor.py` | Format & magic identification, embedded signature scanning, bootloader & kernel detection, entropy profiling, safe nested extraction (`unblob`, `binwalk`, `unsquashfs`, `sasquatch`, `jefferson`, `ubireader`, `tar`, `zip`, `cpio`, `gzip`, `bzip2`, `xz`), path traversal/symlink/archive-bomb/timeout/disk caps, `EXTRACTED`/`PARTIAL`/`FAILED` statuses |
| **M2 — Vulnerability Scanner & CVE DB** | `engine/vuln_scanner.py`, `engine/cve_updater.py`, `data/cve_db.json` | Multi-source fingerprinting (strings, shared libs, `opkg`/`dpkg`/`os-release` manifests), semantic version & OpenSSL suffix matching, vendor backport verification awareness, offline CVE DB validator + optional NVD v2.0 updater |
| **M3 — YARA Detection Engine** | `engine/yara_scanner.py`, `data/yara_rules/` | 10 categorized rule groups (backdoors, command execution, credentials, keys/certs, suspicious ELF, debug interfaces, webshells, network indicators, weak crypto, persistence), rule validation, fault isolation, group enable/disable |
| **M4 — ELF & Binary Analysis** | `engine/binary_analyzer/` | Multi-architecture ELF parsing (`ARM`, `ARM64`, `MIPS`, `MIPSEL`, `x86`, `x86_64`, `PowerPC`, `RISC-V`) via `pyelftools`/`lief`, NX/PIE/Canary/RELRO/RPATH/W+X checks, contextual function analysis, strings & dependency mapping, optional Radare2/Ghidra hooks |
| **M5 — Backdoor & Config Auditing** | `engine/backdoor.py`, `data/rules.yaml` | `/etc/passwd` & `/etc/shadow` auditing (UID 0, empty/default/weak hashes), service auditing (Telnet/FTP/TFTP/Dropbear/SSH/gdbserver), persistence (`/etc/init.d`, `/etc/rc*`, `inittab`, `cron*`), permission auditing (world-writable sensitive files, SUID/SGID), context-aware external IP checks |
| **M6 — Secret & Crypto Analysis** | `engine/secrets.py` | Structurally validated PEM private keys, PKCS#12/JKS/SSH host keys, X.509 expiry/key-size/signature checks, weak TLS/cipher config detection, cloud/API/JWT/SNMP/Wi-Fi credentials, context-aware entropy detection, strict secret redaction |
| **M7 — ML-Assisted Binary Triage** | `engine/ml_triage/` | 20-feature ELF extractor, `StandardScaler` + Random Forest / Isolation Forest / optional XGBoost training & evaluation, versioned model persistence, explainable predictions, clean degradation when no trained model is installed |
| **M8 — CycloneDX SBOM** | `engine/sbom/` | CycloneDX 1.5 JSON SBOM with component inventory, CPE/PURL metadata, licenses (only when explicitly found), and CVE-to-component mapping |
| **M9 — Correlation & Risk Scoring** | `engine/correlator.py`, `engine/scoring.py` | Cross-module deduplication/correlation, configurable severity/CVSS/confidence weighting, exploitability bonuses, 0–100 score, Release Decision (`READY TO RELEASE`, `RELEASE WITH FIXES`, `HOLD RELEASE`, `CANNOT DECIDE`), score explanation, prioritized remediation |
| **Comparative Vulnerability Analysis** | `engine/compare.py` | Compares two persisted firmware scans without re-extracting firmware; classifies findings as `RESOLVED`, `NEW`, `REMAINING`, or `UNCONFIRMED`; diffs components; blocks false `RESOLVED` on incomplete scans; generates comparison HTML/JSON reports |
| **M10–M12 — Orchestrator, API & Reports** | `api/`, `reports/templates/` | Fault-isolated pipeline, cancellation, SQLite repository (`BaseScanRepository`), FastAPI REST API, FirmScope HTML/JSON/SBOM/optional PDF and Comparison reports |
| **M13 — Validation & Benchmarking** | `engine/validation/`, `data/validation_manifest.json` | Ground-truth TP/FP/TN/FN, Precision, Recall, F1, extraction success rate, scan duration, and per-module stats |

---

## Installation Guide

### Option 1 — Docker Compose (Recommended for Full Linux Extraction Toolchain)

Works identically on Windows, macOS, and Linux with zero host dependency setup and runs the backend inside an unprivileged container (`aicuxora`, `cap_drop: ALL`, `no-new-privileges: true`):

```bash
docker compose up --build
```
- Backend API & Swagger Docs: `http://localhost:8000/docs`
- Frontend Dashboard (existing UI preserved): `http://localhost:5173`

### Option 2 — Windows (Native Python 3.11+)

Native Windows runs all Python-based analyzers (`pyelftools`, `lief`, `yara-python`, `cryptography`, `scikit-learn`, `tar`/`zip`/`cpio`/`gzip`/`bz2`/`xz` extraction, API, reports, validation, and tests). For SquashFS/JFFS2/UBIFS/raw router `.bin` unpacking, use **WSL2** or **Docker**.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -q
uvicorn api.main:app --reload --host 0.0.0.0 --port 8000
```

### Option 3 — WSL2 (Ubuntu) / Native Linux

```bash
bash scripts/setup_wsl.sh
source .venv/bin/activate
pytest -q
uvicorn api.main:app --reload --host 0.0.0.0 --port 8000
```

### Starting the FirmScope Frontend (React 18 + Vite + Tailwind CSS)

```bash
cd frontend
npm install
npm run dev
```

The FirmScope dashboard runs on `http://localhost:5173` and provides 7 connected views: **Overview**, **Firmware Scans**, **Scan History**, **Firmware Comparison**, **Components / SBOM**, **Reports**, and **System Health**.

---

## Required & Optional Dependencies

- **Python dependencies (`requirements.txt`):** `fastapi`, `uvicorn`, `python-multipart`, `pydantic`, `PyYAML`, `Jinja2`, `packaging`, `passlib`, `pyelftools`, `yara-python`, `cryptography`, `lief`, `scikit-learn`, `numpy`, `joblib`, `pytest`, `httpx`.
- **External Linux extraction utilities (for raw `.bin`/SquashFS/JFFS2/UBIFS/EXT images):** `binwalk`, `squashfs-tools` (`unsquashfs`), `mtd-utils`, `e2fsprogs` (`debugfs`), `p7zip-full`, `cpio`, `file`, `binutils` (`strings`), optionally `unblob`, `sasquatch`, `jefferson`, `ubi_reader`.
- **Optional Python/RE enhancers (never mandatory):** `weasyprint` (server-side PDF export; falls back cleanly to print-styled HTML), `xgboost`, `r2pipe` + `radare2`, `analyzeHeadless` (Ghidra).

---

## Offline Operation & Optional Intelligence Updates

All scanning operates 100% offline using:
- `data/cve_db.json` (offline CVE dataset)
- `data/yara_rules/*.yar` (10 categorized YARA rule groups)
- `data/rules.yaml` (service, backdoor, default password, and secret rules)
- `data/models/ml_triage/` (optional user-trained ML triage model; scans run normally without one)

To inspect or validate the local CVE DB offline:
```bash
python -c "import json; from engine.cve_updater import get_cve_db_info; print(json.dumps(get_cve_db_info(), indent=2))"
```

To optionally pull additional NVD v2.0 CVE records online (explicitly triggered; `NVD_API_KEY` optional):
```bash
python -c "from engine.cve_updater import update_from_nvd_optional; print(update_from_nvd_optional(['busybox', 'openssl']))"
```

---

## REST API Reference & Examples

Interactive OpenAPI documentation is served at `http://localhost:8000/docs`.

| Method & Path | Description |
|---|---|
| `GET /api/health` | Service health & installed toolchain matrix |
| `GET /api/system/info` | Runtime platform, limits, CVE DB info, YARA status, ML status |
| `POST /api/scans` | Upload firmware image (`multipart/form-data` field `file`) — returns `202 Accepted` |
| `GET /api/scans` | List recent scans |
| `GET /api/scans/{scan_id}` | Full scan detail (`?severity=critical&module=vuln_scanner` optional filters) |
| `GET /api/scans/{scan_id}/progress` | Live pipeline status, extraction status, and per-stage progress |
| `POST /api/scans/{scan_id}/cancel` | Cooperatively cancel an active/queued scan |
| `GET /api/scans/{scan_id}/metadata` | Firmware format, signatures, bootloader, kernel, components, ELF & ML summaries |
| `GET /api/scans/{scan_id}/modules` | Per-module execution status, duration (ms), finding counts, and errors |
| `GET /api/scans/{scan_id}/sbom` | Download CycloneDX 1.5 JSON SBOM |
| `GET /api/scans/{scan_id}/findings` | List findings for a scan |
| `GET /api/scans/{scan_id}/findings/{finding_id}` | Retrieve a single finding with full metadata |
| `GET /api/scans/{scan_id}/report?format=html\|json\|pdf\|sbom` | Download/view security report |
| `DELETE /api/scans/{scan_id}` | Delete scan record and workspace files |
| `POST /api/comparisons` | Compare two persisted scans (`original_scan_id`, `updated_scan_id`) and persist result |
| `GET /api/comparisons` | List saved firmware comparisons |
| `GET /api/comparisons/{comparison_id}` | Retrieve detailed comparison result (`RESOLVED`/`NEW`/`REMAINING`/`UNCONFIRMED`) |
| `GET /api/comparisons/{comparison_id}/report?format=html\|json\|pdf` | Export dedicated comparison report |
| `DELETE /api/comparisons/{comparison_id}` | Delete saved comparison |
| `GET /api/stats` | Aggregate detection statistics across all scans |
| `GET /api/validation/runs` | Stored ground-truth validation benchmark runs |

---

## Additional Documentation

- [System Architecture](ARCHITECTURE.md)
- [User Guide](docs/USER_GUIDE.md)
- [Testing Guide](docs/TESTING.md)
- [Demonstration Guide](docs/DEMO_GUIDE.md)
- [Known Limitations](docs/LIMITATIONS.md)
- [Real Firmware Benchmarking](docs/REAL_FIRMWARE_BENCHMARKING.md)

Optional API key protection: set `AICUXORA_API_KEY=your-secret` and pass `X-API-Key: your-secret` on requests.

### Example API Workflow (`curl`)

```bash
# 1. Check health & tools
curl -s http://localhost:8000/api/health

# 2. Upload firmware image
curl -s -X POST http://localhost:8000/api/scans -F "file=@samples/firmware.bin"
# -> 202 Accepted: {"id":"a1b2c3d4e5f6","filename":"firmware.bin","sha256":"...","status":"queued",...}

# 3. Poll progress & retrieve results
curl -s http://localhost:8000/api/scans/a1b2c3d4e5f6/progress
curl -s http://localhost:8000/api/scans/a1b2c3d4e5f6

# 4. Export CycloneDX SBOM and HTML/JSON reports
curl -s http://localhost:8000/api/scans/a1b2c3d4e5f6/sbom -o sbom.cdx.json
curl -s "http://localhost:8000/api/scans/a1b2c3d4e5f6/report?format=html" -o report.html
```

---

## Standalone CLI & Sample Firmware Testing

```bash
# Run full static analysis on the included synthetic vulnerable rootfs
python -m engine.cli tests/fixtures/mock_rootfs --module all

# Scan a real firmware image and export JSON + CycloneDX SBOM
python -m engine.cli samples/IoTGoat-x86.img --module all \
  --json-out workspace/iotgoat.json \
  --sbom-out workspace/iotgoat.cdx.json

# Run ground-truth validation benchmarks
python -m engine.validation.runner
```

---

## Running Tests

```bash
# Run full unit, contract, integration, security, and validation test suite
pytest -q
# Verbose output
pytest -v
```

---

## Troubleshooting

- **"Root filesystem could not be automatically extracted" on native Windows:** Standard `.zip`/`.tar`/`.cpio`/`.gz`/`.xz`/`.bz2` archives unpack natively on Windows. Raw flash/SquashFS/JFFS2/UBIFS firmware images require Linux tools — run via `docker compose up --build` or inside WSL2 Ubuntu.
- **High-entropy firmware marked `FAILED`:** Encrypted or obfuscated vendor firmware (entropy ≥ 7.5/8.0) cannot be statically unpacked without the vendor decryption key; AICUXORA 2027 intentionally marks these `FAILED` rather than producing a misleading clean score.
- **PDF report falls back to HTML:** Install optional `weasyprint` (plus system Pango/Cairo libs on Linux) for server-side PDF rendering, or use the built-in browser "Print / Save as PDF" button on the HTML report.
- **ML Triage reports `no_model_available`:** No fabricated model is bundled. Extract ELF features from a labelled corpus of benign and suspicious firmware binaries and train via `engine.ml_triage.train_and_select_model(...)` + `ModelManager.save_model(...)`.
