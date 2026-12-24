# FirmScope User Guide

**FirmScope** is an offline-first IoT and embedded firmware security assessment and comparative vulnerability analysis platform.

## 1. Starting FirmScope

### Docker Compose (Recommended — full Linux firmware extraction toolchain)
```bash
docker compose up --build
```
- **FirmScope Dashboard:** `http://localhost:5173`
- **REST API & Swagger Docs:** `http://localhost:8000/docs`

### Local Development (Python Backend + React Frontend)
```bash
# Terminal 1: Backend
uvicorn api.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Frontend
cd frontend && npm install && npm run dev
```

## 2. Dashboard Sections

1. **Overview:** Displays real backend statistics (total scans, completed/failed counts, average risk score, Critical/High finding totals, identified component count), recent scan activity, latest security assessments, and available host/container tools.
2. **Firmware Scans:** Drag-and-drop or select a firmware image (up to `200 MB` by default; upload `.img.gz` for large uncompressed disk images such as IoTGoat x86). Monitor live pipeline progress (polled every 1.5s), cancel active scans if needed, and review the full assessment (Risk Score, Release Decision, Firmware Metadata, SHA-256, Severity Distribution, Prioritized Remediation, and expandable Findings Table).
3. **Scan History:** Search and filter all persisted SQLite scans, open scan details, open HTML reports, start a comparison from any scan, or delete old scans.
4. **Firmware Comparison:** Select an **Original Firmware (Baseline)** scan and an **Updated Firmware (Candidate)** scan and click **Compare**. FirmScope reuses saved scan results (without re-extracting firmware) and classifies findings into **NEW**, **UNCONFIRMED**, **REMAINING**, and **RESOLVED**, shows component version changes, risk delta, and generates a printable comparison report.
5. **Components / SBOM:** Inspect fingerprinted software components (name, version, architecture, package type, detection method, confidence, CPE, PURL, linked CVEs) and download a **CycloneDX 1.5** `.cdx.json` SBOM.
6. **Reports:** Export any firmware scan as HTML, JSON, PDF (falls back cleanly to print-ready HTML if WeasyPrint is unavailable), or CycloneDX SBOM, plus export saved Comparison reports.
7. **System Health:** Verify API connectivity, Python/OS runtime, installed extraction tools, CVE database version, YARA rule group status, ML triage status, and resource/security limits.

## 3. Release Decision Criteria

| Decision | Condition |
|---|---|
| **CANNOT DECIDE** | Scan failed, was cancelled, is inconclusive, or is partial/incomplete |
| **HOLD RELEASE** | Any `Critical` finding (takes precedence) OR risk score `>= 75` |
| **RELEASE WITH FIXES** | Any `High` or `Medium` finding OR risk score between `25` and `74` |
| **READY TO RELEASE** | Complete scan with 0 findings above `Low` and risk score `< 25` |
