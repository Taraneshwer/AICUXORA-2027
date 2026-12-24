# FirmScope User Guide

**FirmScope** is an offline-first IoT and embedded firmware security assessment and comparative vulnerability analysis platform.

## 1. Starting FirmScope

### Docker Compose (Recommended — full Linux firmware extraction toolchain)
```bash
docker compose up --build
```
- **FirmScope Dashboard:** `http://localhost:5173`
- **REST API & Swagger Docs:** `http://localhost:8000/docs`

In Docker, uploads and the scan database are kept in the named volume `workspace` (database at `/app/workspace/scans.db` in the backend container). `docker compose down` keeps them. **`docker compose down -v` deletes all saved scans.** To back up:

```bash
docker compose stop backend
docker compose cp backend:/app/workspace ./firmscope-backup
docker compose start backend
```

To restore:

```bash
docker compose run --rm --no-deps -v "${PWD}/firmscope-backup:/backup:ro" backend cp -r /backup/. /app/workspace/
```

### Local Development (Python Backend + React Frontend)
```bash
# Terminal 1: Backend
uvicorn api.main:app --host 127.0.0.1 --port 8000

# Terminal 2: Frontend
cd frontend && npm install && npm run dev
```

## 2. Dashboard Sections

1. **Overview:** the latest release decision and score, a **Fix first** list, and the table of scanned firmware. **Scan firmware** and **Compare versions** buttons are at the top.

   ![Overview page](images/overview.png)

2. **Scans:** drop a firmware image (up to 200 MB by default; upload `.img.gz` for large disk images such as IoTGoat x86) and follow the progress. The result shows the release decision, score, severity counts, architecture, format, file count, duration and SHA-256, then **Fix first** and the tabs **Findings**, **Score**, **Firmware**, **Scan steps** and **Components**.

   ![Scan result page](images/scan.png)

3. **History:** search saved scans, filter by status or release decision, start a comparison or delete a scan.
4. **Compare:** choose an original and an updated scan. FirmScope reuses the saved results and lists **New**, **Unconfirmed**, **Remaining** and **Resolved** findings, component version changes and the score change. A missing CVE is Unconfirmed when the component is still present but its version cannot be read. A renamed program can still be missed.

   ![Comparison page](images/comparison.png)

5. **Components:** component names, versions, matched CVEs, detection method, confidence and CPE or package URL, with **Download SBOM** (CycloneDX 1.5). No match only means the local CVE database has no entry for that version.

   ![Components page](images/components.png)

6. **Reports:** HTML, PDF, JSON and SBOM downloads, and comparison reports. In the Docker image the PDF option opens printable HTML; use the browser's print function to save a PDF.

   ![Reports page](images/reports.png)

7. **System:** CVE database, YARA rule groups, ML triage status (inactive: no trained model), limits, runtime and installed tools.

   ![System page](images/system.png)

## 3. Release Decision Criteria

| Decision | Condition |
|---|---|
| **CANNOT DECIDE** | Scan failed, was cancelled, is inconclusive, or is partial/incomplete |
| **HOLD RELEASE** | Any `Critical` finding (takes precedence) OR risk score `>= 75` |
| **RELEASE WITH FIXES** | Any `High` or `Medium` finding OR risk score between `25` and `74` |
| **READY TO RELEASE** | Complete scan with 0 findings above `Low` and risk score `< 25` |
