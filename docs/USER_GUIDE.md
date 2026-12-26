# FirmScope User Guide

**FirmScope** is an offline-first IoT and embedded firmware security assessment and comparative vulnerability analysis platform.

## 1. Starting FirmScope

### Docker Compose (Recommended — full Linux firmware extraction toolchain)
```bash
docker compose up --build
```
- **FirmScope Dashboard:** `http://localhost:5173`
- **REST API & Swagger Docs:** `http://localhost:8000/docs`

Docker publishes ports 8000 and 5173 on `127.0.0.1` only, so the dashboard and API open only on the computer that runs them. By default the API accepts browser requests only from the dashboard's own address (`http://localhost:5173` and `http://127.0.0.1:5173`); set `CORS_ALLOW_ORIGINS` (comma-separated) to change this. The optional API key is for API clients only; the dashboard does not send one.

A scan interrupted by a server restart is marked failed and has to be uploaded again. The dashboard notices when the API stops and reconnects by itself.

In Docker, uploads and the scan database are kept in the named volume `workspace` (database at `/app/workspace/scans.db` in the backend container). `docker compose down` keeps them. **`docker compose down -v` deletes all saved scans.** To back up:

```bash
docker compose stop backend
docker compose cp backend:/app/workspace/. ../firmscope-backup
docker compose start backend
```

To restore:

```bash
docker compose stop backend
docker compose run --rm --no-deps -v "${PWD}/../firmscope-backup:/backup:ro" backend cp -r /backup/. /app/workspace/
docker compose start backend
```

Keep backups outside the repository folder: they can contain firmware.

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

   **Sample firmware to try** on the same page links to public images, in pairs for comparing, with the results to expect.

   ![Scan result page](images/scan.png)

3. **History:** search saved scans, filter by status or release decision, start a comparison or delete a scan.
4. **Compare:** choose an original and an updated scan. FirmScope reuses the saved results and lists **New**, **Unconfirmed**, **Remaining** and **Resolved** findings, component version changes and the score change. **Resolved** means the finding is no longer detected in the updated firmware, not that the fix has been verified. A missing CVE is Unconfirmed when the component is still present but no copy has a readable version. A renamed program, or a second copy whose version cannot be read, can still show a missing CVE as Resolved.

   ![Comparison page](images/comparison.png)

5. **Components:** component names, versions, matched CVEs, detection method, confidence and CPE or package URL, with **Download SBOM** (CycloneDX 1.5). No match only means the local CVE database has no entry for that version.

   ![Components page](images/components.png)

6. **Reports:** HTML, Print view, JSON and SBOM downloads, and comparison reports. In the Docker image Print view opens printable HTML; use the browser's print function to save a PDF.

   ![Reports page](images/reports.png)

7. **System:** CVE database, YARA rule groups, ML triage status (inactive: no trained model), limits, runtime and installed tools.

   ![System page](images/system.png)

### Accepted files

- **Formats:** `.bin .img .image .fw .rom .trx .chk .seama .squashfs .sqsh .sqfs .jffs2 .ubi .ubifs .cramfs .cpio .tar .tgz .tbz2 .txz .gz .bz2 .xz .lzma .zst .zip .7z .dav .pak .upd`. A file without an extension needs a recognised firmware or archive signature.
- **Refused before scanning** (by content, whatever the name): documents, pictures, audio and video, APK/JAR, Windows programs, and HTML or text files.
- **Password-protected ZIP or 7z:** send the password with the upload (form field `password`). It is kept in memory only. Refusals return HTTP 415 (`unsupported_format`) or 422 (`password_required`, `wrong_password`). AES ZIP and 7z need `7z`, which the Docker image has.

### Request limits

Per client address: 10 uploads, 30 comparisons and 300 other API requests a minute (online scanner: 20 scans and 40 comparisons per 10 minutes, 8 open connections). Over the limit the answer is `rate_limited` with the seconds to wait. Change with `RATE_LIMIT_SCAN_PER_MIN`, `RATE_LIMIT_COMPARE_PER_MIN`, `RATE_LIMIT_API_PER_MIN`, `HOSTED_RATE_LIMIT_SCAN`, `HOSTED_RATE_LIMIT_COMPARE` and `HOSTED_RATE_LIMIT_SOCKETS` (0 turns a limit off). `HOSTED_TRUST_FORWARDED_FOR=true` makes the online scanner take the visitor address from Vercel's `x-vercel-forwarded-for` (on by default when `VERCEL` is set). IPv6 visitors are counted per /64.

## 3. Release Decision Criteria

A scan is partial, and the decision is **Cannot decide**, when any of these happens: a ZIP entry could not be decrypted; a SquashFS file system is damaged; a ZIP, TAR, CPIO or GZIP is truncated or damaged; unpacking reaches the zip-bomb, size or file-count limit; program analysis runs out of time or reaches its cap; or an analysis module crashes (including missing or unloadable detection rules). Files stored without read permission are made readable and scanned. Every YARA result is marked as needing manual verification, in the dashboard and in the reports.

| Decision | Condition |
|---|---|
| **CANNOT DECIDE** | Scan failed, was cancelled, is inconclusive, or is partial/incomplete |
| **HOLD RELEASE** | Any `Critical` finding (takes precedence) OR risk score `>= 75` |
| **RELEASE WITH FIXES** | Any `High` or `Medium` finding OR risk score between `25` and `74` |
| **READY TO RELEASE** | Complete scan with 0 findings above `Low` and risk score `< 25` |
