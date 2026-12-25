# FirmScope

**Automated IoT Firmware Vulnerability Discovery and Hidden Backdoor Analyser**
AicuXora 2027, Cybersecurity domain, problem statement 6 (engine name in the code: AICUXORA 2027)

Team: Aerofiesta - Sreekanth, Taraneshwar, Kameshwaran, Megha Ilamurughu, Deepthi, Parikshith - Chennai Institute of Technology

FirmScope checks a firmware file for security problems before it reaches a device. You upload the file; FirmScope unpacks it, analyses it without running it, and returns a risk score from 0 to 100, a release decision, a list of findings with fixes, and reports. It can also compare two versions of a firmware and show what was resolved, what is new, what remains and what cannot be confirmed.

It works on the firmware file, not on the device: no hardware, no remote access to the device and, once built, no internet connection are needed for a scan.

> **Static analysis only.** FirmScope never executes programs taken from a firmware image. Use it only on firmware you are allowed to analyse.

## Online version

https://firmscope-lac.vercel.app scans firmware you upload, up to 64 MB per file, with the same engines and rules as a local install. It also shows saved results from real scans of seven public firmware images.

- The uploaded file is deleted from the server when the scan ends. Results are kept only in your browser.
- One scan runs at a time and each has 270 seconds, including the upload. Larger or slower images need a local install.
- Do not upload confidential firmware there. A local install runs with Docker on your own computer, so firmware never leaves it. The setup steps are below.

## Problem and objectives

Routers, cameras and controllers often ship with hardcoded passwords, old open-source components, weak or exposed keys and undisclosed debug access. Checking an image by hand is slow and needs specialist skills.

Objectives:

1. Unpack common firmware formats automatically and safely.
2. Find known vulnerabilities, exposed secrets, weak settings and signs of backdoors.
3. Analyse ARM, MIPS and x86 programs without running them.
4. Give one explained score, a release decision and a fix for each finding.
5. Keep firmware private by working offline.
6. Report what was measured, and say "cannot decide" when the evidence is missing.

**Target users:** router and camera makers (release check), internet providers (check before a fleet update), enterprise and government buyers (check before purchase), test labs and security researchers (first pass).

## Features

| Feature | What it does |
|---|---|
| Upload | Files up to 200 MB by default; records the SHA-256 hash |
| Extraction | SquashFS (including vendor variants), JFFS2, CPIO, ZIP, TAR, compressed archives, disk images and vendor containers, with guards against path traversal, unsafe links and archive bombs |
| CVE matching | Component names and versions checked against a local database of 34 CVEs in 16 components |
| YARA rules | 20 rules in 10 groups (backdoors, command execution, credentials, keys, suspicious ELF, debug interfaces, web shells, network indicators, weak crypto, persistence). Every result is marked as needing manual verification |
| ELF analysis | NX, PIE, stack canary, RELRO, risky functions, strings and dependencies |
| Backdoor and configuration audit | Accounts and password hashes, startup scripts, Telnet and other services, file permissions, hardcoded IP addresses |
| Secrets scan | Private keys, tokens, passwords and weak TLS settings, with the values masked. Passwords in command lines (such as `wget --password` or `curl -u`) are masked in all evidence |
| Risk score and release decision | 0 to 100 with reasons; Ready to release, Release with fixes, Hold release or Cannot decide |
| Version comparison | Resolved (no longer detected), New, Remaining and Unconfirmed findings, plus component changes |
| Reports | HTML, JSON and a CycloneDX 1.5 component list (SBOM). To save a PDF, open the HTML report and press Print. The dashboard has a light and a dark mode |
| Web dashboard and REST API | Upload, progress, results, history, comparison, components, reports and system status |

## Dashboard

![Overview page: release decision, risk score, what to fix first and the scanned firmware](docs/images/overview.png)

![Scan result for IoTGoat x86: Hold release, score 100, finding counts and fixes](docs/images/scan.png)

![Comparison of OpenWrt 22.03.7 and 23.05.5: 5 resolved, 0 new, 45 remaining](docs/images/comparison.png)

The pages are Overview, Scans, History, Compare, Components, Reports and System. The dashboard uses React 18, Vite 5, Tailwind CSS 3, Radix UI and TanStack Table (JavaScript with JSX), with the IBM Plex fonts bundled locally.

## How a scan works

```text
Upload -> Extraction -> [ CVE | YARA | Secrets ]  (in parallel)
       -> ELF analysis -> Backdoor and configuration audit
       -> Component list (SBOM) -> Merge duplicates and score -> Save -> Release decision
```

If one engine fails, the error is recorded and the others still run. A scan is partial, and the decision is **Cannot decide**, when any of these happens: a ZIP entry is password-protected; a SquashFS file system is damaged; a ZIP, TAR, CPIO or GZIP is truncated or damaged; unpacking reaches the zip-bomb, size or file-count limit; program analysis runs out of time or reaches its cap; or an analysis module crashes (including missing or unloadable detection rules). Files stored without read permission are made readable and scanned. If the firmware cannot be unpacked, the scan has no score. Details: [ARCHITECTURE.md](ARCHITECTURE.md).

## Setup

Requirements: Git and Docker with Docker Compose. The first build needs an internet connection (it downloads packages and builds the `sasquatch` extractor from source).

```bash
git clone https://github.com/Taraneshwer/AICUXORA-2027.git
cd AICUXORA-2027
docker compose up --build
```

- Dashboard: http://localhost:5173
- API documentation: http://localhost:8000/docs

Docker publishes ports 8000 and 5173 on `127.0.0.1` only, so the dashboard and API open only on the computer that runs them. The frontend container installs packages with `npm ci` and keeps `node_modules` in its own volume.

A scan interrupted by a server restart is marked failed and has to be uploaded again. The dashboard notices when the API stops and reconnects by itself.

### Saved data: where it is, backup and reset

In Docker, uploads and the scan database are kept in a named volume called `workspace` (Compose prefixes it with the project folder name). The database is at `/app/workspace/scans.db` inside the backend container.

```bash
# Stop the containers; saved scans are kept
docker compose down

# Back up uploads and the database to a folder next to the repository
docker compose stop backend
docker compose cp backend:/app/workspace/. ../firmscope-backup
docker compose start backend

# Restore that backup
docker compose stop backend
docker compose run --rm --no-deps -v "${PWD}/../firmscope-backup:/backup:ro" backend cp -r /backup/. /app/workspace/
docker compose start backend

# Reset: THIS DELETES ALL SAVED SCANS, comparisons and uploads
docker compose down -v
```

Keep backups outside the repository folder: they can contain firmware.

### Run without Docker (development)

Unpacking SquashFS, JFFS2, UBIFS and most router images needs Linux tools, so use Docker, Linux or WSL2 for real firmware. `bash scripts/setup_wsl.sh` sets up an Ubuntu environment.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn api.main:app --host 127.0.0.1 --port 8000
# second terminal
cd frontend && npm install && npm run dev
```

Without Docker, data is kept in `./workspace` and the database at `data/scans.db`.

## Measured results

Docker on WSL2, container limit 2 CPUs and 2 GB, 24 December 2026.

| Firmware | Processor | Files | Score | Critical / High / Medium / Low / Info | Scan time |
|---|---|---|---|---|---|
| OWASP IoTGoat, x86 | x86 | 1,031 | 100 | 3 / 11 / 63 / 22 / 1 | 17.0 s |
| OWASP IoTGoat, Raspberry Pi 2 | ARM | 1,011 | 100 | 3 / 12 / 65 / 22 / 0 | 14.0 s |
| D-Link DIR-868L rev B | ARM | 2,099 | 100 | 3 / 8 / 151 / 91 / 1 | 29.6 s |
| DVRF v03 | MIPSEL | 235 | 58 | 0 / 4 / 113 / 53 / 1 | 17.5 s |
| OpenWrt 23.05.5, x86-64 | x86_64 | 1,069 | 53 | 1 / 0 / 23 / 25 / 1 | 14.1 s |
| OpenWrt 22.03.7, Archer C7 v2 | MIPS | 1,046 | 83 | 1 / 2 / 23 / 24 / 1 | 18.2 s |
| OpenWrt 23.05.5, Archer C7 v2 | MIPS | 1,051 | 53 | 1 / 0 / 21 / 23 / 1 | 17.5 s |

Scan time was about 14 to 30 seconds in our tests.

**Comparison, same router model (OpenWrt 22.03.7 to 23.05.5, Archer C7 v2):** score 83 to 53; 5 resolved, 0 new, 45 remaining, 0 unconfirmed. The resolved items include CVE-2022-30065 (BusyBox) and CVE-2023-28450 (dnsmasq). Both were matched by package version and carry a "verify backport" note. Both versions stay on Hold release because stock OpenWrt has an empty root password until first setup. **Resolved** means the finding is no longer detected in the updated firmware, not that the fix has been verified. A renamed program, or a second copy whose version cannot be read, can still show a missing CVE as Resolved.

**Backdoor indicator:** rule `YARA-BD-003` flags `/usr/bin/shellback` in both IoTGoat images. It is a suspicious indicator that needs manual checking.

**Unreadable input:** a file of random bytes ended as failed and a truncated image as inconclusive, both with no score. If part of a damaged image can still be unpacked, the scan is partial, the score is shown as a minimum, and the decision is **Cannot decide**.

**Ground-truth validation** ([results](docs/validation_results.json)): 4 samples (1 synthetic, 3 real images), all 4 unpacked; 10 of 10 expected issues found (8 of them in the synthetic sample); 0 of 3 forbidden findings triggered. This set is too small for an accuracy percentage, and no false-positive rate can be claimed from it.

**Tests:** 121 of 121 pass inside the Docker container. On Windows 120 pass and 1 is skipped because it needs Linux file permissions.

## Using the API

| Method and path | Purpose |
|---|---|
| `GET /api/health`, `GET /api/system/info` | Status, installed tools, limits |
| `POST /api/scans` | Upload firmware (form field `file`); returns `202` |
| `GET /api/scans`, `GET /api/scans/{id}` | List scans; scan detail (`?severity=`, `?module=`) |
| `GET /api/scans/{id}/progress`, `/metadata`, `/modules`, `/findings` | Progress and details |
| `POST /api/scans/{id}/cancel`, `DELETE /api/scans/{id}` | Cancel or delete a scan |
| `GET /api/scans/{id}/report?format=html\|json\|pdf\|sbom`, `GET /api/scans/{id}/sbom` | Reports and SBOM |
| `POST /api/comparisons` | Compare two saved scans (`original_scan_id`, `updated_scan_id`) |
| `GET`, `DELETE /api/comparisons/{id}`, `GET /api/comparisons/{id}/report` | Comparison results and report |
| `GET /api/stats`, `GET /api/validation/runs` | Totals and validation runs |

```bash
curl -s -X POST http://localhost:8000/api/scans -F "file=@samples/firmware.bin"
curl -s http://localhost:8000/api/scans/<scan_id>/progress
curl -s "http://localhost:8000/api/scans/<scan_id>/report?format=html" -o report.html
```

Command line, inside the backend container:

```bash
docker compose exec backend python -m engine.cli tests/fixtures/mock_rootfs --module all
docker compose exec backend python -m pytest -q -p no:cacheprovider
```

An optional API key can be set with the `AICUXORA_API_KEY` environment variable (for Docker, add it under the backend's `environment` in `docker-compose.yml`); clients then send `X-API-Key`. It is off by default, so enable it before any shared deployment. It is meant for API clients: the dashboard does not send a key, so it stops loading data when a key is set.

By default the API accepts browser requests only from the dashboard's own address (`http://localhost:5173` and `http://127.0.0.1:5173`); set `CORS_ALLOW_ORIGINS` (comma-separated) to change this.

## Offline use

Scans use only local files: `data/cve_db.json`, `data/yara_rules/` and `data/rules.yaml`. An optional, manually triggered updater can fetch more records from NVD (`engine/cve_updater.py`).

## Limitations

- Static analysis cannot see runtime behaviour. A low score is not proof that firmware is secure.
- Encrypted firmware cannot be unpacked; the scan gets no score.
- The CVE database is small. Version-based matches cannot always see backported fixes.
- In a comparison, Resolved means no longer detected, not verified as fixed. A missing CVE is shown as Unconfirmed when the component is still present but no copy has a readable version. A renamed program, or a second copy whose version cannot be read, can still show a missing CVE as Resolved.
- ML triage has code but no trained model, so it is inactive.

More in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Roadmap

- **Next:** larger CVE database; more clean and vendor images in the validation set; a camera (CCTV) check profile.
- **Later:** train and test the ML triage model; binary taint analysis; build-server integration; re-checking saved component lists against new CVEs.
- **Long term:** testing in an isolated emulator; team accounts and access control.

## More documentation

[Architecture](ARCHITECTURE.md), [User guide](docs/USER_GUIDE.md), [Testing](docs/TESTING.md), [Demonstration guide](docs/DEMO_GUIDE.md), [Limitations](docs/LIMITATIONS.md), [Real firmware benchmarking](docs/REAL_FIRMWARE_BENCHMARKING.md)
