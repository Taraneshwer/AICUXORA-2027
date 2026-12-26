# FirmScope (AICUXORA 2027 Engine) — System Architecture

## 1. Architectural Overview

FirmScope is an offline-first, static analysis platform for IoT and embedded firmware. It has a shared Pydantic v2 finding format (`engine/models.py`), fault-isolated analysis stages, SQLite storage behind `BaseScanRepository`, a version comparison engine (`engine/compare.py`), a FastAPI backend and a dashboard in JavaScript with JSX (React 18, Vite 6, Tailwind CSS 3, Radix UI, TanStack Table, IBM Plex fonts bundled locally).

Three engines (CVE, YARA, secrets) run in parallel. ELF analysis runs after them, then the backdoor and configuration audit.

```mermaid
flowchart TB
    Client["React dashboard (port 5173)"] <-->|"REST JSON + multipart upload"| API["FastAPI backend (port 8000)"]

    API --> DB[("SQLite repository (api/database.py)")]
    API --> Orch["Pipeline orchestrator (api/orchestrator.py)"]
    API --> Rep["Reports: HTML / JSON / CycloneDX SBOM"]

    Orch --> M1["Extraction (engine/extractor.py)"]
    M1 -->|"root file system + metadata"| Par

    subgraph Par["In parallel"]
        M2["CVE scanner (engine/vuln_scanner.py)"]
        M3["YARA engine (engine/yara_scanner.py)"]
        M6["Secrets scanner (engine/secrets.py)"]
    end

    Par --> M4["ELF analyser (engine/binary_analyzer/)"]
    M4 --> M5["Backdoor and configuration audit (engine/backdoor.py)"]
    M5 --> M7["ML triage (planned: inactive, no trained model)"]
    M7 --> M8["CycloneDX SBOM (engine/sbom/)"]
    M8 --> Corr["Finding correlator (engine/correlator.py)"]
    Corr --> M9["Explained risk score (engine/scoring.py)"]
    M9 --> DB

    subgraph KB["Local knowledge base"]
        CVE[("data/cve_db.json: 34 CVEs, 16 components")]
        YARA[("data/yara_rules: 20 rules, 10 groups")]
        Rules[("data/rules.yaml")]
    end

    CVE -.-> M2
    YARA -.-> M3
    Rules -.-> M5
    Rules -.-> M6
```

### Containers and storage

| Container | Contents | Mounts |
|---|---|---|
| `backend` | Python 3.11, FastAPI, extraction tools. Limits: 2 CPUs, 2 GB memory, 256 processes | `./data` to `/app/data`; `./samples` (read-only) to `/app/samples`; named volume `workspace` to `/app/workspace` |
| `frontend` | Node 20, Vite development server, packages installed with `npm ci` | `./frontend` to `/app`; named volume `frontend_node_modules` to `/app/node_modules` |

Uploads and the scan database (`/app/workspace/scans.db`) live in the `workspace` volume. `docker compose down -v` removes it and deletes all saved scans.

### Online version

The public website is a static build of the same dashboard, plus one container that runs `api/hosted.py` from the same Docker image (`FIRMSCOPE_APP=api.hosted:app`).

- The full API is not public. Besides the account and library routes, the only scan route is one WebSocket (`/ws`), which accepts browser connections from the project's own sites only.
- Each connection gets its own temporary folder and database. They are deleted when it ends, so no visitor can see another visitor's scan.
- Without an account, results are stored in the visitor's browser (IndexedDB). Reports and SBOMs are opened from there.
- With an account, results are stored in a Turso database (`api/library.py`, `api/libsql.py`) and every query filters by owner. The website forwards `/api` to the scan service, so the session cookie belongs to the website. The WebSocket proves the session with a ticket that works once and for 60 seconds.
- Limits: 64 MB per upload, one scan at a time, three connections per container and 270 seconds per connection. Reaching a limit gives an error, never a result.

---

## 2. Security Design Controls

1. **Static Analysis Only:** Extracted firmware binaries are never executed, emulated on the host, or invoked via shell commands.
2. **Safe Subprocess Execution:** External tools run via `subprocess.run(list_args, shell=False, timeout=...)`.
3. **Extraction Sandboxing (`engine/extractor.py`):**
   - Path traversal (`..`, absolute paths, Windows drive letters, null bytes) is blocked before writing.
   - Escaping symlinks and hardlinks are rejected during archive extraction and pruned after external tool runs.
   - Resource limits enforce max extracted bytes, max single file size, max file count, max recursion depth, compression ratio cap, minimum free disk space, and wall-clock timeout.
   - Temporary extraction directories are cleaned up automatically after scan completion.
4. **Honest Failure Semantics:** If extraction yields `FAILED` (no usable rootfs / encrypted / corrupt), the scan terminates with `status="failed"` rather than reporting a misleading 0-risk completed scan. Partial extractions without a standard rootfs are flagged `status="partial"`. A scan is partial, and the decision is **Cannot decide**, when any of these happens: a ZIP entry is password-protected and was not unlocked; a SquashFS file system is damaged; a ZIP, TAR, CPIO or GZIP is truncated or damaged; unpacking reaches the zip-bomb, size or file-count limit; program analysis runs out of time or reaches its cap; or an analysis module crashes (including missing or unloadable detection rules). Files stored without read permission are made readable and scanned. A scan interrupted by a server restart is marked failed and has to be uploaded again. The dashboard notices when the API stops and reconnects by itself.
5. **Secret Redaction:** Every secret finding and YARA credential/key match redacts raw secret interiors before persistence, logging, API responses, and HTML and JSON report rendering. Password hashes and inline credentials are also masked in backdoor and account evidence, and passwords in command lines (such as `wget --password` or `curl -u`) are masked in all evidence. Every YARA result is marked as needing manual verification, in the dashboard and in the reports.
6. **Container Hardening:** The backend container runs as unprivileged user `aicuxora` (UID 10001) with a read-only root file system, `cap_drop: ALL` and `no-new-privileges:true`.
7. **Local access only:** Docker publishes ports 8000 and 5173 on `127.0.0.1` only, so the dashboard and API open only on the computer that runs them.
8. **Browser origins and API key:** By default the API accepts browser requests only from the dashboard's own address (`http://localhost:5173` and `http://127.0.0.1:5173`); set `CORS_ALLOW_ORIGINS` (comma-separated) to change this. The optional API key (`AICUXORA_API_KEY`) is for API clients only; the dashboard does not send one.
9. **Accounts (`api/auth.py`):** every `/api` route except health and sign-in needs a session. Passwords are hashed with scrypt, session tokens are random and stored only as hashes, and changes need the `X-FirmScope` header.
10. **Upload checks (`engine/intake.py`) and request limits (`api/rate_limit.py`):** files that are not firmware are refused by name and content; too many requests get `429`.

The attacks considered, with their tests, are listed in [docs/SECURITY.md](docs/SECURITY.md).

---

## 3. Repository Layout

```text
AICUXORA 2027/
├── api/
│   ├── auth.py                    # Accounts, sessions, access check on every route
│   ├── rate_limit.py, security.py # Request limits, security headers and request checks
│   ├── hosted.py                  # Online scan service (WebSocket)
│   ├── library.py, libsql.py      # Online accounts' saved results in Turso
│   ├── config.py                  # Environment configuration & security limits
│   ├── database.py                # BaseScanRepository + SQLite ScanDatabase with auto-migration
│   ├── main.py                    # FastAPI REST API + OpenAPI docs
│   ├── orchestrator.py            # Fault-isolated pipeline, timing, cancellation, cleanup
│   └── report_gen.py              # HTML, JSON, SBOM; PDF only if WeasyPrint is installed (not in the Docker image)
├── engine/
│   ├── models.py                  # Canonical Pydantic v2 contracts (Finding, ExtractionResult, RiskSummary, ...)
│   ├── utils.py                   # Safe subprocess, ELF arch, entropy profile, path sandbox, redaction
│   ├── intake.py                  # Accepts or refuses uploads by name and content
│   ├── standards.py               # OWASP IoT Top 10 labels
│   ├── extractor.py               # M1: Format/signature/bootloader/kernel detection & safe extraction
│   ├── vuln_scanner.py            # M2: Multi-source component fingerprinting & CVE correlation
│   ├── cve_updater.py             # M2: Offline CVE DB validator + optional NVD v2.0 updater
│   ├── yara_scanner.py            # M3: Categorized YARA scanner & rule manager
│   ├── binary_analyzer/           # M4: elf_parser, architecture, hardening, function, strings, dependency
│   ├── backdoor.py                # M5: Accounts, services, persistence, permissions, network indicators
│   ├── secrets.py                 # M6: PEM key validation, X.509 cert inspection, weak crypto, entropy
│   ├── ml_triage/                 # M7: feature_extractor, classifier, model_manager, evaluation, predictor
│   ├── sbom/                      # M8: CycloneDX 1.5 JSON SBOM generator
│   ├── correlator.py              # Cross-module deduplication and finding corroboration
│   ├── scoring.py                 # M9: Explainable 0-100 risk scoring & prioritized remediation
│   ├── compare.py                 # Comparative firmware analysis & canonical Release Decision
│   ├── validation/                # M13: Ground-truth manifest, metrics (TP/FP/TN/FN/F1), benchmark runner
│   └── cli.py                     # Standalone CLI runner
├── data/
│   ├── cve_db.json                # Offline local CVE dataset (v2.0.0)
│   ├── rules.yaml                 # Service, backdoor, password, and secret regex rules
│   ├── yara_rules/                # 10 categorized .yar rule files
│   └── validation_manifest.json   # Documented ground-truth validation manifest
├── reports/templates/             # Standalone HTML templates (report.html & comparison_report.html)
├── frontend/                      # FirmScope React 18 + Vite + Tailwind CSS dashboard
├── scripts/setup_wsl.sh           # WSL2 Ubuntu toolchain setup script
├── tests/                         # Contract, pipeline, unit, security, API, and validation suites
├── Dockerfile                     # Unprivileged Linux container with firmware extraction toolchain
└── docker-compose.yml             # Backend + Frontend compose stack
```

---

## 4. Data Contracts & Database Extensibility

- **Canonical `Finding` Schema (`engine/models.py`):** Preserves all original fields (`module`, `type`, `severity`, `title`, `file`, `evidence`, `cve`, `cvss`, `recommendation`) and adds backward-compatible optional fields (`confidence`, `category`, `classification`, `needs_verification`, `cwe`, `metadata`).
- **Database Migration & PostgreSQL Readiness (`api/database.py`):**
  - `ScanDatabase` implements `BaseScanRepository` and auto-migrates legacy `scans.db` tables via `ALTER TABLE`.
  - Tables: `scans`, `findings`, `module_executions`, `validation_runs`, `comparisons` with indexes on `scans(sha256)`, `scans(created_at)`, `findings(scan_id)`, `findings(severity)`, `findings(module)`, `module_executions(scan_id)`, and `comparisons(created_at)`.
  - PostgreSQL is not supported today; it would need a `PostgresScanRepository(BaseScanRepository)` without modifying the engine or routes.
