# Firmware Analyser — Base Architecture Blueprint (Approved)

> **Project:** Lightweight IoT / Embedded Firmware Security Analyser (inspired by EMBA & FACT)
> **Timeline:** 3.5-Day Sprint (Dec 21 → Dec 24)
> **Team Size:** 6 Members (M1–M6)
> **Status:** Approved with Adjustments — Base Architecture Active

---

## 1. Executive Summary & Design Principles

This architecture establishes a modular, contract-first base so all 6 team members can develop independently on Days 1–2 and integrate cleanly on Day 3.

### Core Architectural Principles
1. **Single Shared Contract (Day-1 Priority):** Every analysis module returns a validated list of `Finding` objects using one canonical Pydantic schema (`engine/models.py`). The orchestrator validates every finding before persistence.
2. **Linux-Native Analysis Toolchain:** Firmware unpacking and binary inspection tools (`unblob`, `binwalk`, `file`, `strings`, `lief`, `radare2`) run inside **WSL2 (Ubuntu)** or **Docker**. The codebase degrades gracefully on native Windows/dev hosts and safely quotes all paths.
3. **Offline-First & Demo-Deterministic:** CVE matching uses a pre-seeded local `data/cve_db.json` specifically verified to cover components present in **OWASP IoTGoat** and **DVRF** (BusyBox, OpenSSL, Dropbear, dnsmasq, lighttpd, Linux kernel, uHTTPd, miniupnpd, curl, hostapd), and backdoor/secret detection uses an editable `data/rules.yaml`.
4. **Fault-Isolated Parallel Pipeline:** After extraction (M1), vulnerability scanning (M2), backdoor detection (M3), and secret scanning (M4) execute concurrently in isolated wrappers so a failure in one module never aborts the entire scan.
5. **HTML-First Reporting (Zero GTK Friction):** Reports are generated as clean, standalone, print-styled HTML (`@media print` + built-in "Print / Save as PDF" button) via Jinja2. Server-side PDF export (WeasyPrint) is strictly optional/stretch.
6. **Test-Ready From Hour 1:** A lightweight synthetic root filesystem fixture (`tests/fixtures/mock_rootfs/`) enables contract and end-to-end verification in under 2 seconds before any real firmware is downloaded.

---

## 2. Rebalanced 6-Member Team Split

| # | Primary Ownership | Secondary / Handoff Support | Core Deliverables |
|---|---|---|---|
| **M1** | Extraction engine (`engine/extractor.py`) | Early Docker/WSL setup (unblocks team) + assists M5 with HTML report styling (`reports/templates/report.html`) once extraction works | `extractor.py`, sample firmware set (IoTGoat, DVRF, clean OpenWrt), WSL/Docker verification |
| **M2** | Vulnerability scanner (`engine/vuln_scanner.py`) | Maintains offline `data/cve_db.json` (ensuring deterministic IoTGoat/DVRF hits) | `vuln_scanner.py`, `data/cve_db.json` |
| **M3** | Backdoor & weak-config detector (`engine/backdoor.py`) | Maintains `data/rules.yaml` service/backdoor patterns | `backdoor.py`, `data/rules.yaml` |
| **M4** | Secret scanner + risk scoring (`engine/secrets.py`, `engine/scoring.py`) | Maintains `data/rules.yaml` secret patterns + feature list | `secrets.py`, `scoring.py` |
| **M5** | Backend API, orchestrator & SQLite (`api/`) | Owns integration on Day 3 + `README.md` | FastAPI service, parallel orchestrator, SQLite store, report endpoints |
| **M6** | Frontend dashboard (`frontend/` — React + Vite + Tailwind JSX) | Drives live demo UI & captures demo screenshots | Working dashboard UI |
| **All-Hands (Day 4)** | Docs, PPT, demo video, QA (`docs/`) | Whoever finishes their module first starts drafting slides/docs on Day 3 | Architecture slides, demo video, final QA |

> **Path Tip:** Every script in this repo quotes file paths properly, so spaces work, but teammates cloning the repo are encouraged to clone into a space-free folder name (e.g., `git clone <url> aicuxora-2027`) to avoid quoting friction in WSL/PowerShell.

---

## 3. High-Level System Architecture

```mermaid
flowchart TB
    User["User / Judge Browser"] --> UI["M6: Frontend Dashboard (React + Vite + Tailwind JSX)"]

    subgraph Backend["M5: FastAPI Backend & Orchestrator"]
        API["REST API (api/main.py)"]
        Orch["Pipeline Orchestrator (api/orchestrator.py)"]
        DB[("SQLite Store (data/scans.db)")]
        RepGen["Report Generator (Jinja2 Print-Ready HTML + JSON)"]
    end

    UI <-->|"HTTP JSON / Multipart Upload"| API
    API --> DB
    API --> Orch
    API --> RepGen
    RepGen --> DB

    subgraph Engine["Analysis Engine (Linux / WSL2 / Docker)"]
        M1["M1: Extraction Engine (engine/extractor.py)"]
        M2["M2: Vulnerability Scanner (engine/vuln_scanner.py)"]
        M3["M3: Backdoor Detector (engine/backdoor.py)"]
        M4S["M4: Secret Scanner (engine/secrets.py)"]
        M4R["M4: Risk Scoring (engine/scoring.py)"]
    end

    subgraph Data["Local Knowledge Base"]
        CVE[("data/cve_db.json")]
        Rules[("data/rules.yaml")]
    end

    Orch -->|"1. Unpack Firmware"| M1
    M1 -->|"2. Extracted RootFS + Metadata"| M2
    M1 -->|"2. Extracted RootFS + Metadata"| M3
    M1 -->|"2. Extracted RootFS + Metadata"| M4S

    CVE -.-> M2
    Rules -.-> M3
    Rules -.-> M4S

    M2 -->|"Findings[]"| M4R
    M3 -->|"Findings[]"| M4R
    M4S -->|"Findings[]"| M4R
    M1 -->|"Info Findings[]"| M4R

    M4R -->|"Risk Summary + All Findings"| Orch
    Orch -->|"Persist Results"| DB
```

---

## 4. Scan Pipeline Lifecycle

```mermaid
sequenceDiagram
    actor User
    participant UI as Frontend (M6)
    participant API as FastAPI (M5)
    participant DB as SQLite
    participant M1 as Extractor (M1)
    participant Scanners as M2 / M3 / M4 Parallel
    participant Score as Risk Scorer (M4)

    User->>UI: Upload firmware (.bin / .img / .squashfs)
    UI->>API: POST /api/scans (multipart file)
    API->>DB: Insert scan (status: queued)
    API-->>UI: 202 Accepted {scan_id}

    API->>DB: Update status: extracting
    API->>M1: extract(firmware_path, work_dir)
    M1-->>API: ExtractionResult (rootfs_path, arch, files, info findings)

    API->>DB: Update status: scanning
    par Concurrent Analysis
        API->>Scanners: M2 vuln_scanner.scan(extraction)
        API->>Scanners: M3 backdoor.scan(extraction)
        API->>Scanners: M4 secrets.scan(extraction)
    end
    Scanners-->>API: Validated Finding[] lists

    API->>DB: Update status: scoring
    API->>Score: calculate_risk(all_findings)
    Score-->>API: RiskSummary (score, rating, counts)

    API->>DB: Save findings + summary (status: completed)

    loop Poll every 2s until completed/failed
        UI->>API: GET /api/scans/{scan_id}
        API-->>UI: Status, progress, findings, risk summary
    end

    User->>UI: Open / Download HTML Report (or Print to PDF)
    UI->>API: GET /api/scans/{scan_id}/report?format=html
    API-->>UI: Standalone print-ready HTML report
```

---

## 5. Repository Structure

```text
<repo-root>/
├── CLAUDE.md                     # Shared team & AI coding contract
├── README.md                     # Setup, WSL2/Docker instructions, quickstart
├── ARCHITECTURE.md               # This approved architecture blueprint
├── requirements.txt              # Python backend & engine dependencies
├── Dockerfile                    # Reproducible Linux container with firmware tools
├── docker-compose.yml            # One-command stack (API + Frontend)
├── .gitignore
│
├── engine/                       # Core firmware analysis library
│   ├── __init__.py
│   ├── models.py                 # Shared Pydantic contracts (Finding, ExtractionResult, RiskSummary)
│   ├── utils.py                  # Safe subprocess runner, path sandboxing, ELF helpers, entropy
│   ├── cli.py                    # Standalone CLI runner for testing individual/all modules
│   ├── extractor.py              # M1: unblob/binwalk extraction, rootfs discovery, arch, entropy
│   ├── vuln_scanner.py           # M2: component fingerprinting, local CVE matching, ELF hardening
│   ├── backdoor.py               # M3: passwd/shadow audit, insecure services, suspicious binaries
│   ├── secrets.py                # M4: regex & entropy secret detection, key/cert inspection
│   └── scoring.py                # M4: weighted risk scoring & rating aggregation
│
├── api/                          # M5: FastAPI service & orchestration
│   ├── __init__.py
│   ├── main.py                   # FastAPI app, routes, CORS
│   ├── config.py                 # Paths, limits, timeouts
│   ├── database.py               # SQLite schema & CRUD repository
│   ├── orchestrator.py           # Background scan pipeline (M1 -> parallel M2/M3/M4 -> scoring)
│   └── report_gen.py             # Jinja2 HTML (+ optional WeasyPrint PDF) & JSON report builder
│
├── reports/
│   └── templates/
│       └── report.html           # Print-ready HTML security assessment report
│
├── frontend/                     # M6: React + Vite + Tailwind (plain JSX) dashboard
│   ├── package.json
│   ├── vite.config.js            # Dev proxy /api -> http://localhost:8000
│   ├── index.html
│   └── src/
│       ├── main.jsx
│       ├── App.jsx
│       ├── index.css
│       ├── api/client.js         # API client matching backend endpoints
│       └── components/
│           ├── UploadPanel.jsx       # Drag-and-drop firmware uploader
│           ├── ScanProgress.jsx      # Pipeline stage & per-module progress tracker
│           ├── RiskGauge.jsx         # Visual 0-100 risk gauge + severity counters
│           ├── FindingsTable.jsx     # Filterable, severity-grouped findings explorer
│           └── ScanHistory.jsx       # Recent scans list + report download triggers
│
├── data/
│   ├── cve_db.json               # M2: Local offline CVE database (IoTGoat & DVRF covered)
│   └── rules.yaml                # M3 & M4: Editable backdoor, service, and secret rules
│
├── scripts/
│   └── setup_wsl.sh              # One-shot WSL2 Ubuntu tool & Python environment installer
│
├── tests/
│   ├── fixtures/
│   │   └── mock_rootfs/          # Lightweight fake embedded rootfs for instant testing
│   ├── test_contracts.py         # Schema compliance tests for all modules
│   └── test_pipeline.py          # End-to-end orchestrator & API smoke tests
│
├── samples/                      # Git-ignored test firmware (IoTGoat, DVRF, clean OpenWrt)
├── workspace/                    # Git-ignored runtime uploads & extracted temp directories
└── docs/                         # Day-4 all-hands docs, PPT, demo assets
```

---

## 6. Shared Data Contracts (`engine/models.py`)

### 6.1 Canonical Finding Contract
Every analyzer (`extractor`, `vuln_scanner`, `backdoor_detector`, `secret_scanner`) emits `list[Finding]`:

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

- `module`: `"extractor" | "vuln_scanner" | "backdoor_detector" | "secret_scanner"`
- `severity`: `"critical" | "high" | "medium" | "low" | "info"`
- `evidence`: truncated to ≤ 300 chars; secrets redacted.

### 6.2 Fixed Module Function Signatures
- **M1:** `extract(firmware_path: str, output_dir: str, timeout: int = 120) -> ExtractionResult`
- **M2:** `scan(extraction: ExtractionResult, cve_db_path: str | None = None) -> list[Finding]`
- **M3:** `scan(extraction: ExtractionResult, rules_path: str | None = None) -> list[Finding]`
- **M4 (Secrets):** `scan(extraction: ExtractionResult, rules_path: str | None = None) -> list[Finding]`
- **M4 (Scoring):** `calculate_risk(findings: list[Finding]) -> RiskSummary`

### 6.3 REST API Endpoints
- `GET /api/health` — Service & Linux toolchain status
- `POST /api/scans` — Multipart firmware upload (returns `202 Accepted` + scan metadata)
- `GET /api/scans` — Scan history list
- `GET /api/scans/{scan_id}` — Poll live status, module progress, `risk_summary`, and `findings` (optional `?severity=` / `?module=` filters)
- `GET /api/scans/{scan_id}/report?format=html|json|pdf` — Primary standalone print-ready HTML report (plus JSON; optional PDF if WeasyPrint installed)
- `DELETE /api/scans/{scan_id}` — Delete scan record and workspace files
