<div align="center">

# FirmScope

### Know what is inside a firmware update before it reaches a device

Automated IoT firmware vulnerability discovery and hidden backdoor analysis

<img alt="Python: 3.11" src="https://img.shields.io/badge/Python-3.11-0E4B54?style=flat-square&logo=python&logoColor=white">
<img alt="API: FastAPI" src="https://img.shields.io/badge/API-FastAPI-0E4B54?style=flat-square&logo=fastapi&logoColor=white">
<img alt="Dashboard: React 18" src="https://img.shields.io/badge/Dashboard-React_18-0E4B54?style=flat-square&logo=react&logoColor=white">
<img alt="Runs in: Docker" src="https://img.shields.io/badge/Runs_in-Docker-0E4B54?style=flat-square&logo=docker&logoColor=white">
<img alt="SBOM: CycloneDX 1.5" src="https://img.shields.io/badge/SBOM-CycloneDX_1.5-0E4B54?style=flat-square">
<a href="https://github.com/Taraneshwer/AICUXORA-2027/actions/workflows/tests.yml"><img alt="Automatic tests on GitHub" src="https://github.com/Taraneshwer/AICUXORA-2027/actions/workflows/tests.yml/badge.svg?branch=audit-fixes"></a>
<img alt="Analysis: static only" src="https://img.shields.io/badge/Analysis-static_only-A01919?style=flat-square">

**[Open the live scanner](https://firmscope-lac.vercel.app)** · [Try it in 2 minutes](#try-it-in-2-minutes) · [Architecture](#architecture) · [Install](#install) · [Results](#measured-results) · [Limits](#limitations)

AicuXora 2027 · Cybersecurity · Problem statement 6 · Team Aerofiesta, Chennai Institute of Technology

</div>

![FirmScope overview: 23 findings that IoTGoat adds to a clean OpenWrt build, one square per finding](docs/images/overview.png)

Routers, cameras and controllers often ship with hardcoded passwords, old open-source components, exposed keys and undisclosed debug access. Checking an image by hand is slow and needs specialist skills.

FirmScope takes the firmware file, unpacks it, inspects it **without running it**, and answers one question: **can this be released?** Every answer comes with a score, evidence and fixes. Give it two versions and it shows what an update resolved, what it introduced and what it left behind.

> [!IMPORTANT]
> FirmScope never executes programs taken from a firmware image. Use it only on firmware you are allowed to analyse.

## Try it in 2 minutes

Open **https://firmscope-lac.vercel.app**. The first page already shows a finished comparison: a clean OpenWrt release against IoTGoat, which OWASP made vulnerable on purpose. Every square is one finding; point at one to read it. No account or download is needed.

To scan for yourself:

1. Download both files of a pair below. The same links are on the **Scans** page under **Sample firmware to try**.
2. Scan the first file, then the second.
3. Open **Compare** and press **Compare**.

| Pair | Original | Updated | What you should see |
|---|---|---|---|
| **Find what was planted** | [OpenWrt 18.06.2, x86](https://downloads.openwrt.org/releases/18.06.2/targets/x86/generic/openwrt-18.06.2-x86-generic-combined-squashfs.img.gz) | [OWASP IoTGoat, x86](https://github.com/OWASP/IoTGoat/releases/download/v1.0/IoTGoat-x86.img.gz) | Score 91 to 100. 23 new findings, including a Telnet service, a default root password and a possible backdoor shell |
| **Check a router update** | [Archer C7 v2, OpenWrt 19.07.10](https://downloads.openwrt.org/releases/19.07.10/targets/ath79/generic/openwrt-19.07.10-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin) | [Archer C7 v2, OpenWrt 23.05.5](https://downloads.openwrt.org/releases/23.05.5/targets/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin) | Score 91 to 53. 26 resolved, 5 new, 40 remaining |
| **Check a PC gateway update** | [OpenWrt 19.07.10, x86-64](https://downloads.openwrt.org/releases/19.07.10/targets/x86/64/openwrt-19.07.10-x86-64-combined-squashfs.img.gz) | [OpenWrt 23.05.5, x86-64](https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-squashfs-combined.img.gz) | Score 91 to 53. 26 resolved, 7 new, 42 remaining |

The online version takes files up to 64 MB, runs one scan at a time and allows 270 seconds for each, including the upload. The uploaded file is deleted from the server when the scan ends, and results stay only in your browser, or in your account if you sign in. Do not upload confidential firmware there: [install FirmScope locally](#install) instead, and the file never leaves your computer.

## What it finds

| Check | What it looks for |
|---|---|
| **Known vulnerabilities** | Component names and versions matched against a local database of 34 CVEs in 16 components |
| **Backdoor indicators** | 20 YARA rules in 10 groups, from bind shells and web shells to persistence. Each result is marked as needing manual verification |
| **Accounts and services** | Password hashes, empty or default passwords, startup scripts, Telnet, file permissions, hardcoded IP addresses |
| **Exposed secrets** | Private keys, tokens, passwords and weak TLS settings, always shown masked |
| **Binary hardening** | NX, PIE, stack canary, RELRO, risky functions and command execution in ARM, MIPS and x86 programs |

It unpacks SquashFS (including vendor variants), JFFS2, CPIO, ZIP, TAR, compressed archives, disk images and vendor containers.

You get a risk score from 0 to 100, a release decision, a **Fix first** list, HTML and JSON reports, a CycloneDX 1.5 component list (SBOM) and version comparison. To save a PDF, open the HTML report and press **Print / Save as PDF**. The dashboard has a light and a dark mode.

<table>
<tr>
<td width="50%"><img src="docs/images/scan.png" alt="Scan result for IoTGoat x86: Hold release, score 100, finding counts and fixes"></td>
<td width="50%"><img src="docs/images/comparison.png" alt="Comparison of OpenWrt 22.03.7 and 23.05.5: 5 resolved, 0 new, 45 remaining"></td>
</tr>
<tr>
<td align="center">Scan result: the decision, the reasons and the fixes</td>
<td align="center">Comparison: what an update really changed</td>
</tr>
</table>

## What you can do with it

| Feature | What it does |
|---|---|
| **Release decision** | Hold, release with fixes, ready, or cannot decide, always with the reasons |
| **Version comparison** | Resolved, new, remaining and unconfirmed findings between two images |
| **OWASP IoT Top 10** | Labels each finding with its category where one honestly fits, and lets you filter by it |
| **Private accounts** | Each user sees only their own scans, comparisons and reports. Online an account is optional |
| **Two-step sign-in (MFA)** | Optional code from an authenticator app, set up with a QR code, plus 10 one-time recovery codes |
| **Upload checks** | Refuses files that are not firmware by name and by content, so a PDF renamed to `.bin` does not get through |
| **Locked archives** | Unpacks password-protected ZIP and 7z files with their password, which is never stored |
| **Component list** | Open-source components with versions and how they were detected, exported as a CycloneDX SBOM |
| **Reports** | HTML ready to print or save as PDF, JSON, and a CycloneDX SBOM |
| **Search and filters** | By severity, module, category, OWASP label or text, with matches highlighted |
| **System page** | Installed tools, CVE and YARA data, limits, and which parts are inactive |
| **Request limits** | Too many scans, comparisons, sign-ins or wrong codes are refused for a while |
| **Your data, your choice** | Delete single results or the whole account; a privacy page says what is kept where |
| **Backup and checks** | Backup and restore script, smoke test, and automatic tests and dependency audit on GitHub |
| **Light and dark mode** | Follows the system setting and remembers your choice; works on phones and with a keyboard |

**Who it is for:** router and camera makers before a release, internet providers before a fleet update, enterprise and government buyers before a purchase, and test labs and researchers for a first pass.

## Architecture

The same analysis engine runs in two ways: online for quick checks, and locally with Docker for private firmware.

```mermaid
flowchart TB
    UI(["Browser dashboard"])
    subgraph ON["Online"]
        direction TB
        H["Scan container<br/>api/hosted.py"]
        IDB[("Visitor results<br/>stay in the browser")]
        ACC[("Accounts and their results<br/>Turso, SQLite-compatible")]
    end
    subgraph LOC["Local, with Docker"]
        direction TB
        API["FastAPI backend<br/>api/main.py"]
        DB[("SQLite<br/>accounts and scans")]
    end
    UI <-->|"WebSocket"| H
    UI -->|"without account"| IDB
    H <-->|"signed in"| ACC
    UI <-->|"REST"| API
    API <--> DB
    H --> ENG
    API --> ENG
    ENG["Shared analysis engine<br/>unpack, inspect, score, compare"]
    KB[("Offline data<br/>CVE database, YARA rules, config rules")] --> ENG
    ENG --> OUT(["Release decision, findings and fixes,<br/>HTML and JSON reports, SBOM"])

    classDef main fill:#0E4B54,stroke:#5FA3AB,stroke-width:1.5px,color:#FFFFFF
    classDef data fill:#D9E4E1,stroke:#0E4B54,stroke-width:1.5px,color:#0A3339
    classDef warn fill:#D9962B,stroke:#8A5A0F,stroke-width:1.5px,color:#1A1E1F
    classDef hold fill:#A01919,stroke:#E08080,stroke-width:1.5px,color:#FFFFFF
    classDef ext fill:#F3F0E7,stroke:#87826F,stroke-width:1.5px,color:#1A1E1F
    class H,API,ENG main
    class IDB,ACC,DB,KB data
    class UI,OUT ext
    style ON fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style LOC fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
```

### How a scan works

```mermaid
flowchart TB
    subgraph S1["1. Prepare"]
        direction LR
        U(["Upload"]) --> C["Check type, size<br/>and SHA-256"] --> X["Unpack safely"]
    end
    subgraph S2["2. Inspect, in parallel"]
        direction TB
        A["CVE matching"]
        Y["YARA rules"]
        S["Secrets scan"]
    end
    subgraph S3["3. Inspect, in order"]
        direction LR
        E["Program (ELF)<br/>analysis"] --> B["Backdoor and<br/>configuration audit"] -.-> ML["ML triage: inactive,<br/>no trained model"]
    end
    subgraph S4["4. Conclude"]
        direction LR
        SB["Component list<br/>and SBOM"] --> CO["Merge related<br/>findings"] --> SC["Risk score<br/>0 to 100"]
    end
    S1 --> S2 --> S3 --> S4
    S4 -->|"complete"| RD(["Release decision"])
    S4 -->|"partial"| CD(["Cannot decide"])
    S1 -->|"cannot be unpacked"| CD

    classDef main fill:#0E4B54,stroke:#5FA3AB,stroke-width:1.5px,color:#FFFFFF
    classDef data fill:#D9E4E1,stroke:#0E4B54,stroke-width:1.5px,color:#0A3339
    classDef warn fill:#D9962B,stroke:#8A5A0F,stroke-width:1.5px,color:#1A1E1F
    classDef hold fill:#A01919,stroke:#E08080,stroke-width:1.5px,color:#FFFFFF
    classDef ext fill:#F3F0E7,stroke:#87826F,stroke-width:1.5px,color:#1A1E1F
    class C,X,A,Y,S,E,B,CO,SC,RD main
    class SB data
    class ML,CD warn
    class U ext
    style S1 fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style S2 fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style S3 fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style S4 fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
```

If one engine fails, the error is recorded and the others still run.

<details>
<summary><b>When a scan counts as partial</b></summary>

A scan is partial, and the decision is **Cannot decide**, when any of these happens: a ZIP entry is password-protected; a SquashFS file system is damaged; a ZIP, TAR, CPIO or GZIP is truncated or damaged; unpacking reaches the zip-bomb, size or file-count limit; program analysis runs out of time or reaches its cap; or an analysis module crashes (including missing or unloadable detection rules). Files stored without read permission are made readable and scanned. If the firmware cannot be unpacked, the scan has no score.

</details>

### What happens when you upload online

```mermaid
%%{init: {"theme": "base", "themeVariables": {"actorBkg": "#0E4B54", "actorTextColor": "#FFFFFF", "actorBorder": "#0A3339", "actorLineColor": "#0A3339", "signalColor": "#0A3339", "signalTextColor": "#1A1E1F", "noteBkgColor": "#D9962B", "noteTextColor": "#1A1E1F", "noteBorderColor": "#0A3339", "labelBoxBkgColor": "#D9E4E1", "labelBoxBorderColor": "#0A3339", "labelTextColor": "#0A3339", "loopTextColor": "#0A3339"}}}%%
sequenceDiagram
    participant B as Browser
    participant S as Online scanner
    participant P as Analysis engine
    rect rgb(243, 240, 231)
    opt signed in
        B->>S: ask for a one-time ticket
        S-->>B: ticket, valid for 60 seconds
    end
    B->>S: scan request (file name, size, ticket)
    Note over S: Check origin, ticket and rate limit
    S-->>B: ready
    loop until the file is sent
        B->>S: firmware data
        S-->>B: received (bytes so far)
    end
    loop while another scan runs
        S-->>B: queued
    end
    S-->>B: started
    S->>P: run the scan
    loop about every second while running
        S-->>B: scan (progress)
    end
    P-->>S: finished
    S-->>B: result
    S-->>B: scan, SBOM and report (compressed)
    S-->>B: done
    alt signed in
        S->>S: result saved in the account
    else visitor
        B->>B: result saved in this browser only
    end
    Note over S: Upload and working files deleted
    end
```

### How the release decision is made

```mermaid
flowchart TB
    IN(["Finished scan"]) --> Q1["Failed, partial, cancelled or without a score?"]
    Q1 -->|"yes"| CD(["Cannot decide"])
    Q1 -->|"no"| Q2["Any Critical finding, or score 75 or more?"]
    Q2 -->|"yes"| HOLD(["Hold release"])
    Q2 -->|"no"| Q3["Any High or Medium finding, or score 25 or more?"]
    Q3 -->|"yes"| FIX(["Release with fixes"])
    Q3 -->|"no"| OK(["Ready to release"])

    classDef main fill:#0E4B54,stroke:#5FA3AB,stroke-width:1.5px,color:#FFFFFF
    classDef data fill:#D9E4E1,stroke:#0E4B54,stroke-width:1.5px,color:#0A3339
    classDef warn fill:#D9962B,stroke:#8A5A0F,stroke-width:1.5px,color:#1A1E1F
    classDef hold fill:#A01919,stroke:#E08080,stroke-width:1.5px,color:#FFFFFF
    classDef ext fill:#F3F0E7,stroke:#87826F,stroke-width:1.5px,color:#1A1E1F
    class IN ext
    class Q1,Q2,Q3 data
    class CD,FIX warn
    class HOLD hold
    class OK main
```

### How two versions are compared

```mermaid
flowchart TB
    O[("Original scan")] --> M["Match findings"]
    P[("Updated scan")] --> M
    M -->|"only in updated"| N(["New"])
    M -->|"in both"| R(["Remaining"])
    M -->|"only in original"| Q["Did the updated scan really cover it?<br/>Scan complete, file count similar, check finished,<br/>and for a CVE, the version is readable"]
    Q -->|"yes"| OK(["Resolved"])
    Q -->|"no"| U(["Unconfirmed"])

    classDef main fill:#0E4B54,stroke:#5FA3AB,stroke-width:1.5px,color:#FFFFFF
    classDef data fill:#D9E4E1,stroke:#0E4B54,stroke-width:1.5px,color:#0A3339
    classDef warn fill:#D9962B,stroke:#8A5A0F,stroke-width:1.5px,color:#1A1E1F
    classDef hold fill:#A01919,stroke:#E08080,stroke-width:1.5px,color:#FFFFFF
    classDef ext fill:#F3F0E7,stroke:#87826F,stroke-width:1.5px,color:#1A1E1F
    class O,P,Q data
    class M,OK main
    class R,U warn
    class N hold
```

**Resolved** means no longer detected, not verified as fixed. A renamed program, or a second copy whose version cannot be read, can still show a missing CVE as Resolved.

### Security by design

Firmware is treated as hostile input at every step, and so is every request.

```mermaid
flowchart TB
    FW(["Untrusted firmware"]) --> GATE
    subgraph GATE["Accept or refuse"]
        direction LR
        G1["File type checked<br/>by content"]
        G2["Rate limits"]
        G3["Session and origin<br/>checked"]
    end
    GATE --> EX
    subgraph EX["Unpack safely"]
        direction TB
        T["Path traversal<br/>blocked"]
        K["Unsafe links<br/>rejected"]
        Z["Size, depth, time and<br/>archive-bomb limits"]
    end
    EX --> AN
    subgraph AN["Analyse safely"]
        direction LR
        A["Read as data,<br/>never executed"] --> MS["Secrets masked<br/>in results"]
    end
    AN --> LOC
    AN --> ON
    subgraph LOC["Local install adds"]
        direction TB
        H1["Read-only container,<br/>all capabilities dropped"]
        H2["Opens on this computer only,<br/>CPU and memory limits"]
    end
    subgraph ON["Online scanner adds"]
        direction TB
        O1["Browsers connect only from our sites,<br/>upload deleted afterwards"]
        O2["Content-Security-Policy<br/>on the website"]
    end

    classDef main fill:#0E4B54,stroke:#5FA3AB,stroke-width:1.5px,color:#FFFFFF
    classDef data fill:#D9E4E1,stroke:#0E4B54,stroke-width:1.5px,color:#0A3339
    classDef warn fill:#D9962B,stroke:#8A5A0F,stroke-width:1.5px,color:#1A1E1F
    classDef hold fill:#A01919,stroke:#E08080,stroke-width:1.5px,color:#FFFFFF
    classDef ext fill:#F3F0E7,stroke:#87826F,stroke-width:1.5px,color:#1A1E1F
    class FW hold
    class T,K,Z,G1,G2,G3 warn
    class A,MS main
    class H1,H2,O1,O2 data
    style GATE fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style EX fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style AN fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style LOC fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
    style ON fill:transparent,stroke:#5FA3AB,stroke-width:1.5px,stroke-dasharray:5 4
```

- **Passwords** are hashed with scrypt; sessions are random tokens in an HttpOnly cookie, stored only as a hash.
- **Two-step sign-in** accepts each code once and stops after five wrong codes in five minutes.
- **Every scan belongs to one account**, and the database query itself filters by owner. Someone else's scan answers exactly like one that does not exist.
- **Attack by attack**, with the test that covers it: [docs/SECURITY.md](docs/SECURITY.md).

Design details: [ARCHITECTURE.md](ARCHITECTURE.md).

## Install

You need Git and Docker with Docker Compose. The first build needs an internet connection; scans after that do not.

```bash
git clone https://github.com/Taraneshwer/AICUXORA-2027.git
cd AICUXORA-2027
docker compose up --build
```

| Open | Address |
|---|---|
| Dashboard | http://localhost:5173 |
| API documentation | http://localhost:8000/docs |

Create an account on the first visit. Both are published on `127.0.0.1` only, so they open only on the computer that runs them. Local uploads can be up to 200 MB by default.

> [!NOTE]
> The newest code is on the [`audit-fixes`](https://github.com/Taraneshwer/AICUXORA-2027/tree/audit-fixes) branch, which is the version on the live site. It adds accounts, OWASP IoT labels, upload checks, locked archives, rate limits, the new design and a fix for images that unpack into several folders. To use it, run `git switch audit-fixes` before `docker compose up --build`.

<details>
<summary><b>Saved data: where it is, backup and reset</b></summary>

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

</details>

<details>
<summary><b>Run without Docker (development)</b></summary>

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

</details>

<details>
<summary><b>REST API and command line</b></summary>

| Method and path | Purpose |
|---|---|
| `GET /api/health`, `GET /api/system/info` | Status, installed tools, limits |
| `GET /api/auth/me`, `POST /api/auth/register`, `/login`, `/logout`, `/password`, `GET /api/auth/mfa`, `POST /api/auth/mfa/setup`, `/enable`, `/disable`, `DELETE /api/auth/account` | Accounts; every route except `/api/health` needs a session |
| `POST /api/scans` | Upload firmware (form field `file`, optional `password` for a locked archive); returns `202`. `415` not firmware, `422` password missing or wrong, `429` too many requests |
| `GET /api/scans`, `GET /api/scans/{id}` | List scans; scan detail (`?severity=`, `?module=`) |
| `GET /api/scans/{id}/progress`, `/metadata`, `/modules`, `/findings` | Progress and details |
| `POST /api/scans/{id}/cancel`, `DELETE /api/scans/{id}` | Cancel or delete a scan |
| `GET /api/scans/{id}/report?format=html\|json\|pdf\|sbom`, `GET /api/scans/{id}/sbom` | Reports and SBOM |
| `POST /api/comparisons` | Compare two saved scans (`original_scan_id`, `updated_scan_id`) |
| `GET`, `DELETE /api/comparisons/{id}`, `GET /api/comparisons/{id}/report` | Comparison results and report |
| `GET /api/stats`, `GET /api/validation/runs` | Totals and validation runs |

```bash
# Sign in once; the session is kept in cookies.txt. Every change needs the X-FirmScope header.
curl -s -c cookies.txt -H "X-FirmScope: 1" -H "Content-Type: application/json" \
  -d '{"username": "<name>", "password": "<password>"}' http://localhost:8000/api/auth/login
curl -s -b cookies.txt -H "X-FirmScope: 1" http://localhost:8000/api/scans -F "file=@samples/firmware.bin"
curl -s -b cookies.txt http://localhost:8000/api/scans/<scan_id>/progress
curl -s -b cookies.txt "http://localhost:8000/api/scans/<scan_id>/report?format=html" -o report.html
```

Command line, inside the backend container:

```bash
docker compose exec backend python -m engine.cli tests/fixtures/mock_rootfs --module all
docker compose exec backend python -m pytest -q -p no:cacheprovider
```

Each account sees only its own scans, comparisons and reports. Scans from before accounts existed go to **the first account that registers**. There is no password recovery. For scripts on your own machine, `FIRMSCOPE_REQUIRE_LOGIN=false` turns accounts off; everyone who can reach the API then sees every scan. Behind an HTTPS proxy, set `FIRMSCOPE_COOKIE_SECURE=true`.

An optional API key can be set with the `AICUXORA_API_KEY` environment variable (for Docker, add it under the backend's `environment` in `docker-compose.yml`); clients then send `X-API-Key`. It is off by default, so enable it before any shared deployment. It is meant for API clients: the dashboard does not send a key, so it stops loading data when a key is set.

By default the API accepts browser requests only from the dashboard's own address (`http://localhost:5173` and `http://127.0.0.1:5173`); set `CORS_ALLOW_ORIGINS` (comma-separated) to change this.

</details>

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

These seven images, and OpenWrt 18.06.2 for x86, were scanned again on 26 December 2026 after the security changes: every finding was identical.

Scan time was about 14 to 30 seconds in our tests.

- **Same router, two versions** (Archer C7 v2, OpenWrt 22.03.7 to 23.05.5): score 83 to 53; 5 resolved, 0 new, 45 remaining, 0 unconfirmed. The resolved items include CVE-2022-30065 (BusyBox) and CVE-2023-28450 (dnsmasq), both matched by package version with a "verify backport" note. Both versions stay on Hold release because stock OpenWrt has an empty root password until first setup.
- **Backdoor indicator:** rule `YARA-BD-003` flags `/usr/bin/shellback` in both IoTGoat images. It is a suspicious indicator that needs manual checking.
- **Unreadable input:** a file of random bytes ended as failed and a truncated image as inconclusive, both with no score.
- **Ground truth** ([results](docs/validation_results.json)): 10 of 10 expected issues found in 4 samples (8 of them in one synthetic sample) and 0 of 3 forbidden findings triggered. This set is too small for an accuracy percentage or a false-positive rate.
- **What was planted** (clean OpenWrt 18.06.2 to IoTGoat, x86): score 91 to 100; 23 new, 9 resolved, 76 remaining.
- **Locked archives:** DVRF gives the same score of 58 plain, as a ZipCrypto or AES ZIP, and as an encrypted 7z.
- **Tests in Docker:** 367 passed, 1 skipped (it needs Node.js) on `audit-fixes`, 26 December 2026.

## Technology

| Part | Built with |
|---|---|
| Analysis engine | Python 3.11, YARA, LIEF, pyelftools, cryptography |
| Unpacking | Binwalk, SquashFS tools, Sasquatch, Jefferson, UBI Reader, 7-Zip, e2fsprogs |
| API and storage | FastAPI, Pydantic, Uvicorn, Jinja2, SQLite; Turso for online accounts |
| Dashboard | React 18, Vite 6, Tailwind CSS 3, Radix UI, TanStack Table |
| Running it | Docker Compose locally; Vercel for the website and the online scanner |

Scans use only local data: `data/cve_db.json`, `data/yara_rules/` and `data/rules.yaml`. An optional updater, started by hand, can fetch more records from NVD (`engine/cve_updater.py`).

## Limitations

- Static analysis cannot see runtime behaviour. A low score is not proof that firmware is secure.
- Firmware encrypted by its maker cannot be read without the maker's key, so the scan gets no score. Archives locked with a password can be scanned.
- There is no email, so a forgotten account password cannot be reset. Recovery codes replace a lost phone, not the password.
- The CVE database is small, and version-based matches cannot always see backported fixes.
- Machine-learning triage has code but no trained model, so it is inactive.

The full list is in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Roadmap

| When | What |
|---|---|
| **Next** | Larger CVE database; more clean and vendor images in the validation set; a camera (CCTV) check profile |
| **Later** | Train and test the ML triage model; binary taint analysis; build-server integration; re-checking saved component lists against new CVEs |
| **Long term** | Testing in an isolated emulator; shared team workspaces |

## Documentation

[Architecture](ARCHITECTURE.md) · [User guide](docs/USER_GUIDE.md) · [Testing](docs/TESTING.md) · [Demonstration guide](docs/DEMO_GUIDE.md) · [Security](docs/SECURITY.md) · [Operations](docs/OPERATIONS.md) · [Team rules](CONTRIBUTING.md) · [Limitations](docs/LIMITATIONS.md) · [Firmware benchmarks](docs/REAL_FIRMWARE_BENCHMARKING.md)

## Team Aerofiesta

Sreekanth · Taraneshwar · Kameshwaran · Megha Ilamurughu · Deepthi · Parikshith

Chennai Institute of Technology
