# FirmScope Demonstration Guide

Follow these steps to demonstrate **FirmScope** end-to-end.

## 1. Launch Application

### Option A: Docker Compose (Full Toolchain)
```bash
docker compose up --build
```
`docker compose down -v` deletes all saved scans, so do not run it between preparation and the demo.

### Option B: Local Development
```bash
# Terminal 1
uvicorn api.main:app --host 127.0.0.1 --port 8000
# Terminal 2
cd frontend && npm run dev
```

Open **`http://localhost:5173`** in a browser and create an account. Prepare the scans with the same account you will use in the demo: another account does not see them.

## 2. Walkthrough Flow (5 to 8 minutes)

Scan the images before the demo, so that the comparison and reports are ready. Scans took about 14 to 30 seconds in our tests.

1. **System:** show the API status, CVE database (34 CVEs in 16 components), 10 YARA rule groups, extraction tools, limits and ML triage shown as inactive.
2. **Scans, vulnerable firmware:** upload `IoTGoat-x86.img.gz` (keep it compressed; the unpacked image is over the 200 MB limit) or `IoTGoat-raspberry-pi2.img`. Show the progress, then the result: **Fix first**, score 100, **Hold release**, 1,031 files (x86) or 1,011 (Pi 2). Open the `YARA-BD-003` finding on `/usr/bin/shellback`; say that it is a suspicious indicator that needs manual checking.
3. **Scans, two versions of the same router firmware:** upload the OpenWrt 22.03.7 and then 23.05.5 Archer C7 v2 sysupgrade images.
4. **Compare:** original = 22.03.7, updated = 23.05.5. Show score 83 to 53, 5 resolved, 0 new, 45 remaining, 0 unconfirmed. Say that resolved means no longer detected, not verified as fixed. The resolved CVE-2022-30065 (BusyBox) and CVE-2023-28450 (dnsmasq) were matched by package version and carry a "verify backport" note. Both stay on Hold release because stock OpenWrt has an empty root password until first setup.
5. **Components and Reports:** show the component list, use **Download SBOM** and open an HTML report.
6. **Private accounts:** in a second browser, create another account and show that the first user's scans are not visible, not even through a direct link.
7. **Wrong and locked files:** upload a PDF renamed to `.bin`, which is refused, then a password-protected ZIP of a firmware image, which asks for its password.
8. **Unreadable input:** upload a file of random bytes. The scan ends as failed with no score, and the decision is **Cannot decide**.

Only demonstrate with firmware you are allowed to analyse.
