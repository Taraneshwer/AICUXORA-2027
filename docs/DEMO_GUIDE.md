# FirmScope Demonstration Guide

Follow these steps to demonstrate **FirmScope** end-to-end.

## 1. Launch Application

### Option A: Docker Compose (Full Toolchain)
```bash
docker compose up --build
```
### Option B: Local Development
```bash
# Terminal 1
uvicorn api.main:app --host 127.0.0.1 --port 8000
# Terminal 2
cd frontend && npm run dev
```

Open **`http://localhost:5173`** in a browser.

## 2. Walkthrough Flow (5–8 Minutes)

1. **System Health (`System Health` tab):**
   - Confirm `API: Online`, offline CVE DB version, 10 active YARA rule groups, extraction utilities, upload/extraction limits, and transparent `ML Triage: Inactive (No Trained Model)` status.
2. **Upload Vulnerable Firmware (`Firmware Scans` tab):**
   - Upload `samples/IoTGoat-x86.img.gz` (~8.7 MB — do not upload the unpacked 272 MB `.img` file) or `samples/IoTGoat-raspberry-pi2.img`.
   - Observe live upload progress bar, automatic SHA-256 computation, and 1.5s live stage polling across Extraction, CVE, YARA, Secret, Binary, Backdoor, SBOM, and Scoring.
   - Show the resulting `100/100 Critical Risk`, **Release Decision: Hold release**, extracted file count (`1031` for x86 / `1011` for Pi 2), and expandable Findings Table — highlight the `HIGH` suspicious backdoor indicator (`YARA-BD-003`) on `/usr/bin/shellback` marked `Manual Verification Required`.
3. **Upload Clean Baseline Firmware (`Firmware Scans` tab):**
   - Upload `samples/openwrt-23.05.5-x86-64-squashfs.img.gz`.
   - Point out that stock OpenWrt completes cleanly (`53/100`), with zero High/CVE/YARA/secret false alarms and one genuine factory-default Critical finding (`/etc/shadow` empty `root::` password until first boot).
4. **Firmware Comparison (`Firmware Comparison` tab):**
   - Select **Original** = `IoTGoat-x86.img.gz` and **Updated** = `openwrt-23.05.5-x86-64-squashfs.img.gz` (or two builds of your target device).
   - Click **Compare** — demonstrate instant reuse of persisted scan results, risk score delta, **NEW / UNCONFIRMED / REMAINING / RESOLVED** buckets, component version diffs, and open the **Comparison HTML Report**.
5. **SBOM & Reports (`Components / SBOM` and `Reports` tabs):**
   - Inspect detected components with CPE/PURL and linked CVEs, download the **CycloneDX 1.5** `.cdx.json` SBOM, and open a print-ready **FirmScope HTML Security Report**.
6. **Honest Handling of Incomplete / Encrypted Firmware:**
   - Upload an encrypted or unsupported binary — show that FirmScope refuses to display `0/100 Low Risk` and instead marks the scan `FAILED` / `INCONCLUSIVE` with **Release Decision: Cannot decide**.
