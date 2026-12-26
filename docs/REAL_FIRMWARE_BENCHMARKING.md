# FirmScope: Real Firmware Benchmarking and Verification Procedure

This document defines the reproducible benchmark procedure for validating AICUXORA 2027 against real-world embedded firmware images (including an unmodified clean baseline).

> **Important:** Firmware binaries are git-ignored under `samples/`. Never commit third-party vendor binaries to the repository.

---

## 1. Benchmark sample set and measured results

Default upload limit: `MAX_UPLOAD_MB=200`. Measured on 24 December 2026 in Docker on WSL2 with a 2 CPU and 2 GB container limit.

| Image file | Processor | Files | Score | Critical / High / Medium / Low / Info | Seconds |
|---|---|---|---|---|---|
| `IoTGoat-x86.img.gz` | x86 | 1,031 | 100 | 3 / 11 / 63 / 22 / 1 | 17.0 |
| `IoTGoat-raspberry-pi2.img` | ARM | 1,011 | 100 | 3 / 12 / 65 / 22 / 0 | 14.0 |
| `DIR-868L_fw_revB_2-05b02_eu_multi_20161117.zip` | ARM | 2,099 | 100 | 3 / 8 / 151 / 91 / 1 | 29.6 |
| `DVRF_v03.bin` | MIPSEL | 235 | 58 | 0 / 4 / 113 / 53 / 1 | 17.5 |
| `openwrt-23.05.5-x86-64-generic-squashfs-combined.img.gz` | x86_64 | 1,069 | 53 | 1 / 0 / 23 / 25 / 1 | 14.1 |
| `openwrt-22.03.7-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin` | MIPS | 1,046 | 83 | 1 / 2 / 23 / 24 / 1 | 18.2 |
| `openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin` | MIPS | 1,051 | 53 | 1 / 0 / 21 / 23 / 1 | 17.5 |

Scan time was about 14 to 30 seconds in our tests. Stock OpenWrt has one Critical finding: the root account has an empty password until first setup.

---

## 2. Obtaining Official Public Samples (Into `samples/`)

### A. Clean OpenWrt (Official OpenWrt Project Release)
```bash
# Example: OpenWrt 23.05.5 x86-64 combined SquashFS image (~12 MB)
curl -fsSL -o samples/openwrt-23.05.5-x86-64-squashfs.img.gz \
  https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-squashfs-combined.img.gz

# Two releases for the same router, used for the version comparison
curl -fsSL -O --output-dir samples \
  https://downloads.openwrt.org/releases/22.03.7/targets/ath79/generic/openwrt-22.03.7-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
curl -fsSL -O --output-dir samples \
  https://downloads.openwrt.org/releases/23.05.5/targets/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
```

### B. OWASP IoTGoat (Official OWASP Release)
Download the official IoTGoat OpenWrt firmware images from the [OWASP IoTGoat Releases](https://github.com/OWASP/IoTGoat/releases) page and place them at:
- `samples/IoTGoat-x86.img.gz` *(keep it gzip-compressed — the unpacked `IoTGoat-x86.img` is 272 MB, over the default 200 MB upload limit)*
- `samples/IoTGoat-raspberry-pi2.img` *(~33 MB)*

### C. DVRF (Damn Vulnerable Router Firmware)
Download `DVRF_v03.bin` from the [praetorian-inc/DVRF](https://github.com/praetorian-inc/DVRF) repository (`Firmware/`) and place it in `samples/`.

### D. D-Link DIR-868L rev B
We used `DIR-868L_fw_revB_2-05b02_eu_multi_20161117.zip`, the copy published with the [FirmAE](https://github.com/pr0v3rbs/FirmAE/releases) dataset. Do not commit or redistribute vendor firmware.

---

## 3. End-to-End Verification Checklist (Per Sample)

With the hardened Docker stack running (`docker compose up --build -d`):

The `curl` commands below need an API without accounts: set `FIRMSCOPE_REQUIRE_LOGIN=false` for the backend. To use an account instead, sign in as shown in the README.

1. **Upload via REST API:**
   ```bash
   curl -s -X POST http://localhost:8000/api/scans -F "file=@samples/<firmware_file>"
   ```
2. **Poll progress until terminal status (`completed` / `partial` / `inconclusive` / `failed`):**
   ```bash
   curl -s http://localhost:8000/api/scans/<scan_id>/progress
   ```
3. **Inspect full scan result, ELF coverage, metadata, and per-module timings:**
   ```bash
   curl -s http://localhost:8000/api/scans/<scan_id>
   curl -s http://localhost:8000/api/scans/<scan_id>/metadata
   curl -s http://localhost:8000/api/scans/<scan_id>/modules
   ```
4. **Export all report formats (HTML, JSON, CycloneDX 1.5 SBOM):**
   ```bash
   curl -s "http://localhost:8000/api/scans/<scan_id>/report?format=html" -o workspace/report-<scan_id>.html
   curl -s "http://localhost:8000/api/scans/<scan_id>/report?format=json" -o workspace/report-<scan_id>.json
   curl -s "http://localhost:8000/api/scans/<scan_id>/sbom" -o workspace/sbom-<scan_id>.cdx.json
   ```
5. **Verify dashboard rendering (`http://localhost:5173`):**
   - Confirm the result shows the score and release decision (no score for failed or inconclusive scans).
   - Confirm findings table filters across all modules and highlights `Verify` badges.
   - Confirm temporary extracted files under `/app/workspace/extracts/<scan_id>` in the backend container were cleaned up.
6. **Run Ground-Truth Validation Runner:**
   ```bash
   docker compose exec backend python -m engine.validation.runner
   ```
