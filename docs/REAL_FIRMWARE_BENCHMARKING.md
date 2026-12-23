# AICUXORA 2027 — Real Firmware Benchmarking & Verification Procedure

This document defines the reproducible benchmark procedure for validating AICUXORA 2027 against real-world embedded firmware images (including an unmodified clean baseline).

> **Important:** Firmware binaries are git-ignored under `samples/`. Never commit third-party vendor binaries to the repository.

---

## 1. Benchmark Sample Set & Upload-Limit Compatibility

Default API upload limit: **`MAX_UPLOAD_MB=200`** (configurable via environment variable in `docker-compose.yml` or `.env`).

| Sample | Target Architecture | Container / Filesystem | Typical Size | Compatible with `200 MB` Default Limit? | Expected Benchmark Outcome |
|---|---|---|---|---|---|
| **OWASP IoTGoat** (`IoTGoat-x86.img.gz` or `IoTGoat-raspberry-pi2.img`) | `x86` / `ARM` | MBR disk image + SquashFS (OpenWrt-based) | `IoTGoat-x86.img.gz`: ~8.7 MB (**unpacked `.img` is 272 MB**); `IoTGoat-raspberry-pi2.img`: ~33 MB | **Use `.img.gz` for x86** (unpacked `IoTGoat-x86.img` is 272 MB, which exceeds the 200 MB default upload limit — upload `IoTGoat-x86.img.gz` directly so AICUXORA decompresses it safely); Pi 2 `.img` (~33 MB) fits directly | `EXTRACTED`, `COMPLETED`, `Critical` / `High` risk (hardcoded/weak root credentials, Telnet/Dropbear misconfigs, outdated BusyBox/OpenSSL/dnsmasq CVEs, private keys) |
| **DVRF** (`DVRF_v05.bin`, Linksys E1550) | `MIPSEL` | Broadcom TRX (`HDR0`) + vendor LZMA SquashFS | ~7.75 MB | **Yes** | `EXTRACTED` (requires `sasquatch` + TRX carving in Docker/WSL2), `COMPLETED`, `High` / `Critical` risk (outdated MIPS BusyBox/OpenSSL/uClibc + vulnerable binaries) |
| **D-Link DIR-868L** (e.g., Rev A/B `.bin`) | `ARM` | SEAMA / TRX or **D-Link SHRS encrypted** | ~10–25 MB | **Yes** | Unencrypted SEAMA/TRX revisions extract rootfs; **SHRS-encrypted revisions** MUST fail honestly (`status=failed`, `risk_score=null`, `risk_rating=Failed`, NEVER `0 / Low Risk`) |
| **Clean OpenWrt** (official stock SquashFS `sysupgrade.bin` / `combined-squashfs.img.gz`, e.g., `openwrt-23.05.x` or `24.10.x`) | `x86_64` / `MIPS` / `ARM` | Standard SquashFS / MBR + SquashFS | ~8–25 MB | **Yes** | `EXTRACTED`, `COMPLETED`, **0 backdoor/credential false positives**, **0 ABI-filename CVE false positives**, **0 UCI `option key '/etc/uhttpd.key'` secret false positives**. (Note: stock OpenWrt may still report legitimate hardening info or real upstream CVEs depending on exact release date.) |

---

## 2. Obtaining Official Public Samples (Into `samples/`)

### A. Clean OpenWrt (Official OpenWrt Project Release)
```bash
# Example: OpenWrt 23.05.5 x86-64 combined SquashFS image (~12 MB)
curl -fsSL -o samples/openwrt-23.05.5-x86-64-squashfs.img.gz \
  https://downloads.openwrt.org/releases/23.05.5/targets/x86/64/openwrt-23.05.5-x86-64-generic-squashfs-combined.img.gz

# Example: OpenWrt 23.05.5 MIPS ath79 sysupgrade SquashFS image (~6 MB)
curl -fsSL -o samples/openwrt-23.05.5-mips-squashfs.bin \
  https://downloads.openwrt.org/releases/23.05.5/targets/ath79/generic/openwrt-23.05.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin
```

### B. OWASP IoTGoat (Official OWASP Release)
Download the official IoTGoat OpenWrt firmware images from the [OWASP IoTGoat Releases](https://github.com/OWASP/IoTGoat/releases) page and place them at:
- `samples/IoTGoat-x86.img.gz` *(keep it gzip-compressed — the unpacked `IoTGoat-x86.img` is 272 MB, over the default 200 MB upload limit)*
- `samples/IoTGoat-raspberry-pi2.img` *(~33 MB)*

### C. DVRF (Damn Vulnerable Router Firmware)
Download `DVRF_v05.bin` from the [b1ack0wl/DVRF](https://github.com/b1ack0wl/DVRF) repository and place it at:
- `samples/DVRF_v05.bin`

### D. D-Link DIR-868L
Obtain an official vendor firmware `.bin` from D-Link support archives and place it at:
- `samples/DIR-868L.bin`

---

## 3. End-to-End Verification Checklist (Per Sample)

With the hardened Docker stack running (`docker-compose up --build -d`):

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
   - Confirm risk gauge displays exact score/rating (or `N/A — Inconclusive` / `Assessment Failed` for failed/inconclusive scans).
   - Confirm findings table filters across all modules and highlights `Verify` badges.
   - Confirm temporary extracted files under `workspace/extracts/<scan_id>` were automatically cleaned up.
6. **Run Ground-Truth Validation Runner:**
   ```bash
   python -m engine.validation.runner
   ```
