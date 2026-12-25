# FirmScope — Known Limitations & Scope

FirmScope prioritizes correctness, honesty, and safety over inflated claims. Users and evaluators should be aware of the following technical limitations:

1. **Static Analysis Only (No Firmware Execution):**
   - FirmScope never executes extracted firmware binaries on the host or inside QEMU. Runtime-only vulnerabilities, dynamic configuration states generated at boot, and obfuscated runtime payloads are outside static analysis scope.
2. **Encrypted & Proprietary Firmware Containers:**
   - A scan is partial, and the decision is **Cannot decide**, when any of these happens: a ZIP entry is password-protected; a SquashFS file system is damaged; a ZIP, TAR, CPIO or GZIP is truncated or damaged; unpacking reaches the zip-bomb, size or file-count limit; program analysis runs out of time or reaches its cap; or an analysis module crashes (including missing or unloadable detection rules). Files stored without read permission are made readable and scanned.
   - Firmware images protected with vendor encryption (e.g., D-Link `SHRS` headers) cannot be unpacked without the vendor decryption key. FirmScope reports these honestly as `FAILED` with **Release Decision: Cannot decide** rather than producing a misleading zero-risk result.
3. **Host OS Extraction Tool Availability:**
   - Standard archives (`zip`, `tar`, `gzip`, `bzip2`, `xz`, `cpio`) and MBR/TRX/offset carving work natively in Python on Windows, macOS, and Linux.
   - Extracting SquashFS, non-standard vendor LZMA SquashFS (`shsq`, e.g. `DVRF_v03.bin`), JFFS2, UBIFS, and EXT filesystems requires Linux utilities (`unsquashfs`, `sasquatch`, `jefferson`, `ubireader_extract_files`, `debugfs`, `binwalk`). Use **Docker Compose** or **WSL2** on Windows hosts.
4. **Suspicious Indicators & CVE Verification:**
   - Every YARA result is marked as needing manual verification, in the dashboard and in the reports.
   - YARA backdoor matches (including `YARA-BD-003` behavioral bind/reverse-shell binary detection) indicate suspicious traits requiring manual reverse engineering — they do not constitute cryptographic proof of malicious intent.
   - Upstream CVE matching compares detected component versions against the offline CVE database and cannot always detect silent vendor backport patches; findings are marked with confidence scores and verification flags accordingly.
   - In a comparison, Resolved means no longer detected in the updated firmware, not verified as fixed. A missing CVE is reported as Unconfirmed when the component is still present but no copy has a readable version. A renamed program, or a second copy whose version cannot be read, can still show a missing CVE as Resolved.
   - A file that was moved shows as Resolved plus New in a comparison.
   - The CVE database holds 34 CVEs in 16 components, so a clean result does not prove safety.
5. **ML Binary Triage Status (planned feature, under "Later" on the roadmap):**
   - The M7 ML triage pipeline (`engine/ml_triage/`) provides complete 20-feature ELF extraction, training, evaluation, and model management infrastructure, but **no pre-trained production model is bundled** because no verified labelled embedded-malware dataset is shipped in the repository. ML triage transparently reports `Inactive (No Trained Model)` and does not fabricate predictions.
   - Binary taint analysis is also planned and not built. Radare2 is an optional hook and is not in the Docker image.
6. **No PDF in the Docker image:**
   - WeasyPrint is not installed, so `format=pdf` returns the print-styled HTML report with the header `X-Report-Fallback: html-print`. Use the browser's print function to save a PDF.
7. **Default Upload Limit (`200 MB`):**
   - Default `MAX_UPLOAD_MB` is `200`. Uncompressed sparse disk images exceeding 200 MB (such as unpacked `IoTGoat-x86.img` at `272 MB`) should be uploaded compressed (`.img.gz`), or `MAX_UPLOAD_MB` can be raised in `docker-compose.yml` / environment variables.
8. **Single-Node SQLite Persistence:**
   - Current persistence uses local SQLite behind `BaseScanRepository` (`api/database.py`), suited for single-node offline lab/workstation deployments. High-concurrency multi-worker deployments would require implementing a PostgreSQL repository and external task queue (e.g., Celery/Redis).
9. **Deleting Saved Data:**
   - In Docker, saved scans are in the `workspace` volume. `docker compose down -v` deletes them all.
10. **Small Validation Set:**
   - 4 samples (1 synthetic, 3 real images). 8 of the 10 expected issues come from the synthetic sample and 2 from the three real images. No accuracy percentage or false-positive rate is claimed.
11. **Cancelling and Restarts:**
    - Cancelling can take up to about 2 minutes while a file is being unpacked.
    - A scan interrupted by a server restart is marked failed and has to be uploaded again.
12. **Online version:**
   - Uploads are limited to 64 MB, one scan runs at a time, and each connection has 270 seconds including the upload. About 512 MB of temporary disk is available, so very large images need a local install.
   - Results exist only in the visitor's browser. Clearing the browser's site data deletes them.
   - It runs on a free hosting plan with a monthly usage limit and has no user accounts. Use a local install for confidential firmware.
13. **Choosing the Root Folder:**
   - Some images unpack into several folders and FirmScope can pick the parent folder as the root. File paths then start with a folder such as `/squashfs-root-0/`, checks that expect `/etc/shadow` can miss findings, and a comparison lists the same finding as both Resolved and New. This was seen with OpenWrt 23.05.5 for the GL.iNet GL-B1300. Check the paths before relying on such a result.
