# FirmScope Testing Guide

## 1. Automated Backend Tests (`pytest`)

Run the full backend test suite (unit, contract, pipeline, security, API, validation, comparison, and backdoor regression tests):

```bash
pytest -q
# inside the Docker container
docker compose exec backend python -m pytest -q -p no:cacheprovider
```

On 26 December 2026, 356 tests passed inside the Docker container and 1 was skipped because it needs Node.js. On Windows 353 passed and 4 were skipped because they need Linux tools or file permissions.

GitHub runs the same suite and the dashboard build on every push to `main` and `audit-fixes` (`.github/workflows/tests.yml`).

Test modules under `tests/`:
- `test_contracts.py` — Canonical Pydantic v2 data models (`Finding`, `ExtractionResult`, `RiskSummary`).
- `test_unit_modules.py` — Individual tests for M1–M9 (extraction, CVE matching, YARA, ELF parsing, backdoor, secrets, ML feature extraction, SBOM, scoring).
- `test_pipeline.py` — End-to-end orchestrator execution on synthetic firmware.
- `test_security.py` — Path traversal, symlinks, archive bombs, timeouts, encrypted/corrupt firmware, malformed ELF, invalid YARA rules.
- `test_api_and_validation.py` — Extended FastAPI endpoints, API key guard, SBOM/HTML/JSON reports, M13 validation persistence.
- `test_audit_regressions.py` — Honest scan states, legacy SQLite compatibility, MBR/ZIP/binwalk/tar extraction fixes, OpenWrt baseline false-positive regressions, JS variable secret filtering.
- `test_surveillance_fixes.py`: partial scans for encrypted ZIP entries, damaged SquashFS, crashed modules and missing rules; separate comparison of similar findings; masking of credentials in evidence.
- `test_comparison.py` — Comparison classifications (`RESOLVED`/`NEW`/`REMAINING`/`UNCONFIRMED`), duplicate handling, incomplete/failed scan guards, component diff, release decision precedence, comparison API & SQLite persistence, and behavioral shellback YARA detection (`YARA-BD-003`).
- `test_auth.py`, `test_hosted_accounts.py`: accounts, sessions and one user's data hidden from another, checked over every registered route.
- `test_intake.py`: refused file types, locked archives, passwords never stored or logged.
- `test_rate_limit.py`, `test_hardening.py`: request limits and the attacks listed in `docs/SECURITY.md`.
- `test_rootfs_selection.py`, `test_owasp_iot.py`, `test_report_print_button.py`, `test_backup.py`: root folder choice, OWASP labels, the Print button, backup and restore.

## 2. Frontend Production Build (the frontend is JavaScript with JSX)

```bash
cd frontend
npm install
npm run build
```

## 3. Docker Validation

```bash
docker compose config
docker compose up --build
```

Verify:
- `GET http://localhost:8000/api/health` returns `{"status": "ok", ...}`
- `http://localhost:5173` loads the FirmScope dashboard with `API: Online`

## 4. Ground-Truth Validation Runner

```bash
python -m engine.validation.runner
```

In Docker, put the sample files in `samples/` (`IoTGoat-x86.img.gz`, `DVRF_v03.bin`, and a stock OpenWrt image named `openwrt-control.bin`) and run:

```bash
docker compose exec backend python -m engine.validation.runner
```

The latest output is recorded in `docs/validation_results.json`: 4 samples (1 synthetic, 3 real images), all 4 unpacked, 10 of 10 expected issues found, 0 of 3 forbidden findings triggered. The set is too small for an accuracy percentage, and no false-positive rate can be claimed from it. Firmware benchmark instructions are in `docs/REAL_FIRMWARE_BENCHMARKING.md`.
