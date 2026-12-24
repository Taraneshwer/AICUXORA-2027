# FirmScope Testing Guide

## 1. Automated Backend Tests (`pytest`)

Run the full backend test suite (unit, contract, pipeline, security, API, validation, comparison, and backdoor regression tests):

```bash
pytest -q
```

Test modules under `tests/`:
- `test_contracts.py` — Canonical Pydantic v2 data models (`Finding`, `ExtractionResult`, `RiskSummary`).
- `test_unit_modules.py` — Individual tests for M1–M9 (extraction, CVE matching, YARA, ELF parsing, backdoor, secrets, ML feature extraction, SBOM, scoring).
- `test_pipeline.py` — End-to-end orchestrator execution on synthetic firmware.
- `test_security.py` — Path traversal, symlinks, archive bombs, timeouts, encrypted/corrupt firmware, malformed ELF, invalid YARA rules.
- `test_api_and_validation.py` — Extended FastAPI endpoints, API key guard, SBOM/HTML/JSON reports, M13 validation persistence.
- `test_audit_regressions.py` — Honest scan states, legacy SQLite compatibility, MBR/ZIP/binwalk/tar extraction fixes, OpenWrt baseline false-positive regressions, JS variable secret filtering.
- `test_comparison.py` — Comparison classifications (`RESOLVED`/`NEW`/`REMAINING`/`UNCONFIRMED`), duplicate handling, incomplete/failed scan guards, component diff, release decision precedence, comparison API & SQLite persistence, and behavioral shellback YARA detection (`YARA-BD-003`).

## 2. Frontend Production Build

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

Latest real execution output is recorded in `docs/validation_results.json`. Real firmware benchmark instructions are documented in `docs/REAL_FIRMWARE_BENCHMARKING.md`.
