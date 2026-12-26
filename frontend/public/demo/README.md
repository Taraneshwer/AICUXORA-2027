# Demo data

The hosted site has no `/api`. Its sample scans are saved API responses in this
folder. New scans run in the scan service set by `VITE_SCANNER_URL` (`api/hosted.py`)
and are kept in the visitor's browser. Without that variable the site is read-only.

**Only real scan exports belong here.** Do not write or edit these files by hand.
Until an export is added, the demo says that it contains no saved scans.

## Create the files

Run the scans locally with an API started with `FIRMSCOPE_REQUIRE_LOGIN=false` (the script does not sign in), then, from `frontend/`:

```bash
npm run export-demo                                          # every finished scan
npm run export-demo -- --scans <id>,<id> --comparisons <id>  # a selection
```

`--api <url>` changes the API address (default `http://localhost:8000`). Each run
replaces the previous export. The script removes the scanning machine's folder
paths from the system information and lists any other file that seems to contain
such a path. Check those, and the evidence text in the scans, before publishing.

Then build with the flag and look at the result:

```bash
VITE_DEMO_MODE=true npm run build && npm run preview          # bash
$env:VITE_DEMO_MODE="true"; npm run build; npm run preview    # PowerShell
```

## Layout

Every JSON file is the unmodified API response unless noted.

| File | Source |
|---|---|
| `health.json` | `GET /api/health` |
| `system-info.json` | `GET /api/system/info`, without `cve_database.path`, `yara.rules_dir` and `ml_triage.models_dir` |
| `stats.json` | Same fields as `GET /api/stats`, computed over the exported scans only |
| `scans.json` | `GET /api/scans`, exported scans only: `{ "scans": [...] }` |
| `comparisons.json` | `GET /api/comparisons`, exported comparisons only: `{ "comparisons": [...] }` |
| `manifest.json` | Export time, FirmScope version, and the ID, file name, SHA-256 and status of each scan. For people; the UI does not read it |
| `scans/<id>/scan.json` | `GET /api/scans/<id>` |
| `scans/<id>/progress.json` | `GET /api/scans/<id>/progress` |
| `scans/<id>/metadata.json` | `GET /api/scans/<id>/metadata` |
| `scans/<id>/modules.json` | `GET /api/scans/<id>/modules` |
| `scans/<id>/sbom.json` | `GET /api/scans/<id>/sbom`. Missing when the scan has no SBOM |
| `scans/<id>/report.html` | `GET /api/scans/<id>/report?format=html` |
| `scans/<id>/report.json` | `GET /api/scans/<id>/report?format=json` |
| `comparisons/<id>/comparison.json` | `GET /api/comparisons/<id>` |
| `comparisons/<id>/report.html` | `GET /api/comparisons/<id>/report?format=html` |
| `comparisons/<id>/report.json` | `GET /api/comparisons/<id>/report?format=json` |

## What differs from a local install

- Upload, cancel and delete are off, with an explanation.
- Compare opens a saved comparison if that exact pair was exported. Other pairs cannot be compared.
- PDF links open the print-ready HTML report.
