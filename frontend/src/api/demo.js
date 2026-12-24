/**
 * Read-only data source for the hosted demo. Serves saved API responses from
 * public/demo/ in exactly the shapes the live API returns. The files are written
 * by scripts/export-demo.mjs from real scans; the layout is in public/demo/README.md.
 */
const ROOT = `${import.meta.env.BASE_URL}demo`;

const itemUrl = (kind, id, file) => `${ROOT}/${kind}/${encodeURIComponent(id)}/${file}`;

async function load(url, missing) {
  const res = await fetch(url);
  // Some static hosts answer an unknown path with index.html and status 200.
  const isJson = (res.headers.get("content-type") || "").includes("json");
  if (!res.ok || !isJson) throw new Error(missing);
  return res.json();
}

const NO_DATA = "This demo build does not contain any saved scans yet.";

export const health = () => load(`${ROOT}/health.json`, NO_DATA);
export const systemInfo = () => load(`${ROOT}/system-info.json`, NO_DATA);
export const stats = () => load(`${ROOT}/stats.json`, NO_DATA);

export async function scans(limit) {
  const data = await load(`${ROOT}/scans.json`, NO_DATA);
  return { scans: data.scans.slice(0, limit) };
}

export const scan = (id) =>
  load(itemUrl("scans", id, "scan.json"), `Scan '${id}' is not part of this demo.`);

export const scanProgress = (id) =>
  load(itemUrl("scans", id, "progress.json"), `Scan '${id}' is not part of this demo.`);

export async function comparisons(limit) {
  const data = await load(`${ROOT}/comparisons.json`, NO_DATA);
  return { comparisons: data.comparisons.slice(0, limit) };
}

export const comparison = (id) =>
  load(itemUrl("comparisons", id, "comparison.json"), `Comparison '${id}' is not part of this demo.`);

/** The demo cannot run the comparison engine, but it can open a saved result for the same pair. */
export async function findComparison(originalId, updatedId) {
  const { comparisons: saved } = await comparisons(Infinity);
  const match = saved.find(
    (c) => c.original_scan_id === originalId && c.updated_scan_id === updatedId
  );
  if (!match) {
    throw new Error(
      "This pair has no saved comparison. The demo is read-only, so new comparisons need a local FirmScope install."
    );
  }
  return comparison(match.id);
}

/** PDF rendering needs the API, so the demo opens the print-ready HTML report instead. */
export const reportUrl = (kind, id, format) =>
  itemUrl(kind, id, format === "json" ? "report.json" : "report.html");

export const sbomUrl = (id) => itemUrl("scans", id, "sbom.json");

export async function refuse(action) {
  throw new Error(`${action} is not available in this read-only demo. Run FirmScope locally to do this.`);
}
