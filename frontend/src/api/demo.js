import * as hosted from "./hosted.js";

/**
 * Data source for the hosted site: scans made in this browser (hosted.js) plus saved API responses from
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

export async function stats() {
  const [saved, mine] = await Promise.all([load(`${ROOT}/stats.json`, NO_DATA), hosted.scans()]);
  const bySeverity = { ...saved.findings_by_severity };
  for (const s of mine) {
    for (const [sev, n] of Object.entries(s.risk_summary?.severity_counts || {})) bySeverity[sev] = (bySeverity[sev] || 0) + n;
  }
  const components = (await Promise.all(mine.map((s) => hosted.detail(s.id)))).map((d) => d?.components?.length || 0);
  return {
    ...saved,
    total_scans: saved.total_scans + mine.length,
    findings_by_severity: bySeverity,
    total_components: components.reduce((a, b) => a + b, saved.total_components),
  };
}

export async function scans(limit) {
  const [data, mine] = await Promise.all([load(`${ROOT}/scans.json`, NO_DATA), hosted.scans()]);
  return { scans: [...mine, ...data.scans].slice(0, limit) };
}

export const scan = async (id) =>
  (await hosted.detail(id)) ||
  load(itemUrl("scans", id, "scan.json"), `Scan '${id}' is not saved on this site or in this browser.`);

export const scanProgress = (id) =>
  load(itemUrl("scans", id, "progress.json"), `Scan '${id}' is not part of this demo.`);

export async function comparisons(limit) {
  const [data, mine] = await Promise.all([load(`${ROOT}/comparisons.json`, NO_DATA), hosted.comparisons()]);
  return { comparisons: [...mine, ...data.comparisons].slice(0, limit) };
}

export const comparison = async (id) =>
  (await hosted.detail(id)) ||
  load(itemUrl("comparisons", id, "comparison.json"), `Comparison '${id}' is not saved on this site or in this browser.`);

/** Opens the saved result for a pair, or runs the comparison engine in the scan service. */
export async function findComparison(originalId, updatedId) {
  const { comparisons: saved } = await comparisons(Infinity);
  const match = saved.find(
    (c) => c.original_scan_id === originalId && c.updated_scan_id === updatedId
  );
  if (!match && hosted.CAN_SCAN) {
    return hosted.compare(...(await Promise.all([scan(originalId), scan(updatedId)])));
  }
  if (!match) {
    throw new Error(
      "This pair has no saved comparison. The demo is read-only, so new comparisons need a local FirmScope install."
    );
  }
  return comparison(match.id);
}

/** PDF rendering needs the API, so the hosted site opens the print-ready HTML report instead. */
export function reportUrl(kind, id, format) {
  const mine = hosted.fileUrl(id, format === "json" ? "json" : "html");
  return mine === undefined ? itemUrl(kind, id, format === "json" ? "report.json" : "report.html") : mine;
}

export function sbomUrl(id) {
  const mine = hosted.fileUrl(id, "sbom");
  return mine === undefined ? itemUrl("scans", id, "sbom.json") : mine;
}

export async function refuse(action) {
  throw new Error(`${action} is not available in this read-only demo. Run FirmScope locally to do this.`);
}
