#!/usr/bin/env node
/**
 * Export real scans from a running FirmScope API into the static files the
 * read-only demo build serves. File layout: public/demo/README.md.
 *
 *   node scripts/export-demo.mjs --api http://localhost:8000
 *   node scripts/export-demo.mjs --scans <id>,<id> --comparisons <id>
 *
 * Options
 *   --api <url>           API base URL (default http://localhost:8000)
 *   --scans <ids>         only these scans, comma separated (default: every finished scan)
 *   --comparisons <ids>   only these comparisons (default: every one whose two scans are exported)
 *   --out <dir>           output folder (default public/demo)
 *
 * If the API uses a key, set AICUXORA_API_KEY in the environment.
 */
import { mkdir, readdir, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const FINISHED = new Set(["completed", "partial", "inconclusive", "failed"]);
const OWNED = ["scans", "comparisons", "health.json", "system-info.json", "stats.json", "scans.json", "comparisons.json", "manifest.json"];
const LIST_LIMIT = 200;

const { values: args } = parseArgs({
  options: {
    api: { type: "string", default: "http://localhost:8000" },
    scans: { type: "string" },
    comparisons: { type: "string" },
    out: { type: "string", default: fileURLToPath(new URL("../public/demo", import.meta.url)) },
  },
});

const base = `${args.api.replace(/\/+$/, "")}/api`;
const apiKey = process.env.AICUXORA_API_KEY;

async function get(route, { optional = false } = {}) {
  const res = await fetch(base + route, { headers: apiKey ? { "X-API-Key": apiKey } : {} });
  if (optional && res.status === 404) return null;
  if (!res.ok) throw new Error(`GET ${route} returned HTTP ${res.status}`);
  return res;
}
const getJson = async (route, opts) => (await get(route, opts))?.json() ?? null;
const getText = async (route) => (await get(route)).text();

/** Paths of the scanning machine have no place on a public site. */
function dropHostPaths(info) {
  const { path: _db, ...cve_database } = info.cve_database ?? {};
  const { rules_dir: _rules, ...yara } = info.yara ?? {};
  const { models_dir: _models, ...ml_triage } = info.ml_triage ?? {};
  return { ...info, cve_database, yara, ml_triage };
}

function select(all, wanted, kind) {
  if (!wanted) return all;
  const ids = wanted.split(",").map((s) => s.trim()).filter(Boolean);
  const missing = ids.filter((id) => !all.some((item) => item.id === id));
  if (missing.length) throw new Error(`These ${kind} cannot be exported (not found or not finished): ${missing.join(", ")}`);
  return all.filter((item) => ids.includes(item.id));
}

/** Same fields as GET /api/stats, computed over the exported scans only. */
function statsFor(details, comparisonCount) {
  const tally = (values) => values.reduce((acc, v) => ({ ...acc, [v]: (acc[v] ?? 0) + 1 }), {});
  const findings = details.flatMap((d) => d.findings);
  const scores = details.map((d) => d.risk_score).filter((s) => typeof s === "number");
  return {
    total_scans: details.length,
    scans_by_status: tally(details.map((d) => d.status)),
    total_findings: findings.length,
    findings_by_severity: tally(findings.map((f) => f.severity)),
    findings_by_module: tally(findings.map((f) => f.module)),
    average_risk_score: scores.length ? Math.round((scores.reduce((a, b) => a + b, 0) / scores.length) * 100) / 100 : null,
    total_components: details.reduce((n, d) => n + (d.components?.length ?? 0), 0),
    total_comparisons: comparisonCount,
  };
}

// Collect everything before touching the output folder, so a failed run keeps the old export.
const files = new Map();
const add = (name, content) => files.set(name, typeof content === "string" ? content : JSON.stringify(content));

const [health, info, scanList, comparisonList] = await Promise.all([
  getJson("/health"),
  getJson("/system/info"),
  getJson(`/scans?limit=${LIST_LIMIT}`),
  getJson(`/comparisons?limit=${LIST_LIMIT}`),
]);

const scans = select(scanList.scans.filter((s) => FINISHED.has(s.status)), args.scans, "scans");
if (scans.length === 0) throw new Error("The API has no finished scans to export.");
const scanIds = new Set(scans.map((s) => s.id));
const comparisons = select(
  comparisonList.comparisons.filter((c) => scanIds.has(c.original_scan_id) && scanIds.has(c.updated_scan_id)),
  args.comparisons,
  "comparisons (both of their scans must be exported too)"
);

const details = [];
for (const { id, filename } of scans) {
  const dir = `scans/${id}`;
  const [detail, progress, metadata, modules, sbom, html, json] = await Promise.all([
    getJson(`/scans/${id}`),
    getJson(`/scans/${id}/progress`),
    getJson(`/scans/${id}/metadata`),
    getJson(`/scans/${id}/modules`),
    getJson(`/scans/${id}/sbom`, { optional: true }),
    getText(`/scans/${id}/report?format=html`),
    getText(`/scans/${id}/report?format=json`),
  ]);
  details.push(detail);
  add(`${dir}/scan.json`, detail);
  add(`${dir}/progress.json`, progress);
  add(`${dir}/metadata.json`, metadata);
  add(`${dir}/modules.json`, modules);
  if (sbom) add(`${dir}/sbom.json`, sbom);
  add(`${dir}/report.html`, html);
  add(`${dir}/report.json`, json);
  console.log(`scan        ${id}  ${filename} (${detail.status}, ${detail.findings.length} findings)`);
}

for (const { id, original_filename, updated_filename } of comparisons) {
  const [detail, html, json] = await Promise.all([
    getJson(`/comparisons/${id}`),
    getText(`/comparisons/${id}/report?format=html`),
    getText(`/comparisons/${id}/report?format=json`),
  ]);
  add(`comparisons/${id}/comparison.json`, detail);
  add(`comparisons/${id}/report.html`, html);
  add(`comparisons/${id}/report.json`, json);
  console.log(`comparison  ${id}  ${original_filename} -> ${updated_filename}`);
}

add("health.json", health);
add("system-info.json", dropHostPaths(info));
add("stats.json", statsFor(details, comparisons.length));
add("scans.json", { scans });
add("comparisons.json", { comparisons });
add("manifest.json", {
  exported_at: new Date().toISOString(),
  firmscope_version: info.version,
  scans: scans.map(({ id, filename, sha256, status }) => ({ id, filename, sha256, status })),
  comparisons: comparisons.map((c) => c.id),
});

// Catches C:\Users\..., /home/... and /root/... style paths. Firmware contains some of
// these legitimately (/root), so this only reports; a person has to judge.
const HOST_PATH = /[A-Za-z]:\\{1,2}(?:Users|Windows|Program)[^"<\s]*|\/(?:home|Users|mnt\/[a-z])\/[^"<\s]*|\/app\/(?:data|workspace)[^"<\s]*/;
const suspicious = [...files].flatMap(([name, text]) => {
  const hit = text.match(HOST_PATH);
  return hit ? [`  ${name}: ${hit[0].slice(0, 100)}`] : [];
});

await mkdir(args.out, { recursive: true });
for (const entry of await readdir(args.out)) {
  if (OWNED.includes(entry)) await rm(path.join(args.out, entry), { recursive: true });
}
let bytes = 0;
for (const [name, text] of files) {
  const target = path.join(args.out, name);
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, text);
  bytes += Buffer.byteLength(text);
}

console.log(`\nWrote ${files.size} files (${(bytes / 1024 / 1024).toFixed(1)} MB) to ${args.out}`);
if (suspicious.length) {
  console.log("\nCheck these before publishing. They may contain paths from the scanning machine:");
  console.log(suspicious.join("\n"));
}
