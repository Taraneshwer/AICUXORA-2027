import * as demo from "./demo.js";
import * as hosted from "./hosted.js";
import { SIGNED_OUT, WRITE_HEADERS } from "./auth.js";

const API_BASE = "/api";

/** True in the hosted build (VITE_DEMO_MODE=true), which has no local API. See public/demo/README.md. */
export const DEMO_MODE = import.meta.env.VITE_DEMO_MODE === "true";

/** False only in a hosted build without a scan service (VITE_SCANNER_URL). */
export const CAN_SCAN = !DEMO_MODE || hosted.CAN_SCAN;

/** Upload limit of the hosted scanner; a local install reports its own. */
export const HOSTED_MAX_UPLOAD_MB = hosted.MAX_UPLOAD_MB;

/** Why a scan or comparison cannot be deleted, or false. The saved samples are part of the site. */
export const deleteBlocked = (item) => DEMO_MODE && !item.mine && "This is a saved sample and cannot be deleted.";

/** fetch for the local API; tells the app when the session has ended. */
async function call(url, options) {
  const res = await fetch(url, options);
  if (res.status === 401) window.dispatchEvent(new Event(SIGNED_OUT));
  return res;
}

async function parseError(res, fallback) {
  try {
    const data = await res.json();
    return data.detail || fallback;
  } catch {
    return fallback;
  }
}

export async function fetchHealth() {
  if (DEMO_MODE) return demo.health();
  const res = await call(`${API_BASE}/health`);
  if (!res.ok) throw new Error("Backend unreachable");
  return res.json();
}

export async function fetchSystemInfo() {
  if (DEMO_MODE) return demo.systemInfo();
  const res = await call(`${API_BASE}/system/info`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load system info"));
  return res.json();
}

export async function fetchStats() {
  if (DEMO_MODE) return demo.stats();
  const res = await call(`${API_BASE}/stats`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load statistics"));
  return res.json();
}

/**
 * Upload firmware image using XMLHttpRequest so callers can display real upload progress.
 */
export function uploadFirmware(file, onProgress, password = "") {
  if (DEMO_MODE) return hosted.CAN_SCAN ? hosted.upload(file, onProgress, password) : demo.refuse("Uploading firmware");
  return new Promise((resolve, reject) => {
    const formData = new FormData();
    formData.append("file", file);
    if (password) formData.append("password", password);

    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE}/scans`);
    Object.entries(WRITE_HEADERS).forEach(([name, value]) => xhr.setRequestHeader(name, value));

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && typeof onProgress === "function") {
        onProgress(Math.round((evt.loaded / evt.total) * 100));
      }
    };

    xhr.onload = () => {
      let body = null;
      try {
        body = JSON.parse(xhr.responseText);
      } catch {
        body = null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(body);
      } else {
        if (xhr.status === 401) window.dispatchEvent(new Event(SIGNED_OUT));
        const detail = typeof body?.detail === "string" ? body.detail : `Upload failed (HTTP ${xhr.status})`;
        reject(Object.assign(new Error(detail), { code: body?.code }));
      }
    };

    xhr.onerror = () => reject(new Error("Network error while uploading firmware image."));
    xhr.send(formData);
  });
}

export async function fetchScans(limit = 100) {
  if (DEMO_MODE) return demo.scans(limit);
  const res = await call(`${API_BASE}/scans?limit=${encodeURIComponent(limit)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load scan history"));
  return res.json();
}

export async function fetchScanDetail(scanId) {
  if (DEMO_MODE) return demo.scan(scanId);
  const res = await call(`${API_BASE}/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load scan details"));
  return res.json();
}

export async function fetchScanProgress(scanId) {
  if (DEMO_MODE) return demo.scanProgress(scanId);
  const res = await call(`${API_BASE}/scans/${encodeURIComponent(scanId)}/progress`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load scan progress"));
  return res.json();
}

export async function cancelScan(scanId) {
  if (DEMO_MODE) return hosted.cancel(scanId);
  const res = await call(`${API_BASE}/scans/${encodeURIComponent(scanId)}/cancel`, {
    method: "POST",
    headers: WRITE_HEADERS,
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to cancel scan"));
  return res.json();
}

export async function deleteScan(scanId) {
  if (DEMO_MODE) return hosted.remove(scanId);
  const res = await call(`${API_BASE}/scans/${encodeURIComponent(scanId)}`, {
    method: "DELETE",
    headers: WRITE_HEADERS,
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to delete scan"));
  return res.json();
}

export function getReportUrl(scanId, format = "html") {
  if (DEMO_MODE) return demo.reportUrl("scans", scanId, format);
  return `${API_BASE}/scans/${encodeURIComponent(scanId)}/report?format=${encodeURIComponent(format)}`;
}

export function getSbomUrl(scanId) {
  if (DEMO_MODE) return demo.sbomUrl(scanId);
  return `${API_BASE}/scans/${encodeURIComponent(scanId)}/sbom`;
}

export async function createComparison(originalScanId, updatedScanId) {
  if (DEMO_MODE) return demo.findComparison(originalScanId, updatedScanId);
  const res = await call(`${API_BASE}/comparisons`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...WRITE_HEADERS },
    body: JSON.stringify({
      original_scan_id: originalScanId,
      updated_scan_id: updatedScanId,
    }),
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to compare firmware scans"));
  return res.json();
}

export async function fetchComparisons(limit = 50) {
  if (DEMO_MODE) return demo.comparisons(limit);
  const res = await call(`${API_BASE}/comparisons?limit=${encodeURIComponent(limit)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load saved comparisons"));
  return res.json();
}

export async function fetchComparisonDetail(comparisonId) {
  if (DEMO_MODE) return demo.comparison(comparisonId);
  const res = await call(`${API_BASE}/comparisons/${encodeURIComponent(comparisonId)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load comparison details"));
  return res.json();
}

export async function deleteComparison(comparisonId) {
  if (DEMO_MODE) return hosted.remove(comparisonId);
  const res = await call(`${API_BASE}/comparisons/${encodeURIComponent(comparisonId)}`, {
    method: "DELETE",
    headers: WRITE_HEADERS,
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to delete comparison"));
  return res.json();
}

export function getComparisonReportUrl(comparisonId, format = "html") {
  if (DEMO_MODE) return demo.reportUrl("comparisons", comparisonId, format);
  return `${API_BASE}/comparisons/${encodeURIComponent(comparisonId)}/report?format=${encodeURIComponent(format)}`;
}
