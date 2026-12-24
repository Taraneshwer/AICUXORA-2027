import * as demo from "./demo.js";

const API_BASE = "/api";

/** True in the hosted read-only build (VITE_DEMO_MODE=true). See public/demo/README.md. */
export const DEMO_MODE = import.meta.env.VITE_DEMO_MODE === "true";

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
  const res = await fetch(`${API_BASE}/health`);
  if (!res.ok) throw new Error("Backend unreachable");
  return res.json();
}

export async function fetchSystemInfo() {
  if (DEMO_MODE) return demo.systemInfo();
  const res = await fetch(`${API_BASE}/system/info`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load system info"));
  return res.json();
}

export async function fetchStats() {
  if (DEMO_MODE) return demo.stats();
  const res = await fetch(`${API_BASE}/stats`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load statistics"));
  return res.json();
}

/**
 * Upload firmware image using XMLHttpRequest so callers can display real upload progress.
 */
export function uploadFirmware(file, onProgress) {
  if (DEMO_MODE) return demo.refuse("Uploading firmware");
  return new Promise((resolve, reject) => {
    const formData = new FormData();
    formData.append("file", file);

    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_BASE}/scans`);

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
        reject(new Error((body && body.detail) || `Upload failed (HTTP ${xhr.status})`));
      }
    };

    xhr.onerror = () => reject(new Error("Network error while uploading firmware image."));
    xhr.send(formData);
  });
}

export async function fetchScans(limit = 100) {
  if (DEMO_MODE) return demo.scans(limit);
  const res = await fetch(`${API_BASE}/scans?limit=${encodeURIComponent(limit)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load scan history"));
  return res.json();
}

export async function fetchScanDetail(scanId) {
  if (DEMO_MODE) return demo.scan(scanId);
  const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load scan details"));
  return res.json();
}

export async function fetchScanProgress(scanId) {
  if (DEMO_MODE) return demo.scanProgress(scanId);
  const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}/progress`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load scan progress"));
  return res.json();
}

export async function cancelScan(scanId) {
  if (DEMO_MODE) return demo.refuse("Cancelling a scan");
  const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}/cancel`, {
    method: "POST",
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to cancel scan"));
  return res.json();
}

export async function deleteScan(scanId) {
  if (DEMO_MODE) return demo.refuse("Deleting a scan");
  const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}`, {
    method: "DELETE",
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
  const res = await fetch(`${API_BASE}/comparisons`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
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
  const res = await fetch(`${API_BASE}/comparisons?limit=${encodeURIComponent(limit)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load saved comparisons"));
  return res.json();
}

export async function fetchComparisonDetail(comparisonId) {
  if (DEMO_MODE) return demo.comparison(comparisonId);
  const res = await fetch(`${API_BASE}/comparisons/${encodeURIComponent(comparisonId)}`);
  if (!res.ok) throw new Error(await parseError(res, "Failed to load comparison details"));
  return res.json();
}

export async function deleteComparison(comparisonId) {
  if (DEMO_MODE) return demo.refuse("Deleting a comparison");
  const res = await fetch(`${API_BASE}/comparisons/${encodeURIComponent(comparisonId)}`, {
    method: "DELETE",
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to delete comparison"));
  return res.json();
}

export function getComparisonReportUrl(comparisonId, format = "html") {
  if (DEMO_MODE) return demo.reportUrl("comparisons", comparisonId, format);
  return `${API_BASE}/comparisons/${encodeURIComponent(comparisonId)}/report?format=${encodeURIComponent(format)}`;
}
