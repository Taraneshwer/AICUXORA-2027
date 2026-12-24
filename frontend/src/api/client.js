/**
 * Centralized FirmScope REST API client.
 *
 * All data is retrieved exclusively from the live FastAPI backend.
 * Configure VITE_API_BASE_URL (e.g. https://api.example.com) for cross-origin deployments;
 * leave unset for same-origin or Vite dev-server proxy (/api -> http://localhost:8000).
 */

function resolveApiBase() {
  const raw = (import.meta.env.VITE_API_BASE_URL || import.meta.env.VITE_API_URL || "").trim();
  if (!raw) return "/api";
  const cleaned = raw.replace(/\/+$/, "");
  return cleaned.endsWith("/api") ? cleaned : `${cleaned}/api`;
}

export const API_BASE = resolveApiBase();

const STATUS_FALLBACKS = {
  400: "The request was rejected by the server (HTTP 400).",
  401: "Authentication is required to access the FirmScope API (HTTP 401).",
  403: "You do not have permission to perform this action (HTTP 403).",
  404: "The requested resource was not found (HTTP 404).",
  413: "The uploaded firmware exceeds the server size limit (HTTP 413).",
  422: "The request payload failed validation (HTTP 422).",
  429: "Too many requests sent to the backend. Please wait and try again (HTTP 429).",
  500: "The analysis backend encountered an internal error (HTTP 500).",
  502: "The analysis backend gateway is unreachable (HTTP 502).",
  503: "The analysis backend is temporarily unavailable (HTTP 503).",
};

async function parseError(res, fallback) {
  const contentType = res.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      const data = await res.json();
      if (typeof data?.detail === "string" && data.detail.trim()) return data.detail;
      if (Array.isArray(data?.detail) && data.detail[0]?.msg) return data.detail[0].msg;
    } catch {
      // Fall through to status message
    }
  }
  return STATUS_FALLBACKS[res.status] || fallback || `Request failed (HTTP ${res.status}).`;
}

async function requestJson(path, options = {}, fallbackError = "API request failed.") {
  let res;
  try {
    res = await fetch(`${API_BASE}${path}`, options);
  } catch {
    throw new Error(
      `Cannot connect to the FirmScope backend (${API_BASE}). Verify the server is running and VITE_API_BASE_URL is configured.`
    );
  }

  if (!res.ok) {
    throw new Error(await parseError(res, fallbackError));
  }

  const contentType = res.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) {
    throw new Error(
      `Backend at ${API_BASE}${path} returned non-JSON content. Configure VITE_API_BASE_URL to point to the running FastAPI backend.`
    );
  }

  return res.json();
}

export async function fetchHealth() {
  return requestJson("/health", {}, "Backend health check failed.");
}

export async function fetchSystemInfo() {
  return requestJson("/system/info", {}, "Failed to load system info.");
}

export async function fetchStats() {
  return requestJson("/stats", {}, "Failed to load statistics.");
}

/**
 * Upload a firmware image using XMLHttpRequest so callers can display real upload progress.
 */
export function uploadFirmware(file, onProgress) {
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
      if (xhr.status >= 200 && xhr.status < 300 && body && typeof body === "object") {
        resolve(body);
      } else {
        const msg =
          (body && typeof body.detail === "string" && body.detail) ||
          STATUS_FALLBACKS[xhr.status] ||
          `Upload failed (HTTP ${xhr.status}).`;
        reject(new Error(msg));
      }
    };

    xhr.onerror = () =>
      reject(
        new Error(
          `Network error while uploading firmware to ${API_BASE}/scans. Check backend connectivity and CORS settings.`
        )
      );
    xhr.send(formData);
  });
}

export async function fetchScans(limit = 100) {
  return requestJson(`/scans?limit=${encodeURIComponent(limit)}`, {}, "Failed to load scan history.");
}

export async function fetchScanDetail(scanId) {
  return requestJson(`/scans/${encodeURIComponent(scanId)}`, {}, "Failed to load scan details.");
}

export async function fetchScanProgress(scanId) {
  return requestJson(`/scans/${encodeURIComponent(scanId)}/progress`, {}, "Failed to load scan progress.");
}

export async function cancelScan(scanId) {
  return requestJson(
    `/scans/${encodeURIComponent(scanId)}/cancel`,
    { method: "POST" },
    "Failed to cancel scan."
  );
}

export async function deleteScan(scanId) {
  return requestJson(
    `/scans/${encodeURIComponent(scanId)}`,
    { method: "DELETE" },
    "Failed to delete scan."
  );
}

export function getReportUrl(scanId, format = "html") {
  return `${API_BASE}/scans/${encodeURIComponent(scanId)}/report?format=${encodeURIComponent(format)}`;
}

export function getSbomUrl(scanId) {
  return `${API_BASE}/scans/${encodeURIComponent(scanId)}/sbom`;
}

export async function createComparison(originalScanId, updatedScanId) {
  return requestJson(
    "/comparisons",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        original_scan_id: originalScanId,
        updated_scan_id: updatedScanId,
      }),
    },
    "Failed to compare firmware scans."
  );
}

export async function fetchComparisons(limit = 50) {
  return requestJson(`/comparisons?limit=${encodeURIComponent(limit)}`, {}, "Failed to load saved comparisons.");
}

export async function fetchComparisonDetail(comparisonId) {
  return requestJson(
    `/comparisons/${encodeURIComponent(comparisonId)}`,
    {},
    "Failed to load comparison details."
  );
}

export async function deleteComparison(comparisonId) {
  return requestJson(
    `/comparisons/${encodeURIComponent(comparisonId)}`,
    { method: "DELETE" },
    "Failed to delete comparison."
  );
}

export function getComparisonReportUrl(comparisonId, format = "html") {
  return `${API_BASE}/comparisons/${encodeURIComponent(comparisonId)}/report?format=${encodeURIComponent(format)}`;
}
