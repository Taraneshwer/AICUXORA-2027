const API_BASE = "/api";

export async function fetchHealth() {
  const res = await fetch(`${API_BASE}/health`);
  if (!res.ok) throw new Error("Backend unreachable");
  return res.json();
}

export async function uploadFirmware(file) {
  const formData = new FormData();
  formData.append("file", file);
  const res = await fetch(`${API_BASE}/scans`, {
    method: "POST",
    body: formData,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Upload failed");
  }
  return res.json();
}

export async function fetchScans() {
  const res = await fetch(`${API_BASE}/scans`);
  if (!res.ok) throw new Error("Failed to load scan history");
  return res.json();
}

export async function fetchScanDetail(scanId) {
  const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) throw new Error("Failed to load scan details");
  return res.json();
}

export async function deleteScan(scanId) {
  const res = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}`, {
    method: "DELETE",
  });
  if (!res.ok) throw new Error("Failed to delete scan");
  return res.json();
}

export function getReportUrl(scanId, format = "html") {
  return `${API_BASE}/scans/${encodeURIComponent(scanId)}/report?format=${encodeURIComponent(format)}`;
}
