const NONE = "–";

export function formatDuration(seconds) {
  if (typeof seconds !== "number" || Number.isNaN(seconds)) return NONE;
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const mins = Math.floor(seconds / 60);
  return `${mins} min ${Math.round(seconds % 60)} s`;
}

export function formatBytes(bytes) {
  if (typeof bytes !== "number" || Number.isNaN(bytes)) return NONE;
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatDate(iso) {
  const date = iso ? new Date(iso) : null;
  if (!date || Number.isNaN(date.getTime())) return NONE;
  return date.toLocaleString(undefined, {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatNumber(value) {
  return typeof value === "number" ? value.toLocaleString() : NONE;
}

export function formatPercent(fraction) {
  return typeof fraction === "number" ? `${Math.round(fraction * 100)}%` : NONE;
}

export function plural(count, one, many = `${one}s`) {
  return `${formatNumber(count)} ${count === 1 ? one : many}`;
}

/** "service_configuration" -> "Service configuration" */
export function humanize(value) {
  if (!value) return NONE;
  const text = String(value).replace(/[_-]/g, " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Signed score change with a real minus sign. */
export function formatDelta(delta) {
  if (typeof delta !== "number") return NONE;
  if (delta === 0) return "0";
  return delta > 0 ? `+${delta}` : `\u2212${Math.abs(delta)}`;
}
