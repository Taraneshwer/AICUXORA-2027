/**
 * FirmScope Release Decision utility derived strictly from real API scan data.
 *
 * Rules (Critical takes precedence):
 *  - "Cannot decide": scan is failed, inconclusive, partial, cancelled, or lacks a complete assessment
 *  - "Hold release": any Critical finding, OR score >= 75
 *  - "Release with fixes": any High or Medium finding, OR score in 25..74
 *  - "Ready to release": no findings above Low and score < 25
 */

const INCOMPLETE_STATUSES = new Set([
  "failed",
  "inconclusive",
  "partial",
  "cancelled",
  "queued",
  "extracting",
  "scanning",
  "scoring",
]);

export function getReleaseDecision(scan) {
  if (!scan) {
    return {
      label: "Cannot decide",
      key: "cannot_decide",
      badgeClass: "bg-amber-50 text-amber-800 border-amber-300",
      reason: "No scan data available.",
    };
  }

  const status = String(scan.status || "").toLowerCase();
  const assessmentStatus = String(scan.risk_summary?.assessment_status || "").toLowerCase();
  const rawScore =
    typeof scan.risk_summary?.score === "number"
      ? scan.risk_summary.score
      : typeof scan.risk_score === "number"
      ? scan.risk_score
      : null;

  if (
    INCOMPLETE_STATUSES.has(status) ||
    (assessmentStatus && assessmentStatus !== "complete") ||
    rawScore === null
  ) {
    const statusLabel = status ? status.toUpperCase() : "INCOMPLETE";
    return {
      label: "Cannot decide",
      key: "cannot_decide",
      badgeClass: "bg-amber-50 text-amber-800 border-amber-300",
      reason: `Scan status is ${statusLabel}; incomplete analysis cannot certify firmware safety.`,
    };
  }

  const counts = scan.risk_summary?.severity_counts || {};
  const critical = Number(counts.critical || 0);
  const high = Number(counts.high || 0);
  const medium = Number(counts.medium || 0);

  if (critical > 0 || rawScore >= 75) {
    const parts = [];
    if (critical > 0) parts.push(`${critical} Critical finding${critical === 1 ? "" : "s"}`);
    if (rawScore >= 75) parts.push(`risk score ${rawScore}/100 (>= 75)`);
    return {
      label: "Hold release",
      key: "hold_release",
      badgeClass: "bg-red-50 text-red-800 border-red-300",
      reason: `Release blocked due to ${parts.join(" and ")}.`,
    };
  }

  if (high > 0 || medium > 0 || (rawScore >= 25 && rawScore <= 74)) {
    const parts = [];
    if (high > 0) parts.push(`${high} High`);
    if (medium > 0) parts.push(`${medium} Medium`);
    if (rawScore >= 25 && rawScore <= 74) parts.push(`risk score ${rawScore}/100`);
    return {
      label: "Release with fixes",
      key: "release_with_fixes",
      badgeClass: "bg-orange-50 text-orange-800 border-orange-300",
      reason: `Remediation recommended before production (${parts.join(", ")}).`,
    };
  }

  return {
    label: "Ready to release",
    key: "ready_to_release",
    badgeClass: "bg-emerald-50 text-emerald-800 border-emerald-300",
    reason: `Complete scan with 0 Critical/High/Medium findings and low risk score (${rawScore}/100).`,
  };
}

export function formatDuration(seconds) {
  if (typeof seconds !== "number" || Number.isNaN(seconds)) return "N/A";
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = (seconds % 60).toFixed(1);
  return `${mins}m ${rem}s`;
}

export function formatBytes(bytes) {
  if (typeof bytes !== "number" || Number.isNaN(bytes)) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDate(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}
