/**
 * Compute the firmware release decision strictly from real API scan data.
 *
 * Rules:
 *  - "Cannot decide": scan is failed, inconclusive, partial, or lacks a complete assessment
 *  - "Hold release": any Critical finding, OR score >= 75
 *  - "Release with fixes": any High or Medium finding, OR score in 25..74
 *  - "Ready to release": everything else
 */

const INCOMPLETE_STATUSES = new Set(["failed", "inconclusive", "partial", "cancelled"]);

export function getReleaseDecision(scan) {
  if (!scan) {
    return {
      label: "Cannot decide",
      key: "cannot_decide",
      badgeClass: "bg-amber-500/20 text-amber-200 border-amber-500/50",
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
      badgeClass: "bg-amber-500/20 text-amber-200 border-amber-500/50",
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
      badgeClass: "bg-red-500/20 text-red-200 border-red-500/50",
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
      badgeClass: "bg-orange-500/20 text-orange-200 border-orange-500/50",
      reason: `Remediation recommended before production (${parts.join(", ")}).`,
    };
  }

  return {
    label: "Ready to release",
    key: "ready_to_release",
    badgeClass: "bg-emerald-500/20 text-emerald-200 border-emerald-500/50",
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
