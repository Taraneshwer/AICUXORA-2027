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
      reason: `Remediation recommended before production (${parts.join(", ")}).`,
    };
  }

  return {
    label: "Ready to release",
    key: "ready_to_release",
    reason: `Complete scan with 0 Critical/High/Medium findings and low risk score (${rawScore}/100).`,
  };
}
