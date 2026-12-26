import React from "react";
import { Check, CircleHelp, OctagonX, Wrench } from "lucide-react";
import { STATUS_LABELS } from "../utils/labels.js";
import { getReleaseDecision } from "../utils/releaseDecision.js";
import { formatNumber } from "../utils/format.js";

const SEVERITY = {
  critical: { label: "Critical", level: 4, text: "text-crit", bar: "bg-crit" },
  high: { label: "High", level: 3, text: "text-high", bar: "bg-high" },
  medium: { label: "Medium", level: 2, text: "text-medium", bar: "bg-medium" },
  low: { label: "Low", level: 1, text: "text-ink-2", bar: "bg-ink-2" },
  info: { label: "Info", level: 0, text: "text-ink-3", bar: "bg-ink-3" },
};

/** Severity as word, bar height and colour, so it never depends on colour alone. */
export function Severity({ value }) {
  const s = SEVERITY[value] || SEVERITY.info;
  return (
    <span className={`inline-flex items-center gap-2 whitespace-nowrap font-medium ${s.text}`}>
      <span className="inline-flex items-end gap-px" aria-hidden="true">
        {[1, 2, 3, 4].map((step) => (
          <span
            key={step}
            className={`w-[3px] ${step <= s.level ? s.bar : "bg-rule"}`}
            style={{ height: 3 + step * 2 }}
          />
        ))}
      </span>
      {s.label}
    </span>
  );
}

export const severityLabel = (value) => SEVERITY[value]?.label || value;

/**
 * Count for a severity column; zero recedes, critical and high stand out.
 * `unknown` hides a zero that only means "not looked at" (failed or inconclusive scans).
 */
export function SeverityCount({ severity, count, unknown = false }) {
  if (typeof count !== "number" || (unknown && count === 0)) return <span className="text-ink-3">–</span>;
  if (count === 0) return <span className="text-ink-3">0</span>;
  return <span className={`font-medium ${SEVERITY[severity].text}`}>{formatNumber(count)}</span>;
}

const DECISION = {
  hold_release: { icon: OctagonX, text: "text-crit", block: "bg-crit text-sheet" },
  release_with_fixes: { icon: Wrench, text: "text-high", block: "bg-amber text-ink dark:text-sheet" },
  ready_to_release: { icon: Check, text: "text-petrol", block: "bg-petrol text-sheet" },
  cannot_decide: { icon: CircleHelp, text: "text-ink", block: "hatch border border-ink text-ink" },
};

export function DecisionMark({ decision }) {
  const d = DECISION[decision.key] || DECISION.cannot_decide;
  const Icon = d.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap font-medium ${d.text}`}>
      <Icon className="h-4 w-4 shrink-0" strokeWidth={2} aria-hidden="true" />
      {decision.label}
    </span>
  );
}

/** The large answer to "can this ship?". */
export function Verdict({ scan, as: Heading = "h2" }) {
  const decision = getReleaseDecision(scan);
  const d = DECISION[decision.key];
  const Icon = d.icon;
  return (
    <div className="flex items-start gap-4">
      <span className={`flex h-14 w-14 shrink-0 items-center justify-center rounded ${d.block}`}>
        <span className={decision.key === "cannot_decide" ? "rounded-full bg-sheet p-0.5" : ""}>
          <Icon className="h-7 w-7" strokeWidth={2} aria-hidden="true" />
        </span>
      </span>
      <div className="min-w-0">
        <Heading className={`text-3xl tracking-tight ${d.text}`}>{decision.label}</Heading>
        <p className="mt-1 max-w-xl text-ink-2">{decision.reason}</p>
      </div>
    </div>
  );
}

const zoneColour = (score) => (score >= 75 ? "bg-crit" : score >= 25 ? "bg-amber" : "bg-petrol");

/**
 * 0-100 risk scale with the two release thresholds (25 and 75) drawn in.
 * On a partial scan the score is a lower bound: the fill is neutral, never the "ready"
 * colour, and the rest of the track is hatched.
 */
export function ScoreScale({ score, lowerBound = false }) {
  const known = typeof score === "number";
  return (
    <div>
      <div className="relative h-3" aria-hidden="true">
        <div className={`absolute inset-0 ${known && !lowerBound ? "bg-well" : "hatch"}`} />
        {known && <div className={`absolute inset-0 origin-left transition-transform duration-500 ${lowerBound ? "bg-ink" : zoneColour(score)}`} style={{ transform: `scaleX(${score / 100})` }} />}
        {[25, 75].map((t) => (
          <div key={t} className="absolute -bottom-1.5 -top-0.5 w-px bg-ink" style={{ left: `${t}%` }} />
        ))}
      </div>
      <div className="relative mt-2 h-4 text-xs text-ink-2" aria-hidden="true">
        <span className="absolute left-0">Ready</span>
        <span className="absolute left-[25%] pl-1">25 Fixes</span>
        <span className="absolute left-[75%] pl-1">75 Hold</span>
      </div>
    </div>
  );
}

/** True when a zero count says nothing, because the scan never got far enough to be scored. */
export const countsUnknown = (scan) => typeof (scan.risk_summary?.score ?? scan.risk_score) !== "number";

/** Compact score for tables. */
export function Score({ scan }) {
  const score = scan.risk_summary?.score ?? scan.risk_score;
  if (typeof score !== "number") return <span className="text-ink-3">No score</span>;
  const lowerBound = scan.status === "partial" || scan.risk_summary?.assessment_status === "partial";
  return (
    <span className="tabular-nums">
      {lowerBound && <span className="text-ink-2">at least </span>}
      <span className="font-medium">{score}</span>
    </span>
  );
}

/** Statuses that must not read as a clean result carry the hatch swatch. */
export function Status({ value }) {
  const incomplete = ["partial", "inconclusive", "failed", "cancelled"].includes(value);
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      {incomplete && <span className="hatch h-3 w-3 border border-ink" aria-hidden="true" />}
      {STATUS_LABELS[value] || value}
    </span>
  );
}
