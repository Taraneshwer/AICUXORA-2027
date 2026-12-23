import React from "react";
import { formatDuration, getReleaseDecision } from "../utils/releaseDecision.js";

const RATING_COLORS = {
  Critical: { stroke: "#ef4444", badge: "bg-red-500/20 text-red-300 border-red-500/40" },
  High: { stroke: "#f97316", badge: "bg-orange-500/20 text-orange-300 border-orange-500/40" },
  Medium: { stroke: "#eab308", badge: "bg-yellow-500/20 text-yellow-200 border-yellow-500/40" },
  Low: { stroke: "#22c55e", badge: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40" },
  Partial: { stroke: "#d97706", badge: "bg-amber-500/20 text-amber-200 border-amber-500/50" },
  Inconclusive: { stroke: "#d97706", badge: "bg-amber-500/20 text-amber-300 border-amber-500/40" },
  Failed: { stroke: "#991b1b", badge: "bg-rose-500/20 text-rose-300 border-rose-500/40" },
};

const SEV_TILE = [
  { key: "critical", label: "Critical", color: "text-red-400 border-red-500/40" },
  { key: "high", label: "High", color: "text-orange-400 border-orange-500/40" },
  { key: "medium", label: "Medium", color: "text-yellow-300 border-yellow-500/40" },
  { key: "low", label: "Low", color: "text-blue-400 border-blue-500/40" },
  { key: "info", label: "Info", color: "text-slate-400 border-slate-600/40" },
];

export default function RiskGauge({ scan }) {
  const summary = scan?.risk_summary;
  if (!summary) return null;

  const isPartial = scan.status === "partial" || summary.assessment_status === "partial";
  const hasScore = typeof summary.score === "number";
  const score = hasScore ? summary.score : null;
  const rating = summary.rating || (hasScore ? "Low" : "Inconclusive");
  // Partial scans must NEVER appear green/safe even when lower-bound score is low
  const palette = isPartial
    ? RATING_COLORS.Partial
    : RATING_COLORS[rating] || RATING_COLORS.Inconclusive;
  const radius = 64;
  const circumference = Math.PI * radius;
  const dashOffset = hasScore
    ? circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference
    : circumference;

  const ratingLabel = isPartial
    ? `Partial (${rating} Lower Bound)`
    : ["Critical", "High", "Medium", "Low"].includes(rating)
    ? `${rating} Risk`
    : rating === "Failed"
    ? "Assessment Failed"
    : "Inconclusive";

  const decision = getReleaseDecision(scan);

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      <div
        className={`flex flex-col items-center justify-center rounded-xl border p-6 ${
          isPartial ? "border-amber-600/60 bg-amber-950/20" : "border-slate-800 bg-slate-900/80"
        }`}
      >
        <svg viewBox="0 0 160 95" className="w-48">
          <path
            d="M 16 80 A 64 64 0 0 1 144 80"
            fill="none"
            stroke="#1e293b"
            strokeWidth="14"
            strokeLinecap="round"
          />
          <path
            d="M 16 80 A 64 64 0 0 1 144 80"
            fill="none"
            stroke={palette.stroke}
            strokeWidth="14"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
          />
          <text x="80" y="68" textAnchor="middle" className="fill-white text-3xl font-extrabold">
            {hasScore ? score : "N/A"}
          </text>
          <text x="80" y="86" textAnchor="middle" className="fill-slate-400 text-[10px]">
            {hasScore ? (isPartial ? "PARTIAL SCORE" : "OUT OF 100") : "UNAVAILABLE"}
          </text>
        </svg>
        <span className={`mt-2 rounded-full border px-3 py-1 text-xs font-bold uppercase ${palette.badge}`}>
          {ratingLabel}
        </span>

        <div className="mt-4 w-full border-t border-slate-800 pt-3 text-center">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
            Release Decision
          </div>
          <span
            className={`mt-1.5 inline-block rounded-full border px-3 py-1 text-xs font-bold ${decision.badgeClass}`}
          >
            {decision.label}
          </span>
          <p className="mt-1.5 text-[11px] text-slate-400">{decision.reason}</p>
        </div>
      </div>

      <div className="lg:col-span-2 flex flex-col justify-between gap-4 rounded-xl border border-slate-800 bg-slate-900/80 p-6">
        <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-5">
          <div className="rounded-lg bg-slate-950/70 p-3 border border-slate-800">
            <div className="text-slate-400">Architecture</div>
            <div className="mt-1 text-sm font-bold text-white">{scan.arch || "unknown"}</div>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3 border border-slate-800">
            <div className="text-slate-400">Extracted Files</div>
            <div className="mt-1 text-sm font-bold text-white">{scan.file_count}</div>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3 border border-slate-800">
            <div className="text-slate-400">Duration</div>
            <div className="mt-1 text-sm font-bold text-white">{formatDuration(scan.duration_seconds)}</div>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3 border border-slate-800">
            <div className="text-slate-400">Entropy</div>
            <div className="mt-1 text-sm font-bold text-white">
              {scan.entropy_avg != null ? `${scan.entropy_avg} / 8.0` : "N/A"}
            </div>
          </div>
          <div className="rounded-lg bg-slate-950/70 p-3 border border-slate-800">
            <div className="text-slate-400">Extractor</div>
            <div className="mt-1 text-sm font-bold text-white truncate" title={scan.extraction_tool}>
              {scan.extraction_tool}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-5 gap-2">
          {SEV_TILE.map((tile) => (
            <div
              key={tile.key}
              className={`rounded-lg border bg-slate-950/60 p-3 text-center ${tile.color}`}
            >
              <div className="text-xl font-extrabold">{summary.severity_counts?.[tile.key] ?? 0}</div>
              <div className="text-[11px] uppercase tracking-wide text-slate-400">{tile.label}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
