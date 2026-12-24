import React, { useState } from "react";
import { Check, Copy, ShieldAlert, ShieldCheck, ShieldQuestion, Wrench } from "lucide-react";
import { formatBytes, formatDuration, getReleaseDecision } from "../utils/releaseDecision.js";

const RATING_STYLES = {
  Critical: { stroke: "#dc2626", pill: "bg-red-50 text-red-700 border-red-200" },
  High: { stroke: "#ea580c", pill: "bg-orange-50 text-orange-700 border-orange-200" },
  Medium: { stroke: "#ca8a04", pill: "bg-yellow-50 text-yellow-800 border-yellow-300" },
  Low: { stroke: "#16a34a", pill: "bg-emerald-50 text-emerald-700 border-emerald-200" },
  Partial: { stroke: "#d97706", pill: "bg-amber-50 text-amber-800 border-amber-300" },
  Inconclusive: { stroke: "#d97706", pill: "bg-amber-50 text-amber-800 border-amber-300" },
  Failed: { stroke: "#991b1b", pill: "bg-red-50 text-red-800 border-red-300" },
};

const SEV_TILES = [
  { key: "critical", label: "Critical", cls: "border-t-red-600 text-red-700 bg-red-50/40" },
  { key: "high", label: "High", cls: "border-t-orange-500 text-orange-700 bg-orange-50/40" },
  { key: "medium", label: "Medium", cls: "border-t-yellow-500 text-yellow-800 bg-yellow-50/40" },
  { key: "low", label: "Low", cls: "border-t-blue-500 text-blue-700 bg-blue-50/40" },
  { key: "info", label: "Info", cls: "border-t-slate-400 text-slate-600 bg-slate-50" },
];

function DecisionIcon({ decisionKey }) {
  if (decisionKey === "ready_to_release") return <ShieldCheck className="h-4 w-4 text-emerald-600" />;
  if (decisionKey === "hold_release") return <ShieldAlert className="h-4 w-4 text-red-600" />;
  if (decisionKey === "release_with_fixes") return <Wrench className="h-4 w-4 text-orange-600" />;
  return <ShieldQuestion className="h-4 w-4 text-amber-600" />;
}

export default function RiskGauge({ scan, onOpenSbom }) {
  const [copiedSha, setCopiedSha] = useState(false);
  const summary = scan?.risk_summary;
  if (!summary) return null;

  const isPartial = scan.status === "partial" || summary.assessment_status === "partial";
  const hasScore = typeof summary.score === "number";
  const score = hasScore ? summary.score : null;
  const rating = summary.rating || (hasScore ? "Low" : "Inconclusive");
  const palette = isPartial
    ? RATING_STYLES.Partial
    : RATING_STYLES[rating] || RATING_STYLES.Inconclusive;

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
  const moduleCounts = summary.module_counts || {};
  const remediations = summary.prioritized_remediation || [];
  const components = scan.components || [];

  const copySha = () => {
    if (!scan.sha256) return;
    navigator.clipboard?.writeText(scan.sha256);
    setCopiedSha(true);
    setTimeout(() => setCopiedSha(false), 1500);
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Risk Score & Release Decision Card */}
        <div
          className={`lg:col-span-4 flex flex-col items-center justify-between rounded-xl border p-6 shadow-sm ${
            isPartial ? "border-amber-300 bg-amber-50/30" : "border-slate-200 bg-white"
          }`}
        >
          <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
            Security Risk Assessment
          </div>
          <svg viewBox="0 0 160 95" className="w-48 my-2">
            <path
              d="M 16 80 A 64 64 0 0 1 144 80"
              fill="none"
              stroke="#e2e8f0"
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
            <text x="80" y="68" textAnchor="middle" className="fill-slate-900 text-3xl font-extrabold">
              {hasScore ? score : "N/A"}
            </text>
            <text x="80" y="86" textAnchor="middle" className="fill-slate-500 text-[10px] font-semibold">
              {hasScore ? (isPartial ? "PARTIAL LOWER BOUND" : "OUT OF 100") : "UNAVAILABLE"}
            </text>
          </svg>
          <span className={`rounded-full border px-3 py-1 text-xs font-bold uppercase ${palette.pill}`}>
            {ratingLabel}
          </span>

          <div className="mt-4 w-full border-t border-slate-200 pt-4 text-center">
            <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              Release Decision
            </div>
            <div className="mt-1.5 flex items-center justify-center">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-bold ${decision.badgeClass}`}
              >
                <DecisionIcon decisionKey={decision.key} />
                {decision.label}
              </span>
            </div>
            <p className="mt-2 text-xs text-slate-600">{decision.reason}</p>
          </div>
        </div>

        {/* Firmware Metadata + Severity Distribution */}
        <div className="lg:col-span-8 flex flex-col justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-slate-900">Firmware Information</h3>
              {components.length > 0 && onOpenSbom && (
                <button
                  type="button"
                  onClick={() => onOpenSbom(scan.id)}
                  className="text-xs font-semibold text-indigo-600 hover:text-indigo-800"
                >
                  View {components.length} Identified Components &rarr;
                </button>
              )}
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-3">
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <div className="text-slate-500">Architecture</div>
                <div className="mt-0.5 text-sm font-bold text-slate-900">{scan.arch || "unknown"}</div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <div className="text-slate-500">Format</div>
                <div className="mt-0.5 text-sm font-bold text-slate-900 truncate" title={scan.firmware_format}>
                  {scan.firmware_format || "unknown"}
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <div className="text-slate-500">Extraction Status</div>
                <div className="mt-0.5 text-sm font-bold uppercase text-slate-900">
                  {scan.extraction_status || scan.status}
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <div className="text-slate-500">Files Extracted</div>
                <div className="mt-0.5 text-sm font-bold text-slate-900">
                  {scan.file_count ?? 0}{" "}
                  <span className="text-xs font-normal text-slate-500">({formatBytes(scan.file_size)})</span>
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <div className="text-slate-500">Scan Duration</div>
                <div className="mt-0.5 text-sm font-bold text-slate-900">
                  {formatDuration(scan.duration_seconds)}
                </div>
              </div>
              <div className="rounded-lg border border-slate-200 bg-slate-50 p-3">
                <div className="text-slate-500">Entropy / Tool</div>
                <div className="mt-0.5 text-sm font-bold text-slate-900 truncate" title={scan.extraction_tool}>
                  {scan.entropy_avg != null ? `${scan.entropy_avg}/8.0` : "N/A"} &bull; {scan.extraction_tool}
                </div>
              </div>
            </div>

            <div className="mt-3 flex items-center justify-between gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
              <div className="truncate">
                <span className="font-semibold text-slate-500 mr-2">SHA-256:</span>
                <code className="font-mono text-slate-800">{scan.sha256}</code>
              </div>
              <button
                type="button"
                onClick={copySha}
                className="shrink-0 inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-600 hover:bg-slate-100"
              >
                {copiedSha ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                {copiedSha ? "Copied" : "Copy"}
              </button>
            </div>
          </div>

          <div>
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2">
              Severity Distribution ({summary.total_findings ?? 0} Findings)
            </div>
            <div className="grid grid-cols-5 gap-2">
              {SEV_TILES.map((tile) => (
                <div
                  key={tile.key}
                  className={`rounded-lg border border-slate-200 border-t-4 p-3 text-center ${tile.cls}`}
                >
                  <div className="text-xl font-extrabold">{summary.severity_counts?.[tile.key] ?? 0}</div>
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                    {tile.label}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Module Breakdown & Prioritized Remediation */}
      {(Object.keys(moduleCounts).length > 0 || remediations.length > 0) && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900 mb-3">Module-Wise Findings</h3>
            <div className="flex flex-wrap gap-2">
              {Object.entries(moduleCounts).map(([mod, cnt]) => (
                <div
                  key={mod}
                  className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs"
                >
                  <code className="font-mono text-slate-700">{mod}</code>
                  <span className="rounded-full bg-indigo-100 px-2 py-0.5 font-bold text-indigo-700">
                    {cnt}
                  </span>
                </div>
              ))}
            </div>
            {scan.binary_analysis?.aggregate && (
              <div className="mt-3 rounded-lg border border-slate-100 bg-slate-50 px-3 py-2 text-xs text-slate-600">
                <strong>ELF Coverage:</strong> {scan.binary_analysis.aggregate.total_elf_binaries_analyzed} /{" "}
                {scan.binary_analysis.aggregate.total_elf_binaries_discovered ?? scan.binary_analysis.aggregate.total_elf_binaries_analyzed}{" "}
                binaries ({scan.binary_analysis.aggregate.coverage_pct ?? 100}% coverage)
              </div>
            )}
            {scan.ml_triage && (
              <div className="mt-2 rounded-lg border border-slate-100 bg-slate-50 px-3 py-2 text-xs text-slate-600">
                <strong>ML Triage:</strong>{" "}
                {scan.ml_triage.operational
                  ? `Active (${scan.ml_triage.algorithm})`
                  : "Inactive — No trained model loaded (deterministic static analysis only)"}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900 mb-3">Prioritized Remediation</h3>
            {remediations.length > 0 ? (
              <ol className="space-y-2 text-xs text-slate-700 list-decimal pl-4">
                {remediations.slice(0, 6).map((item, idx) => (
                  <li key={idx}>
                    {typeof item === "string"
                      ? item
                      : item.recommendation || item.title || JSON.stringify(item)}
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-xs text-slate-500">
                No prioritized remediation items generated for this scan.
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
