import React, { useEffect, useState } from "react";
import { fetchScanDetail } from "../api/client.js";
import { formatDuration, getReleaseDecision } from "../utils/releaseDecision.js";

const SEVERITIES = [
  { key: "critical", label: "Critical", color: "text-red-400" },
  { key: "high", label: "High", color: "text-orange-400" },
  { key: "medium", label: "Medium", color: "text-yellow-300" },
  { key: "low", label: "Low", color: "text-blue-400" },
  { key: "info", label: "Info", color: "text-slate-400" },
];

function formatDelta(a, b, invertGood = true) {
  if (typeof a !== "number" || typeof b !== "number") return "—";
  const diff = b - a;
  if (diff === 0) return "0";
  const sign = diff > 0 ? "+" : "";
  const color =
    invertGood
      ? diff > 0
        ? "text-rose-400"
        : "text-emerald-400"
      : diff > 0
      ? "text-cyan-300"
      : "text-slate-400";
  return <span className={`font-semibold ${color}`}>{`${sign}${diff}`}</span>;
}

function ScanSummaryCard({ label, scan }) {
  if (!scan) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 text-sm text-slate-400">
        Select a scan for {label}.
      </div>
    );
  }
  const decision = getReleaseDecision(scan);
  const isPartialOrIncomplete = ["partial", "inconclusive", "failed"].includes(scan.status);
  const score =
    typeof scan.risk_summary?.score === "number"
      ? scan.risk_summary.score
      : typeof scan.risk_score === "number"
      ? scan.risk_score
      : null;

  return (
    <div
      className={`rounded-xl border p-5 space-y-3 ${
        isPartialOrIncomplete
          ? "border-amber-600/60 bg-amber-950/20"
          : "border-slate-800 bg-slate-900/80"
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{label}</div>
          <div className="truncate text-base font-bold text-white" title={scan.filename}>
            {scan.filename}
          </div>
          <div className="text-xs text-slate-400">
            ID: <span className="font-mono text-slate-300">{scan.id}</span> &bull; Status:{" "}
            <span
              className={`font-semibold uppercase ${
                scan.status === "completed" ? "text-emerald-300" : "text-amber-300"
              }`}
            >
              {scan.status}
            </span>
          </div>
        </div>
        <span
          className={`shrink-0 rounded-full border px-3 py-1 text-xs font-bold ${decision.badgeClass}`}
        >
          {decision.label}
        </span>
      </div>

      {isPartialOrIncomplete && (
        <div className="rounded-lg border border-amber-500/50 bg-amber-950/60 px-3 py-2 text-xs text-amber-200">
          <strong>Warning:</strong> Incomplete ({scan.status}) scan — do not treat this firmware as safe.
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <div className="text-slate-400">Risk Score</div>
          <div className="mt-1 text-base font-extrabold text-white">
            {score !== null ? `${score}/100` : "N/A"}
          </div>
          <div className="text-[11px] text-slate-400">
            {scan.status === "partial" ? "Partial (Lower Bound)" : scan.risk_rating || "Unavailable"}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <div className="text-slate-400">Architecture</div>
          <div className="mt-1 text-sm font-bold text-white">{scan.arch || "unknown"}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <div className="text-slate-400">Extracted Files</div>
          <div className="mt-1 text-sm font-bold text-white">{scan.file_count ?? 0}</div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
          <div className="text-slate-400">Duration</div>
          <div className="mt-1 text-sm font-bold text-white">{formatDuration(scan.duration_seconds)}</div>
        </div>
      </div>

      <p className="text-xs text-slate-400">{decision.reason}</p>
    </div>
  );
}

export default function CompareView({ scans }) {
  const finishedScans = scans.filter((s) =>
    ["completed", "partial", "inconclusive", "failed"].includes(s.status)
  );

  const [leftId, setLeftId] = useState("");
  const [rightId, setRightId] = useState("");
  const [leftScan, setLeftScan] = useState(null);
  const [rightScan, setRightScan] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!leftId && finishedScans.length >= 1) {
      setLeftId(finishedScans[0].id);
    }
    if (!rightId && finishedScans.length >= 2) {
      setRightId(finishedScans[1].id);
    }
  }, [finishedScans, leftId, rightId]);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      try {
        const [a, b] = await Promise.all([
          leftId ? fetchScanDetail(leftId) : Promise.resolve(null),
          rightId ? fetchScanDetail(rightId) : Promise.resolve(null),
        ]);
        if (active) {
          setLeftScan(a);
          setRightScan(b);
        }
      } catch {
        // Fallback to list metadata if detail fetch fails
        if (active) {
          setLeftScan(finishedScans.find((s) => s.id === leftId) || null);
          setRightScan(finishedScans.find((s) => s.id === rightId) || null);
        }
      } finally {
        if (active) setLoading(false);
      }
    }
    if (leftId || rightId) load();
    return () => {
      active = false;
    };
  }, [leftId, rightId]);

  if (finishedScans.length < 2) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-8 text-center">
        <h2 className="text-lg font-bold text-white">Compare Past Scans</h2>
        <p className="mt-2 text-sm text-slate-400">
          At least two completed or finished scans are required for side-by-side comparison. Currently{" "}
          {finishedScans.length} finished scan{finishedScans.length === 1 ? "" : "s"} available.
        </p>
      </div>
    );
  }

  const leftDecision = getReleaseDecision(leftScan);
  const rightDecision = getReleaseDecision(rightScan);
  const leftCounts = leftScan?.risk_summary?.severity_counts || {};
  const rightCounts = rightScan?.risk_summary?.severity_counts || {};
  const leftScore =
    leftScan?.status === "completed" && typeof leftScan?.risk_summary?.score === "number"
      ? leftScan.risk_summary.score
      : null;
  const rightScore =
    rightScan?.status === "completed" && typeof rightScan?.risk_summary?.score === "number"
      ? rightScan.risk_summary.score
      : null;

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <h2 className="text-base font-bold text-white">Side-by-Side Firmware Comparison</h2>
        <p className="mt-1 text-xs text-slate-400">
          Select any two past scans to compare risk score, release decision, severity counts, architecture,
          extracted file count, and scan duration.
        </p>

        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
          <div>
            <label htmlFor="compare-scan-a" className="block text-xs font-medium text-slate-400 mb-1">
              Scan A (Baseline)
            </label>
            <select
              id="compare-scan-a"
              value={leftId}
              onChange={(e) => setLeftId(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
            >
              {finishedScans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.filename} ({s.status} — {s.risk_score != null ? `${s.risk_score}/100` : s.risk_rating || "N/A"})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="compare-scan-b" className="block text-xs font-medium text-slate-400 mb-1">
              Scan B (Target)
            </label>
            <select
              id="compare-scan-b"
              value={rightId}
              onChange={(e) => setRightId(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
            >
              {finishedScans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.filename} ({s.status} — {s.risk_score != null ? `${s.risk_score}/100` : s.risk_rating || "N/A"})
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {loading ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-center text-sm text-slate-400">
          Loading scan details...
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <ScanSummaryCard label="Scan A" scan={leftScan} />
            <ScanSummaryCard label="Scan B" scan={rightScan} />
          </div>

          {leftScan && rightScan && (
            <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/80">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-950/70 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Metric</th>
                    <th className="px-4 py-3">{leftScan.filename}</th>
                    <th className="px-4 py-3">{rightScan.filename}</th>
                    <th className="px-4 py-3">Delta (B - A)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 text-slate-200">
                  <tr>
                    <td className="px-4 py-2.5 font-medium text-slate-400">Release Decision</td>
                    <td className="px-4 py-2.5">
                      <span className={`rounded-full border px-2.5 py-0.5 text-xs font-bold ${leftDecision.badgeClass}`}>
                        {leftDecision.label}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={`rounded-full border px-2.5 py-0.5 text-xs font-bold ${rightDecision.badgeClass}`}>
                        {rightDecision.label}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-400">
                      {leftDecision.label === rightDecision.label ? "Unchanged" : "Changed"}
                    </td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-medium text-slate-400">Risk Score</td>
                    <td className="px-4 py-2.5 font-bold">
                      {leftScan.risk_summary?.score != null ? `${leftScan.risk_summary.score}/100` : "N/A"}
                      {leftScan.status === "partial" && <span className="ml-1 text-xs text-amber-300">(partial)</span>}
                    </td>
                    <td className="px-4 py-2.5 font-bold">
                      {rightScan.risk_summary?.score != null ? `${rightScan.risk_summary.score}/100` : "N/A"}
                      {rightScan.status === "partial" && <span className="ml-1 text-xs text-amber-300">(partial)</span>}
                    </td>
                    <td className="px-4 py-2.5">{formatDelta(leftScore, rightScore, true)}</td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-medium text-slate-400">Architecture</td>
                    <td className="px-4 py-2.5 font-mono">{leftScan.arch || "unknown"}</td>
                    <td className="px-4 py-2.5 font-mono">{rightScan.arch || "unknown"}</td>
                    <td className="px-4 py-2.5 text-xs text-slate-400">
                      {leftScan.arch === rightScan.arch ? "Same" : "Different"}
                    </td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-medium text-slate-400">Extracted Files</td>
                    <td className="px-4 py-2.5">{leftScan.file_count ?? 0}</td>
                    <td className="px-4 py-2.5">{rightScan.file_count ?? 0}</td>
                    <td className="px-4 py-2.5">
                      {formatDelta(leftScan.file_count ?? 0, rightScan.file_count ?? 0, false)}
                    </td>
                  </tr>
                  <tr>
                    <td className="px-4 py-2.5 font-medium text-slate-400">Duration</td>
                    <td className="px-4 py-2.5">{formatDuration(leftScan.duration_seconds)}</td>
                    <td className="px-4 py-2.5">{formatDuration(rightScan.duration_seconds)}</td>
                    <td className="px-4 py-2.5 text-xs text-slate-400">
                      {typeof leftScan.duration_seconds === "number" && typeof rightScan.duration_seconds === "number"
                        ? `${rightScan.duration_seconds - leftScan.duration_seconds >= 0 ? "+" : ""}${(
                            rightScan.duration_seconds - leftScan.duration_seconds
                          ).toFixed(1)}s`
                        : "—"}
                    </td>
                  </tr>
                  {SEVERITIES.map((sev) => (
                    <tr key={sev.key}>
                      <td className={`px-4 py-2.5 font-medium ${sev.color}`}>{sev.label} Findings</td>
                      <td className="px-4 py-2.5 font-semibold">{leftCounts[sev.key] ?? 0}</td>
                      <td className="px-4 py-2.5 font-semibold">{rightCounts[sev.key] ?? 0}</td>
                      <td className="px-4 py-2.5">
                        {formatDelta(leftCounts[sev.key] ?? 0, rightCounts[sev.key] ?? 0, true)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}
