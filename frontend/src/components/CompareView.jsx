import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  CheckCircle2,
  FileText,
  GitCompare,
  HelpCircle,
  Minus,
  Trash2,
} from "lucide-react";
import {
  createComparison,
  deleteComparison,
  fetchComparisonDetail,
  getComparisonReportUrl,
} from "../api/client.js";
import { formatDate, formatDuration } from "../utils/releaseDecision.js";

const SEV_BADGE = {
  critical: "bg-red-50 text-red-700 border-red-200",
  high: "bg-orange-50 text-orange-700 border-orange-200",
  medium: "bg-yellow-50 text-yellow-800 border-yellow-300",
  low: "bg-blue-50 text-blue-700 border-blue-200",
  info: "bg-slate-100 text-slate-600 border-slate-200",
};

const DECISION_BADGE = {
  ready_to_release: "bg-emerald-50 text-emerald-800 border-emerald-300",
  release_with_fixes: "bg-orange-50 text-orange-800 border-orange-300",
  hold_release: "bg-red-50 text-red-800 border-red-300",
  cannot_decide: "bg-amber-50 text-amber-800 border-amber-300",
};

const BUCKET_META = [
  { key: "new", label: "New (Regressions)", accent: "border-t-red-600 text-red-700 bg-red-50/40" },
  { key: "unconfirmed", label: "Unconfirmed", accent: "border-t-indigo-500 text-indigo-700 bg-indigo-50/40" },
  { key: "remaining", label: "Remaining", accent: "border-t-amber-500 text-amber-800 bg-amber-50/40" },
  { key: "resolved", label: "Resolved", accent: "border-t-emerald-600 text-emerald-700 bg-emerald-50/40" },
];

function FirmwareCard({ title, meta }) {
  if (!meta) return null;
  const dec = meta.release_decision || { decision: "CANNOT DECIDE", key: "cannot_decide" };
  const isIncomplete = meta.status !== "completed";
  return (
    <div
      className={`rounded-xl border p-5 shadow-sm ${
        isIncomplete ? "border-amber-300 bg-amber-50/30" : "border-slate-200 bg-white"
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">{title}</div>
          <div className="truncate text-base font-bold text-slate-900" title={meta.filename}>
            {meta.filename}
          </div>
          <div className="mt-0.5 text-xs text-slate-500">
            ID: <code className="font-mono text-slate-700">{meta.id}</code> &bull; Status:{" "}
            <strong className="uppercase text-slate-700">{meta.status}</strong>
          </div>
        </div>
        <span
          className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${
            DECISION_BADGE[dec.key] || DECISION_BADGE.cannot_decide
          }`}
        >
          {dec.decision}
        </span>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-2.5 text-xs sm:grid-cols-4">
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
          <div className="text-slate-500">Risk Score</div>
          <div className="mt-0.5 text-base font-extrabold text-slate-900">
            {meta.risk_score != null ? `${meta.risk_score}/100` : "N/A"}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
          <div className="text-slate-500">Architecture</div>
          <div className="mt-0.5 text-sm font-bold text-slate-900">{meta.arch || "unknown"}</div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
          <div className="text-slate-500">Files</div>
          <div className="mt-0.5 text-sm font-bold text-slate-900">{meta.file_count ?? 0}</div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-2.5">
          <div className="text-slate-500">Duration</div>
          <div className="mt-0.5 text-sm font-bold text-slate-900">
            {formatDuration(meta.duration_seconds)}
          </div>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap gap-2 text-[11px] text-slate-600">
        <span>Crit: <strong className="text-red-700">{meta.severity_counts?.critical ?? 0}</strong></span>
        <span>High: <strong className="text-orange-700">{meta.severity_counts?.high ?? 0}</strong></span>
        <span>Med: <strong className="text-yellow-700">{meta.severity_counts?.medium ?? 0}</strong></span>
        <span>Low: <strong className="text-blue-700">{meta.severity_counts?.low ?? 0}</strong></span>
      </div>
    </div>
  );
}

export default function CompareView({
  scans,
  comparisons = [],
  preselectedScanId = "",
  onRefreshComparisons,
}) {
  const comparableScans = scans.filter((s) =>
    ["completed", "partial", "inconclusive"].includes(s.status)
  );

  const [originalId, setOriginalId] = useState(preselectedScanId || "");
  const [updatedId, setUpdatedId] = useState("");
  const [activeComp, setActiveComp] = useState(null);
  const [activeBucket, setActiveBucket] = useState("new");
  const [isRunning, setIsRunning] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (preselectedScanId) {
      setOriginalId(preselectedScanId);
    }
  }, [preselectedScanId]);

  useEffect(() => {
    if (!originalId && comparableScans.length >= 1) {
      setOriginalId(comparableScans[0].id);
    }
    if (!updatedId && comparableScans.length >= 2) {
      const second = comparableScans.find((s) => s.id !== (originalId || comparableScans[0].id));
      if (second) setUpdatedId(second.id);
    }
  }, [comparableScans, originalId, updatedId]);

  const handleRunComparison = async () => {
    if (!originalId || !updatedId) return;
    setIsRunning(true);
    setError("");
    try {
      const created = await createComparison(originalId, updatedId);
      setActiveComp(created);
      setActiveBucket(
        created.counts.new > 0
          ? "new"
          : created.counts.unconfirmed > 0
          ? "unconfirmed"
          : created.counts.resolved > 0
          ? "resolved"
          : "remaining"
      );
      if (onRefreshComparisons) await onRefreshComparisons();
    } catch (err) {
      setError(err.message || "Comparison failed");
    } finally {
      setIsRunning(false);
    }
  };

  const handleOpenSaved = async (compId) => {
    setError("");
    try {
      const detail = await fetchComparisonDetail(compId);
      setActiveComp(detail);
      setActiveBucket(
        detail.counts?.new > 0
          ? "new"
          : detail.counts?.unconfirmed > 0
          ? "unconfirmed"
          : detail.counts?.resolved > 0
          ? "resolved"
          : "remaining"
      );
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDeleteSaved = async (compId) => {
    try {
      await deleteComparison(compId);
      if (activeComp?.id === compId) setActiveComp(null);
      if (onRefreshComparisons) await onRefreshComparisons();
    } catch (err) {
      setError(err.message);
    }
  };

  const activeItems = activeComp?.findings?.[activeBucket] || [];

  return (
    <div className="space-y-6">
      {/* Selector Card */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold text-slate-900">Comparative Firmware Vulnerability Analysis</h2>
            <p className="mt-1 text-xs text-slate-600">
              Compare two persisted firmware scans using normalized finding identities without re-extracting images.
              Missing findings are marked <strong>UNCONFIRMED</strong> whenever the updated scan is incomplete.
            </p>
          </div>
        </div>

        {comparableScans.length < 2 ? (
          <div className="mt-4 rounded-lg border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-sm text-slate-600">
            At least two finished scans are required to run a comparison. Currently {comparableScans.length}{" "}
            eligible scan{comparableScans.length === 1 ? "" : "s"} available.
          </div>
        ) : (
          <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-12 items-end">
            <div className="md:col-span-5">
              <label htmlFor="comp-original" className="block text-xs font-semibold text-slate-700 mb-1">
                Original Firmware (Baseline)
              </label>
              <select
                id="comp-original"
                value={originalId}
                onChange={(e) => setOriginalId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              >
                {comparableScans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.filename} [{s.status}] — {s.risk_score != null ? `${s.risk_score}/100` : "N/A"} ({s.id})
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-5">
              <label htmlFor="comp-updated" className="block text-xs font-semibold text-slate-700 mb-1">
                Updated Firmware (Candidate)
              </label>
              <select
                id="comp-updated"
                value={updatedId}
                onChange={(e) => setUpdatedId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              >
                {comparableScans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.filename} [{s.status}] — {s.risk_score != null ? `${s.risk_score}/100` : "N/A"} ({s.id})
                  </option>
                ))}
              </select>
            </div>

            <div className="md:col-span-2">
              <button
                type="button"
                disabled={isRunning || !originalId || !updatedId || originalId === updatedId}
                onClick={handleRunComparison}
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-indigo-700 disabled:opacity-50"
              >
                <GitCompare className="h-4 w-4" />
                {isRunning ? "Comparing..." : "Compare"}
              </button>
            </div>
          </div>
        )}

        {error && (
          <div className="mt-4 rounded-lg border border-red-200 bg-red-50 px-4 py-2.5 text-xs text-red-800">
            {error}
          </div>
        )}
      </div>

      {/* Active Comparison Results */}
      {activeComp && (
        <div className="space-y-5">
          {activeComp.compatibility_warnings?.length > 0 && (
            <div className="rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-900">
              <div className="flex items-center gap-2 font-bold mb-1">
                <AlertTriangle className="h-4 w-4 text-amber-600" />
                Coverage &amp; Compatibility Limitations
              </div>
              <ul className="list-disc pl-5 space-y-1">
                {activeComp.compatibility_warnings.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
            </div>
          )}

          {/* Trend & Export Bar */}
          <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white px-5 py-4 shadow-sm">
            <div className="flex items-center gap-3">
              {activeComp.risk_trend === "improved" ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 text-xs font-bold text-emerald-700">
                  <ArrowDownRight className="h-4 w-4" />
                  Security Improved ({activeComp.risk_delta} pts)
                </span>
              ) : activeComp.risk_trend === "regressed" ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-red-200 bg-red-50 px-3 py-1 text-xs font-bold text-red-700">
                  <ArrowUpRight className="h-4 w-4" />
                  Security Regressed (+{activeComp.risk_delta} pts)
                </span>
              ) : activeComp.risk_trend === "unchanged" ? (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-100 px-3 py-1 text-xs font-bold text-slate-700">
                  <Minus className="h-4 w-4" />
                  Risk Score Unchanged (0 pts)
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-300 bg-amber-50 px-3 py-1 text-xs font-bold text-amber-800">
                  <HelpCircle className="h-4 w-4" />
                  Inconclusive Risk Delta
                </span>
              )}
              <span className="text-xs text-slate-500">
                Comparison ID: <code className="font-mono text-slate-700">{activeComp.id}</code>
              </span>
            </div>

            <div className="flex flex-wrap gap-2">
              <a
                href={getComparisonReportUrl(activeComp.id, "html")}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-700"
              >
                <FileText className="h-3.5 w-3.5" />
                Comparison HTML Report
              </a>
              <a
                href={getComparisonReportUrl(activeComp.id, "json")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50"
              >
                Download JSON
              </a>
            </div>
          </div>

          {/* Original vs Updated Firmware Cards */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <FirmwareCard title="Original Firmware (Baseline)" meta={activeComp.original_scan} />
            <FirmwareCard title="Updated Firmware (Candidate)" meta={activeComp.updated_scan} />
          </div>

          {/* 4 Classification Buckets */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {BUCKET_META.map((b) => (
              <button
                key={b.key}
                type="button"
                onClick={() => setActiveBucket(b.key)}
                className={`rounded-xl border border-t-4 p-4 text-left transition ${b.accent} ${
                  activeBucket === b.key
                    ? "ring-2 ring-indigo-500 border-slate-300 shadow-sm"
                    : "border-slate-200 hover:border-slate-300"
                }`}
              >
                <div className="text-2xl font-extrabold">{activeComp.counts?.[b.key] ?? 0}</div>
                <div className="mt-0.5 text-xs font-semibold uppercase tracking-wide text-slate-700">
                  {b.label}
                </div>
              </button>
            ))}
          </div>

          {/* Bucket Findings Table */}
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-800 mb-3">
              {BUCKET_META.find((b) => b.key === activeBucket)?.label} ({activeItems.length})
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase text-slate-500">
                    <th className="py-2.5 pl-3 pr-3">Severity</th>
                    <th className="py-2.5 pr-3">Finding &amp; Evidence</th>
                    <th className="py-2.5 pr-3">Module</th>
                    <th className="py-2.5 pr-3">File Path</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {activeItems.map((item, idx) => (
                    <tr key={`${item.identity}-${idx}`} className="hover:bg-slate-50">
                      <td className="py-3 pl-3 pr-3 align-top">
                        <span
                          className={`inline-block rounded border px-2 py-0.5 text-[11px] font-bold uppercase ${
                            SEV_BADGE[item.severity] || SEV_BADGE.info
                          }`}
                        >
                          {item.severity}
                        </span>
                      </td>
                      <td className="py-3 pr-3 align-top">
                        <div className="font-medium text-slate-900">
                          {item.title}
                          {item.cve && (
                            <span className="ml-2 rounded bg-red-50 px-1.5 py-0.5 text-[11px] font-mono font-semibold text-red-700">
                              {item.cve}
                            </span>
                          )}
                        </div>
                        {item.original_evidence && (
                          <div className="mt-1 text-xs text-slate-600">
                            <span className="font-semibold text-slate-700">Original: </span>
                            <code className="font-mono bg-slate-100 px-1.5 py-0.5 rounded break-all">
                              {item.original_evidence}
                            </code>
                          </div>
                        )}
                        {item.updated_evidence && (
                          <div className="mt-1 text-xs text-slate-600">
                            <span className="font-semibold text-slate-700">Updated: </span>
                            <code className="font-mono bg-slate-100 px-1.5 py-0.5 rounded break-all">
                              {item.updated_evidence}
                            </code>
                          </div>
                        )}
                        {item.comparison_note && (
                          <div className="mt-1 text-[11px] text-slate-500">{item.comparison_note}</div>
                        )}
                      </td>
                      <td className="py-3 pr-3 align-top text-xs font-mono text-slate-600">
                        {item.module}
                      </td>
                      <td className="py-3 pr-3 align-top text-xs font-mono text-indigo-700 break-all">
                        {item.file}
                      </td>
                    </tr>
                  ))}
                  {activeItems.length === 0 && (
                    <tr>
                      <td colSpan={4} className="py-8 text-center text-sm text-slate-500">
                        No findings in this classification bucket.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Component Changes + Recommendations */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="text-sm font-semibold text-slate-900 mb-3">Software Component Changes</h3>
              <div className="grid grid-cols-4 gap-2 text-center text-xs mb-3">
                <div className="rounded-lg bg-emerald-50 border border-emerald-200 p-2">
                  <div className="text-base font-bold text-emerald-700">
                    {activeComp.component_changes?.added?.length ?? 0}
                  </div>
                  <div className="text-slate-600">Added</div>
                </div>
                <div className="rounded-lg bg-slate-50 border border-slate-200 p-2">
                  <div className="text-base font-bold text-slate-700">
                    {activeComp.component_changes?.removed?.length ?? 0}
                  </div>
                  <div className="text-slate-600">Removed</div>
                </div>
                <div className="rounded-lg bg-indigo-50 border border-indigo-200 p-2">
                  <div className="text-base font-bold text-indigo-700">
                    {activeComp.component_changes?.changed?.length ?? 0}
                  </div>
                  <div className="text-slate-600">Version Diff</div>
                </div>
                <div className="rounded-lg bg-slate-50 border border-slate-200 p-2">
                  <div className="text-base font-bold text-slate-700">
                    {activeComp.component_changes?.unchanged_count ?? 0}
                  </div>
                  <div className="text-slate-600">Unchanged</div>
                </div>
              </div>
              {activeComp.component_changes?.changed?.length > 0 && (
                <ul className="space-y-1 text-xs text-slate-700">
                  {activeComp.component_changes.changed.map((c, i) => (
                    <li key={i} className="flex items-center justify-between rounded bg-slate-50 px-2.5 py-1.5">
                      <span className="font-semibold">{c.name}</span>
                      <span className="font-mono text-slate-600">
                        {c.original_version} &rarr; <strong className="text-indigo-700">{c.updated_version}</strong>
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
              <h3 className="text-sm font-semibold text-slate-900 mb-3">Security Recommendations</h3>
              <ul className="space-y-2 text-xs text-slate-700">
                {(activeComp.recommendations || []).map((rec, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <CheckCircle2 className="h-4 w-4 text-indigo-600 shrink-0 mt-0.5" />
                    <span>{rec}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* Saved Comparisons History */}
      {comparisons.length > 0 && (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <h3 className="text-sm font-semibold text-slate-900 mb-3">
            Saved Firmware Comparisons ({comparisons.length})
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 uppercase text-slate-500">
                  <th className="py-2 pl-3 pr-3">Original &rarr; Updated</th>
                  <th className="py-2 pr-3">Trend / Delta</th>
                  <th className="py-2 pr-3">New / Resolved / Unconfirmed</th>
                  <th className="py-2 pr-3">Date</th>
                  <th className="py-2 pr-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {comparisons.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-50">
                    <td className="py-2.5 pl-3 pr-3 font-medium text-slate-900">
                      {c.original_filename} &rarr; {c.updated_filename}
                    </td>
                    <td className="py-2.5 pr-3 uppercase font-semibold text-slate-700">
                      {c.risk_trend}
                      {c.risk_delta != null ? ` (${c.risk_delta > 0 ? "+" : ""}${c.risk_delta})` : ""}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-700">
                      <span className="text-red-700 font-semibold">{c.counts?.new ?? 0} new</span> &bull;{" "}
                      <span className="text-emerald-700 font-semibold">{c.counts?.resolved ?? 0} resolved</span> &bull;{" "}
                      <span className="text-indigo-700 font-semibold">{c.counts?.unconfirmed ?? 0} unconfirmed</span>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-500">{formatDate(c.created_at)}</td>
                    <td className="py-2.5 pr-3 text-right whitespace-nowrap space-x-2">
                      <button
                        type="button"
                        onClick={() => handleOpenSaved(c.id)}
                        className="font-semibold text-indigo-600 hover:text-indigo-800"
                      >
                        View
                      </button>
                      <a
                        href={getComparisonReportUrl(c.id, "html")}
                        target="_blank"
                        rel="noreferrer"
                        className="font-medium text-slate-700 hover:text-slate-900"
                      >
                        HTML
                      </a>
                      <button
                        type="button"
                        onClick={() => handleDeleteSaved(c.id)}
                        className="text-red-600 hover:text-red-800 inline-flex items-center"
                        title="Delete comparison"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
