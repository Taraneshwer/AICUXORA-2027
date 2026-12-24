import React, { useMemo, useState } from "react";
import { Eye, FileText, GitCompare, Search, Trash2 } from "lucide-react";
import { getReportUrl } from "../api/client.js";
import { formatDate, formatDuration, getReleaseDecision } from "../utils/releaseDecision.js";

export default function ScanHistoryPage({
  scans,
  onSelectScan,
  onDeleteScan,
  onCompareWith,
}) {
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return scans.filter((s) => {
      if (statusFilter !== "all" && s.status !== statusFilter) return false;
      if (
        q &&
        !`${s.filename} ${s.id} ${s.arch || ""} ${s.status}`.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [scans, query, statusFilter]);

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Scan History ({filtered.length})</h2>
          <p className="text-xs text-slate-500">
            Persisted SQLite firmware security assessments. View details, export reports, compare versions, or remove scans.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter filename, ID, arch..."
              className="rounded-lg border border-slate-300 bg-white pl-8 pr-3 py-1.5 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
          >
            <option value="all">All Statuses</option>
            <option value="completed">Completed</option>
            <option value="partial">Partial</option>
            <option value="inconclusive">Inconclusive</option>
            <option value="failed">Failed</option>
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              <th className="py-2.5 pl-3 pr-3">Firmware Filename</th>
              <th className="py-2.5 pr-3">Scan ID</th>
              <th className="py-2.5 pr-3">Date</th>
              <th className="py-2.5 pr-3">Status</th>
              <th className="py-2.5 pr-3">Risk Score</th>
              <th className="py-2.5 pr-3">Release Decision</th>
              <th className="py-2.5 pr-3 text-right">Findings</th>
              <th className="py-2.5 pr-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {filtered.map((s) => {
              const dec = getReleaseDecision(s);
              const isPartial = s.status === "partial";
              return (
                <tr key={s.id} className="hover:bg-slate-50 transition">
                  <td className="py-3 pl-3 pr-3">
                    <div className="font-semibold text-slate-900 max-w-[240px] truncate" title={s.filename}>
                      {s.filename}
                    </div>
                    <div className="text-[11px] text-slate-500">
                      {s.arch || "unknown"} &bull; {s.file_count ?? 0} files &bull; {formatDuration(s.duration_seconds)}
                    </div>
                  </td>
                  <td className="py-3 pr-3 font-mono text-xs text-slate-600">{s.id}</td>
                  <td className="py-3 pr-3 text-xs text-slate-600 whitespace-nowrap">
                    {formatDate(s.created_at)}
                  </td>
                  <td className="py-3 pr-3">
                    <span
                      className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase ${
                        s.status === "completed"
                          ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                          : s.status === "failed"
                          ? "border-red-200 bg-red-50 text-red-700"
                          : "border-amber-300 bg-amber-50 text-amber-800"
                      }`}
                    >
                      {s.status}
                    </span>
                  </td>
                  <td className="py-3 pr-3 text-xs">
                    {s.risk_score != null ? (
                      <span className={`font-bold ${isPartial ? "text-amber-700" : "text-slate-900"}`}>
                        {s.risk_score}/100 ({isPartial ? "Partial" : s.risk_rating})
                      </span>
                    ) : (
                      <span className="font-semibold text-amber-700">{s.risk_rating || "N/A"}</span>
                    )}
                  </td>
                  <td className="py-3 pr-3">
                    <span className={`inline-block rounded-full border px-2 py-0.5 text-[11px] font-semibold ${dec.badgeClass}`}>
                      {dec.label}
                    </span>
                  </td>
                  <td className="py-3 pr-3 text-right text-xs font-semibold text-slate-800">
                    {s.risk_summary?.total_findings ?? 0}
                  </td>
                  <td className="py-3 pr-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => onSelectScan(s.id)}
                        title="View scan details"
                        className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Details
                      </button>
                      <a
                        href={getReportUrl(s.id, "html")}
                        target="_blank"
                        rel="noreferrer"
                        title="Open HTML report"
                        className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-indigo-700 hover:bg-indigo-50"
                      >
                        <FileText className="h-3.5 w-3.5" />
                        Report
                      </a>
                      <button
                        type="button"
                        onClick={() => onCompareWith(s.id)}
                        title="Compare this scan"
                        className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-white px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100"
                      >
                        <GitCompare className="h-3.5 w-3.5" />
                        Compare
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeleteScan(s.id)}
                        title="Delete scan"
                        className="inline-flex items-center rounded-md border border-red-200 bg-white p-1 text-red-600 hover:bg-red-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="py-10 text-center text-sm text-slate-500">
                  No scans match your filter criteria.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
