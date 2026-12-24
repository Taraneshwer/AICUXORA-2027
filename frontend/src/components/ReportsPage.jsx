import React from "react";
import { Download, FileCode, FileText, GitCompare, Printer } from "lucide-react";
import { getComparisonReportUrl, getReportUrl, getSbomUrl } from "../api/client.js";
import { formatDate, getReleaseDecision } from "../utils/releaseDecision.js";

export default function ReportsPage({ scans, comparisons = [] }) {
  const finishedScans = scans.filter((s) =>
    ["completed", "partial", "inconclusive", "failed"].includes(s.status)
  );

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h2 className="text-lg font-bold text-slate-900">Firmware Assessment Reports</h2>
        <p className="mt-1 text-xs text-slate-600">
          Export persisted security assessment reports in standalone HTML, structured JSON, PDF (gracefully
          falls back to print-ready HTML when WeasyPrint is not installed), and CycloneDX 1.5 SBOM formats.
        </p>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase text-slate-500">
                <th className="py-2.5 pl-3 pr-3">Firmware</th>
                <th className="py-2.5 pr-3">Status &amp; Score</th>
                <th className="py-2.5 pr-3">Release Decision</th>
                <th className="py-2.5 pr-3">Timestamp</th>
                <th className="py-2.5 pr-3 text-right">Exports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {finishedScans.map((s) => {
                const dec = getReleaseDecision(s);
                return (
                  <tr key={s.id} className="hover:bg-slate-50">
                    <td className="py-3 pl-3 pr-3">
                      <div className="font-semibold text-slate-900">{s.filename}</div>
                      <div className="text-[11px] font-mono text-slate-500">{s.id}</div>
                    </td>
                    <td className="py-3 pr-3 text-xs">
                      <span className="font-semibold uppercase text-slate-700">{s.status}</span> &bull;{" "}
                      <strong>{s.risk_score != null ? `${s.risk_score}/100` : "N/A"}</strong>
                    </td>
                    <td className="py-3 pr-3">
                      <span className={`inline-block rounded-full border px-2 py-0.5 text-[11px] font-semibold ${dec.badgeClass}`}>
                        {dec.label}
                      </span>
                    </td>
                    <td className="py-3 pr-3 text-xs text-slate-500 whitespace-nowrap">
                      {formatDate(s.completed_at || s.created_at)}
                    </td>
                    <td className="py-3 pr-3 text-right whitespace-nowrap">
                      <div className="inline-flex flex-wrap gap-1.5 justify-end">
                        <a
                          href={getReportUrl(s.id, "html")}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 rounded-md bg-indigo-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-indigo-700"
                        >
                          <FileText className="h-3.5 w-3.5" />
                          HTML
                        </a>
                        <a
                          href={getReportUrl(s.id, "pdf")}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <Printer className="h-3.5 w-3.5" />
                          PDF
                        </a>
                        <a
                          href={getReportUrl(s.id, "json")}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                        >
                          <FileCode className="h-3.5 w-3.5" />
                          JSON
                        </a>
                        {s.status === "completed" && (
                          <a
                            href={getSbomUrl(s.id)}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-indigo-700 hover:bg-indigo-50"
                          >
                            <Download className="h-3.5 w-3.5" />
                            SBOM
                          </a>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
              {finishedScans.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-sm text-slate-500">
                    No finished firmware scans available for export yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Comparison Reports */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex items-center gap-2 mb-1">
          <GitCompare className="h-4 w-4 text-indigo-600" />
          <h2 className="text-lg font-bold text-slate-900">Comparative Vulnerability Reports</h2>
        </div>
        <p className="text-xs text-slate-600 mb-4">
          Dedicated cross-version firmware comparison reports showing Resolved, New, Remaining, and Unconfirmed findings.
        </p>

        {comparisons.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50 py-8 text-center text-xs text-slate-500">
            No saved comparisons yet. Run a comparison in the Firmware Comparison section to generate comparison reports.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 uppercase text-slate-500">
                  <th className="py-2.5 pl-3 pr-3">Comparison Pair</th>
                  <th className="py-2.5 pr-3">Trend</th>
                  <th className="py-2.5 pr-3">Summary</th>
                  <th className="py-2.5 pr-3">Created</th>
                  <th className="py-2.5 pr-3 text-right">Export</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {comparisons.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-50">
                    <td className="py-3 pl-3 pr-3 font-semibold text-slate-900">
                      {c.original_filename} &rarr; {c.updated_filename}
                    </td>
                    <td className="py-3 pr-3 uppercase font-semibold text-slate-700">
                      {c.risk_trend}
                      {c.risk_delta != null ? ` (${c.risk_delta > 0 ? "+" : ""}${c.risk_delta})` : ""}
                    </td>
                    <td className="py-3 pr-3 text-slate-600">
                      {c.counts?.resolved ?? 0} resolved &bull; {c.counts?.new ?? 0} new &bull;{" "}
                      {c.counts?.remaining ?? 0} remaining &bull; {c.counts?.unconfirmed ?? 0} unconfirmed
                    </td>
                    <td className="py-3 pr-3 text-slate-500">{formatDate(c.created_at)}</td>
                    <td className="py-3 pr-3 text-right whitespace-nowrap space-x-1.5">
                      <a
                        href={getComparisonReportUrl(c.id, "html")}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 rounded-md bg-indigo-600 px-2.5 py-1 font-semibold text-white hover:bg-indigo-700"
                      >
                        HTML
                      </a>
                      <a
                        href={getComparisonReportUrl(c.id, "json")}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50"
                      >
                        JSON
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
