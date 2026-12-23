import React, { useMemo, useState } from "react";

const BADGE_CLASS = {
  critical: "bg-red-500/20 text-red-300 border-red-500/40",
  high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
  medium: "bg-yellow-500/20 text-yellow-200 border-yellow-500/40",
  low: "bg-blue-500/20 text-blue-300 border-blue-500/40",
  info: "bg-slate-600/25 text-slate-300 border-slate-500/40",
};

export default function FindingsTable({ findings = [] }) {
  const [severityFilter, setSeverityFilter] = useState("all");
  const [moduleFilter, setModuleFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [expandedIndex, setExpandedIndex] = useState(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((item) => {
      if (severityFilter !== "all" && item.severity !== severityFilter) return false;
      if (moduleFilter !== "all" && item.module !== moduleFilter) return false;
      if (
        q &&
        !`${item.title} ${item.file} ${item.evidence} ${item.cve || ""} ${item.type}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [findings, severityFilter, moduleFilter, query]);

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <h3 className="text-base font-semibold text-white">
          Security Findings ({filtered.length} / {findings.length})
        </h3>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search CVE, file, title..."
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>
          <select
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100"
          >
            <option value="all">All Modules</option>
            <option value="extractor">Extractor (M1)</option>
            <option value="vuln_scanner">Vuln Scanner (M2)</option>
            <option value="yara_scanner">YARA Scanner (M3)</option>
            <option value="binary_analyzer">Binary Analyzer (M4)</option>
            <option value="backdoor_detector">Backdoor Auditor (M5)</option>
            <option value="secret_scanner">Secret Scanner (M6)</option>
            <option value="ml_triage">ML Triage (M7)</option>
          </select>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <th className="py-2.5 pr-3">Severity</th>
              <th className="py-2.5 pr-3">Finding</th>
              <th className="py-2.5 pr-3">Module</th>
              <th className="py-2.5 pr-3">File</th>
              <th className="py-2.5">CVE / CVSS</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {filtered.map((item, idx) => {
              const isOpen = expandedIndex === idx;
              return (
                <React.Fragment key={`${item.module}-${item.file}-${item.title}-${idx}`}>
                  <tr
                    onClick={() => setExpandedIndex(isOpen ? null : idx)}
                    className="cursor-pointer hover:bg-slate-800/50 transition"
                  >
                    <td className="py-3 pr-3 align-top">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 text-[11px] font-bold uppercase ${
                          BADGE_CLASS[item.severity] || BADGE_CLASS.info
                        }`}
                      >
                        {item.severity}
                      </span>
                    </td>
                    <td className="py-3 pr-3 align-top font-medium text-slate-100">
                      {item.title}
                      {item.needs_verification && (
                        <span className="ml-2 inline-block rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-amber-300">
                          Verify
                        </span>
                      )}
                    </td>
                    <td className="py-3 pr-3 align-top text-xs text-slate-400">
                      <code>{item.module}</code>
                    </td>
                    <td className="py-3 pr-3 align-top text-xs text-cyan-300">
                      <code>{item.file}</code>
                    </td>
                    <td className="py-3 align-top text-xs text-slate-300">
                      {item.cve ? (
                        <span className="font-semibold text-amber-300">
                          {item.cve}
                          {item.cvss != null ? ` (${item.cvss})` : ""}
                        </span>
                      ) : item.cvss != null ? (
                        `CVSS ${item.cvss}`
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="bg-slate-950/70">
                      <td colSpan={5} className="p-4 text-xs space-y-2">
                        <div>
                          <span className="font-semibold text-slate-400">Evidence: </span>
                          <code className="rounded bg-slate-900 px-2 py-1 text-slate-200 break-all">
                            {item.evidence}
                          </code>
                        </div>
                        <div>
                          <span className="font-semibold text-emerald-400">Recommendation: </span>
                          <span className="text-slate-200">{item.recommendation}</span>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={5} className="py-8 text-center text-slate-500">
                  No findings match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
