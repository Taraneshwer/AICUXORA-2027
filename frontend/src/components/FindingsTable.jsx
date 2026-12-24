import React, { useMemo, useState } from "react";
import { ChevronDown, ChevronRight, Search } from "lucide-react";

const SEV_BADGE = {
  critical: "bg-red-50 text-red-700 border-red-200",
  high: "bg-orange-50 text-orange-700 border-orange-200",
  medium: "bg-yellow-50 text-yellow-800 border-yellow-300",
  low: "bg-blue-50 text-blue-700 border-blue-200",
  info: "bg-slate-100 text-slate-600 border-slate-200",
};

const CLASS_LABEL = {
  confirmed_vulnerability: { text: "Confirmed", cls: "bg-red-50 text-red-700 border-red-200" },
  security_weakness: { text: "Weakness", cls: "bg-amber-50 text-amber-800 border-amber-200" },
  suspicious_indicator: { text: "Suspicious", cls: "bg-purple-50 text-purple-700 border-purple-200" },
  requires_verification: { text: "Verify", cls: "bg-amber-50 text-amber-800 border-amber-300" },
  informational: { text: "Info", cls: "bg-slate-100 text-slate-600 border-slate-200" },
};

export default function FindingsTable({ findings = [] }) {
  const [severityFilter, setSeverityFilter] = useState("all");
  const [moduleFilter, setModuleFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [query, setQuery] = useState("");
  const [expandedIndex, setExpandedIndex] = useState(null);

  const categories = useMemo(() => {
    const set = new Set();
    findings.forEach((f) => {
      if (f.category) set.add(f.category);
    });
    return Array.from(set).sort();
  }, [findings]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((item) => {
      if (severityFilter !== "all" && item.severity !== severityFilter) return false;
      if (moduleFilter !== "all" && item.module !== moduleFilter) return false;
      if (categoryFilter !== "all" && (item.category || "") !== categoryFilter) return false;
      if (
        q &&
        !`${item.title} ${item.file} ${item.evidence} ${item.cve || ""} ${item.type} ${item.category || ""}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [findings, severityFilter, moduleFilter, categoryFilter, query]);

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
        <div>
          <h3 className="text-base font-semibold text-slate-900">
            Security Findings ({filtered.length} of {findings.length})
          </h3>
          <p className="text-xs text-slate-500">
            Click any finding row to expand redacted evidence, classification details, and remediation guidance.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search CVE, file, rule..."
              className="rounded-lg border border-slate-300 bg-white pl-8 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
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
            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
          >
            <option value="all">All Modules</option>
            <option value="extractor">Extractor</option>
            <option value="vuln_scanner">CVE Scanner</option>
            <option value="yara_scanner">YARA Engine</option>
            <option value="binary_analyzer">Binary Analyzer</option>
            <option value="backdoor_detector">Backdoor Auditor</option>
            <option value="secret_scanner">Secret Scanner</option>
            <option value="ml_triage">ML Triage</option>
          </select>
          {categories.length > 0 && (
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-700"
            >
              <option value="all">All Categories</option>
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
          )}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              <th className="py-2.5 pl-3 pr-2 w-6"></th>
              <th className="py-2.5 pr-3">Severity</th>
              <th className="py-2.5 pr-3">Finding &amp; Classification</th>
              <th className="py-2.5 pr-3">Module / Category</th>
              <th className="py-2.5 pr-3">File Path</th>
              <th className="py-2.5 pr-3">CVE / CVSS</th>
              <th className="py-2.5 pr-3 text-right">Confidence</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {filtered.map((item, idx) => {
              const isOpen = expandedIndex === idx;
              const clsMeta = CLASS_LABEL[item.classification];
              return (
                <React.Fragment key={`${item.module}-${item.file}-${item.title}-${idx}`}>
                  <tr
                    onClick={() => setExpandedIndex(isOpen ? null : idx)}
                    className="cursor-pointer hover:bg-slate-50 transition"
                  >
                    <td className="py-3 pl-3 pr-2 align-top text-slate-400">
                      {isOpen ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                    </td>
                    <td className="py-3 pr-3 align-top">
                      <span
                        className={`inline-block rounded border px-2 py-0.5 text-[11px] font-bold uppercase ${
                          SEV_BADGE[item.severity] || SEV_BADGE.info
                        }`}
                      >
                        {item.severity}
                      </span>
                    </td>
                    <td className="py-3 pr-3 align-top">
                      <div className="font-medium text-slate-900">{item.title}</div>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {clsMeta && (
                          <span className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${clsMeta.cls}`}>
                            {clsMeta.text}
                          </span>
                        )}
                        {item.needs_verification && (
                          <span className="inline-block rounded border border-amber-300 bg-amber-50 px-1.5 py-0.5 text-[10px] font-semibold text-amber-800">
                            Manual Verification Required
                          </span>
                        )}
                        {item.cwe && (
                          <span className="inline-block rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-mono text-slate-600">
                            {item.cwe}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 pr-3 align-top text-xs">
                      <code className="font-mono text-slate-700">{item.module}</code>
                      {item.category && (
                        <div className="text-[11px] text-slate-500 mt-0.5">{item.category}</div>
                      )}
                    </td>
                    <td className="py-3 pr-3 align-top text-xs">
                      <code className="font-mono text-indigo-700 break-all">{item.file}</code>
                    </td>
                    <td className="py-3 pr-3 align-top text-xs text-slate-700 whitespace-nowrap">
                      {item.cve ? (
                        <span className="font-semibold text-red-700">
                          {item.cve}
                          {item.cvss != null ? ` (${item.cvss})` : ""}
                        </span>
                      ) : item.cvss != null ? (
                        `CVSS ${item.cvss}`
                      ) : (
                        "—"
                      )}
                    </td>
                    <td className="py-3 pr-3 align-top text-right text-xs font-medium text-slate-600">
                      {typeof item.confidence === "number" ? `${Math.round(item.confidence * 100)}%` : "—"}
                    </td>
                  </tr>
                  {isOpen && (
                    <tr className="bg-slate-50/90">
                      <td colSpan={7} className="px-6 py-4 text-xs space-y-2.5 border-t border-slate-100">
                        <div>
                          <span className="font-semibold text-slate-700">Evidence (secrets redacted): </span>
                          <code className="mt-1 block rounded border border-slate-200 bg-white px-3 py-2 font-mono text-slate-800 break-all">
                            {item.evidence}
                          </code>
                        </div>
                        <div>
                          <span className="font-semibold text-emerald-700">Recommended Remediation: </span>
                          <span className="text-slate-700">{item.recommendation}</span>
                        </div>
                        {item.metadata?.rule_id && (
                          <div className="text-slate-500">
                            <strong>Detection Rule:</strong> <code>{item.metadata.rule_id}</code>
                            {item.metadata.rule_group ? ` (${item.metadata.rule_group})` : ""}
                          </div>
                        )}
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-500">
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
