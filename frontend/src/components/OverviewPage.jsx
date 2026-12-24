import React from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  FileWarning,
  GitCompare,
  Layers,
  ShieldAlert,
  UploadCloud,
} from "lucide-react";
import { formatDate, getReleaseDecision } from "../utils/releaseDecision.js";

export default function OverviewPage({
  stats,
  scans,
  systemInfo,
  health,
  onSelectScan,
  onNavigate,
  onCompareWith,
}) {
  const byStatus = stats?.scans_by_status || {};
  const bySev = stats?.findings_by_severity || {};
  const completedCount = byStatus.completed || 0;
  const failedOrIncCount =
    (byStatus.failed || 0) + (byStatus.inconclusive || 0) + (byStatus.partial || 0);
  const avgScore = stats?.average_risk_score;
  const tools = systemInfo?.tools || health?.tools || {};
  const availableTools = Object.entries(tools)
    .filter(([, ok]) => Boolean(ok))
    .map(([name]) => name);

  const kpis = [
    {
      label: "Total Scans",
      value: stats?.total_scans ?? scans.length,
      sub: `${completedCount} completed`,
      icon: Activity,
      tone: "text-indigo-600 bg-indigo-50",
    },
    {
      label: "Completed / Failed",
      value: `${completedCount} / ${failedOrIncCount}`,
      sub: `${byStatus.failed || 0} failed, ${(byStatus.partial || 0) + (byStatus.inconclusive || 0)} partial/inc`,
      icon: CheckCircle2,
      tone: "text-emerald-600 bg-emerald-50",
    },
    {
      label: "Average Risk Score",
      value: avgScore != null ? `${avgScore}/100` : "N/A",
      sub: "Across scored scans",
      icon: ShieldAlert,
      tone: "text-orange-600 bg-orange-50",
    },
    {
      label: "Critical Findings",
      value: bySev.critical ?? 0,
      sub: `${bySev.high ?? 0} High findings`,
      icon: AlertTriangle,
      tone: "text-red-600 bg-red-50",
    },
    {
      label: "Identified Components",
      value: stats?.total_components ?? 0,
      sub: `${stats?.total_comparisons ?? 0} saved comparisons`,
      icon: Layers,
      tone: "text-blue-600 bg-blue-50",
    },
  ];

  const recentScans = scans.slice(0, 6);
  const latestAssessed = scans
    .filter((s) => ["completed", "partial", "inconclusive", "failed"].includes(s.status))
    .slice(0, 4);

  return (
    <div className="space-y-6">
      {/* Intro Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="max-w-2xl">
          <h2 className="text-xl font-bold text-slate-900">FirmScope Security Overview</h2>
          <p className="mt-1 text-sm text-slate-600">
            Offline-first IoT firmware security assessment platform identifying vulnerabilities, suspicious
            backdoor indicators, exposed credentials, vulnerable software components, and cross-version
            security regressions.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onNavigate("scans")}
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-sm hover:bg-indigo-700"
          >
            <UploadCloud className="h-4 w-4" />
            New Firmware Scan
          </button>
          <button
            type="button"
            onClick={() => onNavigate("compare")}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50"
          >
            <GitCompare className="h-4 w-4" />
            Compare Firmware
          </button>
        </div>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                  {kpi.label}
                </span>
                <span className={`rounded-lg p-2 ${kpi.tone}`}>
                  <Icon className="h-4 w-4" />
                </span>
              </div>
              <div className="mt-3 text-2xl font-extrabold text-slate-900">{kpi.value}</div>
              <div className="mt-1 text-xs text-slate-500">{kpi.sub}</div>
            </div>
          );
        })}
      </div>

      {/* Main Content Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Recent Scan Activity */}
        <div className="lg:col-span-8 rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-base font-semibold text-slate-900">Recent Scan Activity</h3>
            <button
              type="button"
              onClick={() => onNavigate("history")}
              className="text-xs font-semibold text-indigo-600 hover:text-indigo-800"
            >
              View All History &rarr;
            </button>
          </div>

          {recentScans.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50 py-10 text-center">
              <FileWarning className="mx-auto h-8 w-8 text-slate-400" />
              <p className="mt-2 text-sm font-medium text-slate-700">No firmware scans recorded yet</p>
              <p className="mt-1 text-xs text-slate-500">
                Upload a router, camera, or embedded Linux firmware image to begin static analysis.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                    <th className="py-2 pr-3">Firmware</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Arch</th>
                    <th className="py-2 pr-3">Risk Score</th>
                    <th className="py-2 pr-3">Release Decision</th>
                    <th className="py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {recentScans.map((s) => {
                    const dec = getReleaseDecision(s);
                    return (
                      <tr key={s.id} className="hover:bg-slate-50">
                        <td className="py-2.5 pr-3">
                          <div className="font-medium text-slate-900 truncate max-w-[200px]" title={s.filename}>
                            {s.filename}
                          </div>
                          <div className="text-[11px] text-slate-500">{formatDate(s.created_at)}</div>
                        </td>
                        <td className="py-2.5 pr-3 text-xs font-semibold uppercase text-slate-700">
                          {s.status}
                        </td>
                        <td className="py-2.5 pr-3 text-xs font-mono text-slate-600">{s.arch || "—"}</td>
                        <td className="py-2.5 pr-3 text-xs font-bold text-slate-900">
                          {s.risk_score != null ? `${s.risk_score}/100` : "N/A"}
                        </td>
                        <td className="py-2.5 pr-3">
                          <span className={`inline-block rounded-full border px-2 py-0.5 text-[11px] font-semibold ${dec.badgeClass}`}>
                            {dec.label}
                          </span>
                        </td>
                        <td className="py-2.5 text-right whitespace-nowrap space-x-2">
                          <button
                            type="button"
                            onClick={() => onSelectScan(s.id)}
                            className="text-xs font-semibold text-indigo-600 hover:text-indigo-800"
                          >
                            Open
                          </button>
                          <button
                            type="button"
                            onClick={() => onCompareWith(s.id)}
                            className="text-xs font-medium text-slate-600 hover:text-slate-900"
                          >
                            Compare
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right Column: Latest Assessments & System Health */}
        <div className="lg:col-span-4 space-y-5">
          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-slate-900">System Health &amp; Tools</h3>
              <button
                type="button"
                onClick={() => onNavigate("health")}
                className="text-xs font-semibold text-indigo-600 hover:text-indigo-800"
              >
                Details &rarr;
              </button>
            </div>
            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Backend API</span>
                <span
                  className={`rounded-full px-2 py-0.5 font-semibold ${
                    health?.status === "ok"
                      ? "bg-emerald-50 text-emerald-700"
                      : "bg-red-50 text-red-700"
                  }`}
                >
                  {health?.status === "ok" ? "Online" : "Offline"}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">Offline CVE Database</span>
                <span className="font-semibold text-slate-800">
                  {systemInfo?.cve_database?.valid
                    ? `v${systemInfo.cve_database.version} (${systemInfo.cve_database.total_cves} CVEs)`
                    : "Checking..."}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">YARA Rule Groups</span>
                <span className="font-semibold text-slate-800">
                  {systemInfo?.yara?.valid_groups ?? 0} active
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-600">ML Triage</span>
                <span className="font-medium text-slate-500">
                  {systemInfo?.ml_triage?.model_loaded ? "Active" : "Inactive (No Model)"}
                </span>
              </div>
            </div>

            <div className="mt-4 border-t border-slate-100 pt-3">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                <Cpu className="h-3.5 w-3.5" />
                Detected Analysis Utilities ({availableTools.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {availableTools.slice(0, 12).map((t) => (
                  <span
                    key={t}
                    className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-mono text-slate-700"
                  >
                    {t}
                  </span>
                ))}
                {availableTools.length === 0 && (
                  <span className="text-xs text-slate-400">Checking host tools...</span>
                )}
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="text-sm font-semibold text-slate-900 mb-3">Latest Security Assessments</h3>
            <div className="space-y-2.5">
              {latestAssessed.map((s) => {
                const dec = getReleaseDecision(s);
                return (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => onSelectScan(s.id)}
                    className="w-full text-left rounded-lg border border-slate-200 bg-slate-50/70 p-3 hover:border-indigo-300 transition"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-slate-900">{s.filename}</span>
                      <span className="text-xs font-bold text-slate-800 shrink-0">
                        {s.risk_score != null ? `${s.risk_score}/100` : "N/A"}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2">
                      <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${dec.badgeClass}`}>
                        {dec.label}
                      </span>
                      <span className="text-[11px] text-slate-500">
                        {s.risk_summary?.total_findings ?? 0} findings
                      </span>
                    </div>
                  </button>
                );
              })}
              {latestAssessed.length === 0 && (
                <p className="text-xs text-slate-500">No completed assessments yet.</p>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
