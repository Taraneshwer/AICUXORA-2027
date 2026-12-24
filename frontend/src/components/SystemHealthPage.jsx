import React from "react";
import { CheckCircle2, Database, RefreshCw, Server, Shield, XCircle } from "lucide-react";

export default function SystemHealthPage({ health, systemInfo, onRefresh }) {
  const tools = systemInfo?.tools || health?.tools || {};
  const cve = systemInfo?.cve_database || {};
  const yara = systemInfo?.yara || {};
  const ml = systemInfo?.ml_triage || {};
  const limits = systemInfo?.limits || {};
  const plat = systemInfo?.platform || {};

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div>
          <h2 className="text-lg font-bold text-slate-900">System Health &amp; Analysis Environment</h2>
          <p className="mt-1 text-xs text-slate-600">
            Live host and container capabilities reported directly by <code>/api/health</code> and{" "}
            <code>/api/system/info</code>.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh Status
        </button>
      </div>

      {/* Runtime Status Cards */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
            <Server className="h-4 w-4 text-indigo-600" />
            Service Status
          </div>
          <dl className="mt-3 space-y-2 text-xs">
            <div className="flex justify-between">
              <dt className="text-slate-600">Backend API</dt>
              <dd className={`font-bold ${health?.status === "ok" ? "text-emerald-700" : "text-red-700"}`}>
                {health?.status === "ok" ? "Online" : "Offline"}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">Frontend Dashboard</dt>
              <dd className="font-bold text-emerald-700">Active (React 18 / Vite)</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">Operating System</dt>
              <dd className="font-mono text-slate-900">
                {plat.system || "—"} {plat.release || ""} ({plat.machine || "—"})
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">Python Runtime</dt>
              <dd className="font-mono text-slate-900">{plat.python_version || "—"}</dd>
            </div>
          </dl>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
            <Database className="h-4 w-4 text-indigo-600" />
            Offline Intelligence &amp; ML
          </div>
          <dl className="mt-3 space-y-2 text-xs">
            <div className="flex justify-between">
              <dt className="text-slate-600">CVE Database</dt>
              <dd className="font-semibold text-slate-900">
                {cve.valid ? `Valid (v${cve.version})` : "Unavailable"}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">Indexed CVEs / Components</dt>
              <dd className="font-semibold text-slate-900">
                {cve.total_cves ?? 0} CVEs / {cve.component_count ?? 0} components
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">YARA Rule Engine</dt>
              <dd className="font-semibold text-slate-900">
                {yara.yara_available ? `${yara.valid_groups} valid groups` : "Unavailable"}
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">ML Triage Model</dt>
              <dd className="font-semibold text-amber-700">
                {ml.model_loaded ? `Loaded (${ml.active_model})` : "Inactive (No Trained Model)"}
              </dd>
            </div>
          </dl>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500">
            <Shield className="h-4 w-4 text-indigo-600" />
            Security &amp; Resource Limits
          </div>
          <dl className="mt-3 space-y-2 text-xs">
            <div className="flex justify-between">
              <dt className="text-slate-600">Max Upload Size</dt>
              <dd className="font-semibold text-slate-900">{limits.max_upload_mb ?? 200} MB</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">Max Extracted Size</dt>
              <dd className="font-semibold text-slate-900">{limits.max_extracted_mb ?? 1024} MB</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">Max Extracted Files</dt>
              <dd className="font-semibold text-slate-900">{limits.max_extracted_files ?? 50000}</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-slate-600">Max Depth / Timeout</dt>
              <dd className="font-semibold text-slate-900">
                {limits.max_recursion_depth ?? 4} levels / {limits.extraction_timeout_s ?? 120}s
              </dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Extraction & Static Analysis Utilities */}
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <h3 className="text-sm font-bold text-slate-900 mb-3">
          Extraction &amp; Static Analysis Utilities
        </h3>
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5">
          {Object.entries(tools).map(([toolName, ok]) => (
            <div
              key={toolName}
              className={`flex items-center justify-between rounded-lg border px-3 py-2 text-xs ${
                ok
                  ? "border-emerald-200 bg-emerald-50/50 text-emerald-900"
                  : "border-slate-200 bg-slate-50 text-slate-500"
              }`}
            >
              <span className="font-mono font-medium truncate">{toolName}</span>
              {ok ? (
                <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" />
              ) : (
                <XCircle className="h-4 w-4 text-slate-400 shrink-0" />
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
