import React from "react";

const ALL_STAGES = [
  { key: "extractor", label: "M1: Extraction" },
  { key: "vuln_scanner", label: "M2: CVE Scanner" },
  { key: "yara_scanner", label: "M3: YARA Rules" },
  { key: "binary_analyzer", label: "M4: ELF Analysis" },
  { key: "backdoor_detector", label: "M5: Backdoor Audit" },
  { key: "secret_scanner", label: "M6: Secret Scanner" },
  { key: "ml_triage", label: "M7: ML Triage" },
  { key: "sbom_generator", label: "M8: SBOM" },
  { key: "scoring", label: "M9: Risk Scoring" },
];

const STATUS_STYLE = {
  pending: "border-slate-700 bg-slate-900 text-slate-400",
  running: "border-cyan-500/60 bg-cyan-950/40 text-cyan-300 animate-pulse",
  done: "border-emerald-500/50 bg-emerald-950/30 text-emerald-300",
  skipped: "border-amber-500/40 bg-amber-950/20 text-amber-300",
  error: "border-rose-500/50 bg-rose-950/40 text-rose-300",
};

export default function ScanProgress({ scan }) {
  if (!scan) return null;
  const progress = scan.progress || {};
  const modExecMap = Object.fromEntries(
    (scan.module_executions || []).map((m) => [m.module, m.status])
  );
  // Preserve compatibility with older 5-stage scans while showing all active stages on new scans
  const stages = ALL_STAGES.filter((s) => s.key in progress || s.key in modExecMap);
  const displayStages = stages.length > 0 ? stages : ALL_STAGES.slice(0, 5);

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
        <div>
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
            Analysis Pipeline — <span className="text-white">{scan.filename}</span>
          </h3>
          <p className="text-xs text-slate-400">
            Scan ID: <code>{scan.id}</code> &bull; Status:{" "}
            <span className="font-semibold uppercase text-cyan-400">{scan.status}</span>
            {scan.extraction_status && (
              <>
                {" "}&bull; Extraction:{" "}
                <span className="font-semibold uppercase text-slate-200">{scan.extraction_status}</span>
              </>
            )}
          </p>
        </div>
        {scan.error_message && (
          <span className="rounded bg-rose-950 px-3 py-1 text-xs text-rose-300 border border-rose-700">
            {scan.error_message}
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {displayStages.map((stage) => {
          const state = modExecMap[stage.key] || progress[stage.key] || "pending";
          return (
            <div
              key={stage.key}
              className={`rounded-lg border px-3 py-2.5 text-center ${
                STATUS_STYLE[state] || STATUS_STYLE.pending
              }`}
            >
              <div className="text-xs font-semibold">{stage.label}</div>
              <div className="mt-1 text-[11px] uppercase tracking-wide opacity-80">{state}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
