import React from "react";

const STAGES = [
  { key: "extractor", label: "M1: Extraction" },
  { key: "vuln_scanner", label: "M2: CVE & Hardening" },
  { key: "backdoor_detector", label: "M3: Backdoor Audit" },
  { key: "secret_scanner", label: "M4: Secret Scanner" },
  { key: "scoring", label: "M4: Risk Scoring" },
];

const STATUS_STYLE = {
  pending: "border-slate-700 bg-slate-900 text-slate-400",
  running: "border-cyan-500/60 bg-cyan-950/40 text-cyan-300 animate-pulse",
  done: "border-emerald-500/50 bg-emerald-950/30 text-emerald-300",
  error: "border-rose-500/50 bg-rose-950/40 text-rose-300",
};

export default function ScanProgress({ scan }) {
  if (!scan) return null;
  const progress = scan.progress || {};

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
          </p>
        </div>
        {scan.error_message && (
          <span className="rounded bg-rose-950 px-3 py-1 text-xs text-rose-300 border border-rose-700">
            {scan.error_message}
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {STAGES.map((stage) => {
          const state = progress[stage.key] || "pending";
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
