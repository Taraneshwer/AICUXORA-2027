import React, { useEffect, useState } from "react";
import { CheckCircle2, Clock, Loader2, MinusCircle, XCircle, Ban } from "lucide-react";
import { formatDuration } from "../utils/releaseDecision.js";

const PIPELINE_STAGES = [
  { key: "upload", label: "Upload & SHA-256", synthetic: "upload" },
  { key: "extractor", label: "Firmware Extraction" },
  { key: "vuln_scanner", label: "CVE Analysis" },
  { key: "yara_scanner", label: "YARA Analysis" },
  { key: "secret_scanner", label: "Secret Analysis" },
  { key: "binary_analyzer", label: "Binary Analysis" },
  { key: "backdoor_detector", label: "Backdoor Analysis" },
  { key: "ml_triage", label: "ML Triage" },
  { key: "sbom_generator", label: "SBOM Generation" },
  { key: "scoring", label: "Risk Scoring" },
  { key: "persistence", label: "Persistence", synthetic: "persistence" },
];

const TERMINAL_STATUSES = new Set(["completed", "partial", "inconclusive", "failed", "cancelled"]);

const STAGE_STYLE = {
  done: "border-emerald-200 bg-emerald-50 text-emerald-800",
  running: "border-indigo-300 bg-indigo-50 text-indigo-800",
  pending: "border-slate-200 bg-slate-50 text-slate-500",
  skipped: "border-amber-200 bg-amber-50 text-amber-800",
  error: "border-red-200 bg-red-50 text-red-800",
};

function StageIcon({ state }) {
  if (state === "done") return <CheckCircle2 className="h-4 w-4 text-emerald-600 shrink-0" />;
  if (state === "running") return <Loader2 className="h-4 w-4 text-indigo-600 animate-spin shrink-0" />;
  if (state === "error") return <XCircle className="h-4 w-4 text-red-600 shrink-0" />;
  if (state === "skipped") return <MinusCircle className="h-4 w-4 text-amber-600 shrink-0" />;
  return <Clock className="h-4 w-4 text-slate-400 shrink-0" />;
}

export default function ScanProgress({ scan, onCancel }) {
  const [elapsedSec, setElapsedSec] = useState(null);

  useEffect(() => {
    if (!scan) return undefined;
    const isTerminal = TERMINAL_STATUSES.has(scan.status);
    if (isTerminal) {
      setElapsedSec(typeof scan.duration_seconds === "number" ? scan.duration_seconds : null);
      return undefined;
    }
    const createdMs = scan.created_at ? new Date(scan.created_at).getTime() : Date.now();
    const tick = () => {
      const diff = Math.max(0, (Date.now() - createdMs) / 1000);
      setElapsedSec(diff);
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [scan]);

  if (!scan) return null;

  const progress = scan.progress || {};
  const modExecMap = Object.fromEntries(
    (scan.module_executions || []).map((m) => [m.module, m])
  );
  const isTerminal = TERMINAL_STATUSES.has(scan.status);

  const resolvedStages = PIPELINE_STAGES.map((stage) => {
    if (stage.synthetic === "upload") {
      return { ...stage, state: "done", durationMs: null };
    }
    if (stage.synthetic === "persistence") {
      const st = isTerminal
        ? scan.status === "failed"
          ? "done"
          : "done"
        : progress.scoring === "done"
        ? "running"
        : "pending";
      return { ...stage, state: st, durationMs: null };
    }
    const exec = modExecMap[stage.key];
    const state = exec?.status || progress[stage.key] || "pending";
    return {
      ...stage,
      state,
      durationMs: typeof exec?.duration_ms === "number" ? exec.duration_ms : null,
    };
  });

  const finishedCount = resolvedStages.filter((s) =>
    ["done", "skipped", "error"].includes(s.state)
  ).length;
  const pct = Math.round((finishedCount / resolvedStages.length) * 100);
  const activeStage = resolvedStages.find((s) => s.state === "running");

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-4 mb-4">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-base font-semibold text-slate-900">{scan.filename}</h3>
            <span
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold uppercase ${
                scan.status === "completed"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                  : scan.status === "failed" || scan.status === "cancelled"
                  ? "border-red-200 bg-red-50 text-red-700"
                  : scan.status === "partial" || scan.status === "inconclusive"
                  ? "border-amber-300 bg-amber-50 text-amber-800"
                  : "border-indigo-200 bg-indigo-50 text-indigo-700"
              }`}
            >
              {scan.status}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Scan ID: <code className="font-mono text-slate-700">{scan.id}</code>
            {" "}&bull; Extraction:{" "}
            <strong className="uppercase text-slate-700">{scan.extraction_status || "queued"}</strong>
            {" "}&bull; Elapsed:{" "}
            <strong className="text-slate-700">{formatDuration(elapsedSec)}</strong>
            {activeStage && (
              <>
                {" "}&bull; Active Stage:{" "}
                <strong className="text-indigo-700">{activeStage.label}</strong>
              </>
            )}
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="text-right">
            <div className="text-sm font-bold text-slate-900">{pct}%</div>
            <div className="text-[11px] text-slate-500">
              {finishedCount}/{resolvedStages.length} stages
            </div>
          </div>
          {!isTerminal && onCancel && (
            <button
              type="button"
              onClick={() => onCancel(scan.id)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-red-200 bg-red-50 px-3 py-1.5 text-xs font-semibold text-red-700 hover:bg-red-100"
            >
              <Ban className="h-3.5 w-3.5" />
              Cancel Scan
            </button>
          )}
        </div>
      </div>

      <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100 mb-4">
        <div
          className={`h-full transition-all ${
            scan.status === "failed"
              ? "bg-red-500"
              : scan.status === "partial" || scan.status === "inconclusive"
              ? "bg-amber-500"
              : "bg-indigo-600"
          }`}
          style={{ width: `${pct}%` }}
        />
      </div>

      {scan.error_message && (
        <div className="mb-4 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800">
          <strong>Pipeline Notice:</strong> {scan.error_message}
        </div>
      )}

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-6">
        {resolvedStages.map((stage) => (
          <div
            key={stage.key}
            className={`rounded-lg border px-3 py-2 text-xs ${
              STAGE_STYLE[stage.state] || STAGE_STYLE.pending
            }`}
          >
            <div className="flex items-center gap-1.5 font-semibold">
              <StageIcon state={stage.state} />
              <span className="truncate" title={stage.label}>
                {stage.label}
              </span>
            </div>
            <div className="mt-1 flex items-center justify-between text-[10px] uppercase tracking-wide opacity-80">
              <span>{stage.state}</span>
              {stage.durationMs !== null && (
                <span>{(stage.durationMs / 1000).toFixed(1)}s</span>
              )}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
