import React, { useEffect, useState } from "react";
import { Check, LoaderCircle, Minus, X } from "lucide-react";
import Button from "./ui/Button.jsx";
import { ACTIVE_STATUSES, MODULES, STATUS_LABELS } from "../utils/labels.js";
import { formatDuration } from "../utils/format.js";

const FINISHED = new Set(["done", "skipped", "error"]);

const STATE = {
  done: { icon: Check, label: "Done", cls: "text-petrol" },
  running: { icon: LoaderCircle, label: "Running", cls: "text-ink", spin: true },
  pending: { icon: null, label: "Waiting", cls: "text-ink-3" },
  skipped: { icon: Minus, label: "Skipped", cls: "text-ink-2" },
  notRun: { icon: Minus, label: "Not run", cls: "text-ink-2" },
  error: { icon: X, label: "Did not finish", cls: "text-ink font-semibold" },
};

function resolveStages(scan) {
  const executions = Object.fromEntries((scan.module_executions || []).map((m) => [m.module, m]));
  return Object.entries(MODULES).map(([key, m]) => {
    const exec = executions[key];
    let state = exec?.status || scan.progress?.[key] || "pending";
    if (!FINISHED.has(state) && !ACTIVE_STATUSES.has(scan.status)) state = "notRun";
    return { key, name: m.stage, state, exec };
  });
}

/** Per-module status, duration and errors; used live and in the finished result. */
export function PipelineTable({ scan }) {
  return (
    <table className="w-full max-w-3xl text-sm">
      <caption className="sr-only">Scan steps</caption>
      <thead>
        <tr className="border-b border-ink text-left text-ink-2">
          <th scope="col" className="py-1.5 pr-2 font-medium">
            Step
          </th>
          <th scope="col" className="px-2 py-1.5 font-medium">
            State
          </th>
          <th scope="col" className="hidden px-2 py-1.5 text-right font-medium sm:table-cell">
            Findings
          </th>
          <th scope="col" className="py-1.5 pl-2 text-right font-medium">
            Time
          </th>
        </tr>
      </thead>
      <tbody>
        {resolveStages(scan).map(({ key, name, state, exec }) => {
          const s = STATE[state] || STATE.pending;
          const Icon = s.icon;
          return (
            <tr key={key} className="border-b border-rule align-top">
              <td className={`py-1.5 pr-2 ${state === "pending" ? "text-ink-2" : ""}`}>
                {name}
                {exec?.error && <div className="break-words text-xs text-ink-2">{exec.error}</div>}
                {key === "ml_triage" && state === "skipped" && (
                  <div className="text-xs text-ink-2">No trained model is installed.</div>
                )}
              </td>
              <td className={`whitespace-nowrap px-2 py-1.5 ${s.cls}`}>
                <span className="inline-flex items-center gap-1.5">
                  {Icon && (
                    <Icon
                      className={`h-3.5 w-3.5 ${s.spin ? "animate-spin" : ""}`}
                      strokeWidth={2.25}
                      aria-hidden="true"
                    />
                  )}
                  {s.label}
                </span>
              </td>
              <td className="hidden px-2 py-1.5 text-right tabular-nums sm:table-cell">
                {exec?.findings_count ?? "–"}
              </td>
              <td className="whitespace-nowrap py-1.5 pl-2 text-right tabular-nums">
                {exec ? formatDuration(exec.duration_ms / 1000) : "–"}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

export default function ScanProgress({ scan, onCancel }) {
  const [now, setNow] = useState(Date.now());
  const [cancelling, setCancelling] = useState(false);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const stages = resolveStages(scan);
  const finished = stages.filter((s) => FINISHED.has(s.state)).length;
  const running = stages.filter((s) => s.state === "running").map((s) => s.name);
  const elapsed = Math.max(0, (now - new Date(scan.created_at).getTime()) / 1000);

  const cancel = async () => {
    setCancelling(true);
    if (!(await onCancel(scan.id))) setCancelling(false);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3 border-t border-ink pt-4">
        <div>
          <p role="status" className="text-xl font-semibold">
            {cancelling
              ? "Cancelling, waiting for the current step to stop"
              : running.length
                ? running.join(", ")
                : STATUS_LABELS[scan.status]}
          </p>
          <p className="tabular-nums text-ink-2">
            {finished} of {stages.length} steps finished, {formatDuration(elapsed)} elapsed
          </p>
        </div>
        <Button onClick={cancel} disabled={cancelling}>
          {cancelling ? "Cancelling" : "Cancel scan"}
        </Button>
      </div>
      <div
        role="progressbar"
        aria-label="Scan progress"
        aria-valuemin={0}
        aria-valuemax={stages.length}
        aria-valuenow={finished}
        className="flex gap-0.5"
      >
        {stages.map((s) => (
          <div
            key={s.key}
            className={`h-2 flex-1 ${
              FINISHED.has(s.state) ? "bg-petrol" : s.state === "running" ? "animate-pulse bg-petrol-pale" : "bg-rule"
            }`}
          />
        ))}
      </div>
      <PipelineTable scan={scan} />
    </div>
  );
}
