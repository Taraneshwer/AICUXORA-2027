import React from "react";
import { getReleaseDecision } from "../utils/releaseDecision.js";

export default function ScanHistory({ scans, activeScanId, onSelect, onDelete }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
        Recent Scans ({scans.length})
      </h3>
      <div className="space-y-2 max-h-[520px] overflow-y-auto pr-1">
        {scans.map((item) => {
          const active = item.id === activeScanId;
          const isPartial = item.status === "partial";
          const isFinished = ["completed", "partial", "inconclusive", "failed"].includes(item.status);
          const decision = isFinished ? getReleaseDecision(item) : null;
          return (
            <div
              key={item.id}
              onClick={() => onSelect(item.id)}
              className={`cursor-pointer rounded-lg border p-3 transition ${
                active
                  ? "border-cyan-500 bg-cyan-950/30"
                  : isPartial
                  ? "border-amber-600/50 bg-amber-950/15 hover:border-amber-500/70"
                  : "border-slate-800 bg-slate-950/60 hover:border-slate-700"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="truncate text-sm font-medium text-white" title={item.filename}>
                  {item.filename}
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onDelete(item.id);
                  }}
                  className="text-xs text-slate-500 hover:text-rose-400"
                  title="Delete scan"
                >
                  ✕
                </button>
              </div>
              <div className="mt-1 flex items-center justify-between text-xs text-slate-400">
                <span className={`uppercase ${isPartial ? "font-semibold text-amber-300" : ""}`}>
                  {item.status}
                </span>
                {isPartial ? (
                  <span className="font-semibold text-amber-300">
                    {item.risk_score != null ? `${item.risk_score}/100 (Partial)` : "Partial"}
                  </span>
                ) : item.risk_score != null ? (
                  <span className="font-semibold text-slate-200">
                    {item.risk_score}/100 ({item.risk_rating})
                  </span>
                ) : item.risk_rating ? (
                  <span className="font-semibold text-amber-300">{item.risk_rating}</span>
                ) : null}
              </div>
              {decision && (
                <div className="mt-1.5">
                  <span className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold ${decision.badgeClass}`}>
                    {decision.label}
                  </span>
                </div>
              )}
            </div>
          );
        })}
        {scans.length === 0 && (
          <p className="text-xs text-slate-500 text-center py-6">No scans yet. Upload a firmware image to start.</p>
        )}
      </div>
    </div>
  );
}
