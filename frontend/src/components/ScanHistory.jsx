import React from "react";
import { Trash2 } from "lucide-react";
import { getReleaseDecision } from "../utils/releaseDecision.js";

export default function ScanHistory({ scans, activeScanId, onSelect, onDelete }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-sm">
      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-3">
        Recent Scans ({scans.length})
      </h3>
      <div className="space-y-2 max-h-[540px] overflow-y-auto pr-1">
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
                  ? "border-indigo-500 bg-indigo-50/70"
                  : isPartial
                  ? "border-amber-300 bg-amber-50/40 hover:border-amber-400"
                  : "border-slate-200 bg-slate-50/60 hover:border-slate-300"
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="truncate text-xs font-semibold text-slate-900" title={item.filename}>
                  {item.filename}
                </div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    onDelete(item.id);
                  }}
                  className="text-slate-400 hover:text-red-600"
                  title="Delete scan"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
              <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                <span className={`uppercase font-semibold ${isPartial ? "text-amber-700" : ""}`}>
                  {item.status}
                </span>
                {isPartial ? (
                  <span className="font-semibold text-amber-700">
                    {item.risk_score != null ? `${item.risk_score}/100 (Partial)` : "Partial"}
                  </span>
                ) : item.risk_score != null ? (
                  <span className="font-bold text-slate-800">
                    {item.risk_score}/100 ({item.risk_rating})
                  </span>
                ) : item.risk_rating ? (
                  <span className="font-semibold text-amber-700">{item.risk_rating}</span>
                ) : null}
              </div>
              {decision && (
                <div className="mt-1.5">
                  <span
                    className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold ${decision.badgeClass}`}
                  >
                    {decision.label}
                  </span>
                </div>
              )}
            </div>
          );
        })}
        {scans.length === 0 && (
          <p className="text-xs text-slate-500 text-center py-6">
            No scans yet. Upload a firmware image to begin.
          </p>
        )}
      </div>
    </div>
  );
}
