import React from "react";

export default function ScanHistory({ scans, activeScanId, onSelect, onDelete }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-4">
      <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-3">
        Recent Scans ({scans.length})
      </h3>
      <div className="space-y-2 max-h-[520px] overflow-y-auto pr-1">
        {scans.map((item) => {
          const active = item.id === activeScanId;
          return (
            <div
              key={item.id}
              onClick={() => onSelect(item.id)}
              className={`cursor-pointer rounded-lg border p-3 transition ${
                active
                  ? "border-cyan-500 bg-cyan-950/30"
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
                <span className="uppercase">{item.status}</span>
                {item.risk_score != null ? (
                  <span className="font-semibold text-slate-200">
                    {item.risk_score}/100 ({item.risk_rating})
                  </span>
                ) : item.risk_rating ? (
                  <span className="font-semibold text-amber-300">{item.risk_rating}</span>
                ) : null}
              </div>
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
