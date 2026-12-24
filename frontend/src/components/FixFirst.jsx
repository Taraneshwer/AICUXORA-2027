import React, { useState } from "react";
import Button from "./ui/Button.jsx";
import { Severity } from "./marks.jsx";

/** Remediation items carry no module name, but every YARA title starts with its rule ID. */
const isYaraMatch = (item) => item.title.startsWith("YARA [");

/** Ordered remediation list from the risk engine. `onPick` makes titles jump to the matching finding. */
export default function FixFirst({ scan, limit, expandable = false, onPick }) {
  const [showAll, setShowAll] = useState(false);
  const all = scan.risk_summary?.prioritized_remediation || [];
  const items = showAll ? all : all.slice(0, limit);
  if (items.length === 0) {
    return (
      <p className="text-ink-2">
        {scan.status === "completed"
          ? "The scan produced no prioritised fixes."
          : "No fixes can be listed because the scan did not finish. Re-run it before deciding."}
      </p>
    );
  }
  return (
    <>
      <ol className="divide-y divide-rule text-sm">
        {items.map((item, i) => (
          <li
            key={`${item.title}-${item.file}-${i}`}
            className="grid grid-cols-[1.25rem_5.5rem_minmax(0,1fr)] items-start gap-x-2 py-2"
          >
            <span className="tabular-nums text-ink-2">{item.priority ?? i + 1}</span>
            <Severity value={item.severity} />
            <div className="min-w-0">
              {onPick ? (
                <button type="button" onClick={() => onPick(item)} className="link text-left font-medium">
                  {item.title}
                </button>
              ) : (
                <span className="font-medium">{item.title}</span>
              )}
              {isYaraMatch(item) && <span className="text-ink-2"> (verify manually)</span>}
              <span className="ml-2 wrap-any font-mono text-xs text-ink-2">{item.file}</span>
              <p className="text-ink-2">{item.recommendation}</p>
            </div>
          </li>
        ))}
      </ol>
      {expandable && all.length > items.length && (
        <Button variant="quiet" className="-ml-3" onClick={() => setShowAll(true)}>
          Show all {all.length}
        </Button>
      )}
    </>
  );
}
