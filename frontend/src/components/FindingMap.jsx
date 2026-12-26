import React, { useEffect, useMemo, useRef, useState } from "react";
import { ArrowRight } from "lucide-react";
import { severityLabel } from "./marks.jsx";
import { fetchComparisonDetail } from "../api/client.js";
import { href } from "../hooks/useHashRoute.js";
import { SEVERITY_RANK } from "../utils/labels.js";
import { owaspIot } from "../utils/owasp.js";
import { plural } from "../utils/format.js";

const LIT = {
  critical: ["bg-lit-crit", "text-lit-crit"],
  high: ["bg-lit-high", "text-lit-high"],
  medium: ["bg-lit-medium", "text-lit-medium"],
  low: ["bg-bar-muted", "text-bar-muted"],
  info: ["bg-bar-muted", "text-bar-muted"],
};

const GROUPS = [
  ["resolved", "Gone in the update", () => "border border-bar-muted/70"],
  ["unconfirmed", "Unconfirmed", () => "border border-dashed border-bar-muted"],
  ["remaining", "In both versions", () => "bg-bar-line"],
  ["new", "Only in the update", (f) => (LIT[f.severity] || LIT.info)[0]],
];

/** One square per finding of a saved comparison; the ones the update introduced are lit by severity. */
/** "3 critical, 3 high": the colours of the squares, in words. */
const bySeverity = (items) =>
  Object.keys(SEVERITY_RANK)
    .map((s) => [items.filter((f) => f.severity === s).length, severityLabel(s).toLowerCase()])
    .filter(([n]) => n)
    .map(([n, s]) => `${n} ${s}`)
    .join(", ");

export default function FindingMap({ comparison }) {
  const [comp, setComp] = useState(null);
  const [picked, setPicked] = useState(0);
  const gridRef = useRef(null);

  useEffect(() => {
    let current = true;
    fetchComparisonDetail(comparison.id)
      .then((data) => current && setComp(data))
      .catch(() => {}); // the headline and links still work without the squares
    return () => {
      current = false;
    };
  }, [comparison.id]);

  const { groups, flat } = useMemo(() => {
    const all = [];
    const list = GROUPS.map(([key, label, fill]) => {
      const items = [...(comp?.findings?.[key] || [])].sort(
        (a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) || (b.cvss ?? 0) - (a.cvss ?? 0)
      );
      const from = all.length;
      all.push(...items.map((f) => ({ ...f, state: label })));
      return { key, label, fill, items, from };
    });
    return { groups: list.filter((g) => g.items.length), flat: all };
  }, [comp]);

  useEffect(() => {
    const first = groups.find((g) => g.key === "new") || groups[0];
    if (first) setPicked(first.from);
  }, [groups]);

  const onKeyDown = (e) => {
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const next = (picked + step + flat.length) % flat.length;
    setPicked(next);
    gridRef.current.querySelector(`[data-i="${next}"]`)?.focus();
  };

  const f = flat[picked];
  const label = f && owaspIot(f);

  return (
    <div className="grid gap-x-10 gap-y-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div ref={gridRef} role="group" aria-label="Findings, one square each. Use the arrow keys to move." onKeyDown={onKeyDown} className="min-h-[13rem] space-y-4">
        {groups.map((g) => (
          <div key={g.key}>
            <p className="mb-1.5 text-sm text-bar-muted">
              <span className="font-semibold tabular-nums text-bar-ink">{g.items.length}</span> {g.label.toLowerCase()}
              {g.key === "new" && `: ${bySeverity(g.items)}`}
            </p>
            <div className="flex flex-wrap gap-[3px]">
              {g.items.map((item, i) => {
                const at = g.from + i;
                return (
                  <button
                    key={at}
                    type="button"
                    data-i={at}
                    tabIndex={at === picked ? 0 : -1}
                    aria-pressed={at === picked}
                    aria-label={`${severityLabel(item.severity)}: ${item.title}`}
                    onClick={() => setPicked(at)}
                    onMouseEnter={() => setPicked(at)}
                    onFocus={() => setPicked(at)}
                    style={g.key === "new" ? { animationDelay: `${i * 35}ms` } : undefined}
                    className={`h-6 w-6 rounded transition-transform duration-150 sm:h-7 sm:w-7 ${g.fill(item)} ${
                      g.key === "new" ? "light-up" : ""
                    } ${at === picked ? "relative z-[1] scale-110 outline outline-2 outline-offset-2 outline-bar-ink" : ""}`}
                  />
                );
              })}
            </div>
          </div>
        ))}
      </div>
      <div className="flex min-h-[13rem] flex-col rounded bg-bar-raise p-5">
        {f && (
          <>
            <p className="text-sm">
              <span className={`font-semibold ${(LIT[f.severity] || LIT.info)[1]}`}>{severityLabel(f.severity)}</span>
              <span className="text-bar-muted">, {f.state.toLowerCase()}</span>
            </p>
            <p className="mt-1.5 text-lg font-semibold">{f.title}</p>
            <p className="wrap-any mt-1 font-mono text-xs text-bar-muted">{f.file}</p>
            <p className="mt-3 text-sm">{f.recommendation}</p>
            {label && (
              <p className="mt-3 text-sm text-bar-muted">
                OWASP IoT {label.id}: {label.name}
              </p>
            )}
            {(f.needs_verification || f.module === "yara_scanner") && (
              <p className="mt-1 text-sm text-bar-muted">A lead to check by hand, not proof.</p>
            )}
          </>
        )}
        <a
          href={href("compare", comparison.id)}
          className="mt-auto inline-flex items-center gap-1.5 self-start pt-4 text-sm font-medium underline decoration-bar-muted underline-offset-4 hover:decoration-bar-ink"
        >
          Open all {plural(flat.length || Object.values(comparison.counts || {}).slice(0, 4).reduce((a, b) => a + b, 0), "finding")}
          <ArrowRight className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
        </a>
      </div>
    </div>
  );
}
