import React, { useMemo, useState } from "react";
import DataTable from "./ui/DataTable.jsx";
import Select from "./ui/Select.jsx";
import Button from "./ui/Button.jsx";
import { Marked, SearchText } from "./ui/Marked.jsx";
import { Facts, SearchField } from "./ui/layout.jsx";
import { Severity, severityLabel } from "./marks.jsx";
import { BASIS_LABELS, SEVERITIES, SEVERITY_RANK, moduleLabel } from "../utils/labels.js";
import { OWASP_IOT, owaspIot } from "../utils/owasp.js";
import { formatPercent, humanize } from "../utils/format.js";

/** A YARA match is only ever an indicator, whether or not the API flags it. */
const needsCheck = (f) => f.needs_verification || f.module === "yara_scanner";

const compareText = (get) => (a, b) => (get(a.original) || "").localeCompare(get(b.original) || "");

const COLUMNS = [
  {
    id: "severity",
    header: "Severity",
    accessorFn: (f) => SEVERITY_RANK[f.severity] ?? 9,
    // Ties fall back to CVSS so the worst item is first within a severity.
    sortingFn: (a, b) =>
      (SEVERITY_RANK[a.original.severity] ?? 9) - (SEVERITY_RANK[b.original.severity] ?? 9) ||
      (b.original.cvss ?? -1) - (a.original.cvss ?? -1),
    cell: ({ row }) => <Severity value={row.original.severity} />,
    meta: { className: "w-24" },
  },
  {
    accessorKey: "title",
    header: "Finding",
    cell: ({ row: { original: f } }) => (
      <div className="min-w-[11rem]">
        <span className="font-medium">
          <Marked>{f.title}</Marked>
        </span>
        {needsCheck(f) && <span className="text-ink-2"> (verify manually)</span>}
        <div className="wrap-any font-mono text-xs text-ink-2 lg:hidden">
          <Marked>{f.file}</Marked>
        </div>
      </div>
    ),
  },
  {
    accessorKey: "file",
    header: "File",
    cell: ({ getValue }) => <span className="wrap-any font-mono text-xs leading-5"><Marked>{getValue()}</Marked></span>,
    meta: { className: "hidden lg:table-cell w-[26%]" },
  },
  {
    accessorKey: "module",
    header: "Module",
    sortingFn: compareText((f) => moduleLabel(f.module)),
    cell: ({ getValue }) => <span className="whitespace-nowrap">{moduleLabel(getValue())}</span>,
    meta: { className: "hidden md:table-cell" },
  },
  {
    id: "reference",
    header: "CVE / CWE",
    accessorFn: (f) => f.cve || f.cwe || "",
    cell: ({ getValue }) => <span className="whitespace-nowrap font-mono text-xs leading-5">{getValue() || "–"}</span>,
    meta: { className: "hidden md:table-cell" },
  },
  {
    id: "owasp",
    header: "OWASP IoT",
    accessorFn: (f) => owaspIot(f)?.id || "",
    cell: ({ row }) => {
      const o = owaspIot(row.original);
      return o ? <span title={o.name}>{o.id}</span> : "–";
    },
    meta: { className: "hidden xl:table-cell" },
  },
  {
    accessorKey: "cvss",
    header: "CVSS",
    sortDescFirst: true,
    sortUndefined: "last",
    accessorFn: (f) => f.cvss ?? undefined,
    cell: ({ getValue }) => (getValue() === undefined ? "–" : getValue().toFixed(1)),
    meta: { align: "right", className: "hidden sm:table-cell" },
  },
  {
    accessorKey: "confidence",
    header: "Confidence",
    sortDescFirst: true,
    cell: ({ getValue }) => formatPercent(getValue()),
    meta: { align: "right", className: "hidden sm:table-cell" },
  },
];

function Evidence({ label, value, missing }) {
  return (
    <div>
      <h4 className="font-medium">{label}</h4>
      {value ? (
        <pre className="mt-1 whitespace-pre-wrap wrap-any rounded border border-rule bg-sheet px-3 py-2 font-mono text-xs leading-5">
          {value}
        </pre>
      ) : (
        <p className="text-ink-2">{missing}</p>
      )}
    </div>
  );
}

function FindingDetail({ finding: f }) {
  const meta = f.metadata || {};
  const compared = "original_evidence" in f;
  const owasp = owaspIot(f);
  return (
    <div className="grid gap-x-8 gap-y-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <div className="space-y-4">
        {compared ? (
          <>
            {f.comparison_note && <p className="text-ink-2">{f.comparison_note}</p>}
            <Evidence label="Evidence in original" value={f.original_evidence} missing="Not found in the original." />
            <Evidence label="Evidence in updated" value={f.updated_evidence} missing="Not found in the updated version." />
          </>
        ) : (
          <Evidence label="Evidence (secrets masked)" value={f.evidence} missing="No evidence recorded." />
        )}
        <div>
          <h4 className="font-medium">What to do</h4>
          <p>{f.recommendation || "No recommendation recorded."}</p>
        </div>
        {f.module === "yara_scanner" && (
          <p className="text-ink-2">
            A YARA match is a suspicious indicator. Check the file by hand; the match alone does not confirm a backdoor.
          </p>
        )}
      </div>
      <Facts
        className="content-start"
        items={[
          ["File", <span className="wrap-any font-mono text-xs">{f.file}</span>],
          ["Basis", BASIS_LABELS[f.classification]],
          ["Verification", needsCheck(f) ? "Needs manual verification" : "Not flagged for manual check"],
          ["Confidence", formatPercent(f.confidence)],
          ["CVE", f.cve && <code>{f.cve}</code>],
          ["CWE", f.cwe && <code>{f.cwe}</code>],
          ["OWASP IoT", owasp && `${owasp.id}: ${owasp.name}`],
          ["CVSS", f.cvss != null ? f.cvss.toFixed(1) : null],
          ["Component", meta.component && `${meta.component} ${meta.detected_version || ""}`],
          ["Module", moduleLabel(f.module)],
          ["Category", f.category && humanize(f.category)],
          ["Rule", meta.rule_id && <code>{meta.rule_id}</code>],
          ["Rule note", meta.explanation],
        ]}
      />
    </div>
  );
}

const options = (values, allLabel, toLabel) => [
  { value: "all", label: allLabel },
  ...values.map((v) => ({ value: v, label: toLabel(v) })),
];

const distinct = (rows, key) => [...new Set(rows.map((r) => r[key]).filter(Boolean))].sort();

/** Findings with severity, module, category and text filters. `initialQuery` seeds the search box. */
export default function FindingsTable({ findings, caption, empty, initialQuery = "" }) {
  const [severities, setSeverities] = useState(() => new Set());
  const [module, setModule] = useState("all");
  const [category, setCategory] = useState("all");
  const [owasp, setOwasp] = useState("all");
  const [query, setQuery] = useState(initialQuery);

  // Everything except severity, so the severity buttons can show how many rows each would give.
  const matching = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter(
      (f) =>
        (module === "all" || f.module === module) &&
        (category === "all" || f.category === category) &&
        (owasp === "all" || owaspIot(f)?.id === owasp) &&
        (!q ||
          [f.title, f.file, f.evidence, f.original_evidence, f.updated_evidence, f.cve, f.cwe, f.type, f.metadata?.rule_id]
            .filter(Boolean)
            .join(" ")
            .toLowerCase()
            .includes(q))
    );
  }, [findings, module, category, owasp, query]);

  const rows = useMemo(
    () => (severities.size ? matching.filter((f) => severities.has(f.severity)) : matching),
    [matching, severities]
  );

  const filtered = severities.size > 0 || module !== "all" || category !== "all" || owasp !== "all" || query !== "";
  const reset = () => {
    setSeverities(new Set());
    setModule("all");
    setCategory("all");
    setOwasp("all");
    setQuery("");
  };
  const toggleSeverity = (s) =>
    setSeverities((prev) => {
      const next = new Set(prev);
      if (!next.delete(s)) next.add(s);
      return next;
    });

  if (findings.length === 0) return <div className="border-y border-rule py-8 text-ink-2">{empty}</div>;

  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <div role="group" aria-label="Filter by severity" className="flex flex-wrap">
          {SEVERITIES.map((s) => {
            const count = matching.filter((f) => f.severity === s).length;
            const on = severities.has(s);
            return (
              <button
                key={s}
                type="button"
                aria-pressed={on}
                onClick={() => toggleSeverity(s)}
                className={`relative -ml-px h-10 border px-1.5 transition-colors sm:h-9 text-sm sm:px-2.5 first:ml-0 first:rounded-l last:rounded-r focus-visible:z-10 ${
                  on ? "z-[1] border-ink bg-ink text-sheet" : "border-edge bg-sheet hover:bg-well"
                }`}
              >
                {severityLabel(s)} <span className="tabular-nums">{count}</span>
              </button>
            );
          })}
        </div>
        <Select
          label="Module"
          value={module}
          onChange={setModule}
          options={options(distinct(findings, "module"), "All modules", moduleLabel)}
        />
        <Select
          label="Category"
          value={category}
          onChange={setCategory}
          options={options(distinct(findings, "category"), "All categories", humanize)}
        />
        <Select
          label="OWASP IoT category"
          value={owasp}
          onChange={setOwasp}
          options={options(
            Object.keys(OWASP_IOT).filter((id) => findings.some((f) => owaspIot(f)?.id === id)),
            "All OWASP IoT",
            (id) => `${id} ${OWASP_IOT[id]}`
          )}
        />
        <SearchField
          label="Search title, file, CVE, evidence"
          value={query}
          onChange={setQuery}
          className="min-w-[12rem] flex-1"
        />
        {filtered && (
          <Button variant="quiet" onClick={reset}>
            Clear filters
          </Button>
        )}
      </div>
      <p role="status" className="mb-1 text-sm text-ink-2">
        {filtered ? `Showing ${rows.length} of ${findings.length} findings` : `${findings.length} findings`}
      </p>
      <SearchText.Provider value={query}>
      <DataTable
        caption={caption}
        columns={COLUMNS}
        data={rows}
        getRowId={(f, i) => String(f.id ?? f.identity ?? i)}
        initialSorting={[{ id: "severity", desc: false }]}
        rowLabel={(f) => f.title}
        renderDetail={(f) => <FindingDetail finding={f} />}
        empty="No findings match these filters."
      />
      </SearchText.Provider>
    </div>
  );
}
