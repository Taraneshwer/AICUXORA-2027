import React, { useEffect, useMemo, useState } from "react";
import * as Tabs from "@radix-ui/react-tabs";
import { ArrowLeftRight, ArrowRight, Check, CircleHelp, Equal, Plus, Trash2 } from "lucide-react";
import Button from "./ui/Button.jsx";
import IconButton from "./ui/IconButton.jsx";
import Select from "./ui/Select.jsx";
import DataTable from "./ui/DataTable.jsx";
import ComparisonsTable from "./ComparisonsTable.jsx";
import FindingsTable from "./FindingsTable.jsx";
import { Loading, Notice, PageHeader, Section } from "./ui/layout.jsx";
import { DecisionMark, ScoreScale, SeverityCount, Status, countsUnknown, severityLabel } from "./marks.jsx";
import { DEMO_MODE, createComparison, fetchComparisonDetail, getComparisonReportUrl } from "../api/client.js";
import { href, navigate } from "../hooks/useHashRoute.js";
import { COMPARABLE_STATUSES } from "../utils/labels.js";
import { formatDate, formatDelta, formatNumber, plural } from "../utils/format.js";

const BUCKETS = [
  {
    key: "new",
    label: "New",
    icon: Plus,
    fill: "bg-ink text-sheet",
    means: "Found only in the updated version. Check these before release.",
    empty: "The updated version introduced no new findings.",
  },
  {
    key: "unconfirmed",
    label: "Unconfirmed",
    icon: CircleHelp,
    fill: "hatch border-y border-ink text-ink",
    means: "Missing from the updated scan, but that scan did not cover enough to call them fixed.",
    empty: "Nothing is unconfirmed: the updated scan covered enough to judge every earlier finding.",
  },
  {
    key: "remaining",
    label: "Remaining",
    icon: Equal,
    fill: "bg-petrol-pale text-ink",
    means: "Found in both versions.",
    empty: "No findings carried over from the original.",
  },
  {
    key: "resolved",
    label: "Resolved",
    icon: Check,
    fill: "bg-petrol text-sheet",
    means: "Found in the original and no longer detected in a completed scan of the updated version.",
    empty: "No earlier finding is confirmed as resolved.",
  },
];
const BUCKET = Object.fromEntries(BUCKETS.map((b) => [b.key, b]));

/* ---------- picking a pair ---------- */

function scanOption(s) {
  const score = s.risk_score != null ? `score ${s.risk_score}` : "no score";
  return { value: s.id, label: s.filename, detail: `${formatDate(s.created_at)}, ${s.status}, ${score}, ${s.id}` };
}

/** Newest scan is the update, the one before it the original, unless the user came from a specific scan. */
function defaultPair(scans, seedId) {
  const seed = Math.max(0, scans.findIndex((s) => s.id === seedId));
  const older = scans[seed + 1];
  if (older) return [older.id, scans[seed].id];
  return [scans[seed]?.id || "", scans[seed - 1]?.id || ""];
}

function PairPicker({ scans, seedId, comparisons, onCreated }) {
  const eligible = useMemo(() => scans.filter((s) => COMPARABLE_STATUSES.has(s.status)), [scans]);
  const [pair, setPair] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [originalId, updatedId] = pair || defaultPair(eligible, seedId);

  useEffect(() => setPair(null), [seedId]);

  if (eligible.length < 2) {
    return (
      <Notice
        title="Two finished scans are needed"
        action={!DEMO_MODE && <Button href={href("scans")}>Scan firmware</Button>}
      >
        {eligible.length === 1
          ? `Only ${eligible[0].filename} is ready. Scan another version of it to compare.`
          : "Scan the original and the updated firmware first. Failed and cancelled scans cannot be compared."}
      </Notice>
    );
  }

  const options = eligible.map(scanOption);
  const unsavedInDemo =
    DEMO_MODE && !comparisons.some((c) => c.original_scan_id === originalId && c.updated_scan_id === updatedId);

  const run = async () => {
    setBusy(true);
    setError("");
    try {
      const created = await createComparison(originalId, updatedId);
      await onCreated();
      navigate("compare", created.id);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="grid items-end gap-3 lg:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto]">
        <div className="min-w-0">
          <label htmlFor="original" className="mb-1 block font-medium">
            Original
          </label>
          <Select id="original" value={originalId} onChange={(v) => setPair([v, updatedId])} options={options} className="w-full" />
        </div>
        <IconButton label="Swap original and updated" icon={ArrowLeftRight} onClick={() => setPair([updatedId, originalId])} className="mb-0.5" />
        <div className="min-w-0">
          <label htmlFor="updated" className="mb-1 block font-medium">
            Updated
          </label>
          <Select id="updated" value={updatedId} onChange={(v) => setPair([originalId, v])} options={options} className="w-full" />
        </div>
        <Button
          variant="primary"
          onClick={run}
          disabled={busy || !originalId || !updatedId || originalId === updatedId || unsavedInDemo}
        >
          {busy ? "Comparing" : "Compare"}
        </Button>
      </div>
      {originalId === updatedId && <p className="mt-2 text-ink-2">Choose two different scans.</p>}
      {unsavedInDemo && originalId !== updatedId && (
        <p className="mt-2 text-ink-2">
          This demo is read-only and has no saved result for this pair. Open a saved comparison below, or run FirmScope
          locally to compare any two scans.
        </p>
      )}
      {error && (
        <div className="mt-3">
          <Notice role="alert" title="The comparison did not run">
            {error}
          </Notice>
        </div>
      )}
    </div>
  );
}

/* ---------- the result ---------- */

const decisionOf = (meta) => {
  const d = meta.release_decision || { key: "cannot_decide", decision: "Cannot decide" };
  const text = d.decision.toLowerCase();
  return { key: d.key, label: text.charAt(0).toUpperCase() + text.slice(1) };
};

function headline(comp) {
  const { counts } = comp;
  const parts = ["resolved", "new", "remaining"].map((k) => `${counts[k]}\u00a0${k}`);
  if (counts.unconfirmed) parts.push(`${counts.unconfirmed}\u00a0unconfirmed`);
  return parts.join(", ");
}

function scoreSentence(comp) {
  const d = comp.risk_delta;
  if (d == null) return "The scores cannot be compared because at least one scan is incomplete.";
  if (d === 0) return "The risk score did not change.";
  return `The risk score went ${d < 0 ? "down" : "up"} by ${plural(Math.abs(d), "point")}.`;
}

function VersionTable({ original, updated, delta }) {
  const rows = [
    ["Release decision", (m) => <DecisionMark decision={decisionOf(m)} />],
    [
      "Risk score",
      (m) => (m.risk_score != null ? `${m.status === "partial" ? "at least " : ""}${m.risk_score}` : "No score"),
      delta == null ? "–" : formatDelta(delta),
    ],
    ...["critical", "high", "medium", "low"].map((s) => [
      severityLabel(s),
      (m) => <SeverityCount severity={s} count={m.severity_counts?.[s]} unknown={countsUnknown(m)} />,
      delta == null ? "–" : formatDelta((updated.severity_counts?.[s] ?? 0) - (original.severity_counts?.[s] ?? 0)),
    ]),
    ["Scan status", (m) => <Status value={m.status} />],
    ["Files", (m) => formatNumber(m.file_count), formatDelta((updated.file_count ?? 0) - (original.file_count ?? 0))],
    ["Architecture", (m) => m.arch || "unknown"],
  ];
  const name = (m) => (
    <a href={href("scans", m.id)} className="link wrap-any font-medium">
      {m.filename}
    </a>
  );
  return (
    <table className="w-full table-fixed text-sm">
      <caption className="sr-only">Original and updated firmware side by side</caption>
      <colgroup>
        <col className="w-[24%]" />
        <col />
        <col />
        <col className="w-[15%]" />
      </colgroup>
      <thead>
        <tr className="border-b border-ink text-left align-bottom">
          <td />
          <th scope="col" className="px-2 py-1.5 font-normal">
            <span className="block text-ink-2">Original</span>
            {name(original)}
          </th>
          <th scope="col" className="px-2 py-1.5 font-normal">
            <span className="block text-ink-2">Updated</span>
            {name(updated)}
          </th>
          <th scope="col" className="py-1.5 pl-2 text-right font-normal text-ink-2">
            Change
          </th>
        </tr>
      </thead>
      <tbody>
        {rows.map(([label, render, change]) => (
          <tr key={label} className="border-b border-rule align-top">
            <th scope="row" className="py-1.5 pr-2 text-left font-normal text-ink-2">
              {label}
            </th>
            <td className="px-2 py-1.5 tabular-nums [&>span]:whitespace-normal">{render(original)}</td>
            <td className="px-2 py-1.5 tabular-nums [&>span]:whitespace-normal">{render(updated)}</td>
            <td className="py-1.5 pl-2 text-right font-medium tabular-nums">{change}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * Two aligned bars. Findings present in both versions share a column, so what
 * was dropped sticks out on the left and what was added sticks out on the right.
 */
function ChangeDiagram({ counts, onPick }) {
  const order = ["resolved", "unconfirmed", "remaining", "new"].filter((k) => counts[k] > 0);
  if (order.length === 0) return <p className="text-ink-2">Neither version has findings to compare.</p>;
  const columns = order.map((k) => `minmax(2.25rem, ${counts[k]}fr)`).join(" ");

  const segment = (key, name) => {
    const b = BUCKET[key];
    return (
      <button
        key={key}
        type="button"
        onClick={() => onPick(key)}
        aria-label={`${counts[key]} ${b.label.toLowerCase()}, in ${name}. Show the list.`}
        className={`h-10 text-left font-semibold tabular-nums hover:opacity-85 ${b.fill}`}
      >
        <span className={key === "unconfirmed" ? "ml-1.5 bg-sheet px-1" : "px-2"}>{counts[key]}</span>
      </button>
    );
  };
  const bar = (name, present) => (
    <>
      <div className="self-center text-sm text-ink-2">{name}</div>
      <div className="grid" style={{ gridTemplateColumns: columns }}>
        {order.map((k) => (present.includes(k) ? segment(k, name) : <div key={k} className="h-10 border-y border-dashed border-rule" />))}
      </div>
    </>
  );

  return (
    <div>
      <div className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-y-1.5">
        {bar("Original", ["resolved", "unconfirmed", "remaining"])}
        {bar("Updated", ["remaining", "new"])}
      </div>
      <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1 text-sm sm:pl-[4.5rem]">
        {order.map((k) => (
          <li key={k} className="flex items-center gap-1.5">
            <span className={`h-3 w-3 ${BUCKET[k].fill}`} aria-hidden="true" />
            {BUCKET[k].label}
          </li>
        ))}
      </ul>
    </div>
  );
}

const COMPONENT_COLUMNS = [
  { accessorKey: "name", header: "Component", cell: ({ getValue }) => <span className="wrap-any font-medium">{getValue()}</span> },
  { accessorKey: "change", header: "Change" },
  {
    accessorKey: "from",
    header: "Original",
    cell: ({ getValue }) => <span className="wrap-any font-mono text-xs leading-5">{getValue() || "–"}</span>,
  },
  {
    accessorKey: "to",
    header: "Updated",
    cell: ({ getValue }) => <span className="wrap-any font-mono text-xs leading-5">{getValue() || "–"}</span>,
  },
];

/** Without full coverage a missing component was only not found, which is not the same as removed. */
function ComponentChanges({ changes, comparable }) {
  const rows = useMemo(
    () => [
      ...(changes.changed || []).map((c) => ({ name: c.name, change: "Version changed", from: c.original_version, to: c.updated_version })),
      ...(changes.added || []).map((c) => ({ name: c.name, change: comparable ? "Added" : "Only found in updated", from: null, to: c.version || "unknown" })),
      ...(changes.removed || []).map((c) => ({ name: c.name, change: comparable ? "Removed" : "Not found in updated", from: c.version || "unknown", to: null })),
    ],
    [changes, comparable]
  );
  return (
    <DataTable
      caption="Component changes"
      columns={COMPONENT_COLUMNS}
      data={rows}
      getRowId={(r) => `${r.change}-${r.name}`}
      empty="No component was added, removed or changed version."
    />
  );
}

function ComparisonResult({ comp, onDelete }) {
  const { counts, original_scan: original, updated_scan: updated } = comp;
  const [bucket, setBucket] = useState(BUCKETS.find((b) => counts[b.key] > 0)?.key || "new");
  const changes = comp.component_changes || {};
  const listRef = React.useRef(null);

  return (
    <div className="space-y-8">
      <PageHeader
        title={headline(comp)}
        actions={
          <>
            <Button href={getComparisonReportUrl(comp.id, "html")} target="_blank" rel="noreferrer">
              HTML report
            </Button>
            <Button href={getComparisonReportUrl(comp.id, "json")} download={`comparison-${comp.id}.json`}>
              JSON
            </Button>
            <IconButton
              label="Delete this comparison"
              icon={Trash2}
              unavailable={DEMO_MODE && "Deleting is not available in the read-only demo."}
              onClick={() => onDelete(comp)}
            />
          </>
        }
      >
        <span className="wrap-any">{original.filename}</span>
        <ArrowRight className="mx-1.5 inline h-4 w-4" strokeWidth={1.75} aria-label="compared with" />
        <span className="wrap-any">{updated.filename}</span>
        <div className="mt-2 flex flex-wrap items-center gap-x-2">
          Updated version: <DecisionMark decision={decisionOf(updated)} />
        </div>
        <div>{scoreSentence(comp)}</div>
      </PageHeader>

      {comp.compatibility_warnings?.length > 0 && (
        <Notice unknown title="This comparison has gaps">
          <ul className="list-disc pl-5">
            {comp.compatibility_warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </Notice>
      )}

      <Section title="What happened to the findings">
        <ChangeDiagram
          counts={counts}
          onPick={(key) => {
            setBucket(key);
            listRef.current?.scrollIntoView({ block: "start" });
          }}
        />
      </Section>

      <div className="grid gap-x-10 gap-y-8 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Section title="Side by side">
          <VersionTable original={original} updated={updated} delta={comp.risk_delta} />
        </Section>
        <div className="space-y-8">
          <Section title="Risk score">
            <div className="space-y-3 border-t border-ink pt-3">
              {[
                ["Original", original],
                ["Updated", updated],
              ].map(([label, m]) => (
                <div key={label}>
                  <p className="mb-1">
                    {label}: <span className="font-semibold tabular-nums">{m.risk_score ?? "no score"}</span>
                  </p>
                  <ScoreScale score={m.risk_score} lowerBound={m.status !== "completed"} />
                </div>
              ))}
            </div>
          </Section>
          <Section title="Next steps">
            <ul className="list-disc space-y-1 border-t border-ink pl-5 pt-3 marker:text-ink-3">
              {(comp.recommendations || []).map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          </Section>
        </div>
      </div>

      <div ref={listRef} className="scroll-mt-4">
        <Tabs.Root value={bucket} onValueChange={setBucket}>
          <Tabs.List aria-label="Findings by change" className="grid grid-cols-2 border-b border-ink sm:grid-cols-4">
            {BUCKETS.map((b) => {
              const Icon = b.icon;
              return (
                <Tabs.Trigger
                  key={b.key}
                  value={b.key}
                  className="flex items-center gap-2 border-b-[3px] border-transparent px-3 py-2 text-left text-lg text-ink-2 hover:bg-sheet data-[state=active]:border-petrol data-[state=active]:bg-sheet data-[state=active]:text-ink"
                >
                  <Icon className="h-4 w-4 shrink-0" strokeWidth={2} aria-hidden="true" />
                  <span className="font-semibold tabular-nums">{counts[b.key] ?? 0}</span>
                  {b.label}
                </Tabs.Trigger>
              );
            })}
          </Tabs.List>
          {BUCKETS.map((b) => (
            <Tabs.Content key={b.key} value={b.key} className="pt-3">
              <p className="mb-3 text-ink-2">{b.means}</p>
              <FindingsTable
                findings={comp.findings?.[b.key] || []}
                caption={`${b.label} findings`}
                empty={b.empty}
              />
            </Tabs.Content>
          ))}
        </Tabs.Root>
      </div>

      <Section
        title="Component changes"
        note={`${plural(changes.unchanged_count ?? 0, "component")} unchanged. ${changes.original_total ?? 0} in the original, ${
          changes.updated_total ?? 0
        } in the updated version.`}
      >
        <ComponentChanges changes={changes} comparable={comp.comparable} />
      </Section>
    </div>
  );
}

export default function CompareView({ comparisonId, seedId, loading, scans, comparisons, onRefresh, onDelete }) {
  const [comp, setComp] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    setComp(null);
    setError("");
    if (!comparisonId) return undefined;
    let current = true;
    fetchComparisonDetail(comparisonId)
      .then((data) => current && setComp(data))
      .catch((err) => current && setError(err.message));
    return () => {
      current = false;
    };
  }, [comparisonId]);

  if (comparisonId) {
    return (
      <div className="space-y-4">
        <a href={href("compare")} className="link text-sm">
          All comparisons
        </a>
        {error ? (
          <Notice role="alert" title="This comparison could not be opened">
            {error}
          </Notice>
        ) : comp ? (
          <ComparisonResult key={comp.id} comp={comp} onDelete={onDelete} />
        ) : (
          <Loading>Loading comparison</Loading>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-9">
      <PageHeader title="Compare two versions">
        See which findings an update fixed, which it left, and which it introduced. Findings missing from an incomplete
        scan are listed as unconfirmed, never as resolved.
      </PageHeader>
      {loading ? (
        <Loading>Loading scans</Loading>
      ) : (
        <>
          <PairPicker scans={scans} seedId={seedId} comparisons={comparisons} onCreated={onRefresh} />
          <Section title="Saved comparisons">
            <ComparisonsTable comparisons={comparisons} onDelete={onDelete} />
          </Section>
        </>
      )}
    </div>
  );
}
