import React, { useMemo, useState } from "react";
import ScansTable from "./ScansTable.jsx";
import Select from "./ui/Select.jsx";
import { Loading, PageHeader, SearchField } from "./ui/layout.jsx";
import { STATUS_LABELS } from "../utils/labels.js";
import { getReleaseDecision } from "../utils/releaseDecision.js";

const STATUS_OPTIONS = [
  { value: "all", label: "Any status" },
  ...["completed", "partial", "inconclusive", "failed", "cancelled"].map((v) => ({ value: v, label: STATUS_LABELS[v] })),
];

const DECISION_OPTIONS = [
  { value: "all", label: "Any decision" },
  { value: "hold_release", label: "Hold release" },
  { value: "release_with_fixes", label: "Release with fixes" },
  { value: "ready_to_release", label: "Ready to release" },
  { value: "cannot_decide", label: "Cannot decide" },
];

export default function HistoryPage({ loading, scans, onDelete }) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const [decision, setDecision] = useState("all");

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return scans.filter(
      (s) =>
        (status === "all" || s.status === status) &&
        (decision === "all" || getReleaseDecision(s).key === decision) &&
        (!q || `${s.filename} ${s.id} ${s.arch} ${s.sha256}`.toLowerCase().includes(q))
    );
  }, [scans, query, status, decision]);

  return (
    <div className="space-y-5">
      <PageHeader title="Scan history" />
      <div className="flex flex-wrap gap-2">
        <SearchField
          label="Search file name, scan ID, architecture, SHA-256"
          value={query}
          onChange={setQuery}
          className="min-w-[14rem] flex-1"
        />
        <Select label="Scan status" value={status} onChange={setStatus} options={STATUS_OPTIONS} />
        <Select label="Release decision" value={decision} onChange={setDecision} options={DECISION_OPTIONS} />
      </div>
      {loading ? (
        <Loading>Loading scans</Loading>
      ) : (
        <ScansTable
          full
          scans={rows}
          caption="Scan history"
          onDelete={onDelete}
          empty={scans.length ? "No scans match these filters." : "Your completed scans will appear here."}
        />
      )}
    </div>
  );
}
