import React, { useMemo } from "react";
import { ArrowRight, Trash2 } from "lucide-react";
import DataTable from "./ui/DataTable.jsx";
import IconButton from "./ui/IconButton.jsx";
import { DEMO_MODE, getComparisonReportUrl } from "../api/client.js";
import { href } from "../hooks/useHashRoute.js";
import { formatDate, formatDelta } from "../utils/format.js";

const TREND = {
  improved: "better",
  regressed: "worse",
  unchanged: "same",
  inconclusive: "not comparable",
};

const countColumn = (key, header, showOnPhone) => ({
  id: key,
  header,
  accessorFn: (c) => c.counts?.[key] ?? 0,
  sortDescFirst: true,
  meta: { align: "right", className: showOnPhone ? "" : "hidden sm:table-cell" },
});

/** Saved comparisons. `reports` swaps the delete action for report downloads. */
export default function ComparisonsTable({ comparisons, onDelete, reports = false }) {
  const columns = useMemo(
    () => [
      {
        id: "pair",
        header: "Original and updated",
        accessorFn: (c) => `${c.original_filename} ${c.updated_filename}`,
        cell: ({ row: { original: c } }) => (
          <a href={href("compare", c.id)} className="link inline-block min-w-[9rem] wrap-any font-medium">
            {c.original_filename}
            <ArrowRight className="mx-1 inline h-3.5 w-3.5" strokeWidth={2} aria-label="to" />
            {c.updated_filename}
          </a>
        ),
      },
      {
        id: "delta",
        header: "Score change",
        accessorFn: (c) => c.risk_delta ?? undefined,
        sortUndefined: "last",
        cell: ({ row: { original: c } }) => (
          <span className="whitespace-nowrap">
            {c.risk_delta != null && <span className="font-medium">{formatDelta(c.risk_delta)} </span>}
            <span className="text-ink-2">{TREND[c.risk_trend] || c.risk_trend}</span>
          </span>
        ),
        meta: { align: "right", className: "hidden sm:table-cell" },
      },
      countColumn("new", "New", !reports),
      countColumn("unconfirmed", "Unconfirmed"),
      countColumn("remaining", "Remaining"),
      countColumn("resolved", "Resolved", !reports),
      {
        accessorKey: "created_at",
        header: "Compared",
        sortDescFirst: true,
        cell: ({ getValue }) => <span className="whitespace-nowrap">{formatDate(getValue())}</span>,
        meta: { className: "hidden xl:table-cell" },
      },
      {
        id: "actions",
        header: () => (reports ? "Download" : <span className="sr-only">Actions</span>),
        enableSorting: false,
        meta: { align: "right" },
        cell: ({ row: { original: c } }) =>
          reports ? (
            <span className="flex justify-end gap-3">
              <a href={getComparisonReportUrl(c.id, "html")} target="_blank" rel="noreferrer" className="link">
                HTML
              </a>
              <a href={getComparisonReportUrl(c.id, "json")} download={`comparison-${c.id}.json`} className="link">
                JSON
              </a>
            </span>
          ) : (
            <span className="-my-1 flex justify-end">
              <IconButton
                label="Delete this comparison"
                icon={Trash2}
                unavailable={DEMO_MODE && "Deleting is not available in the read-only demo."}
                onClick={() => onDelete(c)}
              />
            </span>
          ),
      },
    ],
    [onDelete, reports]
  );

  return (
    <DataTable
      caption="Saved comparisons"
      columns={columns}
      data={comparisons}
      getRowId={(c) => c.id}
      initialSorting={[{ id: "created_at", desc: true }]}
      pageSize={25}
      empty="No comparisons saved yet. Scan two versions of a firmware, then compare them to see what changed."
    />
  );
}
