import React, { useMemo } from "react";
import { GitCompare, Trash2 } from "lucide-react";
import DataTable from "./ui/DataTable.jsx";
import IconButton from "./ui/IconButton.jsx";
import { DecisionMark, Score, SeverityCount, Status, countsUnknown, severityLabel } from "./marks.jsx";
import { DEMO_MODE } from "../api/client.js";
import { href, navigate } from "../hooks/useHashRoute.js";
import { ACTIVE_STATUSES, COMPARABLE_STATUSES } from "../utils/labels.js";
import { getReleaseDecision } from "../utils/releaseDecision.js";
import { formatDate, formatDuration } from "../utils/format.js";

const DECISION_ORDER = { hold_release: 0, cannot_decide: 1, release_with_fixes: 2, ready_to_release: 3 };

const severityColumn = (severity) => ({
  id: severity,
  header: severityLabel(severity),
  accessorFn: (s) => s.risk_summary?.severity_counts?.[severity],
  sortDescFirst: true,
  sortUndefined: "last",
  cell: ({ getValue, row }) => (
    <SeverityCount severity={severity} count={getValue()} unknown={countsUnknown(row.original)} />
  ),
  meta: { align: "right", className: "hidden md:table-cell" },
});

/** Scan list shared by Overview, Scans and History. */
export default function ScansTable({ scans, caption, empty, onDelete, full = false }) {
  const columns = useMemo(
    () => [
      {
        accessorKey: "filename",
        header: "Firmware",
        cell: ({ row: { original: s } }) => (
          <div className="min-w-[9rem]">
            <a href={href("scans", s.id)} className="link wrap-any font-medium">
              {s.filename}
            </a>
            <div className="text-xs text-ink-2">
              {full ? <span className="font-mono">{s.id}</span> : s.firmware_format}
              {s.arch && s.arch !== "unknown" && `, ${s.arch}`}
            </div>
          </div>
        ),
      },
      {
        id: "decision",
        header: "Release decision",
        accessorFn: (s) => DECISION_ORDER[getReleaseDecision(s).key],
        cell: ({ row: { original: s } }) =>
          ACTIVE_STATUSES.has(s.status) ? (
            <span className="text-ink-2">Scan running</span>
          ) : (
            <>
              <DecisionMark decision={getReleaseDecision(s)} />
              <div className="pl-[1.375rem] text-xs text-ink-2 sm:hidden">
                <Score scan={s} />
                {s.risk_score != null && " of 100"}
              </div>
            </>
          ),
      },
      {
        id: "score",
        header: "Risk score",
        accessorFn: (s) => s.risk_score ?? undefined,
        sortDescFirst: true,
        sortUndefined: "last",
        cell: ({ row }) => <Score scan={row.original} />,
        meta: { align: "right", className: "hidden sm:table-cell" },
      },
      ...["critical", "high", "medium", "low"].map(severityColumn),
      {
        accessorKey: "status",
        header: "Scan status",
        cell: ({ getValue }) => <Status value={getValue()} />,
        meta: { className: "hidden sm:table-cell" },
      },
      ...(full
        ? [
            {
              accessorKey: "file_count",
              header: "Files",
              sortDescFirst: true,
              cell: ({ getValue }) => getValue()?.toLocaleString() ?? "–",
              meta: { align: "right", className: "hidden xl:table-cell" },
            },
            {
              accessorKey: "duration_seconds",
              header: "Duration",
              cell: ({ getValue }) => <span className="whitespace-nowrap">{formatDuration(getValue())}</span>,
              meta: { align: "right", className: "hidden xl:table-cell" },
            },
          ]
        : []),
      {
        accessorKey: "created_at",
        header: "Scanned",
        sortDescFirst: true,
        cell: ({ getValue }) => <span className="whitespace-nowrap">{formatDate(getValue())}</span>,
        meta: { className: "hidden lg:table-cell" },
      },
      {
        id: "actions",
        header: () => <span className="sr-only">Actions</span>,
        enableSorting: false,
        cell: ({ row: { original: s } }) => (
          <span className="-my-1 flex justify-end">
            {COMPARABLE_STATUSES.has(s.status) && (
              <IconButton
                label={`Compare ${s.filename} with another version`}
                icon={GitCompare}
                onClick={() => navigate("compare", "", { with: s.id })}
              />
            )}
            {onDelete && (
              <IconButton
                label={`Delete scan of ${s.filename}`}
                icon={Trash2}
                unavailable={DEMO_MODE && "Deleting is not available in the read-only demo."}
                onClick={() => onDelete(s)}
              />
            )}
          </span>
        ),
      },
    ],
    [full, onDelete]
  );

  return (
    <DataTable
      caption={caption}
      columns={columns}
      data={scans}
      getRowId={(s) => s.id}
      initialSorting={[{ id: "created_at", desc: true }]}
      empty={empty}
      pageSize={25}
    />
  );
}
