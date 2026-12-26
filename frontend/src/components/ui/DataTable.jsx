import React, { useState } from "react";
import {
  flexRender,
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { ArrowDown, ArrowUp, ChevronRight, ChevronsUpDown } from "lucide-react";
import Button from "./Button.jsx";
import { formatNumber } from "../../utils/format.js";

/**
 * Sortable, paged table with optional expandable rows.
 *
 * Column `meta`:
 *  - className: applied to header and body cells (widths, responsive hiding)
 *  - align: "right" for numbers
 */
export default function DataTable({
  caption,
  columns,
  data,
  getRowId,
  initialSorting = [],
  renderDetail,
  rowLabel,
  empty,
  pageSize = 50,
}) {
  const [sorting, setSorting] = useState(initialSorting);
  const [openRows, setOpenRows] = useState(() => new Set());

  const table = useReactTable({
    data,
    columns,
    getRowId,
    state: { sorting },
    onSortingChange: setSorting,
    enableSortingRemoval: false,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getPaginationRowModel: getPaginationRowModel(),
    initialState: { pagination: { pageSize } },
  });

  const toggle = (id) =>
    setOpenRows((prev) => {
      const next = new Set(prev);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  const rows = table.getRowModel().rows;
  const { pageIndex } = table.getState().pagination;
  const cell = (column, extra = "") => {
    const meta = column.columnDef.meta || {};
    return `px-2 md:px-3 first:pl-0 last:pr-0 ${meta.align === "right" ? "text-right tabular-nums" : "text-left"} ${meta.className || ""} ${extra}`;
  };

  if (data.length === 0) {
    return <div className="border-y border-rule py-8 text-ink-2">{empty}</div>;
  }

  return (
    <div>
      <div className="relative overflow-x-auto">
        <table className="w-full border-collapse text-sm">
          <caption className="sr-only">{caption}</caption>
          <thead>
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id} className="border-b border-ink">
                {renderDetail && (
                  <th scope="col" className="w-8">
                    <span className="sr-only">Details</span>
                  </th>
                )}
                {group.headers.map((header) => {
                  const sorted = header.column.getIsSorted();
                  const label = flexRender(header.column.columnDef.header, header.getContext());
                  const SortIcon = sorted === "asc" ? ArrowUp : sorted === "desc" ? ArrowDown : ChevronsUpDown;
                  return (
                    <th
                      key={header.id}
                      scope="col"
                      aria-sort={sorted ? (sorted === "asc" ? "ascending" : "descending") : undefined}
                      className={cell(header.column, "py-1.5 align-bottom font-medium text-ink-2")}
                    >
                      {header.column.getCanSort() ? (
                        <button
                          type="button"
                          onClick={header.column.getToggleSortingHandler()}
                          className={`group inline-flex items-center gap-1 whitespace-nowrap rounded hover:text-ink ${sorted ? "text-ink" : ""}`}
                        >
                          {label}
                          <SortIcon
                            className={`h-3 w-3 shrink-0 ${sorted ? "" : "text-edge"}`}
                            strokeWidth={2}
                            aria-hidden="true"
                          />
                        </button>
                      ) : (
                        <span className="whitespace-nowrap">{label}</span>
                      )}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {rows.map((row) => {
              const isOpen = openRows.has(row.id);
              return (
                <React.Fragment key={row.id}>
                  <tr
                    className={`border-b border-rule transition-colors ${isOpen ? "border-transparent bg-well" : "hover:bg-sheet"} ${
                      renderDetail ? "cursor-pointer" : ""
                    }`}
                    onClick={
                      renderDetail
                        ? (e) => {
                            if (e.target.closest("a, button") || window.getSelection()?.toString()) return;
                            toggle(row.id);
                          }
                        : undefined
                    }
                  >
                    {renderDetail && (
                      <td className="w-8 py-2 align-top">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          aria-label={`Details: ${rowLabel(row.original)}`}
                          onClick={() => toggle(row.id)}
                          className="inline-flex h-7 w-7 items-center justify-center rounded text-ink-2 hover:bg-petrol-soft"
                        >
                          <ChevronRight
                            className={`h-4 w-4 transition-transform ${isOpen ? "rotate-90" : ""}`}
                            strokeWidth={1.75}
                            aria-hidden="true"
                          />
                        </button>
                      </td>
                    )}
                    {row.getVisibleCells().map((c) => (
                      <td key={c.id} className={cell(c.column, "py-2.5 align-top")}>
                        {flexRender(c.column.columnDef.cell, c.getContext())}
                      </td>
                    ))}
                  </tr>
                  {isOpen && (
                    <tr className="border-b border-rule bg-well">
                      <td colSpan={row.getVisibleCells().length + 1} className="pb-5 pl-2 pr-3 pt-1 sm:pl-9">
                        {renderDetail(row.original)}
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>

      {table.getPageCount() > 1 && (
        <nav aria-label={`${caption} pages`} className="mt-3 flex items-center justify-between gap-3 text-sm text-ink-2">
          <span className="tabular-nums">
            {pageIndex * pageSize + 1} to {Math.min((pageIndex + 1) * pageSize, data.length)} of{" "}
            {formatNumber(data.length)}
          </span>
          <span className="flex gap-2">
            <Button onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}>
              Previous
            </Button>
            <Button onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}>
              Next
            </Button>
          </span>
        </nav>
      )}
    </div>
  );
}
