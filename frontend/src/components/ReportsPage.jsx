import React, { useMemo } from "react";
import ComparisonsTable from "./ComparisonsTable.jsx";
import DataTable from "./ui/DataTable.jsx";
import { DecisionMark, Status } from "./marks.jsx";
import { Loading, PageHeader, Section } from "./ui/layout.jsx";
import { getReportUrl, getSbomUrl } from "../api/client.js";
import { href } from "../hooks/useHashRoute.js";
import { RESULT_STATUSES } from "../utils/labels.js";
import { getReleaseDecision } from "../utils/releaseDecision.js";
import { formatDate } from "../utils/format.js";

const COLUMNS = [
  {
    accessorKey: "filename",
    header: "Firmware",
    cell: ({ row: { original: s } }) => (
      <a href={href("scans", s.id)} className="link inline-block min-w-[9rem] wrap-any font-medium">
        {s.filename}
      </a>
    ),
  },
  {
    id: "decision",
    header: "Release decision",
    enableSorting: false,
    cell: ({ row }) => <DecisionMark decision={getReleaseDecision(row.original)} />,
    meta: { className: "hidden sm:table-cell" },
  },
  { accessorKey: "status", header: "Scan status", cell: ({ getValue }) => <Status value={getValue()} />, meta: { className: "hidden md:table-cell" } },
  {
    accessorKey: "created_at",
    header: "Scanned",
    sortDescFirst: true,
    cell: ({ getValue }) => <span className="whitespace-nowrap">{formatDate(getValue())}</span>,
    meta: { className: "hidden md:table-cell" },
  },
  {
    id: "exports",
    header: "Download",
    enableSorting: false,
    meta: { align: "right" },
    cell: ({ row: { original: s } }) => (
      <span className="flex flex-wrap justify-end gap-x-3">
        {getReportUrl(s.id, "html") && (
          <>
            <a href={getReportUrl(s.id, "html")} target="_blank" rel="noreferrer" className="link">HTML</a>
            <a href={getReportUrl(s.id, "pdf")} target="_blank" rel="noreferrer" className="link">Print view</a>
          </>
        )}
        <a href={getReportUrl(s.id, "json")} download={`report-${s.id}.json`} className="link">JSON</a>
        {["completed", "partial"].includes(s.status) && (
          <a href={getSbomUrl(s.id)} download={`sbom-${s.id}.cdx.json`} className="link">SBOM</a>
        )}
      </span>
    ),
  },
];

export default function ReportsPage({ loading, scans, comparisons, systemInfo }) {
  const finished = useMemo(() => scans.filter((s) => RESULT_STATUSES.has(s.status)), [scans]);
  const hasPdfRenderer = Boolean(systemInfo?.tools?.weasyprint);
  return (
    <div className="space-y-9">
      <PageHeader title="Reports">
        {hasPdfRenderer
          ? "Export reports as HTML, native PDF, JSON, or CycloneDX 1.5 SBOM from persisted scan results."
          : "Export reports as HTML, JSON, or CycloneDX 1.5 SBOM. Native PDF rendering is not installed on the backend; Print view opens a print-ready HTML report."}
      </PageHeader>
      {loading ? (
        <Loading>Loading reports</Loading>
      ) : (
        <>
          <Section title="Scan reports">
            <DataTable
              caption="Scan reports"
              columns={COLUMNS}
              data={finished}
              getRowId={(s) => s.id}
              initialSorting={[{ id: "created_at", desc: true }]}
              pageSize={25}
              empty="No reports available. Complete a firmware scan to generate a report."
            />
          </Section>
          <Section title="Comparison reports">
            <ComparisonsTable comparisons={comparisons} reports />
          </Section>
        </>
      )}
    </div>
  );
}
