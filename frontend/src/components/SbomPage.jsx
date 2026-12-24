import React, { useEffect, useMemo, useState } from "react";
import { Download } from "lucide-react";
import Button from "./ui/Button.jsx";
import DataTable from "./ui/DataTable.jsx";
import Select from "./ui/Select.jsx";
import { Loading, Notice, PageHeader, SearchField } from "./ui/layout.jsx";
import { fetchScanDetail, getSbomUrl } from "../api/client.js";
import { navigate } from "../hooks/useHashRoute.js";
import { formatDate, formatPercent, humanize, plural } from "../utils/format.js";

const SBOM_STATUSES = new Set(["completed", "partial"]);

const mono = ({ getValue }) => <span className="wrap-any font-mono text-xs leading-5">{getValue() || "–"}</span>;

const COLUMNS = [
  {
    accessorKey: "name",
    header: "Component",
    cell: ({ row: { original: c } }) => (
      <div className="min-w-[7.5rem]">
        <span className="wrap-any font-medium">{c.name}</span>
        <div className="wrap-any font-mono text-xs text-ink-2">{c.source_file}</div>
      </div>
    ),
  },
  { accessorKey: "version", header: "Version", cell: ({ getValue }) => <span className="wrap-any font-mono text-xs leading-5">{getValue() || "unknown"}</span> },
  {
    id: "cves",
    header: "Matched CVEs",
    accessorFn: (c) => c.cveList.length,
    sortDescFirst: true,
    cell: ({ row: { original: c } }) =>
      c.cveList.length ? (
        <div>
          <span className="font-medium">{c.cveList.length}</span>
          <div className="flex flex-wrap gap-x-2 font-mono text-xs">
            {c.cveList.map((cve) => (
              <span key={cve} className="whitespace-nowrap">{cve}</span>
            ))}
          </div>
        </div>
      ) : (
        <span className="text-ink-3">None</span>
      ),
  },
  { accessorKey: "component_type", header: "Type", cell: ({ getValue }) => humanize(getValue()), meta: { className: "hidden md:table-cell" } },
  { accessorKey: "detection_method", header: "Detected by", cell: ({ getValue }) => humanize(getValue()), meta: { className: "hidden md:table-cell" } },
  {
    accessorKey: "confidence",
    header: "Confidence",
    sortDescFirst: true,
    cell: ({ getValue }) => formatPercent(getValue()),
    meta: { align: "right", className: "hidden sm:table-cell" },
  },
  { id: "identifier", header: "CPE or package URL", accessorFn: (c) => c.cpe || c.purl, cell: mono, meta: { className: "hidden lg:table-cell w-[26%]" } },
];

export default function SbomPage({ loading, scans, scanId }) {
  const eligible = useMemo(() => scans.filter((s) => SBOM_STATUSES.has(s.status)), [scans]);
  const selectedId = scanId || eligible[0]?.id || "";
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState("");
  const [query, setQuery] = useState("");
  const [onlyMatched, setOnlyMatched] = useState(false);

  useEffect(() => {
    setDetail(null);
    setError("");
    if (!selectedId) return undefined;
    let current = true;
    fetchScanDetail(selectedId)
      .then((d) => current && setDetail(d))
      .catch((err) => current && setError(err.message));
    return () => {
      current = false;
    };
  }, [selectedId]);

  const components = useMemo(() => {
    const byComponent = {};
    for (const f of detail?.findings || []) {
      const name = f.cve && f.metadata?.component?.toLowerCase();
      if (name) (byComponent[name] ||= new Set()).add(f.cve);
    }
    return (detail?.components || []).map((c) => ({
      ...c,
      cveList: [...new Set([...(c.cves || []), ...(byComponent[c.name.toLowerCase()] || [])])].sort(),
    }));
  }, [detail]);

  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return components.filter(
      (c) =>
        (!onlyMatched || c.cveList.length > 0) &&
        (!q || [c.name, c.version, c.cpe, c.purl, c.source_file, ...c.cveList].join(" ").toLowerCase().includes(q))
    );
  }, [components, query, onlyMatched]);

  const matched = components.filter((c) => c.cveList.length > 0).length;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Components"
        actions={
          detail?.sbom && (
            <Button variant="primary" icon={Download} href={getSbomUrl(detail.id)} download={`sbom-${detail.id}.cdx.json`}>
              Download SBOM
            </Button>
          )
        }
      >
        Software identified in the firmware, also available as a CycloneDX 1.5 SBOM. No match only means the local CVE
        database has no entry for that version.
      </PageHeader>

      {loading ? (
        <Loading>Loading scans</Loading>
      ) : !selectedId ? (
        <Notice title="No component list yet">A component list is created when a scan completes.</Notice>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              label="Firmware"
              value={selectedId}
              onChange={(id) => navigate("components", id)}
              options={eligible.map((s) => ({ value: s.id, label: s.filename, detail: `${formatDate(s.created_at)}, ${s.id}` }))}
              className="w-full sm:w-72"
            />
            <SearchField
              label="Search name, version, CPE, CVE"
              value={query}
              onChange={setQuery}
              className="min-w-[12rem] flex-1"
            />
            <label className="flex h-8 items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={onlyMatched}
                onChange={(e) => setOnlyMatched(e.target.checked)}
                className="h-4 w-4 accent-petrol"
              />
              Only with CVEs
            </label>
          </div>
          {error ? (
            <Notice role="alert" title="The component list could not be loaded">
              {error}
            </Notice>
          ) : !detail ? (
            <Loading>Loading components</Loading>
          ) : (
            <div>
              {detail.status === "partial" && (
                <div className="mb-4">
                  <Notice unknown title="This list is incomplete">
                    Only part of the firmware could be extracted, so components may be missing.
                  </Notice>
                </div>
              )}
              <p role="status" className="mb-1 text-sm text-ink-2">
                {rows.length === components.length
                  ? `${plural(components.length, "component")}, ${matched} with matched CVEs`
                  : `Showing ${rows.length} of ${components.length} components`}
              </p>
              <DataTable
                caption={`Components in ${detail.filename}`}
                columns={COLUMNS}
                data={rows}
                getRowId={(c, i) => `${c.name}-${c.version}-${c.source_file}-${i}`}
                initialSorting={[
                  { id: "cves", desc: true },
                  { id: "name", desc: false },
                ]}
                empty={components.length ? "No components match these filters." : "No components were identified in this firmware."}
              />
            </div>
          )}
        </>
      )}
    </div>
  );
}
