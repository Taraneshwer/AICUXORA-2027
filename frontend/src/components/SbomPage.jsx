import React, { useEffect, useMemo, useState } from "react";
import { Download, Package, Search } from "lucide-react";
import { fetchScanDetail, getSbomUrl } from "../api/client.js";

export default function SbomPage({ scans, initialScanId = "" }) {
  const eligible = scans.filter((s) => ["completed", "partial"].includes(s.status));
  const [selectedId, setSelectedId] = useState(initialScanId || "");
  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (initialScanId) setSelectedId(initialScanId);
  }, [initialScanId]);

  useEffect(() => {
    if (!selectedId && eligible.length > 0) {
      setSelectedId(eligible[0].id);
    }
  }, [eligible, selectedId]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return undefined;
    }
    let active = true;
    setLoading(true);
    fetchScanDetail(selectedId)
      .then((d) => {
        if (active) setDetail(d);
      })
      .catch(() => {
        if (active) setDetail(null);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedId]);

  const cvesByComponent = useMemo(() => {
    const map = {};
    (detail?.findings || []).forEach((f) => {
      if (!f.cve) return;
      const comp = (f.metadata?.component || "").toLowerCase();
      if (comp) {
        if (!map[comp]) map[comp] = new Set();
        map[comp].add(f.cve);
      }
    });
    return map;
  }, [detail]);

  const sbomCompByName = useMemo(() => {
    const map = {};
    (detail?.sbom?.components || []).forEach((c) => {
      if (c.name) map[c.name.toLowerCase()] = c;
    });
    return map;
  }, [detail]);

  const components = useMemo(() => {
    const raw = detail?.components || [];
    const q = query.trim().toLowerCase();
    return raw.filter((c) => {
      if (!q) return true;
      return `${c.name} ${c.version || ""} ${c.type || ""} ${c.cpe || ""} ${c.source_file || ""}`
        .toLowerCase()
        .includes(q);
    });
  }, [detail, query]);

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold text-slate-900">Software Bill of Materials (CycloneDX 1.5)</h2>
            <p className="mt-1 text-xs text-slate-600">
              Inspect fingerprinted embedded components, CPE/PURL identifiers, detection confidence, and linked CVEs.
            </p>
          </div>
          {detail?.sbom && (
            <a
              href={getSbomUrl(detail.id)}
              className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-indigo-700"
            >
              <Download className="h-4 w-4" />
              Download CycloneDX SBOM (.cdx.json)
            </a>
          )}
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-3">
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 min-w-[260px]"
          >
            {eligible.length === 0 && <option value="">No completed scans available</option>}
            {eligible.map((s) => (
              <option key={s.id} value={s.id}>
                {s.filename} ({s.arch || "unknown"} — {s.id})
              </option>
            ))}
          </select>

          <div className="relative flex-1 min-w-[200px]">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search component, version, CPE..."
              className="w-full rounded-lg border border-slate-300 bg-white pl-8 pr-3 py-2 text-xs text-slate-900 focus:border-indigo-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
        {loading ? (
          <div className="py-10 text-center text-sm text-slate-500">Loading component inventory...</div>
        ) : components.length === 0 ? (
          <div className="py-10 text-center text-sm text-slate-500">
            <Package className="mx-auto h-8 w-8 text-slate-400 mb-2" />
            No software components available for the selected scan.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 uppercase text-slate-500">
                  <th className="py-2.5 pl-3 pr-3">Component</th>
                  <th className="py-2.5 pr-3">Version</th>
                  <th className="py-2.5 pr-3">Type / Arch</th>
                  <th className="py-2.5 pr-3">Detection Method</th>
                  <th className="py-2.5 pr-3">Confidence</th>
                  <th className="py-2.5 pr-3">CPE / PURL</th>
                  <th className="py-2.5 pr-3">Associated CVEs</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {components.map((c, idx) => {
                  const key = (c.name || "").toLowerCase();
                  const sbomItem = sbomCompByName[key];
                  const cves = Array.from(cvesByComponent[key] || []);
                  const purl = c.purl || sbomItem?.purl || "";
                  const cpe = c.cpe || sbomItem?.cpe || "";
                  return (
                    <tr key={`${c.name}-${idx}`} className="hover:bg-slate-50">
                      <td className="py-3 pl-3 pr-3">
                        <div className="font-semibold text-slate-900">{c.name}</div>
                        <div className="text-[11px] font-mono text-slate-500 truncate max-w-[200px]" title={c.source_file}>
                          {c.source_file || "—"}
                        </div>
                      </td>
                      <td className="py-3 pr-3 font-mono font-semibold text-slate-800">
                        {c.version || "unknown"}
                      </td>
                      <td className="py-3 pr-3 text-slate-600">
                        <div>{c.type || "library"}</div>
                        <div className="text-[11px] font-mono text-slate-500">
                          {c.architecture || detail?.arch || "unknown"}
                        </div>
                      </td>
                      <td className="py-3 pr-3 text-slate-600">{c.detection_method || "fingerprint"}</td>
                      <td className="py-3 pr-3 font-medium text-slate-700">
                        {typeof c.confidence === "number" ? `${Math.round(c.confidence * 100)}%` : "—"}
                      </td>
                      <td className="py-3 pr-3 font-mono text-[11px] text-slate-600 max-w-[260px]">
                        {cpe && <div className="truncate" title={cpe}>{cpe}</div>}
                        {purl && <div className="truncate text-indigo-700" title={purl}>{purl}</div>}
                        {!cpe && !purl && "—"}
                      </td>
                      <td className="py-3 pr-3">
                        {cves.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {cves.map((cve) => (
                              <span
                                key={cve}
                                className="rounded border border-red-200 bg-red-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-700"
                              >
                                {cve}
                              </span>
                            ))}
                          </div>
                        ) : (
                          <span className="text-slate-400">None matched</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
