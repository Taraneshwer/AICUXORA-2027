import React, { useCallback, useEffect, useState } from "react";
import {
  deleteScan,
  fetchHealth,
  fetchScanDetail,
  fetchScans,
  getReportUrl,
  uploadFirmware,
} from "./api/client.js";
import FindingsTable from "./components/FindingsTable.jsx";
import RiskGauge from "./components/RiskGauge.jsx";
import ScanHistory from "./components/ScanHistory.jsx";
import ScanProgress from "./components/ScanProgress.jsx";
import UploadPanel from "./components/UploadPanel.jsx";

const ACTIVE_STATUSES = new Set(["queued", "extracting", "scanning", "scoring"]);
const RESULT_STATUSES = new Set(["completed", "partial", "inconclusive", "failed"]);

export default function App() {
  const [health, setHealth] = useState(null);
  const [scans, setScans] = useState([]);
  const [activeScan, setActiveScan] = useState(null);
  const [isUploading, setIsUploading] = useState(false);
  const [error, setError] = useState("");

  const refreshHistory = useCallback(async () => {
    try {
      const data = await fetchScans();
      setScans(data.scans || []);
    } catch {
      // Backend may still be booting
    }
  }, []);

  const loadScan = useCallback(async (scanId) => {
    try {
      const detail = await fetchScanDetail(scanId);
      setActiveScan(detail);
      setError("");
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    fetchHealth().then(setHealth).catch(() => setHealth({ status: "offline" }));
    refreshHistory();
  }, [refreshHistory]);

  // Poll active scan every 1.5s while running
  useEffect(() => {
    if (!activeScan || !ACTIVE_STATUSES.has(activeScan.status)) return undefined;
    const timer = setInterval(async () => {
      await loadScan(activeScan.id);
      await refreshHistory();
    }, 1500);
    return () => clearInterval(timer);
  }, [activeScan, loadScan, refreshHistory]);

  const handleUpload = async (file) => {
    setIsUploading(true);
    setError("");
    try {
      const created = await uploadFirmware(file);
      setActiveScan(created);
      await refreshHistory();
    } catch (err) {
      setError(err.message || "Failed to upload firmware");
    } finally {
      setIsUploading(false);
    }
  };

  const handleDelete = async (scanId) => {
    try {
      await deleteScan(scanId);
      if (activeScan?.id === scanId) setActiveScan(null);
      await refreshHistory();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-4">
          <div>
            <h1 className="text-xl font-bold tracking-tight text-white">
              Firmware <span className="text-cyan-400">Analyser</span>
            </h1>
            <p className="text-xs text-slate-400">
              Offline-First IoT Security Scanner &bull; CVEs, Backdoors, Secrets &amp; Risk Scoring
            </p>
          </div>
          <div className="flex items-center gap-3 text-xs">
            <span
              className={`rounded-full border px-3 py-1 font-medium ${
                health?.status === "ok"
                  ? "border-emerald-500/40 bg-emerald-950/50 text-emerald-300"
                  : "border-rose-500/40 bg-rose-950/50 text-rose-300"
              }`}
            >
              API: {health?.status === "ok" ? "Online" : "Offline"}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto grid max-w-7xl grid-cols-1 gap-6 px-6 py-6 lg:grid-cols-12">
        <aside className="lg:col-span-3 space-y-4">
          <ScanHistory
            scans={scans}
            activeScanId={activeScan?.id}
            onSelect={loadScan}
            onDelete={handleDelete}
          />
        </aside>

        <section className="lg:col-span-9 space-y-6">
          {error && (
            <div className="rounded-lg border border-rose-700 bg-rose-950/60 px-4 py-3 text-sm text-rose-200">
              {error}
            </div>
          )}

          <UploadPanel onUpload={handleUpload} isUploading={isUploading} />

          {activeScan && (
            <>
              <ScanProgress scan={activeScan} />

              {RESULT_STATUSES.has(activeScan.status) && (
                <>
                  {activeScan.status !== "completed" && (
                    <div
                      className={`rounded-lg border px-4 py-3 text-xs ${
                        activeScan.status === "failed"
                          ? "border-rose-700 bg-rose-950/60 text-rose-200"
                          : activeScan.status === "inconclusive"
                          ? "border-amber-600/70 bg-amber-950/50 text-amber-200"
                          : "border-cyan-600/60 bg-cyan-950/40 text-cyan-200"
                      }`}
                    >
                      <strong className="uppercase">{activeScan.status} Assessment: </strong>
                      {activeScan.risk_summary?.assessment_note ||
                        activeScan.error_message ||
                        "Firmware extraction or analysis was incomplete. Do not assume this device is safe."}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <a
                      href={getReportUrl(activeScan.id, "html")}
                      target="_blank"
                      rel="noreferrer"
                      className="rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                    >
                      Open HTML Report (Print / Save PDF)
                    </a>
                    <a
                      href={getReportUrl(activeScan.id, "json")}
                      className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
                    >
                      Download JSON
                    </a>
                    {activeScan.sbom && (
                      <a
                        href={getReportUrl(activeScan.id, "sbom")}
                        className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-800"
                      >
                        Download SBOM
                      </a>
                    )}
                  </div>

                  <RiskGauge scan={activeScan} />
                  <FindingsTable findings={activeScan.findings || []} />
                </>
              )}
            </>
          )}
        </section>
      </main>
    </div>
  );
}
