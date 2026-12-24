import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Clock,
  Download,
  FileCode,
  FileText,
  GitCompare,
  LayoutDashboard,
  Package,
  Printer,
  Shield,
  UploadCloud,
} from "lucide-react";
import {
  cancelScan,
  deleteScan,
  fetchComparisons,
  fetchHealth,
  fetchScanDetail,
  fetchScans,
  fetchStats,
  fetchSystemInfo,
  getReportUrl,
  getSbomUrl,
  uploadFirmware,
} from "./api/client.js";
import CompareView from "./components/CompareView.jsx";
import FindingsTable from "./components/FindingsTable.jsx";
import OverviewPage from "./components/OverviewPage.jsx";
import ReportsPage from "./components/ReportsPage.jsx";
import RiskGauge from "./components/RiskGauge.jsx";
import SbomPage from "./components/SbomPage.jsx";
import ScanHistory from "./components/ScanHistory.jsx";
import ScanHistoryPage from "./components/ScanHistoryPage.jsx";
import ScanProgress from "./components/ScanProgress.jsx";
import SystemHealthPage from "./components/SystemHealthPage.jsx";
import UploadPanel from "./components/UploadPanel.jsx";

const ACTIVE_STATUSES = new Set(["queued", "extracting", "scanning", "scoring"]);
const RESULT_STATUSES = new Set(["completed", "partial", "inconclusive", "failed"]);

const NAV_ITEMS = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "scans", label: "Firmware Scans", icon: UploadCloud },
  { id: "history", label: "Scan History", icon: Clock },
  { id: "compare", label: "Firmware Comparison", icon: GitCompare },
  { id: "sbom", label: "Components / SBOM", icon: Package },
  { id: "reports", label: "Reports", icon: FileText },
  { id: "health", label: "System Health", icon: Activity },
];

export default function App() {
  const [section, setSection] = useState("overview");
  const [health, setHealth] = useState(null);
  const [systemInfo, setSystemInfo] = useState(null);
  const [stats, setStats] = useState(null);
  const [scans, setScans] = useState([]);
  const [comparisons, setComparisons] = useState([]);
  const [activeScan, setActiveScan] = useState(null);
  const [compareSeedId, setCompareSeedId] = useState("");
  const [sbomSeedId, setSbomSeedId] = useState("");
  const [isUploading, setIsUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [lastUploaded, setLastUploaded] = useState(null);
  const [error, setError] = useState("");

  const refreshSystem = useCallback(async () => {
    try {
      const [h, info, st] = await Promise.all([
        fetchHealth().catch(() => ({ status: "offline", tools: {} })),
        fetchSystemInfo().catch(() => null),
        fetchStats().catch(() => null),
      ]);
      setHealth(h);
      if (info) setSystemInfo(info);
      if (st) setStats(st);
    } catch {
      setHealth({ status: "offline", tools: {} });
    }
  }, []);

  const refreshHistory = useCallback(async () => {
    try {
      const [scanData, compData, st] = await Promise.all([
        fetchScans(),
        fetchComparisons().catch(() => ({ comparisons: [] })),
        fetchStats().catch(() => null),
      ]);
      setScans(scanData.scans || []);
      setComparisons(compData.comparisons || []);
      if (st) setStats(st);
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
    refreshSystem();
    refreshHistory();
  }, [refreshSystem, refreshHistory]);

  // Poll active scan every 1.5 seconds while running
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
    setUploadProgress(0);
    setError("");
    try {
      const created = await uploadFirmware(file, (pct) => setUploadProgress(pct));
      setLastUploaded(created);
      setActiveScan(created);
      setSection("scans");
      await refreshHistory();
    } catch (err) {
      setError(err.message || "Failed to upload firmware");
    } finally {
      setIsUploading(false);
    }
  };

  const handleCancelScan = async (scanId) => {
    try {
      await cancelScan(scanId);
      await loadScan(scanId);
      await refreshHistory();
    } catch (err) {
      setError(err.message);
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

  const handleOpenScan = async (scanId) => {
    setSection("scans");
    await loadScan(scanId);
  };

  const handleCompareWith = (scanId) => {
    setCompareSeedId(scanId);
    setSection("compare");
  };

  const handleOpenSbom = (scanId) => {
    setSbomSeedId(scanId);
    setSection("sbom");
  };

  const maxUploadMb = systemInfo?.limits?.max_upload_mb ?? 200;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* Top Navigation Bar */}
      <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1440px] items-center justify-between px-4 sm:px-6 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-sm">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-extrabold tracking-tight text-slate-900">FirmScope</h1>
                <span className="hidden sm:inline-block rounded-full border border-indigo-200 bg-indigo-50 px-2 py-0.5 text-[10px] font-bold uppercase text-indigo-700">
                  Offline-First
                </span>
              </div>
              <p className="text-[11px] text-slate-500">
                Intelligent Firmware Security Assessment &amp; Comparative Analysis
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-semibold ${
                health?.status === "ok"
                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                  : "border-red-200 bg-red-50 text-red-700"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  health?.status === "ok" ? "bg-emerald-500" : "bg-red-500"
                }`}
              />
              API: {health?.status === "ok" ? "Online" : "Offline"}
            </span>
          </div>
        </div>
      </header>

      {/* Main Layout: Sidebar + Workspace */}
      <div className="mx-auto flex w-full max-w-[1440px] flex-1 flex-col lg:flex-row">
        {/* Left Navigation Rail */}
        <aside className="w-full lg:w-60 shrink-0 border-b lg:border-b-0 lg:border-r border-slate-200 bg-white px-3 py-4">
          <nav className="flex lg:flex-col gap-1 overflow-x-auto lg:overflow-visible">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSection(item.id)}
                  className={`flex items-center gap-2.5 whitespace-nowrap rounded-lg px-3 py-2 text-sm font-medium transition ${
                    active
                      ? "bg-indigo-50 text-indigo-700 font-semibold"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900"
                  }`}
                >
                  <Icon className={`h-4 w-4 shrink-0 ${active ? "text-indigo-600" : "text-slate-400"}`} />
                  <span>{item.label}</span>
                  {item.id === "history" && scans.length > 0 && (
                    <span className="ml-auto rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-bold text-slate-600">
                      {scans.length}
                    </span>
                  )}
                  {item.id === "compare" && comparisons.length > 0 && (
                    <span className="ml-auto rounded-full bg-indigo-100 px-2 py-0.5 text-[10px] font-bold text-indigo-700">
                      {comparisons.length}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="hidden lg:block mt-6 rounded-lg border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600">
            <div className="font-semibold text-slate-800 mb-1">Static Analysis Safeguard</div>
            Extracted firmware binaries are never executed. Verify suspicious indicators before remediation.
          </div>
        </aside>

        {/* Active Section Content */}
        <main className="flex-1 min-w-0 p-4 sm:p-6 space-y-6">
          {error && (
            <div className="flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
              <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0 text-red-600" />
              <span>{error}</span>
            </div>
          )}

          {section === "overview" && (
            <OverviewPage
              stats={stats}
              scans={scans}
              systemInfo={systemInfo}
              health={health}
              onSelectScan={handleOpenScan}
              onNavigate={setSection}
              onCompareWith={handleCompareWith}
            />
          )}

          {section === "scans" && (
            <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
              <div className="xl:col-span-3 order-2 xl:order-1">
                <ScanHistory
                  scans={scans}
                  activeScanId={activeScan?.id}
                  onSelect={loadScan}
                  onDelete={handleDelete}
                />
              </div>

              <div className="xl:col-span-9 order-1 xl:order-2 space-y-6">
                <UploadPanel
                  onUpload={handleUpload}
                  isUploading={isUploading}
                  uploadProgress={uploadProgress}
                  maxUploadMb={maxUploadMb}
                  lastUploaded={lastUploaded}
                />

                {activeScan && (
                  <>
                    <ScanProgress scan={activeScan} onCancel={handleCancelScan} />

                    {RESULT_STATUSES.has(activeScan.status) && (
                      <>
                        {activeScan.status !== "completed" && (
                          <div
                            className={`flex items-start gap-3 rounded-xl border px-4 py-3.5 text-xs ${
                              activeScan.status === "failed"
                                ? "border-red-300 bg-red-50 text-red-900"
                                : "border-amber-300 bg-amber-50 text-amber-900"
                            }`}
                          >
                            <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
                            <div>
                              <strong className="uppercase">
                                {activeScan.status === "partial"
                                  ? "Partial Scan Warning — Cannot Decide Release: "
                                  : `${activeScan.status} Assessment — Cannot Decide Release: `}
                              </strong>
                              {activeScan.risk_summary?.assessment_note ||
                                activeScan.error_message ||
                                "Firmware extraction or analysis was incomplete. Do not treat this firmware as safe."}
                            </div>
                          </div>
                        )}

                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <h3 className="text-sm font-bold text-slate-900">Assessment Results &amp; Exports</h3>
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => handleCompareWith(activeScan.id)}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                            >
                              <GitCompare className="h-3.5 w-3.5" />
                              Compare Version
                            </button>
                            <a
                              href={getReportUrl(activeScan.id, "html")}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
                            >
                              <FileText className="h-3.5 w-3.5" />
                              HTML Report
                            </a>
                            <a
                              href={getReportUrl(activeScan.id, "pdf")}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                            >
                              <Printer className="h-3.5 w-3.5" />
                              PDF / Print
                            </a>
                            <a
                              href={getReportUrl(activeScan.id, "json")}
                              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50"
                            >
                              <FileCode className="h-3.5 w-3.5" />
                              JSON
                            </a>
                            {activeScan.sbom && (
                              <a
                                href={getSbomUrl(activeScan.id)}
                                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-200 bg-indigo-50 px-3.5 py-2 text-xs font-semibold text-indigo-700 hover:bg-indigo-100"
                              >
                                <Download className="h-3.5 w-3.5" />
                                SBOM
                              </a>
                            )}
                          </div>
                        </div>

                        <RiskGauge scan={activeScan} onOpenSbom={handleOpenSbom} />
                        <FindingsTable findings={activeScan.findings || []} />
                      </>
                    )}
                  </>
                )}
              </div>
            </div>
          )}

          {section === "history" && (
            <ScanHistoryPage
              scans={scans}
              onSelectScan={handleOpenScan}
              onDeleteScan={handleDelete}
              onCompareWith={handleCompareWith}
            />
          )}

          {section === "compare" && (
            <CompareView
              scans={scans}
              comparisons={comparisons}
              preselectedScanId={compareSeedId}
              onRefreshComparisons={refreshHistory}
            />
          )}

          {section === "sbom" && (
            <SbomPage scans={scans} initialScanId={sbomSeedId} />
          )}

          {section === "reports" && (
            <ReportsPage scans={scans} comparisons={comparisons} />
          )}

          {section === "health" && (
            <SystemHealthPage
              health={health}
              systemInfo={systemInfo}
              onRefresh={refreshSystem}
            />
          )}
        </main>
      </div>
    </div>
  );
}
