import React, { useCallback, useEffect, useRef, useState } from "react";
import * as auth from "./api/auth.js";
import { setAccount } from "./api/hosted.js";
import LoginPage from "./components/LoginPage.jsx";
import * as Tooltip from "@radix-ui/react-tooltip";
import { Moon, Sun, CircleUserRound } from "lucide-react";
import {
  CAN_SCAN,
  DEMO_MODE,
  HOSTED_MAX_UPLOAD_MB,
  cancelScan,
  deleteComparison,
  deleteScan,
  fetchComparisons,
  fetchHealth,
  fetchScanDetail,
  fetchScans,
  fetchStats,
  fetchSystemInfo,
  uploadFirmware,
} from "./api/client.js";
import AccountPage from "./components/AccountPage.jsx";
import CompareView from "./components/CompareView.jsx";
import HistoryPage from "./components/HistoryPage.jsx";
import OverviewPage from "./components/OverviewPage.jsx";
import PrivacyPage from "./components/PrivacyPage.jsx";
import ReportsPage from "./components/ReportsPage.jsx";
import SbomPage from "./components/SbomPage.jsx";
import ScansPage from "./components/ScansPage.jsx";
import SystemHealthPage from "./components/SystemHealthPage.jsx";
import Button from "./components/ui/Button.jsx";
import ConfirmDialog from "./components/ui/ConfirmDialog.jsx";
import { Notice, PageHeader } from "./components/ui/layout.jsx";
import { href, navigate, useHashRoute } from "./hooks/useHashRoute.js";
import { useTheme } from "./hooks/useTheme.js";
import { ACTIVE_STATUSES } from "./utils/labels.js";

const POLL_MS = 1500;
const HEALTH_POLL_MS = 5000;

const SECTIONS = [
  { id: "overview", label: "Overview" },
  { id: "scans", label: "Scans" },
  { id: "history", label: "History" },
  { id: "compare", label: "Compare" },
  { id: "components", label: "Components" },
  { id: "reports", label: "Reports" },
  { id: "system", label: "System" },
];

const TITLES = { privacy: "Privacy and terms", account: "Account", missing: "Page not found" };

function ThemeToggle({ theme, onToggle }) {
  const isDark = theme === "dark";
  const label = isDark ? "Switch to light mode" : "Switch to dark mode";
  const Icon = isDark ? Sun : Moon;
  return (
    <Tooltip.Root>
      <Tooltip.Trigger asChild>
        <button
          type="button"
          onClick={onToggle}
          aria-label={label}
          aria-pressed={isDark}
          className="inline-flex h-10 items-center gap-1.5 rounded border border-bar-muted/35 px-2 text-sm text-bar-muted transition-colors hover:border-bar-ink/60 hover:text-bar-ink sm:h-9 sm:px-2.5"
        >
          <Icon className="h-4 w-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />
          <span className="hidden sm:inline">{isDark ? "Light" : "Dark"}</span>
        </button>
      </Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          sideOffset={4}
          collisionPadding={8}
          className="z-50 max-w-[260px] rounded bg-ink px-2 py-1 text-xs text-sheet"
        >
          {label}
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

function Header({ section, health, theme, onToggleTheme, user, canSignIn, onSignOut }) {
  const navRef = useRef(null);
  useEffect(() => {
    // Not scrollIntoView: in Chrome that also moves the keyboard starting point past the skip link.
    const nav = navRef.current;
    const current = nav.querySelector("[aria-current]");
    if (!current) return;
    nav.scrollLeft += current.getBoundingClientRect().left - nav.getBoundingClientRect().left - nav.clientWidth / 3;
  }, [section]);

  const api = DEMO_MODE ? (CAN_SCAN ? "Online scanner" : "Demo data") : !health ? "Connecting" : health.status === "ok" ? "API online" : "API offline";
  return (
    <header className="on-dark sticky top-0 z-40 border-b border-bar-line bg-bar text-bar-ink">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center gap-x-8 px-4 sm:px-6">
        <a href={href("overview")} className="flex items-center gap-2 py-3 text-lg font-semibold tracking-tight">
          <svg viewBox="3 3 10 10" className="h-4 w-4" aria-hidden="true">
            <path fill="currentColor" d="M3 3h10v2H3zM3 7h3v2H3zM10 7h3v2h-3zM3 11h10v2H3z" />
            <path className="fill-amber" d="M7 7h2v2H7z" />
          </svg>
          FirmScope
        </a>
        <div className="ml-auto flex items-center gap-3 sm:order-last">
          <span className="text-sm text-bar-muted" role="status">
            {api}
          </span>
          <ThemeToggle theme={theme} onToggle={onToggleTheme} />
          {!user && canSignIn && (
            <a
              href={href("login")}
              className="inline-flex h-10 items-center rounded bg-bar-ink px-3 text-sm font-medium text-bar transition-colors hover:bg-bar-muted sm:h-9"
            >
              Sign in
            </a>
          )}
          {user && (
            <a
              href={href("account")}
              aria-current={section === "account" ? "page" : undefined}
              aria-label={`Account of ${user.username}`}
              className="inline-flex h-10 items-center gap-1.5 rounded border border-bar-muted/35 px-2 text-sm text-bar-muted transition-colors hover:border-bar-ink/60 hover:text-bar-ink sm:h-9 sm:px-2.5"
            >
              <CircleUserRound className="h-4 w-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />
              <span className="hidden max-w-[10rem] truncate sm:inline">{user.username}</span>
            </a>
          )}
        </div>
        <nav ref={navRef} aria-label="Main" className="-mx-4 w-[calc(100%+2rem)] overflow-x-auto px-3 sm:mx-0 sm:w-auto sm:px-0">
          <ul className="flex">
            {SECTIONS.map((s) => (
              <li key={s.id}>
                <a
                  href={href(s.id)}
                  aria-current={section === s.id ? "page" : undefined}
                  className={`block border-b-[3px] px-2.5 pb-2 pt-2.5 -outline-offset-2 transition-colors sm:py-3.5 ${
                    section === s.id
                      ? "border-bar-ink font-medium text-bar-ink"
                      : "border-transparent text-bar-muted hover:text-bar-ink"
                  }`}
                >
                  {s.label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
      </div>
    </header>
  );
}

/** A local install asks for a sign-in first. On the hosted site an account is optional. */
export default function App() {
  const [session, setSession] = useState(DEMO_MODE ? { user: null } : null);
  const { section } = useHashRoute();

  useEffect(() => {
    if (DEMO_MODE && !CAN_SCAN) return undefined;
    const check = () =>
      auth
        .me()
        .then((s) => {
          if (DEMO_MODE) setAccount(s.user);
          setSession({ user: s.user, accounts: Boolean(s.accounts), mustSignIn: s.login_required && !s.user });
        })
        .catch(() => setSession((s) => s || { user: null })); // the dashboard itself reports an unreachable API
    check();
    window.addEventListener(auth.SIGNED_OUT, check);
    return () => window.removeEventListener(auth.SIGNED_OUT, check);
  }, []);

  if (!session) return null;
  const signedIn = (user) => {
    if (DEMO_MODE) setAccount(user);
    setSession({ user, accounts: true });
    if (section === "login") navigate("scans");
  };
  if (session.mustSignIn) return <LoginPage onSignedIn={signedIn} />;
  if (section === "login" && session.accounts && !session.user) return <LoginPage optional onSignedIn={signedIn} />;
  const signOut = async () => {
    await auth.logout().catch(() => {});
    window.location.assign("#/overview");
    window.location.reload(); // drops everything of this user from memory
  };
  return <Dashboard key={session.user?.id || "guest"} user={session.user} canSignIn={Boolean(session.accounts)} onSignOut={signOut} />;
}

function Dashboard({ user, canSignIn, onSignOut }) {
  const route = useHashRoute();
  const { theme, toggleTheme } = useTheme();
  const known = SECTIONS.some((s) => s.id === route.section) || route.section === "privacy" || (route.section === "account" && user);
  const section = known ? route.section : ["", "login", "account"].includes(route.section) ? "overview" : "missing";
  const openScanId = section === "scans" ? route.id : "";

  const [health, setHealth] = useState(null);
  const [systemInfo, setSystemInfo] = useState(null);
  const [stats, setStats] = useState(null);
  const [scans, setScans] = useState([]);
  const [comparisons, setComparisons] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [scan, setScan] = useState(null);
  const [scanError, setScanError] = useState("");
  const [actionError, setActionError] = useState("");
  const [isUploading, setIsUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [confirm, setConfirm] = useState(null);
  const mainRef = useRef(null);

  const refreshSystem = useCallback(async () => {
    const [h, info] = await Promise.all([
      fetchHealth().catch(() => ({ status: "offline", tools: {} })),
      fetchSystemInfo().catch(() => null),
    ]);
    setHealth(h);
    setSystemInfo(info);
  }, []);

  const refreshLists = useCallback(async () => {
    try {
      const [scanData, compData, st] = await Promise.all([
        fetchScans(),
        fetchComparisons(),
        fetchStats().catch(() => null),
      ]);
      setScans(scanData.scans || []);
      setComparisons(compData.comparisons || []);
      setStats(st);
      setLoadError("");
    } catch (err) {
      setLoadError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadScan = useCallback(async (scanId) => {
    try {
      const detail = await fetchScanDetail(scanId);
      setScan(detail);
      setScanError("");
    } catch (err) {
      setScanError(err.message);
    }
  }, []);

  const retry = () => {
    refreshSystem();
    refreshLists();
  };

  useEffect(() => {
    refreshSystem();
    refreshLists();
  }, [refreshSystem, refreshLists]);

  // Notice when the API stops or comes back while the page is open.
  const offline = !DEMO_MODE && health?.status === "offline";
  useEffect(() => {
    if (DEMO_MODE) return undefined;
    const timer = setInterval(() => {
      fetchHealth()
        .then(setHealth)
        .catch(() => setHealth({ status: "offline", tools: {} }));
    }, HEALTH_POLL_MS);
    return () => clearInterval(timer);
  }, []);
  const wasOffline = useRef(false);
  useEffect(() => {
    if (wasOffline.current && !offline) {
      refreshSystem();
      refreshLists();
    }
    wasOffline.current = offline;
  }, [offline, refreshSystem, refreshLists]);

  useEffect(() => {
    setScanError("");
    if (openScanId) loadScan(openScanId);
  }, [openScanId, loadScan]);

  // Follow the open scan while it runs; refresh the lists once it stops.
  const openScanRunning = scan?.id === openScanId && ACTIVE_STATUSES.has(scan?.status);
  useEffect(() => {
    if (!openScanRunning) return undefined;
    const timer = setInterval(() => loadScan(openScanId), POLL_MS);
    return () => {
      clearInterval(timer);
      refreshLists();
    };
  }, [openScanRunning, openScanId, loadScan, refreshLists]);

  // Keep list pages current while any scan is running in the background.
  const anyRunning = scans.some((s) => ACTIVE_STATUSES.has(s.status));
  useEffect(() => {
    if (!anyRunning || openScanId) return undefined;
    const timer = setInterval(refreshLists, POLL_MS);
    return () => clearInterval(timer);
  }, [anyRunning, openScanId, refreshLists]);

  // New page: title, scroll position and focus, as a full page load would do.
  const pageKey = `${section}/${route.id}`;
  const shownPage = useRef(pageKey);
  useEffect(() => {
    document.title = `${TITLES[section] || SECTIONS.find((s) => s.id === section).label} | FirmScope`;
    setActionError("");
    if (shownPage.current === pageKey) return;
    shownPage.current = pageKey;
    window.scrollTo(0, 0);
    mainRef.current?.focus({ preventScroll: true });
  }, [section, pageKey]);

  /** Resolves with the error, if any, so that the upload box can show it next to the file. */
  const handleUpload = async (file, password) => {
    setIsUploading(true);
    setUploadProgress(0);
    setActionError("");
    try {
      const created = await uploadFirmware(file, setUploadProgress, password);
      setScan(created);
      navigate("scans", created.id);
      await refreshLists();
      return null;
    } catch (err) {
      return err;
    } finally {
      setIsUploading(false);
    }
  };

  const handleCancel = async (scanId) => {
    try {
      const result = await cancelScan(scanId);
      await loadScan(scanId);
      return result.cancelled;
    } catch (err) {
      setActionError(err.message);
      return false;
    }
  };

  const remove = async (run, leave) => {
    try {
      await run();
      if (leave) navigate(...leave);
      await refreshLists();
    } catch (err) {
      setActionError(err.message);
    }
  };

  const askDeleteScan = useCallback(
    (s) =>
      setConfirm({
        title: "Delete this scan?",
        body: `${s.filename} (${s.id}) will be removed with its findings${DEMO_MODE ? "" : ", uploaded file"} and every comparison that uses it. This cannot be undone.`,
        action: "Delete scan",
        run: () => remove(() => deleteScan(s.id), openScanId === s.id ? ["history"] : null),
      }),
    [openScanId]
  );

  const askDeleteComparison = useCallback(
    (c) =>
      setConfirm({
        title: "Delete this comparison?",
        body: "The saved comparison and its report will be removed. Both scans stay.",
        action: "Delete comparison",
        run: () => remove(() => deleteComparison(c.id), route.id === c.id ? ["compare"] : null),
      }),
    [route.id]
  );

  // With no data at all, a page of empty tables would read as "nothing found".
  const unreachable = loadError && scans.length === 0;
  const lists = { loading, scans, comparisons };

  return (
    <Tooltip.Provider delayDuration={300}>
      <a
        href="#main"
        onClick={(e) => {
          e.preventDefault();
          mainRef.current?.focus();
        }}
        className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:bg-sheet focus:px-3 focus:py-2"
      >
        Skip to content
      </a>
      <Header section={section} health={health} theme={theme} onToggleTheme={toggleTheme} user={user} canSignIn={canSignIn} onSignOut={onSignOut} />
      {DEMO_MODE && !["overview", "privacy", "account", "missing"].includes(section) && (
        <div role="note" className="border-b border-rule bg-petrol-soft">
          <p className="mx-auto max-w-[1440px] px-4 py-2 text-sm sm:px-6">
            {CAN_SCAN ? (
              <>
                <strong className="font-semibold">Scan your own firmware here,</strong> or open the saved sample scans.{" "}
                {user ? "Your results are saved in your account, visible only to you." : "Your results stay in this browser."}
              </>
            ) : (
              <>
                <strong className="font-semibold">Read-only demo of saved scans.</strong> Nothing is scanned on this
                site. Live scanning runs in a local FirmScope install.
              </>
            )}
          </p>
        </div>
      )}
      <div className="overflow-x-clip">
      <main ref={mainRef} id="main" tabIndex={-1} className="mx-auto max-w-[1440px] px-4 pb-20 pt-8 sm:px-6">
        {(loadError || offline || actionError) && (
          <div className="mb-6 space-y-3">
            {(loadError || offline) && (
              <Notice
                role="alert"
                title={DEMO_MODE ? "No saved scans to show" : "The analysis API is not responding"}
                action={!DEMO_MODE && <Button onClick={retry}>Try again</Button>}
              >
                {DEMO_MODE ? loadError : "Results already on this page may be out of date. Start the backend on port 8000; this page reconnects by itself."}
              </Notice>
            )}
            {actionError && (
              <Notice role="alert" title="That did not work" action={<Button onClick={() => setActionError("")}>Dismiss</Button>}>
                {actionError}
              </Notice>
            )}
          </div>
        )}

        <div key={pageKey} className="page-in">
        {section === "missing" ? (
          <PageHeader title="Page not found">
            <p className="mb-5">There is no page at this address. The link may be old or incomplete.</p>
            <Button href={href("overview")} variant="primary">
              Go to the overview
            </Button>
          </PageHeader>
        ) : section === "privacy" ? (
          <PrivacyPage user={user} />
        ) : section === "account" ? (
          <AccountPage user={user} onSignOut={onSignOut} onDeleted={onSignOut} />
        ) : section === "system" ? (
          <SystemHealthPage health={health} systemInfo={systemInfo} onRefresh={refreshSystem} />
        ) : unreachable ? null : section === "scans" ? (
          <ScansPage
            scanId={openScanId}
            scan={scan}
            scanError={scanError}
            scans={scans}
            comparisons={comparisons}
            upload={{
              onUpload: handleUpload,
              isUploading,
              uploadProgress,
              user,
              maxUploadMb: DEMO_MODE ? HOSTED_MAX_UPLOAD_MB : (systemInfo?.limits?.max_upload_mb ?? 200),
            }}
            onCancel={handleCancel}
            onDelete={askDeleteScan}
          />
        ) : section === "history" ? (
          <HistoryPage {...lists} onDelete={askDeleteScan} />
        ) : section === "compare" ? (
          <CompareView
            {...lists}
            comparisonId={route.id}
            seedId={route.params.get("with") || ""}
            onRefresh={refreshLists}
            onDelete={askDeleteComparison}
          />
        ) : section === "components" ? (
          <SbomPage {...lists} scanId={route.id} />
        ) : section === "reports" ? (
          <ReportsPage {...lists} />
        ) : (
          <OverviewPage
            {...lists}
            stats={stats}
            systemInfo={systemInfo}
            onDeleteScan={askDeleteScan}
            onDeleteComparison={askDeleteComparison}
          />
        )}
        </div>
      </main>
      </div>
      <footer className="border-t border-rule">
        <div className="mx-auto flex max-w-[1440px] flex-wrap gap-x-6 gap-y-2 px-4 py-6 text-sm text-ink-2 sm:px-6">
          <span>FirmScope by team aerofiesta. Static analysis: a clean scan is not proof of safety.</span>
          <a href={href("privacy")} className="link sm:ml-auto">
            Privacy and terms
          </a>
          <a href="https://github.com/Taraneshwer/AICUXORA-2027" target="_blank" rel="noreferrer" className="link">
            Source code
          </a>
        </div>
      </footer>
      <ConfirmDialog request={confirm} onClose={() => setConfirm(null)} />
    </Tooltip.Provider>
  );
}
