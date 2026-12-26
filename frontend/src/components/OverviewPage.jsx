import React from "react";
import { GitCompare, Upload } from "lucide-react";
import Button from "./ui/Button.jsx";
import FindingMap from "./FindingMap.jsx";
import FixFirst from "./FixFirst.jsx";
import ScansTable from "./ScansTable.jsx";
import ComparisonsTable from "./ComparisonsTable.jsx";
import { Facts, Loading, Notice, PageHeader, Section } from "./ui/layout.jsx";
import { ScoreScale, Verdict } from "./marks.jsx";
import { CAN_SCAN, DEMO_MODE } from "../api/client.js";
import { href } from "../hooks/useHashRoute.js";
import { ACTIVE_STATUSES, RESULT_STATUSES, STATUS_LABELS } from "../utils/labels.js";
import { formatDate, formatNumber, plural } from "../utils/format.js";

const LIST_LIMIT = 10;

const isPlanted = (c) => /^openwrt-18\.06\.2-x86/.test(c.original_filename) && /^IoTGoat-x86/.test(c.updated_filename);

function Opening({ comparison, stats }) {
  const planted = isPlanted(comparison);
  const added = comparison.counts?.new ?? 0;
  return (
    <section className="on-dark bleed -mt-8 bg-bar pb-10 pt-9 text-bar-ink">
      <div className="mb-7 flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
        <div className="max-w-3xl">
          <h1 className="text-3xl tracking-tight">
            {planted ? `IoTGoat adds ${plural(added, "security finding")} to a clean OpenWrt build` : `The latest update introduced ${plural(added, "new finding")}`}
          </h1>
          <p className="mt-3 text-bar-muted">
            {planted ? (
              "OWASP took OpenWrt 18.06.2 and made it vulnerable on purpose. FirmScope scanned both images and compared them. Each square is one finding."
            ) : (
              <span className="wrap-any">
                {comparison.original_filename} compared with {comparison.updated_filename}. Each square is one finding.
              </span>
            )}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {CAN_SCAN && (
            <Button href={href("scans")} variant="onBar" icon={Upload}>
              Scan your firmware
            </Button>
          )}
          <Button href={href("compare")} variant="onBarQuiet" icon={GitCompare}>
            Compare versions
          </Button>
        </div>
      </div>
      <FindingMap comparison={comparison} />
      <p className="mt-6 text-sm text-bar-muted">
        <Totals stats={stats} />
        {DEMO_MODE && CAN_SCAN && " Your own results are visible only to you."}
      </p>
    </section>
  );
}

function Totals({ stats }) {
  if (!stats?.total_scans) return "Upload a firmware image to find out whether it can ship.";
  const sev = stats.findings_by_severity || {};
  return `${plural(stats.total_scans, "scan")} on record: ${plural(sev.critical || 0, "critical finding")}, ${formatNumber(
    sev.high || 0
  )} high, ${plural(stats.total_components || 0, "component")} identified.`;
}

function LatestResult({ scan }) {
  const score = scan.risk_summary?.score ?? scan.risk_score;
  const lowerBound = scan.status === "partial";
  return (
    <div className="grid border-y border-ink lg:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
      <div className="py-5 lg:pr-8">
        <p className="mb-4 break-words text-sm text-ink-2">
          Latest result:{" "}
          <a href={href("scans", scan.id)} className="link wrap-any font-medium">
            {scan.filename}
          </a>
          , {formatDate(scan.created_at)}
        </p>
        <Verdict scan={scan} />
        <div className="mt-6">
          <p className="mb-1.5">
            {typeof score === "number" ? (
              <>
                Risk score {lowerBound && "at least "}
                <span className="font-semibold tabular-nums">{score}</span> of 100
              </>
            ) : (
              "No risk score: the scan did not finish."
            )}
          </p>
          <ScoreScale score={score} lowerBound={lowerBound} />
        </div>
      </div>
      <div className="border-t border-rule py-5 lg:border-l lg:border-t-0 lg:pl-8">
        <h2 className="mb-1 text-lg">Fix first</h2>
        <FixFirst scan={scan} limit={4} />
        <a href={href("scans", scan.id)} className="link mt-3 inline-block text-sm">
          Open full result
        </a>
      </div>
    </div>
  );
}

function EngineFacts({ systemInfo }) {
  const { cve_database: cve = {}, yara = {}, ml_triage: ml = {}, tools = {} } = systemInfo;
  const missing = Object.values(tools).filter((ok) => !ok).length;
  return (
    <Facts
      items={[
        ["CVE database", cve.valid ? `v${cve.version}, ${plural(cve.cve_count ?? 0, "CVE")}` : "Not available"],
        ["YARA", yara.available ? `${plural(yara.total_rules ?? 0, "rule")} in ${yara.valid_groups} groups` : "Not available"],
        ["ML triage", ml.operational ? "Active" : "Inactive, no trained model"],
        [
          "Analysis tools",
          <a href={href("system")} className="link">
            {missing ? `${missing} of ${Object.keys(tools).length} not installed` : "All installed"}
          </a>,
        ],
      ]}
    />
  );
}

export default function OverviewPage({ loading, scans, comparisons, stats, systemInfo, onDeleteScan, onDeleteComparison }) {
  const latest = scans.find((s) => RESULT_STATUSES.has(s.status));
  const opening = comparisons.find(isPlanted) || comparisons.find((c) => c.comparable);
  const running = scans.filter((s) => ACTIVE_STATUSES.has(s.status));

  return (
    <div className="space-y-10">
      {opening ? <Opening comparison={opening} stats={stats} /> : <PageHeader
        title="Release status"
        actions={
          <>
            <Button href={href("compare")} icon={GitCompare}>
              Compare versions
            </Button>
            {CAN_SCAN && (
              <Button href={href("scans")} variant="primary" icon={Upload}>
                Scan firmware
              </Button>
            )}
          </>
        }
      >
        {!loading && <Totals stats={stats} />}
      </PageHeader>}

      {running.map((s) => (
        <Notice
          key={s.id}
          title={`${STATUS_LABELS[s.status]}: ${s.filename}`}
          action={<Button href={href("scans", s.id)}>View progress</Button>}
        />
      ))}

      {loading ? <Loading>Loading scans</Loading> : latest && <LatestResult scan={latest} />}

      {!loading && (
        <Section
          title="Scanned firmware"
          actions={
            scans.length > LIST_LIMIT && (
              <a href={href("history")} className="link text-sm">
                All {scans.length} scans
              </a>
            )
          }
        >
          <ScansTable
            scans={scans.length > LIST_LIMIT ? scans.slice(0, LIST_LIMIT) : scans}
            caption="Scanned firmware"
            onDelete={onDeleteScan}
            empty={
              !CAN_SCAN ? (
                "This demo build does not contain any saved scans yet."
              ) : (
                <>
                  No firmware scanned yet.{" "}
                  <a href={href("scans")} className="link">
                    Upload an image
                  </a>{" "}
                  to get a release decision.
                </>
              )
            }
          />
        </Section>
      )}

      <div className="grid gap-9 lg:grid-cols-[minmax(0,1fr)_20rem]">
        <Section title="Version comparisons">
          <ComparisonsTable
            comparisons={comparisons.length > 5 ? comparisons.slice(0, 5) : comparisons}
            onDelete={onDeleteComparison}
          />
        </Section>
        {systemInfo && (
          <Section title="Scan engine">
            <div className="border-t border-ink pt-2">
              <EngineFacts systemInfo={systemInfo} />
            </div>
          </Section>
        )}
      </div>
    </div>
  );
}
