import React from "react";
import { GitCompare, Upload } from "lucide-react";
import Button from "./ui/Button.jsx";
import FixFirst from "./FixFirst.jsx";
import ScansTable from "./ScansTable.jsx";
import ComparisonsTable from "./ComparisonsTable.jsx";
import { Facts, Loading, Notice, PageHeader, Section } from "./ui/layout.jsx";
import { ScoreScale, Verdict } from "./marks.jsx";
import { href } from "../hooks/useHashRoute.js";
import { ACTIVE_STATUSES, RESULT_STATUSES, STATUS_LABELS } from "../utils/labels.js";
import { formatDate, formatNumber, plural } from "../utils/format.js";

const LIST_LIMIT = 10;

function Totals({ stats }) {
  if (!stats?.total_scans) return "No scan data available yet. Upload a firmware image to begin.";
  const sev = stats.findings_by_severity || {};
  const byStatus = stats.scans_by_status || {};
  const completed = byStatus.completed || 0;
  const failed = byStatus.failed || 0;
  const avg = stats.average_risk_score != null ? `, average risk ${stats.average_risk_score}/100` : "";
  return `${plural(stats.total_scans, "scan")} (${completed} completed, ${failed} failed${avg}): ${plural(
    sev.critical || 0,
    "critical"
  )}, ${formatNumber(sev.high || 0)} high, ${formatNumber(sev.medium || 0)} medium, ${formatNumber(
    sev.low || 0
  )} low, ${plural(stats.total_components || 0, "component")}.`;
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
  const { cve_database: cve = {}, yara = {}, ml_triage: ml = {}, tools = {}, database: db = {}, workers = {} } = systemInfo;
  const missing = Object.values(tools).filter((ok) => !ok).length;
  return (
    <Facts
      items={[
        ["Database", db.connected ? `Connected (${db.engine || "sqlite"})` : "Unavailable"],
        ["Workers", workers.max_workers != null ? `${workers.active_scans ?? 0} active / ${workers.max_workers} max` : "Unavailable"],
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
  const running = scans.filter((s) => ACTIVE_STATUSES.has(s.status));

  return (
    <div className="space-y-9">
      <PageHeader
        title="Release status"
        actions={
          <>
            <Button href={href("compare")} icon={GitCompare}>
              Compare versions
            </Button>
            <Button href={href("scans")} variant="primary" icon={Upload}>
              Scan firmware
            </Button>
          </>
        }
      >
        {!loading && <Totals stats={stats} />}
      </PageHeader>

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
              <>
                No scan data available yet.{" "}
                <a href={href("scans")} className="link">
                  Upload firmware
                </a>{" "}
                to begin your first security analysis.
              </>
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
