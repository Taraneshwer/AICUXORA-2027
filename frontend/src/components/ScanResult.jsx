import React, { useRef, useState } from "react";
import * as Tabs from "@radix-ui/react-tabs";
import { Check, Copy, GitCompare, Trash2 } from "lucide-react";
import Button from "./ui/Button.jsx";
import IconButton from "./ui/IconButton.jsx";
import FindingsTable from "./FindingsTable.jsx";
import FixFirst from "./FixFirst.jsx";
import ScanProgress, { PipelineTable } from "./ScanProgress.jsx";
import { Facts, Notice, PageHeader, Section } from "./ui/layout.jsx";
import { ScoreScale, SeverityCount, Status, Verdict, countsUnknown, severityLabel } from "./marks.jsx";
import { deleteBlocked, getReportUrl, getSbomUrl } from "../api/client.js";
import { href } from "../hooks/useHashRoute.js";
import { OWASP_IOT, owaspIot } from "../utils/owasp.js";
import { ACTIVE_STATUSES, COMPARABLE_STATUSES, SEVERITIES, moduleLabel } from "../utils/labels.js";
import { formatBytes, formatDate, formatDuration, formatNumber, humanize, plural } from "../utils/format.js";

function Hash({ value }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard access is blocked; the full hash stays selectable.
    }
  };
  return (
    <span className="inline-flex max-w-full items-start gap-1">
      <span className="wrap-any font-mono text-xs leading-5">{value}</span>
      <IconButton
        label={copied ? "Copied" : "Copy SHA-256"}
        icon={copied ? Check : Copy}
        onClick={copy}
        className="-my-1 shrink-0"
      />
    </span>
  );
}

function Exports({ scan }) {
  const html = getReportUrl(scan.id, "html"); // null for an online scan that stopped before its report
  return (
    <span className="flex flex-wrap gap-x-3 gap-y-1 text-sm">
      {html && (
        <>
          <a className="link" href={html} target="_blank" rel="noreferrer">
            HTML report
          </a>
          <a className="link" href={getReportUrl(scan.id, "pdf")} target="_blank" rel="noreferrer">
            Print view
          </a>
        </>
      )}
      <a className="link" href={getReportUrl(scan.id, "json")} download={`report-${scan.id}.json`}>
        JSON
      </a>
      {scan.sbom && (
        <a className="link" href={getSbomUrl(scan.id)} download={`sbom-${scan.id}.cdx.json`}>
          SBOM
        </a>
      )}
    </span>
  );
}

/** Anything that means findings could be missing, whatever the headline status says. */
function CoverageNotice({ scan }) {
  const broken = (scan.module_executions || []).filter((m) => m.status === "error");
  const elf = scan.binary_analysis?.aggregate;

  if (scan.status === "failed") {
    return (
      <Notice unknown title="The scan failed, so this firmware has not been assessed.">
        {scan.error_message || scan.risk_summary?.assessment_note || "No reason was recorded."}
      </Notice>
    );
  }
  if (scan.status !== "completed") {
    return (
      <Notice unknown title="Only part of this firmware was assessed. Do not treat it as safe.">
        {scan.risk_summary?.assessment_note || scan.error_message || "Extraction or analysis was incomplete."}
      </Notice>
    );
  }
  if (broken.length || elf?.truncated) {
    return (
      <Notice unknown title="Some checks did not finish, so findings may be missing.">
        {broken.map((m) => moduleLabel(m.module)).join(", ")}
        {broken.length > 0 && elf?.truncated && ". "}
        {elf?.truncated && (elf.truncation_reason || "Not every binary was analysed.")}
      </Notice>
    );
  }
  return null;
}

function Summary({ scan }) {
  const summary = scan.risk_summary;
  const score = summary?.score ?? scan.risk_score;
  const lowerBound = scan.status === "partial" || summary?.assessment_status === "partial";
  const counts = summary?.severity_counts || {};
  return (
    <div className="grid border-y border-ink md:grid-cols-2 xl:grid-cols-[minmax(0,5fr)_minmax(0,4fr)_minmax(0,4fr)]">
      <div className="py-5 md:col-span-2 xl:col-span-1 xl:pr-8">
        <Verdict scan={scan} />
      </div>
      <div className="border-t border-rule py-5 md:pr-8 xl:border-l xl:border-t-0 xl:pl-8">
        <p className="mb-1.5">
          {typeof score === "number" ? (
            <>
              Risk score {lowerBound && "at least "}
              <span className="font-semibold tabular-nums">{score}</span> of 100
              {!lowerBound && summary?.rating && `, ${summary.rating.toLowerCase()}`}
            </>
          ) : (
            "No risk score"
          )}
        </p>
        <ScoreScale score={score} lowerBound={lowerBound} />
        <dl className="mt-4 grid grid-cols-5 text-sm">
          {SEVERITIES.map((s) => (
            <div key={s}>
              <dt className="text-xs text-ink-2">{severityLabel(s)}</dt>
              <dd className="text-lg tabular-nums">
                <SeverityCount severity={s} count={counts[s]} unknown={countsUnknown(scan)} />
              </dd>
            </div>
          ))}
        </dl>
      </div>
      <div className="border-t border-rule py-5 md:border-l md:pl-8 xl:border-t-0">
        <Facts
          items={[
            ["Scan", <Status value={scan.status} />],
            ["Architecture", scan.arch],
            ["Format", scan.firmware_format],
            ["Size", `${formatBytes(scan.file_size)}, ${plural(scan.file_count ?? 0, "file")} extracted`],
            ["Scanned", `${formatDate(scan.created_at)}, took ${formatDuration(scan.duration_seconds)}`],
            ["SHA-256", <Hash value={scan.sha256} />],
          ]}
        />
      </div>
    </div>
  );
}

function ScoreBreakdown({ summary }) {
  const contributions = Object.entries(summary?.module_contributions || {})
    .filter(([, v]) => v > 0)
    .sort((a, b) => b[1] - a[1]);
  if (!summary?.explanation?.length && contributions.length === 0) {
    return <p className="text-ink-2">No score was calculated for this scan.</p>;
  }
  const max = Math.max(...contributions.map(([, v]) => v), 1);
  return (
    <div className="grid gap-8 lg:grid-cols-2">
      <div>
        <h3 className="mb-2">Points by module</h3>
        <table className="w-full text-sm">
          <caption className="sr-only">Score points contributed by each module</caption>
          <tbody>
            {contributions.map(([key, value]) => (
              <tr key={key}>
                <th scope="row" className="w-36 py-1 pr-3 text-left font-normal">{moduleLabel(key)}</th>
                <td className="py-1">
                  <div className="h-3 rounded bg-petrol" style={{ width: `${(value / max) * 100}%` }} />
                </td>
                <td className="w-14 py-1 pl-3 text-right tabular-nums">{value.toFixed(1)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="mt-2 text-sm text-ink-2">After the cap for each severity, before bonuses and the 100-point limit.</p>
      </div>
      <div>
        <h3 className="mb-2">How the score was reached</h3>
        <ul className="list-disc space-y-1 pl-5 text-sm marker:text-ink-3">
          {(summary?.explanation || []).map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}

/** Findings per OWASP IoT Top 10 category; findings that fit none are counted, not forced into one. */
function OwaspBreakdown({ findings }) {
  const counts = {};
  for (const f of findings) {
    const id = owaspIot(f)?.id || "none";
    counts[id] = (counts[id] || 0) + 1;
  }
  const rows = Object.entries(OWASP_IOT).filter(([id]) => counts[id]);
  const max = Math.max(...rows.map(([id]) => counts[id]), 1);
  return (
    <div className="max-w-4xl">
      <h3 className="mb-2">Findings by OWASP IoT Top 10 category</h3>
      <table className="w-full text-sm">
        <caption className="sr-only">Number of findings in each OWASP IoT Top 10 category</caption>
        <tbody>
          {rows.map(([id, name]) => (
            <tr key={id}>
              <th scope="row" className="w-1/2 py-1 pr-3 text-left font-normal">
                <span className="mr-2 inline-block w-7 font-semibold">{id}</span>
                {name}
              </th>
              <td className="py-1">
                <div className="h-3 rounded bg-petrol" style={{ width: `${(counts[id] / max) * 100}%` }} />
              </td>
              <td className="w-12 py-1 pl-3 text-right tabular-nums">{counts[id]}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-2 text-sm text-ink-2">
        OWASP IoT Top 10, 2018 edition.
        {counts.none ? ` ${plural(counts.none, "finding")} fit no category.` : ""} A category without findings was not proven safe.
      </p>
    </div>
  );
}

function FirmwareDetails({ scan }) {
  const meta = scan.firmware_metadata || {};
  const elf = scan.binary_analysis?.aggregate;
  const kernel = meta.kernel_info && Object.values(meta.kernel_info).filter((v) => typeof v === "string").join(", ");
  return (
    <div className="grid gap-8 lg:grid-cols-2">
      <div>
        <h3 className="mb-2">Image</h3>
        <Facts
          items={[
            ["Extraction", humanize(scan.extraction_status)],
            ["Extracted with", <code className="wrap-any">{scan.extraction_tool}</code>],
            ["Extracted size", meta.total_extracted_bytes ? formatBytes(meta.total_extracted_bytes) : null],
            ["Average entropy", scan.entropy_avg != null ? `${scan.entropy_avg} of 8` : null],
            ["Encrypted or packed", scan.is_encrypted_or_packed ? "Likely, based on entropy" : "Not indicated"],
            ["Bootloader", meta.bootloader],
            ["Kernel", kernel],
            ["Extraction note", meta.status_reason],
            ...(meta.warnings || []).map((w, i) => [`Warning ${i + 1}`, w]),
          ]}
        />
        {elf && (
          <>
            <h3 className="mb-2 mt-6">Binaries</h3>
            <Facts
              items={[
                ["ELF files found", formatNumber(elf.total_elf_binaries_found ?? elf.total_elf_binaries_analyzed ?? 0)],
                [
                  "Analysed",
                  elf.total_elf_binaries_analyzed
                    ? `${formatNumber(elf.total_elf_binaries_analyzed)} (${elf.coverage_pct ?? 0}% coverage)`
                    : "None",
                ],
                ["Inspected in depth", formatNumber(elf.deep_analyzed_count)],
                ["ML triage", scan.ml_triage?.operational ? "Active" : "Inactive, no trained model is installed"],
              ]}
            />
          </>
        )}
      </div>
      <div>
        <h3 className="mb-2">Signatures found in the image</h3>
        {meta.signatures?.length ? (
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-ink text-left text-ink-2">
                <th scope="col" className="py-1.5 pr-3 font-medium">Offset</th>
                <th scope="col" className="py-1.5 pr-3 font-medium">Type</th>
                <th scope="col" className="py-1.5 font-medium">Category</th>
              </tr>
            </thead>
            <tbody>
              {meta.signatures.slice(0, 20).map((s, i) => (
                <tr key={i} className="border-b border-rule">
                  <td className="py-1 pr-3 font-mono text-xs leading-5">{s.offset_hex}</td>
                  <td className="py-1 pr-3">{s.type}</td>
                  <td className="py-1">{humanize(s.category)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="text-ink-2">No known signatures were recognised.</p>
        )}
        {meta.signatures?.length > 20 && (
          <p className="mt-2 text-sm text-ink-2">
            First 20 of {meta.signatures.length}. The JSON report has the full list.
          </p>
        )}
      </div>
    </div>
  );
}

const TAB = "border-b-2 border-transparent px-1 pb-2.5 pt-1 text-ink-2 transition-colors whitespace-nowrap hover:text-ink data-[state=active]:border-petrol data-[state=active]:font-medium data-[state=active]:text-ink";

export default function ScanResult({ scan, onCancel, onDelete }) {
  const [tab, setTab] = useState("findings");
  const [picked, setPicked] = useState({ query: "", count: 0 });
  const tabsRef = useRef(null);
  const findings = scan.findings || [];
  const components = scan.components || [];
  const active = ACTIVE_STATUSES.has(scan.status);

  const pick = (item) => {
    setTab("findings");
    setPicked((p) => ({ query: item.title, count: p.count + 1 }));
    tabsRef.current?.scrollIntoView({ block: "start" });
  };

  const header = (
    <PageHeader
      title={<span className="wrap-any">{scan.filename}</span>}
      actions={
        !active && (
          <>
            {COMPARABLE_STATUSES.has(scan.status) && (
              <Button icon={GitCompare} href={href("compare", "", { with: scan.id })}>
                Compare with another version
              </Button>
            )}
            <IconButton
              label="Delete this scan"
              icon={Trash2}
              unavailable={deleteBlocked(scan)}
              onClick={() => onDelete(scan)}
            />
          </>
        )
      }
    >
      {active || scan.status === "cancelled" ? (
        <>
          Scan <code>{scan.id}</code>, {formatBytes(scan.file_size)}
        </>
      ) : (
        <Exports scan={scan} />
      )}
    </PageHeader>
  );

  if (active) {
    return (
      <div className="space-y-6">
        {header}
        <ScanProgress scan={scan} onCancel={onCancel} />
      </div>
    );
  }

  if (scan.status === "cancelled") {
    return (
      <div className="space-y-6">
        {header}
        <Notice unknown title="This scan was cancelled before it finished." action={<Button href={href("scans")}>Scan again</Button>}>
          There is no result, and nothing can be concluded about this firmware.
        </Notice>
        <PipelineTable scan={scan} />
      </div>
    );
  }

  return (
    <div className="space-y-7">
      {header}
      <CoverageNotice scan={scan} />
      <Summary scan={scan} />
      <Section title="Fix first">
        <div className="border-t border-ink">
          <FixFirst scan={scan} limit={5} expandable onPick={pick} />
        </div>
      </Section>

      <Tabs.Root value={tab} onValueChange={setTab} ref={tabsRef} className="scroll-mt-4">
        <Tabs.List aria-label="Scan details" className="mb-4 flex gap-5 overflow-x-auto border-b border-rule text-lg">
          <Tabs.Trigger value="findings" className={TAB}>
            Findings
          </Tabs.Trigger>
          <Tabs.Trigger value="score" className={TAB}>
            Score
          </Tabs.Trigger>
          <Tabs.Trigger value="owasp" className={TAB}>
            OWASP IoT
          </Tabs.Trigger>
          <Tabs.Trigger value="firmware" className={TAB}>
            Firmware
          </Tabs.Trigger>
          <Tabs.Trigger value="steps" className={`${TAB} whitespace-nowrap`}>
            Scan steps
          </Tabs.Trigger>
          {components.length > 0 && (
            <a href={href("components", scan.id)} className={TAB}>
              Components
            </a>
          )}
        </Tabs.List>
        <Tabs.Content value="findings">
          <FindingsTable
            key={picked.count}
            initialQuery={picked.query}
            findings={findings}
            caption={`Findings in ${scan.filename}`}
            empty={
              scan.status === "completed"
                ? "The scan finished without findings. Static analysis can miss issues, so this is not proof that the firmware is safe."
                : "No findings were recorded, but the scan did not finish. This says nothing about whether the firmware is safe."
            }
          />
        </Tabs.Content>
        <Tabs.Content value="score">
          <ScoreBreakdown summary={scan.risk_summary} />
        </Tabs.Content>
        <Tabs.Content value="owasp">
          <OwaspBreakdown findings={findings} />
        </Tabs.Content>
        <Tabs.Content value="firmware">
          <FirmwareDetails scan={scan} />
        </Tabs.Content>
        <Tabs.Content value="steps">
          <PipelineTable scan={scan} />
        </Tabs.Content>
      </Tabs.Root>
    </div>
  );
}
