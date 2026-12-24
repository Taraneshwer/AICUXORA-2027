import React, { useState } from "react";
import { Check, Minus, RefreshCw } from "lucide-react";
import Button from "./ui/Button.jsx";
import { Facts, Notice, PageHeader, Section } from "./ui/layout.jsx";
import { DEMO_MODE, HOSTED_MAX_UPLOAD_MB } from "../api/client.js";
import { formatDate, formatNumber, humanize, plural } from "../utils/format.js";

const TOOL_GROUPS = [
  ["Extraction", { unblob: "Recursive extraction", binwalk: "Signature scan and carving", unsquashfs: "SquashFS", sasquatch: "Vendor SquashFS variants", jefferson: "JFFS2", ubireader: "UBI and UBIFS", cpio: "CPIO archives", debugfs: "ext2, ext3, ext4", "7z": "Generic archives" }],
  ["Binary analysis", { file: "File type detection", strings: "String extraction", checksec: "Hardening flags", r2: "Disassembly (radare2)", ghidra: "Decompilation", lief: "ELF parsing", pyelftools: "ELF parsing", r2pipe: "radare2 bridge" }],
  ["Detection and reports", { yara: "Rule matching", cryptography: "Keys and certificates", scikit_learn: "ML runtime", xgboost: "ML runtime", weasyprint: "PDF reports" }],
];

function ToolGroup({ title, tools, status }) {
  const rows = Object.entries(tools).filter(([name]) => name in status);
  if (rows.length === 0) return null;
  return (
    <table className="w-full self-start text-sm">
      <caption className="border-b border-ink pb-1 text-left font-medium">{title}</caption>
      <tbody>
        {rows.map(([name, purpose]) => (
          <tr key={name} className="border-b border-rule">
            <th scope="row" className="py-1.5 pr-2 text-left font-mono text-xs font-normal leading-5">{name}</th>
            <td className="px-2 py-1.5 text-ink-2">{purpose}</td>
            <td className="whitespace-nowrap py-1.5 pl-2 text-right">
              {status[name] ? (
                <span className="flex items-center justify-end gap-1 text-petrol">
                  <Check className="h-3.5 w-3.5" strokeWidth={2.25} aria-hidden="true" />
                  Installed
                </span>
              ) : (
                <span className="flex items-center justify-end gap-1 text-ink-2">
                  <Minus className="h-3.5 w-3.5" strokeWidth={2.25} aria-hidden="true" />
                  Not installed
                </span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function SystemHealthPage({ health, systemInfo, onRefresh }) {
  const [busy, setBusy] = useState(false);
  const tools = systemInfo?.tools || health?.tools || {};
  const { cve_database: cve = {}, yara = {}, ml_triage: ml = {}, limits = {}, platform: plat = {} } = systemInfo || {};
  const known = new Set(TOOL_GROUPS.flatMap(([, g]) => Object.keys(g)));
  const other = Object.fromEntries(Object.keys(tools).filter((t) => !known.has(t)).map((t) => [t, ""]));

  const refresh = async () => {
    setBusy(true);
    await onRefresh();
    setBusy(false);
  };

  return (
    <div className="space-y-9">
      <PageHeader
        title="System"
        actions={
          !DEMO_MODE && (
            <Button icon={RefreshCw} onClick={refresh} disabled={busy}>
              {busy ? "Checking" : "Check again"}
            </Button>
          )
        }
      >
        {DEMO_MODE
          ? `The local FirmScope install that produced the saved scans, as recorded when they were exported. The online scanner uses the same engines and rules, with lower limits: ${HOSTED_MAX_UPLOAD_MB} MB per upload and one scan at a time.`
          : "What the scanner on this machine can use. Missing extraction tools mean some formats end as partial, inconclusive or failed."}
      </PageHeader>

      {!systemInfo ? (
        <Notice title={health ? "System details are not available" : "Checking the system"}>
          {health &&
            (DEMO_MODE
              ? "They are added when scans are exported into the demo."
              : "The API did not answer. Start it, then check again.")}
        </Notice>
      ) : (
        <>
          <div className="grid gap-x-10 gap-y-8 md:grid-cols-2 xl:grid-cols-3">
            <Section title="Detection data">
              <Facts
                className="border-t border-ink pt-2"
                items={[
                  ["CVE database", cve.valid ? `Version ${cve.version}` : "Not available"],
                  ["Coverage", `${plural(cve.cve_count ?? 0, "CVE")} for ${plural(cve.component_count ?? 0, "component")}`],
                  ["Updated", cve.last_updated && formatDate(cve.last_updated)],
                  ["Source", cve.source && humanize(cve.source)],
                  ["YARA", yara.available ? `${plural(yara.total_rules ?? 0, "rule")} in ${yara.valid_groups} of ${yara.total_groups} groups` : "Not available"],
                  ["ML triage", ml.operational ? `Active, model ${ml.active_version}` : "Inactive, no trained model is installed"],
                ]}
              />
            </Section>
            <Section title="Limits">
              <Facts
                className="border-t border-ink pt-2"
                items={[
                  ["Upload", `${formatNumber(limits.max_upload_mb)} MB`],
                  ["Extracted size", `${formatNumber(limits.max_extracted_mb)} MB`],
                  ["Extracted files", formatNumber(limits.max_extracted_files)],
                  ["Nested archives", `${formatNumber(limits.max_recursion_depth)} levels`],
                  ["Extraction time", `${formatNumber(limits.extraction_timeout_s)} s`],
                ]}
              />
            </Section>
            <Section title="Runtime">
              <Facts
                className="border-t border-ink pt-2"
                items={[
                  ["API", DEMO_MODE ? "Saved data, no live API" : health?.status === "ok" ? "Online" : "Offline"],
                  ["FirmScope", systemInfo.version],
                  ["System", `${plat.system || "unknown"} ${plat.release || ""} ${plat.machine || ""}`],
                  ["Python", plat.python_version],
                ]}
              />
            </Section>
          </div>
          <Section title="Tools">
            <div className="grid gap-x-10 gap-y-8 lg:grid-cols-2 xl:grid-cols-3">
              {TOOL_GROUPS.map(([title, group]) => (
                <ToolGroup key={title} title={title} tools={group} status={tools} />
              ))}
              <ToolGroup title="Other" tools={other} status={tools} />
            </div>
          </Section>
        </>
      )}
    </div>
  );
}
