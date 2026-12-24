import React, { useState } from "react";
import { Check, Minus, RefreshCw } from "lucide-react";
import Button from "./ui/Button.jsx";
import { Facts, Notice, PageHeader, Section } from "./ui/layout.jsx";
import { formatBytes, formatDate, formatNumber, humanize, plural } from "../utils/format.js";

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

function formatMem(res) {
  if (res?.memory_used_bytes == null || res?.memory_total_bytes == null) return "Unavailable";
  const pct = res.memory_used_percent != null ? ` (${res.memory_used_percent}%)` : "";
  return `${formatBytes(res.memory_used_bytes)} / ${formatBytes(res.memory_total_bytes)}${pct}`;
}

function formatDisk(res) {
  if (res?.disk_used_bytes == null || res?.disk_total_bytes == null) return "Unavailable";
  const pct = res.disk_used_percent != null ? ` (${res.disk_used_percent}%)` : "";
  const free = res.disk_free_bytes != null ? `, ${formatBytes(res.disk_free_bytes)} free` : "";
  return `${formatBytes(res.disk_used_bytes)} / ${formatBytes(res.disk_total_bytes)}${pct}${free}`;
}

function formatCpu(res) {
  if (res?.cpu_count == null) return "Unavailable";
  const load = res.cpu_load_1m != null ? `, load 1m: ${res.cpu_load_1m}` : ", load: Unavailable";
  return `${plural(res.cpu_count, "CPU core")}${load}`;
}

export default function SystemHealthPage({ health, lastHealthCheck, systemInfo, onRefresh }) {
  const [busy, setBusy] = useState(false);
  const tools = systemInfo?.tools || health?.tools || {};
  const {
    cve_database: cve = {},
    yara = {},
    ml_triage: ml = {},
    limits = {},
    platform: plat = {},
    resources = {},
    database: db = health?.database || {},
    workers = health?.workers || {},
  } = systemInfo || {};
  const known = new Set(TOOL_GROUPS.flatMap(([, g]) => Object.keys(g)));
  const other = Object.fromEntries(Object.keys(tools).filter((t) => !known.has(t)).map((t) => [t, ""]));

  const refresh = async () => {
    setBusy(true);
    await onRefresh();
    setBusy(false);
  };

  const checkedAt = lastHealthCheck || health?.checked_at || systemInfo?.checked_at;

  return (
    <div className="space-y-9">
      <PageHeader
        title="System"
        actions={
          <Button icon={RefreshCw} onClick={refresh} disabled={busy}>
            {busy ? "Checking" : "Check again"}
          </Button>
        }
      >
        Live backend health, database connectivity, resource utilization, and installed firmware extraction tools.
        Metrics that cannot be collected on the host OS are shown as Unavailable.
      </PageHeader>

      {!systemInfo ? (
        <Notice title={health ? "System metrics are currently unavailable." : "Checking the system"}>
          {health && "The backend API did not return system details. Verify the backend is running and try again."}
        </Notice>
      ) : (
        <>
          <div className="grid gap-x-10 gap-y-8 md:grid-cols-2 xl:grid-cols-4">
            <Section title="Runtime & health">
              <Facts
                className="border-t border-ink pt-2"
                items={[
                  ["Backend API", health?.status === "ok" ? "Online" : health?.status === "degraded" ? "Degraded" : "Offline"],
                  ["Database", db.connected === true ? `Connected (${db.engine || "sqlite"})` : db.connected === false ? "Disconnected" : "Unavailable"],
                  ["Workers", workers.max_workers != null ? `${workers.active_scans ?? 0} active / ${workers.max_workers} max` : "Unavailable"],
                  ["Last health check", checkedAt ? formatDate(checkedAt) : "Unavailable"],
                  ["FirmScope", systemInfo.version || "Unavailable"],
                  ["System", plat.system ? `${plat.system} ${plat.release || ""} ${plat.machine || ""}`.trim() : "Unavailable"],
                  ["Python", plat.python_version || "Unavailable"],
                ]}
              />
            </Section>
            <Section title="Host resources">
              <Facts
                className="border-t border-ink pt-2"
                items={[
                  ["CPU", formatCpu(resources)],
                  ["Memory", formatMem(resources)],
                  ["Workspace disk", formatDisk(resources)],
                ]}
              />
            </Section>
            <Section title="Detection data">
              <Facts
                className="border-t border-ink pt-2"
                items={[
                  ["CVE database", cve.valid ? `Version ${cve.version}` : "Not available"],
                  ["Coverage", `${plural(cve.cve_count ?? 0, "CVE")} for ${plural(cve.component_count ?? 0, "component")}`],
                  ["Updated", cve.last_updated ? formatDate(cve.last_updated) : "Unavailable"],
                  ["Source", cve.source ? humanize(cve.source) : "Unavailable"],
                  ["YARA", yara.available ? `${plural(yara.total_rules ?? 0, "rule")} in ${yara.valid_groups} of ${yara.total_groups} groups` : "Not available"],
                  ["ML triage", ml.operational ? `Active, model ${ml.active_version}` : "Inactive, no trained model is installed"],
                ]}
              />
            </Section>
            <Section title="Limits">
              <Facts
                className="border-t border-ink pt-2"
                items={[
                  ["Upload", limits.max_upload_mb != null ? `${formatNumber(limits.max_upload_mb)} MB` : "Unavailable"],
                  ["Extracted size", limits.max_extracted_mb != null ? `${formatNumber(limits.max_extracted_mb)} MB` : "Unavailable"],
                  ["Extracted files", limits.max_extracted_files != null ? formatNumber(limits.max_extracted_files) : "Unavailable"],
                  ["Nested archives", limits.max_recursion_depth != null ? `${formatNumber(limits.max_recursion_depth)} levels` : "Unavailable"],
                  ["Extraction time", limits.extraction_timeout_s != null ? `${formatNumber(limits.extraction_timeout_s)} s` : "Unavailable"],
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
