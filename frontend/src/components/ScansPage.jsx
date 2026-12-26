import React from "react";
import ScanResult from "./ScanResult.jsx";
import SampleFirmware from "./SampleFirmware.jsx";
import ScansTable from "./ScansTable.jsx";
import UploadPanel from "./UploadPanel.jsx";
import Button from "./ui/Button.jsx";
import { Loading, Notice, PageHeader, Section } from "./ui/layout.jsx";
import { href } from "../hooks/useHashRoute.js";

export default function ScansPage({ scanId, scan, scanError, scans, comparisons, upload, onCancel, onDelete }) {
  if (scanId) {
    if (scanError) {
      return (
        <Notice role="alert" title="This scan could not be opened" action={<Button href={href("history")}>All scans</Button>}>
          {scanError}
        </Notice>
      );
    }
    if (scan?.id !== scanId) return <Loading>Loading scan</Loading>;
    return <ScanResult key={scan.id} scan={scan} onCancel={onCancel} onDelete={onDelete} />;
  }

  return (
    <div className="space-y-9">
      <PageHeader title="Scan firmware" />
      <UploadPanel {...upload} />
      <SampleFirmware comparisons={comparisons} />
      <Section title="Recent scans">
        <ScansTable
          scans={scans.length > 8 ? scans.slice(0, 8) : scans}
          caption="Recent scans"
          onDelete={onDelete}
          empty="No scans yet."
        />
      </Section>
    </div>
  );
}
