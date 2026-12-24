import React, { useRef, useState } from "react";
import { FileUp } from "lucide-react";
import Button from "./ui/Button.jsx";
import { Facts, Notice } from "./ui/layout.jsx";
import { CAN_SCAN, DEMO_MODE } from "../api/client.js";
import { formatBytes } from "../utils/format.js";
import { MODULES } from "../utils/labels.js";

const FORMATS = ".bin, .img, .img.gz, .squashfs, .tar, .tar.gz, .zip, .cpio, .trx, .chk, .jffs2, .ubifs";

export default function UploadPanel({ onUpload, isUploading, uploadProgress, maxUploadMb }) {
  const inputRef = useRef(null);
  const [isDragging, setIsDragging] = useState(false);
  const [file, setFile] = useState(null);
  const [problem, setProblem] = useState("");

  const choose = (files) => {
    const next = files?.[0];
    if (!next) return;
    setFile(null);
    setProblem("");
    if (next.size === 0) {
      setProblem(`${next.name} is empty. Choose a firmware image that contains data.`);
    } else if (next.size > maxUploadMb * 1024 * 1024) {
      setProblem(
        `${next.name} is ${formatBytes(next.size)}, over the ${maxUploadMb} MB limit. If it is an unpacked disk image, upload the compressed .img.gz instead.`
      );
    } else {
      setFile(next);
    }
  };

  if (!CAN_SCAN) {
    return (
      <Notice title="Uploading is turned off in this demo">
        The scanner needs Linux extraction tools and cannot run on this site. Run FirmScope locally to scan your own
        firmware; the scans below are saved results you can open.
      </Notice>
    );
  }

  return (
    <div className="grid gap-x-10 gap-y-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <div>
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={(e) => {
            e.preventDefault();
            setIsDragging(false);
            if (!isUploading) choose(e.dataTransfer.files);
          }}
          className={`flex min-h-[13rem] flex-col items-start justify-center gap-3 rounded border border-dashed px-6 py-6 ${
            isDragging ? "border-petrol bg-petrol-soft" : "border-edge bg-sheet"
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            className="sr-only"
            tabIndex={-1}
            aria-label="Firmware image file"
            onChange={(e) => {
              choose(e.target.files);
              e.target.value = "";
            }}
          />
          {file ? (
            <>
              <div>
                <p className="wrap-any text-lg font-semibold">{file.name}</p>
                <p className="text-ink-2">{formatBytes(file.size)}</p>
              </div>
              {isUploading ? (
                <div className="w-full max-w-sm">
                  <div
                    role="progressbar"
                    aria-label="Upload"
                    aria-valuenow={uploadProgress}
                    aria-valuemin={0}
                    aria-valuemax={100}
                    className="h-2 border border-edge bg-well"
                  >
                    <div className="h-full bg-petrol" style={{ width: `${uploadProgress}%` }} />
                  </div>
                  <p className="mt-1 text-sm tabular-nums text-ink-2">
                    {uploadProgress < 100 ? `Uploading, ${uploadProgress}%` : "Uploaded, waiting for the scanner"}
                  </p>
                </div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  <Button variant="primary" onClick={() => onUpload(file)}>
                    Start scan
                  </Button>
                  <Button onClick={() => inputRef.current?.click()}>Choose another file</Button>
                </div>
              )}
            </>
          ) : (
            <>
              <p className="text-lg font-semibold">Drop a firmware image here</p>
              <Button variant="primary" icon={FileUp} onClick={() => inputRef.current?.click()}>
                Choose file
              </Button>
              <p className="text-sm text-ink-2">
                Up to {maxUploadMb} MB. <span className="font-mono text-xs">{FORMATS}</span>
              </p>
            </>
          )}
        </div>
        {problem && (
          <div className="mt-3">
            <Notice role="alert" title="This file cannot be scanned">
              {problem}
            </Notice>
          </div>
        )}
      </div>
      <div>
        <h2 className="text-lg">What the scan does</h2>
        <ol className="mt-1 list-decimal space-y-0.5 pl-5 text-sm marker:text-ink-3">
          {Object.entries(MODULES).map(([key, m]) => (
            <li key={key}>
              {m.stage}
              {key === "ml_triage" && <span className="text-ink-2"> (inactive, no trained model)</span>}
            </li>
          ))}
        </ol>
        <Facts
          className="mt-3 border-t border-rule pt-3"
          items={[
            ["Execution", "Files are read, never run"],
            DEMO_MODE
              ? ["Your file", "Deleted from the server after the scan"]
              : ["Network", "Not needed, all data is local"],
            DEMO_MODE && ["Your results", "Kept only in this browser"],
          ].filter(Boolean)}
        />
        {DEMO_MODE && (
          <p className="mt-3 text-sm text-ink-2">
            Keep this page open until the scan ends. Do not upload confidential firmware here; scan it with a local
            FirmScope install instead.
          </p>
        )}
      </div>
    </div>
  );
}
