import React, { useRef, useState } from "react";
import { FileUp, LockKeyhole } from "lucide-react";
import Button from "./ui/Button.jsx";
import { Facts, Notice } from "./ui/layout.jsx";
import { CAN_SCAN, DEMO_MODE } from "../api/client.js";
import { EXTENSIONS, inspect } from "../utils/intake.js";
import { formatBytes } from "../utils/format.js";
import { MODULES } from "../utils/labels.js";

const COMMON = ".bin, .img, .img.gz, .trx, .chk, .squashfs, .ubi, .tar.gz, .zip";

export default function UploadPanel({ onUpload, isUploading, uploadProgress, maxUploadMb, user }) {
  const inputRef = useRef(null);
  const [isDragging, setIsDragging] = useState(false);
  const [file, setFile] = useState(null);
  const [problem, setProblem] = useState("");
  const [locked, setLocked] = useState(false);
  const [password, setPassword] = useState("");
  const latest = useRef(null);

  const choose = async (files) => {
    const next = files?.[0];
    if (!next) return;
    setFile(null);
    setProblem("");
    setLocked(false);
    setPassword("");
    latest.current = next;
    if (next.size === 0) {
      setProblem(`${next.name} is empty. Choose a firmware image that contains data.`);
    } else if (next.size > maxUploadMb * 1024 * 1024) {
      setProblem(
        `${next.name} is ${formatBytes(next.size)}, over the ${maxUploadMb} MB limit. If it is an unpacked disk image, upload the compressed .img.gz instead.`
      );
    } else {
      const found = await inspect(next).catch(() => ({ refused: "The file could not be read. Choose it again." }));
      if (latest.current !== next) return; // another file was chosen meanwhile
      if (found.refused) {
        setProblem(`${next.name}: ${found.refused}`);
      } else {
        setLocked(Boolean(found.locked));
        setFile(next);
      }
    }
  };

  const start = async (e) => {
    e.preventDefault();
    setProblem("");
    const err = await onUpload(file, locked ? password : "");
    if (!err) return;
    if (err.code === "password_required" || err.code === "wrong_password") {
      setLocked(true);
      setPassword("");
    } else if (err.code === "unsupported_format") {
      setFile(null);
    }
    setProblem(err.message);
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
      <div className="flex flex-col">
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
          className={`flex min-h-[16rem] flex-1 flex-col items-start justify-center gap-4 rounded border-2 border-dashed px-6 py-8 transition-colors sm:px-10 ${
            isDragging ? "border-petrol bg-petrol-soft" : "border-edge bg-sheet"
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            accept={EXTENSIONS.join(",")}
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
                    <div className="h-full origin-left bg-petrol transition-transform duration-300" style={{ transform: `scaleX(${uploadProgress / 100})` }} />
                  </div>
                  <p className="mt-1 text-sm tabular-nums text-ink-2">
                    {uploadProgress < 100 ? `Uploading, ${uploadProgress}%` : "Uploaded, waiting for the scanner"}
                  </p>
                </div>
              ) : (
                <form onSubmit={start} className="w-full max-w-md space-y-3">
                  {locked && (
                    <div>
                      <label htmlFor="archive-password" className="mb-1 flex items-center gap-1.5 font-medium">
                        <LockKeyhole className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
                        Password of this archive
                      </label>
                      <input
                        id="archive-password"
                        type="password"
                        autoComplete="off"
                        autoFocus
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        className="field w-full"
                      />
                      <p className="mt-1 text-sm text-ink-2">Used once to unpack the file. It is not saved.</p>
                    </div>
                  )}
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" variant="primary" disabled={locked && !password}>
                      Start scan
                    </Button>
                    <Button onClick={() => inputRef.current?.click()}>Choose another file</Button>
                  </div>
                </form>
              )}
            </>
          ) : (
            <>
              <p className="text-xl font-semibold">Drop a firmware image here</p>
              <Button variant="primary" icon={FileUp} onClick={() => inputRef.current?.click()}>
                Choose file
              </Button>
              <p className="text-sm text-ink-2">
                Up to {maxUploadMb} MB. <span className="font-mono text-xs">{COMMON}</span>
              </p>
            </>
          )}
        </div>
        {problem && (
          <div className="mt-3">
            <Notice role="alert" title={file ? "The scan did not start" : "This file cannot be scanned"}>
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
          className="mt-4"
          items={[
            ["Execution", "Files are read, never run"],
            ["Locked ZIP files", "Supported, with their password"],
            DEMO_MODE
              ? ["Your file", "Deleted from the server after the scan"]
              : ["Network", "Not needed, all data is local"],
            DEMO_MODE && ["Your results", user ? "Saved in your account, visible only to you" : "Kept only in this browser"],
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
