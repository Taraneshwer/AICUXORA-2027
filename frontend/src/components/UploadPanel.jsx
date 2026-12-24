import React, { useRef, useState } from "react";
import { AlertCircle, CheckCircle2, FileArchive, Shield, UploadCloud } from "lucide-react";
import { formatBytes } from "../utils/releaseDecision.js";

const SUPPORTED_FORMATS = [
  ".bin",
  ".img",
  ".img.gz",
  ".squashfs",
  ".tar",
  ".tar.gz",
  ".zip",
  ".cpio",
  ".trx",
  ".chk",
  ".jffs2",
  ".ubifs",
];

const TARGET_DEVICES = [
  "Routers",
  "IP Cameras",
  "CCTV Systems",
  "DVR / NVR",
  "IoT Gateways",
  "Embedded Linux",
];

export default function UploadPanel({
  onUpload,
  isUploading,
  uploadProgress = 0,
  maxUploadMb = 200,
  lastUploaded = null,
}) {
  const inputRef = useRef(null);
  const [isDragging, setIsDragging] = useState(false);
  const [selectedFile, setSelectedFile] = useState(null);
  const [validationError, setValidationError] = useState("");

  const maxBytes = maxUploadMb * 1024 * 1024;

  const validateAndSelect = (files) => {
    setValidationError("");
    if (!files || files.length === 0) return;
    const file = files[0];
    if (file.size === 0) {
      setValidationError("Selected file is empty (0 bytes). Choose a valid firmware image.");
      setSelectedFile(null);
      return;
    }
    if (file.size > maxBytes) {
      setValidationError(
        `File '${file.name}' (${formatBytes(file.size)}) exceeds the ${maxUploadMb} MB upload limit. If uploading an unpacked disk image (e.g., IoTGoat x86 .img), upload the .img.gz archive instead.`
      );
      setSelectedFile(null);
      return;
    }
    setSelectedFile(file);
  };

  const handleStartUpload = () => {
    if (!selectedFile || isUploading) return;
    setValidationError("");
    onUpload(selectedFile);
  };

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
      <div className="flex flex-wrap items-start justify-between gap-4 mb-5">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Upload Firmware Image</h2>
          <p className="mt-1 text-sm text-slate-600">
            Static offline-first analysis — extracted firmware binaries are never executed on the host.
          </p>
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-indigo-200 bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700">
          <Shield className="h-3.5 w-3.5" />
          Max Upload: {maxUploadMb} MB
        </span>
      </div>

      <div
        onDragOver={(e) => {
          e.preventDefault();
          setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setIsDragging(false);
          validateAndSelect(e.dataTransfer.files);
        }}
        className={`rounded-xl border-2 border-dashed p-8 text-center transition ${
          isDragging
            ? "border-indigo-500 bg-indigo-50/70"
            : "border-slate-300 bg-slate-50/60 hover:border-indigo-400"
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          className="hidden"
          onChange={(e) => {
            validateAndSelect(e.target.files);
            e.target.value = "";
          }}
        />
        <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-indigo-100 text-indigo-600">
          <UploadCloud className="h-6 w-6" />
        </div>
        <p className="text-sm font-medium text-slate-900">
          Drag and drop a firmware image here, or browse from disk
        </p>
        <p className="mt-1 text-xs text-slate-500">
          Supported containers: {SUPPORTED_FORMATS.join(", ")}
        </p>
        <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
          <button
            type="button"
            disabled={isUploading}
            onClick={() => inputRef.current?.click()}
            className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 shadow-sm hover:bg-slate-50 disabled:opacity-50"
          >
            Select Firmware File
          </button>
          {selectedFile && (
            <button
              type="button"
              disabled={isUploading}
              onClick={handleStartUpload}
              className="rounded-lg bg-indigo-600 px-5 py-2 text-sm font-semibold text-white shadow-sm hover:bg-indigo-700 disabled:opacity-50"
            >
              {isUploading ? `Uploading (${uploadProgress}%)...` : "Start Security Scan"}
            </button>
          )}
        </div>
      </div>

      {selectedFile && (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm">
          <div className="flex items-center gap-3 min-w-0">
            <FileArchive className="h-5 w-5 shrink-0 text-indigo-600" />
            <div className="min-w-0">
              <div className="truncate font-medium text-slate-900" title={selectedFile.name}>
                {selectedFile.name}
              </div>
              <div className="text-xs text-slate-500">
                Size: {formatBytes(selectedFile.size)}
              </div>
            </div>
          </div>
          {isUploading && (
            <div className="w-full sm:w-56">
              <div className="flex justify-between text-xs font-medium text-slate-600 mb-1">
                <span>Uploading to API</span>
                <span>{uploadProgress}%</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200">
                <div
                  className="h-full bg-indigo-600 transition-all"
                  style={{ width: `${uploadProgress}%` }}
                />
              </div>
            </div>
          )}
        </div>
      )}

      {validationError && (
        <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-600" />
          <span>{validationError}</span>
        </div>
      )}

      {lastUploaded && !isUploading && !validationError && (
        <div className="mt-4 flex items-center gap-2.5 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-2.5 text-xs text-emerald-800">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
          <span>
            Queued <strong>{lastUploaded.filename}</strong> (Scan ID:{" "}
            <code className="font-mono">{lastUploaded.id}</code>) for static analysis.
          </span>
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-1.5 border-t border-slate-100 pt-3">
        <span className="text-[11px] font-medium text-slate-500 mr-1">Target categories:</span>
        {TARGET_DEVICES.map((dev) => (
          <span
            key={dev}
            className="rounded-md bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600"
          >
            {dev}
          </span>
        ))}
      </div>
    </div>
  );
}
