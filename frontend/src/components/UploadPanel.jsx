import React, { useRef, useState } from "react";

export default function UploadPanel({ onUpload, isUploading }) {
  const inputRef = useRef(null);
  const [isDragging, setIsDragging] = useState(false);

  const handleFiles = (files) => {
    if (files && files.length > 0) {
      onUpload(files[0]);
    }
  };

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        setIsDragging(true);
      }}
      onDragLeave={() => setIsDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setIsDragging(false);
        handleFiles(e.dataTransfer.files);
      }}
      className={`rounded-xl border-2 border-dashed p-8 text-center transition ${
        isDragging
          ? "border-cyan-400 bg-cyan-950/30"
          : "border-slate-700 bg-slate-900/60 hover:border-slate-500"
      }`}
    >
      <input
        ref={inputRef}
        type="file"
        className="hidden"
        onChange={(e) => {
          handleFiles(e.target.files);
          e.target.value = "";
        }}
      />
      <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-cyan-500/15 text-cyan-400 text-xl font-bold">
        FW
      </div>
      <h2 className="text-lg font-semibold text-white">Upload Firmware Image</h2>
      <p className="mt-1 text-sm text-slate-400">
        Drag &amp; drop a <code>.bin</code>, <code>.img</code>, <code>.squashfs</code>, <code>.tar</code>, or{" "}
        <code>.zip</code> firmware archive — or browse from disk.
      </p>
      <button
        type="button"
        disabled={isUploading}
        onClick={() => inputRef.current?.click()}
        className="mt-4 rounded-lg bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
      >
        {isUploading ? "Uploading..." : "Select Firmware File"}
      </button>
    </div>
  );
}
