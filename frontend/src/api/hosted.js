/**
 * Live scanning for the hosted site. The firmware goes to a stateless scan service
 * (api/hosted.py) over one WebSocket, and the service deletes it after the scan. Results
 * of visitors are kept only in this browser (IndexedDB). Results of signed-in users are kept
 * in their account on the server and never in the browser, which others may share.
 */
import { SIGNED_OUT, WRITE_HEADERS, ticket } from "./auth.js";

const SCANNER_URL = import.meta.env.VITE_SCANNER_URL || "";
export const CAN_SCAN = Boolean(SCANNER_URL);
export const MAX_UPLOAD_MB = 64;

const CHUNK = 256 * 1024;
const MAX_BUFFERED = 1024 * 1024;
const LOST = "The connection to the online scanner was lost. Check your connection and try again.";
const DETAIL_ONLY = [
  "firmware_metadata", "components", "sbom", "binary_analysis", "ml_triage", "findings", "module_executions",
];

const running = new Map(); // scan id -> { scan, socket }: not stored until the scan ends
const urls = new Map(); // record id -> object URLs of its report files
let records = null; // stored records by id, loaded once
let account = false; // signed in: results belong to the account
let library = new Map(); // id -> { kind, summary, detail? } of the account

/* ---- Storage in the account ---- */

/** Switching user forgets everything that was held for the previous one. */
export function setAccount(user) {
  if (!user && !account) return; // still a visitor: keep a scan that is already running
  account = Boolean(user);
  library = new Map();
  listing = null;
  records = null;
  for (const files of urls.values()) Object.values(files).forEach((u) => URL.revokeObjectURL(u));
  urls.clear();
  for (const { socket } of running.values()) socket.close();
  running.clear();
}

async function fromAccount(path = "", options) {
  const res = await fetch(`/api/library${path}`, options);
  if (res.status === 401) window.dispatchEvent(new Event(SIGNED_OUT));
  if (res.status === 404) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Your account could not be reached. Try again.");
  return data;
}

/** One page asks for the list several times at once; within two seconds they share one request. */
let listing = null; // { at, done }; null after every change

function loadLibrary() {
  if (!listing || Date.now() - listing.at > 2000) {
    const mine = { at: Date.now() };
    listing = mine;
    mine.done = fetchLibrary(mine).catch((err) => {
      if (listing === mine) listing = null;
      throw err;
    });
  }
  return listing.done;
}

async function fetchLibrary(mine) {
  const data = (await fromAccount()) || {};
  if (listing !== mine) return listing ? listing.done : undefined; // changed or signed out meanwhile
  const next = new Map();
  for (const [kind, items] of [["scan", data.scans || []], ["comparison", data.comparisons || []]]) {
    for (const summary of items) next.set(summary.id, { ...library.get(summary.id), kind, summary });
  }
  library = next;
}

const inLibrary = (kind) => [...library.values()].filter((r) => r.kind === kind).map((r) => ({ ...r.summary, mine: true }));

/* ---- Storage in this browser ---- */

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open("firmscope", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("records", { keyPath: "id" });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function store(mode, run) {
  const db = await openDb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("records", mode);
      const req = run(tx.objectStore("records"));
      tx.oncomplete = () => resolve(req.result);
      tx.onerror = tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

async function all() {
  if (!records) {
    // Private windows may block storage: results then last until the page is closed.
    const saved = CAN_SCAN && !account ? await store("readonly", (s) => s.getAll()).catch(() => []) : [];
    records ??= new Map(saved.map((r) => [r.id, r]));
  }
  return records;
}

async function save(record) {
  (await all()).set(record.id, record);
  if (!account) await store("readwrite", (s) => s.put(record)).catch(() => {});
}

async function drop(id) {
  (await all()).delete(id);
  Object.values(urls.get(id) || {}).forEach((u) => URL.revokeObjectURL(u));
  urls.delete(id);
  if (!account) await store("readwrite", (s) => s.delete(id)).catch(() => {});
}

const newestFirst = (a, b) => b.created_at.localeCompare(a.created_at);

function summarize(scan) {
  const summary = { ...scan, component_count: scan.components?.length || 0, mine: true };
  DETAIL_ONLY.forEach((key) => delete summary[key]);
  return summary;
}

export async function scans() {
  if (account) await loadLibrary();
  const saved = [...(await all()).values()].filter((r) => r.kind === "scan").map((r) => summarize(r.detail));
  return [...[...running.values()].map((r) => summarize(r.scan)), ...saved, ...inLibrary("scan")].sort(newestFirst);
}

export async function comparisons() {
  if (account) await loadLibrary();
  return [...(await all()).values()]
    .filter((r) => r.kind === "comparison")
    .map((r) => ({ ...r.summary, mine: true }))
    .concat(inLibrary("comparison"))
    .sort(newestFirst);
}

/** A scan or comparison of this user, or null. */
export async function detail(id) {
  let item = running.get(id)?.scan || (await all()).get(id)?.detail;
  if (!item && account) {
    if (!library.has(id)) await loadLibrary();
    const entry = library.get(id);
    if (entry) {
      entry.detail ??= (await fromAccount(`/${encodeURIComponent(id)}`))?.detail;
      item = entry.detail;
    }
  }
  return item ? { ...item, mine: true } : null;
}

/** Link to a stored report file: null if the item has no such file, undefined if it is not this user's. */
export function fileUrl(id, name) {
  if (library.has(id)) {
    const base = `/api/library/${encodeURIComponent(id)}`;
    return name === "sbom" ? `${base}/sbom` : `${base}/report?format=${name}`;
  }
  const record = records?.get(id);
  if (!record) return undefined;
  if (!urls.has(id)) {
    urls.set(id, Object.fromEntries(Object.entries(record.files).map(([k, blob]) => [k, URL.createObjectURL(blob)])));
  }
  return urls.get(id)[name] || null;
}

const jsonFile = (data) => new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
const htmlFile = (text) => new Blob([text], { type: "text/html;charset=utf-8" });

export async function remove(id) {
  if (library.has(id)) {
    await fromAccount(`/${encodeURIComponent(id)}`, { method: "DELETE", headers: WRITE_HEADERS });
    library.delete(id);
    listing = null;
    return { deleted: true };
  }
  for (const r of [...(await all()).values()]) {
    if (r.kind === "comparison" && [r.detail.original_scan_id, r.detail.updated_scan_id].includes(id)) await drop(r.id);
  }
  await drop(id);
  return { deleted: true };
}

/* ---- Scan service ---- */

/** Send one request and its body; resolves with the unpacked result. */
function request(header, body, { onOpen, onReceived, onScan } = {}) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(SCANNER_URL);
    socket.binaryType = "arraybuffer";
    const parts = [];
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
      socket.close();
    };

    const sendBody = async () => {
      for (let i = 0; i < body.size && !settled; i += CHUNK) {
        const chunk = await body.slice(i, i + CHUNK).arrayBuffer();
        while (socket.bufferedAmount > MAX_BUFFERED && !settled) await new Promise((r) => setTimeout(r, 20));
        if (!settled) socket.send(chunk);
      }
    };

    socket.onopen = () => {
      onOpen?.(socket);
      socket.send(JSON.stringify({ ...header, size: body.size }));
    };
    socket.onmessage = async ({ data }) => {
      if (typeof data !== "string") {
        parts.push(data);
        return;
      }
      const msg = JSON.parse(data);
      if (msg.type === "ready") {
        sendBody().catch(() => finish(reject, new Error("The file could not be read. Choose it again.")));
      } else if (msg.type === "received") {
        onReceived?.(msg.bytes);
      } else if (msg.type === "scan") {
        onScan?.(msg.scan);
      } else if (msg.type === "error") {
        if (msg.code === "login_required") window.dispatchEvent(new Event(SIGNED_OUT));
        finish(reject, Object.assign(new Error(msg.detail), { code: msg.code }));
      } else if (msg.type === "done") {
        socket.onclose = null; // the server closes now, possibly before the result is unpacked
        try {
          const stream = new Blob(parts).stream().pipeThrough(new DecompressionStream("gzip"));
          finish(resolve, { ...(await new Response(stream).json()), saved: msg.saved === true });
        } catch {
          finish(reject, new Error("The result from the online scanner could not be read."));
        }
      }
    };
    socket.onclose = () => finish(reject, new Error(LOST));
  });
}

/** Header field that makes the service keep the result in the account. */
const proof = async () => (account ? { ticket: await ticket() } : {});

const warnBeforeLeaving = (event) => event.preventDefault();

/** Resolves once the scan has started; the scan then continues in the background. */
export async function upload(file, onProgress, password = "") {
  const signed = await proof();
  return new Promise((resolve, reject) => {
    let id = null;
    let socket = null;
    window.addEventListener("beforeunload", warnBeforeLeaving);

    request({ op: "scan", filename: file.name, ...signed, ...(password && { password }) }, file, {
      onOpen: (s) => {
        socket = s;
      },
      onReceived: (bytes) => onProgress?.(Math.round((bytes / file.size) * 100)),
      onScan: (scan) => {
        if (id && !running.has(id)) return; // cancelled
        id = scan.id;
        running.set(id, { scan, socket });
        resolve(scan);
      },
    })
      .then(async ({ scan, sbom, report_html, saved }) => {
        if (id && !running.has(id)) return;
        const files = { html: htmlFile(report_html), json: jsonFile(scan) };
        if (sbom) files.sbom = jsonFile(sbom);
        if (!saved) await save({ id: scan.id, kind: "scan", detail: scan, files });
        running.delete(scan.id);
        listing = null;
        resolve(scan);
      })
      .catch(async (err) => {
        reject(err); // has no effect once the scan has started
        if (id && running.has(id)) await stop(id, "failed", err.message);
      })
      .finally(() => {
        if (running.size === 0) window.removeEventListener("beforeunload", warnBeforeLeaving);
      });
  });
}

/** Keep a scan that ended without a result, so that it does not look like a clean one. */
async function stop(id, status, message) {
  const { scan, socket } = running.get(id);
  running.delete(id);
  socket.close(status === "cancelled" ? 4000 : 1000); // 4000: stop the scan and keep nothing
  const stopped = { ...scan, status, error_message: message, completed_at: new Date().toISOString() };
  await save({ id, kind: "scan", detail: stopped, files: { json: jsonFile(stopped) } });
}

export async function cancel(id) {
  if (!running.has(id)) return { cancelled: false };
  await stop(id, "cancelled", "Scan cancelled by user.");
  return { cancelled: true };
}

export async function compare(original, updated) {
  const pair = new Blob([JSON.stringify({ original, updated })]).stream().pipeThrough(new CompressionStream("gzip"));
  const { comparison, summary, report_html, saved } = await request({ op: "compare", ...(await proof()) }, await new Response(pair).blob());
  if (saved) {
    listing = null;
    library.set(comparison.id, { kind: "comparison", summary, detail: comparison });
    return { ...comparison, mine: true };
  }
  await save({
    id: comparison.id,
    kind: "comparison",
    detail: comparison,
    summary,
    files: { html: htmlFile(report_html), json: jsonFile(comparison) },
  });
  return { ...comparison, mine: true };
}
