/**
 * Quick checks before an upload starts, so a wrong file is refused at once. The scan
 * service repeats them on the received bytes (engine/intake.py) and has the last word.
 */
export const EXTENSIONS = [
  ".bin", ".img", ".image", ".fw", ".rom", ".trx", ".chk", ".seama", ".squashfs", ".sqsh", ".sqfs", ".jffs2", ".ubi", ".ubifs",
  ".cramfs", ".cpio", ".tar", ".tgz", ".tbz2", ".txz", ".gz", ".bz2", ".xz", ".lzma", ".zst", ".zip", ".7z", ".dav", ".pak", ".upd",
];

const SIGNATURES = [
  ["a PDF document", "25504446"],
  ["a PNG picture", "89504e47"],
  ["a JPEG picture", "ffd8ff"],
  ["a GIF picture", "47494638"],
  ["an old Office document", "d0cf11e0a1b11ae1"],
];

const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

/** Returns { refused } with a sentence, or { locked } for a password-protected ZIP, or {}. */
export async function inspect(file) {
  const name = file.name.toLowerCase();
  const dot = name.lastIndexOf(".");
  if (dot > 0 && !EXTENSIONS.includes(name.slice(dot))) {
    return { refused: `${name.slice(dot)} files are not firmware images. Choose a file such as .bin, .img, .img.gz, .trx or .zip.` };
  }
  const head = new Uint8Array(await file.slice(0, 64).arrayBuffer());
  const start = hex(head);
  const kind = SIGNATURES.find(([, magic]) => start.startsWith(magic));
  if (kind) return { refused: `Despite its name, this is ${kind[0]}, not a firmware image.` };
  // Bit 0 of the flags in a ZIP entry header marks it as encrypted.
  return { locked: start.startsWith("504b0304") && (head[6] & 1) === 1 };
}
