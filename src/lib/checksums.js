// Pure helpers: recognising checksum strings, parsing SHA256SUMS-style
// files and comparing hashes. No chrome.* APIs here, so it is unit-testable.

export const ALGO_BY_HEX_LENGTH = {
  32: 'MD5',
  40: 'SHA-1',
  64: 'SHA-256',
  96: 'SHA-384',
  128: 'SHA-512',
};

const HEX_RE = /^[0-9a-f]+$/i;

/** Normalises user input like "sha256:ABCD..." or "ab cd ef" to lowercase hex. */
export function normalizeHash(input) {
  if (typeof input !== 'string') return null;
  let s = input.trim();
  s = s.replace(/^(md5|sha-?1|sha-?256|sha-?384|sha-?512)\s*[:=]\s*/i, '');
  s = s.replace(/[\s:-]/g, '').toLowerCase();
  if (!s || !HEX_RE.test(s)) return null;
  return s;
}

export function algorithmFor(hash) {
  const h = normalizeHash(hash);
  return h ? ALGO_BY_HEX_LENGTH[h.length] || null : null;
}

/** Constant-shape comparison of two hex strings (case/whitespace insensitive). */
export function hashesEqual(a, b) {
  const x = normalizeHash(a);
  const y = normalizeHash(b);
  if (!x || !y || x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

export function basename(pathOrUrl) {
  if (!pathOrUrl) return '';
  let s = String(pathOrUrl);
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = new URL(s).pathname;
  } catch {
    /* keep as is */
  }
  s = s.split(/[?#]/)[0];
  const parts = s.split(/[\\/]/);
  let name = parts[parts.length - 1] || '';
  try {
    name = decodeURIComponent(name);
  } catch {
    /* keep raw */
  }
  return name;
}

/**
 * Parses checksum listings. Supports:
 *   GNU coreutils:  "<hex>  filename" or "<hex> *filename"
 *   BSD style:      "SHA256 (filename) = <hex>"
 *   bare hash:      "<hex>" (single hash file such as foo.iso.sha256)
 * Returns [{ hash, algorithm, filename|null }].
 */
export function parseChecksumFile(text) {
  const out = [];
  if (typeof text !== 'string') return out;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    let m = line.match(/^(MD5|SHA-?1|SHA-?256|SHA-?384|SHA-?512)\s*\((.+)\)\s*=\s*([0-9a-f]+)$/i);
    if (m) {
      pushIfValid(out, m[3], m[2]);
      continue;
    }
    m = line.match(/^([0-9a-f]{32,128})(?:\s+\*?(.+))?$/i);
    if (m) pushIfValid(out, m[1], m[2] ? m[2].trim() : null);
  }
  return out;
}

function pushIfValid(out, hex, filename) {
  const hash = hex.toLowerCase();
  const algorithm = ALGO_BY_HEX_LENGTH[hash.length];
  if (algorithm) out.push({ hash, algorithm, filename: filename || null });
}

/**
 * Picks the entry for `filename` from parsed checksum entries.
 * A single entry without a filename is accepted as the answer.
 */
export function findHashForFile(entries, filename, { allowBare = true } = {}) {
  if (!entries || entries.length === 0) return null;
  const want = basename(filename).toLowerCase();
  const exact = entries.find((e) => e.filename && basename(e.filename).toLowerCase() === want);
  if (exact) return exact;
  if (allowBare && entries.length === 1 && !entries[0].filename) return entries[0];
  return null;
}

/**
 * Finds candidate hashes in free page text (e.g. a release page).
 * Prefers hashes that appear on the same line as the file name.
 */
export function findHashesInText(text, filename) {
  if (typeof text !== 'string') return [];
  const want = basename(filename).toLowerCase();
  const re = /(?<![0-9a-f])([0-9a-f]{128}|[0-9a-f]{96}|[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])/gi;
  const nearName = [];
  const all = [];
  for (const line of text.split(/\r?\n/)) {
    const lower = line.toLowerCase();
    let m;
    re.lastIndex = 0;
    while ((m = re.exec(line))) {
      const hash = m[1].toLowerCase();
      const entry = { hash, algorithm: ALGO_BY_HEX_LENGTH[hash.length], nearFilename: false };
      if (want && lower.includes(want)) {
        entry.nearFilename = true;
        nearName.push(entry);
      }
      all.push(entry);
    }
  }
  const seen = new Set();
  return [...nearName, ...all].filter((e) => !seen.has(e.hash) && seen.add(e.hash));
}

/** URLs worth trying for a sidecar checksum file next to `url`. */
export function sidecarUrls(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return [];
  }
  if (!/^https?:$/.test(u.protocol)) return [];
  u.hash = '';
  const base = u.origin + u.pathname;
  const dir = base.slice(0, base.lastIndexOf('/') + 1);
  return [
    base + '.sha256',
    base + '.sha256sum',
    base + '.sha512',
    dir + 'SHA256SUMS',
    dir + 'sha256sums.txt',
    dir + 'SHA256SUMS.txt',
    dir + 'checksums.txt',
  ];
}
