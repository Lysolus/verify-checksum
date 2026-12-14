// Site adapters: places that publish checksums in a known machine-readable
// form, so we do not depend on what the tab shows when the download ends.

import { ALGO_BY_HEX_LENGTH, normalizeHash } from './checksums.js';

/**
 * Recognises SourceForge download URLs:
 *   https://sourceforge.net/projects/P/files/DIR/FILE/download
 *   https://downloads.sourceforge.net/project/P/DIR/FILE?...
 *   https://MIRROR.dl.sourceforge.net/project/P/DIR/FILE?...
 * @returns {{project:string, dir:string, file:string}|null}
 */
export function sourceforgeInfo(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  const host = u.hostname.toLowerCase();
  if (host !== 'sourceforge.net' && !host.endsWith('.sourceforge.net')) return null;
  const parts = u.pathname.split('/').filter(Boolean).map((p) => {
    try {
      return decodeURIComponent(p);
    } catch {
      return p;
    }
  });
  let rest;
  if (parts[0] === 'projects' && parts[2] === 'files') {
    rest = parts.slice(3);
    if (rest[rest.length - 1] === 'download') rest = rest.slice(0, -1);
  } else if (parts[0] === 'project') {
    rest = parts.slice(2);
  } else {
    return null;
  }
  const project = parts[1];
  if (!project || rest.length === 0) return null;
  return { project, dir: rest.slice(0, -1).join('/'), file: rest[rest.length - 1] };
}

export function sourceforgeListingUrl({ project, dir }) {
  const enc = (s) => s.split('/').filter(Boolean).map(encodeURIComponent).join('/');
  const d = enc(dir);
  return `https://sourceforge.net/projects/${encodeURIComponent(project)}/files/${d ? d + '/' : ''}`;
}

/** URL of the signature SourceForge hosts next to the file (FILE.asc), if any. */
export function sourceforgeSignatureUrls({ project, dir, file }) {
  const enc = (s) => s.split('/').filter(Boolean).map(encodeURIComponent).join('/');
  const base = `https://downloads.sourceforge.net/project/${encodeURIComponent(project)}/${dir ? enc(dir) + '/' : ''}${encodeURIComponent(file)}`;
  return [base + '.asc', base + '.sig'];
}

/**
 * Pulls checksums for `file` out of a SourceForge files page. The page embeds
 * `net.sf.files = {...};` with sha256/sha1/md5 per file.
 * @returns {{hash:string, algorithm:string}[]} strongest first
 */
export function parseSourceforgeListing(html, file) {
  if (typeof html !== 'string') return [];
  const m = html.match(/net\.sf\.files\s*=\s*(\{.*?\});\s*(?:\n|<\/script>|$)/s);
  if (!m) return [];
  let files;
  try {
    files = JSON.parse(m[1]);
  } catch {
    return [];
  }
  const meta = files[file] || Object.values(files).find((f) => f && f.name === file);
  if (!meta) return [];
  const out = [];
  for (const key of ['sha256', 'sha1']) {
    const hash = normalizeHash(meta[key] || '');
    if (hash && ALGO_BY_HEX_LENGTH[hash.length]) out.push({ hash, algorithm: ALGO_BY_HEX_LENGTH[hash.length] });
  }
  return out;
}
