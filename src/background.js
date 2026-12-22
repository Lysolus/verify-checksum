// Background script (service worker in Chrome, event page in Firefox): watches
// finished downloads, hashes them and compares the result with an expected
// checksum (entered by the user, found in a sidecar file such as
// foo.iso.sha256 / SHA256SUMS, or found on the source page).
//
// Browser extensions cannot read files on disk by path, so the downloaded file
// is fetched again from its URL (from the HTTP cache when possible) and
// hashed as a stream. The re-fetched size is compared with the size on disk.

import { hashStream } from './lib/hasher.js';
import { verdict, verdictFromPage } from './lib/verify.js';
import {
  algorithmFor,
  basename,
  findHashForFile,
  findHashesInText,
  normalizeHash,
  parseChecksumFile,
  sidecarUrls,
} from './lib/checksums.js';
import { isCleartextSigned, stripCleartext, formatFingerprint } from './lib/pgp.js';
import {
  checkSumsSignature,
  findSignatureFor,
  keyFor,
  pgpRecord,
  signatureIssuers,
  trustKey,
  verifyDetached,
} from './pgpcheck.js';
import {
  parseSourceforgeListing,
  sourceforgeInfo,
  sourceforgeListingUrl,
  sourceforgeSignatureUrls,
} from './lib/sites.js';

const IS_FIREFOX = chrome.runtime.getURL('').startsWith('moz-extension:');
const HISTORY_LIMIT = 50;
const DEFAULT_SETTINGS = { autoVerify: true, useSidecars: true, scanPage: true, notify: true, showOverlay: true, checkPgp: true };

async function getSettings() {
  const { settings } = await chrome.storage.local.get('settings');
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}

// --- history -------------------------------------------------------------

let writeQueue = Promise.resolve();
function upsertEntry(entry) {
  writeQueue = writeQueue.then(async () => {
    const { history = [] } = await chrome.storage.local.get('history');
    const i = history.findIndex((h) => h.id === entry.id);
    if (i >= 0) history[i] = { ...history[i], ...entry };
    else history.unshift(entry);
    await chrome.storage.local.set({ history: history.slice(0, HISTORY_LIMIT) });
  });
  return writeQueue;
}

// --- keep the background script alive while hashing --------------------------

let busy = 0;
let keepAliveTimer = null;
function startWork() {
  if (busy++ === 0) keepAliveTimer = setInterval(() => chrome.runtime.getPlatformInfo(), 20_000);
}
function endWork() {
  if (--busy === 0) clearInterval(keepAliveTimer);
}

// --- finding the expected checksum ---------------------------------------

// The hash typed "for the next download" applies only to a download that
// started after it was set, so it cannot be taken by one already running.
async function takePendingExpected(item) {
  const { pendingExpected, pendingSetAt = 0 } = await chrome.storage.local.get(['pendingExpected', 'pendingSetAt']);
  if (!pendingExpected) return null;
  if (Date.parse(item.startTime) < pendingSetAt) return null;
  await chrome.storage.local.remove(['pendingExpected', 'pendingSetAt']);
  return { hash: pendingExpected, source: 'wpisana ręcznie' };
}

async function fetchText(url) {
  try {
    const res = await fetch(url, { credentials: 'include', redirect: 'follow' });
    if (!res.ok) return null;
    const len = Number(res.headers.get('content-length') || 0);
    if (len > 1024 * 1024) return null;
    const text = await res.text();
    return text.length > 1024 * 1024 ? null : text;
  } catch {
    return null;
  }
}

async function findInSidecars(url, names) {
  for (const candidate of sidecarUrls(url)) {
    const text = await fetchText(candidate);
    if (!text || /<html/i.test(text.slice(0, 500))) continue;
    const entries = parseChecksumFile(isCleartextSigned(text) ? stripCleartext(text) : text);
    // A bare hash (no file name) only counts in a per-file sidecar like app.iso.sha256,
    // never in a directory-wide list such as SHA256SUMS.
    const perFile = /\.(sha256|sha256sum|sha512)$/i.test(candidate);
    for (const name of names) {
      const hit = findHashForFile(entries, name, { allowBare: perFile });
      if (hit) return { hash: hit.hash, source: basename(candidate), sumsUrl: candidate, sumsText: text };
    }
  }
  return null;
}

async function findReferrerTab(referrer) {
  if (!referrer) return null;
  const tabs = await chrome.tabs.query({});
  const noHash = (u) => (u || '').split('#')[0];
  return tabs.find((t) => t.url === referrer) || tabs.find((t) => noHash(t.url) === noHash(referrer)) || null;
}

/**
 * Reads the page the download came from and returns every checksum-looking
 * string on it, marking the ones on the same line as the file's name.
 */
async function scanPage(tab, names) {
  if (!tab) return [];
  try {
    const [res] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => {
        const b = document.body;
        if (!b) return { visible: '', all: '' };
        // innerText keeps line structure; textContent also covers collapsed
        // <details> and other hidden text where sites often put checksums.
        return { visible: b.innerText.slice(0, 2_000_000), all: b.textContent.slice(0, 2_000_000) };
      },
    });
    const { visible = '', all = '' } = res?.result || {};
    return candidatesFromText(visible, all, names);
  } catch {
    return []; // e.g. chrome:// pages or the Web Store
  }
}

function candidatesFromText(visible, all, names, extra = []) {
  const byHash = new Map();
  const add = (c) => {
    const prev = byHash.get(c.hash);
    if (!prev || (c.nearFilename && !prev.nearFilename)) byHash.set(c.hash, c);
  };
  extra.forEach(add);
  for (const name of names) findHashesInText(visible, name).forEach(add);
  for (const c of findHashesInText(all, '')) if (!byHash.has(c.hash)) byHash.set(c.hash, c);
  const list = [...byHash.values()];
  list.sort((a, b) => Number(b.nearFilename) - Number(a.nearFilename));
  return list.slice(0, 200);
}

// The tab often moves on once the download starts (e.g. "your download will
// start shortly" pages), so the page is read as soon as the download is
// created, and read again from the network if the tab is gone by the end.
async function snapshotPage(item) {
  const settings = await getSettings();
  if (!settings.autoVerify || !settings.scanPage) return;
  const tab = await findReferrerTab(item.referrer);
  if (!tab) return;
  const url = item.finalUrl || item.url;
  const names = [...new Set([basename(item.filename), basename(url), basename(item.url)].filter(Boolean))];
  const candidates = await scanPage(tab, names);
  if (candidates.length) await chrome.storage.session.set({ [`snap-${item.id}`]: candidates });
}

const pendingSnapshots = new Map();

async function takeSnapshot(id) {
  await pendingSnapshots.get(id);
  pendingSnapshots.delete(id);
  const key = `snap-${id}`;
  const { [key]: snap = [] } = await chrome.storage.session.get(key);
  await chrome.storage.session.remove(key);
  return snap;
}

async function scanReferrerByFetch(referrer, names) {
  if (!referrer || !/^https?:/i.test(referrer)) return [];
  const html = await fetchText(referrer);
  if (!html) return [];
  const text = html.replace(/<(br|\/p|\/div|\/li|\/tr|\/h\d)[^>]*>/gi, '\n').replace(/<[^>]+>/g, ' ');
  return candidatesFromText(text, html, names);
}

async function findOnSourceforge(urls) {
  for (const u of urls) {
    const info = sourceforgeInfo(u);
    if (!info) continue;
    const html = await fetchText(sourceforgeListingUrl(info));
    const [best] = parseSourceforgeListing(html, info.file);
    if (best) return { hash: best.hash, source: 'SourceForge' };
  }
  return null;
}

async function activeWebTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab && /^https?:/i.test(tab.url || '') ? tab : null;
}

// --- on-page message ------------------------------------------------------

async function showOnPage(tab, entry) {
  if (!tab) return;
  const data = {
    status: entry.status,
    filename: entry.filename,
    algorithm: entry.algorithm || 'SHA-256',
    expected: entry.expected,
    expectedSource: entry.expectedSource,
    actual: entry.actual || entry.sha256,
    note: entry.note,
    headline: headline(entry),
    pgp: entry.pgp
      ? {
          ...entry.pgp,
          label: PGP_LABEL[entry.pgp.status],
          fingerprintText: formatFingerprint(entry.pgp.fingerprint),
          host: (entry.pgp.origin || '').replace(/^https?:\/\//, ''),
        }
      : null,
  };
  try {
    await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: renderOverlay, args: [data] });
  } catch {
    /* page does not allow scripts (chrome://, Web Store); the notification is enough */
  }
}

// Runs inside the web page. Must be self-contained.
function renderOverlay(d) {
  const ID = 'verify-checksum-overlay';
  document.getElementById(ID)?.remove();
  const host = document.createElement('div');
  host.id = ID;
  host.style.cssText = 'all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;';
  const root = host.attachShadow({ mode: 'closed' });
  const colors = { match: '#1a7f37', mismatch: '#cf222e', unverified: '#0969da' };
  const titles = {
    match: '✓ Suma kontrolna ZGODNA',
    mismatch: '✗ Suma kontrolna NIEZGODNA',
    unverified: 'Nie znaleziono sumy do porównania',
    unsupported: 'Nie można porównać sumy',
    error: 'Nie udało się sprawdzić pliku',
  };
  const tone = d.headline ? d.headline.tone : d.status;
  const color = colors[tone] || '#9a6700';
  const style = document.createElement('style');
  style.textContent = `
    .box{font:13px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1f2328;background:#fff;width:460px;max-width:calc(100vw - 32px);
      border:1px solid #d1d9e0;border-top:5px solid ${color};border-radius:10px;box-shadow:0 8px 28px rgba(0,0,0,.22);padding:12px 14px}
    .head{display:flex;justify-content:space-between;align-items:center;gap:8px}
    .title{font-weight:700;font-size:15px;color:${color}}
    .x{all:unset;cursor:pointer;font-size:18px;line-height:1;color:#59636e;padding:0 4px}
    .file{margin:2px 0 8px;color:#59636e;word-break:break-all}
    .lbl{font-weight:600;margin-top:6px}
    .h{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all;background:#f6f8fa;border-radius:6px;padding:4px 6px;cursor:copy}
    .note{margin-top:8px;color:#59636e}
    .pgp{margin-top:10px;padding:8px;border-radius:8px;border:1px solid #d1d9e0}
    .pgp.ok{border-color:#1a7f37}.pgp.bad{border-color:#cf222e;background:#ffebe9}.pgp.warn{border-color:#9a6700}
    .pgp-title{font-weight:700}.pgp.ok .pgp-title{color:#1a7f37}.pgp.bad .pgp-title{color:#cf222e}.pgp.warn .pgp-title{color:#9a6700}
    .pgp-line{margin-top:4px;color:#59636e;word-break:break-word}
    .btn{all:unset;margin-top:8px;display:inline-block;cursor:pointer;background:#0969da;color:#fff;font-weight:600;padding:5px 10px;border-radius:6px}
    .btn[disabled]{background:#59636e;cursor:default}
    @media (prefers-color-scheme:dark){.box{background:#151b23;color:#e6edf3;border-color:#3d444d}.h{background:#0d1117}.file,.note,.x,.pgp-line{color:#9198a1}.pgp.bad{background:#2d1214}}`;
  const box = document.createElement('div');
  box.className = 'box';
  const el = (cls, text, tag = 'div') => {
    const e = document.createElement(tag);
    e.className = cls;
    e.textContent = text;
    return e;
  };
  const head = el('head', '');
  head.append(el('title', d.headline ? d.headline.title : titles[d.status] || d.status));
  if (d.headline && d.status !== 'unverified') box.append(el('file', titles[d.status] || ''));
  const x = el('x', '×', 'button');
  x.title = 'Zamknij';
  x.addEventListener('click', () => host.remove());
  head.append(x);
  box.append(head, el('file', d.filename));
  const hashRow = (label, value) => {
    box.append(el('lbl', label));
    const h = el('h', value);
    h.title = 'Kliknij, aby skopiować';
    h.addEventListener('click', () => navigator.clipboard?.writeText(value));
    box.append(h);
  };
  if (d.expected) {
    const label = d.expectedSource === 'strona pobierania'
      ? `${d.algorithm} ze strony:`
      : `Oczekiwana ${d.algorithm} (${d.expectedSource}):`;
    hashRow(label, d.expected);
  }
  if (d.actual) hashRow(`${d.algorithm} pobranego pliku:`, d.actual);
  if (d.pgp) {
    const p = d.pgp;
    const ok = p.status === 'trusted';
    const bad = p.status === 'invalid' || p.status === 'key-changed';
    const sec = el(`pgp ${ok ? 'ok' : bad ? 'bad' : 'warn'}`, '');
    sec.append(el('pgp-title', `${ok ? '✓' : bad ? '✗' : '⚠'} PGP (${p.target}): ${p.label}`));
    if (p.userID) sec.append(el('pgp-line', p.userID));
    if (p.fingerprintText) sec.append(el('h', p.fingerprintText));
    if (p.status === 'no-key' && p.keyIds?.length) sec.append(el('pgp-line', `ID klucza: ${p.keyIds.join(', ')}`));
    if (p.status === 'untrusted' || p.status === 'key-changed') {
      sec.append(
        el(
          'pgp-line',
          p.status === 'key-changed'
            ? 'Ten plik podpisał inny klucz niż ten, który został zatwierdzony dla tej strony. To może oznaczać podmianę pliku.'
            : 'Porównaj odcisk klucza z tym podanym przez autora w innym, niezależnym miejscu, zanim go zatwierdzisz.',
        ),
      );
      const btn = el('btn', p.status === 'key-changed' ? `Mimo to ufam temu kluczowi na ${p.host}` : `Ufam temu kluczowi na ${p.host}`, 'button');
      btn.addEventListener('click', (ev) => {
        if (!ev.isTrusted) return; // ignore clicks faked by the page's own scripts
        chrome.runtime.sendMessage({ type: 'trustKey', fingerprint: p.fingerprint, origin: p.origin }).then((r) => {
          btn.textContent = r?.ok ? 'Klucz zatwierdzony ✓' : `Błąd: ${r?.error || 'nieznany'}`;
          btn.disabled = true;
        });
      });
      sec.append(btn);
    }
    box.append(sec);
  }
  if (d.note) box.append(el('note', d.note));
  root.append(style, box);
  document.documentElement.append(host);
  if (tone === 'match' && (!d.pgp || d.pgp.status === 'trusted')) setTimeout(() => host.remove(), 30_000);
}

// --- main flow -------------------------------------------------------------

async function verifyDownload(item, overrideExpected = null) {
  const settings = await getSettings();
  const url = item.finalUrl || item.url;
  const filename = basename(item.filename) || basename(url);
  // The browser may save "app (1).iso" or use a Content-Disposition name, so look
  // the expected hash up under the name on disk and under the URL's name.
  const names = [...new Set([filename, basename(url), basename(item.url)].filter(Boolean))];
  const entry = {
    id: item.id,
    filename,
    url,
    time: Date.now(),
    status: 'working',
    algorithm: null,
    expected: null,
    expectedSource: null,
    actual: null,
    sha256: null,
    note: null,
  };
  await upsertEntry(entry);
  setBadge('…', '#777');

  if (!/^https?:/i.test(url)) {
    return finish(entry, {
      status: 'error',
      note: 'Pliku z tego adresu (blob/data) nie da się pobrać ponownie. Sprawdź go ręcznie w oknie „Sprawdź plik z dysku”.',
    }, settings);
  }

  const sourceTab = (await findReferrerTab(item.referrer)) || null;

  startWork();
  try {
    let expected = overrideExpected ? { hash: overrideExpected, source: 'wpisana ręcznie' } : await takePendingExpected(item);
    const snapshot = await takeSnapshot(item.id);
    if (!expected && settings.scanPage) expected = await findOnSourceforge([item.url, url, item.referrer]);
    if (!expected && settings.useSidecars) expected = await findInSidecars(url, names);
    let pageCandidates = [];
    if (!expected && settings.scanPage) {
      pageCandidates = candidatesFromText('', '', names, [...snapshot, ...(await scanPage(sourceTab, names))]);
      if (pageCandidates.length === 0) pageCandidates = await scanReferrerByFetch(item.referrer, names);
    }
    if (expected) {
      entry.expected = normalizeHash(expected.hash);
      entry.expectedSource = expected.source;
      await upsertEntry(entry);
    }

    // PGP: a signature of the file itself (app.iso.asc/.sig) and/or of the
    // checksum list the expected hash came from (SHA256SUMS.gpg, clear-signed).
    const origin = pgpOrigin(item);
    let sumsPgp = null;
    let fileSig = null;
    let fileKey = null;
    if (settings.checkPgp) {
      if (expected?.sumsUrl) sumsPgp = await checkSumsSignature(expected.sumsUrl, expected.sumsText, origin);
      // SourceForge mirrors need fresh tokens, so ask for FILE.asc via downloads.sourceforge.net.
      const sf = sourceforgeInfo(item.url) || sourceforgeInfo(url);
      fileSig = await findSignatureFor(url, sf ? sourceforgeSignatureUrls(sf) : []);
      if (fileSig) fileKey = await keyFor(fileSig.signature);
    }

    const res = await fetch(url, { credentials: 'include', cache: 'force-cache', redirect: 'follow' });
    if (!res.ok || !res.body) throw new Error(`Serwer odpowiedział ${res.status} przy ponownym pobraniu`);
    let hashBody = res.body;
    let sigPromise = null;
    if (fileSig && fileKey) {
      const [a, b] = res.body.tee();
      hashBody = a;
      sigPromise = verifyDetached({ data: b, signature: fileSig.signature, keys: [fileKey.key] }).catch((e) => ({
        valid: false,
        fingerprint: null,
        error: String(e?.message || e),
      }));
    }
    const [{ bytes, hashes, skipped }, sigResult] = await Promise.all([
      hashStream(hashBody, {
        extraAlgorithms: entry.expected ? [algorithmFor(entry.expected)] : pageCandidates.map((c) => c.algorithm),
        expectedSize: item.fileSize || item.totalBytes || 0,
      }),
      sigPromise,
    ]);

    let filePgp = null;
    if (fileSig) {
      filePgp = await pgpRecord({
        result: sigResult,
        keyInfo: fileKey,
        origin,
        target: 'plik',
        sigUrl: fileSig.sigUrl,
        ids: signatureIssuers(fileSig.signature),
      });
    }

    const notes = [];
    if (sumsPgp && filePgp) notes.push(`Podpis ${sumsPgp.target}: ${PGP_LABEL[sumsPgp.status]}.`);
    if (sumsPgp && (sumsPgp.status === 'invalid' || sumsPgp.status === 'key-changed')) {
      notes.push(`Uwaga: nie można ufać sumie z ${sumsPgp.target}, bo jej podpis PGP nie przeszedł weryfikacji.`);
    }
    let v;
    if (entry.expected || pageCandidates.length === 0) {
      v = verdict(hashes, entry.expected);
    } else {
      v = verdictFromPage(hashes, pageCandidates);
      if (v.expected) {
        entry.expected = normalizeHash(v.expected);
        entry.expectedSource = 'strona pobierania';
      } else if (v.others > 0) {
        notes.push(`Na stronie jest ${v.others} sum(y), ale żadna nie pasuje do tego pliku ani nie stoi przy jego nazwie.`);
      }
    }
    if (skipped) notes.push(skipped);
    const diskSize = item.fileSize || item.totalBytes;
    if (diskSize > 0 && diskSize !== bytes) {
      notes.push(`Uwaga: ponownie pobrano ${bytes} B, a na dysku jest ${diskSize} B. Plik na dysku może różnić się od sprawdzonego; sprawdź go ręcznie.`);
    }
    return finish(entry, {
      status: v.status,
      algorithm: v.algorithm,
      actual: v.actual,
      sha256: hashes['SHA-256'],
      bytes,
      pgp: filePgp || sumsPgp || null,
      note: notes.join(' ') || null,
    }, settings, sourceTab);
  } catch (err) {
    return finish(entry, { status: 'error', note: String(err?.message || err) }, settings, sourceTab);
  } finally {
    endWork();
  }
}

const PGP_LABEL = {
  trusted: 'podpis PGP poprawny, klucz zaufany',
  untrusted: 'podpis PGP poprawny, ale klucz jeszcze niezatwierdzony',
  'key-changed': 'podpis złożony INNYM kluczem niż zwykle dla tej strony',
  invalid: 'podpis PGP NIEPOPRAWNY',
  'no-key': 'nie udało się pobrać klucza do sprawdzenia podpisu',
};

// Keys are pinned per site of the download link (before CDN redirects).
// On shared hosts the scope is the project, not the whole host, so trusting
// one project's key does not cover every other project there.
function pgpOrigin(item) {
  const sf = sourceforgeInfo(item.url) || sourceforgeInfo(item.finalUrl);
  if (sf) return `https://sourceforge.net/projects/${sf.project}`;
  try {
    const u = new URL(item.url);
    const gh = u.hostname === 'github.com' && u.pathname.match(/^\/([^/]+)\/([^/]+)\/releases\//);
    if (gh) return `https://github.com/${gh[1]}/${gh[2]}`;
    return u.origin;
  } catch {
    return '';
  }
}

const BADGE = {
  match: ['✓', '#1a7f37'],
  mismatch: ['✗', '#cf222e'],
  unverified: ['#', '#0969da'],
  unsupported: ['?', '#9a6700'],
  error: ['!', '#9a6700'],
};

function setBadge(text, color) {
  chrome.action.setBadgeText({ text });
  chrome.action.setBadgeBackgroundColor({ color });
}

async function finish(entry, patch, settings, tab = null) {
  Object.assign(entry, patch);
  await upsertEntry(entry);
  const h = headline(entry);
  const [text, color] = BADGE[h ? h.tone : entry.status] || ['', '#777'];
  setBadge(text, color);
  if (settings.notify) notify(entry);
  if (settings.showOverlay) await showOnPage(tab || (await activeWebTab()), entry);
  return entry;
}

// One headline for the whole result: a bad signature beats everything, and
// a good signature is the result when there was no checksum to compare.
function headline(entry) {
  const p = entry.pgp?.status;
  if (p === 'invalid') return { tone: 'mismatch', title: '✗ Podpis PGP NIEPOPRAWNY' };
  if (p === 'key-changed') return { tone: 'mismatch', title: '✗ Podpis PGP innym kluczem niż zwykle' };
  if (entry.status === 'unverified' && p === 'trusted') return { tone: 'match', title: '✓ Podpis PGP poprawny' };
  if (entry.status === 'unverified' && p === 'untrusted') {
    return { tone: 'unsupported', title: '⚠ Podpis PGP poprawny, klucz niezatwierdzony' };
  }
  return null;
}

function pgpAlarm(entry) {
  return !!entry.pgp && (entry.pgp.status === 'invalid' || entry.pgp.status === 'key-changed');
}

function notify(entry) {
  const titles = {
    match: 'Suma kontrolna zgodna ✓',
    mismatch: 'SUMA KONTROLNA NIEZGODNA ✗',
    unverified: 'Policzono SHA-256',
    unsupported: 'Nie można porównać sumy',
    error: 'Nie udało się sprawdzić pliku',
  };
  let message = entry.filename;
  if (entry.status === 'match' || entry.status === 'mismatch') {
    message += `\n${entry.expectedSource}: ${entry.expected}\nplik: ${entry.actual}`;
  }
  else if (entry.status === 'unverified' && !entry.pgp) message += `\n${entry.sha256}\nBrak oczekiwanej sumy — kliknij ikonę, aby porównać.`;
  else if (entry.note) message += `\n${entry.note}`;
  if (entry.pgp) message += `\nPGP: ${PGP_LABEL[entry.pgp.status]}`;
  const important = entry.status === 'mismatch' || pgpAlarm(entry);
  chrome.notifications.create(`dl-${entry.id}`, {
    type: 'basic',
    iconUrl: 'icons/icon128.png',
    title: headline(entry)?.title || titles[entry.status] || 'Suma kontrolna',
    message,
    priority: important ? 2 : 0,
    // Firefox rejects the whole notification when it sees this option.
    ...(IS_FIREFOX ? {} : { requireInteraction: important }),
  });
}

chrome.downloads.onCreated.addListener((item) => {
  pendingSnapshots.set(item.id, snapshotPage(item).catch(() => {}));
});

chrome.downloads.onChanged.addListener(async (delta) => {
  if (delta.state?.current !== 'complete') return;
  const settings = await getSettings();
  if (!settings.autoVerify) return;
  const [item] = await chrome.downloads.search({ id: delta.id });
  if (item) verifyDownload(item);
});

chrome.notifications.onClicked.addListener(() => {
  chrome.action.openPopup?.().catch(() => {});
});

// Messages from the popup.
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === 'reverify') {
    chrome.downloads.search({ id: msg.id }).then(([item]) => {
      if (!item) return sendResponse({ ok: false, error: 'Pobranie nie istnieje już w historii przeglądarki' });
      verifyDownload(item, msg.expected || null).then(() => sendResponse({ ok: true }));
    });
    return true;
  }
  if (msg?.type === 'compare') {
    // Compare a pasted SHA-256 with an already computed hash, without re-fetching.
    (async () => {
      const { history = [] } = await chrome.storage.local.get('history');
      const entry = history.find((h) => h.id === msg.id);
      if (!entry?.sha256) return sendResponse({ ok: false });
      const v = verdict({ 'SHA-256': entry.sha256 }, msg.expected);
      if (v.status === 'unsupported') return sendResponse({ ok: false, needsRefetch: true });
      await finish(entry, {
        expected: normalizeHash(msg.expected),
        expectedSource: 'wpisana ręcznie',
        status: v.status,
        algorithm: v.algorithm,
        actual: v.actual,
      }, await getSettings());
      sendResponse({ ok: true });
    })();
    return true;
  }
  if (msg?.type === 'trustKey') {
    (async () => {
      try {
        await trustKey(msg.fingerprint, msg.origin);
        // Refresh past results signed with that key on that site.
        const { history = [] } = await chrome.storage.local.get('history');
        for (const h of history) {
          if (h.pgp && h.pgp.fingerprint === msg.fingerprint.toUpperCase() && h.pgp.origin === msg.origin && h.pgp.status === 'untrusted') {
            await upsertEntry({ id: h.id, pgp: { ...h.pgp, status: 'trusted' } });
          }
        }
        sendResponse({ ok: true });
      } catch (e) {
        sendResponse({ ok: false, error: String(e?.message || e) });
      }
    })();
    return true;
  }
  if (msg?.type === 'clearBadge') {
    chrome.action.setBadgeText({ text: '' });
  }
  return false;
});
