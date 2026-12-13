// Service worker: watches finished downloads, hashes them and compares the
// result with an expected checksum (entered by the user, found in a sidecar
// file such as foo.iso.sha256 / SHA256SUMS, or found on the source page).
//
// Chrome extensions cannot read files on disk by path, so the downloaded file
// is fetched again from its URL (from the HTTP cache when possible) and
// hashed as a stream. The re-fetched size is compared with the size on disk.

import { hashStream } from './lib/hasher.js';
import { verdict } from './lib/verify.js';
import {
  algorithmFor,
  basename,
  findHashForFile,
  findHashesInText,
  normalizeHash,
  parseChecksumFile,
  sidecarUrls,
} from './lib/checksums.js';

const HISTORY_LIMIT = 50;
const DEFAULT_SETTINGS = { autoVerify: true, useSidecars: true, scanPage: true, notify: true };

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

// --- keep the service worker alive while hashing --------------------------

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
    const entries = parseChecksumFile(text);
    // A bare hash (no file name) only counts in a per-file sidecar like app.iso.sha256,
    // never in a directory-wide list such as SHA256SUMS.
    const perFile = /\.(sha256|sha256sum|sha512)$/i.test(candidate);
    for (const name of names) {
      const hit = findHashForFile(entries, name, { allowBare: perFile });
      if (hit) return { hash: hit.hash, source: basename(candidate) };
    }
  }
  return null;
}

async function findOnReferrerPage(referrer, names) {
  if (!referrer) return null;
  const tabs = await chrome.tabs.query({});
  const tab = tabs.find((t) => t.url === referrer) || tabs.find((t) => t.url && t.url.split('#')[0] === referrer.split('#')[0]);
  if (!tab) return null;
  try {
    const [res] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => (document.body ? document.body.innerText.slice(0, 2_000_000) : ''),
    });
    for (const name of names) {
      const hit = findHashesInText(res?.result || '', name).find((c) => c.nearFilename);
      if (hit) return { hash: hit.hash, source: 'strona pobierania' };
    }
    return null;
  } catch {
    return null; // e.g. chrome:// pages or the Web Store
  }
}

// --- main flow -------------------------------------------------------------

async function verifyDownload(item, overrideExpected = null) {
  const settings = await getSettings();
  const url = item.finalUrl || item.url;
  const filename = basename(item.filename) || basename(url);
  // Chrome may save "app (1).iso" or use a Content-Disposition name, so look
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

  startWork();
  try {
    let expected = overrideExpected ? { hash: overrideExpected, source: 'wpisana ręcznie' } : await takePendingExpected(item);
    if (!expected && settings.useSidecars) expected = await findInSidecars(url, names);
    if (!expected && settings.scanPage) expected = await findOnReferrerPage(item.referrer, names);
    if (expected) {
      entry.expected = normalizeHash(expected.hash);
      entry.expectedSource = expected.source;
      await upsertEntry(entry);
    }

    const res = await fetch(url, { credentials: 'include', cache: 'force-cache', redirect: 'follow' });
    if (!res.ok || !res.body) throw new Error(`Serwer odpowiedział ${res.status} przy ponownym pobraniu`);
    const { bytes, hashes, skipped } = await hashStream(res.body, {
      extraAlgorithm: entry.expected ? algorithmFor(entry.expected) : null,
      expectedSize: item.fileSize || item.totalBytes || 0,
    });

    const v = verdict(hashes, entry.expected);
    const notes = [];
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
      note: notes.join(' ') || null,
    }, settings);
  } catch (err) {
    return finish(entry, { status: 'error', note: String(err?.message || err) }, settings);
  } finally {
    endWork();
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

async function finish(entry, patch, settings) {
  Object.assign(entry, patch);
  await upsertEntry(entry);
  const [text, color] = BADGE[entry.status] || ['', '#777'];
  setBadge(text, color);
  if (settings.notify) notify(entry);
  return entry;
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
  if (entry.status === 'match') message += `\n${entry.algorithm} z: ${entry.expectedSource}`;
  else if (entry.status === 'mismatch') message += `\nOczekiwano (${entry.expectedSource}): ${entry.expected.slice(0, 16)}…\nJest: ${entry.actual.slice(0, 16)}…`;
  else if (entry.status === 'unverified') message += `\n${entry.sha256}\nBrak oczekiwanej sumy — kliknij ikonę, aby porównać.`;
  else if (entry.note) message += `\n${entry.note}`;
  chrome.notifications.create(`dl-${entry.id}`, {
    type: 'basic',
    iconUrl: 'icons/icon128.png',
    title: titles[entry.status] || 'Suma kontrolna',
    message,
    priority: entry.status === 'mismatch' ? 2 : 0,
    requireInteraction: entry.status === 'mismatch',
  });
}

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
      if (!item) return sendResponse({ ok: false, error: 'Pobranie nie istnieje już w historii Chrome' });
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
  if (msg?.type === 'clearBadge') {
    chrome.action.setBadgeText({ text: '' });
  }
  return false;
});
