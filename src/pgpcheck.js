// PGP side of the download check: finding signatures next to the file or
// next to SHA256SUMS, getting the signer's public key, and the trust store
// (keys the user confirmed, pinned per site).

import {
  cleartextSignature,
  describeKey,
  isCleartextSigned,
  keyMatchesId,
  readKeys,
  readSignatureAny,
  signatureIssuers,
  signatureUrls,
  trustFor,
  verifyCleartext,
  verifyDetached,
} from './lib/pgp.js';
import { basename } from './lib/checksums.js';

const KEYSERVER = 'https://keys.openpgp.org';
const SEEN_LIMIT = 50;

async function fetchBytes(url, max = 256 * 1024) {
  try {
    const res = await fetch(url, { credentials: 'include', redirect: 'follow' });
    if (!res.ok) return null;
    if (Number(res.headers.get('content-length') || 0) > max) return null;
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.length === 0 || buf.length > max) return null;
    const head = new TextDecoder().decode(buf.subarray(0, 200)).toLowerCase();
    if (head.includes('<html') || head.includes('<!doctype')) return null; // soft-404 pages
    return buf;
  } catch {
    return null;
  }
}

/** First detached signature found next to `url`, parsed. */
export async function findSignatureFor(url, extraUrls = []) {
  for (const sigUrl of [...extraUrls, ...signatureUrls(url)]) {
    const bytes = await fetchBytes(sigUrl);
    if (!bytes) continue;
    try {
      return { signature: await readSignatureAny(bytes), sigUrl };
    } catch {
      /* not a signature */
    }
  }
  return null;
}

// --- keys --------------------------------------------------------------------

export async function getPinned() {
  const { pgpKeys = [] } = await chrome.storage.local.get('pgpKeys');
  return pgpKeys;
}

async function getSeen() {
  const { pgpSeen = {} } = await chrome.storage.local.get('pgpSeen');
  return pgpSeen;
}

async function remember(key, source) {
  const seen = await getSeen();
  const d = describeKey(key);
  seen[d.fingerprint] = { ...d, source, time: Date.now() };
  const kept = Object.entries(seen).sort((a, b) => b[1].time - a[1].time).slice(0, SEEN_LIMIT);
  await chrome.storage.local.set({ pgpSeen: Object.fromEntries(kept) });
}

async function fromArmoredList(list, ids) {
  for (const item of list) {
    try {
      const [key] = await readKeys(item.armored);
      if (ids.some((id) => keyMatchesId(key, id))) return key;
    } catch {
      /* skip broken entry */
    }
  }
  return null;
}

/** Public key able to check `signature`: pinned, cached or from keys.openpgp.org. */
export async function keyFor(signature) {
  const ids = signatureIssuers(signature);
  if (ids.length === 0) return null;
  let key = await fromArmoredList(await getPinned(), ids);
  if (key) return { key, source: 'zaufane klucze' };
  key = await fromArmoredList(Object.values(await getSeen()), ids);
  if (key) return { key, source: 'keys.openpgp.org' };
  for (const id of ids) {
    const path = id.length >= 40 ? `by-fingerprint/${id}` : `by-keyid/${id}`;
    try {
      const res = await fetch(`${KEYSERVER}/vks/v1/${path}`);
      if (!res.ok) continue;
      const keys = await readKeys(await res.text());
      const hit = keys.find((k) => keyMatchesId(k, id));
      if (hit) {
        await remember(hit, 'keys.openpgp.org');
        return { key: hit, source: 'keys.openpgp.org' };
      }
    } catch {
      /* try next id */
    }
  }
  return null;
}

/** Builds the entry.pgp record from a verification result. */
export async function pgpRecord({ result, keyInfo, origin, target, sigUrl, ids }) {
  const base = { target, sigUrl, origin };
  if (!keyInfo) {
    return { ...base, status: 'no-key', fingerprint: null, keyIds: ids || [], userID: null, error: null };
  }
  const desc = describeKey(keyInfo.key);
  const rec = { ...base, fingerprint: desc.fingerprint, userID: desc.userIDs[0] || null, keySource: keyInfo.source };
  if (!result.valid) return { ...rec, status: 'invalid', error: result.error };
  return { ...rec, status: trustFor(desc.fingerprint, origin, await getPinned()), error: null };
}

/**
 * Checks the signature of a checksum list (clear-signed, or a detached
 * SHA256SUMS.gpg/.asc/.sig/.sign next to it). null when nothing is signed.
 */
export async function checkSumsSignature(sumsUrl, sumsText, origin) {
  const target = basename(sumsUrl);
  if (isCleartextSigned(sumsText)) {
    let sig;
    try {
      sig = await cleartextSignature(sumsText);
    } catch {
      return null;
    }
    const keyInfo = await keyFor(sig);
    const result = keyInfo ? await verifyCleartext(sumsText, [keyInfo.key]) : null;
    return pgpRecord({ result, keyInfo, origin, target, sigUrl: sumsUrl, ids: signatureIssuers(sig) });
  }
  const found = await findSignatureFor(sumsUrl);
  if (!found) return null;
  const keyInfo = await keyFor(found.signature);
  const data = new TextEncoder().encode(sumsText);
  const result = keyInfo ? await verifyDetached({ data, signature: found.signature, keys: [keyInfo.key] }) : null;
  return pgpRecord({ result, keyInfo, origin, target, sigUrl: found.sigUrl, ids: signatureIssuers(found.signature) });
}

export { verifyDetached, signatureIssuers };

// --- trust store ---------------------------------------------------------

export async function trustKey(fingerprint, origin) {
  const fp = fingerprint.toUpperCase();
  const pinned = await getPinned();
  let entry = pinned.find((k) => k.fingerprint === fp);
  if (!entry) {
    const seen = (await getSeen())[fp];
    if (!seen) throw new Error('Nie znam tego klucza');
    entry = { fingerprint: fp, userIDs: seen.userIDs, armored: seen.armored, origins: [], addedAt: Date.now() };
    pinned.push(entry);
  }
  if (!entry.origins.includes(origin)) entry.origins.push(origin);
  await chrome.storage.local.set({ pgpKeys: pinned });
}

export async function importKey(armored, origin) {
  const keys = await readKeys(armored);
  const pinned = await getPinned();
  const added = [];
  for (const key of keys) {
    const d = describeKey(key);
    let entry = pinned.find((k) => k.fingerprint === d.fingerprint);
    if (!entry) {
      entry = { fingerprint: d.fingerprint, userIDs: d.userIDs, armored: d.armored, origins: [], addedAt: Date.now() };
      pinned.push(entry);
    }
    if (!entry.origins.includes(origin)) entry.origins.push(origin);
    added.push(d.fingerprint);
  }
  await chrome.storage.local.set({ pgpKeys: pinned });
  return added;
}

export async function removeKey(fingerprint) {
  const pinned = (await getPinned()).filter((k) => k.fingerprint !== fingerprint.toUpperCase());
  await chrome.storage.local.set({ pgpKeys: pinned });
}
