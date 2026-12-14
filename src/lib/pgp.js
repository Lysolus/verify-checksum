// OpenPGP signature checks on top of OpenPGP.js (vendored, LGPL-3.0+).
// Pure functions: no chrome.* APIs here, so they run under node:test too.

import * as openpgp from '../vendor/openpgp.min.mjs';

const ARMOR_SIG = '-----BEGIN PGP SIGNATURE-----';
const CLEARSIGN = '-----BEGIN PGP SIGNED MESSAGE-----';

export function isCleartextSigned(text) {
  return typeof text === 'string' && text.trimStart().startsWith(CLEARSIGN);
}

/** Reads a detached signature, ASCII-armored (.asc) or binary (.sig/.gpg). */
export async function readSignatureAny(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const head = new TextDecoder('utf-8', { fatal: false }).decode(u8.subarray(0, 4096));
  if (head.includes(ARMOR_SIG)) {
    return openpgp.readSignature({ armoredSignature: new TextDecoder().decode(u8) });
  }
  return openpgp.readSignature({ binarySignature: u8 });
}

/** Key IDs / fingerprints the signature says it was made with (uppercase hex). */
export function signatureIssuers(signature) {
  const out = new Set();
  for (const p of signature.packets) {
    if (p.issuerFingerprint && p.issuerFingerprint.length) {
      out.add([...p.issuerFingerprint].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase());
    }
    if (p.issuerKeyID && !p.issuerKeyID.isWildcard?.()) out.add(p.issuerKeyID.toHex().toUpperCase());
  }
  return [...out];
}

export async function readKeys(armoredOrBinary) {
  if (typeof armoredOrBinary === 'string') return openpgp.readKeys({ armoredKeys: armoredOrBinary });
  return openpgp.readKeys({ binaryKeys: armoredOrBinary });
}

export function describeKey(key) {
  return {
    fingerprint: key.getFingerprint().toUpperCase(),
    userIDs: key.getUserIDs(),
    armored: key.armor(),
  };
}

/** True when `id` (16-hex key ID or 40/64-hex fingerprint) names the key or one of its subkeys. */
export function keyMatchesId(key, id) {
  const want = id.toUpperCase();
  return key.getKeys().some((k) => {
    const fp = k.getFingerprint().toUpperCase();
    return fp === want || k.getKeyID().toHex().toUpperCase() === want || fp.endsWith(want);
  });
}

async function settle(signatures, keys) {
  const s = signatures[0];
  if (!s) return { valid: false, fingerprint: null, error: 'Brak podpisu' };
  const signer = keys.find((k) => k.getKeys(s.keyID).length > 0) || null;
  const fingerprint = signer ? signer.getFingerprint().toUpperCase() : null;
  try {
    await s.verified;
    return { valid: true, fingerprint, error: null };
  } catch (e) {
    return { valid: false, fingerprint, error: String(e?.message || e) };
  }
}

/**
 * Verifies a detached signature over `data` (Uint8Array or ReadableStream).
 * With a stream, the stream is consumed here.
 */
export async function verifyDetached({ data, signature, keys }) {
  const message = await openpgp.createMessage({ binary: data });
  const result = await openpgp.verify({ message, signature, verificationKeys: keys, format: 'binary' });
  if (result.data && typeof result.data.getReader === 'function') {
    const reader = result.data.getReader();
    while (!(await reader.read()).done) {
      /* drain: the signature resolves once all data went through */
    }
  }
  return settle(result.signatures, keys);
}

/** Verifies a clear-signed text (e.g. a signed SHA256SUMS). Returns the signed text too. */
export async function verifyCleartext(text, keys) {
  const message = await openpgp.readCleartextMessage({ cleartextMessage: text });
  const result = await openpgp.verify({ message, verificationKeys: keys });
  return { ...(await settle(result.signatures, keys)), text: result.data, signature: message.signature };
}

/** Signature object of a clear-signed text, for finding which key to fetch. */
export async function cleartextSignature(text) {
  const message = await openpgp.readCleartextMessage({ cleartextMessage: text });
  return message.signature;
}

/** Text of a clear-signed message without the armor, for parsing only (not verified!). */
export function stripCleartext(text) {
  if (!isCleartextSigned(text)) return text;
  const start = text.indexOf('\n\n', text.indexOf(CLEARSIGN));
  const end = text.indexOf(ARMOR_SIG);
  if (start < 0 || end < 0) return text;
  return text
    .slice(start + 2, end)
    .split(/\r?\n/)
    .map((l) => (l.startsWith('- ') ? l.slice(2) : l))
    .join('\n');
}

/** URLs worth trying for a detached signature of `url`. */
export function signatureUrls(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return [];
  }
  if (!/^https?:$/.test(u.protocol)) return [];
  const base = u.origin + u.pathname;
  return [base + '.asc', base + '.sig', base + '.gpg', base + '.sign'];
}

/**
 * Trust decision for a valid signature, from the user's pinned keys.
 * pinned: [{fingerprint, origins: string[] ('*' = every site)}]
 * @returns 'trusted' | 'untrusted' | 'key-changed'
 */
export function trustFor(fingerprint, origin, pinned) {
  const fp = (fingerprint || '').toUpperCase();
  const mine = (pinned || []).find((k) => k.fingerprint.toUpperCase() === fp);
  if (mine && (mine.origins.includes('*') || mine.origins.includes(origin))) return 'trusted';
  const other = (pinned || []).some((k) => k.fingerprint.toUpperCase() !== fp && k.origins.includes(origin));
  return other ? 'key-changed' : 'untrusted';
}

export function formatFingerprint(fp) {
  return (fp || '').toUpperCase().replace(/(.{4})/g, '$1 ').trim();
}
