import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  cleartextSignature, isCleartextSigned, keyMatchesId, readKeys, readSignatureAny, signatureIssuers,
  signatureUrls, stripCleartext, trustFor, verifyCleartext, verifyDetached, formatFingerprint,
} from '../src/lib/pgp.js';
import { parseChecksumFile, findHashForFile } from '../src/lib/checksums.js';

const fx = (n) => new URL(`./fixtures/${n}`, import.meta.url);
const bytes = (n) => new Uint8Array(readFileSync(fx(n)));
const text = (n) => readFileSync(fx(n), 'utf8');
const FPR = text('release.fpr').trim();
const releaseKeys = await readKeys(text('release.pub.asc'));
const otherKeys = await readKeys(text('other.pub.asc'));

function streamOf(buf, chunk = 5) {
  let i = 0;
  return new ReadableStream({
    pull(c) {
      if (i >= buf.length) return c.close();
      c.enqueue(buf.slice(i, i + chunk));
      i += chunk;
    },
  });
}

for (const sigFile of ['file.txt.sig', 'file.txt.asc', 'file.txt.text.asc']) {
  test(`detached ${sigFile}: valid with the right key (bytes and stream)`, async () => {
    const signature = await readSignatureAny(bytes(sigFile));
    assert.ok(signatureIssuers(signature).some((id) => keyMatchesId(releaseKeys[0], id)));
    let r = await verifyDetached({ data: bytes('file.txt'), signature, keys: releaseKeys });
    assert.equal(r.valid, true, r.error);
    assert.equal(r.fingerprint, FPR);
    r = await verifyDetached({ data: streamOf(bytes('file.txt')), signature, keys: releaseKeys });
    assert.equal(r.valid, true, r.error);
  });
}

test('tampered data fails', async () => {
  const signature = await readSignatureAny(bytes('file.txt.sig'));
  const data = bytes('file.txt');
  data[0] ^= 1;
  const r = await verifyDetached({ data, signature, keys: releaseKeys });
  assert.equal(r.valid, false);
});

test('signature by another key is not valid for the release key', async () => {
  const signature = await readSignatureAny(bytes('file.txt.other.asc'));
  assert.ok(!signatureIssuers(signature).some((id) => keyMatchesId(releaseKeys[0], id)));
  assert.ok(signatureIssuers(signature).some((id) => keyMatchesId(otherKeys[0], id)));
  const r = await verifyDetached({ data: bytes('file.txt'), signature, keys: releaseKeys });
  assert.equal(r.valid, false);
});

test('clear-signed SHA256SUMS', async () => {
  const t = text('SHA256SUMS.clearsigned');
  assert.ok(isCleartextSigned(t));
  const sig = await cleartextSignature(t);
  assert.ok(signatureIssuers(sig).length > 0);
  const r = await verifyCleartext(t, releaseKeys);
  assert.equal(r.valid, true, r.error);
  const hit = findHashForFile(parseChecksumFile(r.text), 'file.txt');
  assert.equal(hit.hash, text('SHA256SUMS').split(' ')[0]);
  assert.equal(findHashForFile(parseChecksumFile(stripCleartext(t)), 'file.txt').hash, hit.hash);
  const bad = t.replace(/^([0-9a-f])/m, (c) => (c === '0' ? '1' : '0'));
  assert.equal((await verifyCleartext(bad, releaseKeys)).valid, false);
});

test('detached signature over SHA256SUMS', async () => {
  const signature = await readSignatureAny(bytes('SHA256SUMS.gpg'));
  const r = await verifyDetached({ data: bytes('SHA256SUMS'), signature, keys: releaseKeys });
  assert.equal(r.valid, true, r.error);
});

test('trustFor', () => {
  const pinned = [{ fingerprint: FPR, origins: ['https://a.example'] }];
  assert.equal(trustFor(FPR.toLowerCase(), 'https://a.example', pinned), 'trusted');
  assert.equal(trustFor(FPR, 'https://b.example', pinned), 'untrusted');
  assert.equal(trustFor('F'.repeat(40), 'https://a.example', pinned), 'key-changed');
  assert.equal(trustFor(FPR, 'https://b.example', [{ fingerprint: FPR, origins: ['*'] }]), 'trusted');
});

test('signatureUrls / formatFingerprint', () => {
  assert.deepEqual(signatureUrls('https://x.test/a/f.iso?t=1'), [
    'https://x.test/a/f.iso.asc', 'https://x.test/a/f.iso.sig', 'https://x.test/a/f.iso.gpg', 'https://x.test/a/f.iso.sign',
  ]);
  assert.equal(formatFingerprint('abcd1234'), 'ABCD 1234');
});
