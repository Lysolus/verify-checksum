import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { hashStream } from '../src/lib/hasher.js';
import { verdict } from '../src/lib/verify.js';

function streamOf(buf, chunk = 4096) {
  let i = 0;
  return new ReadableStream({
    pull(c) {
      if (i >= buf.length) return c.close();
      c.enqueue(new Uint8Array(buf.subarray(i, i + chunk)));
      i += chunk;
    },
  });
}

test('computes SHA-256 always, extra algorithm on request', async () => {
  const buf = randomBytes(100_000);
  const r = await hashStream(streamOf(buf), { extraAlgorithms: ['SHA-512'] });
  assert.equal(r.bytes, buf.length);
  assert.equal(r.hashes['SHA-256'], createHash('sha256').update(buf).digest('hex'));
  assert.equal(r.hashes['SHA-512'], createHash('sha512').update(buf).digest('hex'));
});

test('MD5 is reported as skipped', async () => {
  const r = await hashStream(streamOf(Buffer.from('x')), { extraAlgorithms: ['MD5'] });
  assert.ok(r.skipped);
  assert.equal(r.hashes.MD5, undefined);
});

test('verdict', async () => {
  const buf = Buffer.from('hello');
  const sha = createHash('sha256').update(buf).digest('hex');
  const sha1 = createHash('sha1').update(buf).digest('hex');
  const r = await hashStream(streamOf(buf), { extraAlgorithms: ['SHA-1'] });
  assert.equal(verdict(r.hashes, sha.toUpperCase()).status, 'match');
  assert.equal(verdict(r.hashes, 'sha1:' + sha1).status, 'match');
  assert.equal(verdict(r.hashes, '0'.repeat(64)).status, 'mismatch');
  assert.equal(verdict(r.hashes, '').status, 'unverified');
  assert.equal(verdict({ 'SHA-256': sha }, '0'.repeat(128)).status, 'unsupported');
});

test('verdictFromPage', async () => {
  const { verdictFromPage } = await import('../src/lib/verify.js');
  const sha = 'a'.repeat(64);
  const hashes = { 'SHA-256': sha, 'SHA-1': 'c'.repeat(40) };
  const other = { hash: 'b'.repeat(64), algorithm: 'SHA-256', nearFilename: false };
  // equal hash anywhere on the page wins, even far from the file name
  let v = verdictFromPage(hashes, [other, { hash: sha.toUpperCase(), algorithm: 'SHA-256', nearFilename: false }]);
  assert.equal(v.status, 'match');
  assert.equal(v.expected, sha.toUpperCase());
  // SHA-1 on the page works too
  assert.equal(verdictFromPage(hashes, [{ hash: 'c'.repeat(40), algorithm: 'SHA-1', nearFilename: false }]).status, 'match');
  // a different hash next to the file name is a mismatch
  v = verdictFromPage(hashes, [{ ...other, nearFilename: true }]);
  assert.equal(v.status, 'mismatch');
  assert.equal(v.expected, 'b'.repeat(64));
  // unrelated hashes only: not an alarm
  v = verdictFromPage(hashes, [other]);
  assert.equal(v.status, 'unverified');
  assert.equal(v.others, 1);
  assert.equal(verdictFromPage(hashes, []).status, 'unverified');
});
