import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  algorithmFor, basename, findHashForFile, findHashesInText, hashesEqual,
  normalizeHash, parseChecksumFile, sidecarUrls,
} from '../src/lib/checksums.js';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);

test('normalizeHash / algorithmFor', () => {
  assert.equal(normalizeHash('  SHA256: ' + A.toUpperCase()), A);
  assert.equal(normalizeHash('ab:cd ef-01'), 'abcdef01');
  assert.equal(normalizeHash('xyz'), null);
  assert.equal(algorithmFor(A), 'SHA-256');
  assert.equal(algorithmFor('c'.repeat(40)), 'SHA-1');
  assert.equal(algorithmFor('c'.repeat(128)), 'SHA-512');
  assert.equal(algorithmFor('c'.repeat(33)), null);
});

test('hashesEqual', () => {
  assert.ok(hashesEqual(A, A.toUpperCase()));
  assert.ok(!hashesEqual(A, B));
  assert.ok(!hashesEqual(A, A.slice(1)));
});

test('basename', () => {
  assert.equal(basename('C:\\Users\\x\\Downloads\\file.iso'), 'file.iso');
  assert.equal(basename('/home/x/file%20a.iso'), 'file a.iso');
  assert.equal(basename('https://ex.com/dl/file%20a.iso?x=1#y'), 'file a.iso');
});

test('parse GNU, BSD and bare formats', () => {
  const text = `# comment\n${A}  ubuntu.iso\n${B} *other.iso\nSHA256 (bsd.tar.gz) = ${A}\n`;
  const entries = parseChecksumFile(text);
  assert.equal(entries.length, 3);
  assert.equal(findHashForFile(entries, '/tmp/other.iso').hash, B);
  assert.equal(findHashForFile(entries, 'BSD.tar.gz').hash, A);
  assert.equal(findHashForFile(entries, 'missing.iso'), null);
  assert.equal(findHashForFile(parseChecksumFile(A + '\n'), 'anything.bin').hash, A);
});

test('findHashesInText prefers hash on the line with the file name', () => {
  const page = `commit ${'c'.repeat(40)}\nfoo.zip  SHA-256: ${A}\nbar.zip  SHA-256: ${B}`;
  const hits = findHashesInText(page, 'bar.zip');
  assert.equal(hits[0].hash, B);
  assert.equal(hits[0].nearFilename, true);
  assert.ok(!findHashesInText(page, 'nothing.zip').some((h) => h.nearFilename));
  // a hex run longer than 128 chars is not a hash
  assert.equal(findHashesInText('f'.repeat(200), '').length, 0);
});

test('sidecarUrls', () => {
  const urls = sidecarUrls('https://ex.com/rel/v1/app.tar.gz?token=1#x');
  assert.ok(urls.includes('https://ex.com/rel/v1/app.tar.gz.sha256'));
  assert.ok(urls.includes('https://ex.com/rel/v1/SHA256SUMS'));
  assert.deepEqual(sidecarUrls('blob:https://ex.com/123'), []);
});

test('bare hash can be refused for directory-wide lists', () => {
  assert.equal(findHashForFile(parseChecksumFile(A), 'x.bin', { allowBare: false }), null);
});
