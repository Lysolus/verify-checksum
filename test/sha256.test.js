import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { Sha256 } from '../src/lib/sha256.js';

const ref = (buf) => createHash('sha256').update(buf).digest('hex');

test('known vectors', () => {
  assert.equal(new Sha256().update(new Uint8Array()).hex(),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(new Sha256().update(new TextEncoder().encode('abc')).hex(),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('matches node:crypto for many lengths, all block boundaries', () => {
  for (let len = 0; len < 300; len++) {
    const buf = randomBytes(len);
    assert.equal(new Sha256().update(buf).hex(), ref(buf), `len=${len}`);
  }
});

test('streaming in random chunk sizes equals one-shot', () => {
  const buf = randomBytes(1_000_003);
  const h = new Sha256();
  let i = 0;
  while (i < buf.length) {
    const n = Math.min(buf.length - i, 1 + Math.floor(Math.random() * 70_000));
    h.update(buf.subarray(i, i + n));
    i += n;
  }
  assert.equal(h.hex(), ref(buf));
});

test('refuses use after digest', () => {
  const h = new Sha256();
  h.hex();
  assert.throws(() => h.update(new Uint8Array(1)));
});
