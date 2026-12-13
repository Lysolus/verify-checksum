// Hashes a byte stream. SHA-256 is computed incrementally (any file size).
// SHA-1/384/512 go through crypto.subtle, which needs the whole buffer, so
// they are only computed when requested and the file is under MAX_BUFFERED.

import { Sha256 } from './sha256.js';
import { toHex } from './sha256.js';

export const MAX_BUFFERED = 1024 * 1024 * 1024; // 1 GiB

/**
 * @param {ReadableStream<Uint8Array>} stream
 * @param {object} opts
 * @param {string[]} [opts.extraAlgorithms]  any of 'SHA-1' | 'SHA-384' | 'SHA-512' | 'MD5'
 * @param {number} [opts.expectedSize]       used for progress only
 * @param {(done:number,total:number)=>void} [opts.onProgress]
 * @returns {Promise<{bytes:number, hashes:Record<string,string>, skipped?:string}>}
 */
export async function hashStream(stream, { extraAlgorithms = [], expectedSize = 0, onProgress } = {}) {
  const sha256 = new Sha256();
  const wanted = [...new Set(extraAlgorithms.filter(Boolean))];
  const buffered = wanted.filter((a) => a !== 'SHA-256' && a !== 'MD5');
  const wantBuffer = buffered.length > 0;
  let chunks = wantBuffer ? [] : null;
  let skipped;
  let bytes = 0;
  const reader = stream.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    sha256.update(value);
    bytes += value.length;
    if (chunks) {
      if (bytes > MAX_BUFFERED) {
        chunks = null;
        skipped = `${buffered.join(', ')}: plik większy niż 1 GiB, policzono tylko SHA-256`;
      } else {
        chunks.push(value);
      }
    }
    if (onProgress) onProgress(bytes, expectedSize);
  }
  const hashes = { 'SHA-256': sha256.hex() };
  if (chunks) {
    const all = new Uint8Array(bytes);
    let off = 0;
    for (const c of chunks) {
      all.set(c, off);
      off += c.length;
    }
    for (const alg of buffered) {
      hashes[alg] = toHex(new Uint8Array(await crypto.subtle.digest(alg, all)));
    }
  }
  if (wanted.includes('MD5') && !skipped) skipped = 'MD5 nie jest obsługiwane (przestarzałe), policzono SHA-256';
  return { bytes, hashes, skipped };
}
