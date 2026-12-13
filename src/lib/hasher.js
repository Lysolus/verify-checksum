// Hashes a byte stream. SHA-256 is computed incrementally (any file size).
// SHA-1/384/512 go through crypto.subtle, which needs the whole buffer, so
// they are only computed when requested and the file is under MAX_BUFFERED.

import { Sha256 } from './sha256.js';
import { toHex } from './sha256.js';

export const MAX_BUFFERED = 1024 * 1024 * 1024; // 1 GiB

/**
 * @param {ReadableStream<Uint8Array>} stream
 * @param {object} opts
 * @param {string|null} opts.extraAlgorithm  'SHA-1' | 'SHA-384' | 'SHA-512' | null
 * @param {number} [opts.expectedSize]       used for progress only
 * @param {(done:number,total:number)=>void} [opts.onProgress]
 * @returns {Promise<{bytes:number, hashes:Record<string,string>, skipped?:string}>}
 */
export async function hashStream(stream, { extraAlgorithm = null, expectedSize = 0, onProgress } = {}) {
  const sha256 = new Sha256();
  const wantBuffer = extraAlgorithm && extraAlgorithm !== 'SHA-256' && extraAlgorithm !== 'MD5';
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
        skipped = `${extraAlgorithm}: plik większy niż 1 GiB, policzono tylko SHA-256`;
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
    hashes[extraAlgorithm] = toHex(new Uint8Array(await crypto.subtle.digest(extraAlgorithm, all)));
  }
  if (extraAlgorithm === 'MD5') skipped = 'MD5 nie jest obsługiwane (przestarzałe), policzono SHA-256';
  return { bytes, hashes, skipped };
}
