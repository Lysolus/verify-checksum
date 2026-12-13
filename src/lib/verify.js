// Turns computed hashes + an expected hash into a verdict.

import { normalizeHash, algorithmFor, hashesEqual } from './checksums.js';

/**
 * @returns {{status:'match'|'mismatch'|'unverified'|'unsupported', algorithm:string|null, actual:string|null}}
 */
export function verdict(hashes, expected) {
  const exp = normalizeHash(expected);
  if (!exp) return { status: 'unverified', algorithm: 'SHA-256', actual: hashes['SHA-256'] || null };
  const algorithm = algorithmFor(exp);
  const actual = algorithm ? hashes[algorithm] || null : null;
  if (!actual) return { status: 'unsupported', algorithm, actual: null };
  return { status: hashesEqual(actual, exp) ? 'match' : 'mismatch', algorithm, actual };
}

/**
 * Verdict against hashes found on a web page. A page can hold several hashes
 * (other files, commit ids), so:
 *  - any hash that equals the file's hash of the same algorithm -> match
 *  - otherwise a hash on the same line as the file name -> mismatch
 *  - otherwise (only unrelated hashes, none equal) -> unverified, with a note
 * @param {Record<string,string>} hashes  computed hashes
 * @param {{hash:string, algorithm:string, nearFilename:boolean}[]} candidates
 */
export function verdictFromPage(hashes, candidates) {
  const usable = (candidates || []).filter((c) => c.algorithm && hashes[c.algorithm]);
  const hit = usable.find((c) => hashesEqual(c.hash, hashes[c.algorithm]));
  if (hit) return { status: 'match', algorithm: hit.algorithm, actual: hashes[hit.algorithm], expected: hit.hash, others: 0 };
  const near = usable.find((c) => c.nearFilename);
  if (near) {
    return { status: 'mismatch', algorithm: near.algorithm, actual: hashes[near.algorithm], expected: near.hash, others: 0 };
  }
  return {
    status: 'unverified',
    algorithm: 'SHA-256',
    actual: hashes['SHA-256'] || null,
    expected: null,
    others: usable.length,
  };
}
