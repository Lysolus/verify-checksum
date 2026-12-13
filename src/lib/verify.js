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
