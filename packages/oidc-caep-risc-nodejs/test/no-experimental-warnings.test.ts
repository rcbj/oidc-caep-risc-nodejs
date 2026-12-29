// Only stable runtime features: verifying and signing with every algorithm emits no
// ExperimentalWarning (which is why ML-DSA runs on node:crypto's KeyObject API and not on Node's Web
// Crypto ML-DSA, through jose). It runs warnings-child.ts in a fresh process, because Node emits
// each ExperimentalWarning once per process and the rest of the suite may already have triggered it.
//
// Decryption has one known exception: the ML-KEM key derivation is KMAC256, which Node offers only
// through Web Crypto, still experimental there. It is listed here so that any other warning fails.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';

const KNOWN_DECRYPT_WARNINGS = ['The KMAC256 Web Crypto API algorithm is an experimental feature and might change at any time'];

describe('no experimental runtime feature', () => {
  it('verifies and signs with every algorithm without an ExperimentalWarning, and decrypts with only the known one', () => {
    const child = fileURLToPath(new URL('./warnings-child.ts', import.meta.url));
    const out = execFileSync(process.execPath, [child], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const { counts, warnings } = JSON.parse(out) as { counts: Record<string, number>; warnings: { phase: string; name: string; message: string }[] };
    assert.ok(counts.verify! >= 28 && counts.sign! >= 23 && counts.decrypt! >= 66, JSON.stringify(counts));
    const experimental = warnings.filter((w) => w.name === 'ExperimentalWarning');
    assert.deepEqual(experimental.filter((w) => w.phase === 'load' || w.phase === 'verify' || w.phase === 'sign'), []);
    assert.deepEqual(experimental.filter((w) => w.phase === 'decrypt' && !KNOWN_DECRYPT_WARNINGS.includes(w.message)), []);
  });
});
