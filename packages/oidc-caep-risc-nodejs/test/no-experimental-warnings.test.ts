// Only stable runtime features: verifying, signing and decrypting with every algorithm emits no
// ExperimentalWarning. That is why ML-DSA runs on node:crypto's KeyObject API rather than on Node's
// Web Crypto ML-DSA (through jose), and why the ML-KEM key derivation's KMAC256 is @noble/hashes'
// rather than Node's Web Crypto KMAC256. It runs warnings-child.ts in a fresh process, because Node
// emits each ExperimentalWarning once per process and the rest of the suite may already have
// triggered it.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, it } from 'node:test';

describe('no experimental runtime feature', () => {
  it('verifies, signs and decrypts with every algorithm without an ExperimentalWarning', () => {
    const child = fileURLToPath(new URL('./warnings-child.ts', import.meta.url));
    const out = execFileSync(process.execPath, [child], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const { counts, warnings } = JSON.parse(out) as { counts: Record<string, number>; warnings: { phase: string; name: string; message: string }[] };
    assert.ok(counts.verify! >= 28 && counts.sign! >= 23 && counts.decrypt! >= 66, JSON.stringify(counts));
    assert.deepEqual(warnings.filter((w) => w.name === 'ExperimentalWarning'), []);
  });
});
