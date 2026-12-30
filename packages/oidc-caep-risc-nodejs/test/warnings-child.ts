// Run by no-experimental-warnings.test.ts in a fresh process, so that nothing the rest of the suite
// did has already emitted (Node emits each ExperimentalWarning once per process). Verifies every
// valid interop vector, signs and verifies with every algorithm the library signs with, and decrypts
// every valid JWE vector, recording each warning the process emits in each phase. Prints JSON.

import { readFileSync, readdirSync } from 'node:fs';
import { decryptCompactJwe, type EncJwk } from '../src/jwe.ts';
import { JwsSigningKey, SIGNING_ALGS, signJws } from '../src/signing-key.ts';
import { verifyCompactJws, verifyJws, type Jwk } from '../src/ssf/jws.ts';

let phase = 'load';
const warnings: { phase: string; name: string; message: string }[] = [];
process.on('warning', (w) => { warnings.push({ phase, name: w.name, message: w.message }); });

const sigDir = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', sigDir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const counts: Record<string, number> = { verify: 0, sign: 0, decrypt: 0 };

phase = 'verify';
for (const entry of index.vectors.filter((e) => e.kind === 'jws')) {
  const v = JSON.parse(readFileSync(new URL(entry.file, sigDir), 'utf8')) as { alg: string; token: string; expect: string; jwks: { keys: Jwk[] } };
  if (v.expect !== 'valid' || /^HS/.test(v.alg)) continue;
  await verifyCompactJws(v.token, v.jwks.keys);
  counts.verify! += 1;
}

phase = 'sign';
for (const alg of SIGNING_ALGS) {
  const { key } = JwsSigningKey.generate(alg, 'k');
  const token = await signJws(key, { typ: 'JWT', kid: 'k' }, { a: 1 }, alg);
  await verifyJws(token, [key.publicJwk], { algorithms: [alg] });
  counts.sign! += 1;
}

phase = 'decrypt';
const jweDir = new URL('./fixtures/outbound-jwe/', import.meta.url);
for (const file of readdirSync(jweDir).filter((f) => f.endsWith('.json') && !f.includes('wrong-key'))) {
  const v = JSON.parse(readFileSync(new URL(file, jweDir), 'utf8')) as { jwe: string; enc: string | null; recipient_private_jwk: EncJwk };
  await decryptCompactJwe(v.jwe, [v.recipient_private_jwk], { allowCbc: !!v.enc && v.enc.includes('CBC') });
  counts.decrypt! += 1;
}

// Warnings are emitted on the next tick.
await new Promise((resolve) => setImmediate(resolve));
process.stdout.write(JSON.stringify({ counts, warnings }));
