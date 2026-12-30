// The JOSE provider table (src/jose/algorithms.ts): every algorithm the library verifies, decrypts or
// signs has exactly one row; every `iya` row is listed here with the `jose` release expected to add
// it, and this test fails the day `jose` starts to implement one, so moving it to `standard` is a
// checklist item. Then: both providers verify and decrypt the iya-sts vectors side by side, started
// together behind one barrier.

import assert from 'node:assert/strict';
import { createCipheriv, createPublicKey, diffieHellman, generateKeyPairSync, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { describe, it } from 'node:test';
import { CompactEncrypt, compactDecrypt, compactVerify, errors, importJWK } from 'jose';
import { JWE_DECRYPT_FAILED, OidcError, SIGNING_ALGS, SUPPORTED_JWE_ALGS } from '../src/index.ts';
import { JOSE_RELEASE, JWE_ALGORITHMS, NODE_WEBCRYPTO_ML_DSA, JWS_ALGORITHMS, iyaRows, jweProvider, jwsProvider } from '../src/jose/algorithms.ts';
import { concatKdf } from '../src/jose/iya-jwe.ts';
import { decryptCompactJwe, encryptCompactJweForTest, type EncJwk } from '../src/jwe.ts';
import { JwsSigningKey, signJws } from '../src/signing-key.ts';
import { SUPPORTED_JWS_ALGS, verifyCompactJws, verifyJws, type Jwk } from '../src/ssf/jws.ts';

/**
 * THE MIGRATION CHECKLIST. Every row still on this library's own code, and the `jose` release
 * expected to implement it. When one ships: flip the row in src/jose/algorithms.ts to `standard`,
 * run the vectors, delete the row here, and trim jose/iya-jws.ts or jose/iya-jwe.ts.
 */
const IYA_ROWS: Record<string, string> = {
  'JWS ES256K': 'none announced',
  'JWS ML-DSA-44': NODE_WEBCRYPTO_ML_DSA,
  'JWS ML-DSA-65': NODE_WEBCRYPTO_ML_DSA,
  'JWS ML-DSA-87': NODE_WEBCRYPTO_ML_DSA,
  'JWS EdDSA/Ed448': 'none announced',
  'JWS SLH-DSA-SHA2-128s': 'none announced',
  'JWS SLH-DSA-SHAKE-128s': 'none announced',
  'JWS ML-DSA-44-ES256': 'none announced',
  'JWS ML-DSA-65-ES256': 'none announced',
  'JWS ML-DSA-65-ES384': 'none announced',
  'JWS ML-DSA-87-ES384': 'none announced',
  'JWS ML-DSA-44-Ed25519': 'none announced',
  'JWS ML-DSA-65-Ed25519': 'none announced',
  'JWS ML-DSA-87-Ed448': 'none announced',
  'JWE ECDH-ES/X448': 'none announced',
  'JWE ECDH-ES+A128KW/X448': 'none announced',
  'JWE ECDH-ES+A192KW/X448': 'none announced',
  'JWE ECDH-ES+A256KW/X448': 'none announced',
  'JWE ML-KEM-512': 'none announced',
  'JWE ML-KEM-768': 'none announced',
  'JWE ML-KEM-1024': 'none announced',
  'JWE ML-KEM-512+A128KW': 'none announced',
  'JWE ML-KEM-768+A192KW': 'none announced',
  'JWE ML-KEM-1024+A256KW': 'none announced',
  ...Object.fromEntries([...Array(17).keys()].flatMap((n) => [
    [`JWE HPKE-${n}`, 'none announced'],
    ...(n === 4 || n === 6 ? [] : [[`JWE HPKE-${n}-KE`, 'none announced']]),
  ])),
};

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

interface SigVector { file: string; alg: string; token: string; jwks: { keys: Jwk[] }; payload: Record<string, unknown>; expect: string }
interface JweVector { file: string; alg: string; enc: string | null; jwe: string; plaintext: string; recipient_private_jwk: EncJwk; expect?: string }

const sigDir = new URL('./fixtures/sig-interop/', import.meta.url);
const sigIndex = JSON.parse(readFileSync(new URL('index.json', sigDir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const sigVectors: SigVector[] = sigIndex.vectors.filter((e) => e.kind === 'jws')
  .map((e) => ({ ...JSON.parse(readFileSync(new URL(e.file, sigDir), 'utf8')), file: e.file }) as SigVector);
const jweDir = new URL('./fixtures/outbound-jwe/', import.meta.url);
const jweVectors: JweVector[] = readdirSync(jweDir).filter((f) => f.endsWith('.json'))
  .map((file) => ({ ...JSON.parse(readFileSync(new URL(file, jweDir), 'utf8')), file }) as JweVector);

describe('the JOSE provider table', () => {
  it(`lists every iya row with the jose release expected to add it (proved with jose ${JOSE_RELEASE})`, () => {
    const rows = iyaRows();
    assert.deepEqual(rows.map((r) => `${r.table} ${r.key}`).sort(), Object.keys(IYA_ROWS).sort());
    for (const r of rows) {
      assert.equal(r.row.expected, IYA_ROWS[`${r.table} ${r.key}`], `${r.table} ${r.key}`);
      assert.ok(r.row.reason, `${r.table} ${r.key} says why it is not jose's`);
    }
  });

  it('gives every algorithm the library verifies, signs or decrypts a provider', () => {
    for (const alg of [...SUPPORTED_JWS_ALGS, 'HS256', 'HS384', 'HS512', ...SIGNING_ALGS]) assert.ok(jwsProvider(alg), alg);
    for (const alg of SUPPORTED_JWE_ALGS) assert.ok(jweProvider(alg), alg);
    // The curve decides EdDSA and ECDH-ES.
    assert.equal(jwsProvider('EdDSA', 'Ed25519'), 'standard');
    assert.equal(jwsProvider('EdDSA', 'Ed448'), 'iya');
    assert.equal(jweProvider('ECDH-ES', 'X25519'), 'standard');
    assert.equal(jweProvider('ECDH-ES', 'P-521'), 'standard');
    assert.equal(jweProvider('ECDH-ES+A256KW', 'X448'), 'iya');
    // No row for anything the policy refuses.
    for (const alg of ['none', 'RSA1_5', 'dir', 'A128KW', 'A256GCMKW', 'PBES2-HS256+A128KW']) {
      assert.equal(jwsProvider(alg) ?? jweProvider(alg), undefined, alg);
    }
    assert.ok(Object.keys(JWS_ALGORITHMS).length >= 27 && Object.keys(JWE_ALGORITHMS).length >= 47);
  });

  it('still finds jose without each iya JWS row (when this fails, flip the row)', async () => {
    // ML-DSA waits for Node, not for jose: jose already verifies it (the next test).
    for (const { table, key } of iyaRows().filter((r) => r.table === 'JWS' && !r.key.includes('/') && r.row.expected !== NODE_WEBCRYPTO_ML_DSA)) {
      assert.equal(table, 'JWS');
      await assert.rejects(() => compactVerify(`${b64({ alg: key })}.${b64({})}.AAAA`, new Uint8Array(32), { algorithms: [key] }),
        (err: unknown) => err instanceof errors.JOSENotSupported, key);
    }
    // EdDSA on Ed448: jose imports the key as Ed25519 and cannot use it.
    const ed448 = sigVectors.find((v) => v.file.endsWith('/EdDSA-ed448.json'))!;
    const pub = generateKeyPairSync('ed448').publicKey;
    await assert.rejects(() => compactVerify(ed448.token, pub, { algorithms: ['EdDSA'] }));
  });

  it('still finds jose able to verify ML-DSA, the rows that wait for Node (flip them when Node marks it stable)', async () => {
    const rows = iyaRows().filter((r) => r.row.expected === NODE_WEBCRYPTO_ML_DSA).map((r) => r.key).sort();
    assert.deepEqual(rows, ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
    for (const alg of rows) {
      const v = sigVectors.find((x) => x.alg === alg && x.expect === 'valid')!;
      const key = await importJWK(v.jwks.keys[0]! as never, alg);
      const { payload } = await compactVerify(v.token, key, { algorithms: [alg] });
      assert.deepEqual(JSON.parse(Buffer.from(payload).toString('utf8')), v.payload, alg);
    }
  });

  it('still finds jose without each iya JWE row (when this fails, flip the row)', async () => {
    const x448 = generateKeyPairSync('x448');
    for (const { key } of iyaRows().filter((r) => r.table === 'JWE')) {
      const [alg, crv] = key.split('/') as [string, string | undefined];
      const header = { alg, enc: 'A256GCM', ...(crv ? { epk: { kty: 'OKP', crv, x: 'AAAA' } } : {}) };
      await assert.rejects(() => compactDecrypt(`${b64(header)}..AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA`, x448.privateKey,
        { keyManagementAlgorithms: [alg], contentEncryptionAlgorithms: ['A256GCM'] }),
      (err: unknown) => err instanceof errors.JOSENotSupported || err instanceof TypeError, key);
    }
    await assert.rejects(() => new CompactEncrypt(new Uint8Array(1)).setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' }).encrypt(x448.publicKey));
  });
});

describe('both providers, side by side', () => {
  it('decrypts ECDH-ES on X25519 (jose) and X448 (iya), and refuses an all-zero X25519 epk', async () => {
    for (const crv of ['X25519', 'X448'] as const) {
      for (const alg of ['ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW']) {
        const priv = generateKeyPairSync(crv.toLowerCase() as 'x25519').privateKey.export({ format: 'jwk' }) as EncJwk;
        const pub: EncJwk = { kty: 'OKP', crv, x: priv.x, kid: `${crv}-${alg}` };
        const token = await encryptCompactJweForTest(Buffer.from(`${crv} ${alg}`), pub, alg, 'A256GCM');
        const opened = await decryptCompactJwe(token, [{ ...priv, kid: pub.kid }]);
        assert.equal(opened.plaintext.toString(), `${crv} ${alg}`);
        const other = generateKeyPairSync(crv.toLowerCase() as 'x25519').privateKey.export({ format: 'jwk' }) as EncJwk;
        await assert.rejects(() => decryptCompactJwe(token, [other]), (err: unknown) => err instanceof OidcError && err.message === JWE_DECRYPT_FAILED);
      }
    }
    const priv = generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' }) as EncJwk;
    const token = await encryptCompactJweForTest(Buffer.from('x'), { kty: 'OKP', crv: 'X25519', x: priv.x }, 'ECDH-ES', 'A256GCM');
    const [h, ...rest] = token.split('.');
    const header = JSON.parse(Buffer.from(h!, 'base64url').toString()) as Record<string, unknown>;
    const zero = b64({ ...header, epk: { kty: 'OKP', crv: 'X25519', x: Buffer.alloc(32).toString('base64url') } });
    await assert.rejects(() => decryptCompactJwe([zero, ...rest].join('.'), [priv]), (err: unknown) => err instanceof OidcError && err.message === JWE_DECRYPT_FAILED);
    // An epk carrying a private member is refused before either provider is asked.
    const leaky = b64({ ...header, epk: { ...(header.epk as object), d: priv.d } });
    await assert.rejects(() => decryptCompactJwe([leaky, ...rest].join('.'), [priv]), (err: unknown) => err instanceof OidcError && err.message === JWE_DECRYPT_FAILED);
  });

  it('signs with jose where the row is standard, and with the iya signer otherwise, to the same verifier', async () => {
    for (const alg of SIGNING_ALGS) {
      const { key } = JwsSigningKey.generate(alg, 'k');
      const token = await signJws(key, { typ: 'JWT', kid: 'k' }, { a: alg }, alg);
      assert.deepEqual((await verifyJws(token, [key.publicJwk], { algorithms: [alg] })).payload, { a: alg }, alg);
      if (jwsProvider(alg, key.publicJwk.crv) === 'standard') {
        // jose verifies what jose signed: the same protected header, alg last.
        assert.deepEqual(JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString()), { typ: 'JWT', kid: 'k', alg });
      }
    }
    // EdDSA on Ed448 is the iya signer's, and the same verifier takes it.
    const ed448 = JwsSigningKey.load(generateKeyPairSync('ed448').privateKey, { kid: 'k' });
    const token = await signJws(ed448, { kid: 'k' }, { a: 'Ed448' });
    assert.equal(jwsProvider('EdDSA', ed448.publicJwk.crv), 'iya');
    assert.deepEqual((await verifyJws(token, [ed448.publicJwk], { algorithms: ['EdDSA'] })).payload, { a: 'Ed448' });
  });

  it('verifies and decrypts standard and iya algorithms concurrently, started behind one barrier', async () => {
    const pick = (alg: string) => sigVectors.find((v) => v.alg === alg && v.expect === 'valid')!;
    const sigs = ['RS256', 'PS384', 'ES256', 'ES512', 'EdDSA', 'ML-DSA-65', 'ES256K', 'SLH-DSA-SHA2-128s', 'ML-DSA-65-ES384', 'ML-DSA-87-Ed448'].map(pick);
    sigs.push(sigVectors.find((v) => v.file.endsWith('/EdDSA-ed448.json'))!);
    const bad = sigVectors.filter((v) => v.expect !== 'valid' && !/^HS/.test(v.alg)).slice(0, 12);
    const wanted = ['RSA-OAEP-256__A256GCM.json', 'ECDH-ES+A128KW__A256GCM.json', 'ECDH-ES__A256GCM.json', 'HPKE-10-KE__A256GCM.json', 'HPKE-3.json', 'ML-KEM-768+A192KW__A256GCM.json', 'ML-KEM-512__A128GCM.json'];
    const jwes = wanted.map((f) => jweVectors.find((v) => v.file === f)!);
    const wrong = jweVectors.filter((v) => v.file.includes('wrong-key') && !v.file.includes('CBC')).slice(0, 8);
    assert.ok(sigs.every(Boolean) && jwes.every(Boolean) && bad.length && wrong.length);

    let open!: () => void;
    const barrier = new Promise<void>((resolve) => { open = resolve; });
    const ROUNDS = 8;
    const tasks: Promise<string>[] = [];
    for (let round = 0; round < ROUNDS; round++) {
      for (const v of sigs) {
        tasks.push((async () => {
          await barrier;
          assert.deepEqual((await verifyCompactJws(v.token, v.jwks.keys)).payload, v.payload, v.file);
          return 'verified';
        })());
      }
      for (const v of bad) {
        tasks.push((async () => {
          await barrier;
          await assert.rejects(() => verifyCompactJws(v.token, v.jwks.keys), (err: unknown) => err instanceof OidcError && err.code === 'signature', v.file);
          return 'refused';
        })());
      }
      for (const v of jwes) {
        tasks.push((async () => {
          await barrier;
          const opened = await decryptCompactJwe(v.jwe, [v.recipient_private_jwk], { allowCbc: false });
          assert.equal(opened.plaintext.toString('utf8'), v.plaintext, v.file);
          return 'decrypted';
        })());
      }
      for (const v of wrong) {
        tasks.push((async () => {
          await barrier;
          await assert.rejects(() => decryptCompactJwe(v.jwe, [v.recipient_private_jwk]), (err: unknown) => err instanceof OidcError && err.message === JWE_DECRYPT_FAILED, v.file);
          return 'refused';
        })());
      }
    }
    open();
    const outcomes = await Promise.all(tasks);
    assert.equal(outcomes.filter((o) => o === 'verified').length, ROUNDS * sigs.length);
    assert.equal(outcomes.filter((o) => o === 'decrypted').length, ROUNDS * jwes.length);
    assert.equal(outcomes.filter((o) => o === 'refused').length, ROUNDS * (bad.length + wrong.length));
  });
});

/** A non-canonical spelling of `s` (same octets, stray trailing bits), or else an impossible length. */
function twist(s: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const t = `${s.slice(0, -1)}${alphabet[alphabet.indexOf(s.at(-1)!) ^ 1]}`;
  return Buffer.from(t, 'base64url').equals(Buffer.from(s, 'base64url')) ? t : `${s}A`;
}

describe('base64url segments are decoded strictly', () => {
  const sig = (name: string) => sigVectors.find((v) => v.file.endsWith(`/${name}.json`))!;
  const jwe = (file: string) => jweVectors.find((v) => v.file === file)!;
  const refusedSig = (err: unknown) => err instanceof OidcError && err.code === 'signature';
  const refusedJwe = (err: unknown) => err instanceof OidcError && err.message === JWE_DECRYPT_FAILED;

  for (const name of ['ES256', 'RS256', 'ML-DSA-65', 'ES256K', 'SLH-DSA-SHA2-128s', 'ML-DSA-44-ES256-draft07']) {
    it(`in a JWS, every segment and every key member (${name}, ${jwsProvider(sig(name).alg)})`, async () => {
      const v = sig(name);
      assert.deepEqual((await verifyCompactJws(v.token, v.jwks.keys)).payload, v.payload);
      const parts = v.token.split('.');
      for (let i = 0; i < 3; i++) {
        const bent = [...parts];
        bent[i] = twist(bent[i]!);
        await assert.rejects(() => verifyCompactJws(bent.join('.'), v.jwks.keys), refusedSig, `${name} segment ${i}`);
      }
      const key = v.jwks.keys[0]!;
      for (const m of ['n', 'e', 'x', 'y', 'pub'].filter((m) => typeof key[m] === 'string')) {
        await assert.rejects(() => verifyCompactJws(v.token, [{ ...key, [m]: twist(String(key[m])) }]), refusedSig, `${name} jwk.${m}`);
      }
    });
  }

  for (const file of ['RSA-OAEP-256__A256GCM.json', 'ECDH-ES+A128KW__A256GCM.json', 'HPKE-10-KE__A256GCM.json', 'HPKE-3.json', 'ML-KEM-768+A192KW__A256GCM.json']) {
    it(`in a JWE, every segment, header member and key member (${file})`, async () => {
      const v = jwe(file);
      assert.equal((await decryptCompactJwe(v.jwe, [v.recipient_private_jwk])).plaintext.toString('utf8'), v.plaintext);
      const parts = v.jwe.split('.');
      for (let i = 0; i < 5; i++) {
        if (!parts[i]) continue;
        const bent = [...parts];
        bent[i] = twist(bent[i]!);
        // The protected header is refused before any key is tried (its own message); every other
        // segment with the uniform error.
        await assert.rejects(() => decryptCompactJwe(bent.join('.'), [v.recipient_private_jwk]),
          i === 0 ? (err: unknown) => err instanceof OidcError && err.code === 'decryption' : refusedJwe, `${file} segment ${i}`);
      }
      const k = v.recipient_private_jwk;
      for (const m of ['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'x', 'y', 'pub', 'priv'].filter((m) => typeof k[m] === 'string')) {
        await assert.rejects(() => decryptCompactJwe(v.jwe, [{ ...k, [m]: twist(String(k[m])) }]), refusedJwe, `${file} jwk.${m}`);
      }
    });
  }

  it('in a JWE header member a sender wrote that way (epk on P-256 for jose, on X448 for the iya code; ek)', async () => {
    for (const crv of ['P-256', 'X448'] as const) {
      const make = () => crv === 'P-256' ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('x448');
      const priv = make().privateKey.export({ format: 'jwk' }) as EncJwk;
      const { d: _d, ...pub } = priv;
      for (const member of crv === 'P-256' ? ['x', 'y'] : ['x']) {
        // A sender that spells one epk coordinate non-canonically: the same octets, so the same
        // key, and the header (the AAD) carries that spelling. With the canonical spelling the
        // same construction decrypts, so the refusal is the spelling's.
        const build = (spell: (s: string) => string | undefined): string | undefined => {
          const eph = make();
          const e = eph.publicKey.export({ format: 'jwk' }) as Record<string, string>;
          const epk: Record<string, string> = crv === 'P-256' ? { kty: 'EC', crv, x: e.x!, y: e.y! } : { kty: 'OKP', crv, x: e.x! };
          const spelled = spell(epk[member]!);
          if (spelled === undefined) return undefined;
          epk[member] = spelled;
          const z = diffieHellman({ privateKey: eph.privateKey, publicKey: createPublicKey({ key: pub as never, format: 'jwk' }) });
          const cek = concatKdf(z, 'A256GCM', Buffer.alloc(0), Buffer.alloc(0), 32);
          const h = Buffer.from(JSON.stringify({ alg: 'ECDH-ES', enc: 'A256GCM', epk })).toString('base64url');
          const iv = randomBytes(12);
          const c = createCipheriv('aes-256-gcm', cek, iv);
          c.setAAD(Buffer.from(h, 'ascii'));
          const ct = Buffer.concat([c.update('x'), c.final()]);
          return [h, '', iv.toString('base64url'), ct.toString('base64url'), c.getAuthTag().toString('base64url')].join('.');
        };
        assert.equal((await decryptCompactJwe(build((x) => x)!, [priv])).plaintext.toString(), 'x', `${crv} canonical`);
        let token: string | undefined;
        for (let n = 0; n < 40 && !token; n++) {
          // Only a true same-octets spelling (a coordinate whose length leaves stray bits).
          token = build((x) => { const t = twist(x); return t.length === x.length ? t : undefined; });
        }
        assert.ok(token, `${crv} epk.${member}: a coordinate with stray bits`);
        await assert.rejects(() => decryptCompactJwe(token!, [priv]), refusedJwe, `${crv} epk.${member}`);
      }
    }
    const v = jwe('ML-KEM-768+A192KW__A256GCM.json');
    const [h, ...rest] = v.jwe.split('.');
    const header = JSON.parse(Buffer.from(h!, 'base64url').toString()) as Record<string, string>;
    const bent = Buffer.from(JSON.stringify({ ...header, ek: twist(header.ek!) })).toString('base64url');
    await assert.rejects(() => decryptCompactJwe([bent, ...rest].join('.'), [v.recipient_private_jwk]), refusedJwe, 'ek');
  });
});
