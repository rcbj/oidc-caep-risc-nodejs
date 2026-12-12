// ID tokens under every algorithm this client verifies. Two halves:
// - the interop vectors (test/fixtures/sig-interop, made by iya-sts's signer) through the ID token
//   validator's signature step, verifyJws with the validator's options, HS256/384/512 included with
//   the vector's secret as the client secret (the vectors are SETs, so their claims are not an ID
//   token's and the claim checks are not run on them);
// - a whole sign-in against the stub provider for each algorithm on ASYMMETRIC_JWS_ALGS (and both
//   EdDSA curves), the provider signing with node:crypto: the ID token is validated by the relying
//   party's own path, at_hash included.

import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { after, before, beforeEach, describe, it } from 'node:test';
import { ASYMMETRIC_JWS_ALGS, OidcError, RelyingParty, hashClaim } from '../src/index.ts';
import { compositeMessage, verifyJws, type Jwk } from '../src/ssf/jws.ts';
import { config, signIn, startProvider, type Stub, type TestSigner } from './stub-provider.ts';

interface Vector {
  file: string;
  alg: string;
  token: string;
  jwks: { keys: Jwk[] };
  payload: Record<string, unknown>;
  expect: 'valid' | 'invalid';
}

const dir = new URL('./fixtures/sig-interop/', import.meta.url);
const index = JSON.parse(readFileSync(new URL('index.json', dir), 'utf8')) as { vectors: { file: string; kind: string }[] };
const vectors: Vector[] = index.vectors
  .filter((entry) => entry.kind === 'jws')
  .map((entry) => ({ ...JSON.parse(readFileSync(new URL(entry.file, dir), 'utf8')), file: entry.file }) as Vector);
const HMAC = /^HS(256|384|512)$/;

function idTokenOptions(v: Vector) {
  const oct = v.jwks.keys.find((k) => k.kty === 'oct');
  return {
    algorithms: [v.alg],
    ...(HMAC.test(v.alg) ? { secret: Buffer.from(String(oct?.k), 'base64url') } : {}),
    what: 'the ID token',
    owner: 'the provider',
  };
}

describe('ID token signatures: the interop vectors', () => {
  for (const v of vectors) {
    it(`${v.file}: ${v.expect}`, () => {
      if (v.expect === 'valid') {
        assert.deepEqual(verifyJws(v.token, v.jwks.keys, idTokenOptions(v)).payload, v.payload);
      } else {
        assert.throws(() => verifyJws(v.token, v.jwks.keys, idTokenOptions(v)), (err: unknown) => err instanceof OidcError && err.code === 'signature');
      }
    });
  }

  it('refuses an algorithm not on the allow-list, and an HMAC secret shorter than the hash', () => {
    const es = vectors.find((v) => v.file.endsWith('/ES256.json'))!;
    assert.throws(() => verifyJws(es.token, es.jwks.keys, { ...idTokenOptions(es), algorithms: ['RS256'] }), /does not verify \(accepted: RS256\)/);
    const hs = vectors.find((v) => v.file.endsWith('/HS512.json'))!;
    assert.throws(() => verifyJws(hs.token, [], { ...idTokenOptions(hs), secret: 'short' }), /needs at least 64/);
    assert.throws(() => verifyJws(hs.token, [], { algorithms: ['HS512'] }), /no client secret/);
  });
});

const EC: Record<string, { curve: string; hash: string }> = {
  ES256: { curve: 'P-256', hash: 'sha256' },
  ES384: { curve: 'P-384', hash: 'sha384' },
  ES512: { curve: 'P-521', hash: 'sha512' },
  ES256K: { curve: 'secp256k1', hash: 'sha256' },
};
const COMPOSITE: Record<string, { ml: string; trad: string; hash?: string }> = {
  'ML-DSA-44-ES256': { ml: 'ml-dsa-44', trad: 'P-256', hash: 'sha256' },
  'ML-DSA-65-ES256': { ml: 'ml-dsa-65', trad: 'P-256', hash: 'sha256' },
  'ML-DSA-65-ES384': { ml: 'ml-dsa-65', trad: 'P-384', hash: 'sha384' },
  'ML-DSA-87-ES384': { ml: 'ml-dsa-87', trad: 'P-384', hash: 'sha384' },
  'ML-DSA-44-Ed25519': { ml: 'ml-dsa-44', trad: 'ed25519' },
  'ML-DSA-65-Ed25519': { ml: 'ml-dsa-65', trad: 'ed25519' },
  'ML-DSA-87-Ed448': { ml: 'ml-dsa-87', trad: 'ed448' },
};
const LABEL: Record<string, string> = {
  'ML-DSA-44-ES256': 'COMPSIG-MLDSA44-ECDSA-P256-SHA256',
  'ML-DSA-65-ES256': 'COMPSIG-MLDSA65-ECDSA-P256-SHA512',
  'ML-DSA-65-ES384': 'COMPSIG-MLDSA65-ECDSA-P384-SHA512',
  'ML-DSA-87-ES384': 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
  'ML-DSA-44-Ed25519': 'COMPSIG-MLDSA44-Ed25519-SHA512',
  'ML-DSA-65-Ed25519': 'COMPSIG-MLDSA65-Ed25519-SHA512',
  'ML-DSA-87-Ed448': 'COMPSIG-MLDSA87-Ed448-SHAKE256',
};

const raw = (key: KeyObject, member: string) => Buffer.from(String((key.export({ format: 'jwk' }) as Record<string, unknown>)[member]), 'base64url');

/** A key pair and signer for one algorithm, the way a provider would sign an ID token with it. */
function signerFor(alg: string, curve?: 'ed25519' | 'ed448'): TestSigner {
  const kid = `test-${alg}-${curve ?? ''}`.toLowerCase();
  const finish = (jwk: Record<string, unknown>, signFn: (input: Buffer) => Buffer): TestSigner => ({
    alg,
    jwk: { ...jwk, kid, alg, use: 'sig' },
    sign: signFn,
    atHash: (value) => hashClaim(value, alg, typeof jwk.crv === 'string' ? jwk.crv : undefined),
  });
  if (/^(RS|PS)/.test(alg)) {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const hash = `sha${alg.slice(2)}`;
    return finish(publicKey.export({ format: 'jwk' }), (input) => sign(hash, input, alg.startsWith('PS') ? { key: privateKey, padding: 6, saltLength: -1 } : privateKey));
  }
  if (EC[alg]) {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: EC[alg].curve === 'P-256' ? 'prime256v1' : EC[alg].curve === 'P-384' ? 'secp384r1' : EC[alg].curve === 'P-521' ? 'secp521r1' : 'secp256k1' });
    return finish(publicKey.export({ format: 'jwk' }), (input) => sign(EC[alg]!.hash, input, { key: privateKey, dsaEncoding: 'ieee-p1363' }));
  }
  if (alg === 'EdDSA' || alg === 'Ed25519') {
    const { privateKey, publicKey } = generateKeyPairSync((curve ?? 'ed25519') as 'ed25519');
    return finish(publicKey.export({ format: 'jwk' }), (input) => sign(null, input, privateKey));
  }
  const composite = COMPOSITE[alg];
  if (!composite) {
    // ML-DSA and SLH-DSA: node exports the public key as an AKP JWK.
    const { privateKey, publicKey } = generateKeyPairSync(alg.toLowerCase() as 'ml-dsa-44');
    return finish(publicKey.export({ format: 'jwk' }), (input) => sign(null, input, privateKey));
  }
  // Composite, -07 form: ML-DSA key || 0x04 || x || y (or the raw EdDSA key); signature ML-DSA || DER ECDSA (or EdDSA).
  const ml = generateKeyPairSync(composite.ml as 'ml-dsa-44');
  const label = Buffer.from(LABEL[alg]!, 'ascii');
  const ec = composite.hash !== undefined;
  const trad = ec
    ? generateKeyPairSync('ec', { namedCurve: composite.trad === 'P-256' ? 'prime256v1' : 'secp384r1' })
    : generateKeyPairSync(composite.trad as 'ed25519');
  const tradPub = ec ? Buffer.concat([Buffer.from([4]), raw(trad.publicKey, 'x'), raw(trad.publicKey, 'y')]) : raw(trad.publicKey, 'x');
  const pub = Buffer.concat([raw(ml.publicKey, 'pub'), tradPub]);
  return finish({ kty: 'AKP', pub: pub.toString('base64url') }, (input) => {
    const message = compositeMessage(alg, input);
    const first = sign(null, message, { key: ml.privateKey, context: label } as never);
    const second = ec ? sign(composite.hash!, message, { key: trad.privateKey, dsaEncoding: 'der' }) : sign(null, message, trad.privateKey);
    return Buffer.concat([first, second]);
  });
}

describe('ID tokens under every asymmetric algorithm, through a sign-in', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startProvider(); });
  after(async () => { await stub.close(); });
  beforeEach(() => stub.reset());

  const cases: [string, 'ed25519' | 'ed448' | undefined][] = ASYMMETRIC_JWS_ALGS.flatMap((alg) => (alg === 'EdDSA'
    ? [[alg, 'ed25519'], [alg, 'ed448']] as [string, 'ed25519' | 'ed448'][]
    : [[alg, undefined]] as [string, undefined][]));

  for (const [alg, curve] of cases) {
    it(`${alg}${curve ? ` (${curve})` : ''}: the relying party verifies the ID token and its at_hash`, async () => {
      stub.signer = signerFor(alg, curve);
      stub.idTokenAlgs = [alg];
      const rp = await RelyingParty.create(config(stub, { idTokenSignedResponseAlg: alg }));
      const { login } = await signIn(rp);
      assert.equal(login.subject, 'user-1');
      // A token from another key under the same kid is refused.
      const other = signerFor(alg, curve);
      stub.signer = { ...other, jwk: { ...stub.signer.jwk } };
      await assert.rejects(() => signIn(rp), (err: unknown) => err instanceof OidcError && err.code === 'signature');
    });
  }

  it('lists every algorithm iya-sts signs with except HMAC, which is accepted only when named', () => {
    const iyaSts = new Set(vectors.map((v) => v.alg));
    assert.deepEqual([...iyaSts].filter((alg) => !HMAC.test(alg) && !ASYMMETRIC_JWS_ALGS.includes(alg)), []);
    assert.ok(ASYMMETRIC_JWS_ALGS.every((alg) => iyaSts.has(alg) || alg === 'Ed25519'));
  });

  it('hashes at_hash with SHAKE256 for an Ed448 key', () => {
    const expected = createHash('shake256', { outputLength: 114 }).update('token').digest().subarray(0, 57).toString('base64url');
    assert.equal(hashClaim('token', 'EdDSA', 'Ed448'), expected);
    assert.equal(hashClaim('token', 'EdDSA', 'Ed25519'), hashClaim('token', 'EdDSA'));
  });
});
