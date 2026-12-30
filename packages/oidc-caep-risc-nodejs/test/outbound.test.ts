// What this client signs and what it decrypts, with every algorithm iya-sts accepts or produces
// (sig-interop-vectors/OUTBOUND_SPEC.md).
//
// Signing: every algorithm on SIGNING_ALGS signs a JWS that the library's own verifier (ssf/jws.ts)
// accepts; a DPoP sign-in and a private_key_jwt sign-in run against the stub provider for each.
// Decryption: every valid vector in test/fixtures/outbound-jwe (made by iya-sts's JWE code) decrypts,
// every wrong-key twin fails with the one uniform error, and every alg and enc this library accepts
// has a passing vector. A sign-in with an encrypted ID Token and UserInfo runs end to end.
//
// With OUTBOUND_ARTIFACTS_DIR set, the DPoP proofs and client assertions are also written there in
// the input format of sig-interop-vectors/outbound/tools/sts-verify.mjs, so iya-sts's own verifiers
// can be run over them (outside CI: the iya-sts image is not public).

import assert from 'node:assert/strict';
import { createPrivateKey, generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, beforeEach, describe, it } from 'node:test';
import {
  DPOP_SIGNING_ALGS, JWE_DECRYPT_FAILED, JwsSigningKey, OidcError, PQ_JWE_ALGS, RelyingParty, SIGNING_ALGS,
  SUPPORTED_JWE_ALGS, SUPPORTED_JWE_ENCS, checkEncryptionKey, decryptCompactJwe, generateEncryptionKey, resolveConfig,
} from '../src/index.ts';
import { loadPrivateKey } from '../src/client-auth.ts';
import { verifyJws, type Jwk } from '../src/ssf/jws.ts';
import { CLIENT, config, signIn, startProvider, type Stub } from './stub-provider.ts';

/** A 1024-bit RSA key, committed as a fixture: the library must refuse it (and nothing here makes one). */
const WEAK_RSA_PEM = readFileSync(new URL('./fixtures/weak-rsa-1024.pem', import.meta.url), 'utf8');

const rejectsWith = (code: string, pattern: RegExp) => (err: unknown) =>
  err instanceof OidcError && err.code === code && pattern.test(err.message);

/** The 23 asymmetric JWS algorithms iya-sts accepts for DPoP and client assertions (OUTBOUND_SPEC.md section 1.1). */
const IYA_STS_ASYMMETRIC = [
  'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA',
  'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s',
  'ML-DSA-44-ES256', 'ML-DSA-65-ES256', 'ML-DSA-65-ES384', 'ML-DSA-87-ES384', 'ML-DSA-44-Ed25519', 'ML-DSA-65-Ed25519', 'ML-DSA-87-Ed448',
];

const artifacts = process.env.OUTBOUND_ARTIFACTS_DIR;
if (artifacts) mkdirSync(artifacts, { recursive: true });
function artifact(name: string, body: Record<string, unknown>): void {
  if (!artifacts) return;
  // In product mode iya-sts takes ES256K only where the realm lists it (OUTBOUND_SPEC.md section 2).
  if (body.alg === 'ES256K') {
    delete body.expect;
    body.expect_by_mode = { development: 'accepted', product: 'refused' };
  }
  writeFileSync(join(artifacts, `${name}.json`), JSON.stringify(body, null, 2));
}

const keys = new Map<string, { key: JwsSigningKey; privateJwk: Jwk }>();
const keyFor = (alg: string) => {
  if (!keys.has(alg)) keys.set(alg, JwsSigningKey.generate(alg, `client-${alg.toLowerCase()}`));
  return keys.get(alg)!;
};

describe('signing', () => {
  it('offers every asymmetric algorithm iya-sts accepts, and nothing else', () => {
    assert.deepEqual([...SIGNING_ALGS].sort(), [...IYA_STS_ASYMMETRIC].sort());
    assert.deepEqual([...DPOP_SIGNING_ALGS].sort(), [...IYA_STS_ASYMMETRIC].sort());
  });

  for (const alg of IYA_STS_ASYMMETRIC) {
    it(`signs ${alg}, and the library's verifier accepts it`, async () => {
      const { key, privateJwk } = keyFor(alg);
      const rsa = /^(RS|PS)/.test(alg);
      const signer = rsa ? JwsSigningKey.load(privateJwk, { alg }) : key;
      assert.equal(signer.alg, alg);
      const token = signer.sign({ typ: 'JWT', kid: 'k' }, { iss: CLIENT });
      const verified = await verifyJws(token, [{ ...signer.publicJwk, kid: 'k' }], { algorithms: [alg] });
      assert.equal(verified.payload.iss, CLIENT);
      // A tampered signature does not verify.
      const parts = token.split('.');
      const sig = Buffer.from(parts[2]!, 'base64url');
      sig[10] ^= 1;
      await assert.rejects(async () => verifyJws(`${parts[0]}.${parts[1]}.${sig.toString('base64url')}`, [{ ...signer.publicJwk, kid: 'k' }], { algorithms: [alg] }));
      // The private JWK loads back to the same public key.
      assert.deepEqual(JwsSigningKey.load(privateJwk, rsa ? { alg } : {}).publicJwk.kty, signer.publicJwk.kty);
    });
  }

  it('takes the algorithm from the key: EC by curve OID (secp256k1 is ES256K), Ed448 EdDSA, AKP its alg', () => {
    const pem = (type: string, options: object = {}) =>
      generateKeyPairSync(type as 'ec', options as never).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    assert.equal(JwsSigningKey.load(pem('ec', { namedCurve: 'secp256k1' })).alg, 'ES256K');
    assert.equal(JwsSigningKey.load(pem('ec', { namedCurve: 'P-521' })).alg, 'ES512');
    assert.equal(JwsSigningKey.load(pem('ed448')).alg, 'EdDSA');
    assert.equal(JwsSigningKey.load(pem('ml-dsa-87')).alg, 'ML-DSA-87');
    assert.equal(JwsSigningKey.load(pem('slh-dsa-shake-128s')).alg, 'SLH-DSA-SHAKE-128s');
    assert.equal(JwsSigningKey.load(pem('rsa', { modulusLength: 2048 })).alg, 'RS256');
    assert.deepEqual(JwsSigningKey.load(pem('rsa', { modulusLength: 2048 })).algorithms, ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512']);
  });

  it('refuses a brainpool key, an X25519 or X448 key, an RSA key under 2048 bits, an SLH-DSA set it does not sign, and an alg the key does not fit', () => {
    const pem = (type: string, options: object = {}) =>
      generateKeyPairSync(type as 'ec', options as never).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    assert.throws(() => JwsSigningKey.load(pem('ec', { namedCurve: 'brainpoolP256r1' })), /brainpoolP256r1/);
    assert.throws(() => JwsSigningKey.load(pem('x25519')), /key agreement/);
    assert.throws(() => JwsSigningKey.load(pem('x448')), /key agreement/);
    assert.throws(() => JwsSigningKey.load(WEAK_RSA_PEM), /at least 2048/);
    assert.throws(() => JwsSigningKey.load(pem('slh-dsa-sha2-128f')), /does not sign with/);
    assert.throws(() => JwsSigningKey.load(pem('ec', { namedCurve: 'P-256' }), { alg: 'ES384' }), /not ES384/);
    assert.throws(() => JwsSigningKey.load(pem('ml-dsa-44'), { alg: 'ML-DSA-65' }), /not ML-DSA-65/);
  });

  it('signs the -03 composite form with a key in the -03 layout (x || y, bare scalar)', async () => {
    const { privateJwk } = JwsSigningKey.generate('ML-DSA-44-ES256');
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }) as Jwk;
    const ml = Buffer.from(String(privateJwk.priv), 'base64url').subarray(0, 32);
    const mlPub = Buffer.from(String(privateJwk.pub), 'base64url').subarray(0, 1312);
    const xy = Buffer.concat([Buffer.from(String(ec.x), 'base64url'), Buffer.from(String(ec.y), 'base64url')]);
    const old = JwsSigningKey.load({
      kty: 'AKP', alg: 'ML-DSA-44-ES256',
      priv: Buffer.concat([ml, Buffer.from(String(ec.d), 'base64url')]).toString('base64url'),
      pub: Buffer.concat([mlPub, xy]).toString('base64url'),
    });
    const token = old.sign({ kid: 'k' }, { a: 1 });
    // ML-DSA-44 2420 octets plus r || s 64.
    assert.equal(Buffer.from(token.split('.')[2]!, 'base64url').length, 2420 + 64);
    await verifyJws(token, [{ ...old.publicJwk, kid: 'k' }], { algorithms: ['ML-DSA-44-ES256'] });
  });
});

describe('DPoP and private_key_jwt against a provider', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startProvider(); });
  after(async () => { await stub.close(); });
  beforeEach(() => { stub.reset(); });

  for (const alg of IYA_STS_ASYMMETRIC) {
    it(`signs DPoP proofs with ${alg}${alg === 'EdDSA' ? ' (Ed25519)' : ''}`, async () => {
      stub.dpop = true;
      stub.dpopAlgs = [...IYA_STS_ASYMMETRIC];
      const { privateJwk } = keyFor(alg);
      const rp = await RelyingParty.create(config(stub, { dpop: 'always', dpopKeyPem: JSON.stringify(privateJwk), dpopAlg: alg }));
      const { login } = await signIn(rp);
      assert.equal(stub.proofs.at(-1)?.jkt, rp.dpopThumbprint);
      const proof = await rp.dpopProof('POST', 'https://as.example.test/oauth2/token');
      assert.equal(JSON.parse(Buffer.from(proof.split('.')[0]!, 'base64url').toString()).alg, alg);
      artifact(`dpop--${alg}`, { kind: 'dpop', alg, htm: 'POST', htu: 'https://as.example.test/oauth2/token', proof, expect: 'accepted' });
      const withToken = await rp.dpopProof('GET', 'https://rs.example.test/api', login.accessToken);
      artifact(`dpop--${alg}--with-ath`, { kind: 'dpop', alg, htm: 'GET', htu: 'https://rs.example.test/api', access_token: login.accessToken, proof: withToken, expect: 'accepted' });
    });

    it(`signs private_key_jwt client assertions with ${alg}`, async () => {
      const { key, privateJwk } = keyFor(alg);
      stub.clientJwks = [{ ...key.publicJwk, use: 'sig' }];
      stub.tokenAuthAlgs = [...IYA_STS_ASYMMETRIC];
      const rp = await RelyingParty.create(config(stub, {
        tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: JSON.stringify(privateJwk), privateKeyAlg: alg,
      }));
      await signIn(rp);
      assert.deepEqual(stub.assertionAlgs, [alg]);
      const signed = loadPrivateKey(JSON.stringify(privateJwk), alg);
      const now = Math.floor(Date.now() / 1000);
      const assertion = signed.sign({ typ: 'JWT', kid: signed.publicJwk.kid }, {
        iss: 'outbound-client', sub: 'outbound-client', aud: 'https://as.example.test', jti: randomUUID(), iat: now, exp: now + 60,
      });
      artifact(`client-assertion--${alg}`, {
        kind: 'client_assertion', alg, method: 'private_key_jwt', client_id: 'outbound-client',
        client_jwks: { keys: [{ ...signed.publicJwk, use: 'sig' }] },
        audiences: ['https://as.example.test', 'https://as.example.test/oauth2/token'], assertion, expect: 'accepted',
      });
    });
  }

  it('signs private_key_jwt client assertions with EdDSA on Ed448 (iya-sts accepts it there)', async () => {
    const pem = generateKeyPairSync('ed448').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const key = JwsSigningKey.load(pem);
    stub.clientJwks = [{ ...key.publicJwk, use: 'sig' }];
    const rp = await RelyingParty.create(config(stub, { tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: pem }));
    await signIn(rp);
    assert.deepEqual(stub.assertionAlgs, ['EdDSA']);
    const now = Math.floor(Date.now() / 1000);
    const assertion = key.sign({ typ: 'JWT', kid: 'client-ed448' }, { iss: 'outbound-client', sub: 'outbound-client', aud: 'https://as.example.test', jti: randomUUID(), iat: now, exp: now + 60 });
    artifact('client-assertion--EdDSA-ed448', {
      kind: 'client_assertion', alg: 'EdDSA', method: 'private_key_jwt', client_id: 'outbound-client',
      client_jwks: { keys: [{ ...key.publicJwk, kid: 'client-ed448', use: 'sig' }] },
      audiences: ['https://as.example.test', 'https://as.example.test/oauth2/token'], assertion, expect: 'accepted',
    });
  });

  it('refuses a DPoP key on Ed448 (rcbj/iya-sts#2708), and a dpopAlg the provider does not list when dpop is always', async () => {
    stub.dpop = true;
    stub.dpopAlgs = ['ES256'];
    const realEd448 = generateKeyPairSync('ed448').privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    await assert.rejects(() => RelyingParty.create(config(stub, { dpopKeyPem: realEd448 })), rejectsWith('config', /iya-sts#2708/));
    await assert.rejects(() => RelyingParty.create(config(stub, { dpop: 'always', dpopAlg: 'ML-DSA-65' })), rejectsWith('discovery', /ML-DSA-65/));
    // auto: the provider does not take the algorithm, so no DPoP at all.
    const rp = await RelyingParty.create(config(stub, { dpopAlg: 'ML-DSA-65' }));
    assert.equal(rp.usesDpop, false);
  });

  it('checks privateKeyAlg against the key and against token_endpoint_auth_signing_alg_values_supported', async () => {
    const { key, privateJwk } = keyFor('ES256');
    stub.clientJwks = [{ ...key.publicJwk, use: 'sig' }];
    stub.tokenAuthAlgs = ['RS256', 'PS256'];
    const base = { tokenEndpointAuthMethod: 'private_key_jwt' as const, privateKeyPem: JSON.stringify(privateJwk) };
    await assert.rejects(() => RelyingParty.create(config(stub, base)), rejectsWith('discovery', /does not accept ES256/));
    await assert.rejects(() => RelyingParty.create(config(stub, { ...base, privateKeyAlg: 'ES384' })), rejectsWith('config', /not ES384/));
    stub.tokenAuthAlgs = undefined;
    await RelyingParty.create(config(stub, base));
    await assert.rejects(() => RelyingParty.create(config(stub, { ...base, privateKeyPem: WEAK_RSA_PEM })), rejectsWith('config', /2048/));
    // An RSA key chooses PS384 by the alg option (that branch is reachable).
    const rsa = keyFor('PS384');
    stub.clientJwks = [{ ...rsa.key.publicJwk, use: 'sig' }];
    const rp = await RelyingParty.create(config(stub, { tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: JSON.stringify(rsa.privateJwk), privateKeyAlg: 'PS384' }));
    await signIn(rp);
    assert.deepEqual(stub.assertionAlgs, ['PS384']);
  });
});

interface JweVector {
  file: string;
  alg: string;
  enc: string | null;
  jwe: string;
  plaintext: string;
  recipient_private_jwk: Jwk;
  expect?: string;
  expect_by_mode?: { development: string; product: string };
  as_signing_jwk?: Jwk;
}

const jweDir = new URL('./fixtures/outbound-jwe/', import.meta.url);
const jweVectors: JweVector[] = readdirSync(jweDir).filter((f) => f.endsWith('.json'))
  .map((file) => ({ ...JSON.parse(readFileSync(new URL(file, jweDir), 'utf8')), file }) as JweVector);
const isCbc = (enc: string | null) => !!enc && enc.includes('CBC');

describe('decryption: iya-sts JWE vectors', () => {
  const valid = jweVectors.filter((v) => !v.file.includes('wrong-key'));
  const wrong = jweVectors.filter((v) => v.file.includes('wrong-key'));

  it('has the vectors', () => {
    assert.ok(valid.length >= 66, `${valid.length} valid vectors`);
    assert.ok(wrong.length >= 60, `${wrong.length} wrong-key vectors`);
  });

  for (const v of valid) {
    it(`decrypts ${v.file}`, async () => {
      const opened = await decryptCompactJwe(v.jwe, [v.recipient_private_jwk], { allowCbc: isCbc(v.enc) });
      assert.equal(opened.plaintext.toString('utf8'), v.plaintext);
      if (isCbc(v.enc)) {
        // CBC only with the explicit opt-in (iya-sts's crypto.allowCbcJwe).
        await assert.rejects(() => decryptCompactJwe(v.jwe, [v.recipient_private_jwk]), rejectsWith('decryption', /allowCbc|does not decrypt/));
      }
      if (v.as_signing_jwk) {
        // Nested: the inner ID Token verifies with the existing verifier.
        const inner = await verifyJws(opened.plaintext.toString('utf8'), [v.as_signing_jwk], { algorithms: [String(v.as_signing_jwk.alg)], what: 'the ID token' });
        assert.equal(inner.header.alg, 'ML-DSA-65');
      }
    });
  }

  for (const v of wrong) {
    it(`refuses ${v.file} with the uniform error`, async () => {
      await assert.rejects(() => decryptCompactJwe(v.jwe, [v.recipient_private_jwk], { allowCbc: true }),
        (err: unknown) => err instanceof OidcError && err.code === 'decryption' && err.message === JWE_DECRYPT_FAILED);
    });
  }

  it('every alg and enc this library decrypts has a passing vector', async () => {
    const algs = new Set<string>();
    const encs = new Set<string>();
    for (const v of valid) {
      await decryptCompactJwe(v.jwe, [v.recipient_private_jwk], { allowCbc: true });
      algs.add(v.alg);
      if (v.enc) encs.add(v.enc);
    }
    // RSA-OAEP (SHA-1) has no iya-sts vector; it is proved by a round trip below.
    const missing = SUPPORTED_JWE_ALGS.filter((a) => !algs.has(a) && a !== 'RSA-OAEP');
    assert.deepEqual(missing, []);
    assert.deepEqual(SUPPORTED_JWE_ENCS.filter((e) => !encs.has(e)), []);
  });

  it('tampering, zip, crit, RSA1_5 and dir are refused', async () => {
    const v = valid.find((x) => x.alg === 'ML-KEM-768' && x.enc === 'A256GCM')!;
    const parts = v.jwe.split('.');
    const ct = Buffer.from(parts[3]!, 'base64url');
    ct[0] ^= 1;
    await assert.rejects(() => decryptCompactJwe([parts[0], parts[1], parts[2], ct.toString('base64url'), parts[4]].join('.'), [v.recipient_private_jwk]),
      (err: unknown) => err instanceof OidcError && err.message === JWE_DECRYPT_FAILED);
    const header = (extra: object) => Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(parts[0]!, 'base64url').toString()), ...extra })).toString('base64url');
    await assert.rejects(() => decryptCompactJwe([header({ zip: 'DEF' }), ...parts.slice(1)].join('.'), [v.recipient_private_jwk]), /zip/);
    await assert.rejects(() => decryptCompactJwe([header({ crit: ['x'] }), ...parts.slice(1)].join('.'), [v.recipient_private_jwk]), /crit/);
    await assert.rejects(() => decryptCompactJwe([header({ alg: 'RSA1_5' }), ...parts.slice(1)].join('.'), [v.recipient_private_jwk]), /RSA1_5/);
    await assert.rejects(() => decryptCompactJwe([header({ alg: 'dir' }), ...parts.slice(1)].join('.'), [v.recipient_private_jwk]), /dir/);
  });
});

describe('decryption: this client\'s encryption keys', () => {
  for (const alg of SUPPORTED_JWE_ALGS) {
    it(`generates a ${alg} key whose public half has nothing private`, () => {
      const { privateJwk, publicJwk } = generateEncryptionKey(alg, `enc-${alg}`);
      assert.equal(publicJwk.use, 'enc');
      assert.equal(publicJwk.kid, `enc-${alg}`);
      for (const m of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'priv']) assert.equal(publicJwk[m], undefined);
      if (publicJwk.kty === 'AKP') assert.equal(publicJwk.alg, alg);
      assert.ok(checkEncryptionKey(privateJwk).includes(alg));
    });
  }

  it('refuses an RSA encryption key under 2048 bits and an AKP key whose pub does not match', () => {
    assert.throws(() => checkEncryptionKey({ ...(createPrivateKey(WEAK_RSA_PEM).export({ format: 'jwk' }) as Jwk), kid: 'small' }), /2048/);
    const a = generateEncryptionKey('ML-KEM-768').privateJwk;
    const b = generateEncryptionKey('ML-KEM-768').privateJwk;
    assert.throws(() => checkEncryptionKey({ ...a, pub: b.pub }), /does not match/);
  });

  it('lists the post-quantum algs it decrypts', () => {
    assert.ok(PQ_JWE_ALGS.includes('HPKE-10') && PQ_JWE_ALGS.includes('ML-KEM-1024+A256KW') && !PQ_JWE_ALGS.includes('HPKE-0'));
  });
});

describe('a sign-in with an encrypted ID Token and UserInfo', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startProvider(); });
  after(async () => { await stub.close(); });
  beforeEach(() => { stub.reset(); });

  for (const [alg, enc] of [['ML-KEM-768+A192KW', 'A256GCM'], ['ML-KEM-1024', 'A128GCM'], ['RSA-OAEP-256', 'A256GCM'], ['RSA-OAEP', 'A128GCM'], ['ECDH-ES+A256KW', 'A256GCM'], ['ECDH-ES', 'A128CBC-HS256']] as const) {
    it(`opens ${alg} / ${enc}, verifies the signed token inside, and keeps it for id_token_hint`, async () => {
      const { privateJwk, publicJwk } = generateEncryptionKey(alg, 'client-enc');
      stub.encryptTo = { jwk: publicJwk, alg, enc };
      stub.userinfoJwt = true;
      const cbc = enc.includes('CBC');
      const rp = await RelyingParty.create(config(stub, { encryptionKeys: [privateJwk], ...(cbc ? { allowCbcJwe: true } : {}) }));
      assert.deepEqual(rp.encryptionJwks, { keys: [publicJwk] });
      const { login } = await signIn(rp);
      assert.equal(login.subject, 'user-1');
      assert.equal(login.idToken.split('.').length, 3);
      const info = await rp.userinfo(login.accessToken, login.subject);
      assert.equal(info.sub, 'user-1');
      if (cbc) {
        const strict = await RelyingParty.create(config(stub, { encryptionKeys: [privateJwk] }));
        await assert.rejects(() => signIn(strict), rejectsWith('decryption', /allowCbc|does not decrypt/));
      }
    });
  }

  it('refuses an encrypted ID Token without encryption keys, with the wrong key, and an unsigned one inside', async () => {
    const { privateJwk, publicJwk } = generateEncryptionKey('ML-KEM-512', 'client-enc');
    stub.encryptTo = { jwk: publicJwk, alg: 'ML-KEM-512', enc: 'A256GCM' };
    const none = await RelyingParty.create(config(stub));
    await assert.rejects(() => signIn(none), rejectsWith('decryption', /no encryptionKeys/));
    const other = generateEncryptionKey('ML-KEM-512', 'client-enc').privateJwk;
    const wrong = await RelyingParty.create(config(stub, { encryptionKeys: [other] }));
    await assert.rejects(() => signIn(wrong), (err: unknown) => err instanceof OidcError && err.code === 'decryption' && err.message === JWE_DECRYPT_FAILED);
    const rp = await RelyingParty.create(config(stub, { encryptionKeys: [privateJwk] }));
    await signIn(rp);
    // An unsigned (alg none) ID Token inside the JWE is refused: encryption is no substitute for a signature.
    stub.unsignedIdToken = true;
    await assert.rejects(() => signIn(rp), rejectsWith('signature', /none/));
  });

  it('reads encryptionKeys and allowCbcJwe from a configuration file', () => {
    const { privateJwk } = generateEncryptionKey('HPKE-10', 'x');
    const file = { metadataUrl: 'https://localhost:8081/.well-known/openid-configuration', client_id: CLIENT, clientSecret: 's', redirectUri: 'http://localhost:3000/callback' };
    const resolved = resolveConfig({ ...file, encryptionKeys: JSON.stringify({ keys: [privateJwk] }), allowCbcJwe: true }, '/');
    assert.deepEqual(resolved.encryptionKeys, [privateJwk]);
    assert.equal(resolved.allowCbcJwe, true);
    assert.throws(() => resolveConfig({ ...file, encryptionKeys: '[]' }, '/'), /non-empty/);
  });
});
