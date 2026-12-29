// Decrypting a compact JWE (RFC 7516) that the provider encrypted to this client: an ID Token, a
// signed UserInfo response. This module is the POLICY, the same whoever does the cryptography.
//
// Key management:
//   RSA-OAEP, RSA-OAEP-256 (RFC 7518 section 4.3), RSA keys of 2048 bits or more;
//   ECDH-ES, ECDH-ES+A128KW/A192KW/A256KW (RFC 7518 section 4.6; P-256/384/521, X25519, X448);
//   ML-KEM-512/768/1024 direct and ML-KEM-512+A128KW, -768+A192KW, -1024+A256KW
//     (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: header `ek`, KMAC256 key derivation);
//   HPKE-0 to HPKE-16 Integrated, and HPKE-n-KE except HPKE-4-KE and HPKE-6-KE
//     (draft-ietf-jose-hpke-encrypt-22, RFC 9180, draft-ietf-hpke-pq; X-Wing, MLKEM768-P256,
//     MLKEM1024-P384 and pure ML-KEM).
// Content: A128GCM, A192GCM, A256GCM; A128CBC-HS256, A192CBC-HS384, A256CBC-HS512 only when the
// caller opts in (`allowCbc`). `RSA1_5`, `dir`, symmetric key wrap, PBES2 and `zip` are refused.
//
// Who decrypts is jose/algorithms.ts's choice: `jose` (jose/standard.ts) for RSA-OAEP and ECDH-ES on
// the P curves and X25519, this library's own code (jose/iya-jwe.ts) for ECDH-ES on X448, ML-KEM and
// HPKE. The policy here (allowed alg and enc, the CBC opt-in, zip, crit, the key that fits, RSA of
// 2048 bits, no private member in `epk`) is applied before either is asked.
//
// Every failure after the header is parsed (a wrong key, a bad tag, a malformed key or ciphertext)
// is the one error JWE_DECRYPT_FAILED, so the answer reveals nothing about where it failed.

import { constants, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, randomBytes } from 'node:crypto';
import { OidcError } from './errors.ts';
import { JWE_ENCRYPTIONS, jweProvider } from './jose/algorithms.ts';
import { isStrictBase64url, nonStrictJwkMember } from './jose/base64url.ts';
import {
  CURVES, ECDH_KW, ENCS, HPKE, ML_KEM_ALGS, NO_KE, aesKwWrap, ascii, b64u, concatKdf, expandHybrid, hpkeBase, hpkeKey,
  mlKemFromSeed, mlKemKdf, rawPublic, sealContent, type EncJwk,
} from './jose/iya-jwe.ts';
import { iyaProvider } from './jose/iya.ts';
import type { JoseProvider } from './jose/provider.ts';
import { standardProvider } from './jose/standard.ts';

export type { EncJwk } from './jose/iya-jwe.ts';
export { mlKemKdf } from './jose/iya-jwe.ts';

/** The one message every decryption failure carries. */
export const JWE_DECRYPT_FAILED = 'the JWE could not be decrypted';

const failed = (cause?: unknown): OidcError => new OidcError('decryption', JWE_DECRYPT_FAILED, cause === undefined ? undefined : { cause });
const refuse = (message: string): OidcError => new OidcError('decryption', message);

/** The content encryption algorithms (`enc`) this module opens; the CBC ones only with `allowCbc`. */
export const SUPPORTED_JWE_ENCS: readonly string[] = JWE_ENCRYPTIONS;
export const GCM_JWE_ENCS: readonly string[] = Object.freeze(['A128GCM', 'A192GCM', 'A256GCM']);

const PROVIDERS: Record<string, JoseProvider> = { standard: standardProvider, iya: iyaProvider };

/** The private members an `epk` must never carry. */
const EPK_PRIVATE = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv'];

// ---------------------------------------------------------------------------------------------
// The algorithms

const RSA_ALGS: Record<string, string> = { 'RSA-OAEP': 'sha1', 'RSA-OAEP-256': 'sha256' };

/** Every key management algorithm (`alg`) this module opens. */
export const SUPPORTED_JWE_ALGS: readonly string[] = Object.freeze([
  ...Object.keys(RSA_ALGS),
  'ECDH-ES', ...Object.keys(ECDH_KW),
  ...Object.keys(ML_KEM_ALGS),
  ...Object.keys(HPKE),
  ...Object.keys(HPKE).filter((a) => !NO_KE.has(a)).map((a) => `${a}-KE`),
]);

/** The post-quantum ones: offered by iya-sts only with `keys.offerKemEncryption` on. */
export const PQ_JWE_ALGS: readonly string[] = Object.freeze(SUPPORTED_JWE_ALGS.filter((a) => a.startsWith('ML-KEM') || /^HPKE-(8|9|1\d)(-KE)?$/.test(a)));

/** The key type a JWE alg needs: what {@link generateEncryptionKey} makes and what a JWK must be. */
function keyFits(alg: string, jwk: EncJwk): boolean {
  if (jwk.use !== undefined && jwk.use !== 'enc') return false;
  if (RSA_ALGS[alg]) return jwk.kty === 'RSA' && (jwk.alg === undefined || jwk.alg === alg);
  if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    return (jwk.kty === 'EC' && !!CURVES[String(jwk.crv)] || jwk.kty === 'OKP' && (jwk.crv === 'X25519' || jwk.crv === 'X448'))
      && (jwk.alg === undefined || jwk.alg === alg);
  }
  // An AKP key serves exactly its own alg (an ML-KEM-768 key does not serve ML-KEM-768+A192KW).
  if (ML_KEM_ALGS[alg]) return jwk.kty === 'AKP' && jwk.alg === alg;
  const h = hpkeBase(alg);
  if (h) {
    const kem = HPKE[h.base]!.kem;
    if (kem.kind === 'dh-ec') return jwk.kty === 'EC' && jwk.crv === kem.crv && (jwk.alg === undefined || jwk.alg === alg);
    if (kem.kind === 'dh-x') return jwk.kty === 'OKP' && jwk.crv === kem.crv && (jwk.alg === undefined || jwk.alg === alg);
    return jwk.kty === 'AKP' && jwk.alg === alg;
  }
  return false;
}

export interface DecryptOptions {
  /** The key management algorithms to accept. Default: every one in {@link SUPPORTED_JWE_ALGS}. */
  algorithms?: readonly string[];
  /** The content encryption algorithms to accept. Default: the GCM ones. */
  encryptions?: readonly string[];
  /** Accept A128CBC-HS256, A192CBC-HS384 and A256CBC-HS512 (off by default; iya-sts's crypto.allowCbcJwe). */
  allowCbc?: boolean;
  /** What is decrypted, for messages: `the ID token`. */
  what?: string;
}

export interface DecryptedJwe {
  header: Record<string, unknown>;
  plaintext: Buffer;
  /** The key that opened it. */
  kid?: string;
}

/** Whether a token is a compact JWE (five segments) rather than a JWS. */
export const isCompactJwe = (token: string): boolean => token.split('.').length === 5;

/**
 * Decrypts a compact JWE with one of this client's private encryption keys (JWKs with `d` or `priv`).
 * The `kid`, when present and matching, narrows the keys tried; otherwise every key that fits the
 * alg is tried. Unsupported or refused algorithms are named; every other failure is {@link JWE_DECRYPT_FAILED}.
 */
export async function decryptCompactJwe(token: string, keys: readonly EncJwk[], options: DecryptOptions = {}): Promise<DecryptedJwe> {
  const what = options.what ?? 'the token';
  const parts = token.split('.');
  if (parts.length !== 5) throw refuse(`${what} is not a compact JWE`);
  const [h, ek, ivs, cts, tags] = parts as [string, string, string, string, string];
  let header: Record<string, unknown>;
  try {
    header = JSON.parse(b64u(h).toString('utf8')) as Record<string, unknown>;
  } catch {
    throw refuse(`${what}'s JWE header is not JSON`);
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) throw refuse(`${what}'s JWE header is not a JSON object`);
  const alg = String(header.alg ?? '');
  if (header.zip !== undefined) throw refuse(`${what} is compressed (zip), which this client refuses`);
  if (header.crit !== undefined) throw refuse(`${what}'s JWE header has a crit member this client does not understand`);
  const accepted = options.algorithms ?? SUPPORTED_JWE_ALGS;
  if (!SUPPORTED_JWE_ALGS.includes(alg) || !accepted.includes(alg)) {
    throw refuse(`${what} is encrypted with ${alg || '(no alg)'}, which this client does not decrypt`);
  }
  const hp = hpkeBase(alg);
  const integrated = !!hp && !hp.ke;
  let enc: string | undefined;
  if (integrated) {
    if (header.enc !== undefined) throw refuse(`${what} uses integrated ${alg}, which has no enc`);
  } else {
    enc = String(header.enc ?? '');
    const encs = options.encryptions ?? (options.allowCbc ? SUPPORTED_JWE_ENCS : GCM_JWE_ENCS);
    const content = Object.hasOwn(ENCS, enc) ? ENCS[enc] : undefined;
    if (!content || !encs.includes(enc)) throw refuse(`${what}'s content is encrypted with ${enc || '(no enc)'}, which this client does not decrypt`);
    if (content.kind === 'cbc' && !options.allowCbc) throw refuse(`${what} uses ${enc}; CBC content encryption is accepted only with allowCbc`);
  }
  const fitting = keys.filter((k) => keyFits(alg, k));
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  const byKid = kid ? fitting.filter((k) => k.kid === kid) : [];
  const candidates = byKid.length ? byKid : fitting;
  if (!candidates.length) throw failed();
  const aad = ascii(h);
  let encryptedKey: Buffer, iv: Buffer, ciphertext: Buffer, tag: Buffer;
  try {
    encryptedKey = b64u(ek); iv = b64u(ivs); ciphertext = b64u(cts); tag = b64u(tags);
  } catch {
    throw failed();
  }
  // Header members that are base64url (the KEM ciphertext, PartyU/PartyV, the epk's coordinates)
  // are decoded strictly, whoever would decrypt it.
  for (const m of ['ek', 'apu', 'apv']) if (header[m] !== undefined && !isStrictBase64url(header[m])) throw failed();
  if (header.epk !== undefined && (!header.epk || typeof header.epk !== 'object' || nonStrictJwkMember(header.epk as Record<string, unknown>))) throw failed();
  // ECDH-ES: an epk with a private member is refused, whoever would decrypt it.
  if ((alg === 'ECDH-ES' || ECDH_KW[alg]) && header.epk && typeof header.epk === 'object'
    && EPK_PRIVATE.some((m) => m in (header.epk as Record<string, unknown>))) throw failed();
  for (const jwk of candidates) {
    try {
      if (nonStrictJwkMember(jwk)) throw failed();
      if (jwk.kty === 'RSA' && (createPrivateKey({ key: jwk as never, format: 'jwk' }).asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw failed();
      const name = jweProvider(alg, jwk.crv);
      if (!name) throw failed();
      const plaintext = await PROVIDERS[name]!.decrypt({ alg, enc, token, header, encryptedKey, iv, ciphertext, tag, aad, jwk });
      return { header, plaintext, ...(jwk.kid ? { kid: jwk.kid } : {}) };
    } catch {
      // The next key, and in the end the one uniform error.
    }
  }
  throw failed();
}

// ---------------------------------------------------------------------------------------------
// This client's encryption keys

export interface EncryptionKeyPair {
  /** The private JWK, to keep secret (`d` or `priv`). */
  privateJwk: EncJwk;
  /** The public JWK to register in the client's `jwks`: `use: "enc"`, `kid`, and `alg` where the key serves one alg. */
  publicJwk: EncJwk;
}

const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv'];

/** The public half of a private encryption JWK. */
export function publicEncryptionJwk(jwk: EncJwk): EncJwk {
  const out: EncJwk = { kty: jwk.kty };
  for (const [k, v] of Object.entries(jwk)) if (!PRIVATE_MEMBERS.includes(k)) out[k] = v;
  return out;
}

/**
 * A new private encryption key for one JWE alg, with its public JWK. RSA-OAEP* make RSA-3072;
 * ECDH-ES* P-256; HPKE-0..7 their suite's curve; ML-KEM-* and HPKE-8..16 an AKP key bound to the alg.
 */
export function generateEncryptionKey(alg: string, kid?: string): EncryptionKeyPair {
  if (!SUPPORTED_JWE_ALGS.includes(alg)) throw refuse(`${alg} is not a JWE algorithm this client decrypts`);
  let priv: EncJwk;
  const hp = hpkeBase(alg);
  if (RSA_ALGS[alg]) {
    priv = generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey.export({ format: 'jwk' }) as EncJwk;
  } else if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    priv = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'jwk' }) as EncJwk;
  } else if (ML_KEM_ALGS[alg]) {
    priv = { ...(generateKeyPairSync(ML_KEM_ALGS[alg]!.type as 'ml-kem-768').privateKey.export({ format: 'jwk' }) as EncJwk), alg };
  } else {
    const kem = HPKE[hp!.base]!.kem;
    if (kem.kind === 'dh-ec') {
      priv = generateKeyPairSync('ec', { namedCurve: kem.crv }).privateKey.export({ format: 'jwk' }) as EncJwk;
    } else if (kem.kind === 'dh-x') {
      priv = generateKeyPairSync(kem.crv.toLowerCase() as 'x25519').privateKey.export({ format: 'jwk' }) as EncJwk;
    } else if (kem.kind === 'ml-kem') {
      const j = generateKeyPairSync(kem.type as 'ml-kem-768').privateKey.export({ format: 'jwk' }) as EncJwk;
      priv = { kty: 'AKP', pub: j.pub, priv: j.priv };
    } else {
      const seed = randomBytes(32);
      const { ml, tradPub } = expandHybrid(kem, seed);
      priv = { kty: 'AKP', pub: Buffer.concat([rawPublic(ml), tradPub]).toString('base64url'), priv: seed.toString('base64url') };
    }
    priv.alg = alg;
  }
  delete priv.ext;
  delete priv.key_ops;
  priv.use = 'enc';
  priv.kid = kid ?? `enc-${alg.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-${randomBytes(6).toString('base64url')}`;
  checkEncryptionKey(priv);
  return { privateJwk: priv, publicJwk: publicEncryptionJwk(priv) };
}

/**
 * Checks a private encryption JWK before use: it must hold a private key whose public half equals
 * the published one, RSA at least 2048 bits. Throws a message naming the key; returns the algs it serves.
 */
export function checkEncryptionKey(jwk: EncJwk): string[] {
  const name = jwk.kid ? `encryption key ${jwk.kid}` : 'an encryption key';
  if (!jwk || typeof jwk !== 'object') throw refuse(`${name} is not a JWK`);
  if (jwk.use !== undefined && jwk.use !== 'enc') throw refuse(`${name} has use ${String(jwk.use)}, not enc`);
  try {
    if (jwk.kty === 'RSA') {
      const k = createPrivateKey({ key: jwk as never, format: 'jwk' });
      const bits = k.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < 2048) throw refuse(`${name} is RSA-${bits}; at least 2048 bits are required`);
    } else if (jwk.kty === 'EC' || jwk.kty === 'OKP') {
      if (jwk.kty === 'OKP' && jwk.crv !== 'X25519' && jwk.crv !== 'X448') throw refuse(`${name} is an OKP ${String(jwk.crv)} key, not X25519 or X448`);
      if (jwk.kty === 'EC' && !CURVES[String(jwk.crv)]) throw refuse(`${name} is on ${String(jwk.crv)}; P-256, P-384 or P-521 is required`);
      createPrivateKey({ key: jwk as never, format: 'jwk' });
    } else if (jwk.kty === 'AKP') {
      const alg = String(jwk.alg ?? '');
      if (!keyFits(alg, jwk)) throw refuse(`${name} is an AKP key whose alg ${alg || '(none)'} is not a KEM this client decrypts`);
      let pub: Buffer;
      if (ML_KEM_ALGS[alg]) pub = rawPublic(mlKemFromSeed(ML_KEM_ALGS[alg]!.type, b64u(jwk.priv)));
      else pub = hpkeKey(hpkeBase(alg)!.base, jwk).pub;
      if (jwk.pub !== undefined && !pub.equals(b64u(jwk.pub))) throw refuse(`${name}'s pub does not match its private key`);
    } else {
      throw refuse(`${name} has kty ${String(jwk.kty)}`);
    }
  } catch (err) {
    if (err instanceof OidcError && err.message !== JWE_DECRYPT_FAILED) throw err;
    throw refuse(`${name} could not be read`);
  }
  return SUPPORTED_JWE_ALGS.filter((alg) => keyFits(alg, jwk));
}

// ---------------------------------------------------------------------------------------------
// Encryption, for tests only: what a provider does. Not exported from the package.

/** Encrypts `plaintext` to a public JWK. Test helper; the library itself encrypts nothing. */
export async function encryptCompactJweForTest(plaintext: Buffer, jwk: EncJwk, alg: string, enc?: string, extra: Record<string, unknown> = {}): Promise<string> {
  const hp = hpkeBase(alg);
  if (!hp && !ML_KEM_ALGS[alg] && !RSA_ALGS[alg] && alg !== 'ECDH-ES' && !ECDH_KW[alg]) throw new Error(`no test encryption for ${alg}`);
  const header: Record<string, unknown> = { alg, ...(hp && !hp.ke ? {} : { enc }), typ: 'JWT', ...(jwk.kid ? { kid: jwk.kid } : {}), ...extra };
  const content = enc ? ENCS[enc] : undefined;
  let cek: Buffer = content ? randomBytes(content.key) : Buffer.alloc(0);
  let encryptedKey: Buffer = Buffer.alloc(0);
  if (RSA_ALGS[alg]) {
    const { publicEncrypt } = await import('node:crypto');
    encryptedKey = publicEncrypt({ key: createPublicKey({ key: jwk as never, format: 'jwk' }), padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: RSA_ALGS[alg] }, cek);
  } else if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    const okp = jwk.kty === 'OKP';
    const eph = okp
      ? generateKeyPairSync(String(jwk.crv).toLowerCase() as 'x25519')
      : generateKeyPairSync('ec', { namedCurve: String(jwk.crv) as 'P-256' });
    const epk = createPublicKey(eph.privateKey).export({ format: 'jwk' }) as Record<string, unknown>;
    header.epk = okp ? { kty: 'OKP', crv: epk.crv, x: epk.x } : { kty: 'EC', crv: epk.crv, x: epk.x, y: epk.y };
    const z = diffieHellman({ privateKey: eph.privateKey, publicKey: createPublicKey({ key: jwk as never, format: 'jwk' }) });
    if (alg === 'ECDH-ES') cek = concatKdf(z, enc!, Buffer.alloc(0), Buffer.alloc(0), content!.key);
    else encryptedKey = aesKwWrap(concatKdf(z, alg, Buffer.alloc(0), Buffer.alloc(0), ECDH_KW[alg]!), cek);
  } else if (ML_KEM_ALGS[alg]) {
    const { encapsulate } = await import('node:crypto');
    const spec = ML_KEM_ALGS[alg]!;
    const pub = createPublicKey({ key: { kty: 'AKP', alg: spec.type.toUpperCase(), pub: jwk.pub } as never, format: 'jwk' });
    const { sharedKey, ciphertext } = encapsulate(pub) as unknown as { sharedKey: Buffer; ciphertext: Buffer };
    header.ek = Buffer.from(ciphertext).toString('base64url');
    if (spec.kw) encryptedKey = aesKwWrap(await mlKemKdf(Buffer.from(sharedKey), alg, spec.kw), cek);
    else cek = await mlKemKdf(Buffer.from(sharedKey), enc!, content!.key);
  } else {
    throw new Error('HPKE test encryption is not implemented; use the iya-sts vectors');
  }
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const sealed = sealContent(content!, cek, plaintext, ascii(h));
  return [h, encryptedKey.toString('base64url'), sealed.iv.toString('base64url'), sealed.ciphertext.toString('base64url'), sealed.tag.toString('base64url')].join('.');
}
