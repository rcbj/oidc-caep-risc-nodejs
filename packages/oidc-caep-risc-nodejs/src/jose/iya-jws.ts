// The `iya` JWS verifier: this library's own node:crypto code (OpenSSL 3.5, Node.js 24.8 and later),
// moved here unchanged from ssf/jws.ts and kept only for the algorithms algorithms.ts routes to it,
// which `jose` does not implement (or implements only on Node's experimental Web Crypto ML-DSA):
// ECDSA on secp256k1 (RFC 8812), EdDSA on Ed448 (RFC 8037), ML-DSA-44/65/87 (FIPS 204, RFC 9964 AKP
// keys, through node:crypto's KeyObject API), SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205, RFC 9964 AKP keys), and the composite ML-DSA
// algorithms of draft-ietf-jose-pq-composite-sigs (-07, and the two -03 kept: ML-DSA-65-Ed25519 and
// ML-DSA-87-Ed448), in both the -07 (0x04 point, DER signature) and -03 (x || y, r || s) ECDSA forms.
//
// The caller (ssf/jws.ts) has already chosen the key by kid and checked that it fits the algorithm.

import { createHash, createPublicKey, verify, type KeyObject } from 'node:crypto';

type Spec =
  | { family: 'ec'; hash: string; crv: string; size: number }
  | { family: 'eddsa' }
  | { family: 'pq'; type: string; oid: string; pub: number; sig: number }
  | { family: 'composite'; ml: Pq; label: string; prehash: (m: Buffer) => Buffer; trad: Trad };

interface Pq { type: string; oid: string; pub: number; sig: number }
type Trad = { kind: 'ec'; crv: string; hash: string; size: number } | { kind: 'ed'; crv: 'Ed25519' | 'Ed448'; pub: number; sig: number };

const ML_DSA_44: Pq = { type: 'ml-dsa-44', oid: '2.16.840.1.101.3.4.3.17', pub: 1312, sig: 2420 };
const ML_DSA_65: Pq = { type: 'ml-dsa-65', oid: '2.16.840.1.101.3.4.3.18', pub: 1952, sig: 3309 };
const ML_DSA_87: Pq = { type: 'ml-dsa-87', oid: '2.16.840.1.101.3.4.3.19', pub: 2592, sig: 4627 };
const SLH_SHA2: Pq = { type: 'slh-dsa-sha2-128s', oid: '2.16.840.1.101.3.4.3.20', pub: 32, sig: 7856 };
const SLH_SHAKE: Pq = { type: 'slh-dsa-shake-128s', oid: '2.16.840.1.101.3.4.3.26', pub: 32, sig: 7856 };

const P256: Trad = { kind: 'ec', crv: 'P-256', hash: 'sha256', size: 32 };
const P384: Trad = { kind: 'ec', crv: 'P-384', hash: 'sha384', size: 48 };
const ED25519: Trad = { kind: 'ed', crv: 'Ed25519', pub: 32, sig: 64 };
const ED448: Trad = { kind: 'ed', crv: 'Ed448', pub: 57, sig: 114 };

const sha256 = (m: Buffer) => createHash('sha256').update(m).digest();
const sha512 = (m: Buffer) => createHash('sha512').update(m).digest();
const shake256x64 = (m: Buffer) => createHash('shake256', { outputLength: 64 }).update(m).digest();

const composite = (ml: Pq, trad: Trad, label: string, prehash: (m: Buffer) => Buffer): Spec => ({ family: 'composite', ml, trad, label, prehash });

/** The algorithms this verifier does. `EdDSA` here is EdDSA on Ed448 only: Ed25519 is `jose`'s. */
const ALGS: Record<string, Spec> = {
  ES256K: { family: 'ec', hash: 'sha256', crv: 'secp256k1', size: 32 },
  EdDSA: { family: 'eddsa' },
  'ML-DSA-44': { family: 'pq', ...ML_DSA_44 },
  'ML-DSA-65': { family: 'pq', ...ML_DSA_65 },
  'ML-DSA-87': { family: 'pq', ...ML_DSA_87 },
  'SLH-DSA-SHA2-128s': { family: 'pq', ...SLH_SHA2 },
  'SLH-DSA-SHAKE-128s': { family: 'pq', ...SLH_SHAKE },
  'ML-DSA-44-ES256': composite(ML_DSA_44, P256, 'COMPSIG-MLDSA44-ECDSA-P256-SHA256', sha256),
  'ML-DSA-65-ES256': composite(ML_DSA_65, P256, 'COMPSIG-MLDSA65-ECDSA-P256-SHA512', sha512),
  'ML-DSA-65-ES384': composite(ML_DSA_65, P384, 'COMPSIG-MLDSA65-ECDSA-P384-SHA512', sha512),
  'ML-DSA-87-ES384': composite(ML_DSA_87, P384, 'COMPSIG-MLDSA87-ECDSA-P384-SHA512', sha512),
  'ML-DSA-44-Ed25519': composite(ML_DSA_44, ED25519, 'COMPSIG-MLDSA44-Ed25519-SHA512', sha512),
  'ML-DSA-65-Ed25519': composite(ML_DSA_65, ED25519, 'COMPSIG-MLDSA65-Ed25519-SHA512', sha512),
  'ML-DSA-87-Ed448': composite(ML_DSA_87, ED448, 'COMPSIG-MLDSA87-Ed448-SHAKE256', shake256x64),
};

/** A malformed value in the token or key: ssf/jws.ts reports it as it is, not as an unusable key. */
export class MalformedJws extends Error {}

/** Strict base64url, as ssf/jws.ts reads it. */
const b64url = (value: string, what: string): Buffer => {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new MalformedJws(`the JWS ${what} is not base64url`);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw new MalformedJws(`the JWS ${what} is not canonical base64url`);
  return bytes;
};

// DER, enough to wrap a raw public key in a SubjectPublicKeyInfo.
function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, body: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
function derOid(dotted: string): Buffer {
  const arcs = dotted.split('.').map(Number);
  const out: number[] = [arcs[0]! * 40 + arcs[1]!];
  for (const arc of arcs.slice(2)) {
    const chunk: number[] = [arc & 0x7f];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128)) chunk.unshift(0x80 | (v & 0x7f));
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

/** A raw FIPS 204 / FIPS 205 public key as a key object (SPKI, parameters absent: RFC 9881, RFC 9909). */
function pqKey(pq: Pq, raw: Buffer): KeyObject {
  const spki = tlv(0x30, Buffer.concat([tlv(0x30, derOid(pq.oid)), tlv(0x03, Buffer.concat([Buffer.from([0]), raw]))]));
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== pq.type) throw new Error(`the key is ${key.asymmetricKeyType}, not ${pq.type}`);
  return key;
}

function jwkKey(jwk: Record<string, unknown>): KeyObject {
  return createPublicKey({ key: jwk as never, format: 'jwk' });
}

/** The traditional half of a composite key: -07 `0x04 || x || y` or -03 `x || y` for ECDSA, RFC 8032 for EdDSA. */
function tradKey(trad: Trad, raw: Buffer): KeyObject {
  if (trad.kind === 'ed') return jwkKey({ kty: 'OKP', crv: trad.crv, x: raw.toString('base64url') });
  const point = raw.length === 2 * trad.size + 1 && raw[0] === 0x04 ? raw.subarray(1) : raw;
  return jwkKey({
    kty: 'EC',
    crv: trad.crv,
    x: point.subarray(0, trad.size).toString('base64url'),
    y: point.subarray(trad.size).toString('base64url'),
  });
}

/** Verifies `sig` over `data` with one key. False on a wrong signature; throws when the key is unusable. */
export function verifyIya(alg: string, jwk: Record<string, unknown>, data: Buffer, sig: Buffer): boolean {
  const spec = Object.hasOwn(ALGS, alg) ? ALGS[alg]! : undefined;
  if (!spec) throw new Error(`${alg} is not an algorithm the iya verifier does`);
  switch (spec.family) {
    case 'ec': {
      if (sig.length !== 2 * spec.size) return false;
      return verify(spec.hash, data, { key: jwkKey(jwk), dsaEncoding: 'ieee-p1363' }, sig);
    }
    case 'eddsa': {
      // The key's crv decides the curve (RFC 8037): PureEdDSA, Ed448 with an empty context.
      const key = jwkKey(jwk);
      const crv = String(jwk.crv);
      if (key.asymmetricKeyType !== crv.toLowerCase()) throw new Error(`the key is ${key.asymmetricKeyType}, not ${crv}`);
      if (sig.length !== (crv === 'Ed448' ? 114 : 64)) return false;
      return verify(null, data, key, sig);
    }
    case 'pq': {
      const pub = b64url(String(jwk.pub), 'key');
      if (pub.length !== spec.pub) throw new Error(`the public key is ${pub.length} octets, not ${spec.pub}`);
      if (sig.length !== spec.sig) return false;
      // Pure ML-DSA / SLH-DSA with an empty context.
      return verify(null, data, pqKey(spec, pub), sig);
    }
    case 'composite': return verifyComposite(spec, jwk, data, sig);
  }
}

const COMPOSITE_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');

/** M' = Prefix || Label || len(ctx) = 0x00 || PH(M) (draft-ietf-jose-pq-composite-sigs, RFC 10073). Undefined for a non-composite. */
export function compositeMessageOf(alg: string, message: Buffer): Buffer | undefined {
  const spec = Object.hasOwn(ALGS, alg) ? ALGS[alg] : undefined;
  if (!spec || spec.family !== 'composite') return undefined;
  return Buffer.concat([COMPOSITE_PREFIX, Buffer.from(spec.label, 'ascii'), Buffer.from([0]), spec.prehash(message)]);
}

function verifyComposite(spec: Extract<Spec, { family: 'composite' }>, jwk: Record<string, unknown>, data: Buffer, sig: Buffer): boolean {
  const pub = b64url(String(jwk.pub), 'key');
  const { ml, trad } = spec;
  const tradPub = pub.length - ml.pub;
  const pubOk = trad.kind === 'ed' ? tradPub === trad.pub : tradPub === 2 * trad.size || (tradPub === 2 * trad.size + 1 && pub[ml.pub] === 0x04);
  if (!pubOk) throw new Error(`the composite public key is ${pub.length} octets, which does not fit ${ml.type} and ${trad.crv}`);
  const tradSig = sig.length - ml.sig;
  if (trad.kind === 'ed' ? tradSig !== trad.sig : tradSig < 8 || tradSig > 2 * trad.size + 8) return false;
  const label = Buffer.from(spec.label, 'ascii');
  const message = Buffer.concat([COMPOSITE_PREFIX, label, Buffer.from([0]), spec.prehash(data)]);
  // The ML-DSA half: pure ML-DSA over M' with the Label as the FIPS 204 context string.
  const mlOk = verify(null, message, { key: pqKey(ml, pub.subarray(0, ml.pub)), context: label } as never, sig.subarray(0, ml.sig));
  const key = tradKey(trad, pub.subarray(ml.pub));
  const second = sig.subarray(ml.sig);
  let tradOk: boolean;
  if (trad.kind === 'ed') {
    tradOk = verify(null, message, key, second);
  } else {
    // -07: DER Ecdsa-Sig-Value; -03: r || s of exactly twice the field size.
    tradOk = derVerify(trad.hash, message, key, second) || (second.length === 2 * trad.size && verify(trad.hash, message, { key, dsaEncoding: 'ieee-p1363' }, second));
  }
  // Both halves must verify.
  return mlOk && tradOk;
}

function derVerify(hash: string, message: Buffer, key: KeyObject, sig: Buffer): boolean {
  if (sig[0] !== 0x30) return false;
  try {
    return verify(hash, message, { key, dsaEncoding: 'der' }, sig);
  } catch {
    return false;
  }
}
