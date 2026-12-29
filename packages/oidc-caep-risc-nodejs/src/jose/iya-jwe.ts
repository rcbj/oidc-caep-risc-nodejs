// The `iya` JWE decrypter: this library's own node:crypto code (OpenSSL 3.5; Node.js 24.22.1 and
// later), moved here unchanged from jwe.ts and kept for the key management algorithms
// jose/algorithms.ts routes to it, which `jose` does not implement:
//   ECDH-ES, ECDH-ES+A128KW/A192KW/A256KW on X448 (RFC 7518 section 4.6, RFC 8037);
//   ML-KEM-512/768/1024 direct and ML-KEM-512+A128KW, -768+A192KW, -1024+A256KW
//     (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: header `ek`, KMAC256 key derivation);
//   HPKE-0 to HPKE-16 Integrated, and HPKE-n-KE except HPKE-4-KE and HPKE-6-KE
//     (draft-ietf-jose-hpke-encrypt-22, RFC 9180, draft-ietf-hpke-pq; X-Wing, MLKEM768-P256,
//     MLKEM1024-P384 and pure ML-KEM).
// Under those, the content encryption (A*GCM, A*CBC-HS*) is this code's too.
//
// The caller (jwe.ts) has already applied the policy (allowed alg and enc, CBC opt-in, zip, crit,
// the key that fits) and turns every failure here into its one error.
//
// The key helpers (ML-KEM seeds, the HPKE keys) are also what jwe.ts uses to make and check this
// client's post-quantum encryption keys.

import {
  createCipheriv, createDecipheriv, createECDH, createHash, createHmac, createPrivateKey, createPublicKey,
  decapsulate, diffieHellman, randomBytes, timingSafeEqual, type KeyObject,
} from 'node:crypto';
import type { DecryptInput } from './provider.ts';

export interface EncJwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

/** Thrown for every failure; jwe.ts reports it as its one uniform error. */
export class JweFailed extends Error {}
const failed = (): JweFailed => new JweFailed('the JWE could not be decrypted');

/** Strict base64url (RFC 7515 section 2). */
export function b64u(value: unknown): Buffer {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) throw failed();
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw failed();
  return bytes;
}

const u32 = (n: number): Buffer => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u16 = (n: number): Buffer => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
export const ascii = (s: string): Buffer => Buffer.from(s, 'ascii');

// ---------------------------------------------------------------------------------------------
// Content encryption (under an iya key management algorithm; jose opens it under a standard one)

export interface Content { kind: 'gcm' | 'cbc'; key: number; bits: number; hash?: string }
export const ENCS: Record<string, Content> = {
  A128GCM: { kind: 'gcm', key: 16, bits: 128 },
  A192GCM: { kind: 'gcm', key: 24, bits: 192 },
  A256GCM: { kind: 'gcm', key: 32, bits: 256 },
  'A128CBC-HS256': { kind: 'cbc', key: 32, bits: 128, hash: 'sha256' },
  'A192CBC-HS384': { kind: 'cbc', key: 48, bits: 192, hash: 'sha384' },
  'A256CBC-HS512': { kind: 'cbc', key: 64, bits: 256, hash: 'sha512' },
};

/** The content encryption algorithms (`enc`) this module opens; the CBC ones only with `allowCbc`. */
export const SUPPORTED_JWE_ENCS: readonly string[] = Object.freeze(Object.keys(ENCS));
export const GCM_JWE_ENCS: readonly string[] = Object.freeze(['A128GCM', 'A192GCM', 'A256GCM']);

export function openContent(enc: Content, cek: Buffer, iv: Buffer, ciphertext: Buffer, tag: Buffer, aad: Buffer): Buffer {
  if (cek.length !== enc.key) throw failed();
  if (enc.kind === 'gcm') {
    if (iv.length !== 12 || tag.length !== 16) throw failed();
    const d = createDecipheriv(`aes-${enc.bits}-gcm` as 'aes-256-gcm', cek, iv, { authTagLength: 16 });
    d.setAAD(aad);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ciphertext), d.final()]);
  }
  // RFC 7518 section 5.2: MAC_KEY is the first half, ENC_KEY the second; the tag is the first half
  // of HMAC(AAD || IV || ciphertext || AL). The MAC is checked before anything is decrypted.
  const half = enc.key / 2;
  if (iv.length !== 16 || tag.length !== half) throw failed();
  const al = Buffer.alloc(8);
  al.writeBigUInt64BE(BigInt(aad.length) * 8n);
  const mac = createHmac(enc.hash!, cek.subarray(0, half)).update(Buffer.concat([aad, iv, ciphertext, al])).digest().subarray(0, half);
  if (!timingSafeEqual(mac, tag)) throw failed();
  const d = createDecipheriv(`aes-${enc.bits}-cbc`, cek.subarray(half), iv);
  return Buffer.concat([d.update(ciphertext), d.final()]);
}

export function sealContent(enc: Content, cek: Buffer, plaintext: Buffer, aad: Buffer): { iv: Buffer; ciphertext: Buffer; tag: Buffer } {
  if (enc.kind === 'gcm') {
    const iv = randomBytes(12);
    const c = createCipheriv(`aes-${enc.bits}-gcm` as 'aes-256-gcm', cek, iv, { authTagLength: 16 });
    c.setAAD(aad);
    const ciphertext = Buffer.concat([c.update(plaintext), c.final()]);
    return { iv, ciphertext, tag: c.getAuthTag() };
  }
  const half = enc.key / 2;
  const iv = randomBytes(16);
  const c = createCipheriv(`aes-${enc.bits}-cbc`, cek.subarray(half), iv);
  const ciphertext = Buffer.concat([c.update(plaintext), c.final()]);
  const al = Buffer.alloc(8);
  al.writeBigUInt64BE(BigInt(aad.length) * 8n);
  const tag = createHmac(enc.hash!, cek.subarray(0, half)).update(Buffer.concat([aad, iv, ciphertext, al])).digest().subarray(0, half);
  return { iv, ciphertext, tag };
}

const AESKW_IV = Buffer.from('A6A6A6A6A6A6A6A6', 'hex');
export function aesKwUnwrap(kek: Buffer, wrapped: Buffer): Buffer {
  if (wrapped.length < 24 || wrapped.length % 8 !== 0) throw failed();
  const d = createDecipheriv(`id-aes${kek.length * 8}-wrap`, kek, AESKW_IV);
  return Buffer.concat([d.update(wrapped), d.final()]);
}
export function aesKwWrap(kek: Buffer, key: Buffer): Buffer {
  const c = createCipheriv(`id-aes${kek.length * 8}-wrap`, kek, AESKW_IV);
  return Buffer.concat([c.update(key), c.final()]);
}

// ---------------------------------------------------------------------------------------------
// Keys

// DER, enough for the PKCS#8 seed forms OpenSSL 3.5 reads.
function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, body: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);

const ML_KEM_OIDS: Record<string, string> = { 'ml-kem-512': '608648016503040401', 'ml-kem-768': '608648016503040402', 'ml-kem-1024': '608648016503040403' };

/** An ML-KEM private key from its 64-octet seed d || z (FIPS 203 KeyGen_internal), the PKCS#8 seed-only form. */
export function mlKemFromSeed(type: string, seed: Buffer): KeyObject {
  if (seed.length !== 64) throw failed();
  const algId = tlv(0x30, tlv(0x06, Buffer.from(ML_KEM_OIDS[type]!, 'hex')));
  const pkcs8 = tlv(0x30, Buffer.concat([Buffer.from([2, 1, 0]), algId, tlv(0x04, tlv(0x80, seed))]));
  return createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}

export const rawPublic = (key: KeyObject): Buffer => b64u((createPublicKey(key).export({ format: 'jwk' }) as { pub: string }).pub);

function okpPrivate(crv: 'X25519' | 'X448', d: Buffer): KeyObject {
  const oid = crv === 'X25519' ? '2b656e' : '2b656f';
  const pkcs8 = tlv(0x30, Buffer.concat([Buffer.from([2, 1, 0]), tlv(0x30, tlv(0x06, Buffer.from(oid, 'hex'))), tlv(0x04, tlv(0x04, d))]));
  return createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}
function okpPublicRaw(crv: 'X25519' | 'X448', x: Buffer): KeyObject {
  return createPublicKey({ key: { kty: 'OKP', crv, x: x.toString('base64url') } as never, format: 'jwk' });
}

export const CURVES: Record<string, { node: string; size: number }> = {
  'P-256': { node: 'prime256v1', size: 32 },
  'P-384': { node: 'secp384r1', size: 48 },
  'P-521': { node: 'secp521r1', size: 66 },
};

/** ECDH with a raw private scalar and an uncompressed peer point: the shared x coordinate. */
function ecdhRaw(crv: string, scalar: Buffer, peer: Buffer): Buffer {
  const c = CURVES[crv];
  if (!c || peer.length !== 2 * c.size + 1 || peer[0] !== 0x04) throw failed();
  const e = createECDH(c.node);
  e.setPrivateKey(scalar);
  return e.computeSecret(peer);
}
function ecPublicRaw(crv: string, scalar: Buffer): Buffer {
  const e = createECDH(CURVES[crv]!.node);
  e.setPrivateKey(scalar);
  return e.getPublicKey();
}

// ---------------------------------------------------------------------------------------------
// HPKE (RFC 9180; one-stage SHAKE256 KDF of draft-ietf-hpke-pq)

type Kem =
  | { kind: 'dh-ec'; id: number; crv: string; hash: string; nsecret: number }
  | { kind: 'dh-x'; id: number; crv: 'X25519' | 'X448'; hash: string; nsecret: number; npk: number }
  | { kind: 'ml-kem'; id: number; type: string; pub: number; ct: number }
  | { kind: 'hybrid'; id: number; type: 'ml-kem-768' | 'ml-kem-1024'; mlPub: number; mlCt: number; trad: 'X25519' | 'P-256' | 'P-384'; label: Buffer };
type Kdf = { id: number; hash: string; nh: number } | { id: 0x0011; hash: 'shake256'; nh: 64 };
interface Aead { id: number; cipher: string; nk: number }

const KEMS: Record<string, Kem> = {
  P256: { kind: 'dh-ec', id: 0x0010, crv: 'P-256', hash: 'sha256', nsecret: 32 },
  P384: { kind: 'dh-ec', id: 0x0011, crv: 'P-384', hash: 'sha384', nsecret: 48 },
  P521: { kind: 'dh-ec', id: 0x0012, crv: 'P-521', hash: 'sha512', nsecret: 64 },
  X25519: { kind: 'dh-x', id: 0x0020, crv: 'X25519', hash: 'sha256', nsecret: 32, npk: 32 },
  X448: { kind: 'dh-x', id: 0x0021, crv: 'X448', hash: 'sha512', nsecret: 64, npk: 56 },
  MLKEM768P256: { kind: 'hybrid', id: 0x0050, type: 'ml-kem-768', mlPub: 1184, mlCt: 1088, trad: 'P-256', label: ascii('MLKEM768-P256') },
  XWING: { kind: 'hybrid', id: 0x647a, type: 'ml-kem-768', mlPub: 1184, mlCt: 1088, trad: 'X25519', label: Buffer.from('5c2e2f2f5e5c', 'hex') },
  MLKEM1024P384: { kind: 'hybrid', id: 0x0051, type: 'ml-kem-1024', mlPub: 1568, mlCt: 1568, trad: 'P-384', label: ascii('MLKEM1024-P384') },
  MLKEM512: { kind: 'ml-kem', id: 0x0040, type: 'ml-kem-512', pub: 800, ct: 768 },
  MLKEM768: { kind: 'ml-kem', id: 0x0041, type: 'ml-kem-768', pub: 1184, ct: 1088 },
  MLKEM1024: { kind: 'ml-kem', id: 0x0042, type: 'ml-kem-1024', pub: 1568, ct: 1568 },
};
const SHA256: Kdf = { id: 0x0001, hash: 'sha256', nh: 32 };
const SHA384: Kdf = { id: 0x0002, hash: 'sha384', nh: 48 };
const SHA512: Kdf = { id: 0x0003, hash: 'sha512', nh: 64 };
const SHAKE256: Kdf = { id: 0x0011, hash: 'shake256', nh: 64 };
const AES128: Aead = { id: 0x0001, cipher: 'aes-128-gcm', nk: 16 };
const AES256: Aead = { id: 0x0002, cipher: 'aes-256-gcm', nk: 32 };
const CHACHA: Aead = { id: 0x0003, cipher: 'chacha20-poly1305', nk: 32 };

interface Suite { kem: Kem; kdf: Kdf; aead: Aead }
export const HPKE: Record<string, Suite> = {
  'HPKE-0': { kem: KEMS.P256!, kdf: SHA256, aead: AES128 },
  'HPKE-1': { kem: KEMS.P384!, kdf: SHA384, aead: AES256 },
  'HPKE-2': { kem: KEMS.P521!, kdf: SHA512, aead: AES256 },
  'HPKE-3': { kem: KEMS.X25519!, kdf: SHA256, aead: AES128 },
  'HPKE-4': { kem: KEMS.X25519!, kdf: SHA256, aead: CHACHA },
  'HPKE-5': { kem: KEMS.X448!, kdf: SHA512, aead: AES256 },
  'HPKE-6': { kem: KEMS.X448!, kdf: SHA512, aead: CHACHA },
  'HPKE-7': { kem: KEMS.P256!, kdf: SHA256, aead: AES256 },
  'HPKE-8': { kem: KEMS.MLKEM768P256!, kdf: SHAKE256, aead: AES256 },
  'HPKE-9': { kem: KEMS.MLKEM768P256!, kdf: SHAKE256, aead: CHACHA },
  'HPKE-10': { kem: KEMS.XWING!, kdf: SHAKE256, aead: AES256 },
  'HPKE-11': { kem: KEMS.XWING!, kdf: SHAKE256, aead: CHACHA },
  'HPKE-12': { kem: KEMS.MLKEM1024P384!, kdf: SHAKE256, aead: AES256 },
  'HPKE-13': { kem: KEMS.MLKEM1024P384!, kdf: SHAKE256, aead: CHACHA },
  'HPKE-14': { kem: KEMS.MLKEM512!, kdf: SHAKE256, aead: AES128 },
  'HPKE-15': { kem: KEMS.MLKEM768!, kdf: SHAKE256, aead: AES256 },
  'HPKE-16': { kem: KEMS.MLKEM1024!, kdf: SHAKE256, aead: AES256 },
};
/** HPKE suites with no Key Encryption form (draft-ietf-jose-hpke-encrypt-22 removed them). */
export const NO_KE = new Set(['HPKE-4', 'HPKE-6']);

const HPKE_V1 = ascii('HPKE-v1');
const lp = (x: Buffer): Buffer => Buffer.concat([u16(x.length), x]);
const hkdfExtract = (hash: string, salt: Buffer, ikm: Buffer): Buffer => createHmac(hash, salt.length ? salt : Buffer.alloc(hashLen(hash))).update(ikm).digest();
function hkdfExpand(hash: string, prk: Buffer, info: Buffer, length: number): Buffer {
  const out: Buffer[] = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < length; i++) {
    t = createHmac(hash, prk).update(Buffer.concat([t, info, Buffer.from([i])])).digest();
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, length);
}
const hashLen = (hash: string): number => ({ sha256: 32, sha384: 48, sha512: 64 } as Record<string, number>)[hash]!;
const shake256 = (data: Buffer, length: number): Buffer => createHash('shake256', { outputLength: length }).update(data).digest();

const labeledExtract = (hash: string, suiteId: Buffer, salt: Buffer, label: string, ikm: Buffer): Buffer =>
  hkdfExtract(hash, salt, Buffer.concat([HPKE_V1, suiteId, ascii(label), ikm]));
const labeledExpand = (hash: string, suiteId: Buffer, prk: Buffer, label: string, info: Buffer, length: number): Buffer =>
  hkdfExpand(hash, prk, Buffer.concat([u16(length), HPKE_V1, suiteId, ascii(label), info]), length);
const labeledDerive = (suiteId: Buffer, ikm: Buffer, label: string, context: Buffer, length: number): Buffer =>
  shake256(Buffer.concat([ikm, HPKE_V1, suiteId, lp(ascii(label)), u16(length), context]), length);

/** A decapsulation key for one suite: what it can open, and the public key it publishes. */
export interface HpkeKey { suite: Suite; decap(enc: Buffer): Buffer; pub: Buffer }

/** The hybrid KEM's ML-KEM seed and traditional scalar, from the 32-octet private seed. */
export function expandHybrid(kem: Extract<Kem, { kind: 'hybrid' }>, seed: Buffer): { ml: KeyObject; tradPriv: Buffer; tradPub: Buffer } {
  if (seed.length !== 32) throw failed();
  const nseed = kem.trad === 'X25519' ? 32 : kem.trad === 'P-256' ? 128 : 48;
  const expanded = shake256(seed, 64 + nseed);
  const ml = mlKemFromSeed(kem.type, expanded.subarray(0, 64));
  const rest = expanded.subarray(64);
  if (kem.trad === 'X25519') {
    const priv = okpPrivate('X25519', rest);
    return { ml, tradPriv: rest, tradPub: b64u((createPublicKey(priv).export({ format: 'jwk' }) as { x: string }).x) };
  }
  // A scalar in [1, n - 1]: P-256 takes the first 32-octet window that is one; P-384 uses its 48 octets.
  const n = kem.trad === 'P-256'
    ? 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
    : 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n;
  const size = kem.trad === 'P-256' ? 32 : 48;
  for (let off = 0; off + size <= rest.length; off += size) {
    const window = rest.subarray(off, off + size);
    const v = BigInt(`0x${window.toString('hex')}`);
    if (v > 0n && v < n) return { ml, tradPriv: Buffer.from(window), tradPub: ecPublicRaw(kem.trad, window) };
  }
  throw failed();
}

/** The HPKE decapsulation key a private JWK holds for `alg` (without -KE). */
export function hpkeKey(base: string, jwk: EncJwk): HpkeKey {
  const suite = HPKE[base]!;
  const kem = suite.kem;
  const suiteKem = Buffer.concat([ascii('KEM'), u16(kem.id)]);
  switch (kem.kind) {
    case 'dh-ec': {
      if (jwk.kty !== 'EC' || jwk.crv !== kem.crv) throw failed();
      const d = b64u(jwk.d);
      const pub = ecPublicRaw(kem.crv, d);
      return {
        suite, pub, decap: (enc) => {
          const dh = ecdhRaw(kem.crv, d, enc);
          const prk = labeledExtract(kem.hash, suiteKem, Buffer.alloc(0), 'eae_prk', dh);
          return labeledExpand(kem.hash, suiteKem, prk, 'shared_secret', Buffer.concat([enc, pub]), kem.nsecret);
        },
      };
    }
    case 'dh-x': {
      if (jwk.kty !== 'OKP' || jwk.crv !== kem.crv) throw failed();
      const priv = okpPrivate(kem.crv, b64u(jwk.d));
      const pub = b64u((createPublicKey(priv).export({ format: 'jwk' }) as { x: string }).x);
      return {
        suite, pub, decap: (enc) => {
          if (enc.length !== kem.npk) throw failed();
          const dh = diffieHellman({ privateKey: priv, publicKey: okpPublicRaw(kem.crv, enc) });
          const prk = labeledExtract(kem.hash, suiteKem, Buffer.alloc(0), 'eae_prk', dh);
          return labeledExpand(kem.hash, suiteKem, prk, 'shared_secret', Buffer.concat([enc, pub]), kem.nsecret);
        },
      };
    }
    case 'ml-kem': {
      if (jwk.kty !== 'AKP') throw failed();
      const key = mlKemFromSeed(kem.type, b64u(jwk.priv));
      return { suite, pub: rawPublic(key), decap: (enc) => { if (enc.length !== kem.ct) throw failed(); return decapsulate(key, enc); } };
    }
    case 'hybrid': {
      if (jwk.kty !== 'AKP') throw failed();
      const { ml, tradPriv, tradPub } = expandHybrid(kem, b64u(jwk.priv));
      const pub = Buffer.concat([rawPublic(ml), tradPub]);
      return {
        suite, pub, decap: (enc) => {
          if (enc.length !== kem.mlCt + tradPub.length) throw failed();
          const ctM = enc.subarray(0, kem.mlCt);
          const ctT = enc.subarray(kem.mlCt);
          const ssM = decapsulate(ml, ctM);
          const ssT = kem.trad === 'X25519'
            ? diffieHellman({ privateKey: okpPrivate('X25519', tradPriv), publicKey: okpPublicRaw('X25519', ctT) })
            : ecdhRaw(kem.trad, tradPriv, ctT);
          return createHash('sha3-256').update(Buffer.concat([ssM, ssT, ctT, tradPub, kem.label])).digest();
        },
      };
    }
  }
}

/** RFC 9180 base-mode key schedule: the AEAD key and nonce for sequence 0. */
function keySchedule(suite: Suite, sharedSecret: Buffer, info: Buffer): { key: Buffer; nonce: Buffer } {
  const suiteId = Buffer.concat([ascii('HPKE'), u16(suite.kem.id), u16(suite.kdf.id), u16(suite.aead.id)]);
  const nk = suite.aead.nk;
  const nn = 12;
  if (suite.kdf.hash === 'shake256') {
    const secrets = Buffer.concat([lp(Buffer.alloc(0)), lp(sharedSecret)]);
    const context = Buffer.concat([Buffer.from([0]), lp(Buffer.alloc(0)), lp(info)]);
    const secret = labeledDerive(suiteId, secrets, 'secret', context, nk + nn + suite.kdf.nh);
    return { key: secret.subarray(0, nk), nonce: secret.subarray(nk, nk + nn) };
  }
  const hash = suite.kdf.hash;
  const empty = Buffer.alloc(0);
  const pskIdHash = labeledExtract(hash, suiteId, empty, 'psk_id_hash', empty);
  const infoHash = labeledExtract(hash, suiteId, empty, 'info_hash', info);
  const context = Buffer.concat([Buffer.from([0]), pskIdHash, infoHash]);
  const secret = labeledExtract(hash, suiteId, sharedSecret, 'secret', empty);
  return { key: labeledExpand(hash, suiteId, secret, 'key', context, nk), nonce: labeledExpand(hash, suiteId, secret, 'base_nonce', context, nn) };
}

function aeadOpen(aead: Aead, key: Buffer, nonce: Buffer, aad: Buffer, sealed: Buffer): Buffer {
  if (sealed.length < 16) throw failed();
  const d = createDecipheriv(aead.cipher as 'aes-256-gcm', key, nonce, { authTagLength: 16 });
  d.setAAD(aad, { plaintextLength: sealed.length - 16 });
  d.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
}

export function hpkeOpen(key: HpkeKey, enc: Buffer, info: Buffer, aad: Buffer, sealed: Buffer): Buffer {
  const { key: k, nonce } = keySchedule(key.suite, key.decap(enc), info);
  return aeadOpen(key.suite.aead, k, nonce, aad, sealed);
}

// ---------------------------------------------------------------------------------------------
// ML-KEM JWE (draft-ietf-jose-pqc-kem-05 as iya-sts reads it)

export const ML_KEM_ALGS: Record<string, { type: string; ct: number; kw?: number }> = {
  'ML-KEM-512': { type: 'ml-kem-512', ct: 768 },
  'ML-KEM-768': { type: 'ml-kem-768', ct: 1088 },
  'ML-KEM-1024': { type: 'ml-kem-1024', ct: 1568 },
  'ML-KEM-512+A128KW': { type: 'ml-kem-512', ct: 768, kw: 16 },
  'ML-KEM-768+A192KW': { type: 'ml-kem-768', ct: 1088, kw: 24 },
  'ML-KEM-1024+A256KW': { type: 'ml-kem-1024', ct: 1568, kw: 32 },
};

/** KMAC256(key, X, L octets, S = "") (NIST SP 800-185), with Node's Web Crypto KMAC256. */
async function kmac256(key: Buffer, data: Buffer, length: number): Promise<Buffer> {
  const subtle = globalThis.crypto.subtle;
  const k = await subtle.importKey('raw-secret' as never, new Uint8Array(key), { name: 'KMAC256' } as never, false, ['sign']);
  return Buffer.from(await subtle.sign({ name: 'KMAC256', outputLength: length * 8, customization: new Uint8Array(0) } as never, k, new Uint8Array(data)));
}

/** K = KMAC256(SS, len32(AlgorithmID) || AlgorithmID || u32(L * 8)): PartyU/PartyV absent, S empty. */
export async function mlKemKdf(sharedSecret: Buffer, algorithmId: string, length: number): Promise<Buffer> {
  const id = ascii(algorithmId);
  return kmac256(sharedSecret, Buffer.concat([u32(id.length), id, u32(length * 8)]), length);
}

// ---------------------------------------------------------------------------------------------
// ECDH-ES (RFC 7518 section 4.6)

export const ECDH_KW: Record<string, number> = { 'ECDH-ES+A128KW': 16, 'ECDH-ES+A192KW': 24, 'ECDH-ES+A256KW': 32 };

export function concatKdf(z: Buffer, algorithmId: string, apu: Buffer, apv: Buffer, length: number): Buffer {
  const other = Buffer.concat([lp32(ascii(algorithmId)), lp32(apu), lp32(apv), u32(length * 8)]);
  const out: Buffer[] = [];
  for (let i = 1; out.length * 32 < length; i++) out.push(createHash('sha256').update(Buffer.concat([u32(i), z, other])).digest());
  return Buffer.concat(out).subarray(0, length);
}
const lp32 = (x: Buffer): Buffer => Buffer.concat([u32(x.length), x]);

export function ecdhShared(jwk: EncJwk, epk: unknown): Buffer {
  if (!epk || typeof epk !== 'object') throw failed();
  const e = epk as Record<string, unknown>;
  for (const m of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv']) if (m in e) throw failed();
  // ECDH-ES on X448 only: the P curves and X25519 are jose's (jose/algorithms.ts).
  if (jwk.kty === 'OKP' && jwk.crv === 'X448') {
    if (e.kty !== 'OKP' || e.crv !== jwk.crv) throw failed();
    const z = diffieHellman({ privateKey: okpPrivate(jwk.crv, b64u(jwk.d)), publicKey: okpPublicRaw(jwk.crv, b64u(e.x)) });
    if (z.every((b) => b === 0)) throw failed();
    return z;
  }
  throw failed();
}


// ---------------------------------------------------------------------------------------------
// Opening one JWE with one key

/** The HPKE suite behind an alg, or undefined. */
export function hpkeBase(alg: string): { base: string; ke: boolean } | undefined {
  const m = /^(HPKE-\d+)(-KE)?$/.exec(alg);
  if (!m || !HPKE[m[1]!] || (m[2] && NO_KE.has(m[1]!))) return undefined;
  return { base: m[1]!, ke: !!m[2] };
}

/** Opens a JWE whose alg is an iya row, with one private key. Throws on any failure. */
export async function decryptIya(input: DecryptInput): Promise<Buffer> {
  const { alg, header, jwk, encryptedKey, iv, ciphertext, tag, aad } = input;
  const enc = String(header.enc ?? '');
  const content = Object.hasOwn(ENCS, enc) ? ENCS[enc] : undefined;
  const hp = hpkeBase(alg);
  if (hp) {
    const key = hpkeKey(hp.base, jwk);
    if (!hp.ke) {
      if (iv.length || tag.length) throw failed();
      return hpkeOpen(key, encryptedKey, Buffer.alloc(0), aad, ciphertext);
    }
    if (!content) throw failed();
    const kemCt = b64u(header.ek);
    const info = Buffer.concat([ascii('JOSE-HPKE rcpt'), Buffer.from([0xff]), ascii(enc), Buffer.from([0xff])]);
    const cek = hpkeOpen(key, kemCt, info, Buffer.alloc(0), encryptedKey);
    return openContent(content, cek, iv, ciphertext, tag, aad);
  }
  if (!content) throw failed();
  let cek: Buffer;
  if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    const z = ecdhShared(jwk, header.epk);
    const apu = header.apu === undefined ? Buffer.alloc(0) : b64u(header.apu);
    const apv = header.apv === undefined ? Buffer.alloc(0) : b64u(header.apv);
    if (alg === 'ECDH-ES') {
      if (encryptedKey.length) throw failed();
      cek = concatKdf(z, enc, apu, apv, content.key);
    } else {
      cek = aesKwUnwrap(concatKdf(z, alg, apu, apv, ECDH_KW[alg]!), encryptedKey);
    }
  } else if (Object.hasOwn(ML_KEM_ALGS, alg)) {
    const spec = ML_KEM_ALGS[alg]!;
    const ct = b64u(header.ek);
    if (ct.length !== spec.ct) throw failed();
    const key = mlKemFromSeed(spec.type, b64u(jwk.priv));
    if (jwk.pub !== undefined && !rawPublic(key).equals(b64u(jwk.pub))) throw failed();
    const ss = decapsulate(key, ct);
    if (spec.kw) {
      cek = aesKwUnwrap(await mlKemKdf(ss, alg, spec.kw), encryptedKey);
    } else {
      if (encryptedKey.length) throw failed();
      cek = await mlKemKdf(ss, enc, content.key);
    }
  } else {
    throw failed();
  }
  return openContent(content, cek, iv, ciphertext, tag, aad);
}
