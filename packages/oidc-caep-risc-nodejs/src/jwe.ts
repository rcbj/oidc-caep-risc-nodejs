// Decrypting a compact JWE (RFC 7516) that the provider encrypted to this client: an ID Token, a
// signed UserInfo response. node:crypto alone (OpenSSL 3.5; Node.js 24.22.1 and later).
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
// Every failure after the header is parsed (a wrong key, a bad tag, a malformed key or ciphertext)
// is the one error JWE_DECRYPT_FAILED, so the answer reveals nothing about where it failed.

import {
  createCipheriv, createDecipheriv, createECDH, createHash, createHmac, createPrivateKey, createPublicKey,
  decapsulate, diffieHellman, generateKeyPairSync, privateDecrypt, randomBytes, timingSafeEqual, constants, type KeyObject,
} from 'node:crypto';
import { OidcError } from './errors.ts';

/** The one message every decryption failure carries. */
export const JWE_DECRYPT_FAILED = 'the JWE could not be decrypted';

export interface EncJwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

const failed = (cause?: unknown): OidcError => new OidcError('decryption', JWE_DECRYPT_FAILED, cause === undefined ? undefined : { cause });
const refuse = (message: string): OidcError => new OidcError('decryption', message);

/** Strict base64url (RFC 7515 section 2). */
function b64u(value: unknown): Buffer {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) throw failed();
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw failed();
  return bytes;
}

const u32 = (n: number): Buffer => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u16 = (n: number): Buffer => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const ascii = (s: string): Buffer => Buffer.from(s, 'ascii');

// ---------------------------------------------------------------------------------------------
// Content encryption

interface Content { kind: 'gcm' | 'cbc'; key: number; bits: number; hash?: string }
const ENCS: Record<string, Content> = {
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

function openContent(enc: Content, cek: Buffer, iv: Buffer, ciphertext: Buffer, tag: Buffer, aad: Buffer): Buffer {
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

function sealContent(enc: Content, cek: Buffer, plaintext: Buffer, aad: Buffer): { iv: Buffer; ciphertext: Buffer; tag: Buffer } {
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
function aesKwUnwrap(kek: Buffer, wrapped: Buffer): Buffer {
  if (wrapped.length < 24 || wrapped.length % 8 !== 0) throw failed();
  const d = createDecipheriv(`id-aes${kek.length * 8}-wrap`, kek, AESKW_IV);
  return Buffer.concat([d.update(wrapped), d.final()]);
}
function aesKwWrap(kek: Buffer, key: Buffer): Buffer {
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
function mlKemFromSeed(type: string, seed: Buffer): KeyObject {
  if (seed.length !== 64) throw failed();
  const algId = tlv(0x30, tlv(0x06, Buffer.from(ML_KEM_OIDS[type]!, 'hex')));
  const pkcs8 = tlv(0x30, Buffer.concat([Buffer.from([2, 1, 0]), algId, tlv(0x04, tlv(0x80, seed))]));
  return createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}

const rawPublic = (key: KeyObject): Buffer => b64u((createPublicKey(key).export({ format: 'jwk' }) as { pub: string }).pub);

function okpPrivate(crv: 'X25519' | 'X448', d: Buffer): KeyObject {
  const oid = crv === 'X25519' ? '2b656e' : '2b656f';
  const pkcs8 = tlv(0x30, Buffer.concat([Buffer.from([2, 1, 0]), tlv(0x30, tlv(0x06, Buffer.from(oid, 'hex'))), tlv(0x04, tlv(0x04, d))]));
  return createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' });
}
function okpPublicRaw(crv: 'X25519' | 'X448', x: Buffer): KeyObject {
  return createPublicKey({ key: { kty: 'OKP', crv, x: x.toString('base64url') } as never, format: 'jwk' });
}

const CURVES: Record<string, { node: string; size: number }> = {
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
const HPKE: Record<string, Suite> = {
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
const NO_KE = new Set(['HPKE-4', 'HPKE-6']);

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
interface HpkeKey { suite: Suite; decap(enc: Buffer): Buffer; pub: Buffer }

/** The hybrid KEM's ML-KEM seed and traditional scalar, from the 32-octet private seed. */
function expandHybrid(kem: Extract<Kem, { kind: 'hybrid' }>, seed: Buffer): { ml: KeyObject; tradPriv: Buffer; tradPub: Buffer } {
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
function hpkeKey(base: string, jwk: EncJwk): HpkeKey {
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

function hpkeOpen(key: HpkeKey, enc: Buffer, info: Buffer, aad: Buffer, sealed: Buffer): Buffer {
  const { key: k, nonce } = keySchedule(key.suite, key.decap(enc), info);
  return aeadOpen(key.suite.aead, k, nonce, aad, sealed);
}

// ---------------------------------------------------------------------------------------------
// ML-KEM JWE (draft-ietf-jose-pqc-kem-05 as iya-sts reads it)

const ML_KEM_ALGS: Record<string, { type: string; ct: number; kw?: number }> = {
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

const ECDH_KW: Record<string, number> = { 'ECDH-ES+A128KW': 16, 'ECDH-ES+A192KW': 24, 'ECDH-ES+A256KW': 32 };

function concatKdf(z: Buffer, algorithmId: string, apu: Buffer, apv: Buffer, length: number): Buffer {
  const other = Buffer.concat([lp32(ascii(algorithmId)), lp32(apu), lp32(apv), u32(length * 8)]);
  const out: Buffer[] = [];
  for (let i = 1; out.length * 32 < length; i++) out.push(createHash('sha256').update(Buffer.concat([u32(i), z, other])).digest());
  return Buffer.concat(out).subarray(0, length);
}
const lp32 = (x: Buffer): Buffer => Buffer.concat([u32(x.length), x]);

function ecdhShared(jwk: EncJwk, epk: unknown): Buffer {
  if (!epk || typeof epk !== 'object') throw failed();
  const e = epk as Record<string, unknown>;
  for (const m of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k', 'priv']) if (m in e) throw failed();
  if (jwk.kty === 'EC') {
    if (e.kty !== 'EC' || e.crv !== jwk.crv || !CURVES[String(jwk.crv)]) throw failed();
    const size = CURVES[String(jwk.crv)]!.size;
    const x = b64u(e.x);
    const y = b64u(e.y);
    if (x.length !== size || y.length !== size) throw failed();
    return ecdhRaw(String(jwk.crv), b64u(jwk.d), Buffer.concat([Buffer.from([4]), x, y]));
  }
  if (jwk.kty === 'OKP' && (jwk.crv === 'X25519' || jwk.crv === 'X448')) {
    if (e.kty !== 'OKP' || e.crv !== jwk.crv) throw failed();
    const z = diffieHellman({ privateKey: okpPrivate(jwk.crv, b64u(jwk.d)), publicKey: okpPublicRaw(jwk.crv, b64u(e.x)) });
    if (z.every((b) => b === 0)) throw failed();
    return z;
  }
  throw failed();
}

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

/** The HPKE suite behind an alg, or undefined. */
function hpkeBase(alg: string): { base: string; ke: boolean } | undefined {
  const m = /^(HPKE-\d+)(-KE)?$/.exec(alg);
  if (!m || !HPKE[m[1]!] || (m[2] && NO_KE.has(m[1]!))) return undefined;
  return { base: m[1]!, ke: !!m[2] };
}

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
  let content: Content | undefined;
  if (integrated) {
    if (header.enc !== undefined) throw refuse(`${what} uses integrated ${alg}, which has no enc`);
  } else {
    const enc = String(header.enc ?? '');
    const encs = options.encryptions ?? (options.allowCbc ? SUPPORTED_JWE_ENCS : GCM_JWE_ENCS);
    content = Object.hasOwn(ENCS, enc) ? ENCS[enc] : undefined;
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
  for (const jwk of candidates) {
    try {
      const plaintext = await openWith(alg, header, jwk, content, encryptedKey, iv, ciphertext, tag, aad);
      return { header, plaintext, ...(jwk.kid ? { kid: jwk.kid } : {}) };
    } catch {
      // The next key, and in the end the one uniform error.
    }
  }
  throw failed();
}

async function openWith(alg: string, header: Record<string, unknown>, jwk: EncJwk, content: Content | undefined,
  encryptedKey: Buffer, iv: Buffer, ciphertext: Buffer, tag: Buffer, aad: Buffer): Promise<Buffer> {
  const enc = String(header.enc ?? '');
  const hp = hpkeBase(alg);
  if (hp) {
    const key = hpkeKey(hp.base, jwk);
    if (!hp.ke) {
      if (iv.length || tag.length) throw failed();
      return hpkeOpen(key, encryptedKey, Buffer.alloc(0), aad, ciphertext);
    }
    const kemCt = b64u(header.ek);
    const info = Buffer.concat([ascii('JOSE-HPKE rcpt'), Buffer.from([0xff]), ascii(enc), Buffer.from([0xff])]);
    const cek = hpkeOpen(key, kemCt, info, Buffer.alloc(0), encryptedKey);
    return openContent(content!, cek, iv, ciphertext, tag, aad);
  }
  let cek: Buffer;
  if (RSA_ALGS[alg]) {
    const key = createPrivateKey({ key: jwk as never, format: 'jwk' });
    if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw failed();
    cek = privateDecrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: RSA_ALGS[alg] }, encryptedKey);
  } else if (alg === 'ECDH-ES' || ECDH_KW[alg]) {
    const z = ecdhShared(jwk, header.epk);
    const apu = header.apu === undefined ? Buffer.alloc(0) : b64u(header.apu);
    const apv = header.apv === undefined ? Buffer.alloc(0) : b64u(header.apv);
    if (alg === 'ECDH-ES') {
      if (encryptedKey.length) throw failed();
      cek = concatKdf(z, enc, apu, apv, content!.key);
    } else {
      cek = aesKwUnwrap(concatKdf(z, alg, apu, apv, ECDH_KW[alg]!), encryptedKey);
    }
  } else {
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
      cek = await mlKemKdf(ss, enc, content!.key);
    }
  }
  return openContent(content!, cek, iv, ciphertext, tag, aad);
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
    const eph = generateKeyPairSync('ec', { namedCurve: String(jwk.crv) as 'P-256' });
    const epk = createPublicKey(eph.privateKey).export({ format: 'jwk' }) as Record<string, unknown>;
    header.epk = { kty: 'EC', crv: epk.crv, x: epk.x, y: epk.y };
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
