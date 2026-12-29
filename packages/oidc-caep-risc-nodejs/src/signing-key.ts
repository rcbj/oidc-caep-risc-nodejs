// Signing a compact JWS (RFC 7515) with this client's own key: DPoP proofs, client assertions,
// GNAP key proofs. node:crypto alone (OpenSSL 3.5; Node.js 24.22.1 and later).
//
// The algorithm comes from the key. RSA (2048 bits or more): RS256 by default, RS384/RS512 and
// PS256/PS384/PS512 by the explicit alg option. EC by the curve's OID, never its size: P-256 ES256,
// P-384 ES384, P-521 ES512, secp256k1 ES256K; any other curve (brainpool and the rest) is refused.
// Ed25519 and Ed448: EdDSA (RFC 8037, the key's crv decides). X25519 and X448 are key agreement
// keys and are refused as signing keys. ML-DSA-44/65/87 (FIPS 204) and SLH-DSA-SHA2-128s /
// SLH-DSA-SHAKE-128s (FIPS 205): pure, empty context, AKP keys (RFC 9964). The composite ML-DSA
// algorithms of draft-ietf-jose-pq-composite-sigs: ML-DSA-44-ES256, ML-DSA-65-ES256,
// ML-DSA-65-ES384, ML-DSA-87-ES384, ML-DSA-44-Ed25519 (-07), ML-DSA-65-Ed25519 and ML-DSA-87-Ed448
// (-03). A -07 key signs the -07 form (0x04 point, DER ECDSA half); a key in the -03 layout
// (x || y, bare scalar) signs the -03 form.
//
// What the library itself sends (DPoP proofs, client assertions) is signed through signJws(), which
// asks jose/algorithms.ts who signs: `jose` for RSA, ECDSA on the P curves, EdDSA on Ed25519 and
// ML-DSA, and the signer below (the `iya` provider) for ES256K, Ed448, SLH-DSA and the composites.
// JwsSigningKey.sign() and signBytes() stay synchronous and are that signer, for every algorithm.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { OidcError } from './errors.ts';
import { jwsProvider } from './jose/algorithms.ts';
import { iyaProvider } from './jose/iya.ts';
import { standardProvider } from './jose/standard.ts';

export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

const refuse = (message: string, cause?: unknown): OidcError => new OidcError('config', message, cause === undefined ? undefined : { cause });

interface Pq { type: string; alg: string; oid: string; pub: number; seed: number }
const ML_DSA_44: Pq = { type: 'ml-dsa-44', alg: 'ML-DSA-44', oid: '608648016503040311', pub: 1312, seed: 32 };
const ML_DSA_65: Pq = { type: 'ml-dsa-65', alg: 'ML-DSA-65', oid: '608648016503040312', pub: 1952, seed: 32 };
const ML_DSA_87: Pq = { type: 'ml-dsa-87', alg: 'ML-DSA-87', oid: '608648016503040313', pub: 2592, seed: 32 };
const SLH_SHA2: Pq = { type: 'slh-dsa-sha2-128s', alg: 'SLH-DSA-SHA2-128s', oid: '608648016503040314', pub: 32, seed: 64 };
const SLH_SHAKE: Pq = { type: 'slh-dsa-shake-128s', alg: 'SLH-DSA-SHAKE-128s', oid: '60864801650304031a', pub: 32, seed: 64 };
const PQ: Record<string, Pq> = { 'ML-DSA-44': ML_DSA_44, 'ML-DSA-65': ML_DSA_65, 'ML-DSA-87': ML_DSA_87, 'SLH-DSA-SHA2-128s': SLH_SHA2, 'SLH-DSA-SHAKE-128s': SLH_SHAKE };

type Trad = { kind: 'ec'; crv: 'P-256' | 'P-384'; hash: string; size: number; oid: string } | { kind: 'ed'; crv: 'Ed25519' | 'Ed448'; size: number };
const P256: Trad = { kind: 'ec', crv: 'P-256', hash: 'sha256', size: 32, oid: '2a8648ce3d030107' };
const P384: Trad = { kind: 'ec', crv: 'P-384', hash: 'sha384', size: 48, oid: '2b81040022' };
const ED25519: Trad = { kind: 'ed', crv: 'Ed25519', size: 32 };
const ED448: Trad = { kind: 'ed', crv: 'Ed448', size: 57 };

interface Composite { ml: Pq; trad: Trad; label: string; prehash: (m: Buffer) => Buffer }
const sha256 = (m: Buffer): Buffer => createHash('sha256').update(m).digest();
const sha512 = (m: Buffer): Buffer => createHash('sha512').update(m).digest();
const shake256x64 = (m: Buffer): Buffer => createHash('shake256', { outputLength: 64 }).update(m).digest();
const COMPOSITES: Record<string, Composite> = {
  'ML-DSA-44-ES256': { ml: ML_DSA_44, trad: P256, label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256', prehash: sha256 },
  'ML-DSA-65-ES256': { ml: ML_DSA_65, trad: P256, label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512', prehash: sha512 },
  'ML-DSA-65-ES384': { ml: ML_DSA_65, trad: P384, label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512', prehash: sha512 },
  'ML-DSA-87-ES384': { ml: ML_DSA_87, trad: P384, label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512', prehash: sha512 },
  'ML-DSA-44-Ed25519': { ml: ML_DSA_44, trad: ED25519, label: 'COMPSIG-MLDSA44-Ed25519-SHA512', prehash: sha512 },
  'ML-DSA-65-Ed25519': { ml: ML_DSA_65, trad: ED25519, label: 'COMPSIG-MLDSA65-Ed25519-SHA512', prehash: sha512 },
  'ML-DSA-87-Ed448': { ml: ML_DSA_87, trad: ED448, label: 'COMPSIG-MLDSA87-Ed448-SHAKE256', prehash: shake256x64 },
};
const COMPOSITE_PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');

const RSA_ALGS: Record<string, { hash: string; pss: boolean }> = {
  RS256: { hash: 'sha256', pss: false }, RS384: { hash: 'sha384', pss: false }, RS512: { hash: 'sha512', pss: false },
  PS256: { hash: 'sha256', pss: true }, PS384: { hash: 'sha384', pss: true }, PS512: { hash: 'sha512', pss: true },
};
// By the curve's name as OpenSSL reports it (from the key's OID), never by the key's size.
const EC_ALGS: Record<string, { alg: string; hash: string; crv: string }> = {
  prime256v1: { alg: 'ES256', hash: 'sha256', crv: 'P-256' },
  secp384r1: { alg: 'ES384', hash: 'sha384', crv: 'P-384' },
  secp521r1: { alg: 'ES512', hash: 'sha512', crv: 'P-521' },
  secp256k1: { alg: 'ES256K', hash: 'sha256', crv: 'secp256k1' },
};

/** Every JWS algorithm this module signs with. */
export const SIGNING_ALGS: readonly string[] = Object.freeze([
  ...Object.keys(RSA_ALGS), 'ES256', 'ES384', 'ES512', 'ES256K', 'EdDSA', ...Object.keys(PQ), ...Object.keys(COMPOSITES),
]);
/** The post-quantum ones. */
export const PQ_SIGNING_ALGS: readonly string[] = Object.freeze([...Object.keys(PQ), ...Object.keys(COMPOSITES)]);

// DER helpers
function derLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const tlv = (tag: number, body: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
const VERSION0 = Buffer.from([2, 1, 0]);
const pkcs8 = (oidHex: string, inner: Buffer): KeyObject =>
  createPrivateKey({ key: tlv(0x30, Buffer.concat([VERSION0, tlv(0x30, tlv(0x06, Buffer.from(oidHex, 'hex'))), tlv(0x04, inner)])), format: 'der', type: 'pkcs8' });

/** An ML-DSA (32-octet seed, PKCS#8 seed form) or SLH-DSA (64-octet SK.seed || SK.prf || PK.seed || PK.root) private key. */
function pqPrivate(pq: Pq, priv: Buffer): KeyObject {
  if (priv.length !== pq.seed) throw new Error(`the ${pq.alg} private key is ${priv.length} octets, not ${pq.seed}`);
  return pkcs8(pq.oid, pq.seed === 32 ? tlv(0x80, priv) : priv);
}
const edPrivate = (crv: 'Ed25519' | 'Ed448', d: Buffer): KeyObject => pkcs8(crv === 'Ed25519' ? '2b6570' : '2b6571', tlv(0x04, d));
const ecPrivateScalar = (trad: Extract<Trad, { kind: 'ec' }>, d: Buffer): KeyObject =>
  createPrivateKey({ key: tlv(0x30, Buffer.concat([Buffer.from([2, 1, 1]), tlv(0x04, d), tlv(0xa0, tlv(0x06, Buffer.from(trad.oid, 'hex')))])), format: 'der', type: 'sec1' });

const b64u = (value: unknown, what: string): Buffer => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) throw new Error(`${what} is not base64url`);
  return Buffer.from(value, 'base64url');
};
const jwkOf = (key: KeyObject): Jwk => createPublicKey(key).export({ format: 'jwk' }) as Jwk;

type Material =
  | { family: 'rsa' | 'ec' | 'ed' | 'pq'; key: KeyObject }
  | { family: 'composite'; spec: Composite; ml: KeyObject; trad: KeyObject; form: '07' | '03' };

/** The private key of a single-key signing key, for `jose`; a composite has none. Set once, at construction. */
const KEY_OBJECTS = new WeakMap<JwsSigningKey, KeyObject>();

/** A loaded signing key: its algorithm, the public JWK that goes in a `jwk` header or a JWKS, and the private material. */
export class JwsSigningKey {
  readonly alg: string;
  /** The public JWK (no private members), with `alg` for AKP keys and `kid` when the key has one. */
  readonly publicJwk: Jwk;
  readonly #material: Material;

  private constructor(alg: string, publicJwk: Jwk, material: Material) {
    this.alg = alg;
    this.publicJwk = publicJwk;
    this.#material = material;
    if (material.family !== 'composite') KEY_OBJECTS.set(this, material.key);
  }

  /** The algorithms this key can sign with: six for RSA, one for every other key. */
  get algorithms(): string[] {
    return this.#material.family === 'rsa' ? Object.keys(RSA_ALGS) : [this.alg];
  }

  /** RFC 7638 SHA-256 thumbprint of the public key, base64url (`dpop_jkt`, `cnf.jkt`). AKP: alg, kty, pub. */
  get thumbprint(): string {
    return jwkThumbprint(this.publicJwk);
  }

  /**
   * Loads a private key: a PEM (PKCS#8, or SEC1 / PKCS#1), a KeyObject, or a private JWK (RSA, EC,
   * OKP, or AKP with `priv` for ML-DSA, SLH-DSA and the composites). `alg`, when given, must fit the
   * key; for RSA it chooses among RS256/384/512 and PS256/384/512 (default RS256).
   */
  static load(input: string | Jwk | KeyObject, options: { alg?: string; kid?: string } = {}): JwsSigningKey {
    let material: Material;
    let alg: string;
    let jwk: Jwk;
    const kid = options.kid ?? (typeof input === 'object' && !isKeyObject(input) && typeof (input as Jwk).kid === 'string' ? (input as Jwk).kid : undefined);
    if (typeof input === 'object' && !isKeyObject(input) && (input as Jwk).kty === 'AKP') {
      ({ material, alg, jwk } = loadAkp(input as Jwk));
    } else {
      let key: KeyObject;
      try {
        key = isKeyObject(input) ? input as KeyObject : typeof input === 'string' ? createPrivateKey(input) : createPrivateKey({ key: input as never, format: 'jwk' });
      } catch (err) {
        throw refuse(`the signing key could not be read: ${(err as Error).message}`, err);
      }
      if (key.type !== 'private') throw refuse('the signing key is a public key; a private key is required');
      ({ material, alg, jwk } = fromKeyObject(key, options.alg));
    }
    if (options.alg !== undefined && options.alg !== alg) {
      if (!(material.family === 'rsa' && RSA_ALGS[options.alg])) {
        throw refuse(`the signing key is a ${describe(material, alg)} key, which signs ${alg}, not ${options.alg}`);
      }
      alg = options.alg;
    }
    if (kid) jwk.kid = kid;
    return new JwsSigningKey(alg, jwk, material);
  }

  /** {@link JwsSigningKey.load} from text: a PEM, or a private JWK as JSON. */
  static fromText(text: string, options: { alg?: string; kid?: string } = {}): JwsSigningKey {
    const trimmed = text.trim();
    if (!trimmed.startsWith('{')) return JwsSigningKey.load(trimmed, options);
    let jwk: Jwk;
    try {
      jwk = JSON.parse(trimmed) as Jwk;
    } catch (err) {
      throw refuse(`the signing key is neither a PEM nor a JWK: ${(err as Error).message}`, err);
    }
    if (!jwk || typeof jwk !== 'object' || typeof jwk.kty !== 'string') throw refuse('the signing key JWK has no kty');
    return JwsSigningKey.load(jwk, options);
  }

  /** A new key for `alg` (RSA-3072 for the RS and PS algorithms), and its private JWK so it can be kept. */
  static generate(alg: string, kid?: string): { key: JwsSigningKey; privateJwk: Jwk } {
    if (!SIGNING_ALGS.includes(alg)) throw refuse(`${alg} is not an algorithm this library signs with (${SIGNING_ALGS.join(', ')})`);
    let privateJwk: Jwk;
    if (RSA_ALGS[alg]) privateJwk = generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey.export({ format: 'jwk' }) as Jwk;
    else if (alg === 'EdDSA') privateJwk = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as Jwk;
    else if (alg.startsWith('ES')) {
      const crv = { ES256: 'P-256', ES384: 'P-384', ES512: 'P-521', ES256K: 'secp256k1' }[alg]!;
      privateJwk = generateKeyPairSync('ec', { namedCurve: crv }).privateKey.export({ format: 'jwk' }) as Jwk;
    } else if (PQ[alg]) {
      privateJwk = generateKeyPairSync(PQ[alg]!.type as 'ml-dsa-44').privateKey.export({ format: 'jwk' }) as Jwk;
    } else {
      const spec = COMPOSITES[alg]!;
      const mlJwk = generateKeyPairSync(spec.ml.type as 'ml-dsa-44').privateKey.export({ format: 'jwk' }) as Jwk;
      let tradPriv: Buffer;
      let tradPub: Buffer;
      if (spec.trad.kind === 'ec') {
        const ec = generateKeyPairSync('ec', { namedCurve: spec.trad.crv }).privateKey.export({ format: 'jwk' }) as Jwk;
        const d = b64u(ec.d, 'd');
        // -07: RFC 5915 ECPrivateKey with the curve OID and no publicKey; pub 0x04 || x || y.
        tradPriv = tlv(0x30, Buffer.concat([Buffer.from([2, 1, 1]), tlv(0x04, d), tlv(0xa0, tlv(0x06, Buffer.from(spec.trad.oid, 'hex')))]));
        tradPub = Buffer.concat([Buffer.from([4]), b64u(ec.x, 'x'), b64u(ec.y, 'y')]);
      } else {
        const ed = generateKeyPairSync(spec.trad.crv.toLowerCase() as 'ed25519').privateKey.export({ format: 'jwk' }) as Jwk;
        tradPriv = b64u(ed.d, 'd');
        tradPub = b64u(ed.x, 'x');
      }
      privateJwk = {
        kty: 'AKP', alg,
        pub: Buffer.concat([b64u(mlJwk.pub, 'pub'), tradPub]).toString('base64url'),
        priv: Buffer.concat([b64u(mlJwk.priv, 'priv'), tradPriv]).toString('base64url'),
      };
    }
    delete privateJwk.ext;
    delete privateJwk.key_ops;
    if (kid) privateJwk.kid = kid;
    if (!privateJwk.alg && !RSA_ALGS[alg]) privateJwk.alg = alg;
    const key = JwsSigningKey.load(privateJwk, { ...(RSA_ALGS[alg] ? { alg } : {}) });
    return { key, privateJwk };
  }

  /** The signature over `data` with `alg` (default the key's), in its JWS form: r || s for ECDSA. */
  signBytes(data: Buffer, alg: string = this.alg): Buffer {
    if (!this.algorithms.includes(alg)) throw refuse(`this key signs ${this.algorithms.join(', ')}, not ${alg}`);
    const m = this.#material;
    switch (m.family) {
      case 'rsa': {
        const r = RSA_ALGS[alg]!;
        return sign(r.hash, data, r.pss ? { key: m.key, padding: 6 /* PSS */, saltLength: -1 /* digest length */ } : m.key);
      }
      case 'ec': return sign(EC_ALGS[String(m.key.asymmetricKeyDetails?.namedCurve)]!.hash, data, { key: m.key, dsaEncoding: 'ieee-p1363' });
      case 'ed':
      case 'pq': return sign(null, data, m.key);
      case 'composite': {
        const { spec } = m;
        const label = Buffer.from(spec.label, 'ascii');
        const message = Buffer.concat([COMPOSITE_PREFIX, label, Buffer.from([0]), spec.prehash(data)]);
        const mlSig = sign(null, message, { key: m.ml, context: label } as never);
        const tradSig = spec.trad.kind === 'ed'
          ? sign(null, message, m.trad)
          : sign(spec.trad.hash, message, { key: m.trad, dsaEncoding: m.form === '07' ? 'der' : 'ieee-p1363' });
        return Buffer.concat([mlSig, tradSig]);
      }
    }
  }

  /** A compact JWS: `header` gets `alg`; the payload is JSON unless it is already octets. */
  sign(header: Record<string, unknown>, payload: Record<string, unknown> | Buffer, alg: string = this.alg): string {
    const h = Buffer.from(JSON.stringify({ ...header, alg }), 'utf8').toString('base64url');
    const p = (Buffer.isBuffer(payload) ? payload : Buffer.from(JSON.stringify(payload), 'utf8')).toString('base64url');
    return `${h}.${p}.${this.signBytes(Buffer.from(`${h}.${p}`, 'ascii'), alg).toString('base64url')}`;
  }
}

const isKeyObject = (v: unknown): boolean => !!v && typeof v === 'object' && typeof (v as KeyObject).asymmetricKeyType !== 'undefined' && typeof (v as KeyObject).export === 'function';

function describe(m: Material, alg: string): string {
  return m.family === 'rsa' ? 'RSA' : m.family === 'ec' ? `EC ${alg}` : alg;
}

function fromKeyObject(key: KeyObject, requested?: string): { material: Material; alg: string; jwk: Jwk } {
  const type = key.asymmetricKeyType;
  const pub = (): Jwk => jwkOf(key);
  switch (type) {
    case 'rsa': {
      const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
      if (bits < 2048) throw refuse(`the signing key is RSA-${bits}; at least 2048 bits are required`);
      return { material: { family: 'rsa', key }, alg: requested && RSA_ALGS[requested] ? requested : 'RS256', jwk: { kty: 'RSA', n: pub().n, e: pub().e } };
    }
    case 'rsa-pss': throw refuse('the signing key is an RSASSA-PSS-restricted key; use a plain RSA key (PS256/384/512 are chosen by alg)');
    case 'ec': {
      const curve = String(key.asymmetricKeyDetails?.namedCurve ?? '');
      const ec = EC_ALGS[curve];
      if (!ec) throw refuse(`the signing key is on the curve ${curve || '(unnamed)'}; P-256, P-384, P-521 and secp256k1 are supported`);
      return { material: { family: 'ec', key }, alg: ec.alg, jwk: { kty: 'EC', crv: ec.crv, x: pub().x, y: pub().y } };
    }
    case 'ed25519':
    case 'ed448':
      return { material: { family: 'ed', key }, alg: 'EdDSA', jwk: { kty: 'OKP', crv: pub().crv, x: pub().x } };
    case 'x25519':
    case 'x448':
      throw refuse(`the signing key is an ${type.toUpperCase()} key, which is for key agreement and cannot sign`);
    default: {
      const pq = Object.values(PQ).find((p) => p.type === type);
      if (!pq) throw refuse(`the signing key is a ${type} key, which this library does not sign with`);
      return { material: { family: 'pq', key }, alg: pq.alg, jwk: { kty: 'AKP', alg: pq.alg, pub: pub().pub } };
    }
  }
}

function loadAkp(jwk: Jwk): { material: Material; alg: string; jwk: Jwk } {
  const alg = String(jwk.alg ?? '');
  try {
    if (PQ[alg]) {
      const pq = PQ[alg]!;
      const key = pqPrivate(pq, b64u(jwk.priv, 'priv'));
      const pub = String(jwkOf(key).pub);
      if (jwk.pub !== undefined && jwk.pub !== pub) throw new Error('its pub does not match its private key');
      return { material: { family: 'pq', key }, alg, jwk: { kty: 'AKP', alg, pub } };
    }
    const spec = COMPOSITES[alg];
    if (!spec) throw new Error(`alg ${alg || '(none)'} is not a signature algorithm this library signs with`);
    const priv = b64u(jwk.priv, 'priv');
    const ml = pqPrivate(spec.ml, priv.subarray(0, 32));
    const tradPrivRaw = priv.subarray(32);
    let trad: KeyObject;
    let form: '07' | '03' = '07';
    let tradPub: Buffer;
    if (spec.trad.kind === 'ed') {
      if (tradPrivRaw.length !== spec.trad.size) throw new Error(`the ${spec.trad.crv} half is ${tradPrivRaw.length} octets`);
      trad = edPrivate(spec.trad.crv, tradPrivRaw);
      tradPub = b64u(jwkOf(trad).x, 'x');
    } else {
      if (tradPrivRaw.length === spec.trad.size) {
        form = '03';
        trad = ecPrivateScalar(spec.trad, tradPrivRaw);
      } else {
        trad = createPrivateKey({ key: tradPrivRaw, format: 'der', type: 'sec1' });
        if (trad.asymmetricKeyDetails?.namedCurve !== (spec.trad.crv === 'P-256' ? 'prime256v1' : 'secp384r1')) throw new Error(`the ECDSA half is not on ${spec.trad.crv}`);
      }
      const e = jwkOf(trad);
      const xy = Buffer.concat([b64u(e.x, 'x'), b64u(e.y, 'y')]);
      tradPub = form === '07' ? Buffer.concat([Buffer.from([4]), xy]) : xy;
    }
    const pub = Buffer.concat([b64u(jwkOf(ml).pub, 'pub'), tradPub]).toString('base64url');
    if (jwk.pub !== undefined && jwk.pub !== pub) {
      // A -07 ECDSA private key with a -03 public key (x || y) signs the -03 form.
      const raw = b64u(jwk.pub, 'pub');
      if (spec.trad.kind === 'ec' && raw.length === spec.ml.pub + 2 * spec.trad.size && form === '07') {
        form = '03';
        const pub03 = Buffer.concat([b64u(jwkOf(ml).pub, 'pub'), tradPub.subarray(1)]).toString('base64url');
        if (jwk.pub !== pub03) throw new Error('its pub does not match its private key');
        return { material: { family: 'composite', spec, ml, trad, form }, alg, jwk: { kty: 'AKP', alg, pub: pub03 } };
      }
      throw new Error('its pub does not match its private key');
    }
    return { material: { family: 'composite', spec, ml, trad, form }, alg, jwk: { kty: 'AKP', alg, pub } };
  } catch (err) {
    if (err instanceof OidcError) throw err;
    throw refuse(`the AKP signing key could not be read: ${(err as Error).message}`, err);
  }
}

/**
 * A compact JWS, as {@link JwsSigningKey.sign} makes it, signed by the provider jose/algorithms.ts
 * names for `alg` and the key's curve: `jose` or this library's own signer.
 */
export async function signJws(key: JwsSigningKey, header: Record<string, unknown>, payload: Record<string, unknown> | Buffer,
  alg: string = key.alg): Promise<string> {
  if (!key.algorithms.includes(alg)) throw refuse(`this key signs ${key.algorithms.join(', ')}, not ${alg}`);
  const provider = jwsProvider(alg, key.publicJwk.crv) === 'standard' ? standardProvider : iyaProvider;
  return provider.sign({ alg, header, payload, keyObject: KEY_OBJECTS.get(key), signer: key });
}

/** RFC 7638 thumbprint, SHA-256, base64url. AKP keys: alg, kty, pub (RFC 9964). */
export function jwkThumbprint(jwk: Jwk): string {
  const required: Record<string, string[]> = { RSA: ['e', 'kty', 'n'], EC: ['crv', 'kty', 'x', 'y'], OKP: ['crv', 'kty', 'x'], AKP: ['alg', 'kty', 'pub'], oct: ['k', 'kty'] };
  const members = required[jwk.kty];
  if (!members) throw refuse(`no thumbprint for kty ${jwk.kty}`);
  const canonical = `{${members.map((m) => `${JSON.stringify(m)}:${JSON.stringify(jwk[m])}`).join(',')}}`;
  return createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

/**
 * The algorithm to sign with: `requested` if given, else the key's. It must be one the key signs,
 * and one the provider advertises when it publishes a list.
 */
export function chooseAlgorithm(key: JwsSigningKey, requested: string | undefined, advertised: readonly string[] | undefined, what: string): string {
  const alg = requested ?? key.alg;
  if (!key.algorithms.includes(alg)) throw refuse(`${what}: the key signs ${key.algorithms.join(', ')}, not ${alg}`);
  if (advertised && !advertised.includes(alg)) throw refuse(`${what}: the provider does not accept ${alg} (it lists ${advertised.join(', ') || 'nothing'})`);
  return alg;
}

