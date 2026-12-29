// Verifying a JWS (an ID token, a signed UserInfo response, a Security Event Token, RFC 8417)
// against the provider's or transmitter's published keys. This module is the POLICY, and it is the
// same whoever does the cryptography: the algorithm must be one the caller allows; `crit` is
// refused; the key is chosen by `kid` from the JWKS, never from the token, and its type must fit
// the algorithm (an EC key on another curve, an OKP key whose crv the algorithm does not use, or an
// AKP key bound to another algorithm is not a candidate); an RSA key is at least 2048 bits; an HMAC
// secret is at least the hash's size; `none` is never verified, and HMAC never for a SET.
//
// The cryptography is `jose`'s (jose/standard.ts) for RSA, ECDSA on the P curves, EdDSA on Ed25519,
// ML-DSA and HMAC, and this library's own (jose/iya-jws.ts) for ES256K, Ed448, SLH-DSA and the
// composite ML-DSA algorithms. jose/algorithms.ts is the one table that chooses.

import { createPublicKey } from 'node:crypto';
import { OidcError } from '../errors.ts';
import { jwsProvider } from '../jose/algorithms.ts';
import { nonStrictJwkMember } from '../jose/base64url.ts';
import { compositeMessageOf, MalformedJws } from '../jose/iya-jws.ts';
import { iyaProvider } from '../jose/iya.ts';
import type { JoseProvider } from '../jose/provider.ts';
import { standardProvider } from '../jose/standard.ts';

export interface Jwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  [member: string]: unknown;
}

const fail = (message: string, cause?: unknown): OidcError => new OidcError('signature', message, cause === undefined ? undefined : { cause });

/** The key each asymmetric algorithm needs (the provider does not matter here). */
type Shape =
  | { kty: 'RSA' }
  | { kty: 'EC'; crv: string }
  | { kty: 'OKP'; curves: readonly string[] }
  | { kty: 'AKP' };

const RSA: Shape = { kty: 'RSA' };
const AKP: Shape = { kty: 'AKP' };

const ALGS: Record<string, Shape> = {
  RS256: RSA, RS384: RSA, RS512: RSA, PS256: RSA, PS384: RSA, PS512: RSA,
  ES256: { kty: 'EC', crv: 'P-256' },
  ES384: { kty: 'EC', crv: 'P-384' },
  ES512: { kty: 'EC', crv: 'P-521' },
  ES256K: { kty: 'EC', crv: 'secp256k1' },
  EdDSA: { kty: 'OKP', curves: ['Ed25519', 'Ed448'] },
  Ed25519: { kty: 'OKP', curves: ['Ed25519'] },
  'ML-DSA-44': AKP, 'ML-DSA-65': AKP, 'ML-DSA-87': AKP,
  'SLH-DSA-SHA2-128s': AKP, 'SLH-DSA-SHAKE-128s': AKP,
  'ML-DSA-44-ES256': AKP, 'ML-DSA-65-ES256': AKP, 'ML-DSA-65-ES384': AKP, 'ML-DSA-87-ES384': AKP,
  'ML-DSA-44-Ed25519': AKP, 'ML-DSA-65-Ed25519': AKP, 'ML-DSA-87-Ed448': AKP,
};

const PROVIDERS: Record<string, JoseProvider> = { standard: standardProvider, iya: iyaProvider };

/** The provider for `alg` with this key (the key's curve decides EdDSA), from jose/algorithms.ts. */
function providerFor(alg: string, crv?: unknown): JoseProvider {
  const name = jwsProvider(alg, crv);
  if (!name) throw fail(`${alg} has no provider`);
  return PROVIDERS[name]!;
}

/** Strict base64url (RFC 7515 section 2): no padding, nothing outside the alphabet, no stray trailing bits. */
const b64url = (value: string, what: string): Buffer => {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw fail(`the JWS ${what} is not base64url`);
  if (value.length % 4 === 1) throw fail(`the JWS ${what} is not canonical base64url`);
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw fail(`the JWS ${what} is not canonical base64url`);
  return bytes;
};

/** Whether the key could be one for this algorithm, before any cryptography. */
function fits(jwk: Jwk, alg: string, shape: Shape): boolean {
  if (jwk.kty !== shape.kty) return false;
  if (jwk.use && jwk.use !== 'sig') return false;
  if (jwk.alg && jwk.alg !== alg) return false;
  switch (shape.kty) {
    case 'EC': return jwk.crv === shape.crv;
    case 'OKP': return typeof jwk.crv === 'string' && shape.curves.includes(jwk.crv);
    // An AKP key is bound to one algorithm (RFC 9964 section 3): alg is required.
    case 'AKP': return jwk.alg === alg && typeof jwk.pub === 'string';
    default: return true;
  }
}

/** Verifies with one key. False on a wrong signature; throws when the key is unusable. */
async function verifyWith(alg: string, shape: Shape, jwk: Jwk, token: string, data: Buffer, sig: Buffer): Promise<boolean> {
  // Every base64url member of the key is decoded strictly, before either provider reads it.
  const member = nonStrictJwkMember(jwk);
  if (member) throw new Error(`its ${member} is not canonical base64url`);
  if (shape.kty === 'RSA') {
    const bits = createPublicKey({ key: jwk as never, format: 'jwk' }).asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < 2048) throw new Error(`the RSA key is ${bits} bits; at least 2048 are required`);
  }
  return providerFor(alg, jwk.crv).verify({ alg, token, data, signature: sig, key: jwk });
}

/** M' = Prefix || Label || len(ctx) = 0x00 || PH(M) (draft-ietf-jose-pq-composite-sigs, RFC 10073). */
export function compositeMessage(alg: string, message: Buffer): Buffer {
  const out = compositeMessageOf(alg, message);
  if (!out) throw fail(`${alg} is not a composite algorithm`);
  return out;
}

/** The JWS algorithms this module verifies. HMAC and `none` are not among them. */
export const SUPPORTED_JWS_ALGS: readonly string[] = Object.freeze(Object.keys(ALGS));

export interface VerifiedJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  /** The published key that verified it (absent for an HMAC). */
  jwk?: Jwk;
}

/** The HMAC algorithms, for an ID token signed with the client secret (never for a SET). */
const HMAC: Record<string, number> = { HS256: 32, HS384: 48, HS512: 64 };

export interface JwsOptions {
  /** The only algorithms to accept, chosen by the verifier (RFC 8725 section 3.1). */
  algorithms: readonly string[];
  /** The client secret's octets, for HS256/384/512. Without it an HMAC token is refused. */
  secret?: string | Buffer;
  /** What the token is, for messages: `the SET`, `the ID token`. */
  what?: string;
  /** Whose keys they are, for messages: `the transmitter`, `the provider`. */
  owner?: string;
}

/** Verifies a compact JWS against the keys of a JWKS and returns its header and payload. */
export async function verifyCompactJws(token: string, keys: readonly Jwk[]): Promise<VerifiedJws> {
  return verifyJws(token, keys, { algorithms: SUPPORTED_JWS_ALGS });
}

/**
 * Verifies a compact JWS with one of `options.algorithms`: an asymmetric algorithm against the JWKS,
 * an HMAC one against `options.secret` (at least the hash's size, RFC 7518 section 3.2).
 */
export async function verifyJws(token: string, keys: readonly Jwk[], options: JwsOptions): Promise<VerifiedJws> {
  const what = options.what ?? 'the SET';
  const owner = options.owner ?? 'the transmitter';
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw fail(`${what} is not a compact JWS`);
  const h = parts[0];
  const p = parts[1];
  const s = parts[2];
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(b64url(h, 'header').toString('utf8')) as Record<string, unknown>;
    payload = JSON.parse(b64url(p, 'payload').toString('utf8')) as Record<string, unknown>;
  } catch (err) {
    if (err instanceof OidcError) throw err;
    throw fail(`${what}'s header or payload is not JSON`, err);
  }
  if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') {
    throw fail(`${what}'s header or payload is not a JSON object`);
  }
  const alg = String(header.alg ?? '');
  const hmac = Object.hasOwn(HMAC, alg) ? HMAC[alg] : undefined;
  const spec = Object.hasOwn(ALGS, alg) ? ALGS[alg] : undefined;
  if (!options.algorithms.includes(alg) || (!spec && !hmac)) {
    throw fail(`${what} is signed with ${alg || '(no alg)'}, which this client does not verify (accepted: ${options.algorithms.join(', ')})`);
  }
  if (header.crit !== undefined) throw fail(`${what}'s header has a crit member this client does not understand`);
  const data = Buffer.from(`${h}.${p}`, 'ascii');
  const sig = b64url(s, 'signature');
  if (hmac) {
    if (options.secret === undefined) throw fail(`${what} is signed with ${alg}, and there is no client secret to verify it with`);
    const secret = Buffer.from(options.secret);
    const size = hmac;
    if (secret.length < size) throw fail(`the client secret is ${secret.length} octets; ${alg} needs at least ${size} (RFC 7518 section 3.2)`);
    let ok: boolean;
    try {
      ok = await providerFor(alg).verify({ alg, token, data, signature: sig, key: secret });
    } catch (err) {
      throw fail(`${what}'s signature does not verify against the client secret`, err);
    }
    if (ok) return { header, payload };
    throw fail(`${what}'s signature does not verify against the client secret`);
  }
  const kid = typeof header.kid === 'string' ? header.kid : undefined;
  const candidates = keys.filter((k) => (kid ? k.kid === kid : true) && fits(k, alg, spec!));
  if (!candidates.length) throw fail(`${owner} publishes no ${spec!.kty} signing key${kid ? ` with kid ${kid}` : ''} for ${alg}`);
  let unusable: unknown;
  for (const jwk of candidates) {
    try {
      if (await verifyWith(alg, spec!, jwk, token, data, sig)) return { header, payload, jwk };
    } catch (err) {
      if (err instanceof OidcError) throw err;
      if (err instanceof MalformedJws) throw fail(err.message, err);
      unusable = err;
    }
  }
  if (unusable && candidates.length === 1) {
    throw fail(`the key ${candidates[0]!.kid ?? ''} cannot be used for ${alg}: ${(unusable as Error).message}; ${what}'s signature does not verify`, unusable);
  }
  throw fail(`${what}'s signature does not verify against ${owner}'s keys`);
}
