import { createHash, timingSafeEqual } from 'node:crypto';
import { ASYMMETRIC_JWS_ALGS } from './discovery.ts';
import { OidcError } from './errors.ts';
import { send, type TlsOptions } from './http.ts';
import { verifyJws, type Jwk } from './ssf/jws.ts';

/** `typ` values that are some other token. An ID token must not carry one (RFC 8725). */
const NOT_ID_TOKEN = new Set([
  'at+jwt', 'application/at+jwt', 'logout+jwt', 'secevent+jwt', 'dpop+jwt',
  'token-introspection+jwt', 'software-statement+jwt', 'jwt-bearer',
]);

export interface IdTokenChecks {
  issuer: string;
  clientId: string;
  /** The only algorithms to accept. HMAC names are verified with `clientSecret` and nothing else. */
  algorithms: string[];
  /** The provider's published keys (its JWKS `keys`). */
  jwks: readonly Jwk[];
  nonce?: string;
  accessToken?: string;
  code?: string;
  maxAge?: number;
  clockToleranceSec: number;
  maxIdTokenAgeSec: number;
  /** When a refresh returns an ID token, its `sub` must be this one (OIDC Core section 12.2). */
  previousSub?: string;
  clientSecret?: string;
  /**
   * Default false here; the relying party passes its `requireIdTokenTypAndAtHash` (default true).
   * When true, the header must carry `typ`, and `at_hash` must be present whenever `accessToken` is given.
   */
  requireTypAndAtHash?: boolean;
  /** When `acrValues` was requested: `acr` must be present and be one of these. */
  acrValues?: string[];
}

function same(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

/**
 * The hash behind `at_hash` / `c_hash` for each `alg`, as iya-sts computes it. No standard defines it for
 * the post-quantum and composite algorithms, so this is an explicit table, never a rule read from the
 * digits in the name (that would give ML-DSA-65, ML-DSA-87 and the Ed25519 composites the wrong hash).
 * EdDSA is SHA-512 on Ed25519 and Ed448 alike: iya-sts does not switch on the curve. `Ed25519` (RFC
 * 9864, never emitted by iya-sts in JOSE) is SHA-512 as EdDSA on that curve is. Anything else: SHA-256.
 */
const CLAIM_HASH: Readonly<Record<string, 'sha256' | 'sha384' | 'sha512' | 'shake256-114'>> = Object.freeze({
  RS256: 'sha256', PS256: 'sha256', ES256: 'sha256', HS256: 'sha256', ES256K: 'sha256',
  RS384: 'sha384', PS384: 'sha384', ES384: 'sha384', HS384: 'sha384',
  RS512: 'sha512', PS512: 'sha512', ES512: 'sha512', HS512: 'sha512',
  EdDSA: 'sha512', Ed25519: 'sha512',
  'ML-DSA-44': 'sha256', 'ML-DSA-65': 'sha384', 'ML-DSA-87': 'sha512',
  'SLH-DSA-SHA2-128s': 'sha256', 'SLH-DSA-SHAKE-128s': 'sha256',
  'ML-DSA-44-ES256': 'sha256', 'ML-DSA-65-ES256': 'sha256',
  'ML-DSA-65-ES384': 'sha384', 'ML-DSA-87-ES384': 'sha384',
  'ML-DSA-44-Ed25519': 'sha512', 'ML-DSA-65-Ed25519': 'sha512',
  'ML-DSA-87-Ed448': 'shake256-114',
});

/** The hash half an `at_hash` or `c_hash` is: base64url of the left half of the digest `alg` names (CLAIM_HASH). */
export function hashClaim(value: string, alg: string): string {
  const name = Object.hasOwn(CLAIM_HASH, alg) ? CLAIM_HASH[alg]! : 'sha256';
  const digest = name === 'shake256-114'
    ? createHash('shake256', { outputLength: 114 }).update(value).digest()
    : createHash(name).update(value).digest();
  return digest.subarray(0, digest.length / 2).toString('base64url');
}

function checkHash(claim: unknown, value: string, alg: string, name: string, required = false): void {
  if (claim === undefined) {
    if (required) throw new OidcError('validation', `the ID token has no ${name}, and this client requires it`);
    return;
  }
  if (typeof claim !== 'string' || !same(claim, hashClaim(value, alg))) {
    throw new OidcError('validation', `the ID token's ${name} does not match`);
  }
}

/**
 * `iss`, `aud`, `exp`, `nbf` and the token's age (RFC 7519 section 4.1, OIDC Core section 3.1.3.7),
 * with the clock tolerance. `exp` and `iat` are required.
 */
function checkRegisteredClaims(payload: Record<string, unknown>, checks: IdTokenChecks): void {
  const now = Math.floor(Date.now() / 1000);
  const skew = checks.clockToleranceSec;
  if (payload.iss !== checks.issuer) throw new OidcError('validation', `the ID token iss is ${String(payload.iss)}, not ${checks.issuer}`);
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(checks.clientId)) throw new OidcError('validation', `the ID token audience is ${aud.map(String).join(', ')}, not ${checks.clientId}`);
  if (typeof payload.exp !== 'number') throw new OidcError('validation', 'the ID token has no exp');
  if (payload.exp <= now - skew) throw new OidcError('validation', 'the ID token exp is in the past: it has expired');
  if (payload.nbf !== undefined && (typeof payload.nbf !== 'number' || payload.nbf > now + skew)) {
    throw new OidcError('validation', 'the ID token nbf is in the future');
  }
  if (typeof payload.iat !== 'number') throw new OidcError('validation', 'the ID token has no iat');
  if (now - payload.iat > checks.maxIdTokenAgeSec + skew) throw new OidcError('validation', `the ID token iat is more than ${checks.maxIdTokenAgeSec} seconds old`);
}

/**
 * Verifies an ID token: signature, issuer, audience, time, `typ`, `nonce`, `azp`, and `at_hash` / `c_hash`
 * when those claims are present. Returns the payload.
 */
export async function validateIdToken(token: string, checks: IdTokenChecks): Promise<Record<string, unknown>> {
  let header: Record<string, unknown>;
  try {
    const first = token.split('.')[0] ?? '';
    header = JSON.parse(Buffer.from(first, 'base64url').toString('utf8')) as Record<string, unknown>;
    if (!header || typeof header !== 'object' || Array.isArray(header) || token.split('.').length !== 3) throw new Error('not a JWS header');
  } catch (err) {
    throw new OidcError('signature', `the ID token is not a compact JWS: ${(err as Error).message}`, { cause: err });
  }
  const alg = String(header.alg ?? '');
  if (!checks.algorithms.includes(alg)) throw new OidcError('signature', `the ID token is signed with ${alg || '(no alg)'}, which this client does not accept`);
  if (header.crit !== undefined) throw new OidcError('validation', 'the ID token has a crit header this client does not understand');
  const typ = header.typ === undefined ? '' : String(header.typ).toLowerCase();
  if (!typ && checks.requireTypAndAtHash) throw new OidcError('validation', 'the ID token header has no typ, and this client requires JWT');
  if (typ && (typ !== 'jwt' && typ !== 'application/jwt' || NOT_ID_TOKEN.has(typ))) {
    throw new OidcError('validation', `the ID token typ is ${String(header.typ)}, not an ID token`);
  }
  const hmac = alg.startsWith('HS');
  if (hmac && !checks.clientSecret) throw new OidcError('config', `${alg} ID tokens need the client secret`);
  // The signature (ssf/jws.ts, by jose or the iya provider): the algorithm is the one allowed here, the key the
  // provider's by kid, an HMAC the client secret's.
  const verified = await verifyJws(token, checks.jwks, {
    algorithms: [alg],
    ...(hmac ? { secret: checks.clientSecret! } : {}),
    what: 'the ID token',
    owner: 'the provider',
  });
  const payload = verified.payload;
  checkRegisteredClaims(payload, checks);
  if (typeof payload.sub !== 'string' || !payload.sub) throw new OidcError('validation', 'the ID token has no sub');
  if (typeof payload.iat !== 'number') throw new OidcError('validation', 'the ID token has no iat');
  if (payload.iat > Math.floor(Date.now() / 1000) + checks.clockToleranceSec) {
    throw new OidcError('validation', 'the ID token iat is in the future, beyond the clock tolerance');
  }
  const aud = payload.aud;
  const audiences = Array.isArray(aud) ? aud.map(String) : [String(aud ?? '')];
  if (audiences.length > 1 && payload.azp !== checks.clientId) {
    throw new OidcError('validation', 'an ID token with several audiences must name this client as azp');
  }
  if (payload.azp !== undefined && payload.azp !== checks.clientId) {
    throw new OidcError('validation', `the ID token azp is ${String(payload.azp)}, not ${checks.clientId}`);
  }
  if (checks.nonce !== undefined) {
    if (typeof payload.nonce !== 'string' || !same(payload.nonce, checks.nonce)) {
      throw new OidcError('validation', 'the ID token nonce does not match this sign-in');
    }
  }
  if (checks.previousSub !== undefined && payload.sub !== checks.previousSub) {
    throw new OidcError('validation', 'the refreshed ID token is for a different subject');
  }
  if (checks.accessToken) checkHash(payload.at_hash, checks.accessToken, alg, 'at_hash', checks.requireTypAndAtHash === true);
  if (checks.code) checkHash(payload.c_hash, checks.code, alg, 'c_hash');
  if (checks.acrValues && checks.acrValues.length) {
    if (typeof payload.acr !== 'string' || !payload.acr) throw new OidcError('validation', 'acr_values was requested and the ID token has no acr');
    if (!checks.acrValues.includes(payload.acr)) throw new OidcError('validation', `the ID token acr ${payload.acr} is not one of the requested acr_values`);
  }
  if (checks.maxAge !== undefined) {
    if (typeof payload.auth_time !== 'number') throw new OidcError('validation', 'max_age was requested and the ID token has no auth_time');
    if (payload.auth_time < Math.floor(Date.now() / 1000) - checks.maxAge - checks.clockToleranceSec) {
      throw new OidcError('validation', 'the ID token auth_time is older than max_age');
    }
  }
  return payload;
}

/** Fetches a JWKS and returns its keys. Called again when a signature names a key this copy does not hold. */
export async function fetchJwks(jwksUri: string, tls: TlsOptions): Promise<Jwk[]> {
  const answer = await send(jwksUri, { headers: { accept: 'application/json' } }, tls, 'discovery');
  if (answer.status !== 200) throw new OidcError('discovery', `the JWKS at ${jwksUri} answered ${answer.status}`);
  let body: unknown;
  try {
    body = JSON.parse(answer.body);
  } catch (err) {
    throw new OidcError('discovery', `the JWKS at ${jwksUri} is not JSON`, { cause: err });
  }
  const keys = (body as { keys?: unknown }).keys;
  if (!body || typeof body !== 'object' || !Array.isArray(keys)) throw new OidcError('discovery', `the JWKS at ${jwksUri} has no keys`);
  return (keys as unknown[]).filter((k): k is Jwk => !!k && typeof k === 'object' && typeof (k as Jwk).kty === 'string');
}

const SYMMETRIC = /^HS(256|384|512)$/;

/**
 * The algorithms an ID token from this provider may use. `pinned` (idTokenSignedResponseAlg) is the one
 * algorithm when set; otherwise the allow-list (idTokenSigningAlgs, default `["RS256"]`). Every allowed
 * algorithm must be one this client verifies, and must be advertised by the provider; `none` never is.
 * An HMAC algorithm is accepted only because it was named.
 */
export function idTokenAlgorithms(advertised: readonly string[], pinned?: string, allowList: readonly string[] = ['RS256']): string[] {
  const wanted = pinned ? [pinned] : [...allowList];
  for (const alg of wanted) {
    if (alg.toLowerCase() === 'none') throw new OidcError('config', 'an ID token algorithm of none is never accepted');
    if (!SYMMETRIC.test(alg) && !(ASYMMETRIC_JWS_ALGS as readonly string[]).includes(alg)) {
      throw new OidcError('config', `this client cannot verify ID token alg ${alg}`);
    }
  }
  if (pinned) {
    if (!advertised.includes(pinned)) throw new OidcError('discovery', `the provider does not advertise id_token alg ${pinned}`);
    return [pinned];
  }
  const allowed = wanted.filter((alg) => advertised.includes(alg));
  if (!allowed.length) {
    throw new OidcError('discovery', `the provider advertises none of the allowed ID token algorithms (${wanted.join(', ')}); it advertises ${advertised.join(', ')}`);
  }
  return allowed;
}
