import { randomUUID } from 'node:crypto';
import type { ResolvedConfig } from './config.ts';
import { OidcError } from './errors.ts';
import { JwsSigningKey, chooseAlgorithm, signJws } from './signing-key.ts';

/** application/x-www-form-urlencoded, which is how a Basic client id and secret are encoded (RFC 6749). */
function formEncode(value: string): string {
  return encodeURIComponent(value).replace(/%20/g, '+');
}

export type SigningKey = JwsSigningKey;

/**
 * Loads the `private_key_jwt` key (a PEM, or a private JWK as JSON) and fixes its algorithm: `alg`
 * when given, else the key's. A key that does not fit `alg`, an RSA key under 2048 bits, an EC key on
 * a curve other than P-256/P-384/P-521/secp256k1, or an X25519/X448 key fails here, at startup. When
 * the provider lists `token_endpoint_auth_signing_alg_values_supported`, the algorithm must be on it.
 */
export function loadPrivateKey(material: string, alg?: string, advertised?: readonly string[]): SigningKey {
  let key: JwsSigningKey;
  try {
    key = JwsSigningKey.fromText(material, alg ? { alg } : {});
  } catch (err) {
    throw new OidcError('config', `the private_key_jwt key could not be used${alg ? ` for ${alg}` : ''}: ${(err as Error).message}`, { cause: err });
  }
  try {
    chooseAlgorithm(key, key.alg, advertised, 'private_key_jwt');
  } catch (err) {
    throw new OidcError('discovery', (err as Error).message, { cause: err });
  }
  return key;
}

/**
 * Adds this client's authentication to a token or pushed-authorization request.
 * `aud` is the issuer, as its sole audience: that is what iya-sts requires of a client assertion.
 */
export async function applyClientAuth(config: ResolvedConfig, key: SigningKey | undefined, body: URLSearchParams,
  headers: Record<string, string>, audience: string): Promise<void> {
  if (config.tokenEndpointAuthMethod === 'client_secret_basic') {
    const raw = `${formEncode(config.clientId)}:${formEncode(config.clientSecret ?? '')}`;
    headers.authorization = `Basic ${Buffer.from(raw, 'utf8').toString('base64')}`;
    return;
  }
  if (config.tokenEndpointAuthMethod === 'client_secret_post') {
    body.set('client_id', config.clientId);
    body.set('client_secret', config.clientSecret ?? '');
    return;
  }
  if (!key) throw new OidcError('config', 'private_key_jwt has no signing key');
  const now = Math.floor(Date.now() / 1000);
  let assertion: string;
  try {
    assertion = await signJws(
      key,
      { typ: 'JWT', ...(key.publicJwk.kid ? { kid: key.publicJwk.kid } : {}) },
      { iss: config.clientId, sub: config.clientId, aud: audience, jti: randomUUID(), iat: now, exp: now + 60 },
    );
  } catch (err) {
    throw new OidcError('protocol', `the client assertion could not be signed: ${(err as Error).message}`, { cause: err });
  }
  body.set('client_id', config.clientId);
  body.set('client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
  body.set('client_assertion', assertion);
}
