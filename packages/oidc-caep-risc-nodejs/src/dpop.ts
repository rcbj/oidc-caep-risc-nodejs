// DPoP (RFC 9449): a key this relying party holds, the proofs it signs with it, and the nonces the
// servers it talks to hand out. One key per relying party, of any kind the library signs with (see
// signing-key.ts): ES256 (P-256) by default, or whatever `dpopAlg` names, generated when the relying
// party is created and held in memory only, unless the configuration names a private key (`dpopKey`,
// PEM or JWK) so that several processes present the same key.

import { createHash, randomUUID } from 'node:crypto';
import { OidcError } from './errors.ts';
import { header, type HttpAnswer } from './http.ts';
import { JwsSigningKey, SIGNING_ALGS, chooseAlgorithm, signJws, type Jwk } from './signing-key.ts';

/** The algorithm a generated DPoP key signs with when the configuration names none. */
export const DPOP_ALG = 'ES256';

/** The algorithms this library signs DPoP proofs with: every one it signs, EdDSA on Ed25519 only (Ed448: rcbj/iya-sts#2708). */
export const DPOP_SIGNING_ALGS: readonly string[] = SIGNING_ALGS;

/** `htu`: the request URI without its query and fragment (RFC 9449 section 4.2). */
export function htuOf(url: string): string {
  const target = new URL(url);
  return `${target.origin}${target.pathname}`;
}

/** `ath`: base64url of the SHA-256 of the access token (RFC 9449 section 4.2). */
export function athOf(accessToken: string): string {
  return createHash('sha256').update(accessToken, 'ascii').digest('base64url');
}

/** Whether a resource server's 401 asks for a DPoP nonce (RFC 9449 section 9). */
export function asksForNonce(answer: HttpAnswer): boolean {
  if (answer.status !== 401) return false;
  const challenge = header(answer, 'www-authenticate') ?? '';
  return /(^|,)\s*DPoP\b/i.test(challenge) && /error\s*=\s*"?use_dpop_nonce"?/i.test(challenge);
}

/** A DPoP key, its public JWK and thumbprint, and the latest nonce each server origin gave. */
export class DpopSigner {
  readonly #key: JwsSigningKey;
  /** The proof algorithm. */
  readonly alg: string;
  /** The public key, as it goes in a proof's `jwk` header (AKP keys carry their `alg`). */
  readonly jwk: Jwk;
  /** The JWK SHA-256 thumbprint (RFC 7638; AKP: alg, kty, pub): the `dpop_jkt` of an authorization request. */
  readonly thumbprint: string;
  readonly #nonces = new Map<string, string>();

  private constructor(key: JwsSigningKey, alg: string) {
    this.#key = key;
    this.alg = alg;
    const { kid: _kid, ...jwk } = key.publicJwk;
    this.jwk = jwk as Jwk;
    this.thumbprint = key.thumbprint;
  }

  /**
   * The key `material` names (a PEM, or a private JWK as JSON), or a new key for `options.alg`
   * (default ES256). `options.alg` must fit the key; `options.advertised`, the provider's
   * `dpop_signing_alg_values_supported`, must list the algorithm when given. An Ed448 key is refused:
   * iya-sts does not accept Ed448 DPoP proofs until rcbj/iya-sts#2708.
   */
  static async create(material?: string, options: { alg?: string; advertised?: readonly string[] } = {}): Promise<DpopSigner> {
    let key: JwsSigningKey;
    try {
      key = material
        ? JwsSigningKey.fromText(material, options.alg ? { alg: options.alg } : {})
        : JwsSigningKey.generate(options.alg ?? DPOP_ALG).key;
    } catch (err) {
      throw new OidcError('config', `dpopKey could not be used: ${(err as Error).message}`, { cause: err });
    }
    if (key.publicJwk.kty === 'OKP' && key.publicJwk.crv === 'Ed448') {
      throw new OidcError('config', 'dpopKey is an Ed448 key; iya-sts refuses EdDSA DPoP proofs on Ed448 until rcbj/iya-sts#2708 is fixed (use Ed25519)');
    }
    let alg: string;
    try {
      alg = chooseAlgorithm(key, options.alg, options.advertised, 'DPoP');
    } catch (err) {
      throw new OidcError('discovery', (err as Error).message, { cause: err });
    }
    return new DpopSigner(key, alg);
  }

  /** The nonce the server at `url`'s origin last gave, if any. */
  nonceFor(url: string): string | undefined {
    return this.#nonces.get(new URL(url).origin);
  }

  /** Keeps the `DPoP-Nonce` a response carried, as the latest for that server's origin. */
  remember(url: string, answer: HttpAnswer): void {
    const nonce = header(answer, 'dpop-nonce');
    if (nonce) this.#nonces.set(new URL(url).origin, nonce);
  }

  /**
   * One proof for one request. `accessToken`, for a resource request, adds `ath`. The latest nonce
   * for the server's origin goes in when there is one.
   */
  async proof(method: string, url: string, accessToken?: string): Promise<string> {
    const nonce = this.nonceFor(url);
    const claims: Record<string, unknown> = {
      jti: randomUUID(),
      htm: method.toUpperCase(),
      htu: htuOf(url),
      iat: Math.floor(Date.now() / 1000),
      ...(nonce ? { nonce } : {}),
      ...(accessToken ? { ath: athOf(accessToken) } : {}),
    };
    try {
      return await signJws(this.#key, { typ: 'dpop+jwt', jwk: this.jwk }, claims, this.alg);
    } catch (err) {
      throw new OidcError('protocol', `the DPoP proof could not be signed: ${(err as Error).message}`, { cause: err });
    }
  }
}
