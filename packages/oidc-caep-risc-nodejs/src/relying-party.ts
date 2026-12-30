// A confidential OpenID Connect relying party: Authorization Code (OIDC Core section 3.1) with PKCE
// (RFC 7636), a client secret or private_key_jwt at the token endpoint, DPoP (RFC 9449) when the
// provider offers it, and the checks RFC 9700 asks for. The browser only ever carries a code. Tokens
// stay in this process, in a per-session cache the application reads a valid access token from.

import { createHash, timingSafeEqual } from 'node:crypto';
import { applyClientAuth, loadPrivateKey, type SigningKey } from './client-auth.ts';
import { clientIdMetadataDocument as buildClientIdMetadataDocument, clientIdUrlProblem, dynamicRegistrationMetadata } from './client-metadata.ts';
import { checkRedirectUri, finishConfig, readConfigFile, type RelyingPartyConfig, type ResolvedConfig } from './config.ts';
import { discoverProvider, type ProviderMetadata } from './discovery.ts';
import { DpopSigner, asksForNonce } from './dpop.ts';
import { checkEncryptionKey, decryptCompactJwe, isCompactJwe, publicEncryptionJwk, type EncJwk } from './jwe.ts';
import { OidcError, type OidcErrorCode } from './errors.ts';
import { send, type HttpAnswer, type TlsOptions } from './http.ts';
import { fetchJwks, idTokenAlgorithms, validateIdToken } from './id-token.ts';
import { codeChallengeS256, randomToken } from './pkce.ts';
import type { AccessRequest, Decision, EmbeddedPep } from './pep.ts';
import { MemoryTokenStore, memoryStoreKeyProvider, type CachedSession, type StoredSession, type TokenStore } from './token-store.ts';
import { redactSecrets, redactTokens, type CacheKeyProvider } from './cache-crypto.ts';
import { SessionCache, type SessionRead } from './session-cache.ts';
import type { Jwk } from './ssf/jws.ts';
import { trackedFromLogin, type TrackedSession } from './ssf/session-index.ts';

/** An access token is renewed when it has this little time left. */
const RENEW_BEFORE_MS = 30_000;

/**
 * A refresh refused with invalid_grant reads the store at once and, finding no rotated entry, once
 * more after this long, for another process's write-back still on its way. As the sibling libraries.
 */
const REFRESH_RACE_SETTLE_MS = 250;

/** The default idle timeout of a cached session: 24 hours. */
export const DEFAULT_IDLE_TIMEOUT_MS = 24 * 60 * 60_000;
/** The default absolute lifetime of a cached session: 30 days. */
export const DEFAULT_ABSOLUTE_LIFETIME_MS = 30 * 24 * 60 * 60_000;

const FRONT_CHANNEL_TOKENS = ['access_token', 'id_token', 'refresh_token', 'token_type'];

/** What one sign-in established. The tokens are for this process; do not put them in a page. */
export interface OidcLogin {
  subject: string;
  issuer: string;
  email?: string;
  name?: string;
  preferredUsername?: string;
  /** The provider's session id, the ID token `sid` claim, when it sent one. */
  sid?: string;
  claims: Record<string, unknown>;
  accessToken: string;
  refreshToken?: string;
  idToken: string;
  tokenType: string;
  /** When the access token expires, from `expires_in`. */
  expiresAt?: Date;
  scope?: string;
  /**
   * The session these tokens are cached under, after {@link RelyingParty.complete}: the id the
   * application passed, or one made for it. {@link RelyingParty.accessToken} takes it.
   */
  session?: string;
}

/** What the application keeps between the redirect to the provider and the callback. */
export interface Transaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  maxAge?: number;
  /** Set when this sign-in must come back as the same subject (signing that account in again). */
  expectedSub?: string;
  /** The `acr_values` requested. The ID token's `acr` must be one of them. */
  acrValues?: string[];
}

export interface AuthorizeOptions {
  redirectUri?: string;
  scope?: string;
  /** `login` asks the provider to authenticate again, which is how a second account is added. */
  prompt?: string;
  loginHint?: string;
  maxAge?: number;
  /** Replaces the configured `acrValues` for this request: space-separated. */
  acrValues?: string;
  expectedSub?: string;
}

export interface CompleteOptions {
  /**
   * The application's id for the session this sign-in starts. The tokens are cached under it. When
   * omitted, one is made and returned as {@link OidcLogin.session}.
   */
  session?: string;
  /**
   * The Shared Signals receiver that follows this application's sessions. When given, the session is
   * tracked BEFORE its tokens are cached, and a track() that fails fails the sign-in with nothing
   * cached, so there is never a cached session a revocation cannot find.
   */
  receiver?: {
    /** Answers true when this call added the session (as {@link SignalsReceiver.track} does). */
    track(session: TrackedSession): unknown;
    untrack?(localId: string, options?: { removeTokens?: boolean }): unknown;
  };
  /** When the application's session ends anyway, for the receiver's index. */
  sessionExpiresAt?: Date;
}

/** Options that are objects rather than configuration. */
export interface RelyingPartyOptions {
  /** Where sign-in tokens are cached. Default: this process's memory ({@link MemoryTokenStore}). */
  tokenStore?: TokenStore | TokenStore<StoredSession>;
  /**
   * The keys that encrypt every cache entry and key the slot HMAC. Default: for the library's own
   * {@link MemoryTokenStore} (the default store, or one passed in), the store's own random key (a
   * {@link RandomCacheKeyProvider} made with the store, shared by every relying party over it); for any other store, none — its entries are written as before, in
   * plain JSON, and one warning names this option. Give a shared or persistent store a
   * {@link StaticCacheKeyProvider}, or a provider over a KMS, so that every process reads the others'.
   */
  cacheKeyProvider?: CacheKeyProvider;
  /** Milliseconds a cached session may go unused before it is no session. Default 24 hours; 0 turns it off. */
  idleTimeout?: number;
  /** Milliseconds after the sign-in a cached session lasts, however often it is refreshed. Default 30 days; 0 turns it off. */
  absoluteLifetime?: number;
  /** Bound into every encrypted entry. Default `oidc-caep-risc-nodejs/<client_id>`. Processes sharing a store use the same one. */
  cacheNamespace?: string;
  /** Where the relying party warns. Default console. */
  log?: Pick<Console, 'warn'>;
}

function lifetime(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) throw new OidcError('config', `${name} must be a number of milliseconds, 0 or more`);
  return value;
}

/** An access token and how to present it: `Bearer`, or `DPoP` with a proof. */
export interface AccessToken {
  accessToken: string;
  tokenType: string;
  expiresAt?: Date;
  scope?: string;
}

/** A request to a resource server, made by {@link RelyingParty.fetchResource}. */
export interface ResourceRequest {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

/** The redirect to send the browser to, and the transaction to store until the callback. */
export interface AuthorizeRequest extends Transaction {
  /** The provider's authorization endpoint, with the request or a `request_uri` from PAR. */
  url: string;
}

export interface RefreshOptions {
  scope?: string;
  /** The sign-in being refreshed. A new ID token's subject is checked against it. */
  previous?: OidcLogin;
}

/** A client-credentials token: an {@link AccessToken}. */
export type ClientCredentials = AccessToken;

interface TokenResponse {
  access_token: string;
  token_type: string;
  id_token?: string;
  refresh_token?: string;
  expires_in?: number;
  scope?: string;
}

function same(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

function claimString(claims: Record<string, unknown>, name: string): string | undefined {
  const value = claims[name];
  return typeof value === 'string' && value ? value : undefined;
}

function paramsOf(callback: URLSearchParams | Record<string, string | undefined>): URLSearchParams {
  if (callback instanceof URLSearchParams) return callback;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(callback)) if (value !== undefined) params.set(key, value);
  return params;
}

/**
 * A confidential OpenID Connect client. Build it with {@link RelyingParty.fromFile} or
 * {@link RelyingParty.create}; both load the provider's metadata before returning.
 */
export class RelyingParty {
  readonly config: ResolvedConfig;
  /** The provider's metadata, loaded by {@link RelyingParty.create}. */
  readonly metadata: ProviderMetadata;

  /** The token cache's absolute lifetime in milliseconds (`absoluteLifetime`); 0 when it is off. */
  get absoluteLifetime(): number {
    return this.#cache.absoluteLifetime;
  }
  readonly #key: SigningKey | undefined;
  readonly #dpop: DpopSigner | undefined;
  /** This client's private encryption keys, for JWE ID Tokens and UserInfo. */
  readonly #encryptionKeys: EncJwk[];
  readonly #pep: EmbeddedPep | null;
  readonly #cache: SessionCache;
  /**
   * The refresh in flight for each session, so concurrent callers share one. removeSession() marks
   * it cancelled, and a cancelled refresh never writes its tokens back.
   */
  readonly #renewing = new Map<string, { promise: Promise<AccessToken>; cancelled: boolean }>();
  #jwks: Jwk[] | undefined;
  /** Counts JWKS fetches, so a validation that failed knows whether another caller already refetched. */
  #jwksVersion = 0;
  /** The JWKS fetch in flight: every caller that needs the keys meanwhile waits for this one. */
  #jwksFetch: Promise<Jwk[]> | undefined;
  #algorithms: string[];
  readonly #usedCodes = new Map<string, number>();
  #clientCredentials: { scope: string; token: ClientCredentials; until: number } | undefined;
  /** The client-credentials request in flight, per scope. */
  readonly #clientCredentialsFetch = new Map<string, Promise<ClientCredentials>>();

  private constructor(config: ResolvedConfig, metadata: ProviderMetadata, key: SigningKey | undefined,
    dpop: DpopSigner | undefined, pep: EmbeddedPep | null, cache: SessionCache) {
    // A copy, so the redacting toJSON/inspect go on this relying party's configuration and never on
    // an object the application passed in.
    this.config = redactSecrets({ ...config }, 'ResolvedConfig');
    this.metadata = metadata;
    this.#key = key;
    this.#dpop = dpop;
    this.#encryptionKeys = config.encryptionKeys ?? [];
    this.#pep = pep;
    this.#cache = cache;
    const shown = `RelyingParty { issuer: ${JSON.stringify(metadata.issuer)}, clientId: ${JSON.stringify(config.clientId)} }`;
    Object.defineProperties(this, {
      toString: { value: () => shown, enumerable: false },
      toJSON: { value: () => ({ issuer: metadata.issuer, clientId: config.clientId }), enumerable: false },
      [Symbol.for('nodejs.util.inspect.custom')]: { value: () => shown, enumerable: false },
    });
    this.#algorithms = idTokenAlgorithms(metadata.id_token_signing_alg_values_supported, config.idTokenSignedResponseAlg, config.idTokenSigningAlgs);
  }

  /** Reads a configuration file, discovers the provider, and returns a client. */
  static async fromFile(path: string, options: RelyingPartyOptions = {}): Promise<RelyingParty> {
    return RelyingParty.create(readConfigFile(path), options);
  }

  /**
   * Discovers the provider (or uses metadata already loaded) and returns a client. A configuration
   * built by hand gets the same defaults and checks as one read from a file.
   */
  static async create(input: RelyingPartyConfig, options: RelyingPartyOptions = {}): Promise<RelyingParty> {
    const config = finishConfig(input);
    if (config.tokenEndpointAuthMethod === 'private_key_jwt' && !config.privateKeyPem) {
      throw new OidcError('config', 'private_key_jwt needs a private key');
    }
    if (config.tokenEndpointAuthMethod !== 'private_key_jwt' && !config.clientSecret) {
      throw new OidcError('config', `${config.tokenEndpointAuthMethod} needs a client secret`);
    }
    const tls = config.tlsCa ? { ca: config.tlsCa } : {};
    if (!config.allowInsecure) {
      for (const [name, value] of [['issuer', config.issuer], ['metadataUrl', config.metadataUrl]] as const) {
        if (value && new URL(value.startsWith('http') ? value : `https://${value}`).protocol === 'http:' && name === 'issuer') {
          throw new OidcError('config', 'issuer must use https (set allowInsecure for a development provider)');
        }
      }
    }
    let metadata = config.metadata;
    if (!metadata) {
      if (!config.metadataUrl) throw new OidcError('config', 'metadataUrl or metadata is required');
      if (!config.allowInsecure && new URL(config.metadataUrl).protocol !== 'https:') {
        throw new OidcError('config', 'metadataUrl must use https (set allowInsecure for a development provider)');
      }
      metadata = await discoverProvider(config.metadataUrl, tls);
    }
    if (!config.allowInsecure) {
      for (const [name, value] of Object.entries(metadata)) {
        if (typeof value === 'string' && value.startsWith('http:') && name.endsWith('endpoint') || name === 'jwks_uri' && typeof value === 'string' && value.startsWith('http:') || name === 'issuer' && typeof value === 'string' && value.startsWith('http:')) {
          throw new OidcError('discovery', `${name} must use https: ${value}`);
        }
      }
    }
    const methods = metadata.token_endpoint_auth_methods_supported;
    if (methods && !methods.includes(config.tokenEndpointAuthMethod)) {
      throw new OidcError('discovery', `the provider does not advertise ${config.tokenEndpointAuthMethod}`);
    }
    const challenges = metadata.code_challenge_methods_supported;
    if (challenges && !challenges.includes('S256')) throw new OidcError('discovery', 'the provider does not advertise PKCE S256');
    const parEndpoint = metadata.pushed_authorization_request_endpoint;
    if (metadata.require_pushed_authorization_requests) {
      if (config.par === 'never') throw new OidcError('config', 'par is never, and the provider requires pushed authorization requests');
      if (!parEndpoint) throw new OidcError('discovery', 'the provider requires pushed authorization requests and has no pushed authorization endpoint');
    }
    if (config.par === 'always' && !parEndpoint) throw new OidcError('discovery', 'par is always, and the provider has no pushed authorization endpoint');
    const dpopAlgs = metadata.dpop_signing_alg_values_supported;
    let dpop: DpopSigner | undefined;
    if (config.dpop !== 'never') {
      // The key (and with it the algorithm) first; then whether the provider takes that algorithm.
      const signer = await DpopSigner.create(config.dpopKeyPem, config.dpopAlg ? { alg: config.dpopAlg } : {});
      const offered = !!dpopAlgs && dpopAlgs.includes(signer.alg);
      if (config.dpop === 'always' && !offered) {
        throw new OidcError('discovery', dpopAlgs
          ? `dpop is always, and the provider does not accept ${signer.alg} proofs (${dpopAlgs.join(', ')})`
          : 'dpop is always, and the provider does not advertise dpop_signing_alg_values_supported');
      }
      if (offered) dpop = signer;
    }
    const key = config.privateKeyPem
      ? loadPrivateKey(config.privateKeyPem, config.privateKeyAlg, metadata.token_endpoint_auth_signing_alg_values_supported)
      : undefined;
    for (const jwk of config.encryptionKeys ?? []) {
      try {
        checkEncryptionKey(jwk);
      } catch (err) {
        throw new OidcError('config', (err as Error).message, { cause: err });
      }
    }
    // pep.ts, and through it iya-pep, load only when a pep section is present.
    const pep = config.pep != null ? await (await import('./pep.ts')).buildEmbeddedPep(config, metadata, dpop) : null;
    return new RelyingParty(config, metadata, key, dpop, pep, sessionCacheFor(config, options));
  }

  /** The embedded PEP, or null when the configuration has no pep section. */
  get pep(): EmbeddedPep | null {
    return this.#pep;
  }

  /**
   * Decides one access for a sign-in. With no pep section the answer is `Unavailable`
   * (`httpStatus()` 403): nothing here permits by default. This never throws; a failure is a
   * non-permit whose `httpStatus()` is 403. The decision is iya-pep's `Decision`.
   */
  async decide(login: OidcLogin, access: AccessRequest, userinfo: Record<string, unknown> = {}): Promise<Decision> {
    if (!this.#pep) {
      // Loaded here, as in create(), so a process with no pep section loads no PEP code until asked.
      const { madeDecision } = await import('./pep.ts');
      return madeDecision('Unavailable', 'no pep section is configured');
    }
    return this.#pep.decide(login, access, userinfo);
  }

  /**
   * {@link RelyingParty.decide} for the sign-in cached under `session`. A session that ended
   * (signed out, its refresh failed, or removed by a CAEP `session-revoked`) has no subject, and is
   * denied without asking the PEP. As oidc-caep-risc-rust's `decide_session`.
   */
  async decideSession(session: string, access: AccessRequest, userinfo: Record<string, unknown> = {}): Promise<Decision> {
    const login = await this.sessionTokens(session);
    if (!login) {
      const { madeDecision } = await import('./pep.ts');
      return madeDecision('Deny', 'no signed-in session');
    }
    return this.decide(login, access, userinfo);
  }

  /** Whether this client sends DPoP proofs, and so receives DPoP-bound tokens. */
  get usesDpop(): boolean {
    return !!this.#dpop;
  }

  /**
   * The public halves of this client's encryption keys, as a JWK Set to register with the provider
   * (`jwks`, with `id_token_encrypted_response_alg`/`_enc` and `userinfo_encrypted_response_alg`/`_enc`).
   * Empty when no `encryptionKeys` are configured.
   */
  get encryptionJwks(): { keys: EncJwk[] } {
    return { keys: this.#encryptionKeys.map(publicEncryptionJwk) };
  }

  /**
   * Client metadata for an RFC 7591 registration request: the redirect URI, the post-logout redirect
   * when one is configured, `token_endpoint_auth_method`, and `scope`. `fields` are added and override
   * those. `authorization_grant_profiles_supported` is included only when this configuration or
   * `fields` sets the list. The client secret is not copied.
   */
  registrationMetadata(fields: Record<string, unknown> = {}): Record<string, unknown> {
    return dynamicRegistrationMetadata(this.#clientMetadataFields(fields), {
      authorizationGrantProfilesSupported: this.config.authorizationGrantProfilesSupported,
    });
  }

  /**
   * A Client ID Metadata Document for this client (draft-ietf-oauth-client-id-metadata-document-03):
   * `client_id`, the redirect URI, the post-logout redirect when one is configured,
   * `token_endpoint_auth_method` and `token_endpoint_auth_methods_supported` (§5 recommends the list),
   * and `scope`, with `fields` added. The document cannot carry a shared
   * secret, and an absent method would mean `none` (§4.1, §5), so a relying party configured with
   * `client_secret_basic` or `client_secret_post` is refused rather than published as a public client;
   * only `private_key_jwt` produces a document. The configured client identifier must be the https URL
   * the document is published at (§3, §4). `fields` may repeat `client_id`,
   * `token_endpoint_auth_method` and `token_endpoint_auth_methods_supported` but not change them.
   */
  clientIdMetadataDocument(fields: Record<string, unknown> = {}): Record<string, unknown> {
    const auth = this.config.tokenEndpointAuthMethod;
    if (auth !== 'private_key_jwt') {
      throw new OidcError('config',
        `a Client ID Metadata Document cannot describe a client that authenticates with ${auth}; use private_key_jwt`);
    }
    const clientId = this.config.clientId;
    const problem = clientIdUrlProblem(clientId);
    if (problem) throw new OidcError('config', `a Client ID Metadata Document's client_id ${problem}: clientId must be the document's URL`);
    if (Object.hasOwn(fields, 'client_id') && fields.client_id !== clientId) {
      throw new OidcError('config', 'client_id in a Client ID Metadata Document must be the configured clientId');
    }
    if (Object.hasOwn(fields, 'token_endpoint_auth_method') && fields.token_endpoint_auth_method !== auth) {
      throw new OidcError('config', `token_endpoint_auth_method in this Client ID Metadata Document must be ${auth}`);
    }
    if (Object.hasOwn(fields, 'token_endpoint_auth_methods_supported')) {
      const listed = fields.token_endpoint_auth_methods_supported;
      if (!Array.isArray(listed) || listed.length !== 1 || listed[0] !== auth) {
        throw new OidcError('config', `token_endpoint_auth_methods_supported in this Client ID Metadata Document must be [${auth}]`);
      }
    }
    return buildClientIdMetadataDocument({
      client_id: clientId,
      ...this.#clientMetadataFields(fields),
      token_endpoint_auth_method: auth,
      token_endpoint_auth_methods_supported: [auth],
    }, {
      authorizationGrantProfilesSupported: this.config.authorizationGrantProfilesSupported,
    });
  }

  #clientMetadataFields(fields: Record<string, unknown>): Record<string, unknown> {
    return {
      redirect_uris: [this.config.redirectUri],
      ...(this.config.postLogoutRedirectUri ? { post_logout_redirect_uris: [this.config.postLogoutRedirectUri] } : {}),
      token_endpoint_auth_method: this.config.tokenEndpointAuthMethod,
      scope: this.config.scopes,
      ...fields,
    };
  }

  /** The DPoP key's JWK thumbprint (the `dpop_jkt` sent), or `undefined` when DPoP is not in use. */
  get dpopThumbprint(): string | undefined {
    return this.#dpop?.thumbprint;
  }

  /**
   * A DPoP proof for one request, for an application that makes the call itself. `accessToken` adds
   * `ath`. Throws when DPoP is not in use.
   */
  async dpopProof(method: string, url: string, accessToken?: string): Promise<string> {
    if (!this.#dpop) throw new OidcError('config', 'DPoP is not in use');
    return this.#dpop.proof(method, url, accessToken);
  }

  /** PEM trust anchors for calls to this provider, when the configuration named one. */
  tls(): TlsOptions {
    return this.config.tlsCa ? { ca: this.config.tlsCa } : {};
  }

  /**
   * Builds the Authentication Request. Store the returned transaction (everything except `url`) with
   * the browser until {@link RelyingParty.complete}. With `par` of `auto` or `always`, the parameters
   * go to the pushed authorization endpoint first when the provider has one.
   */
  async authorize(options: AuthorizeOptions = {}): Promise<AuthorizeRequest> {
    const redirectUri = options.redirectUri === undefined ? this.config.redirectUri : checkRedirectUri(options.redirectUri, 'redirectUri');
    const scope = options.scope ?? this.config.scopes;
    const state = randomToken();
    const nonce = randomToken();
    const codeVerifier = randomToken();
    const params = new URLSearchParams({
      response_type: 'code',
      client_id: this.config.clientId,
      redirect_uri: redirectUri,
      scope,
      state,
      nonce,
      code_challenge: codeChallengeS256(codeVerifier),
      code_challenge_method: 'S256',
    });
    if (options.prompt) params.set('prompt', options.prompt);
    if (options.loginHint) params.set('login_hint', options.loginHint);
    if (options.maxAge !== undefined) params.set('max_age', String(options.maxAge));
    const acr = (options.acrValues ?? this.config.acrValues ?? '').split(/\s+/).filter(Boolean);
    if (acr.length) params.set('acr_values', acr.join(' '));
    if (this.#dpop) params.set('dpop_jkt', this.#dpop.thumbprint);
    const transaction: Transaction = {
      state, nonce, codeVerifier, redirectUri,
      ...(options.maxAge !== undefined ? { maxAge: options.maxAge } : {}),
      ...(options.expectedSub ? { expectedSub: options.expectedSub } : {}),
      ...(acr.length ? { acrValues: acr } : {}),
    };
    const par = this.metadata.pushed_authorization_request_endpoint;
    // create() refused `never` against a provider that requires PAR, and `always` without an endpoint.
    const usePar = this.config.par !== 'never' && !!par;
    if (usePar && par) {
      const pushed = await this.#form(par, params);
      const requestUri = typeof pushed.request_uri === 'string' ? pushed.request_uri : '';
      if (!requestUri) throw new OidcError('protocol', 'the pushed authorization response has no request_uri');
      const url = new URL(this.metadata.authorization_endpoint);
      url.searchParams.set('client_id', this.config.clientId);
      url.searchParams.set('request_uri', requestUri);
      return { ...transaction, url: url.href };
    }
    const url = new URL(this.metadata.authorization_endpoint);
    for (const [key, value] of params) url.searchParams.set(key, value);
    return { ...transaction, url: url.href };
  }

  /**
   * Exchanges the code from the redirect URI. `callback` is that URI's query. `transaction` is what
   * {@link RelyingParty.authorize} returned for this browser. A code is accepted once.
   */
  async complete(callback: URLSearchParams | Record<string, string | undefined>, transaction: Transaction,
    options: CompleteOptions = {}): Promise<OidcLogin> {
    const params = paramsOf(callback);
    for (const name of FRONT_CHANNEL_TOKENS) {
      if (params.has(name)) throw new OidcError('validation', `${name} was returned on the redirect, and a code-flow client refuses it`);
    }
    if (params.get('error')) {
      const description = params.get('error_description');
      throw new OidcError('protocol', description ? `${params.get('error')}: ${description}` : String(params.get('error')), { oauthError: params.get('error') ?? undefined });
    }
    const state = params.get('state') ?? '';
    if (!transaction.state || !same(state, transaction.state)) throw new OidcError('validation', 'the callback state does not match this sign-in');
    const iss = params.get('iss');
    if (iss !== null && iss !== this.metadata.issuer) throw new OidcError('validation', `iss mismatch in the callback: ${iss}`);
    if (iss === null && this.metadata.authorization_response_iss_parameter_supported) {
      throw new OidcError('validation', 'iss is missing from the callback, and the provider requires it');
    }
    const code = params.get('code');
    if (!code) throw new OidcError('validation', 'the callback has no code');
    this.#rememberCode(code);
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: transaction.redirectUri,
      code_verifier: transaction.codeVerifier,
    });
    const tokens = await this.#token(body);
    if (!tokens.id_token) throw new OidcError('protocol', 'the token response has no id_token');
    const claims = await this.#idToken(tokens.id_token, {
      nonce: transaction.nonce,
      accessToken: tokens.access_token,
      code,
      ...(transaction.maxAge !== undefined ? { maxAge: transaction.maxAge } : {}),
      ...(transaction.acrValues && transaction.acrValues.length ? { acrValues: transaction.acrValues } : {}),
    });
    if (transaction.expectedSub && claims.sub !== transaction.expectedSub) {
      throw new OidcError('validation', 'the provider signed in a different account from the one requested');
    }
    const login = loginFrom(tokens, claims);
    const session = options.session ?? randomToken();
    const added = options.receiver ? await options.receiver.track(trackedFromLogin(session, login, options.sessionExpiresAt)) : false;
    try {
      await this.#cache.write(session, cachedFrom(login));
    } catch (err) {
      // Forget the session only if this call added it: one the receiver followed already (a sign-in
      // under the application's existing id) stays followed. Its tokens were never written.
      if (added === true) {
        try {
          await options.receiver?.untrack?.(session, { removeTokens: false });
        } catch {
          // The write's failure is the one to report; the row left behind names no cached tokens.
        }
      }
      throw err;
    }
    return redactTokens({ ...login, session }, 'OidcLogin');
  }

  /**
   * A valid access token for a session {@link RelyingParty.complete} cached: the cached one while it
   * has more than 30 seconds left, otherwise one from the refresh token (with a DPoP proof when DPoP
   * is in use), which replaces the cached tokens. A session that is not cached, has outlived its idle
   * timeout or absolute lifetime, or whose refresh fails, is refused; a failed refresh also removes
   * the session, unless another process rotated its tokens meanwhile, in which case those are used.
   */
  async accessToken(session: string): Promise<AccessToken> {
    const read = await this.#cache.read(session);
    if (!read) throw new OidcError('validation', 'there are no tokens for this session; sign in again');
    if (!expiring(read.tokens)) return accessTokenOf(read.tokens);
    // One refresh per session at a time in this process: concurrent callers wait for its result.
    const running = this.#renewing.get(session);
    if (running) return running.promise;
    const flight = { cancelled: false } as { promise: Promise<AccessToken>; cancelled: boolean };
    flight.promise = this.#renew(session, read, flight).finally(() => {
      if (this.#renewing.get(session) === flight) this.#renewing.delete(session);
    });
    this.#renewing.set(session, flight);
    return flight.promise;
  }

  /** The tokens cached for a session, or `undefined`. They are this process's; never put them in a page. */
  async sessionTokens(session: string): Promise<OidcLogin | undefined> {
    const read = await this.#cache.read(session);
    return read ? redactTokens({ ...loginOf(read.tokens), session }, 'OidcLogin') : undefined;
  }

  /**
   * Caches tokens under a session, as {@link RelyingParty.complete} does: for tokens this application
   * obtained another way, or moved from another store. The idle timeout and absolute lifetime start now.
   */
  async storeSession(session: string, tokens: CachedSession): Promise<void> {
    if (!session) throw new OidcError('config', 'storeSession needs a session id');
    await this.#cache.write(session, { ...tokens });
  }

  /**
   * Forgets a session's tokens only if they are `subject`'s: what the Shared Signals receiver calls,
   * so a stale index row cannot remove the tokens of whoever signed in under a reused session id
   * since. Answers true when the session is gone (or was never there), false when it belongs to
   * someone else and was kept. Deleted by compare-and-set against the entry read. Throws, keeping the
   * entry, when the entry is under a key this process does not have or the key provider fails: the
   * caller must try again later (the receiver leaves the event unacknowledged, so it comes back).
   */
  async removeSessionOf(session: string, subject: string): Promise<boolean> {
    for (let attempt = 0; attempt < 5; attempt++) {
      const found = await this.#cache.peek(session);
      if (found.kind === 'absent') return true;
      if (found.kind === 'unknown-key') {
        throw new OidcError('cache_key_unavailable', 'the cached session is under a cache key this process does not have; try again later');
      }
      if (found.read.tokens.subject !== subject) return false;
      const flight = this.#renewing.get(session);
      if (flight) {
        flight.cancelled = true;
        this.#renewing.delete(session);
      }
      if (await this.#cache.replace(session, found.read, null)) return true;
    }
    throw new OidcError('config', 'the cached session kept changing while it was being removed; try again later');
  }

  /**
   * The sign-in marker of a session's cached entry, read without decrypting (see
   * {@link removeUnreadableSession}); undefined when nothing is cached. For the Shared Signals receiver.
   */
  async sessionSignInMarker(session: string): Promise<string | undefined> {
    return this.#cache.markerOf(session);
  }

  /**
   * Removes a session's cached entry that this process cannot read, only while it carries the
   * sign-in marker read earlier, by compare-and-set; a newer sign-in under the same id is kept.
   * Answers true when it is gone. For the Shared Signals receiver's retries past its window.
   */
  async removeUnreadableSession(session: string, marker: string): Promise<boolean> {
    const flight = this.#renewing.get(session);
    const removed = await this.#cache.removeIfMarker(session, marker);
    if (removed && flight) {
      flight.cancelled = true;
      this.#renewing.delete(session);
    }
    return removed;
  }

  /** Forgets a session's tokens: at sign-out, or when a CAEP or RISC event ends the session. */
  async removeSession(session: string): Promise<void> {
    // A refresh in flight for this session must not write its tokens back when it lands.
    const flight = this.#renewing.get(session);
    if (flight) {
      flight.cancelled = true;
      this.#renewing.delete(session);
    }
    await this.#cache.remove(session);
  }

  async #renew(session: string, read: SessionRead, flight: { cancelled: boolean }): Promise<AccessToken> {
    const cached = read.tokens;
    const removed = () => new OidcError('validation', 'the session was removed while its tokens were being refreshed; sign in again');
    if (!cached.refreshToken) {
      await this.#cache.replace(session, read, null);
      throw new OidcError('protocol', 'the access token has expired and there is no refresh token; sign in again');
    }
    let login: OidcLogin;
    try {
      login = await this.refresh(cached.refreshToken, { previous: loginOf(cached) });
    } catch (err) {
      if (!flight.cancelled) {
        // The provider refused the refresh token this process sent (invalid_grant, say). If another
        // process rotated it meanwhile, the store holds the new tokens: use them. Otherwise the
        // session is over, and its entry goes — but only the entry this refresh started from.
        // A refused refresh token (invalid_grant) is what the loser of a race with another process
        // sees when the provider rotates them; the winner's write-back may still be on its way, so
        // that one case reads at once and, finding nothing newer, once more after a moment.
        const rotated = (now: SessionRead | undefined) =>
          !!now && now.tokens.refreshToken !== cached.refreshToken && now.tokens.subject === cached.subject && !flight.cancelled;
        let now = await this.#cache.read(session, { touch: false });
        if (rotated(now)) return accessTokenOf(now!.tokens);
        if (err instanceof OidcError && err.oauthError === 'invalid_grant' && now && !flight.cancelled) {
          await new Promise((resolve) => setTimeout(resolve, REFRESH_RACE_SETTLE_MS));
          now = await this.#cache.read(session, { touch: false });
          if (rotated(now)) return accessTokenOf(now!.tokens);
        }
        if (now && !flight.cancelled && sameEntry(now.tokens, cached)) await this.#cache.replace(session, now, null);
      }
      if (err instanceof OidcError) throw err;
      throw new OidcError('protocol', `the refresh failed: ${(err as Error).message}`, { cause: err });
    }
    // The renewed tokens replace the entry only if it is still the one this refresh started from:
    // a sign-out (removeSession), a revocation, or a newer sign-in under the same id while the
    // request was out wins. Written by compare-and-set on the version, so a deleted entry is never
    // brought back; a write that lost only to a lastUsedAt touch (the same tokens) is tried again.
    const renewed = cachedFrom(login);
    let expected: SessionRead | undefined = read;
    for (let attempt = 0; attempt < 5 && expected; attempt++) {
      if (flight.cancelled) throw removed();
      if (await this.#cache.replace(session, expected, renewed)) return accessTokenOf(renewed);
      const now: SessionRead | undefined = await this.#cache.read(session, { touch: false });
      if (flight.cancelled || !now) throw removed();
      if (!sameEntry(now.tokens, cached)) return accessTokenOf(now.tokens);
      expected = now;
    }
    throw removed();
  }

  /**
   * Refresh Token grant. A new ID token, when the provider sends one, is held to `previous` (the same
   * subject and issuer). The previous refresh token is kept when the provider does not rotate it.
   */
  async refresh(refreshToken: string, options: RefreshOptions = {}): Promise<OidcLogin> {
    if (!refreshToken) throw new OidcError('protocol', 'there is no refresh token');
    const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken });
    if (options.scope) body.set('scope', options.scope);
    const tokens = await this.#token(body);
    const previous = options.previous;
    let claims = previous?.claims;
    let idToken = tokens.id_token ?? previous?.idToken;
    if (tokens.id_token) {
      if (!previous) throw new OidcError('validation', 'the refresh returned an ID token and there is no previous sign-in to check it against');
      claims = await this.#idToken(tokens.id_token, { accessToken: tokens.access_token, previousSub: previous.subject });
      idToken = tokens.id_token;
    }
    if (!claims || !idToken || !previous && !tokens.id_token) {
      throw new OidcError('protocol', 'the refresh returned no ID token and no previous sign-in was given');
    }
    return redactTokens(loginFrom({ ...tokens, refresh_token: tokens.refresh_token ?? refreshToken, id_token: idToken }, claims), 'OidcLogin');
  }

  /**
   * Client Credentials grant, for a call this application makes as itself (the Shared Signals stream).
   * The token is cached until shortly before it expires.
   */
  async clientCredentials(scope = 'ssf.manage'): Promise<ClientCredentials> {
    if (this.#clientCredentials && this.#clientCredentials.scope === scope && this.#clientCredentials.until > Date.now()) {
      return this.#clientCredentials.token;
    }
    // One request per scope at a time: concurrent callers share the one in flight.
    const running = this.#clientCredentialsFetch.get(scope);
    if (running) return running;
    const fetching = (async () => {
      const body = new URLSearchParams({ grant_type: 'client_credentials', scope });
      const tokens = await this.#token(body);
      const token = redactTokens(credentialsFrom(tokens), 'AccessToken');
      const until = token.expiresAt ? token.expiresAt.getTime() - 30_000 : Date.now() + 60_000;
      this.#clientCredentials = { scope, token, until };
      return token;
    })().finally(() => {
      if (this.#clientCredentialsFetch.get(scope) === fetching) this.#clientCredentialsFetch.delete(scope);
    });
    this.#clientCredentialsFetch.set(scope, fetching);
    return fetching;
  }

  /**
   * Calls UserInfo with the access token and checks that `sub` is `expectedSub`. `tokenType` is how the
   * token is presented; the default is `DPoP` when DPoP is in use, otherwise `Bearer`.
   */
  async userinfo(accessToken: string, expectedSub: string, options: { tokenType?: string } = {}): Promise<Record<string, unknown>> {
    if (!expectedSub) throw new OidcError('validation', 'userinfo needs the subject to check the response against');
    if (!this.metadata.userinfo_endpoint) throw new OidcError('discovery', 'the provider has no userinfo_endpoint');
    const tokenType = options.tokenType ?? (this.#dpop ? 'DPoP' : 'Bearer');
    const answer = await this.fetchResource(this.metadata.userinfo_endpoint, {
      headers: { accept: 'application/json, application/jwt' },
    }, { accessToken, tokenType });
    if (answer.status === 401) throw new OidcError('protocol', 'userinfo refused the access token', { oauthError: 'invalid_token' });
    if (answer.status !== 200) throw new OidcError('protocol', `userinfo answered ${answer.status}`);
    let claims: Record<string, unknown>;
    if (answer.contentType.includes('application/jwt')) {
      const signed = await this.#decrypted(answer.body.trim(), 'the UserInfo response');
      claims = await this.#idToken(signed, { algorithms: this.#algorithms, requireTypAndAtHash: false });
    } else {
      let body: unknown;
      try {
        body = JSON.parse(answer.body);
      } catch (err) {
        throw new OidcError('protocol', 'userinfo did not answer JSON', { cause: err });
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new OidcError('validation', 'userinfo did not answer a JSON object');
      claims = body as Record<string, unknown>;
    }
    if (claims.sub !== expectedSub) throw new OidcError('validation', 'userinfo sub does not match the ID token sub');
    return claims;
  }

  /**
   * A request to a resource server with an access token. A `DPoP` token goes as `Authorization: DPoP`
   * with a proof carrying `ath`; a `Bearer` token as `Authorization: Bearer`. A 401 that asks for a
   * DPoP nonce is retried once with the nonce it gave. TLS is the provider's trust chain.
   */
  async fetchResource(url: string, init: ResourceRequest, token: Pick<AccessToken, 'accessToken' | 'tokenType'>,
    code: OidcErrorCode = 'protocol', tls: TlsOptions = this.tls()): Promise<HttpAnswer> {
    const dpop = /^dpop$/i.test(token.tokenType);
    if (!dpop && !/^bearer$/i.test(token.tokenType)) throw new OidcError('config', `cannot present a ${token.tokenType} token`);
    if (dpop && !this.#dpop) throw new OidcError('config', 'a DPoP-bound token needs DPoP, and this client is not using it');
    const method = (init.method ?? 'GET').toUpperCase();
    for (let attempt = 0; ; attempt++) {
      const headers: Record<string, string> = { ...(init.headers ?? {}) };
      if (dpop) {
        headers.authorization = `DPoP ${token.accessToken}`;
        headers.dpop = await this.#dpop!.proof(method, url, token.accessToken);
      } else {
        headers.authorization = `Bearer ${token.accessToken}`;
      }
      const answer = await send(url, { method, headers, ...(init.body !== undefined ? { body: init.body } : {}) }, tls, code);
      this.#dpop?.remember(url, answer);
      if (dpop && attempt === 0 && asksForNonce(answer) && this.#dpop!.nonceFor(url)) continue;
      return answer;
    }
  }

  /**
   * What a {@link SignalsReceiver} sends its calls with (its `request` option): each call carries a
   * client-credentials token for `scope`, as a DPoP-bound token with a proof when DPoP is in use.
   * A 401 that is not a nonce challenge drops the cached token, so the next call gets a new one.
   */
  signalsRequest(scope = 'ssf.manage', tls: TlsOptions = this.tls()):
    (method: string, url: string, init: { headers?: Record<string, string>; body?: string }) => Promise<HttpAnswer> {
    return async (method, url, init) => {
      const token = await this.clientCredentials(scope);
      const answer = await this.fetchResource(url, { method, ...init }, token, 'ssf', tls);
      if (answer.status === 401) this.#clientCredentials = undefined;
      return answer;
    };
  }

  /**
   * The RP-Initiated Logout URL, or `undefined` when the provider has no end-session endpoint.
   * Ending the provider's session signs every account in this browser out of it; end one local
   * session without redirecting there.
   */
  endSessionUrl(options: { idToken?: string; postLogoutRedirectUri?: string; state?: string; logoutHint?: string } = {}): string | undefined {
    if (!this.metadata.end_session_endpoint) return undefined;
    const url = new URL(this.metadata.end_session_endpoint);
    const redirect = options.postLogoutRedirectUri ?? this.config.postLogoutRedirectUri;
    if (options.idToken) url.searchParams.set('id_token_hint', options.idToken);
    if (redirect) url.searchParams.set('post_logout_redirect_uri', redirect);
    url.searchParams.set('client_id', this.config.clientId);
    if (options.logoutHint) url.searchParams.set('logout_hint', options.logoutHint);
    if (options.state) url.searchParams.set('state', options.state);
    return url.href;
  }

  async #idToken(token: string, extra: { nonce?: string; accessToken?: string; code?: string; maxAge?: number;
    previousSub?: string; algorithms?: string[]; acrValues?: string[]; requireTypAndAtHash?: boolean }): Promise<Record<string, unknown>> {
    const jwks = await this.#keys();
    const version = this.#jwksVersion;
    const checks = {
      requireTypAndAtHash: this.config.requireIdTokenTypAndAtHash,
      issuer: this.metadata.issuer,
      clientId: this.config.clientId,
      algorithms: extra.algorithms ?? this.#algorithms,
      jwks,
      clockToleranceSec: this.config.clockToleranceSec,
      maxIdTokenAgeSec: this.config.maxIdTokenAgeSec,
      ...(this.config.clientSecret ? { clientSecret: this.config.clientSecret } : {}),
      ...extra,
    };
    try {
      return await validateIdToken(token, checks);
    } catch (err) {
      if (!(err instanceof OidcError) || err.code !== 'signature') throw err;
      // The provider may have rotated its keys. Refetch once, unless another caller already has
      // since these keys were read; the cached keys stay in use until the new set arrives.
      const fresh = this.#jwksVersion !== version ? await this.#keys() : await this.#keys(true);
      return validateIdToken(token, { ...checks, jwks: fresh });
    }
  }

  /** The provider's keys. One fetch at a time: concurrent callers share the one in flight. */
  async #keys(force = false): Promise<Jwk[]> {
    if (!force && this.#jwks) return this.#jwks;
    this.#jwksFetch ??= fetchJwks(this.metadata.jwks_uri, this.tls()).then((keys) => {
      this.#jwks = keys;
      this.#jwksVersion += 1;
      return keys;
    }).finally(() => {
      this.#jwksFetch = undefined;
    });
    return this.#jwksFetch;
  }

  async #token(body: URLSearchParams): Promise<TokenResponse> {
    const parsed = await this.#form(this.metadata.token_endpoint, body);
    const access = parsed.access_token;
    const tokenType = parsed.token_type;
    if (typeof access !== 'string' || !access) throw new OidcError('protocol', 'the token response has no access_token');
    if (typeof tokenType !== 'string' || !tokenType) throw new OidcError('protocol', 'the token response has no token_type');
    // A proof went with every token request when DPoP is in use, so the token must be DPoP-bound;
    // without one it must be a Bearer token (RFC 9449 section 5).
    if (this.#dpop && !/^dpop$/i.test(tokenType)) throw new OidcError('protocol', `a DPoP proof was sent and the token_type is ${tokenType}, not DPoP`);
    if (!this.#dpop && !/^bearer$/i.test(tokenType)) throw new OidcError('protocol', `no DPoP proof was sent and the token_type is ${tokenType}, not Bearer`);
    // An encrypted ID token is opened here, so everything after sees (and keeps, for id_token_hint)
    // the signed ID token inside it (OpenID Connect RP-Initiated Logout section 2).
    const idToken = typeof parsed.id_token === 'string' ? await this.#decrypted(parsed.id_token, 'the ID token') : undefined;
    return {
      access_token: access,
      token_type: tokenType,
      ...(idToken !== undefined ? { id_token: idToken } : {}),
      ...(typeof parsed.refresh_token === 'string' ? { refresh_token: parsed.refresh_token } : {}),
      ...(typeof parsed.expires_in === 'number' ? { expires_in: parsed.expires_in } : {}),
      ...(typeof parsed.scope === 'string' ? { scope: parsed.scope } : {}),
    };
  }

  /**
   * A form POST with this client's authentication, and a DPoP proof when DPoP is in use. The audience
   * of a client assertion is the issuer. A 400 `use_dpop_nonce` is retried once with the nonce it gave.
   */
  async #form(url: string, body: URLSearchParams): Promise<Record<string, unknown>> {
    for (let attempt = 0; ; attempt++) {
      const form = new URLSearchParams(body);
      const headers: Record<string, string> = { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' };
      await applyClientAuth(this.config, this.#key, form, headers, this.metadata.issuer);
      if (this.#dpop) headers.dpop = await this.#dpop.proof('POST', url);
      const answer = await send(url, { method: 'POST', headers, body: form.toString() }, this.tls(), 'protocol');
      this.#dpop?.remember(url, answer);
      const doc = parseForm(url, answer);
      if (this.#dpop && attempt === 0 && answer.status === 400 && doc.error === 'use_dpop_nonce' && this.#dpop.nonceFor(url)) continue;
      return formResult(url, answer, doc);
    }
  }


  /**
   * A signed token as it came, or the signed token inside a JWE (nested JWT: signed, then encrypted).
   * The inner token must be a compact JWS; an unsigned or doubly encrypted one is refused, and the
   * caller verifies its signature as usual.
   */
  async #decrypted(token: string, what: string): Promise<string> {
    if (!isCompactJwe(token)) return token;
    if (!this.#encryptionKeys.length) throw new OidcError('decryption', `${what} is encrypted (JWE), and this client has no encryptionKeys`);
    const opened = await decryptCompactJwe(token, this.#encryptionKeys, { what, ...(this.config.allowCbcJwe ? { allowCbc: true } : {}) });
    const inner = opened.plaintext.toString('utf8');
    if (inner.split('.').length !== 3 || !/^[A-Za-z0-9_\-.]+$/.test(inner)) {
      throw new OidcError('decryption', `${what} is encrypted but not signed inside; this client requires a signed JWT in the JWE`);
    }
    return inner;
  }

  /** Refuses a code this process has already exchanged. Recorded before the token request, so a replay never spends it twice. */
  #rememberCode(code: string): void {
    const now = Date.now();
    const cutoff = now - 10 * 60_000;
    for (const [hash, at] of this.#usedCodes) if (at < cutoff) this.#usedCodes.delete(hash);
    const hash = createHash('sha256').update(code).digest('hex');
    if (this.#usedCodes.has(hash)) throw new OidcError('validation', 'this authorization code was already used');
    this.#usedCodes.set(hash, now);
  }
}

function parseForm(url: string, answer: HttpAnswer): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = answer.body ? JSON.parse(answer.body) : {};
  } catch (err) {
    throw new OidcError('protocol', `${url} answered ${answer.status} with no JSON`, { cause: err });
  }
  return parsed && typeof parsed === 'object' ? parsed as Record<string, unknown> : {};
}

function formResult(url: string, answer: HttpAnswer, doc: Record<string, unknown>): Record<string, unknown> {
  if (answer.status !== 200 && answer.status !== 201) {
    const oauthError = typeof doc.error === 'string' ? doc.error : undefined;
    const description = typeof doc.error_description === 'string' ? doc.error_description : '';
    throw new OidcError('protocol', `${url} answered ${answer.status}${oauthError ? `: ${oauthError}` : ''}${description ? `: ${description}` : ''}`, oauthError ? { oauthError } : {});
  }
  return doc;
}

/** Whether a store entry is still the sign-in a refresh started from (a shared store may return copies). */
function sameEntry(a: CachedSession, b: CachedSession): boolean {
  return a.accessToken === b.accessToken && a.refreshToken === b.refreshToken && a.subject === b.subject;
}

function cachedFrom(login: OidcLogin): CachedSession {
  return {
    subject: login.subject,
    issuer: login.issuer,
    idToken: login.idToken,
    claims: login.claims,
    accessToken: login.accessToken,
    tokenType: login.tokenType,
    ...(login.refreshToken ? { refreshToken: login.refreshToken } : {}),
    ...(login.expiresAt ? { expiresAt: login.expiresAt.getTime() } : {}),
    ...(login.scope ? { scope: login.scope } : {}),
  };
}

function loginOf(cached: CachedSession): OidcLogin {
  const claims = cached.claims ?? {};
  const email = claimString(claims, 'email');
  const name = claimString(claims, 'name');
  const preferredUsername = claimString(claims, 'preferred_username');
  const sid = claimString(claims, 'sid');
  return {
    subject: cached.subject,
    issuer: cached.issuer,
    ...(email ? { email } : {}),
    ...(name ? { name } : {}),
    ...(preferredUsername ? { preferredUsername } : {}),
    ...(sid ? { sid } : {}),
    claims,
    accessToken: cached.accessToken,
    ...(cached.refreshToken ? { refreshToken: cached.refreshToken } : {}),
    idToken: cached.idToken,
    tokenType: cached.tokenType,
    ...(cached.expiresAt !== undefined ? { expiresAt: new Date(cached.expiresAt) } : {}),
    ...(cached.scope ? { scope: cached.scope } : {}),
  };
}

function expiring(cached: CachedSession): boolean {
  return cached.expiresAt !== undefined && cached.expiresAt - Date.now() <= RENEW_BEFORE_MS;
}

/** The session cache a relying party is built with: the store, its keys, its lifetimes. */
function sessionCacheFor(config: ResolvedConfig, options: RelyingPartyOptions): SessionCache {
  // Every store is a JSON key-value store to the cache; the type parameter only documents what it holds.
  const store = (options.tokenStore ?? new MemoryTokenStore<StoredSession>()) as TokenStore<StoredSession>;
  let keyProvider = options.cacheKeyProvider;
  // The memory store's random key is the store's: every relying party over one store shares it.
  if (!keyProvider && store instanceof MemoryTokenStore) keyProvider = memoryStoreKeyProvider(store);
  if (!keyProvider) {
    // One warning when the relying party is built, never per sign-in.
    (options.log ?? console).warn('oidc-caep-risc-nodejs: the tokenStore given is not a MemoryTokenStore and no cacheKeyProvider is set, '
      + 'so its entries are written unencrypted; set cacheKeyProvider to encrypt them');
  }
  return new SessionCache({
    store,
    keyProvider,
    namespace: options.cacheNamespace ?? `oidc-caep-risc-nodejs/${config.clientId}`,
    idleTimeout: lifetime(options.idleTimeout, DEFAULT_IDLE_TIMEOUT_MS, 'idleTimeout'),
    absoluteLifetime: lifetime(options.absoluteLifetime, DEFAULT_ABSOLUTE_LIFETIME_MS, 'absoluteLifetime'),
  });
}

function accessTokenOf(cached: CachedSession): AccessToken {
  return redactTokens({
    accessToken: cached.accessToken,
    tokenType: cached.tokenType,
    ...(cached.expiresAt !== undefined ? { expiresAt: new Date(cached.expiresAt) } : {}),
    ...(cached.scope ? { scope: cached.scope } : {}),
  }, 'AccessToken');
}

function loginFrom(tokens: TokenResponse, claims: Record<string, unknown>): OidcLogin {
  const email = claimString(claims, 'email');
  const name = claimString(claims, 'name');
  const preferredUsername = claimString(claims, 'preferred_username');
  const sid = claimString(claims, 'sid');
  return {
    subject: String(claims.sub),
    issuer: String(claims.iss),
    ...(email ? { email } : {}),
    ...(name ? { name } : {}),
    ...(preferredUsername ? { preferredUsername } : {}),
    ...(sid ? { sid } : {}),
    claims,
    accessToken: tokens.access_token,
    ...(tokens.refresh_token ? { refreshToken: tokens.refresh_token } : {}),
    idToken: tokens.id_token ?? '',
    tokenType: tokens.token_type,
    ...(tokens.expires_in !== undefined ? { expiresAt: new Date(Date.now() + tokens.expires_in * 1000) } : {}),
    ...(tokens.scope ? { scope: tokens.scope } : {}),
  };
}

function credentialsFrom(tokens: TokenResponse): ClientCredentials {
  return {
    accessToken: tokens.access_token,
    tokenType: tokens.token_type,
    ...(tokens.expires_in !== undefined ? { expiresAt: new Date(Date.now() + tokens.expires_in * 1000) } : {}),
    ...(tokens.scope ? { scope: tokens.scope } : {}),
  };
}
