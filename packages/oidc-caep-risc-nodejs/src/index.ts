/**
 * oidc-caep-risc-nodejs: a server-side OpenID Connect confidential client.
 *
 * ```ts
 * import { RelyingParty } from 'oidc-caep-risc-nodejs';
 *
 * const rp = await RelyingParty.fromFile('oidc.json');
 * const request = await rp.authorize();          // keep request.state, nonce and codeVerifier
 * const who = await rp.complete(query, request); // at the redirect URI
 * ```
 *
 * @packageDocumentation
 */

export { DEFAULT_ABSOLUTE_LIFETIME_MS, DEFAULT_IDLE_TIMEOUT_MS, RelyingParty } from './relying-party.ts';
export type {
  AccessToken, AuthorizeOptions, AuthorizeRequest, ClientCredentials, CompleteOptions, OidcLogin, RefreshOptions,
  RelyingPartyOptions, ResourceRequest, Transaction,
} from './relying-party.ts';
export { DEFAULT_ID_TOKEN_SIGNING_ALGS, checkRedirectUri, finishConfig, parseEncryptionKeys, readConfigFile, resolveConfig } from './config.ts';
export type { OidcConfigFile, RelyingPartyConfig, ResolvedConfig, TokenEndpointAuthMethod } from './config.ts';
export {
  ID_JAG_GRANT_PROFILE, clientIdMetadataDocument, dynamicRegistrationMetadata, normalizeGrantProfiles,
} from './client-metadata.ts';
export type { ClientMetadataOptions } from './client-metadata.ts';
export { DPOP_ALG, DPOP_SIGNING_ALGS, DpopSigner, athOf, htuOf } from './dpop.ts';
export { JwsSigningKey, PQ_SIGNING_ALGS, SIGNING_ALGS, chooseAlgorithm, jwkThumbprint } from './signing-key.ts';
export type { Jwk } from './signing-key.ts';
export {
  GCM_JWE_ENCS, JWE_DECRYPT_FAILED, PQ_JWE_ALGS, SUPPORTED_JWE_ALGS, SUPPORTED_JWE_ENCS,
  checkEncryptionKey, decryptCompactJwe, generateEncryptionKey, isCompactJwe, publicEncryptionJwk,
} from './jwe.ts';
export type { DecryptOptions, DecryptedJwe, EncJwk, EncryptionKeyPair } from './jwe.ts';
export { MemoryTokenStore } from './token-store.ts';
export type { CachedSession, PlainStoredSession, StoredSession, TokenStore } from './token-store.ts';
export { RandomCacheKeyProvider, StaticCacheKeyProvider, hashedSlot } from './cache-crypto.ts';
export type { CacheKey, CacheKeyMaterial, CacheKeyProvider, SealedEntry } from './cache-crypto.ts';
export type { HttpAnswer, TlsOptions } from './http.ts';
export { ASYMMETRIC_JWS_ALGS, DEFAULT_SCOPES, discoverProvider, issuerFromMetadataUrl, validateProviderMetadata, wellKnownUrls } from './discovery.ts';
export type { ProviderMetadata } from './discovery.ts';
export { validateIdToken, hashClaim } from './id-token.ts';
export { codeChallengeS256, randomToken } from './pkce.ts';
export { OidcError } from './errors.ts';
export type { OidcErrorCode } from './errors.ts';
export { SignalsReceiver } from './ssf/receiver.ts';
export type { SignalEvent, SignalsReceiverOptions } from './ssf/receiver.ts';
export { MemorySessionIndex, trackedFromLogin } from './ssf/session-index.ts';
export type { SessionIndex, TrackedSession } from './ssf/session-index.ts';
export { EVENT, CAEP_EVENTS, RISC_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_ENDING_EVENTS, DEFAULT_TOKEN_REMOVING_EVENTS, subjectOf } from './ssf/events.ts';
export type { SubjectRef } from './ssf/events.ts';
export { POLICIES_CHANGED_EVENT, subjectId, subjectProperties, wantsEvents } from './pep-subject.ts';
export type { PepLogin } from './pep-subject.ts';
export type { AccessRequest, Decision, EmbeddedPep, Obligation, PepDecision, PepJson } from './pep.ts';
