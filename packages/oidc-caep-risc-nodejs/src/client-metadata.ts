// Client metadata for RFC 7591 dynamic registration and for a Client ID Metadata Document
// (draft-ietf-oauth-client-id-metadata-document). The same registry of members is used for both.
// authorization_grant_profiles_supported is included only when the application sets the list.

import { OidcError } from './errors.ts';

/** Profile identifier for an Identity Assertion JWT Authorization Grant. Not applied unless the application sets it. */
export const ID_JAG_GRANT_PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';

const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

const SECRET_AUTH_METHODS = new Set(['client_secret_basic', 'client_secret_post', 'client_secret_jwt']);

/** Where a profiles list that the metadata fields do not set themselves is taken from. */
export interface ClientMetadataOptions {
  /**
   * Authorization grant profiles this client implements. Unset, the member is omitted.
   * Ignored when the fields already name the list.
   */
  authorizationGrantProfilesSupported?: readonly string[];
}

function metadataObject(fields: unknown): Record<string, unknown> {
  if (!fields || typeof fields !== 'object' || Array.isArray(fields)) {
    throw new OidcError('config', 'client metadata must be an object');
  }
  return fields as Record<string, unknown>;
}

/**
 * A non-empty list of profile identifiers, trimmed, with duplicates removed. `name` is the setting
 * named in the error. Internal: the configuration and the two builders call it; it is not exported
 * from the package.
 */
export function normalizeGrantProfiles(value: unknown, name = 'authorizationGrantProfilesSupported'): string[] {
  if (!Array.isArray(value) || value.length === 0 || value.some((item) => typeof item !== 'string' || item.trim() === '')) {
    throw new OidcError('config', `${name} must be a non-empty list of profile identifiers`);
  }
  const list: string[] = [];
  for (const item of value) {
    const profile = (item as string).trim();
    if (!list.includes(profile)) list.push(profile);
  }
  return list;
}

function sameList(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

/**
 * The profiles list on a configuration or a metadata object, from either name.
 * Absent when neither name is set. The two names must agree when both are set.
 */
export function readAuthorizationGrantProfiles(source: object): string[] | undefined {
  const record = source as Record<string, unknown>;
  const hasCamel = Object.hasOwn(record, 'authorizationGrantProfilesSupported');
  const hasWire = Object.hasOwn(record, 'authorization_grant_profiles_supported');
  if (!hasCamel && !hasWire) return undefined;
  const camel = record.authorizationGrantProfilesSupported;
  const wire = record.authorization_grant_profiles_supported;
  const camelSet = hasCamel && camel !== undefined;
  const wireSet = hasWire && wire !== undefined;
  if (!camelSet && !wireSet) return undefined;
  const left = camelSet ? normalizeGrantProfiles(camel, 'authorizationGrantProfilesSupported') : undefined;
  const right = wireSet ? normalizeGrantProfiles(wire, 'authorization_grant_profiles_supported') : undefined;
  if (left && right && !sameList(left, right)) {
    throw new OidcError('config', 'authorizationGrantProfilesSupported and authorization_grant_profiles_supported disagree');
  }
  return left ?? right;
}

function profilesFor(fields: Record<string, unknown>, option: readonly string[] | undefined): string[] | undefined {
  if (Object.hasOwn(fields, 'authorization_grant_profiles_supported') || Object.hasOwn(fields, 'authorizationGrantProfilesSupported')) {
    return readAuthorizationGrantProfiles(fields);
  }
  if (option === undefined) return undefined;
  return normalizeGrantProfiles(option, 'authorizationGrantProfilesSupported');
}

function withoutProfileKeys(fields: Record<string, unknown>): Record<string, unknown> {
  const out = { ...fields };
  delete out.authorization_grant_profiles_supported;
  delete out.authorizationGrantProfilesSupported;
  return out;
}

/**
 * A client that advertises the ID-JAG profile uses token exchange to obtain the grant and the JWT
 * bearer grant to redeem it (draft-ietf-oauth-identity-assertion-authz-grant-06 §8).
 */
function requireIdJagGrants(doc: Record<string, unknown>): void {
  const profiles = doc.authorization_grant_profiles_supported;
  if (!Array.isArray(profiles) || !profiles.includes(ID_JAG_GRANT_PROFILE)) return;
  const grants = doc.grant_types;
  const has = (grant: string) => Array.isArray(grants) && grants.some((item) => item === grant);
  if (!has(TOKEN_EXCHANGE_GRANT) || !has(JWT_BEARER_GRANT)) {
    throw new OidcError('config',
      'authorization_grant_profiles_supported includes urn:ietf:params:oauth:grant-profile:id-jag, so grant_types must include urn:ietf:params:oauth:grant-type:token-exchange and urn:ietf:params:oauth:grant-type:jwt-bearer');
  }
}

function applyProfiles(fields: Record<string, unknown>, option: readonly string[] | undefined): Record<string, unknown> {
  const profiles = profilesFor(fields, option);
  const doc = withoutProfileKeys(fields);
  if (profiles) doc.authorization_grant_profiles_supported = profiles;
  requireIdJagGrants(doc);
  return doc;
}

/**
 * Client metadata for an RFC 7591 dynamic registration request.
 * `authorization_grant_profiles_supported` is copied from the fields, or from
 * `options.authorizationGrantProfilesSupported` when the fields do not set it. When neither is set,
 * the member is omitted. It is never defaulted to {@link ID_JAG_GRANT_PROFILE}.
 */
export function dynamicRegistrationMetadata(
  fields: Record<string, unknown> = {},
  options: ClientMetadataOptions = {},
): Record<string, unknown> {
  return applyProfiles(metadataObject(fields), options.authorizationGrantProfilesSupported);
}

/**
 * Why `value` cannot be a Client ID Metadata Document URL, or `undefined` when it can. Internal: the
 * document builders call it; it is not exported from the package. The document's `client_id` is the URL
 * it is published at, compared as a string (draft-ietf-oauth-client-id-metadata-document-03 §3, §4): an
 * `https` URL with a path other than `/`, no fragment, and no username or password. It must also be
 * written exactly as the URL parser writes it (`href`, or `href` with an explicit `:443` after the host).
 * That refuses what the parser would change before the server fetched it: a `.` or `..` segment
 * (including `%2e` and a backslash), a tab, newline or carriage return the parser strips, leading or
 * trailing spaces, an uppercase scheme or host, and a Unicode host the server fetches as punycode.
 */
export function clientIdUrlProblem(value: unknown): string | undefined {
  if (typeof value !== 'string' || value === '') return 'is missing';
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'is not a URL';
  }
  if (url.protocol !== 'https:') return 'is not an https URL';
  if (value.includes('#')) return 'has a fragment';
  if (url.username !== '' || url.password !== '') return 'has a username or password';
  if (url.pathname === '/') return 'has no path other than /';
  // The parser drops a default :443, which §3 still counts as a distinct, valid URL.
  const withPort = `${url.protocol}//${url.host}:443${url.pathname}${url.search}`;
  if (value !== url.href && !(url.port === '' && value === withPort)) return 'is not written as the URL parser writes it';
  return undefined;
}

function refuseSecretMethod(method: unknown, member: string): void {
  if (typeof method !== 'string' || method === '') {
    throw new OidcError('config', `${member} in a Client ID Metadata Document must be an authentication method name`);
  }
  if (SECRET_AUTH_METHODS.has(method)) {
    throw new OidcError('config', `a Client ID Metadata Document must not use ${member} ${method}`);
  }
}

/**
 * A Client ID Metadata Document: the same metadata, which the client publishes at its `client_id` URL
 * (draft-ietf-oauth-client-id-metadata-document-03). `client_id` is required and must be that https URL
 * (§3, §4). `token_endpoint_auth_method` and `token_endpoint_auth_methods_supported` are both optional
 * (§5): with neither, the document describes a public client. A shared secret cannot be established this
 * way, so `client_secret`, `client_secret_expires_at` and a secret method, in either member, are refused.
 * The profiles list follows the same rule as {@link dynamicRegistrationMetadata}.
 */
export function clientIdMetadataDocument(
  fields: Record<string, unknown> = {},
  options: ClientMetadataOptions = {},
): Record<string, unknown> {
  const doc = applyProfiles(metadataObject(fields), options.authorizationGrantProfilesSupported);
  const problem = clientIdUrlProblem(doc.client_id);
  if (problem) throw new OidcError('config', `a Client ID Metadata Document's client_id ${problem}`);
  if (Object.hasOwn(doc, 'client_secret') || Object.hasOwn(doc, 'client_secret_expires_at')) {
    throw new OidcError('config', 'a Client ID Metadata Document must not include a client secret');
  }
  if (Object.hasOwn(doc, 'token_endpoint_auth_method')) {
    refuseSecretMethod(doc.token_endpoint_auth_method, 'token_endpoint_auth_method');
  }
  if (Object.hasOwn(doc, 'token_endpoint_auth_methods_supported')) {
    const methods = doc.token_endpoint_auth_methods_supported;
    if (!Array.isArray(methods) || methods.length === 0) {
      throw new OidcError('config', 'token_endpoint_auth_methods_supported in a Client ID Metadata Document must be a non-empty list');
    }
    for (const method of methods) refuseSecretMethod(method, 'token_endpoint_auth_methods_supported');
  }
  return doc;
}
