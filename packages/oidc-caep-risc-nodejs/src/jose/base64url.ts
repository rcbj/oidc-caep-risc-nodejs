// Strict base64url (RFC 7515 section 2, RFC 4648 section 5), for every segment and key member the
// wrappers hand to a provider: the URL-safe alphabet only, no padding, no impossible length, and the
// value must be the canonical encoding of what it decodes to (no stray trailing bits). Node's
// Buffer.from(value, 'base64url') alone is lenient, so ssf/jws.ts and jwe.ts check here first,
// whichever provider will decode the value again.

/** Whether `value` is canonical, unpadded base64url. */
export function isStrictBase64url(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) return false;
  return Buffer.from(value, 'base64url').toString('base64url') === value;
}

/** The JWK members that are base64url (RFC 7517, RFC 7518, RFC 8037, RFC 9964). */
export const BASE64URL_JWK_MEMBERS: readonly string[] = Object.freeze(['n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi', 'x', 'y', 'k', 'pub', 'priv']);

/** The first base64url member of a JWK that is present and not strict, or undefined. */
export function nonStrictJwkMember(jwk: Record<string, unknown>): string | undefined {
  return BASE64URL_JWK_MEMBERS.find((m) => jwk[m] !== undefined && !isStrictBase64url(jwk[m]));
}
