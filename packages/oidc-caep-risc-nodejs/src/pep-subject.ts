// The sign-in the embedded PEP decides for. This module does not import iya-pep: the receiver and
// the public exports use it whether or not that package is installed. The PEP itself is loaded only
// when a configuration has a pep section (see pep.ts).

/** The event a local PEP, or a central PEP with a Permit cache, asks the stream to carry. */
export const POLICIES_CHANGED_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';

/** The claims a subject id is read from. An {@link OidcLogin} satisfies this. */
export interface PepLogin {
  subject: string;
  preferredUsername?: string | undefined;
  claims?: Record<string, unknown> | undefined;
}

/**
 * The PEP's subject id: the `username` claim (iya-sts puts it on the ID token and on UserInfo),
 * else `preferred_username`, else `sub`. An empty claim is skipped.
 */
export function subjectId(login: PepLogin): string {
  const username = login.claims?.username;
  if (typeof username === 'string' && username) return username;
  if (login.preferredUsername) return login.preferredUsername;
  return login.subject ?? '';
}

/**
 * ID token claims, with userinfo laid over them. The PEP sends only the claims the realm's
 * AuthZEN catalogue declares.
 */
export function subjectProperties(login: PepLogin, userinfo?: Record<string, unknown> | null): Record<string, unknown> {
  const properties: Record<string, unknown> = { ...(login.claims ?? {}) };
  if (userinfo) {
    for (const [name, value] of Object.entries(userinfo)) properties[name] = value;
  }
  return properties;
}

/**
 * Whether a receiver built with this PEP asks for {@link POLICIES_CHANGED_EVENT}: local mode, or
 * central mode with a Permit cache. `mode` defaults to local, which is iya-pep's default.
 */
export function wantsEvents(mode: string | undefined, permitCacheMs: number | undefined): boolean {
  const named = (mode ?? 'local').toLowerCase();
  return named === 'local' || (named === 'central' && (permitCacheMs ?? 0) > 0);
}
