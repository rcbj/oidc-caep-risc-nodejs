// Type-checked by `npm test` (tsconfig.check.json), never run: a TokenStore and a MemoryTokenStore
// written against the release before the encrypted cache still compile, unchanged, and are accepted.

import { MemoryTokenStore, RelyingParty, type CachedSession, type RelyingPartyConfig, type StoredSession, type TokenStore } from '../src/index.ts';

const rows = new Map<string, string>();

/** A store as an application wrote it before: CachedSession in, CachedSession out, synchronous. */
export const legacy: TokenStore = {
  get(session: string): CachedSession | undefined {
    const row = rows.get(session);
    return row ? JSON.parse(row) as CachedSession : undefined;
  },
  set(session: string, tokens: CachedSession): void {
    rows.set(session, JSON.stringify(tokens));
  },
  delete(session: string): void {
    rows.delete(session);
  },
};

/** The same, asynchronous, as a Redis store is. */
export const legacyAsync: TokenStore = {
  async get(session) { return legacy.get(session); },
  async set(session, tokens) { legacy.set(session, tokens); },
  async delete(session) { legacy.delete(session); },
};

/** MemoryTokenStore's methods are still synchronous and typed by CachedSession. */
const memory = new MemoryTokenStore();
const read: CachedSession | undefined = memory.get('x');
memory.set('x', read ?? { subject: 's', issuer: 'i', idToken: 't', claims: {}, accessToken: 'a', tokenType: 'Bearer' });
memory.delete('x');
const size: number = memory.size;

/** A store typed by what it is handed now. */
export const typed: TokenStore<StoredSession> = new MemoryTokenStore<StoredSession>();

export async function accepted(): Promise<void> {
  const config = {} as RelyingPartyConfig;
  await RelyingParty.create(config, { tokenStore: legacy });
  await RelyingParty.create(config, { tokenStore: legacyAsync });
  await RelyingParty.create(config, { tokenStore: memory });
  await RelyingParty.create(config, { tokenStore: typed });
  void size;
}
