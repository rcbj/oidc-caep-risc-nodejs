// The tokens of completed sign-ins, keyed by a session id the application chooses. The relying
// party writes an entry when a sign-in completes, reads it when the application asks for a valid
// access token, rewrites it after a refresh, and removes it at sign-out, when a refresh fails, when
// it outlives its idle or absolute lifetime, and when a Shared Signals event ends the session.
//
// A store never sees a raw session id or (with a key) a token: the relying party's session cache
// (session-cache.ts) hashes the id into a slot and hands the store a StoredSession — an encrypted
// envelope, or, for an application store with no cacheKeyProvider, the plain entry as before.

import { RandomCacheKeyProvider, type SealedEntry } from './cache-crypto.ts';

/** What the cache holds for one session. Plain JSON, so that a shared store can serialize it. */
export interface CachedSession {
  subject: string;
  issuer: string;
  idToken: string;
  claims: Record<string, unknown>;
  accessToken: string;
  tokenType: string;
  refreshToken?: string;
  /** When the access token expires, in milliseconds since the epoch. Absent when the provider sent no `expires_in`. */
  expiresAt?: number;
  scope?: string;
}

/**
 * A plain (unencrypted) entry: the session and its bookkeeping. Written only to a store with no key.
 * The bookkeeping members are optional in the type so that a store written against the older
 * interface (which returned a bare {@link CachedSession}) still type-checks; the relying party always
 * writes them, and reads a missing `version` as the empty string.
 */
export interface PlainStoredSession extends CachedSession {
  /**
   * Changes on every write; compare-and-set compares it. `<generation>.<n>`: a random generation
   * made when the entry is created, so a version is never repeated after a delete, and a count.
   */
  version?: string;
  /** When the sign-in completed, in milliseconds since the epoch. A refresh keeps it. */
  createdAt?: number;
  /** When the session was last used, to the minute. */
  lastUsedAt?: number;
}

/** What a store holds in one slot: an encrypted envelope, or a plain entry. Both are plain JSON. */
export type StoredSession = SealedEntry | PlainStoredSession;

/**
 * Where the relying party keeps sign-in tokens. The default is one process's memory; an application
 * that runs several processes gives each of them one shared store (and a `cacheKeyProvider`, so what
 * it holds is encrypted).
 *
 * The signature is the one it always had: `TokenStore` is `TokenStore<CachedSession>`, so a store
 * written against an earlier release still compiles and works. What the relying party now hands it:
 * the `session` argument is a hashed slot, never the application's session id, and the entry is a
 * {@link CachedSession} with three more members (`version`, `createdAt`, `lastUsedAt`) — or, when the
 * relying party has a `cacheKeyProvider`, an encrypted {@link SealedEntry}. Both are plain JSON; a
 * store that serialises what it is given and returns it unchanged needs no change. A store that
 * wants its types to say so is a `TokenStore<StoredSession>`.
 */
export interface TokenStore<Entry = CachedSession> {
  get(session: string): Entry | undefined | Promise<Entry | undefined>;
  set(session: string, tokens: Entry): void | Promise<void>;
  delete(session: string): void | Promise<void>;
  /**
   * Atomically: if the slot holds an entry whose `version` is `expectedVersion` (or holds nothing,
   * when `expectedVersion` is `undefined`), replace it with `next` (or delete it, when `next` is
   * `null`) and answer true; otherwise change nothing and answer false. Optional and new: without it
   * the relying party reads, compares and writes, which is not atomic across processes.
   */
  compareAndSet?(session: string, expectedVersion: string | undefined, next: Entry | null): boolean | Promise<boolean>;
}

/** An entry's version, the empty string when it has none (an entry from an earlier release). */
export function versionOf(entry: unknown): string {
  const version = (entry as { version?: unknown } | undefined)?.version;
  return typeof version === 'string' ? version : '';
}

/**
 * The key of each MemoryTokenStore, made the first time a relying party asks for it. The key belongs
 * to the STORE, so every relying party over one store reads the others' entries; it is held here,
 * not on the instance, so no member of the store exposes it.
 */
const memoryKeys = new WeakMap<object, RandomCacheKeyProvider>();

/** The random key provider of a MemoryTokenStore. Library-internal; not exported from the package. */
export function memoryStoreKeyProvider(store: MemoryTokenStore<unknown>): RandomCacheKeyProvider {
  let keys = memoryKeys.get(store);
  if (!keys) {
    keys = new RandomCacheKeyProvider();
    memoryKeys.set(store, keys);
  }
  return keys;
}

/**
 * One process's memory, bounded: the oldest entry goes first. Its methods are the synchronous ones
 * they always were; the type parameter only says what its entries are typed as (the relying party
 * stores {@link StoredSession}s in it).
 */
export class MemoryTokenStore<Entry = CachedSession> implements TokenStore<Entry> {
  readonly #entries = new Map<string, Entry>();
  readonly #max: number;

  constructor(max = 100_000) {
    this.#max = max;
    Object.defineProperty(this, Symbol.for('nodejs.util.inspect.custom'), {
      value: () => this.toString(),
      enumerable: false,
    });
  }

  get(session: string): Entry | undefined {
    return this.#entries.get(session);
  }

  set(session: string, tokens: Entry): void {
    this.#entries.delete(session);
    while (this.#entries.size >= this.#max) {
      const oldest = this.#entries.keys().next().value;
      if (oldest === undefined) break;
      this.#entries.delete(oldest);
    }
    this.#entries.set(session, tokens);
  }

  delete(session: string): void {
    this.#entries.delete(session);
  }

  compareAndSet(session: string, expectedVersion: string | undefined, next: Entry | null): boolean {
    // One synchronous step, so no other task runs between the compare and the write.
    const current = this.#entries.get(session);
    if (expectedVersion === undefined ? current !== undefined : current === undefined || versionOf(current) !== expectedVersion) return false;
    if (next === null) this.#entries.delete(session);
    else this.set(session, next);
    return true;
  }

  /** How many sessions are held. */
  get size(): number {
    return this.#entries.size;
  }

  toString(): string {
    return `MemoryTokenStore { size: ${this.#entries.size} }`;
  }

  toJSON(): { type: string; size: number } {
    return { type: 'MemoryTokenStore', size: this.#entries.size };
  }
}
