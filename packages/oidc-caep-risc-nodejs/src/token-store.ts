// The tokens of completed sign-ins, keyed by a session id the application chooses. The relying
// party writes an entry when a sign-in completes, reads it when the application asks for a valid
// access token, rewrites it after a refresh, and removes it at sign-out, when a refresh fails, when
// it outlives its idle or absolute lifetime, and when a Shared Signals event ends the session.
//
// A store never sees a raw session id or (with a key) a token: the relying party's session cache
// (session-cache.ts) hashes the id into a slot and hands the store a StoredSession — an encrypted
// envelope, or, for an application store with no cacheKeyProvider, the plain entry as before.

import type { SealedEntry } from './cache-crypto.ts';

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
 * writes them, and reads a missing `version` as 0.
 */
export interface PlainStoredSession extends CachedSession {
  /** Changes on every write; compare-and-set compares it. */
  version?: number;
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
 * it holds is encrypted). The key argument is a hashed slot, never the application's session id.
 */
export interface TokenStore {
  get(slot: string): StoredSession | undefined | Promise<StoredSession | undefined>;
  set(slot: string, entry: StoredSession): void | Promise<void>;
  delete(slot: string): void | Promise<void>;
  /**
   * Atomically: if the slot holds an entry whose `version` is `expectedVersion` (or holds nothing,
   * when `expectedVersion` is `undefined`), replace it with `next` (or delete it, when `next` is
   * `null`) and answer true; otherwise change nothing and answer false. Optional: without it the
   * relying party reads, compares and writes, which is not atomic across processes.
   */
  compareAndSet?(slot: string, expectedVersion: number | undefined, next: StoredSession | null): boolean | Promise<boolean>;
}

/** One process's memory, bounded: the oldest entry goes first. */
export class MemoryTokenStore implements TokenStore {
  readonly #entries = new Map<string, StoredSession>();
  readonly #max: number;

  constructor(max = 100_000) {
    this.#max = max;
    Object.defineProperty(this, Symbol.for('nodejs.util.inspect.custom'), {
      value: () => this.toString(),
      enumerable: false,
    });
  }

  get(slot: string): StoredSession | undefined {
    return this.#entries.get(slot);
  }

  set(slot: string, entry: StoredSession): void {
    this.#entries.delete(slot);
    while (this.#entries.size >= this.#max) {
      const oldest = this.#entries.keys().next().value;
      if (oldest === undefined) break;
      this.#entries.delete(oldest);
    }
    this.#entries.set(slot, entry);
  }

  delete(slot: string): void {
    this.#entries.delete(slot);
  }

  compareAndSet(slot: string, expectedVersion: number | undefined, next: StoredSession | null): boolean {
    // One synchronous step, so no other task runs between the compare and the write.
    const current = this.#entries.get(slot);
    if (expectedVersion === undefined ? current !== undefined : !current || (current.version ?? 0) !== expectedVersion) return false;
    if (next === null) this.#entries.delete(slot);
    else this.set(slot, next);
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
