// The relying party's view of a TokenStore: what turns "the tokens of session X" into a slot and an
// entry, and back. It hashes the session id into the slot, encrypts the entry when there is a key,
// checks the idle timeout and the absolute lifetime at every read (there is no timer: an expired
// entry is deleted when it is next read, and the store's own size bound stays at its insert), writes
// lastUsedAt back at most once a minute, and does every conditional write by compare-and-set on the
// entry's version, so a refresh or a touch never brings back an entry deleted meanwhile.

import { hashedSlot, isSealed, open, seal, type CacheKeyProvider } from './cache-crypto.ts';
import type { CachedSession, PlainStoredSession, StoredSession, TokenStore } from './token-store.ts';

/** lastUsedAt is written back at most this often. */
const TOUCH_EVERY_MS = 60_000;

export interface SessionCacheOptions {
  store: TokenStore;
  /** Encrypts every entry and keys the slot HMAC. Absent: plain entries, SHA-256 slots. */
  keyProvider?: CacheKeyProvider | undefined;
  /** Bound into every entry's additional authenticated data. */
  namespace: string;
  /** Milliseconds without use after which an entry is no session. 0 turns it off. */
  idleTimeout: number;
  /** Milliseconds after the sign-in after which an entry is no session, refreshed or not. 0 turns it off. */
  absoluteLifetime: number;
  /** The clock, for tests. */
  now?: () => number;
}

/** One session as read: its tokens, and the version a conditional write must name. */
export interface SessionRead {
  tokens: CachedSession;
  version: number;
  createdAt: number;
  lastUsedAt: number;
}

interface Inner {
  tokens: CachedSession;
  createdAt: number;
  lastUsedAt: number;
}

let counter = 0;

/**
 * A version no earlier write to the slot had: one more than the last, and never less than the clock
 * in microseconds, so a slot deleted and written again does not repeat a version (no ABA).
 */
function nextVersion(previous?: number): number {
  counter = (counter + 1) % 1000;
  return Math.max((previous ?? 0) + 1, Date.now() * 1000 + counter);
}

function versionOf(entry: StoredSession): number {
  return typeof entry.version === 'number' ? entry.version : 0;
}

function plainTokens(entry: PlainStoredSession): CachedSession {
  const { version: _v, createdAt: _c, lastUsedAt: _l, ...tokens } = entry;
  return tokens;
}

export class SessionCache {
  readonly #store: TokenStore;
  readonly #keys: CacheKeyProvider | undefined;
  readonly #namespace: string;
  readonly #idle: number;
  readonly #absolute: number;
  readonly #now: () => number;

  constructor(options: SessionCacheOptions) {
    this.#store = options.store;
    this.#keys = options.keyProvider;
    this.#namespace = options.namespace;
    this.#idle = options.idleTimeout;
    this.#absolute = options.absoluteLifetime;
    this.#now = options.now ?? Date.now;
    Object.defineProperty(this, Symbol.for('nodejs.util.inspect.custom'), { value: () => 'SessionCache {}', enumerable: false });
  }

  /** Whether entries are encrypted. */
  get encrypted(): boolean {
    return !!this.#keys;
  }

  /** The slot a session's entry lives in. */
  async slot(session: string): Promise<string> {
    return hashedSlot(session, this.#keys ? await this.#keys.indexKey() : undefined);
  }

  /**
   * The session's entry, or `undefined` when there is none, it does not open (a wrong or retired key,
   * a changed byte, a plain entry where a key is configured), or it has outlived its idle timeout or
   * absolute lifetime. An entry that does not open or has expired is deleted.
   */
  async read(session: string, options: { touch?: boolean } = {}): Promise<SessionRead | undefined> {
    const slot = await this.slot(session);
    const raw = await this.#store.get(slot);
    if (!raw) return undefined;
    const version = versionOf(raw);
    const inner = await this.#decode(slot, raw);
    if (!inner) {
      await this.#cas(slot, version, null);
      return undefined;
    }
    const now = this.#now();
    if ((this.#absolute > 0 && now - inner.createdAt >= this.#absolute) || (this.#idle > 0 && now - inner.lastUsedAt >= this.#idle)) {
      await this.#cas(slot, version, null);
      return undefined;
    }
    const read: SessionRead = { tokens: inner.tokens, version, createdAt: inner.createdAt, lastUsedAt: inner.lastUsedAt };
    if (options.touch !== false && now - inner.lastUsedAt >= TOUCH_EVERY_MS) {
      const next = nextVersion(version);
      if (await this.#cas(slot, version, await this.#encode(slot, inner.tokens, next, inner.createdAt, now))) {
        read.version = next;
        read.lastUsedAt = now;
      }
    }
    return read;
  }

  /** Writes a new sign-in over whatever the slot held. Returns the version written. */
  async write(session: string, tokens: CachedSession): Promise<number> {
    const slot = await this.slot(session);
    const version = nextVersion();
    const now = this.#now();
    await this.#store.set(slot, await this.#encode(slot, tokens, version, now, now));
    return version;
  }

  /**
   * Replaces the entry read at `expected` with `tokens` (keeping its createdAt), or deletes it when
   * `tokens` is null — only if the slot still holds that version. Answers whether it did.
   */
  async replace(session: string, expected: SessionRead, tokens: CachedSession | null): Promise<boolean> {
    const slot = await this.slot(session);
    if (tokens === null) return this.#cas(slot, expected.version, null);
    const now = this.#now();
    return this.#cas(slot, expected.version, await this.#encode(slot, tokens, nextVersion(expected.version), expected.createdAt, now));
  }

  /** Deletes the session's entry, whatever it holds. */
  async remove(session: string): Promise<void> {
    await this.#store.delete(await this.slot(session));
  }

  async #decode(slot: string, raw: StoredSession): Promise<Inner | undefined> {
    if (this.#keys) {
      // With a key, only an envelope that opens is a session; a plain (legacy) entry is not.
      if (!isSealed(raw)) return undefined;
      const value = open(raw, await this.#keys.byId(raw.kid), this.#namespace, slot) as Partial<Inner> | undefined;
      if (!value || !value.tokens || typeof value.createdAt !== 'number' || typeof value.lastUsedAt !== 'number') return undefined;
      return value as Inner;
    }
    if (isSealed(raw)) return undefined;
    const now = this.#now();
    return {
      tokens: plainTokens(raw),
      createdAt: typeof raw.createdAt === 'number' ? raw.createdAt : now,
      lastUsedAt: typeof raw.lastUsedAt === 'number' ? raw.lastUsedAt : now,
    };
  }

  async #encode(slot: string, tokens: CachedSession, version: number, createdAt: number, lastUsedAt: number): Promise<StoredSession> {
    if (this.#keys) return seal({ tokens, createdAt, lastUsedAt }, version, await this.#keys.current(), this.#namespace, slot);
    return { ...tokens, version, createdAt, lastUsedAt };
  }

  /** Compare-and-set through the store, or read-compare-write when the store has no compareAndSet. */
  async #cas(slot: string, expected: number, next: StoredSession | null): Promise<boolean> {
    if (typeof this.#store.compareAndSet === 'function') return !!(await this.#store.compareAndSet(slot, expected, next));
    const current = await this.#store.get(slot);
    if (!current || versionOf(current) !== expected) return false;
    if (next === null) await this.#store.delete(slot);
    else await this.#store.set(slot, next);
    return true;
  }
}
