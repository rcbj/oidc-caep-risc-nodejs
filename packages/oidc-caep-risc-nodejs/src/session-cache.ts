// The relying party's view of a TokenStore: what turns "the tokens of session X" into a slot and an
// entry, and back. It hashes the session id into the slot, encrypts the entry when there is a key,
// checks the idle timeout and the absolute lifetime at every read (there is no timer: an expired
// entry is deleted when it is next read, and the store's own size bound stays at its insert), writes
// lastUsedAt back at most once a minute, and does every conditional write by compare-and-set on the
// entry's version, so a refresh or a touch never brings back an entry deleted meanwhile.

import { randomBytes } from 'node:crypto';
import { hashedSlot, isSealed, open, seal, type CacheKeyMaterial, type CacheKeyProvider } from './cache-crypto.ts';
import { OidcError } from './errors.ts';
import { versionOf, type CachedSession, type PlainStoredSession, type StoredSession, type TokenStore } from './token-store.ts';

/** lastUsedAt is written back at most this often. */
const TOUCH_EVERY_MS = 60_000;

export interface SessionCacheOptions {
  store: TokenStore<StoredSession>;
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
  version: string;
  createdAt: number;
  lastUsedAt: number;
}

interface Inner {
  tokens: CachedSession;
  createdAt: number;
  lastUsedAt: number;
}

/**
 * The version of a newly created entry: a random 96-bit generation and a count. A slot deleted and
 * written again gets a new generation, so a refresh that read the old entry can never
 * compare-and-set over the new one (no ABA), whatever the clocks of the processes say.
 */
function newVersion(): string {
  return `${randomBytes(12).toString('base64url')}.1`;
}

/**
 * An entry's sign-in marker: the generation of its version, set when a sign-in writes the entry and
 * kept by every touch, refresh and re-encryption after it, and readable without decrypting. An entry
 * with no generation (an older release's) is marked by its whole version.
 */
export function signInMarker(version: string): string {
  const dot = version.lastIndexOf('.');
  return dot > 0 ? version.slice(0, dot) : `version:${version}`;
}

/** The next version within the entry's generation; an entry with none (an older release's) starts one. */
function nextVersion(previous: string): string {
  const dot = previous.lastIndexOf('.');
  const count = dot > 0 ? Number(previous.slice(dot + 1)) : Number.NaN;
  // A count at the integer limit starts a new generation rather than lose precision.
  if (!Number.isSafeInteger(count) || count >= Number.MAX_SAFE_INTEGER) return newVersion();
  return `${previous.slice(0, dot)}.${count + 1}`;
}

/** What decoding an entry found: the session, a bad entry (deleted), or a key this process lacks (kept). */
type Decoded = { inner: Inner } | 'bad' | 'unknown-key';

/** A key provider's failure (a KMS outage, say): reported, never a reason to delete the entry. */
async function fromProvider<T>(what: string, call: () => T | Promise<T>): Promise<T> {
  try {
    return await call();
  } catch (err) {
    throw new OidcError('cache_key_unavailable', `the cache key provider failed (${what}); the session is kept`, { cause: err });
  }
}

function plainTokens(entry: PlainStoredSession): CachedSession {
  const { version: _v, createdAt: _c, lastUsedAt: _l, ...tokens } = entry;
  return tokens;
}

export class SessionCache {
  readonly #store: TokenStore<StoredSession>;
  readonly #keys: CacheKeyProvider | undefined;
  /** The last index key the provider gave, for finding a slot while it fails (never for opening an entry). */
  #lastIndexKey: CacheKeyMaterial | undefined;
  readonly #namespace: string;
  readonly #idle: number;
  readonly #absolute: number;
  /** Milliseconds a session lasts after its sign-in; 0 when that is off. */
  readonly absoluteLifetime: number;
  readonly #now: () => number;

  constructor(options: SessionCacheOptions) {
    this.#store = options.store;
    this.#keys = options.keyProvider;
    this.#namespace = options.namespace;
    this.#idle = options.idleTimeout;
    this.#absolute = options.absoluteLifetime;
    this.absoluteLifetime = options.absoluteLifetime;
    this.#now = options.now ?? Date.now;
    Object.defineProperty(this, Symbol.for('nodejs.util.inspect.custom'), { value: () => 'SessionCache {}', enumerable: false });
  }

  /** Whether entries are encrypted. */
  get encrypted(): boolean {
    return !!this.#keys;
  }

  /** The slot a session's entry lives in. */
  async slot(session: string): Promise<string> {
    const keys = this.#keys;
    if (!keys) return hashedSlot(session, undefined);
    const key = await fromProvider('indexKey', () => keys.indexKey());
    this.#lastIndexKey = key;
    return hashedSlot(session, key);
  }

  /**
   * The slot, for a caller that must find an entry while the key provider fails: with the last index
   * key the provider gave this cache when it does not answer now. An index key that changes orphans
   * every slot, so the last one is the one the entries are under.
   */
  async #slotEvenIfProviderFails(session: string): Promise<string> {
    const keys = this.#keys;
    if (!keys) return hashedSlot(session, undefined);
    try {
      const key = await keys.indexKey();
      this.#lastIndexKey = key;
      return hashedSlot(session, key);
    } catch (err) {
      if (this.#lastIndexKey === undefined) {
        throw new OidcError('cache_key_unavailable', 'the cache key provider failed (indexKey); the session is kept', { cause: err });
      }
      return hashedSlot(session, this.#lastIndexKey);
    }
  }

  /**
   * The session's entry, or `undefined` when there is none, it does not open, its key id is one this
   * process does not know, or it has outlived its idle timeout or absolute lifetime. An entry that
   * fails authentication, is malformed, is plain where a key is configured, or has expired is
   * deleted. One under an unknown key id is KEPT: during a rolling rotation another process may
   * already have the key. A key provider that throws makes the read throw, and the entry is kept.
   */
  async read(session: string, options: { touch?: boolean } = {}): Promise<SessionRead | undefined> {
    const slot = await this.slot(session);
    const raw = await this.#store.get(slot);
    if (!raw) return undefined;
    const version = versionOf(raw);
    const decoded = await this.#decode(slot, raw);
    if (decoded === 'unknown-key') return undefined;
    if (decoded === 'bad') {
      await this.#cas(slot, version, null);
      return undefined;
    }
    const inner = decoded.inner;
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

  /**
   * What the slot holds, for a caller that must tell "no session" from "a session this process
   * cannot read": `absent` (nothing, or a bad or expired entry, which is deleted), `unknown-key` (an
   * envelope under a key id this process's provider does not know; kept), or the session. A key
   * provider that fails throws, and the entry is kept. Never touches lastUsedAt.
   */
  async peek(session: string): Promise<{ kind: 'absent' } | { kind: 'unknown-key' } | { kind: 'session'; read: SessionRead }> {
    const slot = await this.slot(session);
    const raw = await this.#store.get(slot);
    if (!raw) return { kind: 'absent' };
    const decoded = await this.#decode(slot, raw);
    if (decoded === 'unknown-key') return { kind: 'unknown-key' };
    const read = await this.read(session, { touch: false });
    return read ? { kind: 'session', read } : { kind: 'absent' };
  }

  /** The sign-in marker of the slot's entry, read without decrypting; undefined when there is none. */
  async markerOf(session: string): Promise<string | undefined> {
    const raw = await this.#store.get(await this.#slotEvenIfProviderFails(session));
    return raw ? signInMarker(versionOf(raw)) : undefined;
  }

  /**
   * Deletes the slot's entry, without decrypting it, only while it carries `marker`, by
   * compare-and-set against the version read. Answers true when it is gone (or was never there),
   * false when a newer sign-in holds the slot (kept).
   */
  async removeIfMarker(session: string, marker: string): Promise<boolean> {
    const slot = await this.#slotEvenIfProviderFails(session);
    for (let attempt = 0; attempt < 5; attempt++) {
      const raw = await this.#store.get(slot);
      if (!raw) return true;
      const version = versionOf(raw);
      if (signInMarker(version) !== marker) return false;
      if (await this.#cas(slot, version, null)) return true;
    }
    throw new OidcError('cache_key_unavailable', 'the cached session kept changing while it was being removed; try again later');
  }

  /** Writes a new sign-in over whatever the slot held. Returns the version written. */
  async write(session: string, tokens: CachedSession): Promise<string> {
    const slot = await this.slot(session);
    const version = newVersion();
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

  async #decode(slot: string, raw: StoredSession): Promise<Decoded> {
    const keys = this.#keys;
    if (keys) {
      // With a key, only an envelope that opens is a session; a plain (legacy) entry is not.
      if (!isSealed(raw)) return 'bad';
      const key: CacheKeyMaterial | undefined = await fromProvider('byId', () => keys.byId(raw.kid));
      if (!key) return 'unknown-key';
      let value: Partial<Inner> | undefined;
      try {
        value = open(raw, key, this.#namespace, slot) as Partial<Inner> | undefined;
      } catch (err) {
        throw new OidcError('cache_key_unavailable', 'the cache key provider returned a key that is not 32 bytes; the session is kept', { cause: err });
      }
      if (!value || !value.tokens || typeof value.createdAt !== 'number' || typeof value.lastUsedAt !== 'number') return 'bad';
      return { inner: value as Inner };
    }
    // Without a key, an envelope cannot be read here, and may be another process's: keep it.
    if (isSealed(raw)) return 'unknown-key';
    const now = this.#now();
    return { inner: {
      tokens: plainTokens(raw),
      createdAt: typeof raw.createdAt === 'number' ? raw.createdAt : now,
      lastUsedAt: typeof raw.lastUsedAt === 'number' ? raw.lastUsedAt : now,
    } };
  }

  async #encode(slot: string, tokens: CachedSession, version: string, createdAt: number, lastUsedAt: number): Promise<StoredSession> {
    const keys = this.#keys;
    if (keys) return seal({ tokens, createdAt, lastUsedAt }, version, await fromProvider('current', () => keys.current()), this.#namespace, slot);
    return { ...tokens, version, createdAt, lastUsedAt };
  }

  /** Compare-and-set through the store, or read-compare-write when the store has no compareAndSet. */
  async #cas(slot: string, expected: string, next: StoredSession | null): Promise<boolean> {
    if (typeof this.#store.compareAndSet === 'function') return !!(await this.#store.compareAndSet(slot, expected, next));
    const current = await this.#store.get(slot);
    if (!current || versionOf(current) !== expected) return false;
    if (next === null) await this.#store.delete(slot);
    else await this.#store.set(slot, next);
    return true;
  }
}
