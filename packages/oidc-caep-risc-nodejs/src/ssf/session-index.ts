// Which of the application's own sessions belong to which person, and to which provider session.
// A Shared Signals event names the provider's view — a person by their subject, a session by the
// provider's session id (the ID token `sid`) — and this index turns that into local sessions to end.

import { RandomCacheKeyProvider, hashedSlot, open, seal, type SealedEntry } from '../cache-crypto.ts';
import { OidcError } from '../errors.ts';
import type { OidcLogin } from '../relying-party.ts';

/** What one of the application's sessions is known by. */
export interface TrackedSession {
  /** The application's own session id. */
  localId: string;
  /** The person's subject (`sub`). */
  person?: string | undefined;
  /** The person's email, for an event whose subject is an `email`. Compared without case. */
  email?: string | undefined;
  /**
   * Whether the provider verified `email` (`email_verified` is the boolean true). An event that names
   * an email matches only a session whose email was verified.
   */
  emailVerified?: boolean | undefined;
  /** The provider's session id: the ID token `sid`. */
  idpSession?: string | undefined;
  /** When the application's session ends anyway; the index forgets it then. */
  expiresAt?: Date | undefined;
  /**
   * When the session was tracked; the receiver stamps it. An event re-applied from the retry list
   * removes only sessions created at or before the event's `iat`.
   */
  createdAt?: Date | undefined;
}

/**
 * Where the receiver looks up sessions. The default is one process's memory; an application that runs
 * several processes gives every one of them the same index, so an event one process receives ends a
 * session another process created.
 */
export interface SessionIndex {
  add(session: TrackedSession): void | Promise<void>;
  remove(localId: string): void | Promise<void>;
  byPerson(person: string): string[] | Promise<string[]>;
  byEmail(email: string): string[] | Promise<string[]>;
  byIdpSession(idpSession: string): string[] | Promise<string[]>;
  /** Every session still live, when the index can list them. */
  list?(): TrackedSession[] | Promise<TrackedSession[]>;
  /** One session, when the index can read it back. */
  get?(localId: string): TrackedSession | undefined | Promise<TrackedSession | undefined>;
}

interface IndexRow {
  /** HMACs of what the session is looked up by; never the values themselves. */
  person?: string | undefined;
  email?: string | undefined;
  idpSession?: string | undefined;
  expiresAt?: number | undefined;
  /** The session itself (its local id included), encrypted. */
  sealed: SealedEntry;
}

const INDEX_NAMESPACE = 'oidc-caep-risc-nodejs/session-index';

/** Options of a {@link MemorySessionIndex}. */
export interface MemorySessionIndexOptions {
  /**
   * Called with the local id of a LIVE session the size bound had to drop (no expired row was left
   * to drop instead). The receiver's default index removes that session's cached tokens, so no
   * cached session is left that a revocation could no longer find.
   */
  onEvict?: (localId: string) => void;
}

/** A min-heap of (expiry, slot), so the size bound finds an expired row without a scan. */
class ExpiryHeap {
  readonly items: Array<{ at: number; slot: string }> = [];

  push(at: number, slot: string): void {
    const items = this.items;
    items.push({ at, slot });
    let i = items.length - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (items[parent]!.at <= items[i]!.at) break;
      [items[parent], items[i]] = [items[i]!, items[parent]!];
      i = parent;
    }
  }

  peek(): { at: number; slot: string } | undefined {
    return this.items[0];
  }

  pop(): void {
    const items = this.items;
    const last = items.pop();
    if (!items.length || !last) return;
    items[0] = last;
    let i = 0;
    for (;;) {
      const left = 2 * i + 1;
      const right = left + 1;
      let least = i;
      if (left < items.length && items[left]!.at < items[least]!.at) least = left;
      if (right < items.length && items[right]!.at < items[least]!.at) least = right;
      if (least === i) break;
      [items[least], items[i]] = [items[i]!, items[least]!];
      i = least;
    }
  }
}

/**
 * One process's memory, bounded: at the bound an expired session goes first (found through a heap of
 * expiry times kept beside the hashed slots, so nothing is scanned or decrypted to choose it); only
 * when none has expired does the oldest live one go, and `onEvict` is told. Nothing it holds is in
 * the clear: each session sits in a slot keyed by an HMAC of its local id, is looked up by HMACs of
 * the person, the email and the provider session, and is itself encrypted (AES-256-GCM) under a
 * random key made when the index is built and held only in this process's memory.
 */
export class MemorySessionIndex implements SessionIndex {
  readonly #rows = new Map<string, IndexRow>();
  readonly #max: number;
  readonly #keys = new RandomCacheKeyProvider();
  readonly #expiries = new ExpiryHeap();
  readonly #onEvict: ((localId: string) => void) | undefined;

  constructor(max = 100_000, options: MemorySessionIndexOptions = {}) {
    this.#max = max;
    this.#onEvict = options.onEvict;
    Object.defineProperty(this, Symbol.for('nodejs.util.inspect.custom'), {
      value: () => `MemorySessionIndex { size: ${this.#rows.size} }`,
      enumerable: false,
    });
  }

  #hash(kind: string, value: string): string {
    return hashedSlot(`${kind}\u0000${value}`, this.#keys.indexKey());
  }

  #open(slot: string, row: IndexRow): TrackedSession | undefined {
    const key = this.#keys.byId(row.sealed.kid);
    if (!key) return undefined;
    const value = open(row.sealed, key, INDEX_NAMESPACE, slot) as
      (Omit<TrackedSession, 'expiresAt' | 'createdAt'> & { expiresAt?: number; createdAt?: number }) | undefined;
    if (!value) return undefined;
    const { expiresAt, createdAt, ...rest } = value;
    return {
      ...rest,
      ...(expiresAt !== undefined ? { expiresAt: new Date(expiresAt) } : {}),
      ...(createdAt !== undefined ? { createdAt: new Date(createdAt) } : {}),
    };
  }

  add(session: TrackedSession): void {
    const slot = this.#hash('local', session.localId);
    if (this.#rows.size >= this.#max && !this.#rows.has(slot)) {
      while (this.#rows.size >= this.#max) if (!this.#evictOne()) break;
    }
    const email = session.email?.toLowerCase();
    const expiresAt = session.expiresAt ? session.expiresAt.getTime() : undefined;
    const stored = {
      localId: session.localId,
      ...(session.person !== undefined ? { person: session.person } : {}),
      ...(email !== undefined ? { email } : {}),
      ...(session.emailVerified === true ? { emailVerified: true } : {}),
      ...(session.idpSession !== undefined ? { idpSession: session.idpSession } : {}),
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      ...(session.createdAt ? { createdAt: session.createdAt.getTime() } : {}),
    };
    this.#rows.delete(slot);
    this.#rows.set(slot, {
      person: session.person !== undefined ? this.#hash('person', session.person) : undefined,
      // Looked up by email only when the email was verified.
      email: email !== undefined && session.emailVerified === true ? this.#hash('email', email) : undefined,
      idpSession: session.idpSession !== undefined ? this.#hash('idp', session.idpSession) : undefined,
      expiresAt,
      sealed: seal(stored, '1', this.#keys.current(), INDEX_NAMESPACE, slot),
    });
    if (expiresAt !== undefined) this.#expiries.push(expiresAt, slot);
    // Heap entries of rows replaced or removed are dropped lazily; rebuild when they pile up.
    if (this.#expiries.items.length > 2 * this.#rows.size + 64) this.#rebuildExpiries();
  }

  #rebuildExpiries(): void {
    this.#expiries.items.length = 0;
    for (const [slot, row] of this.#rows) if (row.expiresAt !== undefined) this.#expiries.push(row.expiresAt, slot);
  }

  /** Drops one row for the size bound: an expired one if there is any, else the oldest live one. */
  #evictOne(): boolean {
    const now = Date.now();
    for (let top = this.#expiries.peek(); top; top = this.#expiries.peek()) {
      const row = this.#rows.get(top.slot);
      if (!row || row.expiresAt !== top.at) {
        this.#expiries.pop();
        continue;
      }
      if (top.at > now) break;
      this.#expiries.pop();
      this.#rows.delete(top.slot);
      return true;
    }
    const oldest = this.#rows.keys().next().value;
    if (oldest === undefined) return false;
    const row = this.#rows.get(oldest)!;
    this.#rows.delete(oldest);
    // A live session leaves the index: its tokens must go too, or a revocation could not find them.
    // This one row is opened to learn its local id; choosing it opened nothing.
    if (this.#onEvict) {
      const session = this.#open(oldest, row);
      if (session) this.#onEvict(session.localId);
    }
    return true;
  }

  remove(localId: string): void {
    this.#rows.delete(this.#hash('local', localId));
  }

  #find(match: (row: IndexRow) => boolean): TrackedSession[] {
    const now = Date.now();
    const out: TrackedSession[] = [];
    for (const [slot, row] of this.#rows) {
      if (row.expiresAt !== undefined && row.expiresAt <= now) {
        this.#rows.delete(slot);
        continue;
      }
      if (!match(row)) continue;
      const session = this.#open(slot, row);
      // Every row here is sealed under this index's own key, so one that does not open is a fault:
      // reported, never read as "no session", so an event about it is tried again rather than lost.
      if (!session) throw new OidcError('ssf', 'a session index row could not be opened');
      out.push(session);
    }
    return out;
  }

  byPerson(person: string): string[] {
    const wanted = this.#hash('person', person);
    return this.#find((row) => row.person === wanted).map((session) => session.localId);
  }

  byEmail(email: string): string[] {
    const wanted = this.#hash('email', email.toLowerCase());
    return this.#find((row) => row.email === wanted).map((session) => session.localId);
  }

  byIdpSession(idpSession: string): string[] {
    const wanted = this.#hash('idp', idpSession);
    return this.#find((row) => row.idpSession === wanted).map((session) => session.localId);
  }

  list(): TrackedSession[] {
    return this.#find(() => true);
  }

  get(localId: string): TrackedSession | undefined {
    const slot = this.#hash('local', localId);
    const row = this.#rows.get(slot);
    if (!row) return undefined;
    if (row.expiresAt !== undefined && row.expiresAt <= Date.now()) {
      this.#rows.delete(slot);
      return undefined;
    }
    return this.#open(slot, row);
  }

  /** How many sessions are held. */
  get size(): number {
    return this.#rows.size;
  }

  toString(): string {
    return `MemorySessionIndex { size: ${this.#rows.size} }`;
  }

  toJSON(): { type: string; size: number } {
    return { type: 'MemorySessionIndex', size: this.#rows.size };
  }
}

/**
 * What an OpenID Connect sign-in says about the session, for the index. The email is marked verified
 * only when the ID token's claims (or `userinfo`, for the email it names) carry `email_verified`
 * as the boolean true.
 */
export function trackedFromLogin(localId: string, login: OidcLogin, expiresAt?: Date,
  userinfo?: Record<string, unknown>): TrackedSession {
  let email = login.email;
  let emailVerified = !!email && login.claims?.email_verified === true;
  if (!emailVerified && userinfo && userinfo.sub === login.subject && typeof userinfo.email === 'string'
    && userinfo.email_verified === true) {
    email = userinfo.email;
    emailVerified = true;
  }
  return {
    localId,
    person: login.subject,
    ...(email ? { email } : {}),
    ...(email && emailVerified ? { emailVerified: true } : {}),
    ...(login.sid ? { idpSession: login.sid } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}
