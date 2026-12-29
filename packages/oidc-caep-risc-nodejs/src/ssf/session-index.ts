// Which of the application's own sessions belong to which person, and to which provider session.
// A Shared Signals event names the provider's view — a person by their subject, a session by the
// provider's session id (the ID token `sid`) — and this index turns that into local sessions to end.

import { RandomCacheKeyProvider, hashedSlot, open, seal, type SealedEntry } from '../cache-crypto.ts';
import type { OidcLogin } from '../relying-party.ts';

/** What one of the application's sessions is known by. */
export interface TrackedSession {
  /** The application's own session id. */
  localId: string;
  /** The person's subject (`sub`). */
  person?: string | undefined;
  /** The person's email, for an event whose subject is an `email`. Compared without case. */
  email?: string | undefined;
  /** The provider's session id: the ID token `sid`. */
  idpSession?: string | undefined;
  /** When the application's session ends anyway; the index forgets it then. */
  expiresAt?: Date | undefined;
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

/**
 * One process's memory, bounded: the oldest session goes first. Nothing it holds is in
 * the clear: each session sits in a slot keyed by an HMAC of its local id, is looked up by HMACs of
 * the person, the email and the provider session, and is itself encrypted (AES-256-GCM) under a
 * random key made when the index is built and held only in this process's memory.
 */
export class MemorySessionIndex implements SessionIndex {
  readonly #rows = new Map<string, IndexRow>();
  readonly #max: number;
  readonly #keys = new RandomCacheKeyProvider();

  constructor(max = 100_000) {
    this.#max = max;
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
      (Omit<TrackedSession, 'expiresAt'> & { expiresAt?: number }) | undefined;
    if (!value) return undefined;
    const { expiresAt, ...rest } = value;
    return { ...rest, ...(expiresAt !== undefined ? { expiresAt: new Date(expiresAt) } : {}) };
  }

  add(session: TrackedSession): void {
    const slot = this.#hash('local', session.localId);
    if (this.#rows.size >= this.#max && !this.#rows.has(slot)) {
      // The size bound evicts the oldest row by insertion order (the Map's own), O(1) each, from the
      // hashed slot alone: nothing is decrypted and nothing is scanned. Expired rows go at their read.
      while (this.#rows.size >= this.#max) {
        const oldest = this.#rows.keys().next().value;
        if (oldest === undefined) break;
        this.#rows.delete(oldest);
      }
    }
    const email = session.email?.toLowerCase();
    const expiresAt = session.expiresAt ? session.expiresAt.getTime() : undefined;
    const stored = {
      localId: session.localId,
      ...(session.person !== undefined ? { person: session.person } : {}),
      ...(email !== undefined ? { email } : {}),
      ...(session.idpSession !== undefined ? { idpSession: session.idpSession } : {}),
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    };
    this.#rows.delete(slot);
    this.#rows.set(slot, {
      person: session.person !== undefined ? this.#hash('person', session.person) : undefined,
      email: email !== undefined ? this.#hash('email', email) : undefined,
      idpSession: session.idpSession !== undefined ? this.#hash('idp', session.idpSession) : undefined,
      expiresAt,
      sealed: seal(stored, '1', this.#keys.current(), INDEX_NAMESPACE, slot),
    });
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
      if (session) out.push(session);
      else this.#rows.delete(slot);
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

/** What an OpenID Connect sign-in says about the session, for the index. */
export function trackedFromLogin(localId: string, login: OidcLogin, expiresAt?: Date): TrackedSession {
  return {
    localId,
    person: login.subject,
    ...(login.email ? { email: login.email } : {}),
    ...(login.sid ? { idpSession: login.sid } : {}),
    ...(expiresAt ? { expiresAt } : {}),
  };
}
