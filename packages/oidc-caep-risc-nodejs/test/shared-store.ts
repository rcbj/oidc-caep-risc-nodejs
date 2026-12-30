// A token store over one Map of JSON strings that several store instances share: what a Redis or a
// SQL table looks like to several processes. Every call yields once before it touches the Map, so
// callers interleave the way they do over a network; compareAndSet compares and writes in one step.

import type { StoredSession, TokenStore } from '../src/index.ts';

const tick = () => new Promise<void>((resolve) => setImmediate(resolve));

export class SharedMapStore implements TokenStore<StoredSession> {
  readonly rows: Map<string, string>;

  constructor(rows: Map<string, string>) {
    this.rows = rows;
  }

  async get(slot: string): Promise<StoredSession | undefined> {
    await tick();
    const row = this.rows.get(slot);
    return row ? JSON.parse(row) as StoredSession : undefined;
  }

  async set(slot: string, entry: StoredSession): Promise<void> {
    await tick();
    this.rows.set(slot, JSON.stringify(entry));
  }

  async delete(slot: string): Promise<void> {
    await tick();
    this.rows.delete(slot);
  }

  async compareAndSet(slot: string, expectedVersion: string | undefined, next: StoredSession | null): Promise<boolean> {
    await tick();
    const row = this.rows.get(slot);
    const current = row ? JSON.parse(row) as StoredSession : undefined;
    if (expectedVersion === undefined ? current !== undefined : !current || (typeof current.version === 'string' ? current.version : '') !== expectedVersion) return false;
    if (next === null) this.rows.delete(slot);
    else this.rows.set(slot, JSON.stringify(next));
    return true;
  }
}

/** The same store with no compareAndSet: the relying party falls back to read, compare, write. */
export function withoutCompareAndSet(store: SharedMapStore): TokenStore<StoredSession> {
  return {
    get: (slot) => store.get(slot),
    set: (slot, entry) => store.set(slot, entry),
    delete: (slot) => store.delete(slot),
  };
}
