// The token cache: encrypted entries, hashed slots, key rotation, lifetimes checked at read, safe
// refresh across processes, and redaction. "Two processes" are two relying parties over two store
// instances that share one backing Map (test/shared-store.ts). See docs/token-cache.md.

import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { after, before, beforeEach, describe, it } from 'node:test';
import { inspect } from 'node:util';
import {
  DEFAULT_ABSOLUTE_LIFETIME_MS, DEFAULT_IDLE_TIMEOUT_MS, MemorySessionIndex, MemoryTokenStore, RandomCacheKeyProvider,
  OidcError, RelyingParty, StaticCacheKeyProvider, hashedSlot, type CachedSession, type OidcLogin, type StoredSession,
} from '../src/index.ts';
import { SessionCache } from '../src/session-cache.ts';
import { SECRET, config, signIn, startProvider, type Stub } from './stub-provider.ts';
import { SharedMapStore, withoutCompareAndSet } from './shared-store.ts';

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const silent = { warn() {} };

/** Runs `count` tasks released together by one barrier, and waits for every one of them. */
async function together<T>(count: number, task: (i: number) => Promise<T>): Promise<PromiseSettledResult<T>[]> {
  let open!: () => void;
  const barrier = new Promise<void>((resolve) => { open = resolve; });
  const running = Array.from({ length: count }, (_, i) => barrier.then(() => task(i)));
  open();
  return Promise.allSettled(running);
}

function keys(...kids: string[]): { provider: StaticCacheKeyProvider; bytes: Record<string, Buffer>; index: Buffer } {
  const bytes = Object.fromEntries(kids.map((kid) => [kid, randomBytes(32)]));
  const index = randomBytes(32);
  return { provider: new StaticCacheKeyProvider(bytes, kids[kids.length - 1]!, index), bytes, index };
}

function cachedOf(login: OidcLogin, over: Partial<CachedSession> = {}): CachedSession {
  return {
    subject: login.subject, issuer: login.issuer, idToken: login.idToken, claims: login.claims,
    accessToken: login.accessToken, tokenType: login.tokenType,
    ...(login.refreshToken ? { refreshToken: login.refreshToken } : {}),
    ...over,
  };
}

/** Every string a sign-in must never leave in the clear. */
function secretsOf(login: OidcLogin): string[] {
  return [login.accessToken, login.idToken, ...(login.refreshToken ? [login.refreshToken] : [])];
}

describe('the token cache', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startProvider(); });
  after(async () => { await stub.close(); });
  beforeEach(() => { stub.reset(); });

  describe('by default, with nothing configured', () => {
    it('signs in, encrypts the memory store with a random key, warns nothing, and keys slots by HMAC', async () => {
      const warnings: string[] = [];
      const seen: Array<[string, StoredSession]> = [];
      class Watched extends MemoryTokenStore {
        override set(slot: string, entry: StoredSession): void {
          seen.push([slot, entry]);
          super.set(slot, entry);
        }
      }
      const rp = await RelyingParty.create(config(stub), { tokenStore: new Watched(), log: { warn: (l) => { warnings.push(l); } } });
      const { login } = await signIn(rp, {}, { session: 'default-1' });
      assert.deepEqual(warnings, []);
      assert.equal(seen.length, 1);
      const [slot, entry] = seen[0]!;
      assert.notEqual(slot, 'default-1');
      assert.notEqual(slot, hashedSlot('default-1'), 'with a key, the slot is an HMAC, not a bare SHA-256');
      assert.equal((entry as { v?: number }).v, 1);
      const text = JSON.stringify(entry);
      for (const secret of [...secretsOf(login), login.subject, 'default-1']) assert.ok(!text.includes(secret), 'nothing in the clear');
      assert.equal((await rp.accessToken('default-1')).accessToken, login.accessToken);
    });

    it('has the documented defaults', () => {
      assert.equal(DEFAULT_IDLE_TIMEOUT_MS, 24 * 60 * 60 * 1000);
      assert.equal(DEFAULT_ABSOLUTE_LIFETIME_MS, 30 * 24 * 60 * 60 * 1000);
    });

    it('keeps the default DPoP setting: proofs only when the provider offers them', async () => {
      const plain = await RelyingParty.create(config(stub));
      assert.equal(plain.config.dpop, 'auto');
      assert.equal(plain.usesDpop, false);
      stub.dpop = true;
      const offered = await RelyingParty.create(config(stub));
      assert.equal(offered.usesDpop, true);
    });

    it('two relying parties over one MemoryTokenStore read each other\'s entries: the key is the store\'s', async () => {
      const store = new MemoryTokenStore();
      const one = await RelyingParty.create(config(stub), { tokenStore: store });
      const two = await RelyingParty.create(config(stub), { tokenStore: store });
      const { login } = await signIn(one, {}, { session: 'shared-key' });
      assert.equal((await two.sessionTokens('shared-key'))?.accessToken, login.accessToken);
      await two.removeSession('shared-key');
      assert.equal(await one.sessionTokens('shared-key'), undefined);
      // Another store has another key.
      const other = await RelyingParty.create(config(stub), { tokenStore: new MemoryTokenStore() });
      await signIn(one, {}, { session: 'only-here' });
      assert.equal(await other.sessionTokens('only-here'), undefined);
    });

    it('evicts by the size bound without decrypting anything', async () => {
      const { provider } = keys('k1');
      let opened = 0;
      const counting = {
        current: () => provider.current(),
        byId: (kid: string) => { opened += 1; return provider.byId(kid); },
        indexKey: () => provider.indexKey(),
      };
      const store = new MemoryTokenStore(3);
      const rp = await RelyingParty.create(config(stub), { tokenStore: store, cacheKeyProvider: counting });
      for (let i = 0; i < 8; i++) await signIn(rp, {}, { session: `bounded-${i}` });
      assert.equal(store.size, 3);
      assert.equal(opened, 0, 'no entry was decrypted to evict one');
      assert.equal(await rp.sessionTokens('bounded-0'), undefined, 'the oldest went first');
      assert.ok(await rp.sessionTokens('bounded-7'));
      const index = new MemorySessionIndex(2);
      for (let i = 0; i < 5; i++) index.add({ localId: `i-${i}`, person: 'p' });
      assert.equal(index.size, 2);
      assert.deepEqual(index.byPerson('p').sort(), ['i-3', 'i-4']);
    });
  });

  describe('an application store', () => {
    it('without a provider: plain entries under SHA-256 slots, one warning naming cacheKeyProvider', async () => {
      const rows = new Map<string, string>();
      const warnings: string[] = [];
      const rp = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), log: { warn: (l) => { warnings.push(l); } } });
      const { login } = await signIn(rp, {}, { session: 'plain-1' });
      await signIn(rp, {}, { session: 'plain-2' });
      assert.equal(warnings.length, 1);
      assert.match(warnings[0]!, /cacheKeyProvider/);
      const row = JSON.parse(rows.get(hashedSlot('plain-1'))!) as Record<string, unknown>;
      assert.equal(row.accessToken, login.accessToken, 'stored as before');
      assert.match(String(row.version), /^[A-Za-z0-9_-]{16}\.1$/);
      assert.equal(typeof row.createdAt, 'number');
      assert.ok(!rows.has('plain-1'));
    });

    it('with a StaticCacheKeyProvider: two processes read each other\'s encrypted entries', async () => {
      const rows = new Map<string, string>();
      const { provider, index } = keys('k1');
      const one = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider, log: silent });
      const two = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider, log: silent });
      const { login } = await signIn(one, {}, { session: 'shared-enc' });
      const slot = createHmac('sha256', index).update('shared-enc').digest('base64url');
      assert.deepEqual([...rows.keys()], [slot]);
      const text = rows.get(slot)!;
      for (const secret of secretsOf(login)) assert.ok(!text.includes(secret));
      assert.equal((await two.accessToken('shared-enc')).accessToken, login.accessToken);
      await two.removeSession('shared-enc');
      assert.equal(await one.sessionTokens('shared-enc'), undefined);
    });

    it('rotates: new entries under the current key, older ones read by their kid until it is dropped', async () => {
      const rows = new Map<string, string>();
      const k1 = randomBytes(32);
      const k2 = randomBytes(32);
      const index = randomBytes(32);
      const before = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', index) });
      const both = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', index) });
      const after = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k2 }, 'k2', index) });
      const { login: old } = await signIn(before, {}, { session: 'old' });
      const { login: young } = await signIn(both, {}, { session: 'new' });
      const kidOf = (session: string) => (JSON.parse(rows.get(hashedSlot(session, index))!) as { kid: string }).kid;
      assert.equal(kidOf('old'), 'k1');
      assert.equal(kidOf('new'), 'k2');
      assert.equal((await both.sessionTokens('old'))?.accessToken, old.accessToken);
      assert.equal((await after.sessionTokens('new'))?.accessToken, young.accessToken);
      // A process that does not know k1 misses the entry, and KEEPS it: during a rolling rotation
      // another process may still have the key.
      assert.equal(await after.sessionTokens('old'), undefined);
      assert.ok(rows.has(hashedSlot('old', index)));
      assert.equal((await both.sessionTokens('old'))?.accessToken, old.accessToken);
      // The other way round: an entry under a kid a lagging process has not been given yet.
      const lagging = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', index) });
      assert.equal(await lagging.sessionTokens('new'), undefined);
      assert.ok(rows.has(hashedSlot('new', index)));
      assert.equal((await both.sessionTokens('new'))?.accessToken, young.accessToken);
    });

    it('treats a changed, moved, foreign or plaintext entry as no session, and deletes it', async () => {
      const rows = new Map<string, string>();
      const { provider, index } = keys('k1');
      const rp = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider, cacheNamespace: 'app-a' });
      const other = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider, cacheNamespace: 'app-b' });
      const slot = (s: string) => hashedSlot(s, index);

      // A flipped byte in the ciphertext.
      await signIn(rp, {}, { session: 'tampered' });
      const entry = JSON.parse(rows.get(slot('tampered'))!) as { ct: string };
      const ct = Buffer.from(entry.ct, 'base64url');
      ct[0]! ^= 1;
      rows.set(slot('tampered'), JSON.stringify({ ...entry, ct: ct.toString('base64url') }));
      assert.equal(await rp.sessionTokens('tampered'), undefined);
      assert.ok(!rows.has(slot('tampered')));

      // An entry copied into another session's slot.
      await signIn(rp, {}, { session: 'victim' });
      rows.set(slot('attacker'), rows.get(slot('victim'))!);
      assert.equal(await rp.sessionTokens('attacker'), undefined);
      assert.ok(!rows.has(slot('attacker')));
      assert.ok(await rp.sessionTokens('victim'), 'the original still opens');

      // Another application's namespace over the same store and keys.
      assert.equal(await other.sessionTokens('victim'), undefined);

      // A changed outer version.
      await signIn(rp, {}, { session: 'versioned' });
      const v = JSON.parse(rows.get(slot('versioned'))!) as { version: string };
      rows.set(slot('versioned'), JSON.stringify({ ...v, version: v.version.replace(/\.1$/, '.2') }));
      assert.equal(await rp.sessionTokens('versioned'), undefined);

      // A plaintext entry where a key is configured (an entry from before the key was set).
      rows.set(slot('legacy'), JSON.stringify({ subject: 's', issuer: 'i', idToken: 'x', claims: {}, accessToken: 'a', tokenType: 'Bearer', version: 1 }));
      assert.equal(await rp.sessionTokens('legacy'), undefined);
      assert.ok(!rows.has(slot('legacy')));
      await assert.rejects(rp.accessToken('legacy'), /sign in again/);
    });

    it('a key provider that fails reports the failure and keeps the entry', async () => {
      const rows = new Map<string, string>();
      const { provider, index } = keys('k1');
      let failures = 1;
      const flaky = {
        current: () => provider.current(),
        byId: async (kid: string) => {
          if (failures-- > 0) throw new Error('KMS unavailable: secret-detail-123');
          return provider.byId(kid);
        },
        indexKey: () => provider.indexKey(),
      };
      const rp = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: flaky });
      const { login } = await signIn(rp, {}, { session: 'kms-outage' });
      const err = await rp.accessToken('kms-outage').then(() => undefined, (e: Error) => e);
      assert.ok(err instanceof OidcError && err.code === 'cache_key_unavailable' && /cache key provider failed/.test(err.message), String(err));
      assert.ok(!err.message.includes('secret-detail-123'));
      assert.ok(rows.has(hashedSlot('kms-outage', index)), 'the entry survived the outage');
      assert.equal((await rp.accessToken('kms-outage')).accessToken, login.accessToken);
      // A rejecting indexKey and a key of the wrong size are reported the same way.
      const noIndex = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: { ...flaky, indexKey: async () => { throw new Error('down'); } } });
      await assert.rejects(noIndex.sessionTokens('kms-outage'), /cache key provider failed/);
      const short = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: { ...flaky, byId: () => randomBytes(16) } });
      await assert.rejects(short.sessionTokens('kms-outage'), /not 32 bytes/);
      assert.ok(rows.has(hashedSlot('kms-outage', index)));
    });

    it('a version never repeats after a delete: a stale compare-and-set cannot land on a new sign-in', async () => {
      const store = new MemoryTokenStore<StoredSession>();
      const cache = new SessionCache({ store, keyProvider: new RandomCacheKeyProvider(), namespace: 'ns', idleTimeout: 0, absoluteLifetime: 0 });
      const tokens = (access: string): CachedSession => ({ subject: 's', issuer: 'i', idToken: 'x', claims: {}, accessToken: access, tokenType: 'Bearer' });
      for (let round = 0; round < 50; round++) {
        await cache.write('aba', tokens('first'));
        const stale = (await cache.read('aba'))!;
        await cache.remove('aba');
        await cache.write('aba', tokens('second'));
        assert.equal(await cache.replace('aba', stale, tokens('revoked-comes-back')), false, `round ${round}`);
        assert.equal((await cache.read('aba'))?.tokens.accessToken, 'second');
      }
    });

    it('an envelope that is not canonical base64url is malformed, and deleted', async () => {
      const rows = new Map<string, string>();
      const { provider, index } = keys('k1');
      const rp = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider });
      const slot = (x: string) => hashedSlot(x, index);
      for (const [session, change] of [
        ['padded', (e: { ct: string; nonce: string }) => ({ ...e, ct: `${e.ct}=` })],
        ['stray-character', (e: { ct: string; nonce: string }) => ({ ...e, nonce: `${e.nonce.slice(0, 4)}.${e.nonce.slice(4)}` })],
        ['standard-alphabet', (e: { ct: string; nonce: string }) => ({ ...e, ct: `${e.ct}+` })],
      ] as const) {
        await signIn(rp, {}, { session });
        const entry = JSON.parse(rows.get(slot(session))!) as { ct: string; nonce: string };
        rows.set(slot(session), JSON.stringify(change(entry)));
        assert.equal(await rp.sessionTokens(session), undefined, session);
        assert.ok(!rows.has(slot(session)), `${session}: deleted`);
      }
    });

    it('refuses a key that is not 32 bytes', () => {
      assert.throws(() => new StaticCacheKeyProvider({ k: randomBytes(16) }, 'k', randomBytes(32)), /32 bytes/);
      assert.throws(() => new StaticCacheKeyProvider({ k: randomBytes(32) }, 'k', randomBytes(31)), /32 bytes/);
      assert.throws(() => new StaticCacheKeyProvider({ k: randomBytes(32) }, 'nope', randomBytes(32)), /not among/);
    });

    it('accepts a provider whose methods are asynchronous (a KMS)', async () => {
      const key = randomBytes(32);
      const index = randomBytes(32);
      const kms = {
        current: async () => ({ kid: 'kms-1', key }),
        byId: async (kid: string) => (kid === 'kms-1' ? key : undefined),
        indexKey: async () => index,
      };
      const rows = new Map<string, string>();
      const rp = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: kms });
      const { login } = await signIn(rp, {}, { session: 'kms' });
      assert.equal((await rp.sessionTokens('kms'))?.accessToken, login.accessToken);
      assert.ok(rows.has(hashedSlot('kms', index)));
    });
  });

  describe('lifetimes, checked at read', () => {
    it('an idle session is no session, and is deleted', async () => {
      const store = new MemoryTokenStore();
      const rp = await RelyingParty.create(config(stub), { tokenStore: store, idleTimeout: 80, absoluteLifetime: 0 });
      await signIn(rp, {}, { session: 'idle' });
      assert.ok(await rp.sessionTokens('idle'));
      await sleep(120);
      assert.equal(await rp.sessionTokens('idle'), undefined);
      assert.equal(store.size, 0);
    });

    it('a session past its absolute lifetime is no session, refreshed or not', async () => {
      stub.expiresIn = 10;
      const store = new MemoryTokenStore();
      const rp = await RelyingParty.create(config(stub), { tokenStore: store, idleTimeout: 0, absoluteLifetime: 150 });
      await signIn(rp, {}, { session: 'old' });
      await rp.accessToken('old');
      await sleep(60);
      await rp.accessToken('old');
      await sleep(120);
      await assert.rejects(rp.accessToken('old'), /sign in again/);
      assert.equal(store.size, 0);
    });

    it('0 turns each off', async () => {
      const rp = await RelyingParty.create(config(stub), { idleTimeout: 0, absoluteLifetime: 0 });
      await signIn(rp, {}, { session: 'forever' });
      await sleep(50);
      assert.ok(await rp.sessionTokens('forever'));
    });

    it('refuses a negative or non-numeric lifetime', async () => {
      await assert.rejects(RelyingParty.create(config(stub), { idleTimeout: -1 }), /idleTimeout/);
      await assert.rejects(RelyingParty.create(config(stub), { absoluteLifetime: Number.NaN }), /absoluteLifetime/);
    });
  });

  describe('refresh across processes', () => {
    for (const cas of [true, false]) {
      it(`two processes refreshing one session at once end with one set of tokens (${cas ? 'compareAndSet' : 'read-compare-write'})`, async () => {
        stub.singleUseRefresh = true;
        stub.tokenDelayMs = 15;
        const rows = new Map<string, string>();
        const { provider } = keys('k1');
        const storeOf = () => (cas ? new SharedMapStore(rows) : withoutCompareAndSet(new SharedMapStore(rows)));
        const one = await RelyingParty.create(config(stub), { tokenStore: storeOf(), cacheKeyProvider: provider, log: silent });
        const two = await RelyingParty.create(config(stub), { tokenStore: storeOf(), cacheKeyProvider: provider, log: silent });
        for (let round = 0; round < 8; round++) {
          const session = `race-${cas}-${round}`;
          const { login } = await signIn(one, { loginHint: session }, { session });
          await one.storeSession(session, cachedOf(login, { expiresAt: Date.now() + 1000 }));
          const results = await together(8, (i) => (i % 2 ? one : two).accessToken(session));
          const answered = results.map((r) => {
            assert.equal(r.status, 'fulfilled', `round ${round}: ${String((r as PromiseRejectedResult).reason)}`);
            return (r as PromiseFulfilledResult<{ accessToken: string }>).value.accessToken;
          });
          const stored = await two.sessionTokens(session);
          assert.ok(stored, `round ${round}: the session survived the race`);
          assert.ok(!answered.includes(login.accessToken), `round ${round}: nobody got the expiring token`);
          assert.ok(answered.includes(stored.accessToken), `round ${round}: the stored tokens are ones a caller was given`);
          // The stored refresh token is the provider's live one: the next refresh works.
          await one.storeSession(session, cachedOf(stored, { expiresAt: Date.now() + 1000 }));
          await one.accessToken(session);
        }
      });
    }

    it('one process\'s sign-out racing the other\'s refresh is never undone, over many rounds', async () => {
      stub.tokenDelayMs = 20;
      const rows = new Map<string, string>();
      const { provider } = keys('k1');
      const one = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider });
      const two = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider });
      for (let round = 0; round < 10; round++) {
        const session = `signout-${round}`;
        const { login } = await signIn(one, { loginHint: session }, { session });
        await one.storeSession(session, cachedOf(login, { expiresAt: Date.now() + 1000 }));
        const results = await together(2, (i) => (i === 0 ? one.accessToken(session) : sleep(round * 3).then(() => two.removeSession(session))));
        assert.equal(results[1]!.status, 'fulfilled');
        assert.equal(await one.sessionTokens(session), undefined, `round ${round}: the removed session came back`);
        assert.equal(await two.sessionTokens(session), undefined);
      }
    });

    it('a refresh the provider refuses, with nobody else rotating, removes the session', async () => {
      stub.singleUseRefresh = true;
      const rows = new Map<string, string>();
      const { provider } = keys('k1');
      const rp = await RelyingParty.create(config(stub), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: provider });
      const { login } = await signIn(rp, {}, { session: 'spent' });
      await rp.refresh(login.refreshToken!, { previous: login }); // spends it behind the cache's back
      await rp.storeSession('spent', cachedOf(login, { expiresAt: Date.now() + 1000 }));
      await assert.rejects(rp.accessToken('spent'), (err: unknown) => (err as { oauthError?: string }).oauthError === 'invalid_grant');
      assert.equal(await rp.sessionTokens('spent'), undefined);
      assert.equal(rows.size, 0);
    });
  });

  describe('redaction', () => {
    it('no token, key or session id in util.inspect, JSON, String() or an error', async () => {
      const lines: string[] = [];
      const rp = await RelyingParty.create(config(stub), { log: { warn: (l) => { lines.push(l); } } });
      const { login } = await signIn(rp, {}, { session: 'redact-me' });
      const token = await rp.accessToken('redact-me');
      const tokens = await rp.sessionTokens('redact-me');
      const random = new RandomCacheKeyProvider();
      const { provider, bytes, index } = keys('k1');
      const store = new MemoryTokenStore();
      const indexStore = new MemorySessionIndex();
      indexStore.add({ localId: 'redact-me', person: login.subject, idpSession: 'sid-x' });
      // Token objects: printed redacted. Configuration and key objects: serialised redacted as well.
      const shown = [
        ...[login, token, tokens].flatMap((value) => [inspect(value, { depth: 10, showHidden: false }), String(value)]),
        ...[random, provider, store, indexStore, rp, rp.config].flatMap((value) => [
          inspect(value, { depth: 10, showHidden: false }), JSON.stringify(value) ?? '', String(value),
        ]),
      ];
      const secrets = [
        ...secretsOf(login), SECRET, 'redact-me', bytes.k1!.toString('base64'), bytes.k1!.toString('hex'), index.toString('hex'),
        bytes.k1!.toString('base64url'),
      ];
      for (const text of [...shown, ...lines]) for (const secret of secrets) assert.ok(!text.includes(secret), `leaked in: ${text.slice(0, 120)}`);
      assert.match(inspect(login), /\[redacted\]/);
      assert.equal(login.subject.length > 0, true);
      // The members are all still there for the application.
      assert.equal(typeof login.accessToken, 'string');
      assert.deepEqual(Object.keys({ ...login }).includes('accessToken'), true);
      // JSON.stringify of a sign-in result is what it was: applications persist it, tokens and all.
      const persisted = JSON.parse(JSON.stringify(login)) as Record<string, unknown>;
      assert.equal(persisted.accessToken, login.accessToken);
      assert.equal(persisted.idToken, login.idToken);
      assert.equal(persisted.refreshToken, login.refreshToken);
      assert.equal(persisted.session, 'redact-me');
      assert.equal((JSON.parse(JSON.stringify(token)) as { accessToken: string }).accessToken, token.accessToken);
      assert.equal(JSON.stringify(tokens), JSON.stringify({ ...tokens }));
      // The configuration the application passed is its own object, untouched.
      const given = config(stub);
      const keysBefore = Reflect.ownKeys(given);
      const built = await RelyingParty.create(given);
      assert.deepEqual(Reflect.ownKeys(given), keysBefore, 'no member added to the caller\'s configuration');
      assert.equal(JSON.parse(JSON.stringify(given)).clientSecret, SECRET, 'its JSON is what it was');
      assert.ok(!JSON.stringify(built.config).includes(SECRET), 'the relying party\'s own copy is redacted');
      // An error about a missing session names no session id or token.
      const err = await rp.accessToken('no-such-session-id-9f2').catch((e: Error) => e);
      assert.ok(!String((err as Error).message).includes('no-such-session-id-9f2'));
    });
  });
});
