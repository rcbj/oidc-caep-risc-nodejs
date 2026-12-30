// Concurrency: the relying party, its stores and the Shared Signals receiver used by many requests
// at once. Node runs one thread, so a race here is two async tasks interleaving at an await; each
// test releases its tasks together (Promise.all on tasks that start in the same turn) and repeats
// enough rounds to hit the interleaving. Each test runs in well under a few seconds.

import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  MemorySessionIndex, MemoryTokenStore, RelyingParty, SignalsReceiver,
  type CachedSession, type TrackedSession,
} from '../src/index.ts';
import { config, signIn, startProvider, type Stub } from './stub-provider.ts';
import { revoke, startTransmitter, type Transmitter } from './stub-transmitter.ts';

const quiet = { info() {}, warn() {}, error() {} };
const N = 16;

/** Runs `count` tasks that all start in the same turn, and waits for every one of them. */
function together<T>(count: number, task: (i: number) => Promise<T>): Promise<PromiseSettledResult<T>[]> {
  return Promise.allSettled(Array.from({ length: count }, (_, i) => task(i)));
}

const expiring = (subject: string, refreshToken: string): CachedSession => ({
  subject, issuer: 'x', idToken: 'x', claims: { sub: subject }, accessToken: `old-${refreshToken}`,
  tokenType: 'Bearer', refreshToken, expiresAt: Date.now() + 1000,
});

/** Rewrites a session's cached access token to expire within the refresh margin, so the next accessToken() refreshes. */
async function expireSoon(rp: RelyingParty, session: string): Promise<void> {
  const login = (await rp.sessionTokens(session))!;
  await rp.storeSession(session, {
    subject: login.subject, issuer: login.issuer, idToken: login.idToken, claims: login.claims,
    accessToken: login.accessToken, tokenType: login.tokenType, expiresAt: Date.now() + 1000,
    ...(login.refreshToken ? { refreshToken: login.refreshToken } : {}),
  });
}

describe('concurrency: the relying party', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startProvider(); });
  after(async () => { await stub.close(); });

  it(`signs ${N} people in at once, each to their own session, and one sign-out leaves the others`, async () => {
    stub.reset();
    const rp = await RelyingParty.create(config(stub));
    const people = Array.from({ length: N }, (_, i) => `person-${i}`);
    const results = await together(N, (i) => signIn(rp, { loginHint: people[i]! }, { session: `local-${i}` }));
    for (const [i, result] of results.entries()) {
      assert.equal(result.status, 'fulfilled', String((result as PromiseRejectedResult).reason));
      const { login } = (result as PromiseFulfilledResult<Awaited<ReturnType<typeof signIn>>>).value;
      assert.equal(login.subject, people[i]);
      assert.equal(login.session, `local-${i}`);
    }
    const tokens = await Promise.all(people.map((_, i) => rp.sessionTokens(`local-${i}`)));
    assert.deepEqual(tokens.map((t) => t?.subject), people);
    assert.equal(new Set(tokens.map((t) => t?.accessToken)).size, N, 'every session has its own access token');
    await rp.removeSession('local-0');
    assert.equal(await rp.sessionTokens('local-0'), undefined);
    for (let i = 1; i < N; i++) assert.equal((await rp.sessionTokens(`local-${i}`))?.subject, people[i]);
  });

  it('exchanges one authorization code once when the callback arrives several times at once, over many rounds', async () => {
    stub.reset();
    const rp = await RelyingParty.create(config(stub));
    for (let round = 0; round < 20; round++) {
      const request = await rp.authorize();
      const location = (await fetch(request.url, { redirect: 'manual' })).headers.get('location')!;
      const query = new URL(location).searchParams;
      const results = await together(8, (i) => rp.complete(query, request, { session: `r${round}-${i}` }));
      assert.equal(results.filter((r) => r.status === 'fulfilled').length, 1, `round ${round}`);
    }
    assert.equal(stub.grants.filter((g) => g === 'authorization_code').length, 20, 'one token request per code');
  });

  it('fetches the JWKS once when many first sign-ins validate at once', async () => {
    stub.reset();
    stub.tokenDelayMs = 20;
    const rp = await RelyingParty.create(config(stub));
    const results = await together(N, (i) => signIn(rp, { loginHint: `jwks-${i}` }));
    assert.ok(results.every((r) => r.status === 'fulfilled'));
    assert.equal(stub.jwksFetches, 1);
  });

  it('asks for one client-credentials token when many SSF calls need one at once', async () => {
    stub.reset();
    stub.tokenDelayMs = 30;
    const rp = await RelyingParty.create(config(stub));
    const tokens = await Promise.all(Array.from({ length: N }, () => rp.clientCredentials('ssf.manage')));
    assert.equal(new Set(tokens.map((t) => t.accessToken)).size, 1);
    assert.equal(stub.grants.filter((g) => g === 'client_credentials').length, 1);
  });

  it('refreshes an expiring session once for many concurrent accessToken() calls', async () => {
    stub.reset();
    stub.tokenDelayMs = 50;
    const store = new MemoryTokenStore();
    const rp = await RelyingParty.create(config(stub), { tokenStore: store });
    const { login } = await signIn(rp, { loginHint: 'refresh-1' }, { session: 's1' });
    await expireSoon(rp, 's1');
    const before = stub.grants.length;
    const tokens = await Promise.all(Array.from({ length: 50 }, () => rp.accessToken('s1')));
    assert.deepEqual(stub.grants.slice(before), ['refresh_token']);
    assert.equal(new Set(tokens.map((t) => t.accessToken)).size, 1);
    assert.notEqual(tokens[0]!.accessToken, login.accessToken);
  });

  it('does not bring back a session removed while its refresh was in flight', async () => {
    stub.reset();
    stub.tokenDelayMs = 80;
    const store = new MemoryTokenStore();
    const rp = await RelyingParty.create(config(stub), { tokenStore: store });
    for (let round = 0; round < 5; round++) {
      const session = `gone-${round}`;
      await signIn(rp, { loginHint: `gone-${round}` }, { session });
      await expireSoon(rp, session);
      const renewing = rp.accessToken(session);
      await new Promise((resolve) => setTimeout(resolve, 20));
      await rp.removeSession(session);
      await assert.rejects(renewing, /removed/);
      assert.equal(await rp.sessionTokens(session), undefined, `round ${round}: the removed session came back`);
      // A later call does not find it either.
      await assert.rejects(rp.accessToken(session), /sign in again/);
    }
  });

  it('keeps a newer sign-in stored under the same session when an older refresh lands', async () => {
    stub.reset();
    stub.tokenDelayMs = 80;
    const store = new MemoryTokenStore();
    const rp = await RelyingParty.create(config(stub), { tokenStore: store });
    await signIn(rp, { loginHint: 'first' }, { session: 'same' });
    await expireSoon(rp, 'same');
    const renewing = rp.accessToken('same');
    await new Promise((resolve) => setTimeout(resolve, 20));
    const fresh = expiring('second', 'newer');
    fresh.expiresAt = Date.now() + 3_600_000;
    await rp.storeSession('same', fresh);
    const answered = await renewing;
    assert.equal(answered.accessToken, fresh.accessToken);
    assert.equal((await rp.sessionTokens('same'))?.subject, 'second');
  });
});

describe('concurrency: the memory stores', () => {
  it('MemoryTokenStore keeps every entry under interleaved set, get, delete', async () => {
    const store = new MemoryTokenStore();
    await together(200, async (i) => {
      await null;
      store.set(`k${i}`, expiring(`p${i}`, `r${i}`));
      await null;
      assert.equal((store.get(`k${i}`) as CachedSession | undefined)?.subject, `p${i}`);
      if (i % 2) store.delete(`k${i}`);
    });
    assert.equal(store.size, 100);
    for (let i = 0; i < 200; i += 2) assert.equal((store.get(`k${i}`) as CachedSession | undefined)?.subject, `p${i}`);
  });

  it('MemorySessionIndex finds and lists correctly under interleaved add, remove, find and list', async () => {
    const index = new MemorySessionIndex();
    const results = await together(300, async (i) => {
      await null;
      index.add({ localId: `L${i}`, person: `p${i % 10}`, email: `P${i % 10}@x.test`, emailVerified: true, idpSession: `S${i}` });
      await null;
      const listed = index.list();
      assert.ok(listed.every((s) => s && typeof s.localId === 'string'));
      assert.ok(index.byPerson(`p${i % 10}`).includes(`L${i}`));
      assert.deepEqual(index.byIdpSession(`S${i}`), [`L${i}`]);
      if (i % 3 === 0) index.remove(`L${i}`);
    });
    assert.ok(results.every((r) => r.status === 'fulfilled'));
    assert.equal(index.list().length, 200);
    assert.equal(index.byEmail('p1@x.test').length, 30 - 10);
  });
});

const person = (localId: string, who: string, sid: string): TrackedSession => ({
  localId, person: who, email: `${who}@example.com`, idpSession: sid,
});

describe('concurrency: the Shared Signals receiver', { concurrency: 1 }, () => {
  let t: Transmitter;
  before(async () => { t = await startTransmitter(); });
  after(async () => { await t.close(); });

  const receiver = (ended: string[][] = [], interval = 60_000) => new SignalsReceiver({
    transmitter: t.url,
    onEndSessions: (ids) => { ended.push(ids); },
    pollIntervalMs: interval,
    log: quiet,
  });

  it('keeps a person on the stream exactly while they have a session, under concurrent track and untrack', async () => {
    t.subjects.clear();
    t.subjectDelay = () => Math.floor(Math.random() * 15);
    const r2 = receiver();
    await r2.start();
    for (let round = 0; round < 30; round++) {
      const who = `racer-${round}`;
      // Sign-in and sign-out of the same session issued together, then a second session in and out.
      const calls = [
        r2.track(person(`${who}-a`, who, 'A')),
        r2.untrack(`${who}-a`),
        r2.track(person(`${who}-b`, who, 'B')),
      ];
      if (round % 2) calls.push(r2.untrack(`${who}-b`));
      await Promise.all(calls);
      await new Promise((resolve) => setTimeout(resolve, 30));
      assert.equal(t.subjects.has(who), round % 2 === 0, `round ${round}: the stream's subjects do not match the live sessions`);
    }
    r2.stop();
  });

  it(`ends only A's sessions when a session-revoked event names A, with ${N} people signed in`, async () => {
    t.subjectDelay = () => 0;
    const ended: string[][] = [];
    const r = receiver(ended);
    await r.start();
    await Promise.all(Array.from({ length: N }, (_, i) => r.track(person(`L${i}`, `who-${i}`, `S${i}`))));
    await r.track(person('L0b', 'who-0', 'S0b'));
    // By the person: both of A's sessions. By a provider session: that one only.
    revoke(t, { format: 'iss_sub', iss: t.url, sub: 'who-0' });
    revoke(t, { format: 'complex', user: { format: 'iss_sub', iss: t.url, sub: 'who-1' }, session: { format: 'opaque', id: 'S1' } });
    await r.pollOnce();
    await r.pollOnce();
    assert.deepEqual(ended.map((ids) => [...ids].sort()), [['L0', 'L0b'], ['L1']]);
    for (let i = 2; i < N; i++) assert.ok(t.subjects.has(`who-${i}`));
    assert.ok(!t.subjects.has('who-0'));
    assert.ok(!t.subjects.has('who-1'));
    r.stop();
  });

  it('creates one stream and one poll loop when start() is called several times at once', async () => {
    const created = t.streamsCreated;
    // A receiver that finds no stream of its own creates one: start a fresh transmitter view by
    // counting creations only, since the stub lists every stream it made.
    const fresh = await startTransmitter();
    try {
      const r = new SignalsReceiver({ transmitter: fresh.url, onEndSessions: () => {}, pollIntervalMs: 60_000, log: quiet });
      await Promise.all([r.start(), r.start(), r.start()]);
      assert.equal(fresh.streamsCreated, 1);
      await new Promise((resolve) => setTimeout(resolve, 50));
      assert.equal(fresh.polls, 1, 'one poll loop');
      r.stop();
    } finally {
      await fresh.close();
    }
    assert.equal(t.streamsCreated, created);
  });

  it('keeps one poll loop after stop() and start() while a poll is in flight', async () => {
    const fresh = await startTransmitter();
    const interval = 54_321;
    const real = globalThis.setTimeout;
    try {
      const r = new SignalsReceiver({ transmitter: fresh.url, onEndSessions: () => {}, pollIntervalMs: interval, log: quiet });
      fresh.holdPoll = true;
      await r.start();
      while (!fresh.release) await new Promise((resolve) => setTimeout(resolve, 5));
      r.stop();
      await r.start();
      // Each loop arms one timer of the poll interval after its poll; count them.
      let armed = 0;
      globalThis.setTimeout = ((fn: () => void, ms?: number) => {
        if (ms === interval) armed += 1;
        return real(fn, ms);
      }) as typeof setTimeout;
      fresh.release();
      await new Promise((resolve) => real(resolve, 100));
      globalThis.setTimeout = real;
      assert.equal(armed, 1, 'more than one poll loop is running');
      r.stop();
    } finally {
      globalThis.setTimeout = real;
      await fresh.close();
    }
  });

  it('stops polling when stop() is called while a poll is in flight', async () => {
    const fresh = await startTransmitter();
    try {
      const r = new SignalsReceiver({ transmitter: fresh.url, onEndSessions: () => {}, pollIntervalMs: 20, log: quiet });
      fresh.holdPoll = true;
      await r.start();
      while (!fresh.release) await new Promise((resolve) => setTimeout(resolve, 5));
      r.stop();
      fresh.release();
      const at = fresh.polls;
      await new Promise((resolve) => setTimeout(resolve, 150));
      assert.equal(fresh.polls, at);
    } finally {
      await fresh.close();
    }
  });
});
