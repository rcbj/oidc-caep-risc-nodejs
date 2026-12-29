// The Shared Signals receiver against a stub transmitter. The stub signs with node:crypto; the
// receiver verifies with its own code. Events are matched to local sessions by subject and sid.

import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import {
  DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_TOKEN_REMOVING_EVENTS, EVENT, MemorySessionIndex, OidcError, POLICIES_CHANGED_EVENT, RelyingParty, SignalsReceiver, StaticCacheKeyProvider, subjectOf,
  type SignalEvent,
} from '../src/index.ts';
import { config as providerConfig, startProvider, type Stub as ProviderStub } from './stub-provider.ts';
import { SharedMapStore } from './shared-store.ts';
import { verifyCompactJws } from '../src/ssf/jws.ts';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };

function jws(payload: object, key = privateKey, header: object = { alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' }): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${sign('sha256', Buffer.from(`${h}.${p}`), key).toString('base64url')}`;
}

interface Stub {
  url: string;
  queue: Map<string, string>;
  acked: string[];
  errs: Record<string, unknown>;
  created: number;
  authorization: string;
  close(): Promise<void>;
}

async function startTransmitter(): Promise<Stub> {
  const queue = new Map<string, string>();
  const acked: string[] = [];
  const errs: Record<string, unknown> = {};
  const streams: Record<string, unknown>[] = [];
  let created = 0;
  let base = '';
  let authorization = '';
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (chunk) => { text += chunk; });
    req.on('end', () => {
      authorization = String(req.headers.authorization ?? '');
      if (authorization !== 'Bearer app-token' && req.url !== '/.well-known/ssf-configuration' && !req.url?.startsWith('/jwks')) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_token' }));
        return;
      }
      const out = (status: number, body?: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(body === undefined ? '' : JSON.stringify(body));
      };
      const url = new URL(req.url ?? '/', base);
      if (url.pathname === '/.well-known/ssf-configuration') {
        return out(200, {
          issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`,
          verification_endpoint: `${base}/ssf/verify`, delivery_methods_supported: ['urn:ietf:rfc:8936'],
        });
      }
      if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
      if (url.pathname === '/ssf/stream' && req.method === 'GET') return out(200, streams);
      if (url.pathname === '/ssf/stream' && req.method === 'POST') {
        const body = JSON.parse(text) as { delivery: { method: string }; events_requested: string[] };
        created += 1;
        const stream = {
          stream_id: `s${created}`, iss: base, aud: 'my-app',
          delivery: { method: body.delivery.method, endpoint_url: `${base}/ssf/poll/s${created}` },
          events_requested: body.events_requested, events_delivered: body.events_requested,
        };
        streams.push(stream);
        return out(201, stream);
      }
      if (url.pathname === '/ssf/stream' && req.method === 'PATCH') {
        // SSF 1.0 section 8.1.1.3: the receiver asks an existing stream for event types it lacks.
        const body = JSON.parse(text) as { stream_id: string; events_requested: string[] };
        const stream = streams.find((one) => one.stream_id === body.stream_id);
        if (!stream) return out(404, { error: 'not_found' });
        stream.events_requested = body.events_requested;
        stream.events_delivered = body.events_requested;
        return out(200, stream);
      }
      if (url.pathname === '/ssf/verify') return out(204);
      if (url.pathname.startsWith('/ssf/poll/')) {
        const body = JSON.parse(text || '{}') as { ack?: string[]; setErrs?: Record<string, unknown> };
        for (const jti of body.ack ?? []) {
          acked.push(jti);
          queue.delete(jti);
        }
        Object.assign(errs, body.setErrs ?? {});
        for (const jti of Object.keys(body.setErrs ?? {})) queue.delete(jti);
        return out(200, { sets: Object.fromEntries(queue), moreAvailable: false });
      }
      return out(404, { error: 'not_found' });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    url: base, queue, acked, errs,
    get created() { return created; },
    get authorization() { return authorization; },
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function deliver(stub: Stub, type: string, subId: object, extra: object = {}, opts: { key?: typeof privateKey; aud?: string; iss?: string } = {}): string {
  const jti = randomUUID();
  stub.queue.set(jti, jws({
    iss: opts.iss ?? stub.url, aud: opts.aud ?? 'my-app', jti, iat: Math.floor(Date.now() / 1000),
    sub_id: subId, events: { [type]: { event_timestamp: 1, ...extra } },
  }, opts.key));
  return jti;
}

const session = (localId: string, person: string, sid: string) => ({
  localId, person: `urn:uuid:${person}`, email: `${person}@example.com`, idpSession: sid,
});

describe('the Shared Signals receiver', { concurrency: 1 }, () => {
  let stub: Stub;
  before(async () => { stub = await startTransmitter(); });
  after(async () => { await stub.close(); });

  it('verifies a SET against the JWKS and refuses another key', async () => {
    assert.deepEqual((await verifyCompactJws(jws({ a: 1 }), [jwk])).payload, { a: 1 });
    await assert.rejects(async () => verifyCompactJws(jws({ a: 1 }, other.privateKey), [jwk]), /does not verify/);
    await assert.rejects(async () => verifyCompactJws(jws({ a: 1 }, privateKey, { alg: 'RS256', kid: 'nope' }), [jwk]), /kid nope/);
    await assert.rejects(async () => verifyCompactJws(jws({ a: 1 }, privateKey, { alg: 'none' }), [jwk]), /does not verify/);
  });

  it('reads the same subject forms the browser client does', () => {
    assert.equal(EVENT.sessionRevoked, 'https://schemas.openid.net/secevent/caep/event-type/session-revoked');
    assert.equal(EVENT.credentialCompromise, 'https://schemas.openid.net/secevent/risc/event-type/credential-compromise');
    assert.deepEqual(subjectOf({
      format: 'complex',
      user: { format: 'iss_sub', iss: 'https://i', sub: 'urn:uuid:a' },
      session: { format: 'opaque', id: 'S1' },
    }, 'https://i'), { person: 'urn:uuid:a', idpSession: 'S1' });
    assert.deepEqual(subjectOf({ format: 'iss_sub', iss: 'https://other', sub: 'urn:uuid:a' }, 'https://i'), {});
    assert.deepEqual(subjectOf({ format: 'email', email: 'A@x.com' }, 'https://i'), { email: 'A@x.com' });
  });

  it('polls with the application token, ends only the named session, and acknowledges', async () => {
    const ended: string[][] = [];
    const seen: SignalEvent[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      onEndSessions: (ids) => { ended.push(ids); },
      pollIntervalMs: 60_000,
      log: { info() {}, warn() {}, error() {} },
    });
    receiver.on('*', (event) => { seen.push(event); });
    await receiver.start();
    receiver.stop();
    assert.equal(stub.created, 1);
    assert.equal(stub.authorization, 'Bearer app-token');
    assert.equal(receiver.stream?.stream_id, 's1');

    await receiver.track(session('L-a1', 'alice', 'IDP-A1'));
    await receiver.track(session('L-a2', 'alice', 'IDP-A2'));
    await receiver.track(session('L-b1', 'bob', 'IDP-B1'));

    const revoked = deliver(stub, EVENT.sessionRevoked, {
      format: 'complex',
      user: { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:alice' },
      session: { format: 'opaque', id: 'IDP-A1' },
    });
    deliver(stub, EVENT.credentialChange, { format: 'iss_sub', iss: stub.url, sub: 'urn:uuid:bob' }, { credential_type: 'password' });
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-a1']]);
    assert.equal(seen.length, 2);
    assert.equal(seen[0]?.ended, true);
    assert.equal(seen[1]?.type, EVENT.credentialChange);
    assert.equal(seen[1]?.ended, false);

    await receiver.pollOnce();
    assert.deepEqual(stub.acked, [revoked, ...stub.acked.filter((id) => id !== revoked)]);
    const bad = deliver(stub, EVENT.accountDisabled, { format: 'email', email: 'alice@example.com' }, {}, { key: other.privateKey });
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.equal(stub.errs[bad] && (stub.errs[bad] as { err: string }).err, 'invalid_key');
    await receiver.verify('abc');
    receiver.stop();
  });
});

describe('subjects on the stream', () => {
  it('adds each person once, removes the last session, names the application, and reports one failure', async () => {
    const subjects: Array<Record<string, string>> = [];
    const removed: Array<Record<string, string>> = [];
    const notes: string[] = [];
    const streamStates: string[] = [];
    let failAdds = 0;
    let failPoll = false;
    let base = '';
    const server = http.createServer((req, res) => {
      let text = '';
      req.on('data', (chunk) => { text += chunk; });
      req.on('end', () => {
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        const url = new URL(req.url ?? '/', base);
        if (url.pathname === '/.well-known/ssf-configuration') {
          return out(200, {
            issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`,
            add_subject_endpoint: `${base}/ssf/add`, remove_subject_endpoint: `${base}/ssf/remove`,
            delivery_methods_supported: ['urn:ietf:rfc:8936'],
          });
        }
        if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
        if (url.pathname === '/ssf/stream' && req.method === 'GET') return out(200, []);
        if (url.pathname === '/ssf/stream' && req.method === 'POST') {
          const body = JSON.parse(text) as { events_requested: string[] };
          assert.ok(body.events_requested.includes(POLICIES_CHANGED_EVENT));
          return out(201, {
            stream_id: 'sub-1', iss: base, aud: 'my-app',
            delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/ssf/poll` },
            events_requested: body.events_requested, events_delivered: body.events_requested,
          });
        }
        if (url.pathname === '/ssf/add') {
          const body = JSON.parse(text) as { subject: Record<string, string> };
          subjects.push(body.subject);
          if (failAdds > 0) {
            failAdds -= 1;
            return out(500, { error: 'no' });
          }
          return out(200, { ok: true });
        }
        if (url.pathname === '/ssf/remove') {
          removed.push((JSON.parse(text) as { subject: Record<string, string> }).subject);
          return out(204);
        }
        if (url.pathname === '/ssf/poll') return out(failPoll ? 503 : 200, failPoll ? { error: 'down' } : { sets: {} });
        return out(404, { error: 'not_found' });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const receiver = new SignalsReceiver({
      transmitter: base,
      pollIntervalMs: 60_000,
      onEndSessions: () => {},
      onError: (line) => { notes.push(line); },
      log: { info() {}, warn() {}, error() {} },
      relyingParty: {
        removeSession() {},
        pep: {
          config: () => ({ mode: 'local', application: 'my-app', permitCacheMs: 0 }),
          onPolicyEvent() {},
          setEventStream(state: string) { streamStates.push(state); },
        },
      },
    });
    try {
      await receiver.start();
      assert.ok(streamStates.includes('requested'));
      assert.deepEqual(subjects.filter((item) => item.format === 'opaque'), [{ format: 'opaque', id: 'my-app' }]);
      await receiver.track(session('L1', 'alice', 'S1'));
      await receiver.track(session('L2', 'alice', 'S2'));
      const people = subjects.filter((item) => item.format === 'iss_sub');
      assert.equal(people.length, 1);
      assert.equal(people[0]?.sub, 'urn:uuid:alice');
      assert.equal(people[0]?.iss, base);
      await receiver.untrack('L1');
      assert.equal(removed.length, 0);
      await receiver.untrack('L2');
      assert.equal(removed.length, 1);
      assert.equal(removed.some((item) => item.format === 'opaque'), false);
      failAdds = 1;
      await receiver.track(session('L3', 'carol', 'S3'));
      assert.equal(notes.length, 1);
      assert.match(notes[0] ?? '', /Add Subject/);
      failPoll = true;
      await assert.rejects(() => receiver.pollOnce(), /503/);
      assert.equal(streamStates.filter((state) => state === 'down').length, 1);
      receiver.stop();
      assert.equal(streamStates.at(-1), 'down');
    } finally {
      receiver.stop();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('patches a reused stream and still starts when the transmitter refuses', async () => {
    const notes: string[] = [];
    let patched = false;
    let base = '';
    const server = http.createServer((req, res) => {
      let text = '';
      req.on('data', (chunk) => { text += chunk; });
      req.on('end', () => {
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        const url = new URL(req.url ?? '/', base);
        if (url.pathname === '/.well-known/ssf-configuration') {
          return out(200, {
            issuer: base, jwks_uri: `${base}/jwks`, configuration_endpoint: `${base}/ssf/stream`,
            delivery_methods_supported: ['urn:ietf:rfc:8936'],
          });
        }
        if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
        if (url.pathname === '/ssf/stream' && req.method === 'GET') {
          return out(200, [{
            stream_id: 'old', aud: 'my-app',
            delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/ssf/poll` },
            events_requested: ['https://schemas.openid.net/secevent/caep/event-type/session-revoked'],
            events_delivered: ['https://schemas.openid.net/secevent/caep/event-type/session-revoked'],
          }]);
        }
        if (url.pathname === '/ssf/stream' && req.method === 'PATCH') {
          patched = true;
          const body = JSON.parse(text) as { events_requested: string[] };
          assert.ok(body.events_requested.includes(POLICIES_CHANGED_EVENT));
          return out(400, { error: 'no' });
        }
        if (url.pathname === '/ssf/poll') return out(200, { sets: {} });
        return out(404, {});
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const states: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: base,
      pollIntervalMs: 60_000,
      onEndSessions: () => {},
      onError: (line) => { notes.push(line); },
      log: { info() {}, warn() {}, error() {} },
      relyingParty: {
        removeSession() {},
        pep: {
          config: () => ({ mode: 'central', permitCacheMs: 1000, application: 'my-app' }),
          onPolicyEvent() {},
          setEventStream(state: string) { states.push(state); },
        },
      },
    });
    try {
      await receiver.start();
      assert.equal(patched, true);
      assert.equal(notes.length, 1);
      assert.equal(receiver.stream?.stream_id, 'old');
      assert.ok(states.includes('excluded'));
    } finally {
      receiver.stop();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

void OidcError;

describe('Shared Signals events remove cached tokens through the store', { concurrency: 1 }, () => {
  let stub: Stub;
  let provider: ProviderStub;
  before(async () => {
    stub = await startTransmitter();
    provider = await startProvider();
  });
  after(async () => {
    await stub.close();
    await provider.close();
  });

  const people = [
    session('L-a1', 'alice', 'IDP-A1'), session('L-a2', 'alice', 'IDP-A2'),
    session('L-b1', 'bob', 'IDP-B1'), session('L-c1', 'carol', 'IDP-C1'),
  ];
  const userOf = (person: string) => ({ format: 'iss_sub', iss: stub.url, sub: `urn:uuid:${person}` });
  const optInIdentifierChanged = {
    eventsRequested: [...DEFAULT_EVENTS_REQUESTED, EVENT.identifierChanged],
    removeTokensOn: [...DEFAULT_TOKEN_REMOVING_EVENTS, EVENT.identifierChanged],
  };
  const cases: Array<{
    name: string; type: string; subId: () => object; removed: string[]; ended: boolean;
    options?: { eventsRequested: string[]; removeTokensOn: string[] }; requests?: boolean;
  }> = [
    { name: 'CAEP session-revoked naming a provider session', type: EVENT.sessionRevoked,
      subId: () => ({ format: 'complex', user: userOf('alice'), session: { format: 'opaque', id: 'IDP-A1' } }), removed: ['L-a1'], ended: true },
    { name: 'CAEP session-revoked naming only the person', type: EVENT.sessionRevoked, subId: () => userOf('alice'), removed: ['L-a1', 'L-a2'], ended: true },
    { name: 'CAEP credential-change', type: EVENT.credentialChange, subId: () => userOf('bob'), removed: ['L-b1'], ended: false },
    { name: 'CAEP token-claims-change', type: EVENT.tokenClaimsChange, subId: () => userOf('alice'), removed: ['L-a1', 'L-a2'], ended: false },
    { name: 'RISC sessions-revoked', type: EVENT.sessionsRevoked, subId: () => userOf('bob'), removed: ['L-b1'], ended: true },
    { name: 'RISC account-disabled, by email', type: EVENT.accountDisabled, subId: () => ({ format: 'email', email: 'Carol@example.com' }), removed: ['L-c1'], ended: true },
    { name: 'RISC account-purged', type: EVENT.accountPurged, subId: () => userOf('alice'), removed: ['L-a1', 'L-a2'], ended: true },
    { name: 'RISC credential-compromise', type: EVENT.credentialCompromise, subId: () => userOf('carol'), removed: ['L-c1'], ended: true },
    // The stub keeps one stream for the whole suite, so the default case must stay BEFORE the opt-in
    // one: once a receiver has asked for identifier-changed, the stream carries it.
    { name: 'RISC identifier-changed by default (not requested; even when delivered)', type: EVENT.identifierChanged,
      subId: () => ({ format: 'email', email: 'bob@example.com' }), removed: [], ended: false, requests: false },
    { name: 'RISC identifier-changed, opted in (requested, and in removeTokensOn)', type: EVENT.identifierChanged,
      subId: () => ({ format: 'email', email: 'bob@example.com' }), removed: ['L-b1'], ended: false, options: optInIdentifierChanged, requests: true },
    { name: 'CAEP assurance-level-change (removes nothing)', type: EVENT.assuranceLevelChange, subId: () => userOf('alice'), removed: [], ended: false },
  ];

  for (const one of cases) {
    it(`${one.name} removes exactly ${one.removed.join(', ') || 'nothing'}, as both processes see it`, async () => {
      const rows = new Map<string, string>();
      const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
      const here = await RelyingParty.create(providerConfig(provider), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: keys });
      const there = await RelyingParty.create(providerConfig(provider), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: keys });
      const ended: string[][] = [];
      const receiver = new SignalsReceiver({
        transmitter: stub.url,
        headers: () => ({ authorization: 'Bearer app-token' }),
        relyingParty: here,
        addSubjects: false,
        onEndSessions: (ids) => { ended.push(ids); },
        pollIntervalMs: 60_000,
        log: { info() {}, warn() {}, error() {} },
        ...(one.options ?? {}),
      });
      await receiver.start();
      receiver.stop();
      if (one.requests !== undefined) {
        assert.equal((receiver.stream?.events_requested ?? []).includes(EVENT.identifierChanged), one.requests, 'identifier-changed requested');
      }
      for (const person of people) {
        await there.storeSession(person.localId, {
          subject: person.person, issuer: provider.url, idToken: `id-${person.localId}`, claims: { sub: person.person, sid: person.idpSession },
          accessToken: `at-${person.localId}`, tokenType: 'Bearer', refreshToken: `rt-${person.localId}`, expiresAt: Date.now() + 3_600_000,
        });
        await receiver.track(person);
      }
      deliver(stub, one.type, one.subId());
      await receiver.pollOnce();
      await receiver.pollOnce();
      for (const person of people) {
        const gone = one.removed.includes(person.localId);
        assert.equal(await there.sessionTokens(person.localId) === undefined, gone, `${person.localId} in the other process`);
        assert.equal(await here.sessionTokens(person.localId) === undefined, gone, `${person.localId} in the receiving process`);
      }
      assert.deepEqual(ended, one.ended ? [one.removed] : []);
    });
  }

  it('the default requested and token-removing events are pinned; identifier-changed is in neither', () => {
    // The requested list is the one the release before the token cache asked for, exactly.
    assert.deepEqual([...DEFAULT_EVENTS_REQUESTED], [
      EVENT.sessionRevoked, EVENT.credentialChange, EVENT.assuranceLevelChange, EVENT.tokenClaimsChange,
      EVENT.accountDisabled, EVENT.accountEnabled, EVENT.accountPurged, EVENT.credentialCompromise,
      EVENT.sessionsRevoked, EVENT.accountCredentialChangeRequired,
    ]);
    assert.deepEqual([...DEFAULT_ENDING_EVENTS], [
      EVENT.sessionRevoked, EVENT.accountDisabled, EVENT.accountPurged, EVENT.credentialCompromise, EVENT.sessionsRevoked,
    ]);
    assert.deepEqual([...DEFAULT_TOKEN_REMOVING_EVENTS], [...DEFAULT_ENDING_EVENTS, EVENT.credentialChange, EVENT.tokenClaimsChange]);
    assert.ok(!DEFAULT_EVENTS_REQUESTED.includes(EVENT.identifierChanged));
    assert.ok(!DEFAULT_TOKEN_REMOVING_EVENTS.includes(EVENT.identifierChanged));
  });

  it('an ending event whose onEndSessions throws still removes the tokens', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      addSubjects: false,
      onEndSessions: () => { throw new Error('the application failed'); },
      pollIntervalMs: 60_000,
      log: { info() {}, warn() {}, error() {} },
    });
    await receiver.start();
    receiver.stop();
    const person = session('L-x1', 'xavier', 'IDP-X1');
    await rp.storeSession(person.localId, {
      subject: person.person, issuer: provider.url, idToken: 'i', claims: { sub: person.person },
      accessToken: 'a', tokenType: 'Bearer', expiresAt: Date.now() + 3_600_000,
    });
    await receiver.track(person);
    deliver(stub, EVENT.accountDisabled, userOf('xavier'));
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.equal(await rp.sessionTokens(person.localId), undefined);
  });

  it('without a receiver, nothing about the cache changes', async () => {
    const rp = await RelyingParty.create(providerConfig(provider, { signals: false }));
    await rp.storeSession('kept', {
      subject: 's', issuer: provider.url, idToken: 'i', claims: { sub: 's' }, accessToken: 'a', tokenType: 'Bearer', expiresAt: Date.now() + 3_600_000,
    });
    assert.equal((await rp.accessToken('kept')).accessToken, 'a');
  });

  it('the default memory index keeps nothing in the clear', () => {
    const index = new MemorySessionIndex();
    index.add({ localId: 'L-secret', person: 'urn:uuid:secret-person', email: 'Secret@Example.com', idpSession: 'IDP-SECRET' });
    assert.deepEqual(index.byPerson('urn:uuid:secret-person'), ['L-secret']);
    assert.deepEqual(index.byEmail('secret@example.com'), ['L-secret']);
    assert.deepEqual(index.byIdpSession('IDP-SECRET'), ['L-secret']);
    assert.equal(index.get('L-secret')?.email, 'secret@example.com');
    const shown = inspect(index, { showHidden: true, depth: 10 }) + JSON.stringify(index) + String(index);
    for (const secret of ['L-secret', 'secret-person', 'ecret@', 'IDP-SECRET']) assert.ok(!shown.includes(secret));
    index.remove('L-secret');
    assert.deepEqual(index.byPerson('urn:uuid:secret-person'), []);
  });
});
