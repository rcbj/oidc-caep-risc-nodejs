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
  DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_TOKEN_REMOVING_EVENTS, EVENT, MemorySessionIndex, OidcError, POLICIES_CHANGED_EVENT, RelyingParty, SignalsReceiver, StaticCacheKeyProvider, subjectOf, trackedFromLogin,
  type OidcLogin, type SignalEvent,
} from '../src/index.ts';
import { config as providerConfig, startProvider, type Stub as ProviderStub } from './stub-provider.ts';
import { SharedMapStore } from './shared-store.ts';
import { hashedSlot } from '../src/index.ts';
import type { CacheKeyProvider, SessionIndex, StoredSession } from '../src/index.ts';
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

  it('names a session\'s email in Add Subject only when the email is verified', async () => {
    const subjects: Array<Record<string, string>> = [];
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
          return out(201, {
            stream_id: 'email-1', iss: base, aud: 'my-app',
            delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${base}/ssf/poll` },
            events_requested: body.events_requested, events_delivered: body.events_requested,
          });
        }
        if (url.pathname === '/ssf/add') {
          subjects.push((JSON.parse(text) as { subject: Record<string, string> }).subject);
          return out(200, { ok: true });
        }
        if (url.pathname === '/ssf/remove') return out(204);
        if (url.pathname === '/ssf/poll') return out(200, { sets: {} });
        return out(404, { error: 'not_found' });
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const receiver = new SignalsReceiver({
      transmitter: base,
      pollIntervalMs: 60_000,
      onEndSessions: () => {},
      log: { info() {}, warn() {}, error() {} },
      relyingParty: { removeSession() {} },
    });
    const emails = () => subjects.filter((item) => item.format === 'email').map((item) => item.email);
    try {
      await receiver.start();
      // Sessions known only by an email: the email is the only subject there could be.
      await receiver.track({ localId: 'E1', email: 'Missing@Example.test' });
      await receiver.track({ localId: 'E2', email: 'False@Example.test', emailVerified: false });
      assert.deepEqual(emails(), [], 'no Add Subject names an unverified email');
      await receiver.track({ localId: 'E3', email: 'Verified@Example.test', emailVerified: true });
      assert.deepEqual(emails(), ['verified@example.test'], 'a verified one is named');
      // A sign-in with email_verified missing or false is named by its sub, never its email.
      for (const [id, claims] of [['E4', {}], ['E5', { email_verified: false }]] as const) {
        const login = {
          subject: `urn:uuid:${id}`, issuer: base, email: `${id}@example.test`,
          claims: { sub: `urn:uuid:${id}`, email: `${id}@example.test`, ...claims },
          accessToken: 'at', idToken: 'id', tokenType: 'Bearer',
        } as OidcLogin;
        await receiver.track(trackedFromLogin(id, login));
      }
      assert.deepEqual(emails(), ['verified@example.test']);
      assert.deepEqual(subjects.filter((item) => item.format === 'iss_sub').map((item) => item.sub), ['urn:uuid:E4', 'urn:uuid:E5']);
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
  ].map((one) => ({ ...one, emailVerified: true }));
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

  /** A receiver over the stub transmitter for these tests. */
  const receiverFor = (rp: RelyingParty | undefined, onEndSessions: (ids: string[]) => void = () => {}) => new SignalsReceiver({
    transmitter: stub.url,
    headers: () => ({ authorization: 'Bearer app-token' }),
    ...(rp ? { relyingParty: rp } : {}),
    addSubjects: false,
    onEndSessions,
    pollIntervalMs: 60_000,
    log: { info() {}, warn() {}, error() {} },
  });
  const cachedFor = (person: { person: string; idpSession: string }, tag: string) => ({
    subject: person.person, issuer: provider.url, idToken: `id-${tag}`, claims: { sub: person.person, sid: person.idpSession },
    accessToken: `at-${tag}`, tokenType: 'Bearer', expiresAt: Date.now() + 3_600_000,
  });

  const onlySession = (sid: string) => ({ format: 'complex', session: { format: 'opaque', id: sid } });

  it('an account event naming only a provider session ends every session of the person who owns it', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push([...ids].sort()); });
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce(); // the poll start() began
    const s = session('L-y1', 'yara', 'IDP-Y1');
    const t = session('L-y2', 'yara', 'IDP-Y2');
    const other = session('L-z1', 'zane', 'IDP-Z1');
    for (const one of [s, t, other]) {
      await rp.storeSession(one.localId, cachedFor(one, one.localId));
      await receiver.track(one);
    }
    deliver(stub, EVENT.accountDisabled, onlySession('IDP-Y1'));
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-y1', 'L-y2']], 'both of the owner\'s sessions');
    assert.equal(await rp.sessionTokens('L-y1'), undefined);
    assert.equal(await rp.sessionTokens('L-y2'), undefined);
    assert.ok(await rp.sessionTokens('L-z1'), 'nobody else\'s');
  });

  it('an account event naming only a provider session with no known owner ends only that session', async () => {
    const ended: string[][] = [];
    const receiver = receiverFor(undefined, (ids) => { ended.push([...ids].sort()); });
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce();
    await receiver.track({ localId: 'L-a1', idpSession: 'IDP-A9' });
    await receiver.track({ localId: 'L-a2', idpSession: 'IDP-A8' });
    deliver(stub, EVENT.accountDisabled, onlySession('IDP-A9'));
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-a1']]);
  });

  it('session-revoked naming a provider session ends only that session', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push([...ids].sort()); });
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce();
    const s = session('L-b1', 'bea', 'IDP-B1');
    const t = session('L-b2', 'bea', 'IDP-B2');
    for (const one of [s, t]) {
      await rp.storeSession(one.localId, cachedFor(one, one.localId));
      await receiver.track(one);
    }
    deliver(stub, EVENT.sessionRevoked, onlySession('IDP-B1'));
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-b1']]);
    assert.ok(await rp.sessionTokens('L-b2'), 'the other session keeps its tokens');
  });

  it('an account event with a complex subject ends every session of the user, not only the named one', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push(ids); });
    await receiver.start();
    receiver.stop();
    const one = session('L-d1', 'dora', 'IDP-D1');
    const two = session('L-d2', 'dora', 'IDP-D2');
    for (const s of [one, two]) {
      await rp.storeSession(s.localId, cachedFor(s, s.localId));
      await receiver.track(s);
    }
    deliver(stub, EVENT.accountDisabled, { format: 'complex', user: userOf('dora'), session: { format: 'opaque', id: 'IDP-D1' } });
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-d1', 'L-d2']]);
    assert.equal(await rp.sessionTokens('L-d1'), undefined);
    assert.equal(await rp.sessionTokens('L-d2'), undefined);
  });

  it('a removal that cannot be done now (key unknown here) is not acknowledged, and the process that can do it acks', async () => {
    const rows = new Map<string, string>();
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const index = randomBytes(32);
    const a = await RelyingParty.create(providerConfig(provider), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', index) });
    const b = await RelyingParty.create(providerConfig(provider), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', index) });
    const person = session('L-e1', 'erin', 'IDP-E1');
    await a.storeSession(person.localId, cachedFor(person, 'e1')); // under k2
    const receiverA = receiverFor(a);
    const receiverB = receiverFor(b);
    for (const r of [receiverA, receiverB]) {
      await r.start();
      r.stop();
      await r.track(person);
    }
    const jti = deliver(stub, EVENT.accountDisabled, userOf('erin'));
    await receiverB.pollOnce();
    await receiverB.pollOnce();
    assert.ok(!stub.acked.includes(jti), 'B could not remove the tokens and did not acknowledge');
    assert.ok(!(jti in stub.errs), 'nor refused the SET (it would be dropped)');
    assert.ok(stub.queue.has(jti), 'the SET is still waiting');
    assert.ok(await a.sessionTokens(person.localId), 'the tokens are still there');
    await receiverA.pollOnce();
    await receiverA.pollOnce();
    assert.ok(stub.acked.includes(jti), 'A removed them and acknowledged');
    assert.equal(await a.sessionTokens(person.localId), undefined);
  });

  it('a store error during removal leaves the SET, the tokens and the index row, and the redelivery removes them', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    let failures = 1;
    class Flaky extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null && failures-- > 0) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Flaky(rows), cacheKeyProvider: keys });
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push(ids); });
    await receiver.start();
    receiver.stop();
    const person = session('L-f1', 'fred', 'IDP-F1');
    await rp.storeSession(person.localId, cachedFor(person, 'f1'));
    await receiver.track(person);
    const jti = deliver(stub, EVENT.credentialCompromise, userOf('fred'));
    await receiver.pollOnce();
    assert.ok(await rp.sessionTokens(person.localId), 'not removed yet');
    assert.deepEqual(ended, [], 'the application was not told yet');
    await receiver.pollOnce(); // redelivered: the index row is still there, so the session is found
    await receiver.pollOnce();
    assert.equal(await rp.sessionTokens(person.localId), undefined);
    assert.deepEqual(ended, [['L-f1']]);
    assert.ok(stub.acked.includes(jti));
  });

  it('a SET redelivered after it was applied is acknowledged and not applied again', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push(ids); });
    await receiver.start();
    receiver.stop();
    const person = session('L-g1', 'gina', 'IDP-G1');
    await rp.storeSession(person.localId, cachedFor(person, 'g1'));
    await receiver.track(person);
    const jti = deliver(stub, EVENT.accountPurged, userOf('gina'));
    const token = stub.queue.get(jti)!;
    await receiver.pollOnce();
    await receiver.pollOnce(); // acknowledges
    // The session comes back under the same id, and the transmitter delivers the same SET again.
    await receiver.track(person);
    stub.queue.set(jti, token);
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-g1']], 'applied once');
    assert.ok(!stub.queue.has(jti), 'acknowledged again');
  });

  it('a stale index row does not remove the tokens of whoever signed in under the reused id since', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push(ids); });
    await receiver.start();
    receiver.stop();
    const henry = session('L-reused', 'henry', 'IDP-H1');
    await receiver.track(henry);
    // The local id now holds iris's sign-in; the row for henry was never untracked.
    const iris = session('L-reused', 'iris', 'IDP-I1');
    await rp.storeSession('L-reused', cachedFor(iris, 'iris'));
    deliver(stub, EVENT.accountDisabled, userOf('henry'));
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.equal((await rp.sessionTokens('L-reused'))?.subject, iris.person, 'iris keeps her tokens');
    assert.deepEqual(ended, [], 'nothing of henry\'s was live');
  });

  it('untrack removes the tokens before the index row, so a failed removal leaves the session findable', async () => {
    const rows = new Map<string, string>();
    let failures = 1;
    class Flaky extends SharedMapStore {
      override async delete(slot: string): Promise<void> {
        if (failures-- > 0) throw new Error('the store is unavailable');
        return super.delete(slot);
      }
    }
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Flaky(rows), cacheKeyProvider: keys });
    const receiver = receiverFor(rp);
    const person = session('L-j1', 'jack', 'IDP-J1');
    await rp.storeSession(person.localId, cachedFor(person, 'j1'));
    await receiver.track(person);
    await assert.rejects(receiver.untrack(person.localId), /unavailable/);
    assert.ok(await rp.sessionTokens(person.localId), 'the tokens are still cached');
    // The row is still there, so a revocation still finds it.
    await receiver.start();
    receiver.stop();
    deliver(stub, EVENT.accountDisabled, userOf('jack'));
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.equal(await rp.sessionTokens(person.localId), undefined);
  });

  it('the memory index drops an expired row before a live one at its bound, and reports a live one it drops', () => {
    const evicted: string[] = [];
    const index = new MemorySessionIndex(3, { onEvict: (id) => { evicted.push(id); } });
    index.add({ localId: 'live-oldest', person: 'p' });
    index.add({ localId: 'expired-middle', person: 'p', expiresAt: new Date(Date.now() - 1000) });
    index.add({ localId: 'live-newer', person: 'p', expiresAt: new Date(Date.now() + 3_600_000) });
    index.add({ localId: 'fourth', person: 'p' });
    assert.equal(index.size, 3);
    assert.ok(index.get('live-oldest'), 'the oldest live row was kept; the expired one went');
    assert.deepEqual(evicted, []);
    index.add({ localId: 'fifth', person: 'p' });
    assert.deepEqual(evicted, ['live-oldest'], 'no expired row left: the oldest live one went, and was reported');
    assert.deepEqual(index.byPerson('p').sort(), ['fifth', 'fourth', 'live-newer']);
  });

  it('complete() with a receiver tracks before it caches, and caches nothing when tracking fails', async () => {
    const rp = await RelyingParty.create(providerConfig(provider, { signals: false }));
    const tracked: string[] = [];
    const ok = { track: (s: { localId: string }) => { tracked.push(s.localId); } };
    const failing = { track: () => { throw new Error('the index is unavailable'); } };
    const signInWith = async (session: string, receiver: { track(s: { localId: string }): unknown }) => {
      const request = await rp.authorize();
      const location = (await fetch(request.url, { redirect: 'manual' })).headers.get('location')!;
      return rp.complete(new URL(location).searchParams, request, { session, receiver: receiver as never });
    };
    await signInWith('tracked-1', ok);
    assert.deepEqual(tracked, ['tracked-1']);
    assert.ok(await rp.sessionTokens('tracked-1'));
    await assert.rejects(signInWith('untracked-1', failing), /unavailable/);
    assert.equal(await rp.sessionTokens('untracked-1'), undefined, 'nothing cached that a revocation could not find');
  });

  it('a removal that keeps failing is left unacknowledged for the retry window, then refused and retried from the bounded list', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    let broken = true;
    class Broken extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null && broken) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Broken(rows), cacheKeyProvider: keys });
    let clock = 1_000_000;
    const errors: string[] = [];
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      addSubjects: false,
      onEndSessions: (ids) => { ended.push(ids); },
      pollIntervalMs: 60_000,
      retryListSize: 1,
      now: () => clock,
      log: { info() {}, warn() {}, error(line: string) { errors.push(line); } },
    });
    await receiver.start();
    receiver.stop();
    const kim = session('L-k1', 'kim', 'IDP-K1');
    const lee = session('L-l1', 'lee', 'IDP-L1');
    for (const s of [kim, lee]) {
      await rp.storeSession(s.localId, cachedFor(s, s.localId));
      await receiver.track(s);
    }
    const first = deliver(stub, EVENT.accountDisabled, userOf('kim'));
    const second = deliver(stub, EVENT.accountDisabled, userOf('lee'));
    for (let poll = 0; poll < 8; poll++) {
      await receiver.pollOnce();
      clock += 60_000; // eight minutes in all: inside the window
    }
    for (const jti of [first, second]) {
      assert.ok(!stub.acked.includes(jti), 'not acknowledged, however often delivered');
      assert.ok(!(jti in stub.errs), 'not refused inside the window');
      assert.ok(stub.queue.has(jti));
    }
    assert.deepEqual(errors, []);
    clock += 900_000;
    await receiver.pollOnce(); // past the window: both are refused and listed
    await receiver.pollOnce(); // the refusals reach the transmitter
    for (const jti of [first, second]) {
      assert.ok(jti in stub.errs, 'refused after the window');
      assert.ok(!stub.acked.includes(jti));
    }
    assert.equal(errors.filter((line) => /retry window/.test(line)).length, 2, 'one line per SET');
    assert.equal(errors.filter((line) => /retry list is full/.test(line)).length, 1, 'the bound dropped the oldest, and said so');
    assert.ok(errors.every((line) => !/L-|kim|lee|IDP-/.test(line)), 'the lines name nobody');
    broken = false;
    await receiver.pollOnce(); // the list is applied at the start of the poll
    assert.equal(await rp.sessionTokens(lee.localId), undefined, 'the listed event was applied on recovery');
    assert.ok(await rp.sessionTokens(kim.localId), 'the dropped one was not');
    assert.deepEqual(ended, [['L-l1']]);
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-l1']], 'it left the list when it succeeded');
    assert.equal(errors.length, 3, 'nothing more was logged');
  });

  it('a live session the default index drops has its token removal retried until it succeeds', async () => {
    const calls: string[] = [];
    let failures = 1;
    const relyingParty = {
      removeSession: async (id: string) => {
        calls.push(id);
        if (failures-- > 0) throw new Error('the store is unavailable');
      },
    };
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: relyingParty as never,
      addSubjects: false,
      onEndSessions: () => {},
      pollIntervalMs: 60_000,
      sessionIndexSize: 1,
      log: { info() {}, warn() {}, error() {} },
    });
    await receiver.track(session('L-m1', 'mia', 'IDP-M1'));
    await receiver.track(session('L-m2', 'mia', 'IDP-M2')); // drops L-m1, whose removal fails
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(calls, ['L-m1']);
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce();
    assert.deepEqual(calls, ['L-m1', 'L-m1'], 'tried again, and it succeeded');
    await receiver.pollOnce();
    assert.deepEqual(calls, ['L-m1', 'L-m1'], 'and then left the list');
  });

  it('complete() untracks a session it added when the cache write fails, and only one it added', async () => {
    let failWrites = false;
    class FailingWrites extends SharedMapStore {
      override async set(slot: string, value: StoredSession): Promise<void> {
        if (failWrites) throw new Error('the store is unavailable');
        return super.set(slot, value);
      }
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (failWrites) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    const rp = await RelyingParty.create(providerConfig(provider, { signals: false }), { tokenStore: new FailingWrites(new Map()), cacheKeyProvider: keys });
    const untracked: Array<[string, unknown]> = [];
    const receiverAdding = (added: boolean) => ({
      track: () => added,
      untrack: (id: string, options?: unknown) => { untracked.push([id, options]); },
    });
    const signInWith = async (sessionId: string, receiver: ReturnType<typeof receiverAdding>) => {
      const request = await rp.authorize();
      const location = (await fetch(request.url, { redirect: 'manual' })).headers.get('location')!;
      return rp.complete(new URL(location).searchParams, request, { session: sessionId, receiver });
    };
    failWrites = true;
    await assert.rejects(signInWith('new-1', receiverAdding(true)), /unavailable/);
    assert.deepEqual(untracked, [['new-1', { removeTokens: false }]], 'the row this call added is gone');
    await assert.rejects(signInWith('existing-1', receiverAdding(false)), /unavailable/);
    assert.deepEqual(untracked, [['new-1', { removeTokens: false }]], 'a session followed already stays followed');
  });

  it('when onEndSessions throws, the tokens and index rows are removed first, the SET is acknowledged, and one line is logged', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const index = new MemorySessionIndex();
    const errors: string[] = [];
    let seen: { rows: string[]; tokens: unknown } | undefined;
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      sessionIndex: index,
      addSubjects: false,
      onEndSessions: async () => {
        seen = { rows: index.byPerson('olga'), tokens: await rp.sessionTokens('L-o1') };
        throw new Error('the application failed');
      },
      pollIntervalMs: 60_000,
      log: { info() {}, warn() {}, error(line: string) { errors.push(line); } },
    });
    await receiver.start();
    receiver.stop();
    const olga = session('L-o1', 'olga', 'IDP-O1');
    await rp.storeSession(olga.localId, cachedFor(olga, 'o1'));
    await receiver.track(olga);
    const jti = deliver(stub, EVENT.accountDisabled, userOf('olga'));
    await receiver.pollOnce();
    await receiver.pollOnce();
    assert.deepEqual(seen, { rows: [], tokens: undefined }, 'the library had removed both before the callback ran');
    assert.ok(stub.acked.includes(jti), 'acknowledged');
    assert.ok(!(jti in stub.errs));
    assert.equal(errors.length, 1, 'one line');
    assert.ok(!/L-o1|olga|IDP-O1|application failed/.test(errors[0]!), 'a fixed text');
  });

  it('an event re-applied from the retry list leaves a session signed in after the event was issued', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    let broken = true;
    class Broken extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null && broken) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Broken(rows), cacheKeyProvider: keys });
    let clock = Date.now();
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      addSubjects: false,
      onEndSessions: (ids) => { ended.push(ids); },
      pollIntervalMs: 60_000,
      now: () => clock,
      log: { info() {}, warn() {}, error() {} },
    });
    await receiver.start();
    receiver.stop();
    const old = session('L-n1', 'nina', 'IDP-N1');
    await rp.storeSession(old.localId, cachedFor(old, 'n1'));
    await receiver.track(old);
    deliver(stub, EVENT.accountDisabled, userOf('nina'));
    await receiver.pollOnce(); // fails: inside the window
    clock += 900_000;
    await receiver.pollOnce(); // refused and retry-listed
    clock += 60_000;
    const later = session('L-n2', 'nina', 'IDP-N2'); // signed in after the event's iat
    await rp.storeSession(later.localId, cachedFor(later, 'n2'));
    await receiver.track(later);
    broken = false;
    await receiver.pollOnce();
    assert.equal(await rp.sessionTokens(old.localId), undefined, 'the session the event was about is removed');
    assert.ok(await rp.sessionTokens(later.localId), 'the later sign-in survives');
    assert.deepEqual(ended, [['L-n1']]);
  });

  for (const skew of [undefined, 0] as const) {
    it(`a re-applied event ends sessions created within retryClockSkewMs of its iat (${skew === undefined ? 'default 60 s' : 'off'})`, async () => {
      const rows = new Map<string, string>();
      const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
      let broken = true;
      class Broken extends SharedMapStore {
        override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
          if (next === null && broken) throw new Error('the store is unavailable');
          return super.compareAndSet(slot, expected, next);
        }
      }
      const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Broken(rows), cacheKeyProvider: keys });
      let clock = Date.now();
      const receiver = new SignalsReceiver({
        transmitter: stub.url,
        headers: () => ({ authorization: 'Bearer app-token' }),
        relyingParty: rp,
        addSubjects: false,
        onEndSessions: () => {},
        pollIntervalMs: 60_000,
        ...(skew !== undefined ? { retryClockSkewMs: skew } : {}),
        now: () => clock,
        log: { info() {}, warn() {}, error() {} },
      });
      await receiver.start();
      receiver.stop();
      const old = session('L-p0', 'pat', 'IDP-P0');
      await rp.storeSession(old.localId, cachedFor(old, 'p0'));
      await receiver.track(old);
      const iatMs = Math.floor(Date.now() / 1000) * 1000;
      deliver(stub, EVENT.accountDisabled, userOf('pat'));
      await receiver.pollOnce();
      clock += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      const soon = { ...session('L-p30', 'pat', 'IDP-P30'), createdAt: new Date(iatMs + 30_000) };
      const late = { ...session('L-p90', 'pat', 'IDP-P90'), createdAt: new Date(iatMs + 90_000) };
      for (const s of [soon, late]) {
        await rp.storeSession(s.localId, cachedFor(s, s.localId));
        await receiver.track(s);
      }
      broken = false;
      await receiver.pollOnce();
      assert.equal(await rp.sessionTokens(old.localId), undefined, 'the session from before the event is ended');
      if (skew === undefined) assert.equal(await rp.sessionTokens(soon.localId), undefined, '30 s after the iat: inside the tolerance, ended');
      else assert.ok(await rp.sessionTokens(soon.localId), 'with the tolerance off, 30 s after the iat survives');
      assert.ok(await rp.sessionTokens(late.localId), '90 s after the iat survives');
    });
  }

  it('when one of two removals fails, the one removed is reported at once, and the redelivery reports only the other', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    const failing = new Set<string>();
    class FailsFor extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null && failing.has(slot)) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new FailsFor(rows), cacheKeyProvider: keys });
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push([...ids]); });
    await receiver.start();
    receiver.stop();
    const first = session('L-q1', 'quinn', 'IDP-Q1');
    const second = session('L-q2', 'quinn', 'IDP-Q2');
    for (const s of [first, second]) {
      await rp.storeSession(s.localId, cachedFor(s, s.localId));
      await receiver.track(s);
    }
    failing.add(hashedSlot(second.localId, keys.indexKey()));
    const jti = deliver(stub, EVENT.accountDisabled, userOf('quinn'));
    await receiver.pollOnce();
    await receiver.pollOnce();
    await receiver.pollOnce(); // delivered again while it still fails
    assert.deepEqual(ended, [['L-q1']], 'the session already removed is reported, once, before the SET is left');
    assert.equal(await rp.sessionTokens(first.localId), undefined);
    assert.ok(await rp.sessionTokens(second.localId));
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'not acknowledged');
    failing.clear();
    await receiver.pollOnce(); // redelivered
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-q1'], ['L-q2']], 'the redelivery reports only the other');
    assert.ok(stub.acked.includes(jti));
  });

  it('a removal pass goes on past a session under an unknown key, removes the readable one, and raises once', async () => {
    const rows = new Map<string, string>();
    const k1 = randomBytes(32);
    const k2 = randomBytes(32);
    const indexKey = randomBytes(32);
    const writerK2 = await RelyingParty.create(providerConfig(provider), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', indexKey) });
    const reader = await RelyingParty.create(providerConfig(provider), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1 }, 'k1', indexKey) });
    const unreadable = session('L-r1', 'rory', 'IDP-R1');
    const readable = session('L-r2', 'rory', 'IDP-R2');
    await writerK2.storeSession(unreadable.localId, cachedFor(unreadable, 'r1')); // under k2
    await reader.storeSession(readable.localId, cachedFor(readable, 'r2')); // under k1
    const ended: string[][] = [];
    const warnings: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: reader,
      addSubjects: false,
      onEndSessions: (ids) => { ended.push([...ids]); },
      pollIntervalMs: 60_000,
      log: { info() {}, warn(line: string) { warnings.push(line); }, error() {} },
    });
    await receiver.start();
    receiver.stop();
    for (const s of [unreadable, readable]) await receiver.track(s);
    const jti = deliver(stub, EVENT.accountDisabled, userOf('rory'));
    await receiver.pollOnce();
    assert.equal(await writerK2.sessionTokens(readable.localId), undefined, 'the readable one is removed in the same pass');
    assert.ok(await writerK2.sessionTokens(unreadable.localId), 'the unreadable one is kept');
    assert.deepEqual(ended, [['L-r2']], 'one report, for the one removed');
    await receiver.pollOnce();
    assert.ok(!stub.acked.includes(jti) && !(jti in stub.errs), 'raised: left for redelivery');
  });

  it('a retried event is bounded by its first failure when its iat is later', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    let broken = true;
    class Broken extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null && broken) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Broken(rows), cacheKeyProvider: keys });
    // This receiver's clock is ten minutes behind the transmitter's: the SET's iat is after its first failure here.
    const firstFailure = Date.now() - 600_000;
    let clock = firstFailure;
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      addSubjects: false,
      onEndSessions: (ids) => { ended.push([...ids]); },
      pollIntervalMs: 60_000,
      now: () => clock,
      log: { info() {}, warn() {}, error() {} },
    });
    await receiver.start();
    receiver.stop();
    const before = { ...session('L-s0', 'sam', 'IDP-S0'), createdAt: new Date(firstFailure - 60_000) };
    await rp.storeSession(before.localId, cachedFor(before, 's0'));
    await receiver.track(before);
    deliver(stub, EVENT.accountDisabled, userOf('sam'));
    await receiver.pollOnce(); // first failure, at firstFailure
    const between = { ...session('L-s1', 'sam', 'IDP-S1'), createdAt: new Date(firstFailure + 300_000) };
    await rp.storeSession(between.localId, cachedFor(between, 's1'));
    await receiver.track(between);
    clock += 900_000;
    await receiver.pollOnce(); // refused and retry-listed
    broken = false;
    await receiver.pollOnce();
    assert.equal(await rp.sessionTokens(before.localId), undefined, 'the session from before the failure is ended');
    assert.ok(await rp.sessionTokens(between.localId), 'one created between the first failure and the iat survives');
  });

  it('a SET pushed out of the first-failure map does not get a new window when it fails again', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    class Broken extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Broken(rows), cacheKeyProvider: keys });
    const clock = Date.now();
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      addSubjects: false,
      onEndSessions: () => {},
      pollIntervalMs: 60_000,
      failureTrackSize: 1,
      now: () => clock, // the clock never moves: no window ever runs out
      log: { info() {}, warn() {}, error() {} },
    });
    await receiver.start();
    receiver.stop();
    const a = session('L-t1', 'tara', 'IDP-T1');
    const b = session('L-u1', 'uma', 'IDP-U1');
    for (const s of [a, b]) {
      await rp.storeSession(s.localId, cachedFor(s, s.localId));
      await receiver.track(s);
    }
    const setA = deliver(stub, EVENT.accountDisabled, userOf('tara'));
    const setB = deliver(stub, EVENT.accountDisabled, userOf('uma'));
    for (let poll = 0; poll < 4; poll++) await receiver.pollOnce();
    assert.ok(setA in stub.errs, 'A, pushed out by B and failing again, was refused (and retry-listed)');
    assert.ok(!(setB in stub.errs) && !stub.acked.includes(setB), 'B is still inside its window');
  });

  it('re-applying the retry list keeps to a budget, rotates, and logs running out once', async () => {
    const calls: string[] = [];
    const relyingParty = {
      removeSession: async (id: string) => {
        calls.push(id);
        throw new Error('the store is unavailable');
      },
    };
    const warnings: string[] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: relyingParty as never,
      addSubjects: false,
      onEndSessions: () => {},
      pollIntervalMs: 60_000,
      sessionIndexSize: 1,
      log: { info() {}, warn(line: string) { warnings.push(line); }, error() {} },
    });
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce(); // the poll start() began
    const ids = Array.from({ length: 151 }, (_, i) => `L-v${String(i).padStart(3, '0')}`);
    for (const id of ids) await receiver.track(session(id, 'vic', `IDP-${id}`));
    await new Promise((resolve) => setImmediate(resolve));
    const evicted = ids.slice(0, 150);
    assert.deepEqual(calls, evicted, 'each eviction tried once and listed');
    calls.length = 0;
    await receiver.pollOnce();
    assert.deepEqual(calls, evicted.slice(0, 100), 'one pass tries exactly the budget');
    calls.length = 0;
    await receiver.pollOnce();
    assert.deepEqual(calls, [...evicted.slice(100), ...evicted.slice(0, 50)], 'the next pass starts after them');
    assert.equal(warnings.filter((line) => /did not fit in one pass/.test(line)).length, 1, 'logged once');
  });

  it('track() counts a session as new when the index cannot read it back', async () => {
    const index = new MemorySessionIndex();
    const failing = Object.assign(Object.create(index) as MemorySessionIndex, {
      add: (s: Parameters<MemorySessionIndex['add']>[0]) => index.add(s),
      get: () => { throw new Error('the index is unavailable'); },
    });
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      addSubjects: false,
      onEndSessions: () => {},
      sessionIndex: failing,
      log: { info() {}, warn() {}, error() {} },
    });
    assert.equal(await receiver.track(session('L-w1', 'wes', 'IDP-W1')), true);
  });

  it('a SET issued longer ago than the window is refused at its first failure and applied later from the retry list', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    let broken = true;
    class Broken extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null && broken) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Broken(rows), cacheKeyProvider: keys });
    const issued = Date.now();
    const clock = issued + 20 * 60_000; // twenty minutes after the SET's iat
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      addSubjects: false,
      onEndSessions: (ids) => { ended.push([...ids]); },
      pollIntervalMs: 60_000,
      now: () => clock,
      log: { info() {}, warn() {}, error() {} },
    });
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce(); // the poll start() began
    const xavi = { ...session('L-x1', 'xavi', 'IDP-X1'), createdAt: new Date(issued - 60_000) };
    await rp.storeSession(xavi.localId, cachedFor(xavi, 'x1'));
    await receiver.track(xavi);
    const jti = deliver(stub, EVENT.accountDisabled, userOf('xavi'));
    await receiver.pollOnce(); // its first failure here
    await receiver.pollOnce(); // the refusal reaches the transmitter
    assert.ok(jti in stub.errs, 'refused at once: no fresh window');
    assert.ok(await rp.sessionTokens(xavi.localId));
    broken = false;
    await receiver.pollOnce();
    assert.equal(await rp.sessionTokens(xavi.localId), undefined, 'applied from the retry list');
    assert.deepEqual(ended, [['L-x1']]);
  });

  describe('an entry this process cannot read, under a person an event names', () => {
    /** Two processes over one store: A holds k1 and k2 (writes under k2), B only k1. B receives. */
    const twoProcesses = async (options: {
      onGet?: (slot: string, rows: Map<string, string>) => void;
      readerKeys?: (k1: Buffer, indexKey: Buffer) => CacheKeyProvider;
      sessionIndex?: SessionIndex;
      retryListSize?: number;
      receiverParty?: (b: RelyingParty) => object;
    } = {}) => {
      const rows = new Map<string, string>();
      const k1 = randomBytes(32);
      const k2 = randomBytes(32);
      const indexKey = randomBytes(32);
      class Watched extends SharedMapStore {
        override async get(slot: string): Promise<StoredSession | undefined> {
          const got = await super.get(slot);
          options.onGet?.(slot, this.rows);
          return got;
        }
      }
      const a = await RelyingParty.create(providerConfig(provider), { tokenStore: new SharedMapStore(rows), cacheKeyProvider: new StaticCacheKeyProvider({ k1, k2 }, 'k2', indexKey) });
      const b = await RelyingParty.create(providerConfig(provider), { tokenStore: new Watched(rows), cacheKeyProvider: options.readerKeys?.(k1, indexKey) ?? new StaticCacheKeyProvider({ k1 }, 'k1', indexKey) });
      const clock = { now: Date.now() };
      const ended: string[][] = [];
      const errors: string[] = [];
      const receiver = new SignalsReceiver({
        transmitter: stub.url,
        headers: () => ({ authorization: 'Bearer app-token' }),
        relyingParty: (options.receiverParty?.(b) ?? b) as RelyingParty,
        addSubjects: false,
        onEndSessions: (ids) => { ended.push([...ids].sort()); },
        pollIntervalMs: 60_000,
        now: () => clock.now,
        ...(options.sessionIndex ? { sessionIndex: options.sessionIndex } : {}),
        ...(options.retryListSize ? { retryListSize: options.retryListSize } : {}),
        log: { info() {}, warn() {}, error(line: string) { errors.push(line); } },
      });
      await receiver.start();
      receiver.stop();
      await receiver.pollOnce(); // the poll start() began
      const slotOf = (id: string) => hashedSlot(id, indexKey);
      return { rows, a, b, clock, ended, errors, receiver, slotOf };
    };
    const old = (s: ReturnType<typeof session>) => ({ ...s, createdAt: new Date(Date.now() - 60_000) });
    /** What another process's touch (a later count) and re-seal (another key) do to a row, seen from here. */
    const touchAndReseal = (rows: Map<string, string>, slot: string) => {
      const row = JSON.parse(rows.get(slot)!) as { version: string; kid: string; nonce: string; ct: string };
      const dot = row.version.lastIndexOf('.');
      row.version = `${row.version.slice(0, dot)}.${Number(row.version.slice(dot + 1)) + 1}`;
      row.kid = 'k3';
      row.nonce = randomBytes(12).toString('base64url');
      row.ct = randomBytes(48).toString('base64url');
      rows.set(slot, JSON.stringify(row));
    };

    it('inside the window it is kept, the readable one goes and is reported, and the SET is left for redelivery', async () => {
      const { rows, a, b, ended, receiver, slotOf } = await twoProcesses();
      const unreadable = old(session('L-c1', 'cal', 'IDP-C1'));
      const readable = old(session('L-c2', 'cal', 'IDP-C2'));
      await a.storeSession(unreadable.localId, cachedFor(unreadable, 'c1'));
      await b.storeSession(readable.localId, cachedFor(readable, 'c2'));
      for (const one of [unreadable, readable]) await receiver.track(one);
      const jti = deliver(stub, EVENT.accountDisabled, userOf('cal'));
      await receiver.pollOnce();
      await receiver.pollOnce();
      assert.ok(rows.has(slotOf(unreadable.localId)), 'the unreadable entry remains');
      assert.equal(await a.sessionTokens(readable.localId), undefined);
      assert.deepEqual(ended, [['L-c2']]);
      assert.ok(stub.queue.has(jti) && !stub.acked.includes(jti) && !(jti in stub.errs), 'redelivered');
    });

    it('past the window the retry deletes the entry recorded at the first failure, after a touch and a re-seal', async () => {
      const { rows, a, clock, ended, receiver, slotOf } = await twoProcesses();
      const unreadable = old(session('L-d5', 'dot', 'IDP-D5'));
      await a.storeSession(unreadable.localId, cachedFor(unreadable, 'd5'));
      await receiver.track(unreadable);
      const jti = deliver(stub, EVENT.accountDisabled, userOf('dot'));
      await receiver.pollOnce(); // the first failure records it
      touchAndReseal(rows, slotOf(unreadable.localId));
      clock.now += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      await receiver.pollOnce(); // the retry
      assert.ok(jti in stub.errs);
      assert.ok(!rows.has(slotOf(unreadable.localId)), 'deleted: the same sign-in');
      assert.deepEqual(ended, [['L-d5']]);
    });

    it('past the window a newer sign-in in the recorded slot, and an entry not recorded, are kept', async () => {
      const { rows, a, clock, receiver, slotOf } = await twoProcesses();
      const recorded = old(session('L-e5', 'eve', 'IDP-E5'));
      await a.storeSession(recorded.localId, cachedFor(recorded, 'e5'));
      await receiver.track(recorded);
      deliver(stub, EVENT.accountDisabled, userOf('eve'));
      await receiver.pollOnce(); // the first failure records L-e5
      await a.storeSession(recorded.localId, cachedFor(recorded, 'e5-again')); // a new sign-in, same slot
      const later = old(session('L-e6', 'eve', 'IDP-E6')); // under the person, but not recorded
      await a.storeSession(later.localId, cachedFor(later, 'e6'));
      await receiver.track(later);
      const newer = rows.get(slotOf(recorded.localId));
      clock.now += 900_000;
      await receiver.pollOnce();
      await receiver.pollOnce();
      assert.equal(rows.get(slotOf(recorded.localId)), newer, 'the newer sign-in is kept');
      assert.ok(rows.has(slotOf(later.localId)), 'the entry not recorded is kept');
    });

    it('an entry whose key provider fails at the first failure is recorded, and deleted by marker past the window', async () => {
      let down = false;
      const failing = (k1: Buffer, indexKey: Buffer): CacheKeyProvider => {
        const inner = new StaticCacheKeyProvider({ k1 }, 'k1', indexKey);
        const check = () => {
          if (down) throw new Error('the key service is unavailable');
        };
        return {
          current: () => { check(); return inner.current(); },
          byId: (kid: string) => { check(); return inner.byId(kid); },
          indexKey: () => { check(); return inner.indexKey(); },
        };
      };
      const { rows, b, clock, ended, receiver, slotOf } = await twoProcesses({ readerKeys: failing });
      const gail = old(session('L-g7', 'gail', 'IDP-G7'));
      await b.storeSession(gail.localId, cachedFor(gail, 'g7')); // readable here while the provider answers
      await receiver.track(gail);
      down = true;
      deliver(stub, EVENT.accountDisabled, userOf('gail'));
      await receiver.pollOnce(); // the first failure, with the provider down
      assert.ok(rows.has(slotOf(gail.localId)), 'kept inside the window');
      clock.now += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      await receiver.pollOnce(); // the retry, the provider still down
      assert.ok(!rows.has(slotOf(gail.localId)), 'deleted by its marker');
      assert.deepEqual(ended, [['L-g7']]);
    });

    it('past the window, once the list was read, an unreadable entry not recorded is kept and the item settles', async () => {
      let reads = 0;
      let watched = '';
      const { rows, a, clock, receiver, slotOf } = await twoProcesses({ onGet: (slot) => { if (slot === watched) reads += 1; } });
      const hal = old(session('L-h7', 'hal', 'IDP-H7'));
      const stuck = old(session('L-h8', 'hal', 'IDP-H8')); // keeps the SET failing inside the window
      await a.storeSession(stuck.localId, cachedFor(stuck, 'h8'));
      await receiver.track(stuck);
      deliver(stub, EVENT.accountDisabled, userOf('hal'));
      await receiver.pollOnce(); // the first failure: the list is read, L-h8 recorded
      await a.storeSession(hal.localId, cachedFor(hal, 'h7')); // an unreadable entry the capture does not hold
      await receiver.track(hal);
      watched = slotOf(hal.localId);
      clock.now += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      await receiver.pollOnce(); // the retry: L-h8 deleted by marker, L-h7 kept
      assert.ok(rows.has(slotOf(hal.localId)), 'kept');
      assert.ok(!rows.has(slotOf(stuck.localId)));
      const before = reads;
      await receiver.pollOnce();
      assert.equal(reads, before, 'settled: not tried again');
    });

    it('past the window, a capture missing because the list could not be read is taken from the first listing that succeeds', async () => {
      let listDown = false;
      class Flaky extends MemorySessionIndex {
        override byPerson(person: string): string[] {
          if (listDown) throw new Error('the index is unavailable');
          return super.byPerson(person);
        }
      }
      const { rows, a, clock, receiver, slotOf } = await twoProcesses({ sessionIndex: new Flaky() });
      const ivy = old(session('L-i7', 'ivy', 'IDP-I7'));
      await a.storeSession(ivy.localId, cachedFor(ivy, 'i7'));
      await receiver.track(ivy);
      listDown = true;
      const jti = deliver(stub, EVENT.accountDisabled, userOf('ivy'));
      await receiver.pollOnce(); // the first failure: nothing listed, the capture is missing
      clock.now += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      await receiver.pollOnce(); // retried, the list still unreadable
      assert.ok(jti in stub.errs);
      assert.ok(rows.has(slotOf(ivy.localId)), 'pending: nothing deleted without a capture');
      listDown = false;
      await receiver.pollOnce(); // the first listing that succeeds: the capture, still pending
      assert.ok(rows.has(slotOf(ivy.localId)), 'recorded, not yet deleted');
      const later = old(session('L-i8', 'ivy', 'IDP-I8')); // after that listing
      await a.storeSession(later.localId, cachedFor(later, 'i8'));
      await receiver.track(later);
      await receiver.pollOnce(); // the next retry past the window
      assert.ok(!rows.has(slotOf(ivy.localId)), 'the recorded entry is deleted by its marker');
      assert.ok(rows.has(slotOf(later.localId)), 'the one after the listing is kept');
    });

    it('a retry item pushed out by the retry list bound is dropped and logged once', async () => {
      const { a, clock, errors, receiver } = await twoProcesses({ retryListSize: 1 });
      const jo = old(session('L-j7', 'jo', 'IDP-J7'));
      const kit = old(session('L-k7', 'kit', 'IDP-K7'));
      for (const one of [jo, kit]) {
        await a.storeSession(one.localId, cachedFor(one, one.localId));
        await receiver.track(one);
      }
      deliver(stub, EVENT.accountDisabled, userOf('jo'));
      deliver(stub, EVENT.accountDisabled, userOf('kit'));
      await receiver.pollOnce();
      clock.now += 900_000;
      await receiver.pollOnce(); // both refused; the second listing pushes the first out
      await receiver.pollOnce();
      const dropped = errors.filter((line) => /retry list is full/.test(line));
      assert.equal(dropped.length, 1, 'one line');
      assert.ok(!/L-|jo|kit|IDP-/.test(dropped[0]!), 'a fixed text');
    });

    it('an entry whose marker could not be read when it was listed stays pending, and is deleted once it is read', async () => {
      let reads = 0;
      let watched = '';
      const { rows, a, clock, receiver, slotOf } = await twoProcesses({
        onGet: (slot) => {
          if (slot !== watched) return;
          reads += 1;
          if (reads === 2) throw new Error('the store is unavailable'); // the marker read at the first failure
        },
      });
      const max = old(session('L-m9', 'max', 'IDP-M9'));
      await a.storeSession(max.localId, cachedFor(max, 'm9'));
      await receiver.track(max);
      watched = slotOf(max.localId);
      deliver(stub, EVENT.accountDisabled, userOf('max'));
      await receiver.pollOnce(); // the first failure; its marker read fails
      clock.now += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      await receiver.pollOnce(); // the retry reads the marker: still pending
      assert.ok(rows.has(slotOf(max.localId)), 'not settled while the entry is there');
      await receiver.pollOnce(); // the next retry deletes it by marker
      assert.ok(!rows.has(slotOf(max.localId)), 'deleted');
    });

    it('a relying party that cannot read markers keeps the item pending rather than settle it', async () => {
      let reads = 0;
      let watched = '';
      const { rows, a, clock, receiver, slotOf } = await twoProcesses({
        onGet: (slot) => { if (slot === watched) reads += 1; },
        receiverParty: (b) => ({
          removeSession: (id: string) => b.removeSession(id),
          removeSessionOf: (id: string, subject: string) => b.removeSessionOf(id, subject),
        }),
      });
      const nia = old(session('L-n9', 'nia', 'IDP-N9'));
      await a.storeSession(nia.localId, cachedFor(nia, 'n9'));
      await receiver.track(nia);
      watched = slotOf(nia.localId);
      deliver(stub, EVENT.accountDisabled, userOf('nia'));
      await receiver.pollOnce();
      clock.now += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      await receiver.pollOnce(); // a retry
      const before = reads;
      await receiver.pollOnce(); // and another: still tried
      assert.ok(reads > before, 'still pending');
      assert.ok(rows.has(slotOf(nia.localId)), 'kept');
    });

    it('past the window a row that changes between the read and the delete is not deleted blindly', async () => {
      let race: ((slot: string, rows: Map<string, string>) => void) | undefined;
      const { rows, a, clock, receiver, slotOf } = await twoProcesses({ onGet: (slot, map) => race?.(slot, map) });
      const touched = old(session('L-f5', 'fay', 'IDP-F5'));
      const resigned = old(session('L-f6', 'fay', 'IDP-F6'));
      for (const one of [touched, resigned]) {
        await a.storeSession(one.localId, cachedFor(one, one.localId));
        await receiver.track(one);
      }
      deliver(stub, EVENT.accountDisabled, userOf('fay'));
      await receiver.pollOnce(); // the first failure records both
      clock.now += 900_000;
      await receiver.pollOnce(); // refused and retry-listed
      // During the retry, right after its read: another process touches L-f5 (same sign-in) and
      // signs in afresh under L-f6 (a new sign-in).
      // The retry reads each slot twice: once trying to open it, once (by marker) before its
      // compare-and-set. The change lands right after that second read.
      const fired = new Set<string>();
      const reads = new Map<string, number>();
      race = (slot, map) => {
        reads.set(slot, (reads.get(slot) ?? 0) + 1);
        if (reads.get(slot) !== 2 || fired.has(slot) || !map.has(slot)) return;
        const row = JSON.parse(map.get(slot)!) as { version: string };
        if (slot === slotOf(touched.localId)) {
          fired.add(slot);
          touchAndReseal(map, slot);
        } else if (slot === slotOf(resigned.localId)) {
          fired.add(slot);
          map.set(slot, JSON.stringify({ ...row, version: `${randomBytes(12).toString('base64url')}.1` }));
        }
      };
      const resignedNow = () => rows.get(slotOf(resigned.localId));
      await receiver.pollOnce();
      assert.equal(fired.size, 2, 'both rows changed under the retry');
      assert.ok(!rows.has(slotOf(touched.localId)), 'a touch keeps the sign-in: deleted after reading again');
      assert.ok(resignedNow(), 'a new sign-in: kept');
    });
  });

  describe('an email is matched only when verified', () => {
    const loginFor = (person: string, emailVerified: unknown): OidcLogin => ({
      subject: `urn:uuid:${person}`, issuer: provider.url, email: `${person}@example.com`,
      claims: { sub: `urn:uuid:${person}`, email: `${person}@example.com`, ...(emailVerified !== undefined ? { email_verified: emailVerified } : {}) },
      accessToken: 'at', idToken: 'id', tokenType: 'Bearer',
    } as OidcLogin);
    const run = async (person: string, emailVerified: unknown, subId: object) => {
      const ended: string[][] = [];
      const receiver = receiverFor(undefined, (ids) => { ended.push([...ids]); });
      await receiver.start();
      receiver.stop();
      await receiver.pollOnce(); // the poll start() began
      await receiver.track(trackedFromLogin(`L-${person}`, loginFor(person, emailVerified)));
      deliver(stub, EVENT.accountDisabled, subId);
      await receiver.pollOnce();
      return ended;
    };
    const byEmail = (person: string) => ({ format: 'email', email: `${person}@example.com` });

    for (const [label, value] of [['missing', undefined], ['false', false], ['the string "true"', 'true']] as const) {
      it(`a session whose email_verified is ${label} is not ended by an event naming only its email`, async () => {
        const person = `lu-${label.replace(/\W/g, '')}`;
        assert.deepEqual(await run(person, value, byEmail(person)), []);
      });
    }

    it('the same unverified session is ended by an event naming its sub', async () => {
      assert.deepEqual(await run('mo', false, userOf('mo')), [['L-mo']]);
    });

    it('a session whose email_verified is true is ended by an event naming its email', async () => {
      assert.deepEqual(await run('ned', true, byEmail('ned')), [['L-ned']]);
    });
  });

  it('a retry item past its deadline is dropped untried, with one line, and one just inside it is applied', async () => {
    const rows = new Map<string, string>();
    const keys = new StaticCacheKeyProvider({ k1: randomBytes(32) }, 'k1', randomBytes(32));
    let broken = true;
    class Broken extends SharedMapStore {
      override async compareAndSet(slot: string, expected: string | undefined, next: StoredSession | null): Promise<boolean> {
        if (next === null && broken) throw new Error('the store is unavailable');
        return super.compareAndSet(slot, expected, next);
      }
    }
    const lifetime = 3_600_000;
    const rp = await RelyingParty.create(providerConfig(provider), { tokenStore: new Broken(rows), cacheKeyProvider: keys, absoluteLifetime: lifetime });
    const start = Date.now();
    let clock = start;
    const errors: string[] = [];
    const ended: string[][] = [];
    const receiver = new SignalsReceiver({
      transmitter: stub.url,
      headers: () => ({ authorization: 'Bearer app-token' }),
      relyingParty: rp,
      addSubjects: false,
      onEndSessions: (ids) => { ended.push([...ids]); },
      pollIntervalMs: 60_000,
      now: () => clock,
      log: { info() {}, warn() {}, error(line: string) { errors.push(line); } },
    });
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce(); // the poll start() began
    const early = { ...session('L-o9', 'oz', 'IDP-O9'), createdAt: new Date(start - 60_000) };
    const late = { ...session('L-p9', 'pia', 'IDP-P9'), createdAt: new Date(start - 60_000) };
    for (const one of [early, late]) {
      await rp.storeSession(one.localId, cachedFor(one, one.localId));
      await receiver.track(one);
    }
    deliver(stub, EVENT.accountDisabled, userOf('oz'));
    await receiver.pollOnce(); // oz's first failure, at start
    clock = start + 10_000;
    deliver(stub, EVENT.accountDisabled, userOf('pia'));
    await receiver.pollOnce(); // pia's first failure, ten seconds later
    clock = start + 900_000 + 10_000;
    await receiver.pollOnce(); // both refused and retry-listed
    broken = false;
    clock = start + 900_000 + lifetime + 60_000 + 5_000; // past oz's deadline, inside pia's
    await receiver.pollOnce();
    assert.ok(await rp.sessionTokens(early.localId), 'dropped, not applied');
    assert.equal(await rp.sessionTokens(late.localId), undefined, 'applied');
    assert.deepEqual(ended, [['L-p9']]);
    assert.equal(errors.filter((line) => /past their deadline/.test(line)).length, 1, 'one line');
    await receiver.pollOnce();
    assert.equal(errors.filter((line) => /past their deadline/.test(line)).length, 1, 'only for the pass that dropped');
  });

  it('an email is compared without case, and only when verified', async () => {
    const tracked = (localId: string, verified: boolean) => ({ localId, email: 'Example@IdP.test', ...(verified ? { emailVerified: true } : {}) });
    for (const verified of [true, false]) {
      const ended: string[][] = [];
      const receiver = receiverFor(undefined, (ids) => { ended.push([...ids]); });
      await receiver.start();
      receiver.stop();
      await receiver.pollOnce();
      await receiver.track(tracked(`L-q9-${verified}`, verified));
      deliver(stub, EVENT.accountDisabled, { format: 'email', email: 'example@idp.test' });
      await receiver.pollOnce();
      assert.deepEqual(ended, verified ? [[`L-q9-${verified}`]] : [], `verified: ${verified}`);
    }
  });

  it('a bare opaque subject is the subject identifier', async () => {
    const rp = await RelyingParty.create(providerConfig(provider));
    const ended: string[][] = [];
    const receiver = receiverFor(rp, (ids) => { ended.push([...ids].sort()); });
    await receiver.start();
    receiver.stop();
    await receiver.pollOnce();
    const one = session('L-r9', 'rae', 'IDP-R9');
    const two = session('L-r8', 'rae', 'IDP-R8');
    const sam = session('L-s9', 'sol', 'IDP-S9');
    for (const s of [one, two, sam]) await receiver.track(s);
    deliver(stub, EVENT.accountDisabled, { format: 'opaque', id: 'urn:uuid:rae' });
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-r8', 'L-r9']], 'the person\'s sessions');
    deliver(stub, EVENT.accountDisabled, { format: 'opaque', id: 'IDP-S9' });
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-r8', 'L-r9']], 'an opaque id equal to a session id ends nothing');
    deliver(stub, EVENT.accountDisabled, { format: 'complex', user: { format: 'opaque', id: 'urn:uuid:sol' } });
    await receiver.pollOnce();
    assert.deepEqual(ended, [['L-r8', 'L-r9'], ['L-s9']], 'a complex subject\'s opaque user');
  });

  it('the default memory index keeps nothing in the clear', () => {
    const index = new MemorySessionIndex();
    index.add({ localId: 'L-secret', person: 'urn:uuid:secret-person', email: 'Secret@Example.com', emailVerified: true, idpSession: 'IDP-SECRET' });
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
