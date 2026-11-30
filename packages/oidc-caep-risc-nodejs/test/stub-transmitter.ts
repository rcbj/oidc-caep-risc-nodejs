// A stub Shared Signals transmitter for the concurrency tests and the demo's: discovery, a JWKS,
// one poll stream, and Add and Remove Subject endpoints that can answer after a delay, so calls for
// one person overlap. It records the subjects on the stream, and signs SETs with node:crypto.

import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { EVENT } from '../src/index.ts';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' };

export interface Transmitter {
  url: string;
  subjects: Set<string>;
  queue: Map<string, string>;
  streamsCreated: number;
  polls: number;
  subjectDelay: () => number;
  /** When set, the next poll is held until this is called. */
  holdPoll: boolean;
  release?: () => void;
  close(): Promise<void>;
}

export async function startTransmitter(): Promise<Transmitter> {
  const streams: Record<string, unknown>[] = [];
  const t = {
    url: '', subjects: new Set<string>(), queue: new Map<string, string>(), streamsCreated: 0, polls: 0,
    subjectDelay: () => 0, holdPoll: false, release: undefined as (() => void) | undefined,
  } as Transmitter;
  const server = http.createServer((req, res) => {
    let text = '';
    req.on('data', (chunk) => { text += chunk; });
    req.on('end', () => {
      void (async () => {
        const out = (status: number, body?: unknown) => {
          res.writeHead(status, { 'content-type': 'application/json' });
          res.end(body === undefined ? '' : JSON.stringify(body));
        };
        const url = new URL(req.url ?? '/', t.url);
        if (url.pathname === '/.well-known/ssf-configuration') {
          return out(200, {
            issuer: t.url, jwks_uri: `${t.url}/jwks`, configuration_endpoint: `${t.url}/ssf/stream`,
            add_subject_endpoint: `${t.url}/ssf/subjects:add`, remove_subject_endpoint: `${t.url}/ssf/subjects:remove`,
            delivery_methods_supported: ['urn:ietf:rfc:8936'],
          });
        }
        if (url.pathname === '/jwks') return out(200, { keys: [jwk] });
        if (url.pathname === '/ssf/stream' && req.method === 'GET') {
          await new Promise((resolve) => setTimeout(resolve, 10));
          return out(200, streams);
        }
        if (url.pathname === '/ssf/stream' && req.method === 'POST') {
          t.streamsCreated += 1;
          const stream = {
            stream_id: `s${t.streamsCreated}`, aud: 'my-app',
            delivery: { method: 'urn:ietf:rfc:8936', endpoint_url: `${t.url}/ssf/poll` },
            events_delivered: [EVENT.sessionRevoked],
          };
          streams.push(stream);
          return out(201, stream);
        }
        if (url.pathname === '/ssf/subjects:add' || url.pathname === '/ssf/subjects:remove') {
          const { subject } = JSON.parse(text) as { subject: Record<string, string> };
          await new Promise((resolve) => setTimeout(resolve, t.subjectDelay()));
          if (subject.format === 'opaque') return out(200);
          const key = subject.sub ?? subject.email ?? '';
          if (url.pathname.endsWith(':add')) t.subjects.add(key);
          else t.subjects.delete(key);
          return out(200);
        }
        if (url.pathname === '/ssf/poll') {
          t.polls += 1;
          if (t.holdPoll) {
            t.holdPoll = false;
            await new Promise<void>((resolve) => { t.release = resolve; });
          }
          const body = JSON.parse(text || '{}') as { ack?: string[] };
          for (const jti of body.ack ?? []) t.queue.delete(jti);
          return out(200, { sets: Object.fromEntries(t.queue), moreAvailable: false });
        }
        return out(404);
      })();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  t.close = () => new Promise((resolve) => {
    server.closeAllConnections();
    server.close(() => resolve());
  });
  return t;
}

/** Queues a signed session-revoked SET about `subId`; returns its jti. */
export function revoke(t: Transmitter, subId: object): string {
  const jti = randomUUID();
  const payload = {
    iss: t.url, aud: 'my-app', jti, iat: Math.floor(Date.now() / 1000), sub_id: subId,
    events: { [EVENT.sessionRevoked]: { event_timestamp: 1 } },
  };
  const h = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'secevent+jwt' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  t.queue.set(jti, `${h}.${p}.${sign('sha256', Buffer.from(`${h}.${p}`), privateKey).toString('base64url')}`);
  return jti;
}
