// Concurrency through the demo: several browsers (each a cookie jar) signing in at once against the
// stub provider, and one browser whose tabs add people at once. demo/server.ts runs as its own
// process, as in production; the provider is the library tests' stub.
import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { CLIENT, SECRET, startProvider, type Stub } from '../packages/oidc-caep-risc-nodejs/test/stub-provider.ts';
import { revoke, startTransmitter, type Transmitter } from '../packages/oidc-caep-risc-nodejs/test/stub-transmitter.ts';

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '../demo/server.ts');
const N = 12;

function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const probe = createServer();
    probe.once('error', fail);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      probe.close(() => ok(typeof address === 'object' && address ? address.port : 0));
    });
  });
}

/** One browser: a cookie jar, and requests that do not follow redirects. */
class Browser {
  jar = new Map<string, string>();
  readonly base: string;
  constructor(base: string) {
    this.base = base;
  }
  header(): string {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  take(res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair = ''] = line.split(';');
      const eq = pair.indexOf('=');
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (/Max-Age=0/i.test(line) || value === '') this.jar.delete(name);
      else this.jar.set(name, value);
    }
  }
  async get(path: string, method = 'GET', keep = true): Promise<Response> {
    const res = await fetch(this.base + path, { method, redirect: 'manual', headers: { cookie: this.header() } });
    if (keep) this.take(res);
    return res;
  }
}

/** The provider's answer to a /login redirect, for `person`: the callback path and query. */
async function providerAnswer(login: Response, person: string): Promise<string> {
  const authorize = new URL(login.headers.get('location')!);
  authorize.searchParams.set('login_hint', person);
  const back = await fetch(authorize, { redirect: 'manual' });
  const callback = new URL(back.headers.get('location')!);
  return `${callback.pathname}${callback.search}`;
}

async function signIn(b: Browser, person: string, add = false): Promise<{ status: number; account: string }> {
  const login = await b.get(add ? '/login?add=1' : '/login');
  assert.equal(login.status, 302);
  const callback = await b.get(await providerAnswer(login, person));
  return { status: callback.status, account: (callback.headers.get('location') ?? '').split('/')[2] ?? '' };
}

const subjectOf = async (b: Browser) => ((await (await b.get('/live-status')).json()) as { subject: string | null }).subject;
const canOpen = async (b: Browser, account: string) => (await b.get(`/u/${account}/`, 'GET', false)).status === 200;

describe('the demo with several users at once', { concurrency: 1 }, () => {
  let stub: Stub;
  let transmitter: Transmitter;
  let base = '';
  let child: ChildProcess | undefined;
  let log = '';

  before(async () => {
    stub = await startProvider();
    transmitter = await startTransmitter();
    const dir = mkdtempSync(join(tmpdir(), 'demo-concurrency-'));
    const port = await freePort();
    const configFile = join(dir, 'oidc.json');
    writeFileSync(configFile, JSON.stringify({
      metadataUrl: `${stub.url}/.well-known/openid-configuration`,
      client_id: CLIENT,
      clientSecret: SECRET,
      redirectUri: `http://127.0.0.1:${port}/callback`,
      scopes: 'openid profile email',
      allowInsecure: true,
      ssf: { transmitter: transmitter.url, pollIntervalMs: 100 },
    }));
    child = spawn(process.execPath, [SERVER], {
      env: { PATH: process.env.PATH ?? '', PORT: String(port), OIDC_CONFIG: configFile },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout!.on('data', (d) => { log += d; });
    child.stderr!.on('data', (d) => { log += d; });
    base = `http://127.0.0.1:${port}`;
    for (let i = 0; i < 100; i++) {
      try {
        if ((await fetch(`${base}/healthz`)).ok) return;
      } catch {
        // not listening yet
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`the demo did not answer /healthz: ${log}`);
  });

  after(async () => {
    child?.kill('SIGKILL');
    await stub.close();
    await transmitter.close();
  });

  it(`signs ${N} people in at once in ${N} browsers, each to their own account, and one sign-out leaves the rest`, async () => {
    stub.tokenDelayMs = 30;
    const people = Array.from({ length: N }, (_, i) => ({ b: new Browser(base), who: `person-${i}` }));
    const done = await Promise.all(people.map((p) => signIn(p.b, p.who)));
    for (const [i, p] of people.entries()) {
      assert.equal(done[i]!.status, 303, log);
      assert.equal(await subjectOf(p.b), p.who);
      assert.ok(await canOpen(p.b, done[i]!.account));
      const neighbour = people[(i + 1) % N]!;
      assert.ok(!(await canOpen(neighbour.b, done[i]!.account)), 'an account opened from another browser');
    }
    await people[0]!.b.get('/logout', 'POST');
    assert.equal(await subjectOf(people[0]!.b), null);
    for (const p of people.slice(1)) assert.equal(await subjectOf(p.b), p.who);
    stub.tokenDelayMs = 0;
  });

  it('keeps every person when two tabs of one browser finish adding at once', async () => {
    stub.tokenDelayMs = 30;
    for (let round = 0; round < 4; round++) {
      const b = new Browser(base);
      const first = await signIn(b, `alice-${round}`);
      const l1 = await b.get('/login?add=1');
      const l2 = await b.get('/login?add=1');
      const [p1, p2] = await Promise.all([providerAnswer(l1, `bob-${round}`), providerAnswer(l2, `carol-${round}`)]);
      const cookie = b.header();
      const [r1, r2] = await Promise.all([p1, p2].map((path) => fetch(base + path, { redirect: 'manual', headers: { cookie } }))) as [Response, Response];
      assert.equal(r1.status, 303);
      assert.equal(r2.status, 303);
      const accounts = [first.account, ...[r1, r2].map((r) => (r.headers.get('location') ?? '').split('/')[2] ?? '')];
      // Whichever response the browser applies last, it can open all three.
      for (const [label, order] of [['bob last', [r2, r1]], ['carol last', [r1, r2]]] as const) {
        const view = new Browser(base);
        view.jar = new Map(b.jar);
        for (const res of order) view.take(res);
        const open = await Promise.all(accounts.map((a) => canOpen(view, a)));
        assert.deepEqual(open, [true, true, true], `round ${round}, ${label}`);
      }
    }
    stub.tokenDelayMs = 0;
  });

  it('completes a second tab\'s sign-in that finishes after the first', async () => {
    const b = new Browser(base);
    await signIn(b, 'dave');
    const m1 = await b.get('/login?add=1');
    const m2 = await b.get('/login?add=1');
    const [e1, e2] = [await providerAnswer(m1, 'erin'), await providerAnswer(m2, 'frank')];
    const f1 = await b.get(e1);
    const f2 = await b.get(e2);
    assert.equal(f1.status, 303);
    assert.equal(f2.status, 303);
    const status = (await (await b.get('/live-status')).json()) as { signedIn: boolean };
    assert.ok(status.signedIn);
    for (const res of [f1, f2]) assert.ok(await canOpen(b, (res.headers.get('location') ?? '').split('/')[2] ?? ''));
  });

  it('accepts one callback when the same state and code arrive several times at once, over many rounds', async () => {
    stub.tokenDelayMs = 20;
    for (let round = 0; round < 10; round++) {
      const b = new Browser(base);
      const login = await b.get('/login');
      const path = await providerAnswer(login, `replay-${round}`);
      const cookie = b.header();
      const answers = await Promise.all(Array.from({ length: 6 }, () => fetch(base + path, { redirect: 'manual', headers: { cookie } })));
      assert.equal(answers.filter((r) => r.status === 303).length, 1, `round ${round}`);
    }
    stub.tokenDelayMs = 0;
  });

  it('decides on the protected pages for the account the tab shows, not the first one', async () => {
    const b = new Browser(base);
    const alice = await signIn(b, 'pep-alice');
    const bob = await signIn(b, 'pep-bob', true);
    for (const [who, account] of [['pep-alice', alice.account], ['pep-bob', bob.account]] as const) {
      for (const path of ['attribute-protected', 'orders/42']) {
        const res = await b.get(`/u/${account}/${path}`, 'GET', false);
        const body = await res.text();
        assert.equal(res.status, 403, `${path}: no pep section, so no decision`);
        assert.match(body, new RegExp(`<summary>${who}</summary>`), `${path} was answered for another account`);
      }
    }
    // The unscoped page does not pick one of two accounts on its own.
    const unscoped = await b.get('/attribute-protected', 'GET', false);
    assert.equal(unscoped.status, 300);
    const body = await unscoped.text();
    assert.ok(body.includes(`/u/${alice.account}/attribute-protected`) && body.includes(`/u/${bob.account}/attribute-protected`));
    // Another browser cannot use the scoped path.
    const other = new Browser(base);
    await signIn(other, 'pep-carol');
    assert.equal((await other.get(`/u/${alice.account}/attribute-protected`, 'GET', false)).status, 303);
  });

  it('ends only A\'s sessions when a session-revoked event names A, while A and B are signed in', async () => {
    const a1 = new Browser(base);
    const a2 = new Browser(base);
    const b = new Browser(base);
    await Promise.all([signIn(a1, 'ssf-alice'), signIn(a2, 'ssf-alice'), signIn(b, 'ssf-bob')]);
    await until(async () => transmitter.subjects.has('ssf-alice') && transmitter.subjects.has('ssf-bob'), 'both people on the stream');
    revoke(transmitter, { format: 'iss_sub', iss: transmitter.url, sub: 'ssf-alice' });
    await until(async () => (await subjectOf(a1)) === null && (await subjectOf(a2)) === null, 'alice signed out in both browsers');
    assert.equal(await subjectOf(b), 'ssf-bob');
    await until(async () => !transmitter.subjects.has('ssf-alice'), 'alice removed from the stream');
    assert.ok(transmitter.subjects.has('ssf-bob'));
  });

  it('keeps at most 100 accepted events on /live-status', async () => {
    const jtis = Array.from({ length: 130 }, () => revoke(transmitter, { format: 'iss_sub', iss: transmitter.url, sub: 'nobody' }));
    const last = jtis[jtis.length - 1];
    const events = async () => ((await (await fetch(`${base}/live-status`)).json()) as { events: Array<{ jti: string }> }).events;
    await until(async () => (await events()).some((e) => e.jti === last), 'the last event arrived');
    const seen = await events();
    assert.ok(seen.length <= 100, `${seen.length} events kept`);
  });
});

async function until(check: () => Promise<boolean>, what: string): Promise<void> {
  for (let i = 0; i < 100; i++) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  assert.fail(`timed out waiting: ${what}`);
}
