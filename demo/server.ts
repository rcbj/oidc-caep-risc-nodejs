// The demo: a traditional server-rendered web application that signs people in with OpenID Connect
// through oidc-caep-risc-nodejs. node:http and nothing else; Node runs this TypeScript file as it is.
//
// SEVERAL PEOPLE IN ONE BROWSER. The browser holds one cookie, `oidc_caep_risc_nodejs_sid`, naming an ACCOUNT SET: the people
// signed in to it, each a session of their own (their own OpenID Connect login, events and live channel).
// Which one a tab shows is in its URL, `/u/<account>/`, an id stable for as long as that person stays
// signed in, so two tabs can show two people at once and an account that ends never makes another tab
// show someone else.
//
//   GET  /                to the first account's page, or the sign-in page when nobody is signed in
//   GET  /u/<a>/          that account's page; ?tab=events shows its CAEP and RISC events, ?tab=pep policy enforcement
//   GET  /login           the authorization request; ?add=1 adds another person (prompt=login);
//                         ?account=<a> signs that person in again (prompt=login, login_hint, expected sub)
//   GET  /callback        the redirect URI: exchanges the code, then 303 to that account's page
//   GET  /u/<a>/attribute-protected, /u/<a>/orders/<id>   the PEP pages, decided for THAT account;
//                         /attribute-protected and /orders/<id> decide for the browser's one account,
//                         and with several list the scoped pages (300) rather than pick one
//   GET  /u/<a>/events    Server-Sent Events for that account: each event about THAT account, as JSON
//   GET  /u/<a>/api/signals  the same events as JSON (?after=<id>)
//   POST /u/<a>/signals/verify  asks the provider for a verification event, for that account
//   POST /u/<a>/signals/clear   empties that account's event log
//   POST /u/<a>/logout    signs that account out of this application; the others stay
//   POST /logout          signs every account in this browser out of this application
//   GET  /healthz         for the container's health check
//   GET  /live-status     signedIn, subject, receiver, and accepted events (type and jti); no tokens
//
// ERRORS. No page and no JSON answer carries an exception's text: a message from the library can
// quote the provider (an OAuth error_description, a callback's iss), a file path or a configuration
// value. The demo logs the error, with its stack, and shows a fixed sentence: for a refused sign-in,
// the label of the library's OidcError code (signInRefusal below); otherwise a generic one.
//
// SHARED SIGNALS: with an `ssf` block, and unless `signals` is false, the demo is a CAEP and RISC
// receiver (the library's SignalsReceiver). One poll stream, authenticated by a token from the
// client-credentials grant (scope ssf.manage), sent through RelyingParty.signalsRequest(): DPoP-bound,
// with a proof on every call, when the provider offers DPoP. `signals: false` does not start the receiver and does
// not contact a transmitter. An event that revokes a session, or disables, purges or compromises an
// account, ends the matching local sessions, and their open tabs are told at once.
//
// Two cookies. `oidc_caep_risc_nodejs_txn` holds the outstanding transactions (state, nonce, code verifier) and the
// account set they were started from, HMAC-signed, path /, SameSite=Lax: /login reads it to keep earlier
// tabs' transactions outstanding, and the provider brings the browser back with a top-level GET, which
// sends a Lax cookie. `oidc_caep_risc_nodejs_sid` is the account set, SameSite=Lax. Both names start
// with this repository's: browsers do not separate cookies by port, so a generic name (`aset`, which
// every Node demo used) let two demos on one host overwrite each other's sign-in.
//
// CONCURRENCY. Node serves requests concurrently, so two tabs of one browser can finish signing in at
// once, each holding the same cookies. Each state is consumed once (consumeState). Per-user state lives
// in `sessions` and `accountSets`, never in a process-wide "current user".
//
// ACCOUNT SETS AND SIGN-IN. /login gives the browser's live account set a fresh id before it sends the
// browser away, so an `oidc_caep_risc_nodejs_sid` cookie planted earlier no longer reaches the set the person signs in to,
// and records that id in `oidc_caep_risc_nodejs_txn`. A callback merges into the browser's set only when the `oidc_caep_risc_nodejs_sid` it
// carries is live and is the one `oidc_caep_risc_nodejs_txn` recorded; it never renames the set, so two tabs of one
// browser finishing at once both land in it. It takes only its own transaction out of `oidc_caep_risc_nodejs_txn`. A
// callback that finds a live `oidc_caep_risc_nodejs_sid` other than the one it started from is refused rather than merged
// into it or replacing it. No set id ever leads to another one.
//
// A browser with no set yet that finishes two sign-ins at the same moment keeps one of them. The first
// callback to place its person creates the set and claims the browser's other outstanding states; a
// callback whose `oidc_caep_risc_nodejs_txn` names a claimed state while that set is live is from the same browser, found
// no set because the first response has not reached it yet, and creates no session: its cached tokens
// are removed, nothing is tracked, and the tab is told to sign in again. The claim is by state, which
// only that browser's sealed cookie carries, so it can never place or drop a sign-in in another browser.
// Access tokens and refresh tokens stay in this process, in the relying party's per-session cache
// (keyed by the demo's session id); RelyingParty.accessToken(sid) returns a valid one, refreshing it
// when it is about to expire. The pages never render them.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  EVENT, OidcError, RelyingParty, SignalsReceiver, resolveConfig, trackedFromLogin,
  type OidcLogin, type SignalEvent, type Transaction,
} from 'oidc-caep-risc-nodejs';
import { onPort } from '../scripts/redirects.mjs';
import { chosenTab, policyPanel, tabs, type Tab } from './sections.ts';

const here = dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const CONFIG = resolve(process.env.OIDC_CONFIG || resolve(here, 'oidc.json'));
const SECRET = process.env.SESSION_SECRET ? Buffer.from(process.env.SESSION_SECRET) : randomBytes(32);
const SESSION_MS = 8 * 3600_000;
const MAX_SESSIONS = 10_000;
const STYLES = readFileSync(resolve(here, 'public/styles.css'));
const APP_JS = readFileSync(resolve(here, 'public/app.js'));
const loaded = (() => {
  try {
    return JSON.parse(readFileSync(CONFIG, 'utf8')) as {
      signals?: unknown;
      ssf?: { transmitter?: string; pollIntervalMs?: number };
    };
  } catch {
    return undefined;
  }
})();
const signalsOff = loaded?.signals === false;
const SSF = !signalsOff && loaded?.ssf?.transmitter ? loaded.ssf : undefined;

// The relying party is built on first use and again after a failure, so the demo starts (and is
// healthy) before the provider is reachable or the setup script has written the client secret.
let rpPromise: Promise<RelyingParty> | undefined;
/** Set once the relying party has been built with a pep section. The top bar then links the two pages. */
let pepOn = false;
function relyingParty(): Promise<RelyingParty> {
  rpPromise ??= loadRelyingParty().then((rp) => {
    pepOn = rp.pep != null;
    startReceiver(rp);
    return rp;
  }, (err: unknown) => {
    rpPromise = undefined;
    throw err;
  });
  return rpPromise;
}

async function loadRelyingParty(): Promise<RelyingParty> {
  const raw = JSON.parse(readFileSync(CONFIG, 'utf8')) as Record<string, unknown>;
  // An offline metadata document (the CI smoke test) stands in for discovery.
  if (process.env.OIDC_METADATA_FILE) {
    raw.metadataFile = process.env.OIDC_METADATA_FILE;
    delete raw.metadataUrl;
    delete raw.issuer;
  }
  // A loopback redirect follows the port this process listens on, which is the URI configure-iya-sts
  // registers. A public redirect is left as written.
  for (const key of ['redirectUri', 'redirect_uri', 'postLogoutRedirectUri', 'post_logout_redirect_uri']) {
    if (typeof raw[key] === 'string' && raw[key]) raw[key] = onPort(raw[key], PORT);
  }
  return RelyingParty.create(resolveConfig(raw, dirname(CONFIG)));
}

/** One received event, as the events tab draws it and the browser receives it. */
interface LoggedEvent {
  id: number;
  at: string;
  type: string;
  family: 'CAEP' | 'RISC' | 'SSF';
  ended: boolean;
  about: 'session' | 'stream';
  subject: string;
  members: Record<string, unknown>;
  jti: string;
}

interface Session {
  login: OidcLogin;
  expires: number;
  setId: string;
  account: string;
  signals: LoggedEvent[];
}
const sessions = new Map<string, Session>();
const accountSets = new Map<string, string[]>();
/** The states of callbacks already taken, until their transaction cookie would have expired. */
const consumedStates = new Map<string, number>();
const TXN_MS = 600_000;

/** Records a callback's state; false when it was already taken. Checked and recorded in one turn. */
function consumeState(state: string): boolean {
  const now = Date.now();
  if (consumedStates.size > 10_000) {
    for (const [key, until] of consumedStates) if (until <= now) consumedStates.delete(key);
  }
  const taken = consumedStates.get(state);
  if (taken !== undefined && taken > now) return false;
  consumedStates.set(state, now + TXN_MS);
  return true;
}

/**
 * States of a browser whose first account set a callback created, each with that set: the creating
 * callback's own state and every other state its `oidc_caep_risc_nodejs_txn` named. A callback with no live set whose
 * `oidc_caep_risc_nodejs_txn` names one of these while that set is still live is a second sign-in from the same browser
 * that finished at the same moment, and is not placed. Nothing here is ever used to reach a set.
 * Capped by count.
 */
const claimedStates = new Map<string, string>();

function claim(states: readonly string[], setId: string): void {
  for (const state of states) {
    claimedStates.delete(state);
    claimedStates.set(state, setId);
  }
  while (claimedStates.size > MAX_SESSIONS) claimedStates.delete(claimedStates.keys().next().value!);
}

/** Whether another sign-in from this browser already created its first account set, still live. */
function siblingPlaced(states: readonly string[]): boolean {
  return states.some((state) => {
    const setId = claimedStates.get(state);
    return setId !== undefined && accountSets.has(setId);
  });
}

/** Moves a live account set to a fresh id; the old id stops working at once. */
function renewSet(held: string): string {
  const setId = randomBytes(32).toString('base64url');
  const members = accountSets.get(held) ?? [];
  accountSets.set(setId, members);
  accountSets.delete(held);
  for (const x of members) {
    const s = sessions.get(x);
    if (s) s.setId = setId;
  }
  return setId;
}

function endSession(sid: string): void {
  const s = sessions.get(sid);
  sessions.delete(sid);
  // The relying party's cached tokens for this session go with it.
  void rpPromise?.then((rp) => rp.removeSession(sid)).catch((err: unknown) => {
    console.warn(`removing the cached tokens of a session failed: ${logged(err)}`);
  });
  if (!s) return;
  const set = accountSets.get(s.setId);
  if (set) {
    const left = set.filter((x) => x !== sid);
    if (left.length) accountSets.set(s.setId, left);
    else accountSets.delete(s.setId);
  }
}
const listeners = new Map<string, Set<ServerResponse>>();

function tell(sid: string, event: string, data: unknown, id?: number): void {
  for (const res of listeners.get(sid) ?? []) {
    res.write(`${id !== undefined ? `id: ${id}\n` : ''}event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    if (event === 'signed-out') res.end();
  }
  if (event === 'signed-out') listeners.delete(sid);
}

const shortType = (uri: string) => uri.replace(/^.*\/event-type\//, '');
const familyOf = (uri: string): LoggedEvent['family'] => (/\/caep\//.test(uri) ? 'CAEP' : /\/risc\//.test(uri) ? 'RISC' : 'SSF');
// The heading and the account list show the directory uid. The subject stays the protocol
// subject, which is what Shared Signals match. UserInfo is merged onto the login; its `username`
// claim is the uid, then `preferred_username`, then the access token's `username` claim.
const usernameOf = (login: OidcLogin): string | undefined => {
  const claim = login.claims?.username;
  if (typeof claim === 'string' && claim) return claim;
  return login.preferredUsername;
};
const who = (login: OidcLogin) => usernameOf(login) || login.email || login.subject;

function accessUsername(token: string): string | undefined {
  const payload = token.split('.')[1];
  if (!payload) return undefined;
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString()) as { username?: unknown };
    return typeof claims.username === 'string' && claims.username ? claims.username : undefined;
  } catch {
    return undefined;
  }
}

async function withUsername(rp: RelyingParty, login: OidcLogin, sid: string): Promise<OidcLogin> {
  let preferred = login.preferredUsername;
  let email = login.email;
  let name = login.name;
  let claims = login.claims;
  try {
    // The access token comes from the relying party's session cache, as any later call's would.
    const token = await rp.accessToken(sid);
    const info = await rp.userinfo(token.accessToken, login.subject, { tokenType: token.tokenType });
    if (typeof info.preferred_username === 'string' && info.preferred_username) preferred = info.preferred_username;
    if (!email && typeof info.email === 'string' && info.email) email = info.email;
    if (!name && typeof info.name === 'string' && info.name) name = info.name;
    claims = { ...login.claims, ...info };
  } catch (err) {
    // The sign-in still stands. The page shows the subject until a username is known.
    console.warn(`userinfo: ${(err as Error).message}`);
  }
  if (!preferred) preferred = accessUsername(login.accessToken);
  return {
    ...login,
    claims,
    ...(preferred ? { preferredUsername: preferred } : {}),
    ...(email ? { email } : {}),
    ...(name ? { name } : {}),
  };
}

const LOG_SIZE = 25;
let sequence = 0;
const verificationsAsked = new Map<string, string>();
let streamStatus: { status: string; reason?: unknown; at: string } | undefined;

function logFor(sid: string, entry: LoggedEvent): void {
  const s = sessions.get(sid);
  if (!s) return;
  s.signals.unshift(entry);
  s.signals.length = Math.min(s.signals.length, LOG_SIZE);
  tell(sid, 'signal', entry, entry.id);
}

let receiver: SignalsReceiver | undefined;
let receiverState = signalsOff
  ? 'not configured (signals are off)'
  : SSF ? 'starting' : 'not configured (no ssf block in the configuration file)';
// Accepted events, recorded from the handler installed before start() polls. type and jti only.
// The newest LIVE_EVENTS_MAX only: the list is for /live-status, and a long-running demo must not grow.
const LIVE_EVENTS_MAX = 100;
const liveEvents: Array<{ type: string; jti: string }> = [];
function startReceiver(rp: RelyingParty): void {
  if (rp.config.signals === false || !SSF || receiver) return;
  const r = new SignalsReceiver({
    transmitter: SSF.transmitter!,
    tls: rp.tls(),
    // A client-credentials token on every call, DPoP-bound with a proof when DPoP is in use.
    request: rp.signalsRequest('ssf.manage'),
    // An event that ends a session also drops that session's cached tokens.
    relyingParty: rp,
    description: `oidc-caep-risc-nodejs demo (${rp.config.clientId})`,
    ...(SSF.pollIntervalMs ? { pollIntervalMs: SSF.pollIntervalMs } : {}),
    onEndSessions: (ids: string[], event: SignalEvent) => {
      for (const sid of ids) {
        endSession(sid);
        tell(sid, 'signed-out', { type: shortType(event.type), reason: event.payload.reason_user ?? event.payload.reason_admin ?? event.payload.reason ?? null });
      }
      console.log(`ssf: ${shortType(event.type)} ended ${ids.length} local session(s)`);
    },
  });
  r.on('*', (event: SignalEvent) => {
    liveEvents.push({ type: event.type, jti: event.jti });
    if (liveEvents.length > LIVE_EVENTS_MAX) liveEvents.splice(0, liveEvents.length - LIVE_EVENTS_MAX);
    const entry: LoggedEvent = {
      id: ++sequence,
      at: new Date().toISOString(),
      type: event.type,
      family: familyOf(event.type),
      ended: event.ended,
      about: 'session',
      subject: [event.subject.person, event.subject.email, event.subject.idpSession && `IdP session ${event.subject.idpSession}`]
        .filter(Boolean).join(', '),
      members: event.payload,
      jti: event.jti,
    };
    if (event.type === EVENT.verification) {
      const asker = verificationsAsked.get(String(event.payload.state ?? ''));
      verificationsAsked.delete(String(event.payload.state ?? ''));
      if (asker) logFor(asker, { ...entry, about: 'stream' });
      console.log(`ssf: verification received${asker ? '' : ' (asked by no session here)'}`);
      return;
    }
    if (event.type === EVENT.streamUpdated) {
      streamStatus = { status: String(event.payload.status ?? ''), reason: event.payload.reason, at: entry.at };
      for (const sid of listeners.keys()) tell(sid, 'stream', streamStatus);
      return;
    }
    if (!event.ended) for (const sid of event.sessions) logFor(sid, entry);
  });
  receiver = r;
  r.start().then(() => {
    receiverState = `polling stream ${r.stream?.stream_id} at ${SSF.transmitter}`;
  }, (err: Error) => {
    // The page and /live-status show a fixed state; the reason is in the log only.
    receiverState = 'not running (the receiver did not start; see the demo\'s log)';
    receiver = undefined;
    console.warn(`ssf: the receiver did not start: ${logged(err)}`);
  });
}

// What an error becomes in the log: its stack, which starts with its message. Not the object: an
// OidcError also carries the provider's OAuth error, and its fields are not logged
// (CodeQL js/clear-text-logging).
const logged = (err: unknown) => (err instanceof Error ? (err.stack ?? err.message) : String(err));

// The one sentence a refused sign-in shows, per OidcError code. Literals only: the error's message
// and its provider error_description go to the log, never to the browser.
const REFUSAL_LABELS: Record<string, string> = {
  config: 'This application\'s sign-in configuration is incomplete.',
  discovery: 'The identity provider\'s metadata could not be read.',
  protocol: 'The identity provider refused the sign-in, or did not answer as expected.',
  validation: 'The sign-in response did not pass this application\'s checks.',
  signature: 'A token from the identity provider did not have a valid signature.',
  decryption: 'An encrypted token from the identity provider could not be decrypted.',
  ssf: 'The Shared Signals transmitter could not be reached.',
};
const signInRefusal = (err: unknown) =>
  (err instanceof OidcError && Object.hasOwn(REFUSAL_LABELS, err.code) ? REFUSAL_LABELS[err.code]! : 'The sign-in could not be completed.');

const esc = (s: unknown) => String(s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const mac = (value: string) => createHmac('sha256', SECRET).update(value).digest('base64url');

function sealed(value: unknown): string {
  const body = Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${body}.${mac(body)}`;
}

function unseal<T>(token: string | undefined): T | undefined {
  if (!token) return undefined;
  const [body, tag] = token.split('.');
  if (!body || !tag) return undefined;
  const want = Buffer.from(mac(body));
  const got = Buffer.from(tag);
  if (want.length !== got.length || !timingSafeEqual(want, got)) return undefined;
  try {
    return JSON.parse(Buffer.from(body, 'base64url').toString()) as T;
  } catch {
    return undefined;
  }
}

/** The account set's cookie. Unique to this demo: another demo on the same host keeps its own. */
const SET_COOKIE = 'oidc_caep_risc_nodejs_sid';
/** The outstanding transactions' cookie. */
const TXN_COOKIE = 'oidc_caep_risc_nodejs_txn';

function cookies(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) out[part.slice(0, eq).trim()] = decodeURIComponent(part.slice(eq + 1).trim());
  }
  return out;
}

// Secure on an https deployment and on localhost, which browsers treat as a secure context.
let secureCookies = true;

function cookie(name: string, value: string, opts: { path?: string; maxAge?: number }): string {
  return [`${name}=${encodeURIComponent(value)}`, `Path=${opts.path ?? '/'}`, 'HttpOnly', 'SameSite=Lax',
    ...(secureCookies ? ['Secure'] : []), ...(opts.maxAge !== undefined ? [`Max-Age=${opts.maxAge}`] : [])].join('; ');
}

function accountsOf(req: IncomingMessage): Array<{ sid: string; session: Session }> {
  return accountsOfSet(cookies(req)[SET_COOKIE]);
}

function accountsOfSet(setId: string | undefined): Array<{ sid: string; session: Session }> {
  const out: Array<{ sid: string; session: Session }> = [];
  for (const sid of (setId && accountSets.get(setId)) || []) {
    const session = sessions.get(sid);
    if (!session) continue;
    if (session.expires <= Date.now()) {
      endSession(sid);
      void receiver?.untrack(sid);
      continue;
    }
    out.push({ sid, session });
  }
  return out;
}

function accountOf(req: IncomingMessage, account: string): { sid: string; session: Session } | undefined {
  return accountsOf(req).find((x) => x.session.account === account);
}

const samePerson = (a: OidcLogin, b: OidcLogin) => a.issuer === b.issuer && a.subject === b.subject;

function send(res: ServerResponse, status: number, body: string | Buffer, headers: Record<string, string | string[]> = {}): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ...headers,
  });
  res.end(body);
}

/** The PEP pages for an account: scoped to it, so a tab asks for the person it shows. */
const protectedBase = (session?: Session) => (session ? `/u/${session.account}` : '');

function siteHeader(session?: Session): string {
  const links = ['<a href="/">Demo home</a>'];
  const at = protectedBase(session);
  if (pepOn) links.push(`<a href="${at}/attribute-protected">Attribute-protected</a>`, `<a href="${at}/orders/42">Order 42</a>`);
  const menu = session
    ? `<details class="acct-menu"><summary>${esc(who(session.login))}</summary><a role="menuitem" href="/login?add=1">Sign in with another account</a><form method="post" action="/logout"><button type="submit" role="menuitem">Sign out</button></form></details>`
    : '';
  return `<header class="topbar"><a class="brand" href="/">oidc-caep-risc-nodejs demo</a><nav class="site-nav" aria-label="Demo">${links.join('')}</nav>${menu}</header>`;
}

function page(title: string, body: string, session?: Session): string {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title><link rel="stylesheet" href="/styles.css"></head>
<body>${siteHeader(session)}<main>
${body}
</main><footer>A traditional web application signing in with OpenID Connect through <a href="https://www.npmjs.com/package/oidc-caep-risc-nodejs">oidc-caep-risc-nodejs</a>.</footer></body>
</html>
`;
}

function member(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') {
    const values = Object.values(value as Record<string, unknown>);
    if (values.length && values.every((v) => typeof v === 'string')) return values.join(' / ');
    return JSON.stringify(value);
  }
  return String(value);
}

function logItem(e: LoggedEvent): string {
  const members = Object.entries(e.members)
    .filter(([k]) => k !== 'subject')
    .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(member(v))}</td></tr>`).join('');
  const outcome = e.about === 'stream' ? 'about the stream: the verification this session asked for' : e.ended ? 'ended this session' : 'recorded; this session continues';
  return `<li class="log-item" data-id="${e.id}">
  <div class="log-top"><span class="badge ${e.family.toLowerCase()}">${e.family}</span> <strong>${esc(shortType(e.type))}</strong> <time>${esc(e.at)}</time></div>
  <p class="log-outcome${e.ended ? ' ended' : ''}">${esc(outcome)}</p>
  ${e.subject ? `<p><small>Subject: ${esc(e.subject)}</small></p>` : ''}
  ${members ? `<table class="facts members">${members}</table>` : ''}
  <p><small>jti ${esc(e.jti)}</small></p>
</li>`;
}

function eventsPanel(base: string, session: Session, notice?: string): string {
  const stream = receiver?.stream;
  const delivered = (stream?.events_delivered ?? []) as string[];
  const lastId = session.signals[0]?.id ?? 0;
  return `<section class="card">
<h2>Shared Signals stream</h2>
${notice ? `<p class="notice">${esc(notice)}</p>` : ''}
<table class="facts">
<tr><th>Receiver</th><td>${esc(receiverState)}</td></tr>
<tr><th>Stream status</th><td id="stream-status">${esc(streamStatus ? `${streamStatus.status} (${streamStatus.at})` : 'enabled')}</td></tr>
${stream ? `<tr><th>Stream</th><td>${esc(stream.stream_id)}<br><small>poll delivery (RFC 8936) at ${esc(stream.delivery?.endpoint_url)}</small></td></tr>
<tr><th>Authentication</th><td>Bearer access token from the client credentials grant (ssf.manage)</td></tr>
<tr><th>Delivers</th><td>${delivered.map((t) => `<span class="badge ${familyOf(t).toLowerCase()}">${familyOf(t)}</span> ${esc(shortType(t))}`).join('<br>') || '(nothing yet)'}</td></tr>` : ''}
<tr><th>Ends this session on</th><td>session-revoked, account-disabled, account-purged, credential-compromise, sessions-revoked</td></tr>
</table>
${stream ? `<form method="post" action="${base}/signals/verify" class="inline" id="verify-form"><button type="submit">Request verification event</button></form>` : ''}
</section>
<section class="card">
<h2>Event log</h2>
<p><small>The CAEP and RISC events about this session or its person, newest first, and the verification events this session asked for. Each appears here within moments of the receiver getting it: <span id="live-state">connecting…</span></small></p>
<ol class="log" id="log" data-last-id="${lastId}">${session.signals.map((e) => logItem(e)).join('')}</ol>
<p class="empty" id="log-empty"${session.signals.length ? ' hidden' : ''}>No CAEP or RISC event about this session yet. At the identity provider, change this person's password (credential-change), sign them out (session-revoked), or disable them (account-disabled), and watch this tab.</p>
<form method="post" action="${base}/signals/clear" class="inline"><button type="submit" class="secondary">Clear this session's log</button></form>
</section>`;
}

function accountBar(accounts: Array<{ session: Session }>, current: Session): string {
  const items = accounts.map(({ session: a }) => a === current
    ? `<li aria-current="true"><strong>${esc(who(a.login))}</strong></li>`
    : `<li><a href="/u/${esc(a.account)}/">${esc(who(a.login))}</a></li>`).join('');
  return `<nav class="accounts" aria-label="Accounts in this browser">
<span class="accounts-label">Signed in here:</span> <ul>${items}</ul>
<a class="button small" href="/login?add=1">Add another account</a>
${accounts.length > 1 ? '<form method="post" action="/logout" class="inline"><button type="submit" class="secondary small">Sign out of all accounts</button></form>' : ''}
</nav>`;
}

function claimRows(login: OidcLogin): string {
  const claims = login.claims;
  const rows: Array<[string, string]> = [];
  const shownUser = usernameOf(login);
  if (shownUser) rows.push(['Username', shownUser]);
  rows.push(['Subject', login.subject], ['Issuer', login.issuer]);
  if (login.email) rows.push(['Email', login.email]);
  if (login.name) rows.push(['Name', login.name]);
  if (login.sid) rows.push(['Provider session', login.sid]);
  if (typeof claims.auth_time === 'number') rows.push(['Authenticated', new Date(claims.auth_time * 1000).toISOString()]);
  if (claims.acr) rows.push(['acr', String(claims.acr)]);
  if (Array.isArray(claims.amr)) rows.push(['amr', claims.amr.map(String).join(', ')]);
  return rows.map(([name, value]) => `<tr><th>${esc(name)}</th><td>${esc(value)}</td></tr>`).join('');
}

/** The same object GET /live-status puts under pep, or nothing when no PEP is configured. */
function pepForPage(rp: RelyingParty | undefined): unknown {
  if (!rp?.pep) return undefined;
  try {
    return rp.pep.status();
  } catch (err) {
    console.warn(`pep status: ${logged(err)}`);
    return { error: 'status could not be read' };
  }
}

function home(session: Session | undefined, rp: RelyingParty | undefined, problem?: string, tab: Tab = 'identity', notice?: string,
  accounts: Array<{ session: Session }> = [], gone?: string): string {
  if (session) {
    const base = `/u/${session.account}`;
    const l = session.login;
    const identity = `<table class="facts">${claimRows(l)}</table>
<p><small>The access token and the refresh token stay in this process. This page does not show them.</small></p>`;
    const count = session.signals.length;
    const enforced = pepOn
      ? `<p><a href="${base}/attribute-protected">Attribute-protected</a> <a href="${base}/orders/42">Order 42</a></p>`
      : '';
    const panel = tab === 'events' ? eventsPanel(base, session, notice) : tab === 'pep' ? policyPanel(pepForPage(rp)) : identity;
    return page('Signed in', `<h1>Signed in as ${esc(who(l))}</h1>
${enforced}
${accountBar(accounts, session)}
${gone ? `<p class="notice">${esc(gone)}</p>` : ''}
${tabs(base, tab, count)}
<p id="signal-banner" class="problem" hidden></p>
<p id="signal-toast" class="notice" hidden></p>
<div role="tabpanel" id="panel" data-base="${base}" data-tab="${tab}" data-last-id="${session.signals[0]?.id ?? 0}">${panel}</div>
<form method="post" action="${base}/logout" class="inline"><button type="submit">Sign out of this account</button></form>
<script src="/app.js"></script>`, session);
  }
  return page('Sign in', `<h1>Sign in with OpenID Connect</h1>
${problem ? `<p class="problem">${esc(problem)}</p>` : ''}
<p>This application is a confidential client${rp ? ` of ${esc(rp.metadata.issuer)}` : ''}. It sends the browser to the authorization endpoint
(Authorization Code, PKCE S256, <code>client_secret_basic</code>) and takes the tokens on the back channel.
The scopes are the same ones <code>oidc-caep-client</code> asks for.</p>
<p class="buttons"><a class="button primary" href="/login">Sign in with OpenID Connect</a></p>`);
}

interface Pending {
  txns: Transaction[];
  /** The account set the sign-in started from (renewed by /login), or the one a callback of this browser created. */
  set?: string;
}

function sameState(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? '/', 'http://demo.invalid');
  const method = req.method ?? 'GET';

  if (url.pathname === '/healthz') return send(res, 200, 'ok', { 'content-type': 'text/plain' });
  if (url.pathname === '/live-status' && method === 'GET') {
    const accounts = accountsOf(req);
    let pepStatus: unknown;
    try {
      const party = await relyingParty();
      if (party.pep) pepStatus = await Promise.resolve(party.pep.status());
    } catch (err) {
      console.warn(`relying party not ready: ${logged(err)}`);
    }
    const body = {
      signedIn: accounts.length > 0,
      subject: accounts[0] ? who(accounts[0].session.login) : null,
      receiver: receiverState,
      events: liveEvents.map((event) => ({ type: event.type, jti: event.jti })),
      ...(pepStatus !== undefined ? { pep: pepStatus } : {}),
    };
    return send(res, 200, JSON.stringify(body), { 'content-type': 'application/json; charset=utf-8' });
  }
  if (url.pathname === '/styles.css') return send(res, 200, STYLES, { 'content-type': 'text/css; charset=utf-8', 'cache-control': 'max-age=300' });
  if (url.pathname === '/app.js') return send(res, 200, APP_JS, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'max-age=300' });

  const scoped = /^\/u\/([A-Za-z0-9_-]{6,32})(\/.*)?$/.exec(url.pathname);
  const hereAccount = scoped ? accountOf(req, scoped[1] ?? '') : undefined;
  const sub = scoped ? (scoped[2] ?? '/') : undefined;

  if (scoped && !hereAccount) {
    if (sub === '/api/signals') return send(res, 401, JSON.stringify({ signedIn: false }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
    if (sub === '/events') return send(res, 204, '');
    res.writeHead(303, { location: '/?gone=1', 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (hereAccount && sub === '/events' && method === 'GET') {
    const sid = hereAccount.sid;
    res.writeHead(200, {
      'content-type': 'text/event-stream', 'cache-control': 'no-store', 'x-accel-buffering': 'no', 'referrer-policy': 'no-referrer',
    });
    const after = Number(req.headers['last-event-id'] ?? url.searchParams.get('after') ?? 0) || 0;
    res.write('retry: 2000\n\n');
    for (const e of [...hereAccount.session.signals].reverse()) if (e.id > after) res.write(`id: ${e.id}\nevent: signal\ndata: ${JSON.stringify(e)}\n\n`);
    if (streamStatus) res.write(`event: stream\ndata: ${JSON.stringify(streamStatus)}\n\n`);
    const set = listeners.get(sid) ?? new Set<ServerResponse>();
    set.add(res);
    listeners.set(sid, set);
    const keepAlive = setInterval(() => res.write(': keep-alive\n\n'), 20_000);
    req.on('close', () => {
      clearInterval(keepAlive);
      set.delete(res);
      if (!set.size) listeners.delete(sid);
    });
    return;
  }

  if (hereAccount && sub === '/api/signals' && method === 'GET') {
    const session = hereAccount.session;
    const after = Number(url.searchParams.get('after') ?? 0) || 0;
    const events = [...session.signals].reverse().filter((e) => e.id > after);
    return send(res, 200, JSON.stringify({ signedIn: true, events, lastId: session.signals[0]?.id ?? after, streamStatus: streamStatus ?? null }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
  }

  if (url.pathname === '/' && method === 'GET') {
    const first = accountsOf(req)[0];
    if (first) {
      const carried = url.searchParams.get('gone') ? '?gone=1' : url.searchParams.get('again') ? '?again=1' : '';
      res.writeHead(303, { location: `/u/${first.session.account}/${carried}`, 'cache-control': 'no-store' });
      res.end();
      return;
    }
  }

  if ((url.pathname === '/' || (hereAccount && sub === '/')) && method === 'GET') {
    const session = hereAccount?.session;
    let rp: RelyingParty | undefined;
    let problem: string | undefined;
    try {
      rp = await relyingParty();
    } catch (err) {
      console.warn(`relying party not ready: ${logged(err)}`);
      problem = 'The relying party is not configured yet (the reason is in the demo\'s log). Run the setup script (npm run configure-iya-sts).';
    }
    const tab = chosenTab(url.searchParams.get('tab'));
    const notice = url.searchParams.get('verify') === 'sent'
      ? 'Asked for a verification event; it shows in the log within a few seconds.'
      : url.searchParams.get('verify') === 'failed' ? 'The identity provider refused the verification request; see the demo\'s log.' : undefined;
    const gone = url.searchParams.get('gone') ? 'The account you opened is no longer signed in here.'
      : url.searchParams.get('again') ? 'Another sign-in in this browser finished at the same moment, and this one was not kept. Sign in again to add that person.' : undefined;
    return send(res, 200, home(session, rp, gone && !session ? gone : problem, tab, notice, accountsOf(req), gone), session ? {
      'content-security-policy': "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    } : {});
  }

  if (url.pathname === '/login' && method === 'GET') {
    const rp = await relyingParty();
    const again = url.searchParams.get('account') ? accountOf(req, url.searchParams.get('account')!) : undefined;
    const add = url.searchParams.get('add') === '1';
    const hint = again ? (again.session.login.preferredUsername || again.session.login.email) : undefined;
    const request = await rp.authorize({
      ...(add || again ? { prompt: 'login' } : {}),
      ...(hint ? { loginHint: hint } : {}),
      ...(again ? { expectedSub: again.session.login.subject } : {}),
    });
    const before = unseal<Pending>(cookies(req)[TXN_COOKIE])?.txns ?? [];
    const setNow = cookies(req)[SET_COOKIE];
    // The browser's live set gets a fresh id before anyone signs in to it (see ACCOUNT SETS above).
    const set = setNow && accountSets.has(setNow) ? renewSet(setNow) : undefined;
    const txns = [request, ...before].slice(0, 3).map(({ url: _url, ...txn }) => txn);
    const setCookies = [cookie(TXN_COOKIE, sealed({ txns, ...(set ? { set } : {}) }), { maxAge: 600 })];
    if (set) {
      const longest = Math.max(...(accountSets.get(set) ?? []).map((x) => sessions.get(x)?.expires ?? 0));
      setCookies.push(cookie(SET_COOKIE, set, { maxAge: Math.max(0, Math.floor((longest - Date.now()) / 1000)) }));
    }
    res.writeHead(302, { location: request.url, 'set-cookie': setCookies, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
    res.end();
    return;
  }

  if (url.pathname === '/callback' && method === 'GET') {
    const rp = await relyingParty();
    const pending = unseal<Pending>(cookies(req)[TXN_COOKIE]);
    const state = url.searchParams.get('state') ?? '';
    const txn = pending?.txns.find((t) => sameState(t.state, state));
    // Only this sign-in's transaction leaves the cookie: another tab's is still outstanding.
    const left = (pending?.txns ?? []).filter((t) => t !== txn);
    const pendingWith = (set: string | undefined) => left.length
      ? cookie(TXN_COOKIE, sealed({ txns: left, ...(set ? { set } : {}) }), { maxAge: 600 })
      : cookie(TXN_COOKIE, '', { maxAge: 0 });
    // The session id whose tokens the relying party has cached, until a session holds them.
    let cached: string | undefined;
    try {
      if (!txn) throw new OidcError('validation', 'this callback is not a sign-in this browser started');
      if (!consumeState(txn.state)) throw new OidcError('validation', 'this sign-in was already completed');
      if (sessions.size >= MAX_SESSIONS) {
        for (const [k, s] of sessions) if (s.expires <= Date.now()) endSession(k);
      }
      if (sessions.size >= MAX_SESSIONS) throw new Error('too many sessions');
      // The session id is chosen first: the relying party caches the sign-in's tokens under it.
      const sid = randomBytes(32).toString('base64url');
      cached = sid;
      const login = await withUsername(rp, await rp.complete(url.searchParams, txn, { session: sid }), sid);
      const until = Date.now() + SESSION_MS;
      // From here to the receiver calls there is no await, so no other callback changes the sets
      // between this look at them and the write.
      const states = (pending?.txns ?? []).map((t) => t.state);
      const setNow = cookies(req)[SET_COOKIE];
      // The browser's set, only when its cookie is the set this sign-in started from (or a callback of
      // this browser created since): a set id planted in between is not merged into.
      const live = pending?.set && setNow === pending.set && accountSets.has(pending.set) ? pending.set : undefined;
      if (!live && siblingPlaced(states)) {
        // Another sign-in from this browser created its first set a moment ago and this callback did
        // not see it yet. The browser keeps that one; this person is not signed in here.
        claimedStates.delete(txn.state);
        cached = undefined;
        void rp.removeSession(sid).catch((err: unknown) => {
          console.warn(`removing the cached tokens of a sign-in not kept failed: ${logged(err)}`);
        });
        console.log(`sign-in of ${who(login)} not kept: another sign-in in the same browser finished at the same moment`);
        res.writeHead(303, { location: '/?again=1', 'set-cookie': pendingWith(pending?.set), 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
        res.end();
        return;
      }
      if (!live && setNow && accountSets.has(setNow)) {
        // The browser holds a set this sign-in did not start from: planted, or changed by a sign-in
        // started at the same moment. It is neither joined nor replaced.
        throw new OidcError('validation', 'this browser\'s accounts changed while the sign-in was under way');
      }
      const setId = live ?? randomBytes(32).toString('base64url');
      // The browser's first set: its other outstanding states are claimed, so a callback of theirs
      // that finishes before this response reaches the browser is not placed in a second set.
      if (!live) claim(states, setId);
      const accounts = accountsOfSet(live);
      const existing = accounts.find((a) => samePerson(a.session.login, login));
      const account = existing?.session.account ?? randomBytes(9).toString('base64url');
      const order = (live ? accountSets.get(live) ?? [] : []).map((x) => (x === existing?.sid ? sid : x));
      if (!order.includes(sid)) order.push(sid);
      if (existing) endSession(existing.sid);
      accountSets.set(setId, order);
      sessions.set(sid, { login, expires: until, signals: [], setId, account });
      cached = undefined;
      if (existing) {
        await receiver?.untrack(existing.sid);
        tell(existing.sid, 'replaced', {});
      }
      try {
        await receiver?.track(trackedFromLogin(sid, login, new Date(until)));
      } catch (err) {
        // A session the receiver does not follow could not be revoked: its tokens go, and the
        // sign-in fails, rather than leave cached tokens nothing would remove.
        endSession(sid);
        await rp.removeSession(sid);
        throw err;
      }
      console.log(`signed in ${who(login)} (${login.subject}); ${order.length} account(s) in this browser`);
      const longest = Math.max(...order.map((x) => sessions.get(x)?.expires ?? 0));
      res.writeHead(303, {
        location: `/u/${account}/`,
        'set-cookie': [pendingWith(setId), cookie(SET_COOKIE, setId, { maxAge: Math.floor((longest - Date.now()) / 1000) })],
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      });
      res.end();
    } catch (err) {
      if (cached) {
        void rp.removeSession(cached).catch((e: unknown) => {
          console.warn(`removing the cached tokens of a refused sign-in failed: ${logged(e)}`);
        });
      }
      console.warn(`sign-in refused${err instanceof OidcError ? ` (${err.code})` : ''}: ${logged(err)}`);
      send(res, 400, page('Sign-in failed', `<h1>Sign-in failed</h1><p class="problem">${esc(signInRefusal(err))} The reason is in this application's log.</p><p><a href="/">Start again</a></p>`), { 'set-cookie': pendingWith(pending?.set) });
    }
    return;
  }

  if (hereAccount && sub === '/signals/verify' && method === 'POST') {
    let outcome = 'failed';
    const sid = hereAccount.sid;
    if (receiver?.stream) {
      try {
        const state = randomBytes(12).toString('base64url');
        verificationsAsked.set(state, sid);
        if (verificationsAsked.size > 1000) verificationsAsked.delete(verificationsAsked.keys().next().value!);
        await receiver.verify(state);
        outcome = 'sent';
      } catch (err) {
        console.warn(`ssf: verification request refused: ${(err as Error).message}`);
      }
    }
    if (String(req.headers.accept ?? '').includes('application/json')) {
      return send(res, outcome === 'sent' ? 202 : 502, JSON.stringify({ outcome }), { 'content-type': 'application/json', 'cache-control': 'no-store' });
    }
    res.writeHead(303, { location: `/u/${hereAccount.session.account}/?tab=events&verify=${outcome}`, 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (hereAccount && sub === '/signals/clear' && method === 'POST') {
    hereAccount.session.signals = [];
    res.writeHead(303, { location: `/u/${hereAccount.session.account}/?tab=events`, 'cache-control': 'no-store' });
    res.end();
    return;
  }

  const scopedOrder = hereAccount && sub ? /^\/orders\/([^/]+)$/.exec(sub) : null;
  if (hereAccount && (sub === '/attribute-protected' || scopedOrder)) {
    return enforced(req, res, hereAccount.session, scopedOrder ? 'order' : 'attribute', scopedOrder?.[1] ? decodeURIComponent(scopedOrder[1]) : 'attr1');
  }

  if (hereAccount && sub === '/logout' && method === 'POST') {
    endSession(hereAccount.sid);
    await receiver?.untrack(hereAccount.sid);
    tell(hereAccount.sid, 'signed-out', {});
    res.writeHead(303, { location: '/', 'cache-control': 'no-store' });
    res.end();
    return;
  }

  if (url.pathname === '/logout' && method === 'POST') {
    for (const { sid } of accountsOf(req)) {
      endSession(sid);
      await receiver?.untrack(sid);
      tell(sid, 'signed-out', {});
    }
    res.writeHead(303, { location: '/', 'set-cookie': cookie(SET_COOKIE, '', { maxAge: 0 }), 'cache-control': 'no-store' });
    res.end();
    return;
  }

  const order = /^\/orders\/([^/]+)$/.exec(url.pathname);
  if (url.pathname === '/attribute-protected' || order) {
    // Unscoped: the browser's one account. With several, which one is meant is the tab's to say, so
    // the page lists each account's own URL rather than deciding for one of them.
    const accounts = accountsOf(req);
    if (accounts.length > 1) {
      const items = accounts.map(({ session: a }) => `<li><a href="/u/${esc(a.account)}${esc(url.pathname)}">${esc(who(a.login))}</a></li>`).join('');
      return send(res, 300, page('Choose an account', `<h1>Choose an account</h1><p>Several people are signed in here. Open this page as one of them:</p><ul>${items}</ul>`, accounts[0]!.session));
    }
    return enforced(req, res, accounts[0]?.session, order ? 'order' : 'attribute', order?.[1] ? decodeURIComponent(order[1]) : 'attr1');
  }

  send(res, 404, page('Not found', '<h1>Not found</h1>'));
}

/** GET (and HEAD) is read; any other method on an order is write. Signed out is 401, before the PEP. */
async function enforced(req: IncomingMessage, res: ServerResponse, session: Session | undefined,
  kind: 'attribute' | 'order', id: string): Promise<void> {
  if (!session) {
    send(res, 401, page('Sign in first', '<h1>Sign in first</h1><p><a href="/login">Sign in</a></p>'));
    return;
  }
  let party: RelyingParty | undefined;
  try {
    party = await relyingParty();
  } catch (err) {
    console.warn(`relying party not ready: ${logged(err)}`);
  }
  if (!party?.pep) {
    send(res, 403, page('Not allowed', '<h1>Not allowed</h1><p>No decision could be asked for.</p>', session));
    return;
  }
  const method = req.method ?? 'GET';
  const action = kind === 'order' && method !== 'GET' && method !== 'HEAD' ? 'write' : 'read';
  const access = kind === 'order'
    ? { action, resourceType: 'order', resourceId: id }
    : { action: 'read', resourceType: 'attribute-protected', resourceId: 'attr1' };
  const decision = await party.decide(session.login, access);
  const status = decision.httpStatus();
  if (decision.isPermit()) {
    if (kind === 'order') {
      send(res, status, page(`Order ${id}`, `<h1>Order ${esc(id)}</h1><p>The PEP permitted <code>${esc(action)}</code>.</p>`, session));
    } else {
      send(res, status, page('Allowed', '<h1>Allowed</h1><p>The PEP permitted it: your attr1 is abc123.</p>', session));
    }
    return;
  }
  send(res, status, page('Not allowed', '<h1>Not allowed</h1>', session));
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err: Error) => {
    // The stack goes to the log (see `logged`); the page shows a fixed sentence, never the message.
    console.error(`request failed: ${logged(err)}`);
    if (!res.headersSent) send(res, 500, page('Error', '<h1>Something went wrong</h1><p class="problem">This request could not be completed. The reason is in this application\'s log.</p><p><a href="/">Home</a></p>'));
    else res.end();
  });
});

try {
  const config = JSON.parse(readFileSync(CONFIG, 'utf8')) as { redirectUri?: string };
  const redirect = new URL(config.redirectUri ?? 'http://localhost/');
  secureCookies = redirect.protocol === 'https:' || redirect.hostname === 'localhost' || redirect.hostname === '127.0.0.1';
} catch (err) {
  console.warn(`cannot read ${CONFIG}: ${(err as Error).message}`);
}

server.listen(PORT, () => console.log(`oidc-caep-risc-nodejs demo on port ${PORT}, configuration ${CONFIG}`));
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    receiver?.stop();
    const finish = () => { server.close(() => process.exit(0)); };
    if (!rpPromise) { finish(); return; }
    // The receiver stops first, then the PEP, the same order the Java demo uses.
    void rpPromise.then((party) => party.pep?.stop()).finally(finish);
  });
}
