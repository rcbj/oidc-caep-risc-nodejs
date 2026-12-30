// A Shared Signals receiver for a server-side application (OpenID SSF 1.0, RFC 8936 poll delivery):
// the application's one stream carries CAEP and RISC events about every person who uses it, and each
// event is turned into the application's own sessions to end.
//
//   start()       finds the transmitter, finds this application's poll stream or creates it, and polls;
//   track()       after a sign-in: this local session belongs to this person and this provider session;
//   untrack()     after a sign-out;
//   onEndSessions the application's callback: these local sessions must end now;
//   on(type)      the application's handler for an event type.
//
// Authentication is the application's choice: `request`, from RelyingParty.signalsRequest(), which
// sends a client-credentials token (scope ssf.manage) with a DPoP proof when the token is DPoP-bound;
// headers of its own; or a TLS client certificate. Every SET is verified — signature against the
// transmitter's JWKS, iss, aud, typ — before anything acts on it, and acknowledged only once handled.

import { trimTrailingSlashes, wellKnownUrls } from '../discovery.ts';
import { OidcError } from '../errors.ts';
import { send, type HttpAnswer, type TlsOptions } from '../http.ts';
import { POLICIES_CHANGED_EVENT, wantsEvents } from '../pep-subject.ts';
import { DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, DEFAULT_TOKEN_REMOVING_EVENTS, EVENT, subjectOf, type SubjectRef } from './events.ts';
import { verifyCompactJws, type Jwk } from './jws.ts';
import { MemorySessionIndex, type SessionIndex, type TrackedSession } from './session-index.ts';

const POLL_METHOD = 'urn:ietf:rfc:8936';

/** One verified event, as handed to the application. */
export interface SignalEvent {
  /** The event type URI. */
  type: string;
  /** The event's own members (`initiating_entity`, `reason_admin`, `credential_type`, ...). */
  payload: Record<string, unknown>;
  /** Who and what it is about. */
  subject: SubjectRef;
  /** The SET's `jti`. */
  jti: string;
  iat?: number | undefined;
  txn?: string | undefined;
  /** The local sessions it names, whether or not they were ended. */
  sessions: string[];
  /** Whether the receiver ended them (the type is in `endOn`). */
  ended: boolean;
}

export interface SignalsReceiverOptions {
  /** The transmitter's issuer. Its configuration is read from `/.well-known/ssf-configuration`. */
  transmitter: string;
  /** TLS for every call: `ca` to trust, and `cert` + `key` to present (mutual TLS). */
  tls?: TlsOptions;
  /**
   * Extra headers for every call, for example `authorization: Bearer …` from
   * {@link RelyingParty.clientCredentials}. Called with the method and URL of the call.
   */
  headers?: (call: { method: string; url: string }) => Record<string, string> | Promise<Record<string, string>>;
  /**
   * Sends every call instead of a plain HTTPS request. {@link RelyingParty.signalsRequest} returns one
   * that adds the application's access token, and a DPoP proof (with a nonce retry) when it is DPoP-bound.
   */
  request?: (method: string, url: string, init: { headers: Record<string, string>; body?: string }) => Promise<HttpAnswer>;
  /**
   * The relying party whose session cache holds the tokens of the local sessions. When an event ends
   * sessions, and on {@link SignalsReceiver.untrack}, their cached tokens are removed too. When it
   * has a PEP that wants policy events, the receiver asks for that event, names the application as
   * an opaque subject, and reports whether the stream carries the event.
   */
  relyingParty?: {
    removeSession(session: string): unknown;
    /** The token cache's absolute lifetime in milliseconds, 0 when off: part of a retry item's deadline. */
    readonly absoluteLifetime?: number;
    /**
     * Removes the session's tokens only if they are `subject`'s (see
     * {@link RelyingParty.removeSessionOf}). Used when present; a relying party without it gets
     * {@link removeSession}.
     */
    removeSessionOf?(session: string, subject: string): Promise<boolean>;
    /** See {@link RelyingParty.sessionSignInMarker}. */
    sessionSignInMarker?(session: string): Promise<string | undefined>;
    /** See {@link RelyingParty.removeUnreadableSession}. */
    removeUnreadableSession?(session: string, marker: string): Promise<boolean>;
    pep?: {
      config(): { mode?: string; permitCacheMs?: number; application?: string };
      onPolicyEvent(payload: unknown): unknown;
      setEventStream(state: string): void;
    } | null;
    config?: { ssf?: { addSubjects?: boolean } };
  };
  /**
   * Tell the transmitter which people this application follows (SSF Add Subject and Remove Subject).
   * Default true. `false` here, or `ssf.addSubjects: false` on the relying party, turns the calls off.
   * A refusal is reported once and does not fail the sign-in.
   */
  addSubjects?: boolean;
  /** Where a subject call's refusal is reported. Default: the receiver's log. A throw here is swallowed. */
  onError?: (line: string) => void;
  /** The event types to ask for. Default: the CAEP session and credential events and the RISC account events. */
  eventsRequested?: readonly string[];
  /** The event types that end the matching local sessions. */
  endOn?: readonly string[];
  /**
   * The event types that remove the matching sessions' cached tokens from `relyingParty`'s store,
   * through the store, so every process that shares it sees the removal. Default
   * {@link DEFAULT_TOKEN_REMOVING_EVENTS}: every ending event, and CAEP credential-change and
   * token-claims-change. An ending event always removes them too. RISC identifier-changed is opt-in:
   * add it here and to `eventsRequested`, which does not ask for it by default.
   */
  removeTokensOn?: readonly string[];
  /** Called with the local sessions an event ends. End them in the application's session store. */
  onEndSessions: (localIds: string[], event: SignalEvent) => void | Promise<void>;
  /** The session index. The default is this process's memory. */
  sessionIndex?: SessionIndex;
  /** A description of the stream, shown at the transmitter. */
  description?: string;
  /** How long to wait between polls when nothing was waiting, in milliseconds. Default 5000. */
  pollIntervalMs?: number;
  /** At most this many SETs per poll. Default 50. */
  maxEvents?: number;
  /**
   * How long a SET whose token removal keeps failing (a store or key error) is left unacknowledged,
   * for the transmitter to deliver again, in milliseconds from its first failure. After it, the SET
   * is refused and its events go on this receiver's retry list instead. Default 900000 (15 minutes).
   */
  retryWindowMs?: number;
  /** The most events (and evicted sessions) held for retry; the oldest is dropped, and logged, beyond it. Default 10000. */
  retryListSize?: number;
  /**
   * The most SETs whose first failure is remembered while they wait inside retryWindowMs. One pushed
   * out by newer failures is treated as past the window when it fails again: refused and retry-listed,
   * never given a new window. Default 10000.
   */
  failureTrackSize?: number;
  /** The default session index's size bound. Default 100000. */
  sessionIndexSize?: number;
  /**
   * How long after a SET's `iat` a session may have been created and still be ended when the event is
   * re-applied from the retry list, in milliseconds. Transmitter and client clocks can differ, and
   * signing a re-sign-in out once more is the safer error than missing a revocation. Default 60000;
   * `0` turns the tolerance off.
   */
  retryClockSkewMs?: number;
  /** The clock, in milliseconds. Default Date.now. */
  now?: () => number;
  /** Where the receiver logs. Default console. */
  log?: Pick<Console, 'info' | 'warn' | 'error'>;
}

interface Configuration {
  issuer: string;
  jwks_uri: string;
  configuration_endpoint: string;
  verification_endpoint?: string;
  add_subject_endpoint?: string;
  remove_subject_endpoint?: string;
  delivery_methods_supported?: string[];
}

interface PepView {
  config(): { mode?: string; permitCacheMs?: number; application?: string };
  onPolicyEvent(payload: unknown): unknown;
  setEventStream(state: string): void;
}

interface StreamConfig {
  stream_id: string;
  aud?: string | string[];
  delivery?: { method?: string; endpoint_url?: string };
  events_delivered?: string[];
  events_requested?: string[];
}

/** Whether a removal failed because the entry cannot be read here (a key this process lacks, a provider failure). */
function unreadable(err: unknown): boolean {
  return err instanceof OidcError && err.code === 'cache_key_unavailable';
}

/** How many applied SETs are remembered, to recognise a redelivery. */
const APPLIED_JTIS = 10_000;

/** At most this many retry-list items per pass, and at most this long. */
const RETRY_BUDGET_ITEMS = 100;
const RETRY_BUDGET_MS = 2_000;

/** A SET that could not be applied now (a store or key error) and must come back: no ack, no setErrs. */
class RetryLater extends Error {}

/**
 * Sessions whose cached entries this process could not read when a SET first failed, each with the
 * entry's sign-in marker then. Past the window, the retry deletes those (and only while their marker
 * is the same); a newer sign-in, or an entry not captured, is kept.
 */
interface Captured {
  /**
   * Whether the person's sessions could be listed when the capture was taken. Until they could, the
   * capture is missing: the retry keeps the SET pending, and the first listing that succeeds becomes
   * the capture. Once listed, an unreadable entry not in `markers` is a newer sign-in, and is kept.
   */
  listed: boolean;
  /** Local id to the sign-in marker its entry carried then. */
  markers: Map<string, string>;
  /**
   * Local ids of unreadable entries whose marker could not be read when they were listed (or that
   * this relying party cannot read markers for): the item stays pending, and the marker is read again.
   */
  unrecorded: Set<string>;
}

const newCapture = (): Captured => ({ listed: false, markers: new Map(), unrecorded: new Set() });

/** A retry item's lifetime beyond the window and the sessions' lifetime. */
const RETRY_DEADLINE_SLACK_MS = 60_000;
/** The sessions' lifetime a retry deadline counts when the token cache's absolute lifetime is off. */
const RETRY_DEADLINE_NO_LIFETIME_MS = 30 * 24 * 60 * 60_000;

/** A verified SET's claims: what applying it needs. */
type SetPayload = Record<string, unknown>;

/** Work the receiver applies again at the start of every poll until it succeeds. */
type RetryItem =
  | { kind: 'event'; jti: string; payload: SetPayload; done: Set<string>; iat: number | undefined; captured: Captured; deadline: number }
  | { kind: 'evicted'; localId: string; deadline: number };

export class SignalsReceiver {
  readonly #options: Omit<SignalsReceiverOptions, 'eventsRequested'> & {
    eventsRequested: string[];
    endOn: readonly string[];
    removeTokensOn: readonly string[];
    pollIntervalMs: number;
    maxEvents: number;
    retryWindowMs: number;
    retryListSize: number;
    failureTrackSize: number;
    retryClockSkewMs: number;
    now: () => number;
    log: Pick<Console, 'info' | 'warn' | 'error'>;
    transmitter: string;
  };
  readonly #index: SessionIndex;
  #config: Configuration | undefined;
  #stream: StreamConfig | undefined;
  #keys: Jwk[] = [];
  #keysAt = 0;
  #timer: NodeJS.Timeout | undefined;
  #running = false;
  #ack: string[] = [];
  #errs: Record<string, { err: string; description: string }> = {};
  #inflight: Promise<boolean> | undefined;
  readonly #handlers = new Map<string, Array<(event: SignalEvent) => void | Promise<void>>>();
  /** Sessions this receiver follows, so Remove Subject does not depend on the index listing them. */
  readonly #followed = new Map<string, TrackedSession>();
  /** The jti of every SET applied lately (bounded, oldest first), so a redelivery is not applied twice. */
  readonly #applied = new Map<string, true>();
  /** SETs left unacknowledged: when each first failed, and which of its events were applied. Bounded. */
  readonly #failing = new Map<string, { at: number; done: Set<string>; captured: Captured }>();
  /**
   * SETs pushed out of #failing by newer failures, with when they first failed: past the window
   * already, whatever their next failure says. Bounded like #failing.
   */
  readonly #pastWindow = new Map<string, { at: number; captured: Captured }>();
  /** Events and evicted sessions still to apply, oldest first. Bounded by retryListSize. */
  #retry: RetryItem[] = [];
  /** Whether the retry budget's running out has been logged since the list last drained within it. */
  #budgetLogged = false;
  /** Subject documents the transmitter accepted. The application's opaque subject is not one of them. */
  readonly #added = new Set<string>();
  readonly #addSubjects: boolean;
  /**
   * The Add or Remove Subject work queued for each subject, so the calls for one person never
   * overlap: each runs after the one before it and decides from the sessions tracked at that moment.
   */
  readonly #subjectQueue = new Map<string, Promise<void>>();
  /** Bumped by stop(): a start() or a poll loop from before it does nothing more. */
  #epoch = 0;
  #starting: { epoch: number; promise: Promise<void> } | undefined;
  #pepStream: 'requested' | 'excluded' | undefined;

  constructor(options: SignalsReceiverOptions) {
    if (!options || typeof options.onEndSessions !== 'function') throw new OidcError('config', 'onEndSessions is required');
    if (!/^https?:\/\//.test(options.transmitter ?? '')) throw new OidcError('config', 'transmitter must be an http(s) URL');
    const eventsRequested = [...(options.eventsRequested ?? DEFAULT_EVENTS_REQUESTED)];
    const { eventsRequested: _givenEvents, transmitter: _givenTransmitter, ...rest } = options;
    this.#options = {
      endOn: DEFAULT_ENDING_EVENTS,
      removeTokensOn: DEFAULT_TOKEN_REMOVING_EVENTS,
      pollIntervalMs: 5000,
      maxEvents: 50,
      retryWindowMs: 900_000,
      retryListSize: 10_000,
      failureTrackSize: 10_000,
      retryClockSkewMs: 60_000,
      now: Date.now,
      log: console,
      ...rest,
      eventsRequested,
      transmitter: trimTrailingSlashes(options.transmitter),
    };
    // The default index drops a LIVE row only at its size bound, and then the session's tokens go
    // too, so no cached session is left that a revocation could no longer find.
    // A removal that fails goes on the retry list, and is tried again at every poll until it succeeds.
    this.#index = options.sessionIndex ?? new MemorySessionIndex(options.sessionIndexSize ?? 100_000, {
      onEvict: (localId) => {
        void (async () => {
          try {
            await this.#options.relyingParty?.removeSession(localId);
          } catch {
            this.#enqueue({ kind: 'evicted', localId, deadline: this.#deadline(this.#options.now()) });
          }
        })();
      },
    });
    this.#addSubjects = options.addSubjects !== false && options.relyingParty?.config?.ssf?.addSubjects !== false;
    const pep = this.#pepWantingEvents();
    if (pep && !this.#options.eventsRequested.includes(POLICIES_CHANGED_EVENT)) {
      this.#options.eventsRequested = [...this.#options.eventsRequested, POLICIES_CHANGED_EVENT];
    }
    if (pep) {
      // The SET was verified like every other before a handler sees it. The PEP pulls with its own token.
      this.on(POLICIES_CHANGED_EVENT, (event) => {
        try {
          void Promise.resolve(pep.onPolicyEvent(event.payload ?? {})).catch((err: unknown) => {
            this.#note(`ssf: the PEP refused a policy event: ${(err as Error).message}`);
          });
        } catch (err) {
          this.#note(`ssf: the PEP refused a policy event: ${(err as Error).message}`);
        }
      });
    }
  }

  /** The stream the receiver is polling, once started. */
  get stream(): Readonly<StreamConfig> | undefined {
    return this.#stream;
  }

  /**
   * Remembers a local session after a sign-in, and tells the transmitter about the person once.
   * Answers true when this call added the session, false when it was followed already.
   */
  async track(given: TrackedSession): Promise<boolean> {
    const session: TrackedSession = given.createdAt ? given : { ...given, createdAt: new Date(this.#options.now()) };
    const previous = this.#followed.get(session.localId);
    let known = !!previous;
    if (!known) {
      try {
        known = !!(await this.#index.get?.(session.localId));
      } catch {
        // An index that cannot read the row back now: the session counts as not known (a new one).
        known = false;
      }
    }
    this.#followed.set(session.localId, session);
    try {
      await this.#index.add(session);
    } catch (err) {
      if (previous) this.#followed.set(session.localId, previous);
      else this.#followed.delete(session.localId);
      throw err;
    }
    // Inline, on the caller's turn. A refusal does not fail sign-in; the next track() of that
    // person asks again.
    try {
      if (previous) await this.#reconcile(previous);
      await this.#reconcile(session);
    } catch (err) {
      this.#note(`ssf: Add Subject failed: ${(err as Error).message}`);
    }
    return !known;
  }

  /**
   * Forgets a local session, after a sign-out, and its cached tokens when `relyingParty` is set
   * (unless `removeTokens` is false).
   */
  async untrack(localId: string, options: { removeTokens?: boolean } = {}): Promise<void> {
    // The tokens go BEFORE the index row: if their removal fails, the row is still there, and an
    // event (or the next untrack) can still find the session.
    if (options.removeTokens !== false) await this.#options.relyingParty?.removeSession(localId);
    const gone = this.#followed.get(localId);
    this.#followed.delete(localId);
    await this.#index.remove(localId);
    if (!gone) return;
    try {
      await this.#reconcile(gone);
    } catch (err) {
      this.#note(`ssf: Remove Subject failed: ${(err as Error).message}`);
    }
  }

  /** Adds a handler for one event type (`EVENT.*`), or `*` for every event. */
  on(type: string, handler: (event: SignalEvent) => void | Promise<void>): this {
    const list = this.#handlers.get(type) ?? [];
    list.push(handler);
    this.#handlers.set(type, list);
    return this;
  }

  async #call(method: string, url: string, body?: unknown): Promise<{ status: number; json: unknown }> {
    const headers: Record<string, string> = { accept: 'application/json', ...(await this.#options.headers?.({ method, url })) };
    if (body !== undefined) headers['content-type'] = 'application/json';
    const init = { headers, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) };
    const answer = this.#options.request
      ? await this.#options.request(method, url, init)
      : await send(url, { method, ...init }, this.#options.tls ?? {}, 'ssf');
    let json: unknown;
    if (answer.body) {
      try {
        json = JSON.parse(answer.body);
      } catch {
        json = answer.body;
      }
    }
    return { status: answer.status, json };
  }

  async #discover(): Promise<Configuration> {
    const urls = wellKnownUrls(this.#options.transmitter, 'ssf-configuration');
    let last = new OidcError('ssf', `no transmitter configuration at ${urls.join(' or ')}`);
    for (const url of urls) {
      const answer = await this.#call('GET', url);
      const doc = answer.json as Configuration;
      if (answer.status === 404 && url !== urls[urls.length - 1]) continue;
      if (answer.status !== 200 || !doc || typeof doc !== 'object' || !doc.configuration_endpoint || !doc.jwks_uri) {
        last = new OidcError('ssf', `${url} answered ${answer.status} without a usable transmitter configuration`);
        continue;
      }
      if (doc.delivery_methods_supported && !doc.delivery_methods_supported.includes(POLL_METHOD)) {
        throw new OidcError('ssf', 'the transmitter does not offer poll delivery (RFC 8936)');
      }
      return doc;
    }
    throw last;
  }

  async #jwks(force = false): Promise<Jwk[]> {
    if (!force && this.#keys.length && Date.now() - this.#keysAt < 3_600_000) return this.#keys;
    const answer = await this.#call('GET', this.#config!.jwks_uri);
    const keys = (answer.json as { keys?: Jwk[] })?.keys;
    if (answer.status !== 200 || !Array.isArray(keys)) throw new OidcError('ssf', `the transmitter's JWKS answered ${answer.status}`);
    this.#keys = keys;
    this.#keysAt = Date.now();
    return keys;
  }

  /** Finds this receiver's poll stream, or creates it. */
  async #ensureStream(): Promise<StreamConfig> {
    const endpoint = this.#config!.configuration_endpoint;
    const listed = await this.#call('GET', endpoint);
    if (listed.status === 200) {
      const all = Array.isArray(listed.json) ? listed.json as StreamConfig[] : listed.json ? [listed.json as StreamConfig] : [];
      const mine = all.find((stream) => stream?.delivery?.method === POLL_METHOD && stream.stream_id);
      if (mine) return await this.#withRequestedEvents(mine, endpoint);
    } else if (listed.status !== 404) {
      throw new OidcError('ssf', `listing the streams at ${endpoint} answered ${listed.status}: ${JSON.stringify(listed.json).slice(0, 300)}`);
    }
    const created = await this.#call('POST', endpoint, {
      delivery: { method: POLL_METHOD },
      events_requested: this.#options.eventsRequested,
      ...(this.#options.description ? { description: this.#options.description } : {}),
    });
    const stream = created.json as StreamConfig;
    if ((created.status !== 200 && created.status !== 201) || !stream?.stream_id) {
      throw new OidcError('ssf', `creating a stream at ${endpoint} answered ${created.status}: ${JSON.stringify(created.json).slice(0, 300)}`);
    }
    return stream;
  }

  /**
   * A stream this application already had is asked for the event types it does not carry yet,
   * including pep-policies-changed. A refusal is noted and the receiver still starts.
   */
  async #withRequestedEvents(stream: StreamConfig, endpoint: string): Promise<StreamConfig> {
    const requested = Array.isArray(stream.events_requested) ? stream.events_requested.map(String) : undefined;
    if (!requested) return stream;
    const missing = this.#options.eventsRequested.filter((event) => !requested.includes(event));
    if (!missing.length) return stream;
    const merged = [...requested, ...missing];
    try {
      const updated = await this.#call('PATCH', endpoint, { stream_id: stream.stream_id, events_requested: merged });
      const parsed = updated.json as StreamConfig | undefined;
      if (updated.status === 200 && parsed && String(parsed.stream_id) === String(stream.stream_id)) {
        if (!parsed.delivery && stream.delivery) parsed.delivery = stream.delivery;
        return parsed;
      }
      this.#note(`ssf: adding ${missing.join(', ')} to stream ${stream.stream_id} answered ${updated.status}: ${JSON.stringify(updated.json).slice(0, 300)}`);
    } catch (err) {
      this.#note(`ssf: adding ${missing.join(', ')} to stream ${stream.stream_id} failed: ${(err as Error).message}`);
    }
    return stream;
  }

  /** Finds the transmitter and the stream, then polls until {@link SignalsReceiver.stop}. */
  async start(): Promise<void> {
    if (this.#running) return;
    // Calls made while a start is under way share it, so there is one stream and one poll loop.
    if (this.#starting && this.#starting.epoch === this.#epoch) return this.#starting.promise;
    const epoch = this.#epoch;
    const promise = this.#startNow(epoch).finally(() => {
      if (this.#starting?.promise === promise) this.#starting = undefined;
    });
    this.#starting = { epoch, promise };
    return promise;
  }

  async #startNow(epoch: number): Promise<void> {
    const config = await this.#discover();
    if (epoch !== this.#epoch) return;
    this.#config = config;
    await this.#jwks(true);
    const stream = await this.#ensureStream();
    if (!stream.delivery?.endpoint_url) throw new OidcError('ssf', 'the stream has no poll endpoint_url');
    // stop() was called while this start was under way: it stays stopped.
    if (epoch !== this.#epoch) return;
    this.#stream = stream;
    this.#running = true;
    this.#rememberPepStream(stream);
    this.#reportPep(this.#pepStream);
    // A stream that names subjects carries only events about them. The policy event is about the
    // application, so that opaque subject is added too, and never removed.
    await this.#applicationAdded();
    // Sessions tracked before the stream was known: their subjects are added now, once each.
    const subjects = new Map<string, TrackedSession>();
    for (const session of this.#followed.values()) {
      const subject = this.#subjectOfSession(session);
      if (subject) subjects.set(JSON.stringify(subject), session);
    }
    for (const session of subjects.values()) await this.#reconcile(session);
    this.#options.log.info(`ssf: polling stream ${stream.stream_id} at ${stream.delivery.endpoint_url}, delivering ${(stream.events_delivered ?? []).length} event type(s)`);
    if (epoch === this.#epoch && this.#running) void this.#loop(epoch);
  }

  /** Stops polling. Acknowledgements not yet sent go out on the next start's first poll. */
  stop(): void {
    this.#epoch += 1;
    this.#running = false;
    this.#reportPep('down');
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = undefined;
  }

  async #loop(epoch: number): Promise<void> {
    // A loop from before a stop() ends here, even when a later start() set #running again.
    if (!this.#running || epoch !== this.#epoch) return;
    let delay = this.#options.pollIntervalMs;
    try {
      const more = await this.pollOnce();
      if (more) delay = 0;
    } catch (err) {
      this.#options.log.warn(`ssf: poll failed: ${(err as Error).message}`);
      delay = Math.min(this.#options.pollIntervalMs * 4, 60_000);
    }
    if (this.#running && epoch === this.#epoch) {
      this.#timer = setTimeout(() => void this.#loop(epoch), delay);
      this.#timer.unref();
    }
  }

  /**
   * One poll. A call while a poll is in flight joins it: two overlapping polls would each be handed
   * every SET not yet acknowledged, and would handle each twice.
   */
  pollOnce(): Promise<boolean> {
    this.#inflight ??= this.#pollNow().finally(() => {
      this.#inflight = undefined;
    });
    return this.#inflight;
  }

  async #pollNow(): Promise<boolean> {
    await this.#applyRetries();
    const url = this.#stream!.delivery!.endpoint_url!;
    const ack = this.#ack.splice(0);
    const setErrs = this.#errs;
    this.#errs = {};
    let answer: { status: number; json: unknown };
    try {
      answer = await this.#call('POST', url, {
        maxEvents: this.#options.maxEvents,
        returnImmediately: true,
        ...(ack.length ? { ack } : {}),
        ...(Object.keys(setErrs).length ? { setErrs } : {}),
      });
    } catch (err) {
      this.#ack.unshift(...ack);
      Object.assign(this.#errs, setErrs);
      this.#reportPep('down');
      throw err;
    }
    if (answer.status !== 200) {
      this.#ack.unshift(...ack);
      Object.assign(this.#errs, setErrs);
      this.#reportPep('down');
      throw new OidcError('ssf', `the poll answered ${answer.status}: ${JSON.stringify(answer.json).slice(0, 300)}`);
    }
    this.#reportPep(this.#pepStream);
    const body = (answer.json ?? {}) as { sets?: Record<string, string>; moreAvailable?: boolean };
    for (const [jti, token] of Object.entries(body.sets ?? {})) {
      // A SET redelivered after it was applied (its acknowledgement was lost) is acknowledged again,
      // and not applied twice.
      if (this.#applied.has(jti)) {
        this.#ack.push(jti);
        continue;
      }
      let payload: SetPayload | undefined;
      const failing = this.#failing.get(jti);
      const done = failing?.done ?? new Set<string>();
      // Filled by this attempt; kept only when this is the SET's first failure.
      const capturing: Captured = failing && !failing.captured.listed ? failing.captured : newCapture();
      try {
        payload = await this.#verify(jti, token);
        await this.#apply(jti, payload, done, undefined, capturing);
        this.#failing.delete(jti);
        this.#remember(jti);
        this.#ack.push(jti);
      } catch (err) {
        if (err instanceof RetryLater && payload) {
          this.#failed(jti, payload, done, failing, capturing);
          continue;
        }
        const description = (err as Error).message;
        this.#options.log.warn(`ssf: SET ${jti} refused: ${description}`);
        this.#errs[jti] = { err: err instanceof OidcError && err.code === 'signature' ? 'invalid_key' : 'invalid_request', description };
      }
    }
    return !!body.moreAvailable;
  }

  /**
   * A SET whose removal failed. Within retryWindowMs of its first failure it is neither acknowledged
   * nor refused, so the transmitter delivers it again (RFC 8936 drops a SET answered with an error).
   * After that it is refused, and its events go on the retry list, applied again at every poll.
   * Logged once, when it is refused, with a fixed text.
   */
  #failed(jti: string, payload: SetPayload, done: Set<string>,
    failing: { at: number; done: Set<string>; captured: Captured } | undefined, capturing: Captured): void {
    const now = this.#options.now();
    const evicted = failing ? undefined : this.#pastWindow.get(jti);
    if (evicted !== undefined) this.#pastWindow.delete(jti);
    const evictedAt = evicted?.at;
    const first = failing?.at ?? evictedAt ?? now;
    // What could not be read is recorded at the first failure, and kept from then on.
    const captured = failing?.captured ?? evicted?.captured ?? capturing;
    // A SET forgotten from #failing is past the window: it does not get a new one. Nor does a SET
    // issued longer ago than the window, whether or not this receiver saw it fail before.
    const issuedLongAgo = typeof payload.iat === 'number' && now - payload.iat * 1000 > this.#options.retryWindowMs;
    if (evictedAt === undefined && !issuedLongAgo && now - first < this.#options.retryWindowMs) {
      if (!failing) {
        this.#failing.set(jti, { at: first, done, captured });
        while (this.#failing.size > this.#options.failureTrackSize) {
          const [oldest, entry] = this.#failing.entries().next().value ?? [];
          if (oldest === undefined || !entry) break;
          this.#failing.delete(oldest);
          this.#pastWindow.set(oldest, { at: entry.at, captured: entry.captured });
          while (this.#pastWindow.size > this.#options.failureTrackSize) {
            const gone = this.#pastWindow.keys().next().value;
            if (gone === undefined) break;
            this.#pastWindow.delete(gone);
          }
        }
      }
      return;
    }
    this.#failing.delete(jti);
    this.#errs[jti] = { err: 'invalid_request', description: 'the event could not be applied; it is held for retry' };
    this.#options.log.error('ssf: a SET could not be applied within the retry window; it was refused and its events are held for retry');
    // The earlier of the SET's iat and its first failure, so a skewed or missing iat cannot widen
    // what a late re-application ends.
    const failedAt = Math.floor(first / 1000);
    const iat = typeof payload.iat === 'number' ? Math.min(payload.iat, failedAt) : failedAt;
    this.#enqueue({ kind: 'event', jti, payload, done, iat, captured, deadline: this.#deadline(first) });
  }

  /**
   * When a retry item stops being tried: its first failure, plus the window, plus the longest a
   * session it could be about can live (the token cache's absolute lifetime, or 30 days when that is
   * off), plus a minute.
   */
  #deadline(firstFailure: number): number {
    const lifetime = this.#options.relyingParty?.absoluteLifetime;
    const sessions = typeof lifetime === 'number' && lifetime > 0 ? lifetime : RETRY_DEADLINE_NO_LIFETIME_MS;
    return firstFailure + this.#options.retryWindowMs + sessions + RETRY_DEADLINE_SLACK_MS;
  }

  #enqueue(item: RetryItem): void {
    this.#retry.push(item);
    while (this.#retry.length > this.#options.retryListSize) {
      this.#retry.shift();
      this.#options.log.error('ssf: the retry list is full; its oldest item was dropped');
    }
  }

  /**
   * Applies the retry list again; an item leaves it when it succeeds. Run at the start of every poll,
   * within a budget (RETRY_BUDGET_ITEMS items or RETRY_BUDGET_MS, whichever comes first): the items
   * are taken from the front and one that fails goes to the back, so the next call starts after the
   * ones this call tried. Running out of budget is logged once until the list drains within it.
   */
  async #applyRetries(): Promise<void> {
    if (!this.#retry.length) return;
    const started = this.#options.now();
    // Items past their deadline go first, untried; one line for the pass that drops any.
    const live = this.#retry.filter((item) => item.deadline >= started);
    if (live.length < this.#retry.length) {
      this.#options.log.error('ssf: retry items past their deadline were dropped');
    }
    const items = live;
    this.#retry = [];
    let tried = 0;
    while (tried < items.length && tried < RETRY_BUDGET_ITEMS && this.#options.now() - started < RETRY_BUDGET_MS) {
      const item = items[tried]!;
      tried += 1;
      try {
        if (item.kind === 'evicted') await this.#options.relyingParty?.removeSession(item.localId);
        else {
          // Re-applied later: only sessions that existed when the event was issued are its sessions.
          await this.#apply(item.jti, item.payload, item.done, item.iat, item.captured, true);
          this.#remember(item.jti);
        }
      } catch {
        this.#retry.push(item);
      }
    }
    const untried = items.slice(tried);
    if (untried.length) {
      if (!this.#budgetLogged) {
        this.#budgetLogged = true;
        this.#options.log.warn('ssf: the retry list did not fit in one pass; the rest is tried at the next poll');
      }
    } else {
      this.#budgetLogged = false;
    }
    // The untried first, then the ones tried and failed, then items added while this ran (an eviction).
    const failedAgain = this.#retry;
    this.#retry = [...untried, ...failedAgain];
    let trimmed = 0;
    while (this.#retry.length > this.#options.retryListSize) {
      this.#retry.shift();
      trimmed += 1;
    }
    if (trimmed) this.#options.log.error('ssf: the retry list is full; its oldest items were dropped');
  }

  /** Verifies a SET and answers its claims. */
  async #verify(jti: string, token: string): Promise<SetPayload> {
    let verified;
    try {
      verified = await verifyCompactJws(token, await this.#jwks());
    } catch (err) {
      if (!(err instanceof OidcError) || !/publishes no|does not verify/.test(err.message)) throw err;
      verified = await verifyCompactJws(token, await this.#jwks(true));
    }
    const { header, payload } = verified;
    if (header.typ !== undefined && String(header.typ).toLowerCase() !== 'secevent+jwt') {
      throw new OidcError('validation', `the SET's typ is ${String(header.typ)}`);
    }
    if (payload.iss !== this.#config!.issuer) throw new OidcError('validation', `the SET was issued by ${String(payload.iss)}, not ${this.#config!.issuer}`);
    const want = ([] as string[]).concat(this.#stream!.aud ?? []);
    const aud = ([] as unknown[]).concat(payload.aud ?? []).map(String);
    if (want.length && !aud.some((one) => want.includes(one))) throw new OidcError('validation', `the SET is for ${aud.join(', ')}, not this stream`);
    if (payload.jti !== undefined && payload.jti !== jti) throw new OidcError('validation', 'the SET\'s jti is not the one it was delivered under');
    const events = payload.events as Record<string, Record<string, unknown>> | undefined;
    if (!events || typeof events !== 'object' || !Object.keys(events).length) throw new OidcError('validation', 'the SET carries no events');
    return payload;
  }

  /**
   * Applies a verified SET's events. `done` names the events already applied (by an earlier attempt);
   * they are skipped, so a retry does not run a handler twice. With `iat` (a re-application from the
   * retry list), a session created after it is not one the event is about, and is left alone.
   */
  async #apply(jti: string, payload: SetPayload, done: Set<string>, iat: number | undefined,
    captured: Captured, pastWindow = false): Promise<void> {
    // Past the window with a capture, recorded entries are deleted by marker. Otherwise (inside the
    // window, or past it while the capture is still missing) unreadable entries are recorded.
    const recording = !pastWindow || !captured.listed;
    const events = payload.events as Record<string, Record<string, unknown>>;
    for (const [type, body] of Object.entries(events)) {
      if (done.has(type)) continue;
      const subject = subjectOf(payload.sub_id ?? body?.subject, this.#config!.issuer);
      let sessions: string[];
      try {
        sessions = await this.#sessionsFor(type, subject);
      } catch (err) {
        // The index could not answer (a store or key error): not "no sessions". Try again later.
        throw new RetryLater(`the session index could not be read: ${(err as Error).message}`, { cause: err });
      }
      if (recording) captured.listed = true;
      if (iat !== undefined && sessions.length) sessions = await this.#createdBy(sessions, iat);
      const ends = this.#options.endOn.includes(type) && sessions.length > 0;
      const removesTokens = sessions.length > 0 && (ends || this.#options.removeTokensOn.includes(type));
      const event: SignalEvent = {
        type, payload: body ?? {}, subject, jti, sessions, ended: ends,
        iat: typeof payload.iat === 'number' ? payload.iat : undefined,
        txn: typeof payload.txn === 'string' ? payload.txn : undefined,
      };
      // Session by session: its tokens go first, then (for an ending event) its index row, so a
      // session whose tokens are still cached is always still findable. The pass goes on past a
      // session it cannot remove now (a store or key error) and raises once at the end. A session
      // removed before the failure has left the index, so a redelivery would not find it again: the
      // application is told about those now, before the SET goes the redelivery and retry-list way.
      const removed: string[] = [];
      let failure: unknown;
      if (removesTokens) {
        for (const id of sessions) {
          let mine: boolean;
          try {
            mine = await this.#removeTokens(id, subject);
          } catch (err) {
            if (!unreadable(err)) {
              failure ??= err;
              continue;
            }
            // An entry this process cannot read is never deleted inside the window: the SET is
            // left for redelivery. Its sign-in marker is recorded at the first failure. Past the
            // window, the retry deletes it only if it was recorded then and still carries that
            // marker; a newer sign-in, or one not recorded, is kept.
            const marker = captured.markers.get(id);
            if (recording || captured.unrecorded.has(id)) {
              // Record the marker; one that cannot be read now (or a relying party that cannot
              // read markers) keeps the item pending, and is read again at the next attempt.
              if (marker === undefined) {
                const rp = this.#options.relyingParty;
                try {
                  const now = typeof rp?.sessionSignInMarker === 'function' ? await rp.sessionSignInMarker(id) : undefined;
                  if (now !== undefined) {
                    captured.markers.set(id, now);
                    captured.unrecorded.delete(id);
                  } else if (typeof rp?.sessionSignInMarker !== 'function') {
                    captured.unrecorded.add(id);
                  } else {
                    captured.unrecorded.delete(id); // nothing there any more
                  }
                } catch {
                  captured.unrecorded.add(id);
                }
              }
              failure ??= err;
              continue;
            }
            const rp = this.#options.relyingParty;
            // Not recorded once the list was read: a newer sign-in, kept.
            if (marker === undefined) continue;
            if (typeof rp?.removeUnreadableSession !== 'function') {
              // Recorded, but this relying party cannot delete by marker: still pending.
              failure ??= err;
              continue;
            }
            try {
              mine = await rp.removeUnreadableSession(id, marker);
            } catch (removeErr) {
              failure ??= removeErr;
              continue;
            }
            if (!mine) continue;
          }
          if (!mine || ends) {
            // A row whose local id now holds someone else's tokens is stale: forget it, leave the tokens.
            const gone = this.#followed.get(id);
            try {
              await this.#index.remove(id);
            } catch (err) {
              failure ??= err;
              continue;
            }
            this.#followed.delete(id);
            if (mine && gone) {
              try {
                await this.#reconcile(gone);
              } catch (err) {
                this.#note(`ssf: Remove Subject failed: ${(err as Error).message}`);
              }
            }
          }
          if (mine) removed.push(id);
        }
      }
      if (failure !== undefined) {
        if (ends && removed.length) await this.#tellEnded(removed, { ...event, sessions: removed });
        throw new RetryLater(`removing the cached tokens of a session failed: ${(failure as Error).message}`, { cause: failure });
      }
      const live = removesTokens ? removed : sessions;
      event.sessions = live;
      if (ends && !live.length) event.ended = false;
      // The library's own removals are done; a failure of the application's callback is logged and the
      // SET acknowledged.
      if (event.ended && !(await this.#tellEnded(live, event))) event.ended = false;
      for (const handler of [...(this.#handlers.get(type) ?? []), ...(this.#handlers.get('*') ?? [])]) {
        try {
          await handler(event);
        } catch (err) {
          this.#options.log.error(`ssf: a handler for ${type} threw (SET ${jti} is still acknowledged): ${(err as Error).message}`);
        }
      }
      done.add(type);
    }
  }

  /** Calls onEndSessions; a throw is logged with a fixed text and swallowed. Answers whether it returned. */
  async #tellEnded(ids: string[], event: SignalEvent): Promise<boolean> {
    try {
      await this.#options.onEndSessions(ids, event);
      return true;
    } catch {
      this.#options.log.error('ssf: the application\'s onEndSessions threw; the cached tokens and index rows were removed and the SET is acknowledged');
      return false;
    }
  }

  /**
   * The sessions among `ids` created no later than `iat` (seconds, as a SET carries it; the same
   * second counts) plus retryClockSkewMs; one whose creation is unknown counts too.
   */
  async #createdBy(ids: string[], iat: number): Promise<string[]> {
    const out: string[] = [];
    for (const id of ids) {
      const created = (this.#followed.get(id) ?? (await this.#index.get?.(id)))?.createdAt;
      // `iat` is whole seconds: a session from within that second counts as at it.
      if (!created || Math.floor(created.getTime() / 1000) * 1000 <= iat * 1000 + this.#options.retryClockSkewMs) out.push(id);
    }
    return out;
  }

  #remember(jti: string): void {
    this.#applied.set(jti, true);
    while (this.#applied.size > APPLIED_JTIS) {
      const oldest = this.#applied.keys().next().value;
      if (oldest === undefined) break;
      this.#applied.delete(oldest);
    }
  }

  /**
   * Removes one session's cached tokens through the relying party: only if they are the tracked
   * person's, when the relying party can check that. Answers false for a stale row (the local id
   * now holds someone else's tokens, which are kept). Throws when it cannot tell (a key or store error).
   */
  async #removeTokens(localId: string, subject: SubjectRef): Promise<boolean> {
    const rp = this.#options.relyingParty;
    if (!rp) return true;
    const person = (await this.#index.get?.(localId))?.person ?? this.#followed.get(localId)?.person ?? subject.person;
    if (person && typeof rp.removeSessionOf === 'function') return rp.removeSessionOf(localId, person);
    await rp.removeSession(localId);
    return true;
  }

  /**
   * The local sessions an event names. A session event with a provider session names only the local
   * sessions started from it; otherwise every local session of the person (by subject, then email).
   */
  async #sessionsFor(type: string, subject: SubjectRef): Promise<string[]> {
    if (type === EVENT.verification || type === EVENT.streamUpdated) return [];
    // Only CAEP session-revoked is about one provider session. Every other event is about the
    // account, so a complex subject's `session` does not narrow it: every session of the user goes.
    if (subject.idpSession && type === EVENT.sessionRevoked) return this.#index.byIdpSession(subject.idpSession);
    if (subject.person) return this.#index.byPerson(subject.person);
    if (subject.email) return this.#verifiedOnly(await this.#index.byEmail(subject.email));
    // An account event that names only a provider session is about the people whose sessions came
    // from it: every session of each of them goes. Only when no owner is known do just the sessions
    // started from that provider session go.
    if (subject.idpSession) return this.#ownersSessions(await this.#index.byIdpSession(subject.idpSession));
    return [];
  }

  /**
   * The sessions among `ids` whose email was verified, as tracked here or as the index reads it back.
   * One whose row says nothing about it (an index of the application's own, an older row) is not
   * matched by email; it is still matched by its person and its provider session.
   */
  async #verifiedOnly(ids: string[]): Promise<string[]> {
    const out: string[] = [];
    for (const id of ids) {
      const tracked = this.#followed.get(id) ?? (await this.#index.get?.(id));
      if (tracked?.emailVerified === true) out.push(id);
    }
    return out;
  }

  /** Every session of the people who own `ids`; `ids` themselves when no owner is known. */
  async #ownersSessions(ids: string[]): Promise<string[]> {
    const owners = new Set<string>();
    for (const id of ids) {
      const person = (this.#followed.get(id) ?? (await this.#index.get?.(id)))?.person;
      if (person) owners.add(person);
    }
    if (!owners.size) return ids;
    const out = new Set<string>(ids);
    for (const person of owners) for (const id of await this.#index.byPerson(person)) out.add(id);
    return [...out];
  }

  #pepWantingEvents(): PepView | undefined {
    const pep = this.#options.relyingParty?.pep;
    if (!pep) return undefined;
    const config = pep.config();
    if (!wantsEvents(config.mode, config.permitCacheMs)) return undefined;
    return pep;
  }

  #rememberPepStream(stream: StreamConfig): void {
    if (!this.#pepWantingEvents()) return;
    const delivered = this.#containsEvent(stream.events_delivered);
    const requested = this.#containsEvent(stream.events_requested);
    const carried = delivered !== undefined ? delivered : requested === undefined || requested;
    this.#pepStream = carried ? 'requested' : 'excluded';
  }

  #containsEvent(list: string[] | undefined): boolean | undefined {
    if (!Array.isArray(list)) return undefined;
    return list.map(String).includes(POLICIES_CHANGED_EVENT);
  }

  #reportPep(state: string | undefined): void {
    const pep = this.#pepWantingEvents();
    if (!pep || !state) return;
    try {
      pep.setEventStream(state);
    } catch (err) {
      this.#note(`ssf: reporting the PEP's stream failed: ${(err as Error).message}`);
    }
  }

  async #applicationAdded(): Promise<void> {
    const pep = this.#pepWantingEvents();
    if (!this.#addSubjects || !pep) return;
    const application = pep.config().application;
    if (!application) return;
    const where = this.#subjectEndpoint('add_subject_endpoint');
    if (!where) return;
    await this.#subjectCall(where[0], {
      stream_id: where[1],
      subject: { format: 'opaque', id: application },
      verified: true,
    }, `Add Subject (opaque) for the application on stream ${where[1]}`);
  }

  /**
   * Brings one person's subject on the stream in line with the sessions tracked now: Add Subject
   * when they have a session and it is not added, Remove Subject when they have none and it is.
   * Queued per subject, so a sign-in and a sign-out of the same person never cross on the wire.
   */
  #reconcile(session: TrackedSession): Promise<void> {
    if (!this.#addSubjects) return Promise.resolve();
    const subject = this.#subjectOfSession(session);
    if (!subject) return Promise.resolve();
    const key = JSON.stringify(subject);
    const before = this.#subjectQueue.get(key) ?? Promise.resolve();
    const run = before.then(() => this.#reconcileNow(key, subject));
    const tail = run.catch(() => undefined);
    this.#subjectQueue.set(key, tail);
    void tail.then(() => {
      if (this.#subjectQueue.get(key) === tail) this.#subjectQueue.delete(key);
    });
    return run;
  }

  async #reconcileNow(key: string, subject: Record<string, string>): Promise<void> {
    let wanted = false;
    for (const other of this.#followed.values()) {
      const still = this.#subjectOfSession(other);
      if (still && JSON.stringify(still) === key) {
        wanted = true;
        break;
      }
    }
    if (wanted && !this.#added.has(key)) {
      const where = this.#subjectEndpoint('add_subject_endpoint');
      if (!where) return;
      const accepted = await this.#subjectCall(where[0], {
        stream_id: where[1],
        subject,
        verified: true,
      }, `Add Subject (${String(subject.format)}) for a signed-in person on stream ${where[1]}`);
      if (accepted) this.#added.add(key);
    } else if (!wanted && this.#added.has(key)) {
      const where = this.#subjectEndpoint('remove_subject_endpoint');
      if (!where) return;
      this.#added.delete(key);
      await this.#subjectCall(where[0], {
        stream_id: where[1],
        subject,
      }, `Remove Subject (${String(subject.format)}) for a signed-out person on stream ${where[1]}`);
    }
  }

  #subjectEndpoint(name: 'add_subject_endpoint' | 'remove_subject_endpoint'): [string, string] | undefined {
    if (!this.#running || !this.#config || !this.#stream) return undefined;
    const endpoint = this.#config[name];
    const streamId = this.#stream.stream_id;
    if (typeof endpoint !== 'string' || !endpoint || !streamId) return undefined;
    return [endpoint, streamId];
  }

  /** iss_sub with the transmitter's issuer when the person is known, else email. */
  #subjectOfSession(session: TrackedSession): Record<string, string> | undefined {
    const issuer = this.#config?.issuer ?? '';
    if (session.person) {
      if (!issuer) return undefined;
      return { format: 'iss_sub', iss: issuer, sub: session.person };
    }
    if (session.email && session.emailVerified === true) return { format: 'email', email: session.email.toLowerCase() };
    return undefined;
  }

  /** One subject call. 200, 201 and 204 are acceptance. A refusal is reported and never thrown. */
  async #subjectCall(endpoint: string, body: Record<string, unknown>, what: string): Promise<boolean> {
    try {
      const answer = await this.#call('POST', endpoint, body);
      if (answer.status === 200 || answer.status === 201 || answer.status === 204) return true;
      this.#note(`ssf: ${what} answered ${answer.status}: ${JSON.stringify(answer.json).slice(0, 300)}`);
    } catch (err) {
      this.#note(`ssf: ${what} failed: ${(err as Error).message}`);
    }
    return false;
  }

  #note(line: string): void {
    if (this.#options.onError) {
      try {
        this.#options.onError(line);
      } catch {
        // The reporter's own failure does not fail the sign-in.
      }
      return;
    }
    this.#options.log.warn(line);
  }

  /** Asks the transmitter for a verification event (SSF 1.0 section 8.1.4.2). */
  async verify(state?: string): Promise<void> {
    const endpoint = this.#config?.verification_endpoint;
    if (typeof endpoint !== 'string') throw new OidcError('ssf', 'the transmitter publishes no verification_endpoint');
    const answer = await this.#call('POST', endpoint, { stream_id: this.#stream!.stream_id, ...(state ? { state } : {}) });
    if (answer.status !== 200 && answer.status !== 204) throw new OidcError('ssf', `verification answered ${answer.status}`);
  }
}
