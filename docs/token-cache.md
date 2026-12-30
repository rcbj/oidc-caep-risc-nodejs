---
title: The token cache
---

# The token cache

`complete(query, transaction, { session })` keeps each sign-in's tokens (ID token, claims, access token, refresh token) in the relying party's session cache, under the application's own session id, and `accessToken(session)` reads them back. What is cached has not changed. How it is kept is described here. A fresh install needs none of it configured: every default below works with nothing but the library and Node.js.

## Every option and its default

All of these are options of `RelyingParty.create(config, options)` and `RelyingParty.fromFile(path, options)`.

| Option | Default | What it does |
|---|---|---|
| `tokenStore` | a `MemoryTokenStore` (this process's memory, at most 100 000 sessions, the oldest goes first) | Where entries are kept. |
| `cacheKeyProvider` | for a `MemoryTokenStore`: the store's own `RandomCacheKeyProvider`, made with the store and shared by every relying party over it. For any other store: **none** (off) | Encrypts every entry and keys the slot HMAC. Opt in for a shared or persistent store. |
| `idleTimeout` | 24 hours (`DEFAULT_IDLE_TIMEOUT_MS`) | Milliseconds a session may go unused. `0` turns it off. |
| `absoluteLifetime` | 30 days (`DEFAULT_ABSOLUTE_LIFETIME_MS`) | Milliseconds after the sign-in a session lasts, however often it is refreshed. `0` turns it off. |
| `cacheNamespace` | `oidc-caep-risc-nodejs/<client_id>` | Bound into every encrypted entry. Processes that share a store use the same one. |
| `log` | `console` | Where the one warning below goes. |
| `retryWindowMs` (`SignalsReceiver`) | 900000 (15 minutes) | How long a SET whose token removal fails is left unacknowledged for redelivery before it is refused and its events go on the retry list. |
| `retryListSize` (`SignalsReceiver`) | 10000 | The most events (and evicted sessions) held for retry; the oldest is dropped, and logged, beyond it. |
| `failureTrackSize` (`SignalsReceiver`) | 10000 | The most SETs whose first failure is remembered inside the window. One pushed out by newer failures is past the window when it fails again: refused and retry-listed, never given a new window. |
| `retryClockSkewMs` (`SignalsReceiver`) | 60000 (60 seconds) | A re-applied event also ends sessions created up to this long after its `iat`. `0` turns the tolerance off. |
| `dpop` (configuration) | `auto`, unchanged | Proofs, and DPoP-bound tokens, when the provider advertises `dpop_signing_alg_values_supported`. `always` and `never` as before. |

On the `SignalsReceiver`: `removeTokensOn` (default `DEFAULT_TOKEN_REMOVING_EVENTS`, below). It does anything only when the application has set up a receiver and given it `relyingParty`.

What is always on, and needs nothing external: encryption of the library's memory store, hashed slots, lifetimes checked at read, the single-flight refresh with compare-and-set, and redaction.

## Encrypted entries

Every entry a store holds is an envelope:

```json
{ "v": 1, "kid": "…", "nonce": "…", "ct": "…", "version": "Q2Zx0vTnW1b3mVqA.3" }
```

`ct` is AES-256-GCM (node:crypto) over the entry, with the 16-byte tag appended; `nonce` is 12 fresh random bytes for every write; both are base64url. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) concatenation of `iya-token-cache/v1`, the namespace, the hashed slot and the `kid`, so an entry copied to another slot, another application's namespace or under another key id does not open. `version` is `<generation>.<n>`: a random 96-bit generation made when the session's entry is created, and the number of writes since. It is also sealed inside the ciphertext and must match. Because a new sign-in after a sign-out gets a new generation, a refresh that read the old entry can never compare-and-set over the new one. The generation is the entry's **sign-in marker**: written once by the sign-in, kept by every touch, refresh and re-encryption under another key, and readable without decrypting. An entry from before the generation existed is marked by its whole `version`.

An entry that fails authentication or is malformed — a changed byte, another slot's or namespace's entry, a plain entry from before a key was configured — is no session: it is deleted, and `accessToken` answers as for a session that was never signed in (the person signs in again). An entry under a key id this process's provider does not know is also no session here, but it is **kept**: during a rolling rotation another process may already have that key. A key provider that throws or rejects (a KMS outage) makes that one call fail with an `OidcError` (`cache_key_unavailable`) and the entry is kept; the next call, once the provider answers, finds it.

## Key providers

```ts
interface CacheKeyProvider {
  current(): { kid: string; key: Uint8Array | KeyObject } | Promise<…>;  // 32 bytes
  byId(kid: string): Uint8Array | KeyObject | undefined | Promise<…>;
  indexKey(): Uint8Array | KeyObject | Promise<…>;                       // 32 bytes
}
```

- **`RandomCacheKeyProvider`** (the default for `MemoryTokenStore`): a random key and a random index key, made with the store and held only in memory, as node:crypto `KeyObject`s. The key belongs to the store, so every relying party over one `MemoryTokenStore` reads the others' entries. They are never exported, logged or written down. Another process, or the same one after a restart, cannot read what it wrote — for a memory store, that is what you want.
- **`StaticCacheKeyProvider(keys, currentKid, indexKey)`** for a shared or persistent store: `keys` maps key ids to 32 bytes from your configuration or secret store. Every process gets the same keys.
- **A KMS**: implement the interface; each method may return a promise. No KMS SDK is a dependency of this library.

```ts
import { RelyingParty, StaticCacheKeyProvider } from 'oidc-caep-risc-nodejs';

const cacheKeyProvider = new StaticCacheKeyProvider(
  { '2027-01': Buffer.from(process.env.CACHE_KEY_2027_01!, 'base64') }, '2027-01',
  Buffer.from(process.env.CACHE_INDEX_KEY!, 'base64'));
const rp = await RelyingParty.fromFile('oidc.json', { tokenStore: myRedisStore, cacheKeyProvider });
```

**Rotation:** give every process the new key first, then make it current, keep the old one until its entries have expired (at most `absoluteLifetime`), then drop it. Entries are written with `current()` and read by their own `kid`; a process that does not know a `kid` yet misses the entry and leaves it for the others. The index key must not change: changing it orphans every entry, and everyone signs in once again.

**An application store with no provider** keeps working as before: its entries are written as plain JSON (the session's members plus `version`, `createdAt`, `lastUsedAt`), and the relying party logs one warning, when it is built, naming `cacheKeyProvider`.

## The `TokenStore` interface

Its signature has not changed: `TokenStore` is `TokenStore<CachedSession>`, `get`, `set` and `delete` take and return what they did, each may still return a promise, and `MemoryTokenStore`'s methods are still synchronous. A store written for an earlier release compiles and works unchanged, as long as it gives back what it was given. What it is given is new: the key is a hashed slot, and the value is a `CachedSession` with `version`, `createdAt` and `lastUsedAt` added — or, with a `cacheKeyProvider`, an envelope. `TokenStore<StoredSession>` is the same interface typed by that.

## Hashed slots

A store is never keyed by the application's session id. The slot is `base64url(HMAC-SHA-256(indexKey, sessionId))`, or `base64url(SHA-256(sessionId))` when there is no provider. The default `MemorySessionIndex` of the Shared Signals receiver does the same: its slots and its lookups by person, email and provider session are HMACs under a random in-memory key, and the session it returns is encrypted. An application's own `SessionIndex` is given the values as before.

**Upgrading changes the slots**, so sessions in a persistent store from an earlier version are not found: those people sign in once again. Nothing else is needed.

## Lifetimes, checked at read

Each entry carries `createdAt` (the sign-in; a refresh keeps it) and `lastUsedAt`. A read of an entry older than `absoluteLifetime`, or unused for `idleTimeout`, deletes it and answers no session. There is no timer: the check is at the read, and the store's own size bound stays at its insert. The memory stores evict by insertion order, one step per eviction, from the hashed slot alone: nothing is decrypted or scanned to evict. `lastUsedAt` is written back at most once a minute, by compare-and-set, so a read stays one store call.

## Refresh

- **One refresh per session at a time in a process**: concurrent `accessToken` calls wait for the one in flight.
- **Written back by compare-and-set** against the version that was read. `TokenStore` has an optional `compareAndSet(slot, expectedVersion, next)` (`expectedVersion` the string `version`, compared for equality; `next` `null` deletes; `expectedVersion` `undefined` means "the slot is empty"); `MemoryTokenStore` implements it. **A store without it** gets read, compare, write — not atomic between processes; give a shared store `compareAndSet` (a Redis `WATCH`/Lua script, an SQL `UPDATE … WHERE version = ?`).
- **A refresh never brings back a deleted entry**: a sign-out, a revocation or a newer sign-in under the same id while the request was out wins.
- **A refused refresh token** (`invalid_grant`) — what the loser of a race with another process sees when the provider rotates refresh tokens — makes the relying party read the store at once and, if it finds no rotated entry, once more after 250 ms: if another process has rotated the tokens, its tokens are used; otherwise the entry is deleted and the person signs in again.

## Revocation on Shared Signals

With a `SignalsReceiver` given `relyingParty`, these events remove the matching sessions' entries through the store, so every process that shares it sees the removal at its next read:

| Event | Sessions | Also ends the application's session (`onEndSessions`) |
|---|---|---|
| CAEP `session-revoked` | the one started from the named provider session (`sid`), else every session of the person | yes |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person | yes |
| CAEP `credential-change`, `token-claims-change` | every session of the person | no: the tokens go, the next `accessToken` asks for a new sign-in |
| RISC `identifier-changed`, **opt-in only** | every session of the person | no |

Only CAEP `session-revoked` is narrowed to the provider session a complex subject names; every other event matches the user, so all of that person's sessions go. A bare opaque subject is the subject identifier: a top-level `opaque` subject, or a complex subject's `opaque` user, matches the person with that `sub`, never a session. An email is compared without case, and is matched only when verified (`email_verified` is the boolean true in the ID token, or in the `userinfo` given to `trackedFromLogin`). An account event whose subject names only a provider session ends every session of the people who own sessions started from it; when no owner is known, only those sessions end.

**Nothing is lost on a failure.** The tokens are removed first, before the application's `onEndSessions` is called and before the index row goes. If a removal cannot be done now — the store fails, the key provider fails, or the entry is under a key id this process does not have yet — the SET is neither acknowledged nor refused, so the transmitter delivers it again, and the index row is still there to find the session then. That lasts `retryWindowMs` (default 900000, 15 minutes) from the SET's first failure, however many times it is delivered. After it, the SET is refused and its events go on the receiver's retry list (`retryListSize`, default 10000; the oldest is dropped, and logged, when it is full), which is applied again at the start of every poll until each succeeds. One pass tries at most 100 items or for at most 2 seconds, whichever comes first; an item that fails goes to the back, so the next pass starts after the ones tried, and running out of budget is logged once until the list fits in a pass again. One line is logged per SET when it is refused. A SET pushed out of the first-failure map (`failureTrackSize`) by newer failures does not get a new window when it fails again: it is refused and retry-listed at once. Nor does a SET whose `iat` is more than `retryWindowMs` before now: it is refused and retry-listed at its first failure. An event applied from the retry list removes only sessions created no later than the SET's `iat` plus `retryClockSkewMs` (default 60 seconds; the receiver stamps `createdAt` when it tracks a session), so a sign-in well after the event is not ended by it. The tolerance is there because the transmitter's clock and this one can differ, and signing a re-sign-in out once more is the safer error than missing a revocation; `0` turns it off.

**An event about several sessions is removed session by session.** Each session's tokens go, then its index row. The pass goes on past a session it cannot remove now (one under a key this process does not have, say), removes every one it can, and then leaves the SET for redelivery once. The sessions it did remove have left the index, so a redelivery would not find them again: `onEndSessions` is called with those at once (a throw is logged and swallowed), and the redelivery reports only the rest. The `iat` a retry-list entry is bounded by is the earlier of the SET's `iat` and the time the SET first failed here, so a skewed or missing `iat` cannot widen what a late re-application ends; `retryClockSkewMs` applies on top.

**An entry this process cannot read** (under a key id its provider does not know, or while the provider fails) is never deleted inside the window: the SET is left for redelivery, as above, after the entries that do open are removed and reported. At the SET's first failure the receiver records each such entry's sign-in marker. Past the window, the retry deletes only those recorded entries, and only while they still carry the recorded marker, by compare-and-set without decrypting (`rp.sessionSignInMarker`, `rp.removeUnreadableSession`). An entry a newer sign-in wrote, and one not recorded then, are kept, and do not keep the SET pending. The slot and the marker are read without the key, so an entry is recorded the same way while the key provider fails (the slot is found with the last index key the provider gave). When the person's sessions could not be listed at the first failure, the record is missing: the SET stays pending on the retry list, and the first listing that succeeds becomes the record, so its unreadable entries are deleted by marker at the next retry and anything signed in after that listing is kept. A retry item ends at its **deadline**: the SET's first failure plus `retryWindowMs`, plus the token cache's `absoluteLifetime` (30 days when that is `0`), plus one minute — by default 15 minutes + 30 days + 1 minute. Each retry pass first drops the items past their deadline, untried, and logs one line for a pass that drops any. The list's size bound (`retryListSize`) also pushes the oldest out, which is logged. An entry whose marker cannot be read when it is recorded (or under a relying party without `sessionSignInMarker`/`removeUnreadableSession`) keeps its item pending until the marker is read and the entry deleted, or the deadline.

**The application's callback failing is not a removal failing.** The library's own removals — the cached tokens and the index rows — are done before `onEndSessions` is called. If `onEndSessions` throws, one fixed line is logged and the SET is acknowledged: the event is not redelivered or retried for it. A live session the default index has to drop at its bound (`sessionIndexSize`, default 100000) has its tokens removed; a removal that fails goes on the same retry list. A SET already applied is recognised by its `jti` when it comes again, acknowledged, and not applied twice. The receiver removes a session's tokens through `relyingParty.removeSessionOf(session, subject)`, which deletes by compare-and-set and only when the cached tokens are that person's, so a stale index row never removes the tokens of whoever signed in under a reused session id since.

**Sign-in and tracking:** `complete(query, request, { session, receiver })` tracks the session with the receiver before it caches the tokens, and caches nothing when `track()` fails. When the cache write itself fails, the session is untracked again only if this call added it. An application that tracks after `complete()` should call `removeSession(session)` when `track()` fails. The default `MemorySessionIndex` drops an expired row first at its size bound; when it must drop a live one, that session's tokens are removed too.

`removeTokensOn` (default `DEFAULT_TOKEN_REMOVING_EVENTS`: the first two rows' events) replaces the token-removing list; `endOn` the ending one. An ending event still removes the tokens when `onEndSessions` throws. With no receiver, nothing here changes.

**RISC `identifier-changed` is off by default**: the receiver does not request it (`DEFAULT_EVENTS_REQUESTED` is unchanged) and does not remove tokens on it. To opt in, request it and add it to `removeTokensOn`:

```ts
new SignalsReceiver({
  // ...
  relyingParty: rp,
  eventsRequested: [...DEFAULT_EVENTS_REQUESTED, EVENT.identifierChanged],
  removeTokensOn: [...DEFAULT_TOKEN_REMOVING_EVENTS, EVENT.identifierChanged],
});
```

## Redaction

`util.inspect` and `String()` of an `OidcLogin` or an `AccessToken` show `[redacted]` in place of every token and of the application's session id, so a log line or a debugger never prints one. `JSON.stringify` of them is unchanged and carries the tokens, because applications persist sign-in results with it; keep that output where you keep secrets. `util.inspect`, `JSON.stringify` and `String()` of a `RelyingParty`, its `config`, a key provider, a `MemoryTokenStore` and a `MemorySessionIndex` show `[redacted]` (or nothing) in place of every client secret, private key, cache key and entry. The members themselves are unchanged for the application to read. No log line or error message of the library carries a token.

## Wiping

JavaScript cannot reliably wipe memory: strings are immutable and the garbage collector copies freely. The library does what it can: the random keys are `KeyObject`s held by OpenSSL, the bytes they were made from are zero-filled, plaintext buffers are zero-filled after each encryption and decryption, and `RandomCacheKeyProvider.destroy()` drops its keys. Process-wide hardening (no core dumps, locked pages) is the host's business; this library never changes the process.

## Several processes

Give every process the same `tokenStore` (with `compareAndSet`), the same `cacheKeyProvider`, the same `cacheNamespace` (the default is, for one client id) and the same `dpopKey`, since cached DPoP-bound tokens are bound to it.
