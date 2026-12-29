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
| `cacheKeyProvider` | for a `MemoryTokenStore`: a `RandomCacheKeyProvider` made for this relying party. For any other store: **none** (off) | Encrypts every entry and keys the slot HMAC. Opt in for a shared or persistent store. |
| `idleTimeout` | 24 hours (`DEFAULT_IDLE_TIMEOUT_MS`) | Milliseconds a session may go unused. `0` turns it off. |
| `absoluteLifetime` | 30 days (`DEFAULT_ABSOLUTE_LIFETIME_MS`) | Milliseconds after the sign-in a session lasts, however often it is refreshed. `0` turns it off. |
| `cacheNamespace` | `oidc-caep-risc-nodejs/<client_id>` | Bound into every encrypted entry. Processes that share a store use the same one. |
| `log` | `console` | Where the one warning below goes. |
| `dpop` (configuration) | `auto`, unchanged | Proofs, and DPoP-bound tokens, when the provider advertises `dpop_signing_alg_values_supported`. `always` and `never` as before. |

On the `SignalsReceiver`: `removeTokensOn` (default `DEFAULT_TOKEN_REMOVING_EVENTS`, below). It does anything only when the application has set up a receiver and given it `relyingParty`.

What is always on, and needs nothing external: encryption of the library's memory store, hashed slots, lifetimes checked at read, the single-flight refresh with compare-and-set, and redaction.

## Encrypted entries

Every entry a store holds is an envelope:

```json
{ "v": 1, "kid": "…", "nonce": "…", "ct": "…", "version": 1767052800000001 }
```

`ct` is AES-256-GCM (node:crypto) over the entry, with the 16-byte tag appended; `nonce` is 12 fresh random bytes for every write; both are base64url. The additional authenticated data is the length-prefixed (4-byte big-endian length, then the bytes) concatenation of `iya-token-cache/v1`, the namespace, the hashed slot and the `kid`, so an entry copied to another slot, another application's namespace or under another key id does not open. `version` is also sealed inside the ciphertext and must match.

An entry that does not open — a changed byte, a retired key, another slot's entry, or a plain entry from before a key was configured — is no session: it is deleted, and `accessToken` answers as for a session that was never signed in (the person signs in again). It is never an error the application has to handle.

## Key providers

```ts
interface CacheKeyProvider {
  current(): { kid: string; key: Uint8Array | KeyObject } | Promise<…>;  // 32 bytes
  byId(kid: string): Uint8Array | KeyObject | undefined | Promise<…>;
  indexKey(): Uint8Array | KeyObject | Promise<…>;                       // 32 bytes
}
```

- **`RandomCacheKeyProvider`** (the default for `MemoryTokenStore`): a random key and a random index key, made when the relying party is built and held only in memory, as node:crypto `KeyObject`s. They are never exported, logged or written down. Another process, or the same one after a restart, cannot read what it wrote — for a memory store, that is what you want.
- **`StaticCacheKeyProvider(keys, currentKid, indexKey)`** for a shared or persistent store: `keys` maps key ids to 32 bytes from your configuration or secret store. Every process gets the same keys.
- **A KMS**: implement the interface; each method may return a promise. No KMS SDK is a dependency of this library.

```ts
import { RelyingParty, StaticCacheKeyProvider } from 'oidc-caep-risc-nodejs';

const cacheKeyProvider = new StaticCacheKeyProvider(
  { '2027-01': Buffer.from(process.env.CACHE_KEY_2027_01!, 'base64') }, '2027-01',
  Buffer.from(process.env.CACHE_INDEX_KEY!, 'base64'));
const rp = await RelyingParty.fromFile('oidc.json', { tokenStore: myRedisStore, cacheKeyProvider });
```

**Rotation:** add the new key, make it current, keep the old one until its entries have expired (at most `absoluteLifetime`), then drop it. Entries are written with `current()` and read by their own `kid`. The index key must not change: changing it orphans every entry, and everyone signs in once again.

**An application store with no provider** keeps working as before: its entries are written as plain JSON (the session's members plus `version`, `createdAt`, `lastUsedAt`), and the relying party logs one warning, when it is built, naming `cacheKeyProvider`.

## Hashed slots

A store is never keyed by the application's session id. The slot is `base64url(HMAC-SHA-256(indexKey, sessionId))`, or `base64url(SHA-256(sessionId))` when there is no provider. The default `MemorySessionIndex` of the Shared Signals receiver does the same: its slots and its lookups by person, email and provider session are HMACs under a random in-memory key, and the session it returns is encrypted. An application's own `SessionIndex` is given the values as before.

**Upgrading changes the slots**, so sessions in a persistent store from an earlier version are not found: those people sign in once again. Nothing else is needed.

## Lifetimes, checked at read

Each entry carries `createdAt` (the sign-in; a refresh keeps it) and `lastUsedAt`. A read of an entry older than `absoluteLifetime`, or unused for `idleTimeout`, deletes it and answers no session. There is no timer: the check is at the read, and the store's own size bound stays at its insert. `lastUsedAt` is written back at most once a minute, by compare-and-set, so a read stays one store call.

## Refresh

- **One refresh per session at a time in a process**: concurrent `accessToken` calls wait for the one in flight.
- **Written back by compare-and-set** against the version that was read. `TokenStore` has an optional `compareAndSet(slot, expectedVersion, next)` (`next` `null` deletes; `expectedVersion` `undefined` means "the slot is empty"); `MemoryTokenStore` implements it. **A store without it** gets read, compare, write — not atomic between processes; give a shared store `compareAndSet` (a Redis `WATCH`/Lua script, an SQL `UPDATE … WHERE version = ?`).
- **A refresh never brings back a deleted entry**: a sign-out, a revocation or a newer sign-in under the same id while the request was out wins.
- **A refused refresh token** (`invalid_grant`) — what the loser of a race with another process sees when the provider rotates refresh tokens — makes the relying party wait 50 ms and read the store once more: if another process has rotated the tokens, its tokens are used; otherwise the entry is deleted and the person signs in again.

## Revocation on Shared Signals

With a `SignalsReceiver` given `relyingParty`, these events remove the matching sessions' entries through the store, so every process that shares it sees the removal at its next read:

| Event | Sessions | Also ends the application's session (`onEndSessions`) |
|---|---|---|
| CAEP `session-revoked` | the one started from the named provider session (`sid`), else every session of the person | yes |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise` | every session of the person | yes |
| CAEP `credential-change`, `token-claims-change`; RISC `identifier-changed` | every session of the person | no: the tokens go, the next `accessToken` asks for a new sign-in |

`removeTokensOn` replaces the second list; `endOn` the first. An ending event still removes the tokens when `onEndSessions` throws. `identifier-changed` is now among the events the receiver asks for. With no receiver, nothing here changes.

## Redaction

`util.inspect`, `JSON.stringify` and `String()` of an `OidcLogin`, an `AccessToken`, a `RelyingParty`, its `config`, a key provider, a `MemoryTokenStore` and a `MemorySessionIndex` show `[redacted]` (or nothing) in place of every token, client secret, private key and cache key. The members themselves are unchanged for the application to read. No log line or error message of the library carries a token.

## Wiping

JavaScript cannot reliably wipe memory: strings are immutable and the garbage collector copies freely. The library does what it can: the random keys are `KeyObject`s held by OpenSSL, the bytes they were made from are zero-filled, plaintext buffers are zero-filled after each encryption and decryption, and `RandomCacheKeyProvider.destroy()` drops its keys. Process-wide hardening (no core dumps, locked pages) is the host's business; this library never changes the process.

## Several processes

Give every process the same `tokenStore` (with `compareAndSet`), the same `cacheKeyProvider`, the same `cacheNamespace` (the default is, for one client id) and the same `dpopKey`, since cached DPoP-bound tokens are bound to it.
