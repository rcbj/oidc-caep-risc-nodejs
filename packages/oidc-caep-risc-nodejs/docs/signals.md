# Handling CAEP and RISC events

A server-side application has one Shared Signals stream for everyone who uses it. The receiver polls that stream, verifies each Security Event Token, and tells the application which of its own sessions the event is about. The browser never sees the transmitter, and it never holds the token the receiver authenticates with.

The default is on. `signals: false` turns CAEP and RISC off, drops `ssf.read` and `ssf.manage` from the authorization request, and does not contact a transmitter. The receiver below is not started. A caller who constructs `SignalsReceiver` has opted in.

The event type URIs are the same ones [oidc-caep-client](https://github.com/rcbj/oidc-caep-client) uses. CAEP events are about sessions. RISC events are about accounts. SSF's own two events are about the stream.

## What the receiver ends

By default these end the local sessions they name:

| Event | Why the session ends |
|---|---|
| `session-revoked` | That provider session was revoked. Only the local sessions with that `sid` end. |
| `sessions-revoked` | Every session of that account was revoked. |
| `account-disabled` | The account can no longer sign in. |
| `account-purged` | The account was deleted. |
| `credential-compromise` | A credential of that account was compromised. |

Anything else is delivered to `on` and left in place. `credential-change` is recorded and does not end the session. `verification` and `stream-updated` name no person.

Pass `endOn` to choose a different set. The URIs are on `EVENT` in [the reference](../README.md).

With `relyingParty` set, the matching sessions' cached tokens are also removed, through the token store, so every process sharing it sees the removal: for every ending event (even when `onEndSessions` throws), and for CAEP `credential-change` and `token-claims-change`, which do not end the application's session but leave it with no tokens until the person signs in again. `removeTokensOn` (default `DEFAULT_TOKEN_REMOVING_EVENTS`) chooses that set.

A removal that cannot be done now (a store or key error) leaves the SET unacknowledged, so it is delivered again, for `retryWindowMs` (default 15 minutes); after that it is refused and its events are retried from the receiver's bounded retry list at every poll, for the sessions created by the SET's `iat` plus `retryClockSkewMs` (default 60 s), where that `iat` is never later than the SET's first failure here. An event about several sessions removes every one it can; those are reported to `onEndSessions` at once, and a redelivery reports only the rest. The tokens and index rows are removed before `onEndSessions` runs; if it throws, that is logged and the SET acknowledged; a SET already applied is acknowledged again and not applied twice. Pass `receiver` to `complete()` to track a session before its tokens are cached. See [The token cache](../../../docs/token-cache.md).

RISC `identifier-changed` is opt-in: the receiver does not ask for it by default. To remove a person's cached tokens when their identifier changes, request it and add it to `removeTokensOn`:

```ts
import { DEFAULT_EVENTS_REQUESTED, DEFAULT_TOKEN_REMOVING_EVENTS, EVENT, SignalsReceiver } from 'oidc-caep-risc-nodejs';

const receiver = new SignalsReceiver({
  // ...
  relyingParty: rp,
  eventsRequested: [...DEFAULT_EVENTS_REQUESTED, EVENT.identifierChanged],
  removeTokensOn: [...DEFAULT_TOKEN_REMOVING_EVENTS, EVENT.identifierChanged],
});
``` See [The token cache](../../../docs/token-cache.md).

## Authentication

iya-sts accepts an access token on `/ssf` when the token's scope includes `ssf.manage` and the application holds the `SSF_MANAGE` role. `ssf.manage` covers read. The token is the application's, from the client-credentials grant, not a person's access token. `rp.signalsRequest(scope)` sends every call with it: as a DPoP-bound token with a proof (`ath`, `htm`, `htu`, and a retry when the transmitter asks for a nonce) when DPoP is in use, as a Bearer token otherwise:

```ts
import { RelyingParty, SignalsReceiver, trackedFromLogin } from 'oidc-caep-risc-nodejs';

const rp = await RelyingParty.fromFile('oidc.json');
const receiver = new SignalsReceiver({
  transmitter: 'https://idp.example',
  tls: rp.tls(),
  request: rp.signalsRequest('ssf.manage'),
  relyingParty: rp,   // an ended session's cached tokens are removed too
  description: 'app',
  onEndSessions: async (ids, event) => {
    for (const id of ids) await sessions.end(id);
  },
});
receiver.on('*', (event) => log(event));
await receiver.start();
```

The grant has to be registered on the client, next to `authorization_code` and `refresh_token`. The setup script does that. The client-credentials token is cached until shortly before it expires; a 401 that is not a nonce challenge drops it, so the next call takes a new one.

`headers`, called with each call's method and URL, is still there for an application that sends its own authorization. Mutual TLS is the other way in. Pass `cert` and `key` on `tls` and omit `request` and `headers`. The demo uses `signalsRequest`, because the confidential client already has a secret and iya-sts will mint the application token.

## After each sign-in

```ts
await receiver.track(trackedFromLogin(localId, login, expiresAt));
```

That records the subject's `sub` as the person, the email, and the ID token `sid` as the provider session. `session-revoked` matches the provider session. The account events match the person (a bare opaque subject is the subject identifier), then the email (compared without case; an email is matched only when verified: `email_verified` true in the ID token, or in `userinfo` passed to `trackedFromLogin`); one that names only a provider session matches every session of the people whose sessions came from it, or just those sessions when no owner is known. `untrack` after a local sign-out; with `relyingParty` set it also removes that session's cached tokens.

`track` and `untrack` may run concurrently, also for one person signing in and out in two tabs. The Add Subject and Remove Subject calls for one subject never overlap: each waits for the one before it and decides from the sessions tracked at that moment. Sessions tracked before `start()` has found the stream are added when it has. A refused Add Subject is asked again at that person's next `track`.

## Handlers

```ts
receiver.on(EVENT.credentialChange, (event) => {
  // event.payload is the event's own members. event.sessions are the local ids.
});
```

A handler that throws is logged. The SET is still acknowledged, so a bug in a handler does not make the transmitter redeliver forever. `onEndSessions` is the same: if it throws, the receiver logs it and still acknowledges.

## The stream

`start` reads `/.well-known/ssf-configuration` (the issuer path with the well-known segment inserted, then the same path appended), loads the JWKS, and uses this application's poll stream or creates one. `verify(state)` asks the transmitter for a verification event. The demo shows that event only on the account that asked.

Each SET's signature is verified against the transmitter's JWKS with the same verifier as the ID token, with any algorithm in `ASYMMETRIC_JWS_ALGS` ([Signature algorithms](../../../docs/algorithms.md#signature-algorithms)). The key is chosen by `kid`, never from the token, and must fit the algorithm. HMAC and `none` are refused. Polls do not overlap. A signature that does not verify is reported back as `invalid_key` on the next poll, after one refresh of the JWKS. The poll timer does not keep the process alive.
