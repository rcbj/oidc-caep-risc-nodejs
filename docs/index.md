---
title: oidc-caep-risc-nodejs
---

# oidc-caep-risc-nodejs

A **confidential OpenID Connect client** for **server-side** Node.js applications: the traditional web application that renders its pages on the server and keeps its session there. It covers:

- **Authorization Code with PKCE**, always S256. The browser carries a code. Tokens stay in the server.
- **Client authentication** at the token endpoint: `client_secret_basic` (the default), `client_secret_post`, or `private_key_jwt`. A public client (`none`) is refused.
- **The same discovery document and the same default scopes** as [oidc-caep-client](https://github.com/rcbj/oidc-caep-client): `openid profile email offline_access ssf.read ssf.manage`. That project is a browser application. This one is not. `signals: false` removes `ssf.read` and `ssf.manage` from the authorization request.
- **ID tokens checked** against the provider's JWKS: RS256 by default (`idTokenSigningAlgs` widens it to any of the [signature algorithms](#signature-algorithms), an HMAC one only when named, and every allowed algorithm must be advertised; `none` never), `typ` and `at_hash` required (`requireIdTokenTypAndAtHash`), issuer, audience, nonce, age, `iat` not in the future, `c_hash`, and `acr` when `acr_values` was requested.
- **DPoP** (RFC 9449, `dpop: auto` by default): an ES256 key per relying party, a proof on the PAR and token requests, on UserInfo and on every call to the Shared Signals transmitter, `dpop_jkt` on the authorization request, and the `DPoP-Nonce` retry.
- **Pushed authorization** (`par: auto`), always used when the provider requires it.
- **A per-session token cache**: `accessToken(session)` returns a valid access token, refreshing it when it has 30 seconds or less left. The store can be replaced by a shared one.
- **CAEP and RISC** on one Shared Signals poll stream, authenticated with the application's own client-credentials token (`ssf.manage`). The default is on. `signals: false` turns CAEP and RISC off, drops those two scopes, and does not contact a transmitter.

It is TypeScript and works from JavaScript, needs no web framework, and depends on [`jose`](https://github.com/panva/jose). A `pep` section also needs [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs), an optional peer dependency pinned to a commit (`npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2`). iya-pep is also on npm as `iya-pep`, but this library still names that commit. Without a `pep` section the process does not load it, and a `pep` section without it is refused. It is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/).

MIT licensed. © 2026 Iya CyberSecurity Solutions, LLC.

## Install

```sh
npm install oidc-caep-risc-nodejs
```

## Where to read

- **[Server-side guide](guide.md):** the configuration, the login route, the callback, and the session.
- **[Handling CAEP and RISC events](signals.md):** what the receiver ends, and how it authenticates.
- **[Configuration and API reference](reference.md):** every setting, what is checked, and the API.
- **[TypeScript API](api/)** (TypeDoc), generated from the source.
- **[Setting up iya-sts](configure.md):** registering the confidential client.
- **[Using the iya-sts Remote PEP](remote-pep.md):** asking iya-sts whether a signed-in person may do something.
- **[Running the demo](demo.md):** a complete application in one container.
- **[Development and releases](development.md):** tests, CI, branches and versions.

## Quick look

```ts
import { RelyingParty } from 'oidc-caep-risc-nodejs';

const rp = await RelyingParty.fromFile('oidc.json');

// /login
const request = await rp.authorize();          // keep state, nonce and codeVerifier
// redirect the browser to request.url

// /callback
const who = await rp.complete(query, request, { session: mySessionId });
console.log(who.subject, who.email);

// any later request in that session
const token = await rp.accessToken(mySessionId);   // refreshed when it is about to expire
```

The configuration is the same shape oidc-caep-client uses, plus the secret:

```json
{
  "metadataUrl": "https://localhost:8081/.well-known/openid-configuration",
  "client_id": "app",
  "clientSecret": "env:OIDC_CLIENT_SECRET",
  "redirectUri": "http://localhost:3000/callback",
  "scopes": "openid profile email offline_access ssf.read ssf.manage",
  "tokenEndpointAuthMethod": "client_secret_basic"
}
```

## Signature algorithms

### Verified

Every signature this client verifies (an ID token, a signed UserInfo response, a Security Event Token) goes through one verifier, `src/ssf/jws.ts`, with node:crypto. `ASYMMETRIC_JWS_ALGS` is its list of asymmetric algorithms. An ID token or signed UserInfo response is accepted only with an algorithm in `idTokenSigningAlgs` (default `["RS256"]`) or the pinned `idTokenSignedResponseAlg`, and the provider must advertise it; a SET may use any algorithm on `ASYMMETRIC_JWS_ALGS`.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | ID tokens, signed UserInfo, SETs | RSA key of 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | ID tokens, signed UserInfo, SETs | RSA key of 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | ID tokens, signed UserInfo, SETs | RSA key of 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | ID tokens, signed UserInfo, SETs | salt = hash length; RSA key of 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | ID tokens, signed UserInfo, SETs | salt = hash length; RSA key of 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | ID tokens, signed UserInfo, SETs | salt = hash length; RSA key of 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | ID tokens, signed UserInfo, SETs | `crv` must be `P-256`; the signature is raw `r` then `s` |
| `ES384` | ECDSA P-384, SHA-384 | ID tokens, signed UserInfo, SETs | `crv` must be `P-384` |
| `ES512` | ECDSA P-521, SHA-512 | ID tokens, signed UserInfo, SETs | `crv` must be `P-521` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | ID tokens, signed UserInfo, SETs | `crv` must be `secp256k1` |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 and Ed448 | ID tokens, signed UserInfo, SETs | the key's `crv` decides the curve |
| `Ed25519` | EdDSA on Ed25519 (RFC 9864) | ID tokens, signed UserInfo, SETs | an Ed25519 key only |
| `ML-DSA-44` | ML-DSA (FIPS 204) | ID tokens, signed UserInfo, SETs | `AKP` key (RFC 9964) with the same `alg`; pure, empty context |
| `ML-DSA-65` | ML-DSA (FIPS 204) | ID tokens, signed UserInfo, SETs | as `ML-DSA-44` |
| `ML-DSA-87` | ML-DSA (FIPS 204) | ID tokens, signed UserInfo, SETs | as `ML-DSA-44` |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | ID tokens, signed UserInfo, SETs | `AKP` key with the same `alg`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | ID tokens, signed UserInfo, SETs | as `SLH-DSA-SHA2-128s` |
| `ML-DSA-44-ES256` | composite ML-DSA-44 + ECDSA P-256 | ID tokens, signed UserInfo, SETs | draft name |
| `ML-DSA-65-ES256` | composite ML-DSA-65 + ECDSA P-256 | ID tokens, signed UserInfo, SETs | draft name |
| `ML-DSA-65-ES384` | composite ML-DSA-65 + ECDSA P-384 | ID tokens, signed UserInfo, SETs | draft name |
| `ML-DSA-87-ES384` | composite ML-DSA-87 + ECDSA P-384 | ID tokens, signed UserInfo, SETs | draft name |
| `ML-DSA-44-Ed25519` | composite ML-DSA-44 + Ed25519 | ID tokens, signed UserInfo, SETs | draft name |
| `ML-DSA-65-Ed25519` | composite ML-DSA-65 + Ed25519 | ID tokens, signed UserInfo, SETs | draft name (-03) |
| `ML-DSA-87-Ed448` | composite ML-DSA-87 + Ed448 | ID tokens, signed UserInfo, SETs | draft name (-03) |
| `HS256` | HMAC SHA-256 | ID tokens and signed UserInfo, only when named in `idTokenSigningAlgs` | the client secret is the key, at least 32 octets; never on a SET |
| `HS384` | HMAC SHA-384 | ID tokens and signed UserInfo, only when named in `idTokenSigningAlgs` | the client secret is the key, at least 48 octets; never on a SET |
| `HS512` | HMAC SHA-512 | ID tokens and signed UserInfo, only when named in `idTokenSigningAlgs` | the client secret is the key, at least 64 octets; never on a SET |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and the -03 encodings are both accepted (ECDSA public key `0x04 || x || y` with a DER signature, or `x || y` with `r || s`), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are still draft names.
- **Keys** are chosen by `kid` from the published JWKS, never from the token, and must fit the algorithm: an EC key on the algorithm's curve, an `OKP` key whose `crv` the algorithm uses, an `AKP` key whose `alg` is the algorithm. An RSA key under 2048 bits is refused.
- **Refused:** `none`, always; `HS256`, `HS384`, `HS512` on a SET (a transmitter signs with its private key), and on an ID token unless named. A header with `crit` is refused.
- **HMAC client secret:** at least as long as the hash: 32 octets for `HS256`, 48 for `HS384`, 64 for `HS512` (RFC 7518 section 3.2). A client registered with a shorter secret needs a new one.
- **Runtime:** node:crypto alone, with the OpenSSL 3.5 Node.js bundles; `jose` is used only to sign (client assertions and DPoP proofs), never to verify. Node.js 24.22.1 or later (`engines: >=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497); Node.js 24.8.0 is the oldest Node.js 24 that verifies ML-DSA with a context string and reads SLH-DSA keys. CI runs the suite on 24.22.1 as well as on the Node 26.13.1 image.
- **Interop:** `test/sig-interop.test.ts` runs every algorithm against vectors produced by iya-sts's own signer (`packages/oidc-caep-risc-nodejs/test/fixtures/sig-interop`), through the verifier and through the receiver's poll, and fails if an algorithm on the list has no passing vector. `test/id-token-algorithms.test.ts` signs in once per algorithm on `ASYMMETRIC_JWS_ALGS`, `at_hash` included.

`at_hash` and `c_hash` are the left half of the hash below, base64url (`CLAIM_HASH` in `src/id-token.ts`, the hashes iya-sts uses; no standard defines them for the post-quantum and composite algorithms, so it is an explicit table, never digits read from the name):

| `alg` | Hash |
|---|---|
| `RS256` | SHA-256 |
| `RS384` | SHA-384 |
| `RS512` | SHA-512 |
| `PS256` | SHA-256 |
| `PS384` | SHA-384 |
| `PS512` | SHA-512 |
| `ES256` | SHA-256 |
| `ES384` | SHA-384 |
| `ES512` | SHA-512 |
| `ES256K` | SHA-256 |
| `EdDSA` | SHA-512 (both curves) |
| `Ed25519` | SHA-512 |
| `ML-DSA-44` | SHA-256 |
| `ML-DSA-65` | SHA-384 |
| `ML-DSA-87` | SHA-512 |
| `SLH-DSA-SHA2-128s` | SHA-256 |
| `SLH-DSA-SHAKE-128s` | SHA-256 |
| `ML-DSA-44-ES256` | SHA-256 |
| `ML-DSA-65-ES256` | SHA-256 |
| `ML-DSA-65-ES384` | SHA-384 |
| `ML-DSA-87-ES384` | SHA-384 |
| `ML-DSA-44-Ed25519` | SHA-512 |
| `ML-DSA-65-Ed25519` | SHA-512 |
| `ML-DSA-87-Ed448` | SHAKE256, 114-octet output |
| `HS256` | SHA-256 |
| `HS384` | SHA-384 |
| `HS512` | SHA-512 |

### Signed by the library

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| `private_key_jwt` client assertion (RFC 7523), on every form POST to the provider: the token request (code, refresh, client credentials) and the pushed authorization request (`applyClientAuth` in `src/client-auth.ts`) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA` (Ed25519 only), `Ed25519`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`: what `jose` 6 signs with a PKCS#8 key. Not `ES256K`, Ed448, SLH-DSA, the composites, or HMAC (`client_secret_jwt` is not offered) | `RS256` | RSA of 2048 bits or more (`jose` refuses a smaller key when it signs); EC on the algorithm's curve; Ed25519; ML-DSA of the named size. The key must fit `privateKeyAlg`, which is checked when the relying party is created | `tokenEndpointAuthMethod: "private_key_jwt"`, `privateKey` (PKCS#8 PEM), `privateKeyAlg`. Header `alg`, `typ: JWT`; claims `iss` = `sub` = the client id, `aud` = the issuer, `jti` (random UUID), `iat`, `exp` = `iat` + 60 s. `privateKeyAlg` is not compared with the provider's `token_endpoint_auth_signing_alg_values_supported` |
| DPoP proofs (RFC 9449) on the token and pushed authorization requests, on resource calls through `fetchResource`, and from `dpopProof()` (`DpopSigner.proof` in `src/dpop.ts`) | `ES256` only (`DPOP_ALG`) | `ES256` | EC P-256: generated in memory when the relying party is created, or the `dpopKey` PEM, which must be P-256 | `dpop` (`auto` uses DPoP when the provider lists `ES256` in `dpop_signing_alg_values_supported`; `always` fails at creation otherwise; `never`), `dpopKey`. Header `typ: dpop+jwt`, `alg`, the public `jwk`; claims `jti`, `htm`, `htu` (no query or fragment), `iat`, `nonce` when the server gave one, `ath` with an access token |

The library sends no request object (JAR): with PAR the authorization parameters are posted as a form, authenticated as above, and nothing else in the request is signed. The embedded PEP's RFC 7523 assertion is signed by the optional `iya-pep` package with `pep.assertionKey` and its own DPoP key, not by this library.

## Encryption algorithms

This library performs no encryption or decryption. It does not decrypt an encrypted (JWE) ID token or UserInfo response, and does not ask for one: an ID token that is not a three-part compact JWS is refused. Nothing in the token store is encrypted by the library (`MemoryTokenStore` is this process's memory; a custom `TokenStore` is the application's). TLS is Node.js's (`node:tls`), not the library's.

**Other cryptography:** PKCE `S256` (RFC 7636, `codeChallengeS256` in `src/pkce.ts`); `state`, `nonce` and the code verifier, 32 random bytes each from `node:crypto` `randomBytes`; `state` and `nonce` compared in constant time; DPoP `ath` and `dpop_jkt` (the RFC 7638 SHA-256 JWK thumbprint); `at_hash`/`c_hash` per the table above (`CLAIM_HASH` in `src/id-token.ts`).
