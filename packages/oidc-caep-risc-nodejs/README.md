# oidc-caep-risc-nodejs

A **confidential OpenID Connect client** for server-side Node.js applications: Authorization Code (OpenID Connect Core section 3.1) with PKCE (RFC 7636), client authentication at the token endpoint, and a CAEP and RISC receiver on one Shared Signals poll stream (RFC 8936). Written in TypeScript, usable from JavaScript (ESM, or `require()` on Node.js 24.22.1+, the engines floor). Runtime dependencies: none but Node.js itself (every signature, signing key and decryption is node:crypto) and, only to enable the embedded PEP, [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs), an optional peer dependency pinned to a commit: `npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2`. iya-pep is also on npm as `iya-pep`, but this library still names that commit. A process with no `pep` section does not load it; a `pep` section without it is refused at `RelyingParty.create`. `decide` and `decideSession` answer with the package's `Decision` instance; its type is exported as `Decision`, the package's members written out so the declarations do not need the package. Everything else is `node:crypto`, `node:http` and `node:https`.

The client is confidential. `token_endpoint_auth_method` of `none` is refused. A public client belongs in [oidc-caep-client](https://github.com/rcbj/oidc-caep-client), which is a browser application. The discovery URL and the default scopes here are the same ones that project uses.

**Documentation:** <https://rcbj.github.io/oidc-caep-risc-nodejs/> (guide, Shared Signals, API reference)

```sh
npm install oidc-caep-risc-nodejs
```

It speaks no web framework. The calls take and return plain values, so it fits Express, Fastify, Koa or `node:http` alike. See the [server-side guide](docs/guide.md).

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).

## Quick look

```ts
import { RelyingParty, OidcError } from 'oidc-caep-risc-nodejs';

const rp = await RelyingParty.fromFile('oidc.json');

// GET /login. Keep the transaction (state, nonce, code verifier) until the browser comes back.
const request = await rp.authorize();
// redirect the browser to request.url

// GET /callback
try {
  const who = await rp.complete(query, request, { session: mySessionId });
  // who.subject, who.email, who.claims. The tokens stay in this process, cached under mySessionId.
} catch (err) {
  if (err instanceof OidcError) console.warn(err.code, err.message);
}

// Later: a valid access token for that session, refreshed when it is about to expire.
const token = await rp.accessToken(mySessionId);   // { accessToken, tokenType: 'DPoP' or 'Bearer', expiresAt }
```

From JavaScript it is the same without the types:

```js
const { RelyingParty } = await import('oidc-caep-risc-nodejs');   // or require('oidc-caep-risc-nodejs') on Node.js 24.22.1+
```

## The configuration

Names follow oidc-caep-client where the two overlap (`metadataUrl`, `client_id`, `scopes` as one string).

```json
{
  "metadataUrl": "https://localhost:8081/.well-known/openid-configuration",
  "client_id": "app",
  "clientSecret": "env:OIDC_CLIENT_SECRET",
  "redirectUri": "https://app.example/callback",
  "postLogoutRedirectUri": "https://app.example/",
  "scopes": "openid profile email offline_access ssf.read ssf.manage",
  "tokenEndpointAuthMethod": "client_secret_basic"
}
```

| Setting | Default | |
|---|---|---|
| `metadataUrl` | one of this or `metadataFile` | The provider's `/.well-known/openid-configuration`. The issuer is the URL with that suffix removed, and the document's `issuer` must equal it. |
| `metadataFile` | — | A metadata document on disk, used instead of fetching `metadataUrl`. |
| `client_id` | required | Also accepted as `clientId`. |
| `clientSecret` | required for the secret methods | The secret, `env:NAME`, or `file:path` (relative to the configuration file). |
| `privateKey` | required for `private_key_jwt` | PEM PKCS#8, a path, `env:` or `file:`. |
| `privateKeyAlg` | the key's | The algorithm of the client assertion: it must fit the key (an RSA key may pick `RS256`/`RS384`/`RS512`/`PS256`/`PS384`/`PS512`; default `RS256`) and be in the provider's `token_endpoint_auth_signing_alg_values_supported` when it publishes one. |
| `tokenEndpointAuthMethod` | `client_secret_basic` | `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. `none` is refused. |
| `redirectUri` | required | Where the provider sends the browser. `https`, or `http` on a loopback host (`localhost`, `127.0.0.1`, `[::1]`). Also `redirect_uri`. A per-request `redirectUri` passed to `authorize` is held to the same rule. |
| `postLogoutRedirectUri` | — | Sent on the end-session URL when the provider has one. The same rule as `redirectUri`. |
| `scopes` | `openid profile email offline_access ssf.read ssf.manage` | A space-separated string, or an array. Must include `openid`. `signals: false` removes `ssf.read` and `ssf.manage` after the default is applied. |
| `idTokenSigningAlgs` | `["RS256"]` | The ID token algorithms accepted. Each must also be advertised by the provider (the accepted set is the overlap; an empty overlap fails at creation). `none` is refused. An HMAC algorithm is accepted only when it is named, and the client secret is the key. |
| `idTokenSignedResponseAlg` | — | Pin one `alg`. When set it replaces `idTokenSigningAlgs`, and it must be advertised. |
| `requireIdTokenTypAndAtHash` | `true` | The ID token header must carry `typ` `JWT` or `application/jwt`, and when the token response carries an access token the ID token must carry a matching `at_hash`. `false` checks each only when it is present, for a provider that omits them. |
| `acrValues` | — | `acr_values` for every authorization request (a space-separated string or an array). The ID token from the code exchange must carry `acr`, and it must be one of them. |
| `par` | `auto` | `auto` uses pushed authorization when the provider advertises it, `always` requires it, `never` puts the parameters on the authorization URL. When the provider sets `require_pushed_authorization_requests`, `auto` always pushes and `never` fails at creation. |
| `dpop` | `auto` | DPoP (RFC 9449). `auto` uses it when the provider's `dpop_signing_alg_values_supported` includes `ES256`, `always` fails at creation when it does not, `never` sends no proofs. |
| `dpopKey` | — | The DPoP private key: a PEM or a private JWK (any key the library signs with; Ed448 refused until rcbj/iya-sts#2708), a path, `env:` or `file:`. Without it, a key for `dpopAlg` is generated when the relying party is created and held in memory only. Name one when several processes share sign-ins. |
| `dpopAlg` | the key's, or `ES256` | The DPoP proof algorithm (`ES256`, `ML-DSA-65`, `ML-DSA-44-ES256`, ...). The provider must list it in `dpop_signing_alg_values_supported`. |
| `encryptionKeys` | — | This client's private encryption keys for JWE ID Tokens and UserInfo: a JWK Set or array of private JWKs, inline JSON, a path, `env:` or `file:`. See [Encryption algorithms](#encryption-algorithms). |
| `allowCbcJwe` | `false` | Also accept `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512` content encryption. |
| `clockToleranceSec` | `30` | How far the two clocks may disagree, for the ID token's `exp`, `iat` and `auth_time`. An `iat` further than this in the future is refused. |
| `maxIdTokenAgeSec` | `600` | Refuse an ID token whose `iat` is older than this. |
| `allowInsecure` | `false` | Allow an `http` issuer and endpoints. It does not relax the redirect-URI rule. |
| `tlsCa` | — | CA trust chain for the provider's TLS listener. PEM, `file:path`, `env:NAME`, or a path, trusted in addition to node's own store. A missing file is ignored. |
| `signals` | on | `false` turns CAEP and RISC off. No `ssf` block is resolved, the transmitter is not contacted, and `ssf.read` and `ssf.manage` are not requested. Anything other than `true` or `false` is an error. Omitted is the same as `true`. |
| `ssf.transmitter` | — | The Shared Signals transmitter, used when signals are on. Its configuration is read from `/.well-known/ssf-configuration`. |
| `ssf.pollIntervalMs` | `5000` | How long the receiver waits between empty polls. |
| `ssf.addSubjects` | on | `false` turns Add Subject and Remove Subject off. Anything other than `true` or `false` is an error. |
| `pep` | off | An object. Present, the relying party builds an embedded iya-sts PEP (`iya-pep`). `name` and `assertionKey` are required. `mode` defaults to `local`. `pdpUrl` defaults to the provider's issuer and `application` to `clientId`. See [Using the iya-sts Remote PEP](https://rcbj.github.io/oidc-caep-risc-nodejs/remote-pep.html). |

`RelyingParty.create(config)` takes the same members after `resolveConfig` has read the files. A configuration built by hand gets the same defaults and the same checks: the members with a default may be left out, and the redirect URIs are held to the same rule. `RelyingParty.create(config, { tokenStore })` and `RelyingParty.fromFile(path, { tokenStore })` take the session cache's store (see below).

## What a sign-in does

`authorize` always sends `response_type=code`, `state`, `nonce`, and PKCE S256, `acr_values` when the setting or the request names any, and `dpop_jkt` when DPoP is in use. With `par` of `auto` or `always`, and a provider that has a pushed authorization endpoint, those parameters are posted there (with client authentication and a DPoP proof) and the browser is sent only `client_id` and `request_uri`. The requested `acr_values` are kept in the transaction.

`prompt=login` asks the provider to authenticate again, which is how a second account is added in one browser. `expectedSub` makes `complete` refuse a callback that comes back as someone else.

`complete` refuses an access token, ID token, or refresh token on the redirect. It checks `state`, checks `iss` (and requires it when the provider advertises `authorization_response_iss_parameter_supported`), and accepts a code once. The token request authenticates the client, sends the code verifier, and carries a DPoP proof when DPoP is in use. The response must carry an ID token, and its `token_type` must be `DPoP` when a proof was sent and `Bearer` when none was (case-insensitive).

The ID token (and a signed UserInfo response) is verified with node:crypto (`src/ssf/jws.ts`, the same verifier as the Security Event Tokens) against the provider's JWKS, fetched with this process's TLS settings:

- `alg` is the pinned one, or one of `idTokenSigningAlgs` (default `RS256`) that the provider advertises. `none` is refused. HMAC (`HS256`, `HS384`, `HS512`) is refused unless it was named, and then the client secret is the key and must be at least the hash's length (RFC 7518 section 3.2).
- The algorithms (`ASYMMETRIC_JWS_ALGS`, and HMAC when named) and the key rules are in [Signature algorithms](#signature-algorithms).
- `typ` is `JWT` or `application/jwt`, in any case; `requireIdTokenTypAndAtHash: false` also lets it be absent. `at+jwt`, `secevent+jwt`, and a header with `crit` are refused.
- `iss`, `aud` (and `azp` when the audience has more than this client), `nonce`, `exp`, `iat` within `maxIdTokenAgeSec` and not more than `clockToleranceSec` in the future, and `auth_time` when `max_age` was sent.
- `acr`, when `acr_values` was requested: present, and one of the requested values. A refresh does not check `acr` again.
- `at_hash` against the access token (the left half of the hash iya-sts uses for the `alg`, from the table in [Signature algorithms](#signature-algorithms)): required whenever the token response carries one, unless `requireIdTokenTypAndAtHash` is `false` (then checked when present). `c_hash`, when present, against the code.
- A refresh that returns a new ID token must name the same `sub`.

`clientCredentials(scope)` takes an access token for the application itself, with a DPoP proof when DPoP is in use. The demo's receiver uses it with `ssf.manage`, through `signalsRequest`.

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
- **Runtime:** node:crypto alone, with the OpenSSL 3.5 Node.js bundles, for verifying, signing and decrypting; KMAC256 (ML-KEM JWE key derivation) is Node's Web Crypto `KMAC256`, which Node marks experimental and which prints one ExperimentalWarning the first time an ML-KEM JWE is opened. Node.js 24.22.1 or later (`engines: >=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497); Node.js 24.8.0 is the oldest Node.js 24 that verifies ML-DSA with a context string and reads SLH-DSA keys. CI runs the suite on 24.22.1 as well as on the Node 26.13.1 image.
- **Interop:** `test/sig-interop.test.ts` runs every algorithm against vectors produced by iya-sts's own signer (`test/fixtures/sig-interop`), through the verifier and through the receiver's poll, and fails if an algorithm on the list has no passing vector. `test/id-token-algorithms.test.ts` signs in once per algorithm on `ASYMMETRIC_JWS_ALGS`, `at_hash` included.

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
| `private_key_jwt` client assertion (RFC 7523), on every form POST to the provider: the token request (code, refresh, client credentials) and the pushed authorization request (`applyClientAuth` in `src/client-auth.ts`, signed by `JwsSigningKey` in `src/signing-key.ts`) | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `ES256K`, `EdDSA` (Ed25519 and Ed448), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` (`SIGNING_ALGS`). Not HMAC (`client_secret_jwt` is not offered) and not the RFC 9864 names (`Ed25519`, `ESP256`, ...), which iya-sts refuses in JOSE | the key's: `RS256` for an RSA key, the curve's ECDSA algorithm, `EdDSA`, the AKP key's `alg` | RSA of 2048 bits or more (iya-sts in product wants 3072); EC by the curve's OID: P-256, P-384, P-521, secp256k1 (brainpool and every other curve refused); Ed25519, Ed448; ML-DSA and SLH-DSA (PEM PKCS#8 or AKP JWK, `priv` = the seed); composite AKP JWK (`priv` = the 32-octet ML-DSA seed then the traditional key, RFC 5915 DER for -07 ECDSA, the bare scalar for a -03 key; `pub` = ML-DSA public key then the traditional one). X25519 and X448 refused at load | `tokenEndpointAuthMethod: "private_key_jwt"`, `privateKey` (PEM or private JWK), `privateKeyAlg` (optional; must fit the key, and for an RSA key picks among the six RSA algorithms). When the provider publishes `token_endpoint_auth_signing_alg_values_supported`, the algorithm must be on it, or creation fails. Header `alg`, `typ: JWT`, `kid` when the JWK has one; claims `iss` = `sub` = the client id, `aud` = the issuer, `jti` (random UUID), `iat`, `exp` = `iat` + 60 s |
| DPoP proofs (RFC 9449) on the token and pushed authorization requests, on resource calls through `fetchResource`, and from `dpopProof()` (`DpopSigner.proof` in `src/dpop.ts`) | the same 23 algorithms (`DPOP_SIGNING_ALGS`), EdDSA on Ed25519 only: an Ed448 key is refused, because iya-sts refuses Ed448 DPoP proofs until [rcbj/iya-sts#2708](https://github.com/rcbj/iya-sts/issues/2708) | `ES256` (`DPOP_ALG`) | as above; a key generated in memory when the relying party is created (for `dpopAlg`, default ES256), or the `dpopKey` PEM or private JWK | `dpop` (`auto` uses DPoP when the provider lists the key's algorithm in `dpop_signing_alg_values_supported`; `always` fails at creation otherwise; `never`), `dpopKey`, `dpopAlg`. Header `typ: dpop+jwt`, `alg`, the public `jwk` (AKP keys with their `alg`); claims `jti`, `htm`, `htu` (no query or fragment), `iat`, `nonce` when the server gave one, `ath` with an access token. `dpop_jkt` is the RFC 7638 thumbprint (AKP: `alg`, `kty`, `pub`) |

Composite signatures use the -07 encoding (a `0x04` point in `pub`, a DER ECDSA half) for keys this library makes; `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. ML-DSA, SLH-DSA and ECDSA signatures are hedged (randomized). `JwsSigningKey.generate(alg)` and `oidc-caep-risc-nodejs signing-key <alg>` make a key for any of them. Everything is node:crypto (OpenSSL 3.5, Node.js 24.22.1 or later); no other library signs.

The library sends no request object (JAR): with PAR the authorization parameters are posted as a form, authenticated as above, and nothing else in the request is signed. The embedded PEP's RFC 7523 assertion is signed by the optional `iya-pep` package with `pep.assertionKey` and its own DPoP key, not by this library.

`test/outbound.test.ts` signs with every algorithm, verifies each with the library's own verifier, and signs in with each as the DPoP and the client assertion algorithm; with `OUTBOUND_ARTIFACTS_DIR` set it also writes them out for iya-sts's own verifiers (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accept all of them (ES256K only where a product-mode realm lists it).

## Encryption algorithms

The library encrypts nothing. It **decrypts** ID Tokens (code and refresh responses) and UserInfo responses that the provider encrypted to it (JWE, RFC 7516), when `encryptionKeys` holds this client's private keys (`decryptCompactJwe` in `src/jwe.ts`, node:crypto alone). The token inside must be a signed JWT (nested: signed, then encrypted), which is then verified as usual; an unsigned one is refused. The signed token inside is what `login.idToken` keeps (for `id_token_hint`).

| What | Key management (alg) | Content encryption (enc) | Refused | Config |
|---|---|---|---|---|
| JWE ID Token and UserInfo (`application/jwt`) | `RSA-OAEP-256`, `RSA-OAEP` (RSA of 2048 bits or more); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384, P-521, X25519, X448); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: header `ek`, KMAC256 key derivation, a 64-octet `d \|\| z` private key); HPKE Integrated `HPKE-0` to `HPKE-16` and Key Encryption `HPKE-0-KE` to `HPKE-16-KE` except `HPKE-4-KE` and `HPKE-6-KE` (draft-ietf-jose-hpke-encrypt-22; includes X-Wing `HPKE-10`/`HPKE-11`, the ML-KEM hybrids `HPKE-8`/`-9`/`-12`/`-13` and pure ML-KEM `HPKE-14`/`-15`/`-16`) | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe: true` (iya-sts's `crypto.allowCbcJwe`); none for Integrated HPKE | `RSA1_5`, `dir`, symmetric key wrap (`A*KW`, `A*GCMKW`), `PBES2-*`, `zip`, `crit`, an unsigned inner token, CBC without the opt-in. Every failure to decrypt is the one error `the JWE could not be decrypted` (code `decryption`) | `encryptionKeys` (a JWK Set or array of private JWKs: inline JSON, a path, `file:` or `env:`), `allowCbcJwe` |

Every HPKE suite iya-sts defines is supported; none is left out. The hybrid suites (`HPKE-8` to `HPKE-13`) follow an expired individual draft and may change.

**Registering the keys with iya-sts.** `generateEncryptionKey(alg, kid)` (or `oidc-caep-risc-nodejs encryption-key <alg> [kid]`) makes one private key per alg; keep `privateJwk` in `encryptionKeys` and register `rp.encryptionJwks` (the public halves: `use: "enc"`, `kid`, and `alg` on AKP keys and HPKE keys) as the client's `jwks`, with `id_token_encrypted_response_alg`/`id_token_encrypted_response_enc` and `userinfo_encrypted_response_alg`/`userinfo_encrypted_response_enc`. iya-sts picks the first key whose type fits the alg (not by `kid`), so publish one encryption key per alg; an AKP key serves exactly its own `alg` (an `ML-KEM-768` key does not serve `ML-KEM-768+A192KW` or `HPKE-15`). The ML-KEM and HPKE algs are accepted at registration only when the realm has `keys.offerKemEncryption` on (default off). With an alg and no enc, iya-sts uses `A256GCM` (or `A128CBC-HS256` in development).

`test/outbound.test.ts` decrypts every valid iya-sts JWE vector in `test/fixtures/outbound-jwe` (made by iya-sts's own JWE code), verifies the nested ML-DSA-65 ID Token in X-Wing, refuses every wrong-key twin with the uniform error, and fails if any alg or enc the library accepts has no passing vector (`RSA-OAEP` with SHA-1 is proved by a round trip).

TLS is Node.js's (`node:tls`), not the library's. Nothing in the token store is encrypted by the library.

**Other cryptography:** PKCE `S256` (RFC 7636, `codeChallengeS256` in `src/pkce.ts`); `state`, `nonce` and the code verifier, 32 random bytes each from `node:crypto` `randomBytes`; `state` and `nonce` compared in constant time; DPoP `ath` and `dpop_jkt` (the RFC 7638 SHA-256 JWK thumbprint, `jwkThumbprint`); `at_hash`/`c_hash` per the table above (`CLAIM_HASH` in `src/id-token.ts`).

## DPoP

With `dpop` of `auto` (the default) and a provider that advertises the DPoP algorithm (`dpopAlg`, the `dpopKey`'s, or `ES256`) in `dpop_signing_alg_values_supported`, the relying party generates a key for it when it is created (or reads `dpopKey`) and signs a proof (`typ: dpop+jwt`, the public `jwk` in the header, `jti`, `htm`, `htu` without query or fragment, `iat`) for every request to the PAR endpoint and the token endpoint (code, refresh and client-credentials grants), and for every resource request made with a DPoP-bound token: UserInfo, `fetchResource`, and every call `signalsRequest` sends to the Shared Signals transmitter. A resource proof also carries `ath`. `usesDpop` and `dpopThumbprint` say whether it is in use and with which key.

A 400 `use_dpop_nonce` from the authorization server, or a 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` from a resource server, is retried once with the nonce the response gave. The latest `DPoP-Nonce` from each server origin is kept and sent on the next proof to it.

`fetchResource(url, { method, headers, body }, { accessToken, tokenType })` calls a resource server with a token: `Authorization: DPoP` and a proof for a DPoP token, `Authorization: Bearer` for a Bearer one. `dpopProof(method, url, accessToken?)` signs a proof for a call the application makes itself.

## The session cache

`complete(query, transaction, { session })` caches the sign-in's tokens under `session`, an id the application chooses (its own session id). Without one, the relying party makes one and returns it as `login.session`. `accessToken(session)` returns a valid access token for that session: the cached one while it has more than 30 seconds left, otherwise a new one from the refresh token (with a DPoP proof when DPoP is in use), which replaces the cached tokens. A failed refresh, or an expired token with no refresh token, removes the session and is refused. `removeSession(session)` clears it at sign-out; a `SignalsReceiver` given `relyingParty` clears it when an event (such as CAEP `session-revoked`) ends the session, and on `untrack`. `sessionTokens(session)` returns what is cached.

The default store is this process's memory (`MemoryTokenStore`). A `TokenStore` (`get`, `set`, `delete`, each may return a promise) can replace it, for a store shared by several processes. A shared store should also share the DPoP key (`dpopKey`), since cached DPoP tokens are bound to it.

Concurrent calls for one session share one refresh: fifty requests that each call `accessToken(session)` while the token is about to expire send one refresh request and get the same new token. A refresh never brings a session back: if `removeSession(session)` runs while the refresh is out, the renewed tokens are discarded and that call throws, and if a newer sign-in has replaced the entry meanwhile, the newer one is kept. This coordination is per process. With a `TokenStore` shared by several processes, two processes can each refresh the same session at about the same time, and a provider that rotates refresh tokens may then refuse the second; a removal in one process does not cancel a refresh running in another, which can write the session back after it was deleted. An application that runs several processes against one store should route a session's requests to one process, or give the store a conditional write (write only if the entry is still the one read) and a lock per session.

## Thread safety and several users

Node runs one thread per process, and concurrent requests interleave at each `await`. The library is written for that:

- **One `RelyingParty` per application**, created once at start and shared by every request. `authorize`, `complete`, `accessToken`, `refresh`, `userinfo`, `fetchResource`, `clientCredentials` and `signalsRequest` may run concurrently for any number of people. Per-person state lives in the session cache, keyed by the application's session id. The JWKS fetch, the client-credentials token (per scope) and each session's refresh are single-flight: concurrent callers share the one request in flight. An authorization code is recorded before the token request, so the same callback delivered twice at once is exchanged once.
- **One `SignalsReceiver` per application**, shared by every request. `track` and `untrack` may run concurrently, also for the same person: the Add Subject and Remove Subject calls for one subject are queued and each decides from the sessions tracked when it runs, so the stream names a person exactly while they have a session. `start()` may be called more than once at once (one stream, one poll loop); `stop()` ends the poll loop, including one whose poll is in flight, and a later `start()` starts one loop again.
- **Per browser, kept by the application**: the `Transaction` from `authorize()` (one per sign-in, consumed by one callback), the application's session id, and whatever maps a browser to its sessions. Never keep the signed-in person in a process-wide variable.
- `MemoryTokenStore` and `MemorySessionIndex` are safe to share within one process. A store or index shared between processes must be safe for concurrent use itself.

`endSessionUrl` builds the RP-initiated logout URL when the provider advertises `end_session_endpoint`. The demo signs out of the application locally and leaves that URL to the caller.

## Shared Signals

The default is on. `signals: false` turns CAEP and RISC off, drops `ssf.read` and `ssf.manage`, and does not contact a transmitter. Sign-in is unchanged. With a transmitter, and with signals left on, `SignalsReceiver` keeps one poll stream for the whole application. Authentication is `request: rp.signalsRequest('ssf.manage')` (a client-credentials token, DPoP-bound with a proof on every call when DPoP is in use), whatever `headers` returns, or a TLS client certificate. Every SET is verified before it is acted on. A caller who constructs `SignalsReceiver` has opted in. See [Handling CAEP and RISC events](docs/signals.md).

## Errors

Every failure is an `OidcError`. `code` is `config`, `discovery`, `protocol`, `validation`, `signature`, or `ssf`. A provider error also sets `oauthError` to the `error` code it sent.

```sh
npx oidc-caep-risc-nodejs check --config oidc.json
```

prints the client id, the authentication method, the redirect URI, the scopes, the PAR and DPoP modes, the accepted ID token algorithms, the `acr_values`, and whether a secret is present. It does not print the secret, and it does not contact the provider.
