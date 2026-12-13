# oidc-caep-risc-nodejs

A **confidential OpenID Connect client** for server-side Node.js applications, written in TypeScript and usable from JavaScript, and a traditional web demo built on it. It runs the Authorization Code flow with PKCE, authenticates at the token endpoint (`client_secret_basic`, `client_secret_post`, or `private_key_jwt`), binds its tokens with DPoP when the provider offers it, keeps each sign-in's tokens in a per-session cache that refreshes them, and receives CAEP and RISC events on one Shared Signals poll stream. It has no runtime dependency but Node.js: node:crypto verifies, signs (every algorithm iya-sts accepts, post-quantum included) and decrypts JWE ID Tokens and UserInfo. A `pep` section also needs [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs), an optional peer dependency pinned to a commit (`npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2`). iya-pep is also on npm as `iya-pep`, but this library still names that commit. A process with no `pep` section does not load it, and a `pep` section without it is refused. CAEP and RISC are on by default. `signals: false` turns them off, drops `ssf.read` and `ssf.manage`, and does not contact a transmitter.

The configuration names the same discovery URL and the same scopes as [`oidc-caep-client`](https://github.com/rcbj/oidc-caep-client). That project is a browser application and a public client. This one is a server, and the client is confidential.

It is built and tested against [iya-sts](https://rcbj.github.io/iya-sts/).

**Documentation:** <https://rcbj.github.io/oidc-caep-risc-nodejs/>

| Path | |
|---|---|
| [`packages/oidc-caep-risc-nodejs`](packages/oidc-caep-risc-nodejs) | The library, published to npm as [`oidc-caep-risc-nodejs`](https://www.npmjs.com/package/oidc-caep-risc-nodejs). |
| [`demo`](demo) | A traditional server-rendered web application, run in one container. |
| [`scripts/configure-iya-sts.ts`](scripts/configure-iya-sts.ts) | Registers the confidential client on a running iya-sts and creates a test user. |

## License

MIT © 2026 Iya CyberSecurity Solutions, LLC. See [LICENSE](LICENSE).

## Install

```sh
npm install oidc-caep-risc-nodejs
```

See the [package README](packages/oidc-caep-risc-nodejs/README.md) for the reference and the [server-side guide](packages/oidc-caep-risc-nodejs/docs/guide.md) for a walkthrough.

## Run the demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

```sh
npm install
ADMIN_API_CLIENT_SECRET=… OIDC_DEMO_USER_PASSWORD=… npm run configure-iya-sts
docker compose up --build
```

Open <http://localhost:3000> and sign in as `oidc-demo-user`. Unless `OIDC_DEMO_USER_PASSWORD` sets its password, iya-sts generates one, and the install script writes it to `demo/generated/oidc-demo-user.password` (created mode 0600) and prints only that path, never the password. See [Running the demo](docs/demo.md) and [Setting up iya-sts](docs/configure.md).

## Develop

```sh
npm install
npm test
npm run build
```

Node.js 24.22.1 or later (`engines: >=24.22.1`, the release that fixes HTTP2Shell, CVE-2026-111497; see [Signature algorithms](#signature-algorithms)). The tests run the TypeScript sources as they are, against a stub provider. `npm run build` compiles the library to `dist/`. The unit suite in a container is `docker build --target test .`. That target is not the default image, so `docker build .` still produces the demo.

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

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library trusts every certificate in it, in addition to Node's own store.

`scripts/configure-iya-sts.ts`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`; the client secret stays out of the image. A build with no chain file yet (a fresh clone, CI's `--target test`) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing path and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. The refresh verifies the provider against the chain the file already holds; only when that chain cannot verify it (no file yet, or a new CA) does it take the provider's chain on first use, still checking that it names the host and is signed link by link, and it prints the root's SHA-256 to compare with iya-sts's PKI page. `TLS_CA_REFRESH=0` turns the refresh off. `node scripts/trust-chain.mjs --config demo/oidc.json` refreshes it by hand. Compose still mounts `demo/generated` (for the client secret), which hides the image's copy behind the host's file.

## Credentials

Every credential the library, the demo and the install script use, who makes it, where it lives and what it proves. No value of any of them is ever printed, logged, put in an image or written into this repository: the files below are created 0600 under `demo/generated/`, which `.gitignore` excludes and `.dockerignore` keeps out of the image (only `demo/generated/idp-ca.pem`, a public trust chain, goes in).

### The application's own credentials

The relying party is the confidential OAuth client `oidc-caep-risc-nodejs-demo` (`clientId`, or `client_id`, in `demo/oidc.json`). These credentials are the application's, used for signing people in and for its Shared Signals stream.

| Credential | Type / algorithm | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| Client ID | a name, not a secret | the install script registers it (`applications/create`) | `clientId` in `demo/oidc.json` | naming the client at the authorization and token endpoints | the registration | — |
| Client secret | a random string, sent as `client_secret_basic` (default) or `client_secret_post` (`tokenEndpointAuthMethod`) | the install script, on the run that creates the application | `clientSecret: "file:generated/client-secret"`, i.e. `demo/generated/client-secret`, 0600 (also accepted: `env:NAME`, or the value itself) | authenticating the client at the token endpoint: the code exchange, refresh, and the client-credentials grant below | sent once, as `oauthClientSecret` in the create call | the script never rotates it: a re-run keeps the file, and refuses when the application exists but the file is gone. Set a new secret on the application in iya-sts, put it in the file, restart the demo |
| `private_key_jwt` key (optional) | a private key in PEM or a private JWK (any algorithm in [Signed by the library](#signed-by-the-library)); the assertion is signed with `privateKeyAlg` (default: the key's), `iss` = `sub` = the client ID, `aud` = the issuer (its sole audience), a fresh `jti`, 60 s lifetime | you | `privateKey` (inline PEM, `file:`, `env:`, or a path), with `tokenEndpointAuthMethod: "private_key_jwt"` | client authentication instead of the secret | not by the install script: register the public key on the application yourself | make a new key, register its public half, replace the file, restart |
| DPoP key | ES256 (P-256) by default; `dpopAlg` or the `dpopKey` picks another | generated in memory when the relying party is created, or yours in `dpopKey` (inline PEM or JWK, `file:`, `env:`, or a path) | memory only, or wherever `dpopKey` points (shared by several processes) | binding every token the client gets (RFC 9449): proofs on PAR and token requests, `dpop_jkt` on the authorization request, and `Authorization: DPoP` with a proof on UserInfo and transmitter calls. `dpop`: `auto` (when the provider lists the DPoP algorithm), `always`, `never` | its public key travels in each proof; the token is bound to its thumbprint | the generated key is new at every start; for `dpopKey`, replace the key and restart. Tokens bound to the old key are no longer usable |
| The Shared Signals token | an access token from the client-credentials grant, scope `ssf.manage`, DPoP-bound when DPoP is on | iya-sts, to the client authenticated as above | memory only | every call `SignalsReceiver` makes when built with `relyingParty`: discovery, the stream, polls, verification, Add and Remove Subject | the install script registers the `client_credentials` grant and gives the application the `SSF_READ` and `SSF_MANAGE` roles that authorize `ssf.read` and `ssf.manage` | asked for again when it expires |
| The test user's password | a password | `OIDC_DEMO_USER_PASSWORD` when set, else generated by iya-sts (`credential: "generate"`) | `demo/generated/<user>.password` (default `oidc-demo-user.password`), 0600; only its path is printed | signing the test user in to try the demo | set at `users/create` (or `users/set-password` when the user exists and `OIDC_DEMO_USER_PASSWORD` is set) | set `OIDC_DEMO_USER_PASSWORD` and re-run the script, or change it in iya-sts |
| The live runs' second user's password | a password | `OIDC_DEMO_DENIED_PASSWORD` when set, else generated by `scripts/live_iya_sts.py` | the live script's environment only; never a file | signing `oidc-demo-denied` (attr1=not-abc123) in, by the `--pep` run and the browser in `scripts/live_ui.py` (handed to its container as `-e NAME`) | `users/create` with `credential: "password"` | a new one on every run (each run starts a fresh iya-sts) |

People's sessions are not credentials of the application: their tokens stay in the relying party's session cache, in memory, and the demo's pages show a fingerprint and the decoded claims, never a value.

### The embedded PEP's credentials

The PEP (`pep` section) is a separate identity at iya-sts: it never signs in as the application or as a person. [docs/remote-pep.md](docs/remote-pep.md#credentials) has the detail.

| Credential | Type / algorithm | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| The service account | an account with no password (`credential: "none"`, `serviceAccount: true`) in the `remote-peps` group | the install script (`--pep`; name `pep-oidc-caep-risc-nodejs-demo`, `--pep-name`) | iya-sts's directory; `pep.name` in the configuration | the identity the PEP's tokens are issued to | `users/create` and `groups/add-member` | — |
| The PEP's key | EC P-256 (ES256) | made locally with `openssl`; only a certificate request leaves the machine | `pep.assertionKey: "demo/generated/pep-key.pem"`, 0600, never printed, never in the image (Compose mounts it) | an RFC 7523 assertion (`iss` = `sub` = the account, 120 s) for a DPoP-bound access token as the remote-PEP client (`sts-remote-pep`, `pep.clientId`), and every DPoP proof made with that token: registration, heartbeat, the catalogue and policy pulls and the PIP (`xacml:pep`), the decision records (`xacml:pep-audit`), and AuthZEN evaluations in `central` (`authzen:evaluate`) | `issue-pep-credential` certifies the key from its request and binds the PEP to the demo's application | make a new key and certify it (`revokePrevious: true` retires the old one); the PEP reads a changed file again. With the install script: delete the key file and re-run it |

`RelyingParty.create` refuses a PEP key that is the `private_key_jwt` key or the DPoP key (by JWK thumbprint), and it refuses those two being the same key when a `pep` section is present. One key per identity: if the PEP's key were the application's, whoever held the one would hold the other, iya-sts could not tell the PEP's calls from the application's, and a key rotated for one would break the other.

### Install-time only

| Credential | Where it comes from | Used for | Kept? |
|---|---|---|---|
| The management client secret | `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) in the environment of `scripts/configure-iya-sts.ts`; it is iya-sts's `adminApi.clientSecret`, the secret of the seeded `sts-api-client` | a client-credentials token as `sts-api-client` (HTTP Basic), scope `admin:read admin:write`, resource `<realm>/admin-api`, for every `/admin-api` call the script makes | never: not written to a file, not printed, not in the plan `--dry-run` shows |
| The security token | minted from the same secret, scope `admin:read admin:security`, only when a test user is set up, and used for one call: `policies/define-person-attribute`, which defines the realm's custom attribute `attr1` (a Security Administrator's change; iya-sts seeds `sts-api-client` in `SECURITY_ADMIN`). Every other call carries the `admin:read admin:write` token | defining `attr1` for `/attribute-protected`; where the client is not a Security Administrator the call is refused, the script says so and carries on | never |

The demo never sees it. The live scripts pass it to the containers they start as `-e NAME`.

### Trust material

- **`tlsCa`** (`generated/idp-ca.pem`, relative to `demo/`) is iya-sts's TLS listener chain (leaf, TLS Issuing CA, Intermediate, Root), saved by the install script (`scripts/trust-chain.mjs`) from `GET /tls/server-certificate`, or the handshake's chain. The fetch itself is not verified (trust on first use): compare the anchor's SHA-256 the script prints with the Root CA on iya-sts's Server configuration, PKI page. It is public, and the only file of `demo/generated` the image carries.
- **What it verifies:** the library's TLS connections to iya-sts (discovery, token, UserInfo, JWKS, PAR, and the Shared Signals transmitter), with the host name checked against the leaf; the PEP's connections too, unless its section names its own `tlsCa`. The install script uses the same chain for its own `/admin-api` calls once it has saved it.
- **Signatures:** ID tokens are verified against the provider's JWKS (`jwks_uri`, fetched over that TLS), in the algorithms `idTokenSigningAlgs` allows; Shared Signals SETs against the transmitter's JWKS. The PEP's pulls arrive over TLS on its own DPoP-bound token.

### Development and product iya-sts

What changes for these credentials with iya-sts's mode (its configuration and remote-PEP pages):

- **The listener's Root.** In development mode iya-sts's listener certificate chains to a service Root regenerated on every start, so `tlsCa` goes stale at each iya-sts restart: run the install script (or `node scripts/trust-chain.mjs --config demo/oidc.json`) again and rebuild the image. `demo/entrypoint.sh` refreshes it at start unless `TLS_CA_REFRESH=0`.
- **The management client secret.** Unless `adminApi.clientSecret` is set before iya-sts starts, the seeded `sts-api-client`'s secret is minted at every start and cannot be read back; in product mode that setting is the way into `/admin-api`. The live scripts set it on the container they start.
- **`remote-peps`.** Development mode seeds the group with a member, `cn=remote-pep-1`; product mode seeds it empty and does not create that account. The install script makes and adds the demo's own account either way.
- **The test user.** Product mode requires a second factor of everybody unless `authn.allowOptionalSecondFactor` is on, so the test user is asked to enrol one at its first sign-in. The test user and its password file are for trying the demo, not for a deployment.

## The demo with its embedded PEP

One command sets iya-sts up for the demo's PEP and writes its `pep` section (iya-sts with #2026–#2028; `ADMIN_API_CLIENT_SECRET` set as for the plain install):

```sh
node scripts/configure-iya-sts.ts --pep local     # a bare --pep is local; or --pep central
docker compose up --build
```

`--pep` does [docs/remote-pep.md](docs/remote-pep.md)'s steps 2 to 6 through `/admin-api`: the service account `pep-oidc-caep-risc-nodejs-demo` (`--pep-name`) in `remote-peps`; a P-256 key made with `openssl` in `demo/generated/pep-key.pem` (0600, never printed; `.dockerignore` keeps it out of the image and Compose mounts it); the key certified from its own request and the PEP bound to the demo's application; the catalogue row `subject.acr` → `urn:example:acr`; and the demo application's own policy, which it then enforces, permitting `read` on an `order` when the sign-in carried an `acr`, and `read` on `attribute-protected` when the person's directory attribute `attr1` is `abc123`, and denying everything else. It writes `"pep": {"name", "mode", "assertionKey": "demo/generated/pep-key.pem"}` into `demo/oidc.json`, keeping any other member of an existing section. Signed in, `GET /orders/42` is 200 and `POST /orders/42` 403, each the decision's `httpStatus()`; `GET /attribute-protected` is 200 when `attr1` is `abc123`. `GET /live-status` carries the PEP's `status()` under `pep`. The heading shows the username from UserInfo. Signed out, both routes are 401.

## Live sign-in

`python3 scripts/live_iya_sts.py` signs the demo in to a fresh iya-sts and checks two Shared Signals events. It uses the host's Python and Docker. It does not import this library, and it does not run Node on the host. It starts iya-sts, copies this checkout to a scratch build context, builds the demo image, and runs the install script `node scripts/configure-iya-sts.ts` inside it (`docker run --network host`), which writes the `tlsCa` chain. Then it builds the demo image again, checks the image carries the chain and nothing else from `demo/generated`, and starts the demo with no CA mount and `TLS_CA_REFRESH=0`. `GET /live-status` returns `signedIn`, `subject`, `receiver`, and `events` of `type` and `jti`. It carries no tokens. Every accepted event is recorded before the receiver polls. A `session-revoked` event leaves `signedIn` false. `IYA_STS_URL` uses a running iya-sts; `IYA_STS_IMAGE` starts one from that image; otherwise iya-sts main is cloned and built. `LIVE_STS_PORT` and `LIVE_DEMO_PORT` pick the ports (defaults 18545 and 18645).

`--pep` (or `LIVE_PEP=1`) adds the embedded PEP. It needs an iya-sts with #2026–#2028; the nightly does not pass it. The install script runs with `--pep central`, the configuration file is mounted so the `pep` section is kept, and a copy says `local`. The demo runs with the client secret and `demo/generated/pep-key.pem` mounted read-only. `GET /orders/42` must be 200 and `POST /orders/42` 403. `GET /attribute-protected` must be 200, heading `Allowed`, for `oidc-demo-user` and 403, heading `Not allowed`, for `oidc-demo-denied` (attr1=not-abc123), whose `GET /orders/42` is 200. The signed-in heading is that user's username. Then the demo starts again with `OIDC_CONFIG=/app/demo/oidc.pep-local.json`, the same checks run, and a policy that denies `read` must turn the GET into 403 within `PEP_FLIP_TIMEOUT` seconds (30) with `pep-policies-changed` on `/live-status` (the fallback poll stays at 300 s, so the change came by the event). `--ui` (or `scripts/live_ui.py`) does the same provisioning with `--pep local` and a headless Chromium (`LIVE_STS_PORT` 18556, `LIVE_DEMO_PORT` 18656). `--authzen` (or `scripts/live_authzen.py`) provisions the AuthZEN table and runs `node --test` inside the library image (`LIVE_STS_PORT` 18555); it fails if `iya-pep` is not installed. The chain that script saves for its own client comes from `openssl s_client`.

`.github/workflows/nightly.yml` runs `docker build --target test .`, then that script, at 06:03 UTC and on demand. Do not bind port 3000, 8081, or 18481 to 18495. Push and pull-request CI stays [tests.yml](.github/workflows/tests.yml).
