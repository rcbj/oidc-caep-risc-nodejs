---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

Every signature this client verifies (an ID token, a signed UserInfo response, a Security Event Token) goes through one verifier, `src/ssf/jws.ts`. The cryptography is done by the provider in the table's last column (see *Who does the cryptography*, below): [`jose`](https://github.com/panva/jose) where it implements the algorithm, this library's own node:crypto code (iya) where it does not yet. `ASYMMETRIC_JWS_ALGS` is its list of asymmetric algorithms. An ID token or signed UserInfo response is accepted only with an algorithm in `idTokenSigningAlgs` (default `["RS256"]`) or the pinned `idTokenSignedResponseAlg`, and the provider must advertise it; a SET may use any algorithm on `ASYMMETRIC_JWS_ALGS`.

| Algorithm | Kind | Verified on | Notes | Provider |
|---|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | ID tokens, signed UserInfo, SETs | RSA key of 2048 bits or more | `jose` |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | ID tokens, signed UserInfo, SETs | RSA key of 2048 bits or more | `jose` |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | ID tokens, signed UserInfo, SETs | RSA key of 2048 bits or more | `jose` |
| `PS256` | RSASSA-PSS, SHA-256 | ID tokens, signed UserInfo, SETs | salt = hash length; RSA key of 2048 bits or more | `jose` |
| `PS384` | RSASSA-PSS, SHA-384 | ID tokens, signed UserInfo, SETs | salt = hash length; RSA key of 2048 bits or more | `jose` |
| `PS512` | RSASSA-PSS, SHA-512 | ID tokens, signed UserInfo, SETs | salt = hash length; RSA key of 2048 bits or more | `jose` |
| `ES256` | ECDSA P-256, SHA-256 | ID tokens, signed UserInfo, SETs | `crv` must be `P-256`; the signature is raw `r` then `s` | `jose` |
| `ES384` | ECDSA P-384, SHA-384 | ID tokens, signed UserInfo, SETs | `crv` must be `P-384` | `jose` |
| `ES512` | ECDSA P-521, SHA-512 | ID tokens, signed UserInfo, SETs | `crv` must be `P-521` | `jose` |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | ID tokens, signed UserInfo, SETs | `crv` must be `secp256k1` | iya |
| `EdDSA` | EdDSA (RFC 8037) on Ed25519 and Ed448 | ID tokens, signed UserInfo, SETs | the key's `crv` decides the curve | `jose` (Ed25519), iya (Ed448) |
| `Ed25519` | EdDSA on Ed25519 (RFC 9864) | ID tokens, signed UserInfo, SETs | an Ed25519 key only | `jose` |
| `ML-DSA-44` | ML-DSA (FIPS 204) | ID tokens, signed UserInfo, SETs | `AKP` key (RFC 9964) with the same `alg`; pure, empty context | iya |
| `ML-DSA-65` | ML-DSA (FIPS 204) | ID tokens, signed UserInfo, SETs | as `ML-DSA-44` | iya |
| `ML-DSA-87` | ML-DSA (FIPS 204) | ID tokens, signed UserInfo, SETs | as `ML-DSA-44` | iya |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | ID tokens, signed UserInfo, SETs | `AKP` key with the same `alg`; pure, empty context | iya |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | ID tokens, signed UserInfo, SETs | as `SLH-DSA-SHA2-128s` | iya |
| `ML-DSA-44-ES256` | composite ML-DSA-44 + ECDSA P-256 | ID tokens, signed UserInfo, SETs | draft name | iya |
| `ML-DSA-65-ES256` | composite ML-DSA-65 + ECDSA P-256 | ID tokens, signed UserInfo, SETs | draft name | iya |
| `ML-DSA-65-ES384` | composite ML-DSA-65 + ECDSA P-384 | ID tokens, signed UserInfo, SETs | draft name | iya |
| `ML-DSA-87-ES384` | composite ML-DSA-87 + ECDSA P-384 | ID tokens, signed UserInfo, SETs | draft name | iya |
| `ML-DSA-44-Ed25519` | composite ML-DSA-44 + Ed25519 | ID tokens, signed UserInfo, SETs | draft name | iya |
| `ML-DSA-65-Ed25519` | composite ML-DSA-65 + Ed25519 | ID tokens, signed UserInfo, SETs | draft name (-03) | iya |
| `ML-DSA-87-Ed448` | composite ML-DSA-87 + Ed448 | ID tokens, signed UserInfo, SETs | draft name (-03) | iya |
| `HS256` | HMAC SHA-256 | ID tokens and signed UserInfo, only when named in `idTokenSigningAlgs` | the client secret is the key, at least 32 octets; never on a SET | `jose` |
| `HS384` | HMAC SHA-384 | ID tokens and signed UserInfo, only when named in `idTokenSigningAlgs` | the client secret is the key, at least 48 octets; never on a SET | `jose` |
| `HS512` | HMAC SHA-512 | ID tokens and signed UserInfo, only when named in `idTokenSigningAlgs` | the client secret is the key, at least 64 octets; never on a SET | `jose` |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and the -03 encodings are both accepted (ECDSA public key `0x04 || x || y` with a DER signature, or `x || y` with `r || s`), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` are registered (RFC 9964); the composite names are still draft names.
- **Keys** are chosen by `kid` from the published JWKS, never from the token, and must fit the algorithm: an EC key on the algorithm's curve, an `OKP` key whose `crv` the algorithm uses, an `AKP` key whose `alg` is the algorithm. An RSA key under 2048 bits is refused.
- **Refused:** `none`, always; `HS256`, `HS384`, `HS512` on a SET (a transmitter signs with its private key), and on an ID token unless named. A header with `crit` is refused.
- **HMAC client secret:** at least as long as the hash: 32 octets for `HS256`, 48 for `HS384`, 64 for `HS512` (RFC 7518 section 3.2). A client registered with a shorter secret needs a new one.
- **Runtime:** `jose` 6.3.1 or later, `@noble/hashes` 2.5.1 (KMAC256 only; the two runtime dependencies, both MIT), and node:crypto with the OpenSSL 3.5 Node.js bundles. Node.js 24.22.1 or later (`engines: >=24.22.1`), the release that fixes HTTP2Shell (CVE-2026-111497); Node.js 24.8.0 is the oldest Node.js 24 that verifies ML-DSA with a context string and reads SLH-DSA keys. CI runs the suite on 24.22.1 as well as on the Node 26.13.1 image.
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

Composite signatures use the -07 encoding (a `0x04` point in `pub`, a DER ECDSA half) for keys this library makes; `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. ML-DSA, SLH-DSA and ECDSA signatures are hedged (randomized). `JwsSigningKey.generate(alg)` and `oidc-caep-risc-nodejs signing-key <alg>` make a key for any of them. The client assertions and DPoP proofs are signed by `jose` for the RS, PS and ES256/384/512 algorithms and EdDSA on Ed25519, and by this library's own node:crypto signer (iya) for ES256K, EdDSA on Ed448, ML-DSA, SLH-DSA and the composites. `JwsSigningKey.sign()`, the synchronous public method, is that own signer for every algorithm.

The library sends no request object (JAR): with PAR the authorization parameters are posted as a form, authenticated as above, and nothing else in the request is signed. The embedded PEP's RFC 7523 assertion is signed by the optional `iya-pep` package with `pep.assertionKey` and its own DPoP key, not by this library.

`test/outbound.test.ts` signs with every algorithm, verifies each with the library's own verifier, and signs in with each as the DPoP and the client assertion algorithm; with `OUTBOUND_ARTIFACTS_DIR` set it also writes them out for iya-sts's own verifiers (`sig-interop-vectors/outbound/tools/sts-verify.mjs`), which accept all of them (ES256K only where a product-mode realm lists it).

### Request size with post-quantum DPoP

A request bound with DPoP carries the access token and the proof in its headers, and post-quantum signatures make both large: about 18,200 characters when both are signed with ML-DSA-87, and about 13,500 with ML-DSA-65. This library sends such a request whole. The API or proxy that receives it must accept at least 32 KB of request headers; many stop at 8 or 16 KB by default and answer 431 (`userinfo()` then fails with an `OidcError` that names the status). Until yours accepts that much, `dpopAlg` can stay classical (`ES256`, the default).

## Who does the cryptography

One table, `src/jose/algorithms.ts`, names the provider of every JWS and JWE algorithm, and nothing else chooses one. **`jose`** is the [`jose`](https://github.com/panva/jose) package (6.3.1); **iya** is this library's own node:crypto code (`src/jose/iya-jws.ts`, `src/jose/iya-jwe.ts`, and the signer in `src/signing-key.ts`), kept for what `jose` does not implement yet. `jose` has no extension point for new algorithms, so the library reads the protected header's `alg` (and, for EdDSA and ECDH-ES, the key's curve) and calls the provider the table names. The policy on this page (the allow-lists, key sizes, the HMAC secret length, `kid` from the JWKS only, the refusals, the one JWE error, `at_hash`/`c_hash`) is applied before either provider is asked, and is the same for both.

| Provider | JWS (verified, and signed by the library) | JWE (decrypted) |
|---|---|---|
| `jose` | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA` on Ed25519, `Ed25519`, `HS256`, `HS384`, `HS512` | `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` on P-256, P-384, P-521 and X25519; with `A128GCM`, `A192GCM`, `A256GCM` and the CBC-HS encryptions |
| iya | `ES256K`; `EdDSA` on Ed448; `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`; the seven composites | `ECDH-ES` (all four forms) on X448; the six ML-KEM algorithms; every HPKE suite, Integrated and Key Encryption; with their content encryption |

ML-DSA is on iya although `jose` implements it: `jose` runs it on Node's Web Crypto ML-DSA, which Node still marks experimental (it emits an `ExperimentalWarning`), and this library uses only stable runtime features; node:crypto's KeyObject ML-DSA is stable. Those three rows move when a Node release marks Web Crypto ML-DSA stable (none announced as of 2026-12-29). `test/no-experimental-warnings.test.ts` holds that verifying and signing with every algorithm emit no `ExperimentalWarning`; decrypting with every algorithm emits none either: the ML-KEM key derivation's KMAC256 is computed by [`@noble/hashes`](https://github.com/paulmillr/noble-hashes), not by Node's Web Crypto KMAC256, which Node still marks experimental. No `jose` release has announced any of the other iya rows. When one does, its row moves to `jose` in that table once the iya-sts vectors pass through it; `test/jose-providers.test.ts` lists every iya row and fails when `jose` starts to implement one.

## Encryption algorithms

The library encrypts nothing. It **decrypts** ID Tokens (code and refresh responses) and UserInfo responses that the provider encrypted to it (JWE, RFC 7516), when `encryptionKeys` holds this client's private keys (`decryptCompactJwe` in `src/jwe.ts`). `jose` decrypts `RSA-OAEP`, `RSA-OAEP-256` and `ECDH-ES` (all four forms) on P-256, P-384, P-521 and X25519, with every content encryption below; this library's own node:crypto code (iya) decrypts `ECDH-ES` on X448, the ML-KEM algorithms and every HPKE suite, content included. The token inside must be a signed JWT (nested: signed, then encrypted), which is then verified as usual; an unsigned one is refused. The signed token inside is what `login.idToken` keeps (for `id_token_hint`).

| What | Key management (alg) | Content encryption (enc) | Refused | Config |
|---|---|---|---|---|
| JWE ID Token and UserInfo (`application/jwt`) | `RSA-OAEP-256`, `RSA-OAEP` (RSA of 2048 bits or more); `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256, P-384, P-521, X25519, X448); `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct) and `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05 as iya-sts reads it: header `ek`, KMAC256 key derivation, computed by `@noble/hashes` and tested against the NIST SP 800-185 samples, a 64-octet `d \|\| z` private key); HPKE Integrated `HPKE-0` to `HPKE-16` and Key Encryption `HPKE-0-KE` to `HPKE-16-KE` except `HPKE-4-KE` and `HPKE-6-KE` (draft-ietf-jose-hpke-encrypt-22; includes X-Wing `HPKE-10`/`HPKE-11`, the ML-KEM hybrids `HPKE-8`/`-9`/`-12`/`-13` and pure ML-KEM `HPKE-14`/`-15`/`-16`) | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe: true` (iya-sts's `crypto.allowCbcJwe`); none for Integrated HPKE | `RSA1_5`, `dir`, symmetric key wrap (`A*KW`, `A*GCMKW`), `PBES2-*`, `zip`, `crit`, an unsigned inner token, CBC without the opt-in. Every failure to decrypt is the one error `the JWE could not be decrypted` (code `decryption`) | `encryptionKeys` (a JWK Set or array of private JWKs: inline JSON, a path, `file:` or `env:`), `allowCbcJwe` |

Every HPKE suite iya-sts defines is supported; none is left out. The hybrid suites (`HPKE-8` to `HPKE-13`) follow an expired individual draft and may change.

**Registering the keys with iya-sts.** `generateEncryptionKey(alg, kid)` (or `oidc-caep-risc-nodejs encryption-key <alg> [kid]`) makes one private key per alg; keep `privateJwk` in `encryptionKeys` and register `rp.encryptionJwks` (the public halves: `use: "enc"`, `kid`, and `alg` on AKP keys and HPKE keys) as the client's `jwks`, with `id_token_encrypted_response_alg`/`id_token_encrypted_response_enc` and `userinfo_encrypted_response_alg`/`userinfo_encrypted_response_enc`. iya-sts picks the first key whose type fits the alg (not by `kid`), so publish one encryption key per alg; an AKP key serves exactly its own `alg` (an `ML-KEM-768` key does not serve `ML-KEM-768+A192KW` or `HPKE-15`). The ML-KEM and HPKE algs are accepted at registration only when the realm has `keys.offerKemEncryption` on (default off). With an alg and no enc, iya-sts uses `A256GCM` (or `A128CBC-HS256` in development).

`test/outbound.test.ts` decrypts every valid iya-sts JWE vector in `test/fixtures/outbound-jwe` (made by iya-sts's own JWE code), verifies the nested ML-DSA-65 ID Token in X-Wing, refuses every wrong-key twin with the uniform error, and fails if any alg or enc the library accepts has no passing vector (`RSA-OAEP` with SHA-1 is proved by a round trip).

TLS is Node.js's (`node:tls`), not the library's. Nothing in the token store is encrypted by the library.

**Other cryptography:** PKCE `S256` (RFC 7636, `codeChallengeS256` in `src/pkce.ts`); `state`, `nonce` and the code verifier, 32 random bytes each from `node:crypto` `randomBytes`; `state` and `nonce` compared in constant time; DPoP `ath` and `dpop_jkt` (the RFC 7638 SHA-256 JWK thumbprint, `jwkThumbprint`); `at_hash`/`c_hash` per the table above (`CLAIM_HASH` in `src/id-token.ts`).
