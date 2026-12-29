# oidc-caep-risc-nodejs

A confidential OpenID Connect relying party for a traditional Node.js application, and a CAEP and RISC receiver on one Shared Signals poll stream. It is TypeScript, usable from JavaScript, and has one runtime dependency, `jose` (^6.3.1). Every signature it verifies (ID token, signed UserInfo, SET) goes through `src/ssf/jws.ts`, and every JWE through `src/jwe.ts`: those two files (and `signJws` in `src/signing-key.ts`) are the policy, and the cryptography is done by the provider `src/jose/algorithms.ts` names for the algorithm, the one table that chooses: `jose` (`src/jose/standard.ts`) where it implements the algorithm, this library's own node:crypto code (`src/jose/iya.ts`, `iya-jws.ts`, `iya-jwe.ts`, moved there unchanged) for ES256K, Ed448, ML-DSA, SLH-DSA, the composites, X448, ML-KEM and HPKE (ML-DSA because `jose` runs it on Node's Web Crypto ML-DSA, which is still experimental: only stable runtime features, held by `test/no-experimental-warnings.test.ts`; the row waits for the Node release that marks it stable). Both implement `JoseProvider` (`src/jose/provider.ts`). `jose` has no plugin API, so the wrappers dispatch on the header `alg` and the key's curve before calling it. Moving a row to `jose` is one line in that table, once a `jose` release implements it and the vectors pass; `test/jose-providers.test.ts` lists every iya row with the release expected to add it, fails when `jose` starts to implement one, and runs both providers concurrently behind a barrier. Keep the policy above the providers: never move a check into one; every algorithm is named in the *Signature algorithms* section of `docs/algorithms.md` (the docs site publishes it at /algorithms.html; the READMEs link to it and do not repeat the tables), and `test/sig-interop.test.ts` holds it: it fails if an algorithm on the list has no passing vector. Change the table when the list changes. The same section's *Signed by the library* subsection (`private_key_jwt` and DPoP with every algorithm iya-sts accepts, `JwsSigningKey` in `src/signing-key.ts`, signed through `signJws` by the table's provider; `JwsSigningKey.sign()` stays synchronous and is the iya signer for every algorithm; Ed448 refused for DPoP until rcbj/iya-sts#2708) and the *Encryption algorithms* section (JWE ID Token and UserInfo decryption in `src/jwe.ts`: RSA-OAEP, ECDH-ES, ML-KEM, every HPKE suite; CBC only with `allowCbcJwe`; one uniform error) say what the library signs and decrypts; change them when that code changes. `test/outbound.test.ts` holds both: a sign-in per signing algorithm, every iya-sts JWE vector in `test/fixtures/outbound-jwe`, and guards that fail if an offered algorithm has no passing test; `OUTBOUND_ARTIFACTS_DIR` writes its DPoP proofs and assertions for iya-sts's harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`). HMAC is for ID tokens only, when named (secret at least the hash length). `at_hash`/`c_hash` use the explicit per-alg table `CLAIM_HASH` in `id-token.ts` (iya-sts's hashes: EdDSA SHA-512 on both curves, ML-DSA-65 SHA-384, ML-DSA-87 SHA-512, Ed25519 composites SHA-512, ML-DSA-87-Ed448 SHAKE256/114), never digits read from the name. `ASYMMETRIC_JWS_ALGS` is that verifier's list. `test/sig-interop.test.ts` and `test/id-token-algorithms.test.ts` run iya-sts's interop vectors (`test/fixtures/sig-interop`, data only) and a sign-in per algorithm. A `pep` section also needs `iya-pep`, an optional peer dependency pinned to one commit (`github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2`, also in `devDependencies`, the demo's `dependencies` and the lockfile; bump all four together, and `IYA_PEP_PACKAGE` in `src/pep.ts`), loaded only when that section is present and refused with a message naming that install when it is missing. `decide`/`decideSession` return the package's `Decision` instance; `src/pep.ts` writes its type out (the published `.d.ts` must not import `iya-pep`: npm-publish.yml type-checks the packed library without it, `skipLibCheck` off), and `test/decision-shape.ts`, run by `npm test` through `tsconfig.check.json`, fails if it drifts from the package's. iya-pep is also on npm as `iya-pep` (latest 0.1.1), and the PEP work is on `main`; this library still names the commit, and moving it to the registry version is owed. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`none`) is refused.

The client profile (issue #31, the same settings and defaults in the six sibling libraries in Python, Java, Rust, Go, C# and C): `par` `auto` (always pushes when the provider sets `require_pushed_authorization_requests`, and `never` then fails at creation); `dpop` `auto`/`always`/`never` (ES256 key made at creation, or one for `dpopAlg`, or `dpopKey`; proofs on PAR, token, UserInfo and every SSF transmitter call; `dpop_jkt`; one `use_dpop_nonce` retry; `token_type` must be `DPoP` with a proof and `Bearer` without); `acrValues` (the ID token `acr` must be one of the requested values; not rechecked on refresh); `idTokenSigningAlgs` default `["RS256"]` (overlap with the advertised list, `none` never, HMAC only when named; `idTokenSignedResponseAlg` pins one); `requireIdTokenTypAndAtHash` default true; `clockToleranceSec` 30 and `maxIdTokenAgeSec` 600. `finishConfig()` (src/config.ts) applies the defaults and the redirect-URI rule (https, or http on `localhost`, `127.0.0.1`, `[::1]`; `allowInsecure` does not relax it) to both `resolveConfig` and `RelyingParty.create`. `complete(..., { session })` caches tokens in a `TokenStore` (default `MemoryTokenStore`); `accessToken(session)` refreshes with 30 s or less left and removes the session on a failed refresh. Keep these names and defaults in step with the siblings.

The browser library is [oidc-caep-client](https://github.com/rcbj/oidc-caep-client). It is a public client. This one is not. The discovery URL and the default scopes match.

`signals` defaults to on. `signals: false` turns CAEP and RISC off: the receiver does not start, transmitter metadata is not required, and the authorization request does not include `ssf.read` or `ssf.manage`. `DEFAULT_SCOPES` still names those two scopes. They are removed after that default is applied.

Documentation: <https://rcbj.github.io/oidc-caep-risc-nodejs/>. The license is the MIT License in `LICENSE`. The Business Source License used by iya-sts does not apply here.

Node.js 24.22.1 or later. The package engines field says `>=24.22.1`: 24.22.1 is the release that fixes HTTP2Shell (CVE-2026-111497). Node.js 24.8.0 is the oldest Node.js 24 whose node:crypto verifies ML-DSA with a context string and reads SLH-DSA keys, so every algorithm on `ASYMMETRIC_JWS_ALGS` works on every Node the engines allow. Continuous integration runs the suite with `docker build --target test` in the Node 26.13.1 image, and the `floor` job of `tests.yml` runs the same test stage on `node:24.22.1-alpine`. Do not lower the floor below either.

## Layout

| Path | What it is |
|---|---|
| `packages/oidc-caep-risc-nodejs` | The library published to npm as `oidc-caep-risc-nodejs`. Source is `src/` (`relying-party.ts`, `config.ts`, `client-auth.ts`, `id-token.ts`, `dpop.ts`, `token-store.ts`, `pkce.ts`, `discovery.ts`, `pep.ts`, `pep-subject.ts`, `ssf/`). `pep.ts` is loaded only when a configuration has a `pep` section, and it imports `iya-pep` with a non-literal dynamic import. Tests are `test/`: `rp.test.ts`, `profile.test.ts` (issue #31, point by point), `ssf.test.ts`, `concurrency.test.ts` (many people and requests at once: concurrent sign-ins, one code exchanged once, refresh and JWKS and client-credentials single-flight, a removed session not brought back by a refresh, the memory stores, Add/Remove Subject for one person, start/stop of the receiver), `pep.test.ts`, `authzen.test.ts` (the table is checked offline; the central-against-local run needs `AUTHZEN_LIVE_PLAN` and skips otherwise), against `test/stub-provider.ts` (a stub provider with PAR, DPoP and nonces; `login_hint` picks the person, `tokenDelayMs` slows the token endpoint) and stub transmitters (`test/stub-transmitter.ts` for the concurrency tests). `npm run build` writes `dist/`. |
| `demo` | The server-rendered demo. `demo/server.ts` and `demo/public/`. Config is `demo/oidc.json`. An error is logged with its stack and the page shows a fixed sentence; a refused sign-in shows the label of its `OidcError` code. Never render an error's message. |
| `scripts` | `configure-iya-sts.ts`, the install script, registers the confidential client on iya-sts (with `oauthIdTokenSignedResponseAlg` `RS256`); a marked `/admin-api` call carries a fresh `Iya-Transaction-ID` created with the token that makes it (`AdminTransactions`, `admin-transactions.test.ts`, stubbed HTTP), and a re-run sets `oauthIdTokenSignedResponseAlg` with `applications/set` (`SET_ATTRIBUTES`; `add` refuses it). The demo's cookies are `oidc_caep_risc_nodejs_sid` and `oidc_caep_risc_nodejs_txn` (never a generic name: browsers do not separate cookies by port) and writes the listener CA trust chain to the file `tlsCa` names. `--pep` (a bare `--pep` is `local`) also sets up the embedded PEP. `trust-chain.mjs` holds `saveTrustChain()` and refreshes that file. `trust-chain.test.ts`: the chain is written whole to `tlsCa`'s path, and the library trusts a provider through it. `demo-errors.test.ts` starts `demo/server.ts` and holds that no page and no `/live-status` answer carries an exception's text or a provider `error_description`. `demo-pep.test.ts` holds the signed-out 401 on the two PEP routes. `demo-concurrency.test.ts` runs the demo against the stub provider and a stub transmitter with twelve browsers (cookie jars) signing in at once, two tabs of one browser finishing at once (both kept when it already has an account; one kept and nothing left of the other when it has none), account sets that never join or drop across browsers, one callback replayed at once, the PEP pages scoped to the tab's account, a session-revoked event for one person leaving another signed in, and the `/live-status` event list capped at 100. `live_iya_sts.py` is the host Python live sign-in (`--pep`, `--ui`, `--authzen`). `live_authzen.py`, `live_ui.py` and `ui_browser.py` are the AuthZEN and browser halves. `redirects.mjs` rewrites a loopback URL onto `PORT`. `version.mjs` stamps the published version. |
| `docs` | The GitHub Pages site. |
| `tools/apidocs` | TypeDoc. It is outside the npm workspace. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

The root `package.json` is a private workspace. Committed manifests stay at `M.N.0` from the root `VERSION` file.

## Usage

```sh
npm install oidc-caep-risc-nodejs
```

```ts
import { RelyingParty, OidcError } from 'oidc-caep-risc-nodejs';

const rp = await RelyingParty.fromFile('oidc.json');
const request = await rp.authorize();
// redirect the browser to request.url
const who = await rp.complete(query, request);
```

Keep the transaction (`state`, nonce, code verifier, requested `acrValues`) until the browser returns. Tokens stay in this process, in the session cache: pass the application's session id to `complete(query, request, { session })` and call `rp.accessToken(session)` for a valid access token. The demo does that, sends its SSF calls through `rp.signalsRequest('ssf.manage')`, and gives the receiver `relyingParty: rp`. The package README and `packages/oidc-caep-risc-nodejs/docs/guide.md` are the reference.

## Tests

```sh
docker build --target test .
```

That stage runs `npm test` and the manifest check. `npm test` builds the library first (`pretest`: `scripts/demo-errors.test.ts` runs the demo, which imports the built package), then runs `node:test` on the TypeScript sources in `packages/oidc-caep-risc-nodejs/test` and on `scripts/*.test.ts`. The library tests use a stub provider and a stub transmitter. `version:check` fails unless every manifest is `M.N.0`. The parent build stage already runs `npm run build`. The test stage is not the default target, so `docker build .` and `docker compose build` still produce the demo.

`.github/workflows/tests.yml` runs that build on every push and pull request, then builds the demo image and checks what it serves. The demo job publishes host port 3000. Do not run it while a demo is already bound there.

`python3 scripts/live_iya_sts.py` signs the demo in to a fresh iya-sts in memory mode, with persistence and clustering off and no request workers, unless `IYA_STS_URL` is already set. It uses the host's Python and Docker. It does not import this library and does not run Node on the host. It copies the checkout to a scratch build context, builds the demo image, runs `scripts/configure-iya-sts.ts` inside it (`docker run --network host`), which writes the `tlsCa` chain into the context, then builds the image again, checks it carries that chain (and nothing else from `demo/generated`), and starts the demo with only the client secret mounted and `TLS_CA_REFRESH=0`. It never rewrites `tlsCa` or fetches the CA for the demo. The demo container is `oidc-caep-risc-nodejs-live-demo`. `IYA_STS_URL` uses a running iya-sts and does not stop it. `IYA_STS_IMAGE` starts a fresh `iya-sts-live-oidc-caep-risc-nodejs` container from that image. With neither, it clones and builds iya-sts main, which is what the nightly run does. `LIVE_STS_PORT` (default 18545) and `LIVE_DEMO_PORT` (default 18645) pick the ports. A second run against an iya-sts that already has the client fails, so use a fresh one. Do not bind port 3000, 8081, or 18481 to 18495. `--pep` mounts `demo/oidc.json` so the pep section survives the container, mounts `pep-key.pem` read-only into the demo, checks the two pages and the username, then restarts with `oidc.pep-local.json` and requires the policy change to arrive as `pep-policies-changed`. `--ui` and `--authzen` run `scripts/live_ui.py` and `scripts/live_authzen.py`. The nightly does not pass `--pep`.

`.github/workflows/nightly.yml` runs `docker build --target test .`, then the live script, on the cron `3 6 * * *` and on `workflow_dispatch`. `tests.yml` runs that same build on every push and pull request.

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` names the iya-sts TLS listener CA trust chain the library trusts. The default is `generated/idp-ca.pem`, relative to `demo/`. The value may also be `file:<path>`, `env:<NAME>`, or the PEM itself. The library trusts every certificate in it, in addition to Node's own store.

`scripts/configure-iya-sts.ts`, the install script, writes that file. It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image. Rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`; the client secret stays out of the image. A build with no chain file yet (a fresh clone, CI's `--target test`) still succeeds; the image then has no `tlsCa` file.

The mechanism is `COPY demo demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, BuildKit fails on the missing path and the classic builder fails with "no source files were specified". A directory COPY of `demo/` (which always exists) succeeds in both.

The container entrypoint also refreshes the file from the provider at start, because a development iya-sts makes a new CA when it restarts. A failed refresh keeps the file from the build. The refresh verifies the provider against the chain the file already holds; only when that chain cannot verify it (no file yet, or a new CA) does it take the provider's chain on first use, still checking that it names the host and is signed link by link, and it prints the root's SHA-256 to compare with iya-sts's PKI page. `TLS_CA_REFRESH=0` turns the refresh off. `node scripts/trust-chain.mjs --config demo/oidc.json` refreshes it by hand. Compose still mounts `demo/generated` (for the client secret), which hides the image's copy behind the host's file.

## Demo

`docker-compose.yml` sets `network_mode: host`. The process binds `PORT`, default 3000. `ENV PORT=3000` in the image keeps an unset value on 3000, and the health check calls `http://127.0.0.1:${PORT}/healthz`.

```sh
npm install
ADMIN_API_CLIENT_SECRET=… OIDC_DEMO_USER_PASSWORD=… npm run configure-iya-sts
docker compose up --build
```

Open <http://localhost:3000> and sign in as `oidc-demo-user`. Unless `OIDC_DEMO_USER_PASSWORD` sets its password, iya-sts generates one, and the install script writes it to `demo/generated/oidc-demo-user.password` (created mode 0600) and prints only that path, never the password.

`GET /live-status` returns JSON: `signedIn`, `subject`, `receiver`, and `events` (`type` and `jti` only). No access token, refresh token, or ID token. The receiver records every accepted event before it starts polling. `session-revoked` ends the matching local session, so `signedIn` is false.

A loopback redirect follows `PORT` in the running server and in `scripts/configure-iya-sts.ts`. Any other host is left as written. An explicit `--public-url` or a non-empty `PUBLIC_URL` replaces the origin and keeps the path. The running container's `PORT` wins over the shell's when the script registers the application. `pollIntervalMs` is a millisecond pause, not a port.

## Releases

`main` publishes `M.N.P` as npm `latest`. `develop` publishes nothing, so every release tag is on `main`. `M.N.P-next.R` under `next` comes only from running the workflow by hand on `main`. The patch is chosen at publish time by `scripts/version.mjs` from the versions already on npm. After bumping `VERSION`, run `npm run version:sync`.

`.github/workflows/npm-publish.yml` runs only when the push changes the package directory (not its tests), `VERSION`, or `package-lock.json`. A change that is only this file, the demo, the docs, the tests, `scripts/version.mjs`, or that workflow does not publish. Every publish, `latest` and `next`, gets a tag and a GitHub Release; `next` is marked a pre-release. A pull request packs and publishes nothing.

## Changes

Branch from `develop`. Open a pull request into `develop` and merge it there. The default branch is `main`, so a closing keyword on that pull request does not close the issue. Close the issue in a comment that names the `develop` commit. Then merge `develop` into `main`, and fast-forward `develop` to that same commit so both branches name one hash.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
