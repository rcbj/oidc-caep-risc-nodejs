# oidc-caep-risc-nodejs

A **confidential OpenID Connect client** for server-side Node.js applications, written in TypeScript and usable from JavaScript, and a traditional web demo built on it. It runs the Authorization Code flow with PKCE, authenticates at the token endpoint (`client_secret_basic`, `client_secret_post`, or `private_key_jwt`), binds its tokens with DPoP when the provider offers it, keeps each sign-in's tokens in a per-session cache that refreshes them, and receives CAEP and RISC events on one Shared Signals poll stream. Its runtime dependencies are [`jose`](https://github.com/panva/jose), which verifies, signs and decrypts every algorithm it implements, and [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) for KMAC256 (both MIT); the rest of what iya-sts accepts (secp256k1, Ed448, SLH-DSA, the composites, X448, ML-KEM and HPKE) is this library's own node:crypto code, behind the same policy (see the [algorithms page](https://rcbj.github.io/oidc-caep-risc-nodejs/algorithms.html)). A `pep` section also needs [`iya-pep`](https://github.com/rcbj/iya-pep-nodejs), an optional peer dependency pinned to a commit (`npm install github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2`). iya-pep is also on npm as `iya-pep`, but this library still names that commit. A process with no `pep` section does not load it, and a `pep` section without it is refused. CAEP and RISC are on by default. `signals: false` turns them off, drops `ssf.read` and `ssf.manage`, and does not contact a transmitter.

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

Against a product-mode iya-sts (`transactions.enforce` is `on`), the install script creates an `Iya-Transaction-ID` for each call the management API marks (`roles/add-member`, `users/set-password`), with the same token that makes the call; an iya-sts that will not create one for a client-credentials token needs rcbj/iya-sts#2761, or the realm's `transactions.enforce` set to `warn`. Running the script again is safe: it adds the list fields with `applications/add` and sets `oauthIdTokenSignedResponseAlg` with `applications/set`. The demo's cookies are `oidc_caep_risc_nodejs_sid` and `oidc_caep_risc_nodejs_txn`, so another demo on the same host keeps its own sign-in.

## Develop

```sh
npm install
npm test
npm run build
```

Node.js 24.22.1 or later (`engines: >=24.22.1`, the release that fixes HTTP2Shell, CVE-2026-111497; see [Signature algorithms](docs/algorithms.md#signature-algorithms)). The tests run the TypeScript sources as they are, against a stub provider. `npm run build` compiles the library to `dist/`. The unit suite in a container is `docker build --target test .`. That target is not the default image, so `docker build .` still produces the demo.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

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
| `private_key_jwt` key (optional) | a private key in PEM or a private JWK (any algorithm in [Signed by the library](docs/algorithms.md#signed-by-the-library)); the assertion is signed with `privateKeyAlg` (default: the key's), `iss` = `sub` = the client ID, `aud` = the issuer (its sole audience), a fresh `jti`, 60 s lifetime | you | `privateKey` (inline PEM, `file:`, `env:`, or a path), with `tokenEndpointAuthMethod: "private_key_jwt"` | client authentication instead of the secret | not by the install script: register the public key on the application yourself | make a new key, register its public half, replace the file, restart |
| DPoP key | ES256 (P-256) by default; `dpopAlg` or the `dpopKey` picks another | generated in memory when the relying party is created, or yours in `dpopKey` (inline PEM or JWK, `file:`, `env:`, or a path) | memory only, or wherever `dpopKey` points (shared by several processes) | binding every token the client gets (RFC 9449): proofs on PAR and token requests, `dpop_jkt` on the authorization request, and `Authorization: DPoP` with a proof on UserInfo and transmitter calls. `dpop`: `auto` (when the provider lists the DPoP algorithm), `always`, `never` | its public key travels in each proof; the token is bound to its thumbprint | the generated key is new at every start; for `dpopKey`, replace the key and restart. Tokens bound to the old key are no longer usable. Post-quantum proofs make large headers: see [Request size](docs/algorithms.md#request-size-with-post-quantum-dpop). |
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
