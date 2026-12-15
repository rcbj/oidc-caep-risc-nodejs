---
title: Running the demo
---

# Running the demo

The demo is a traditional web application. The server renders the pages. The browser holds a session cookie, not tokens. It is the same shape as the [saml2-sp-nodejs](https://github.com/rcbj/saml2-sp-nodejs) demo: several accounts in one browser, an Identity tab, a CAEP and RISC tab, a Policy enforcement tab, a live event stream, verify, clear, sign-out of one account, and sign-out of all of them.

The heading and the account list show the directory username from UserInfo (the `username` claim, else `preferred_username`, else the email, else the subject). The identity tab still shows the subject. Shared Signals match the subject. When `demo/oidc.json` has a `pep` section, the top bar also links Attribute-protected and Order 42. See [Using the iya-sts Remote PEP](remote-pep.md).

## With iya-sts

iya-sts listens on `https://localhost:8081`. From this repository:

```sh
npm install
ADMIN_API_CLIENT_SECRET=… OIDC_DEMO_USER_PASSWORD=… npm run configure-iya-sts
docker compose up --build
```

Open <http://localhost:3000> and sign in as `oidc-demo-user`.

`configure-iya-sts` writes `demo/generated/client-secret` and `demo/generated/idp-ca.pem`. That second file is the listener CA trust chain, and it is what `tlsCa` in `demo/oidc.json` names. The image build copies the chain file in, so the demo image trusts that iya-sts with no mount; run the setup script before `docker compose up --build`, and rebuild after running it against a different iya-sts. The client secret is never in the image: Compose mounts the directory into the container for it. When the container starts, it fetches the chain again and updates that file (unless `TLS_CA_REFRESH=0`), so a rebuilt listener certificate is picked up without a second setup run.

The container uses the host's network, so `https://localhost:8081` is the same address inside the container as in the browser. On Docker Desktop, turn on host networking.

To run it without Docker, after the setup script:

```sh
npm start
```

`npm start` is `node demo/server.ts`. Node.js 24.22.1 or later runs the TypeScript as it is. The library has to be built first (`npm run build`) because the demo imports the package, and the package's entry is `dist/`.

## What you can do

- **Sign in with OpenID Connect.** The button goes to `/login`, which redirects to the provider with `response_type=code` and a PKCE challenge. The provider comes back to `/callback`, and the server answers 303 to `/u/<account>/` so the code is not left in the address bar.
- **Add another account.** That sign-in sends `prompt=login`, so the provider does not silently reuse the first person.
- **Two tabs, two people.** Each account has its own URL. Ending one does not change the other tab. When the browser already has an account signed in, two tabs that finish their sign-ins at the same moment both join it. In a browser with nobody signed in yet, two sign-ins that finish at the same moment keep one person; the other tab says so and asks for that sign-in again, and no session is kept for that person. Each sign-in gives the browser's account list (the cookie `oidc_caep_risc_nodejs_sid`; the outstanding sign-ins are in `oidc_caep_risc_nodejs_txn`) a new value, so a value from before it reaches nothing, and a sign-in that comes back to a different account list from the one it started from is refused.
- **CAEP & RISC events.** The events tab follows this account only. The button is **Request verification event**. The stream is the application's, polled with a token from the client-credentials grant (`ssf.manage`), DPoP-bound with a proof on every call when the provider offers DPoP (iya-sts does). Change the person's password, sign them out at the provider, or disable the account, and the tab updates.
- **Policy enforcement.** Four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.
- **Cookies named for this demo.** Browsers do not separate cookies by port, so both cookie names start with `oidc_caep_risc_nodejs_`. Another demo on the same host, on another port, keeps its own sign-in.
- **Sign out of this account**, or of every account in this browser. That is local. The provider session is left to the CAEP events, and to `endSessionUrl` if you call it yourself.

The home page still loads when the client secret is missing. It says to run the setup script. `/healthz` does not need the provider.

## Configuration

`demo/oidc.json` is the file. `OIDC_CONFIG` points at another one. `OIDC_METADATA_FILE` replaces discovery with a document on disk, which is how the CI smoke test hits `/login` without a provider. `PORT` defaults to 3000. `SESSION_SECRET` seals the cookies; without it, a new secret is chosen at startup and existing cookies stop verifying.

## Without iya-sts

Any OpenID Provider that can register a confidential client works. Point `metadataUrl` at its discovery document, set `client_id`, `clientSecret`, and `redirectUri`, and register the redirect URI `http://localhost:3000/callback`, the response type `code`, and the grants `authorization_code` and `refresh_token`. Add `client_credentials` and the scope `ssf.manage` only if you want the events tab's receiver to run. Remove the `ssf` block, or set `signals` to `false`, to leave the receiver off. The default is on. `signals: false` also drops `ssf.read` and `ssf.manage` and does not contact a transmitter. The file in this repository leaves signals on. The library accepts RS256 ID tokens with `typ` and `at_hash` unless the file says otherwise: register the client with `id_token_signed_response_alg` `RS256`, or set `idTokenSigningAlgs` (and `requireIdTokenTypAndAtHash: false` for a provider that omits those two).
