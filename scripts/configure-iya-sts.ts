#!/usr/bin/env node
/**
 * Registers the demo as a confidential OpenID Connect client on a running iya-sts.
 *
 *   1. the client secret, if demo/generated/client-secret does not exist yet (32 bytes, created 0600).
 *      A re-run does not rotate it: an application that already exists is left with the secret it has;
 *   2. the listener's CA trust chain, written to the configuration's tlsCa file on every run. The
 *      bundle is GET /tls/server-certificate (leaf, intermediates, and the root). The handshake's
 *      chain is the fallback. The trust anchor's fingerprint is printed;
 *   3. the application, in the realm the metadata URL names: protocols oauth2 and oidc, response type
 *      code, grants authorization_code, refresh_token and client_credentials, the scopes from the
 *      configuration file, token endpoint authentication client_secret_basic, and
 *      id_token_signed_response_alg RS256 (the library's default ID token allow-list). No browser
 *      origin is registered: this client is a server, not a page;
 *   4. membership of SSF_READ and SSF_MANAGE for whichever of ssf.read and ssf.manage the scopes name.
 *      signals: false ignores those two scopes, so those roles are not registered and the test user
 *      is not put in those groups. No transmitter is registered. authn.multipleAccounts is set either way;
 *   5. a test user, oidc-demo-user, in ssf-read and ssf-manage when those scopes are in use. A
 *      password iya-sts generates for it is written to demo/generated/<user>.password (mode 0600),
 *      never printed; only that path is.
 *
 *   ADMIN_API_CLIENT_SECRET=… node scripts/configure-iya-sts.ts
 *   node scripts/configure-iya-sts.ts --config demo/oidc.json --dry-run
 *
 * The management API token is minted as iya-sts's seeded client sts-api-client (client_credentials,
 * HTTP Basic), audienced to <base>/admin-api, scope admin:read admin:write. The secret is
 * ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET.
 *
 * A call to an operation the management API marks (roles/add-member, users/set-password) carries a
 * fresh Iya-Transaction-ID, which product mode's transactions.enforce=on requires: AdminTransactions.
 * A re-run sets oauthIdTokenSignedResponseAlg with applications/set (SET_ATTRIBUTES).
 */

import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, fchmodSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync, writeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { send } from '../packages/oidc-caep-risc-nodejs/src/http.ts';
import { demoPort, redirectsFor } from './redirects.mjs';
import { saveTrustChain, trustNote, trustPath } from './trust-chain.mjs';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const SSF_ROLES = [
  { scope: 'ssf.read', role: 'SSF_READ', group: 'ssf-read' },
  { scope: 'ssf.manage', role: 'SSF_MANAGE', group: 'ssf-manage' },
] as const;

/**
 * The fields a re-run sends through applications/set rather than applications/add. add refuses
 * oauthIdTokenSignedResponseAlg ("not one of the 73 values it accepts"); set replaces it. The other
 * single-valued fields this script sends, oauthClientId and oauthTokenEndpointAuthMethod, are the
 * other way round (add takes them, set refuses them), so they stay on add with the lists.
 */
export const SET_ATTRIBUTES: ReadonlySet<string> = new Set(['oauthIdTokenSignedResponseAlg']);

export const GRANTS = ['authorization_code', 'refresh_token', 'client_credentials'] as const;

export const PEP_MODES = ['central', 'local'] as const;
export const PEP_NAME = 'pep-oidc-caep-risc-nodejs-demo';
/** Beside the configuration file: demo/generated/pep-key.pem when the file is demo/oidc.json. */
export const PEP_KEY = 'generated/pep-key.pem';
/** What the pep section names. The demo process's cwd is the repository (or /app in the image). */
export const PEP_KEY_IN_SECTION = 'demo/generated/pep-key.pem';
export const PEP_GROUP = 'remote-peps';
export const PEP_EVENT = 'urn:iya:sts:secevent:event-type:pep-policies-changed';
export const ACR_ATTRIBUTE = 'urn:example:acr';
export const TEST_ATTRIBUTE = 'attr1';
export const TEST_ATTRIBUTE_VALUE = 'abc123';
export const TEST_ATTRIBUTE_ID = `urn:sts:xacml:attribute:${TEST_ATTRIBUTE}`;
export const ATTRIBUTE_PROTECTED = 'attribute-protected';
/** Rewritten only while the application's PolicyId is one of these. */
export const OWN_POLICY_IDS = ['urn:example:pepdemo-orders'] as const;

/**
 * ALFA for the demo application's own policy. read on an order is `readEffect` (permit also needs
 * an acr). read on attribute-protected is permitted when attr1 is abc123. Anything else is denied.
 */
export function ordersPolicy(namespace = 'pepdemo', readEffect = 'permit'): string {
  const condition = readEffect === 'permit' ? '            condition integerGreaterThan(stringBagSize(acr), 0)\n' : '';
  return (
    `namespace ${namespace} {\n`
    + '    attribute act { category = actionCat\n'
    + '        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }\n'
    + '    attribute rtype { category = resourceCat\n'
    + '        id = "urn:sts:xacml:authzen:resource-type" type = string }\n'
    + `    attribute acr { category = subjectCat id = "${ACR_ATTRIBUTE}" type = string }\n`
    + `    attribute ${TEST_ATTRIBUTE} { category = subjectCat id = "${TEST_ATTRIBUTE_ID}" type = string }\n`
    + `    policy ${namespace}Orders {\n`
    + `        id = "urn:example:${namespace}-orders"\n`
    + '        apply firstApplicable\n'
    + '        rule readOrder {\n'
    + `            ${readEffect}\n`
    + '            target clause act == "read"\n'
    + '            target clause rtype == "order"\n'
    + condition
    + '        }\n'
    + '        rule readAttributeProtected {\n'
    + '            permit\n'
    + '            target clause act == "read"\n'
    + `            target clause rtype == "${ATTRIBUTE_PROTECTED}"\n`
    + `            target clause ${TEST_ATTRIBUTE} == "${TEST_ATTRIBUTE_VALUE}"\n`
    + '        }\n'
    + '        rule otherwise {\n'
    + '            deny\n'
    + '        }\n'
    + '    }\n'
    + '}\n'
  );
}

/** The realm setting that lets one browser hold several signed-in people. */
export const MULTIPLE_ACCOUNTS = { key: 'authn.multipleAccounts', value: true } as const;

export function usage(): string {
  return `Usage: node scripts/configure-iya-sts.ts [--config path] [--idp url] [--public-url url]
                                        [--test-user name | --no-test-user]
                                        [--pep [local|central]] [--pep-name name] [--dry-run]

  --config        The demo's OpenID Connect configuration (default: demo/oidc.json)
  --idp           iya-sts's base URL; the realm's, e.g. https://host/realm/acme, for a trust realm
                  (default: the origin of the configuration's metadataUrl, or $IYA_STS_URL)
  --public-url    Replace the origin of the file's redirect URIs with this URL, and keep their paths
                  (default: unset; $PUBLIC_URL). Without it, a loopback redirect follows the
                  running demo's PORT, then $PORT. A non-loopback redirect is left as written.
  --test-user     The test user to create (default: oidc-demo-user). Its password is
                  $OIDC_DEMO_USER_PASSWORD, or one is generated and written to
                  demo/generated/<user>.password (mode 0600); only that path is printed. With that
                  variable set, an existing user's password is replaced. The test user is given
                  attr1=abc123 (the realm's custom attribute, defined with an admin:security token),
                  which GET /attribute-protected is decided on.
  --no-test-user  Do not create a test user.
  --pep [MODE]    Also set up the embedded PEP in this mode, local (the default: it caches the
                  application's policies and decides in process) or central: its service account,
                  its key (generated/pep-key.pem beside the configuration, 0600, made here and never
                  printed), the key certified and bound to the demo's application, the catalogue row
                  subject.acr, the application's own policy, and a pep section written into the
                  configuration. Run it again to switch modes: an existing key and account are kept,
                  and the script's own policy is written again; any other policy is left alone.
  --pep-name      The PEP's service account (default: pep-oidc-caep-risc-nodejs-demo).
  --dry-run       Print what would be done, and send nothing. Does not write a secret or a key.

The management API secret is ADMIN_API_CLIENT_SECRET or STS_ADMIN_API_CLIENT_SECRET.`;
}

export interface Args {
  config: string;
  idp: string;
  publicUrl: string;
  /** Set when --public-url or PUBLIC_URL was given. The default does not count. */
  publicUrlGiven: boolean;
  testUser: string;
  /** Empty unless --pep was given. A bare --pep is local. */
  pep: '' | 'local' | 'central';
  pepName: string;
  dryRun: boolean;
  help: boolean;
  /** Set when --idp was given, so the file's metadata URL does not replace it. */
  idpGiven: boolean;
}

export function parseArgs(argv: readonly string[], env: NodeJS.ProcessEnv = process.env): Args {
  const out: Args = {
    config: resolve(repoRoot, 'demo/oidc.json'),
    idp: (env.IYA_STS_URL || '').replace(/\/+$/, ''),
    publicUrl: (env.PUBLIC_URL || 'http://localhost:3000').replace(/\/+$/, ''),
    publicUrlGiven: Boolean(env.PUBLIC_URL),
    testUser: 'oidc-demo-user',
    pep: '',
    pepName: PEP_NAME,
    dryRun: false,
    help: false,
    idpGiven: Boolean(env.IYA_STS_URL),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    const value = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${arg} needs a value\n${usage()}`);
      return v;
    };
    if (arg === '--help' || arg === '-h') out.help = true;
    else if (arg === '--config') out.config = resolve(value());
    else if (arg === '--idp') {
      out.idp = value().replace(/\/+$/, '');
      out.idpGiven = true;
    } else if (arg === '--public-url') {
      out.publicUrl = value().replace(/\/+$/, '');
      out.publicUrlGiven = true;
    }
    else if (arg === '--test-user') out.testUser = value().trim();
    else if (arg === '--no-test-user') out.testUser = '';
    else if (arg === '--pep') {
      const next = argv[i + 1];
      if (next === undefined || next.startsWith('--')) out.pep = 'local';
      else {
        i += 1;
        out.pep = next.trim() as Args['pep'];
      }
      if (out.pep !== 'local' && out.pep !== 'central') throw new Error(`--pep must be central or local, not ${out.pep}`);
    } else if (arg === '--pep-name') {
      out.pepName = value().trim();
      if (!out.pepName) throw new Error('--pep-name is empty');
    } else if (arg === '--dry-run') out.dryRun = true;
    else throw new Error(`Unknown argument ${arg}\n${usage()}`);
  }
  if (out.idp) {
    const u = new URL(out.idp);
    if (u.protocol !== 'https:') throw new Error(`--idp must be https, not ${out.idp}`);
  }
  if (!out.publicUrl) throw new Error('--public-url is empty');
  return out;
}

export interface DemoFiles {
  clientId: string;
  redirectUri: string;
  postLogoutRedirectUri: string;
  scopes: string[];
  tokenEndpointAuthMethod: string;
  metadataUrl: string;
  secretFile: string;
  tlsCa?: string;
  ssfTransmitter?: string;
}

/** The files and the client the configuration names. Registration then applies {@link redirectsFor}. */
export function filesOf(configPath: string, publicUrl: string): DemoFiles {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as {
    client_id?: string;
    clientId?: string;
    clientSecret?: string;
    redirectUri?: string;
    redirect_uri?: string;
    postLogoutRedirectUri?: string;
    post_logout_redirect_uri?: string;
    scopes?: string | string[];
    tokenEndpointAuthMethod?: string;
    metadataUrl?: string;
    tlsCa?: string;
    signals?: unknown;
    ssf?: { transmitter?: string };
  };
  const base = dirname(configPath);
  const at = (p: string) => (isAbsolute(p) ? p : resolve(base, p));
  const clientId = String(raw.clientId ?? raw.client_id ?? '').trim();
  const metadataUrl = String(raw.metadataUrl ?? '').trim();
  if (!clientId) throw new Error(`${configPath} has no client_id`);
  if (!metadataUrl) throw new Error(`${configPath} has no metadataUrl`);
  const method = String(raw.tokenEndpointAuthMethod ?? 'client_secret_basic');
  if (method === 'none') throw new Error(`${configPath} asks for a public client; this demo registers a confidential one`);
  const secretRaw = String(raw.clientSecret ?? '');
  if (!secretRaw.startsWith('file:')) throw new Error(`${configPath}'s clientSecret must be a file: path so this script can write it`);
  const scopes = Array.isArray(raw.scopes)
    ? raw.scopes.map((s) => String(s).trim()).filter(Boolean)
    : String(raw.scopes ?? '').trim().split(/\s+/).filter(Boolean);
  if (!scopes.includes('openid')) throw new Error(`${configPath}'s scopes must include openid`);
  if (raw.signals !== undefined && typeof raw.signals !== 'boolean') throw new Error(`${configPath}: signals must be true or false`);
  const signals = raw.signals !== false;
  const used = signals ? scopes : scopes.filter((scope) => scope !== 'ssf.read' && scope !== 'ssf.manage');
  const origin = publicUrl.endsWith('/') ? publicUrl : `${publicUrl}/`;
  const redirectUri = String(raw.redirectUri ?? raw.redirect_uri ?? '').trim() || new URL('callback', origin).href;
  const postLogoutRedirectUri = String(raw.postLogoutRedirectUri ?? raw.post_logout_redirect_uri ?? '').trim() || new URL('./', origin).href;
  const tlsCa = trustPath(raw.tlsCa, base);
  return {
    clientId,
    redirectUri,
    postLogoutRedirectUri,
    scopes: used,
    tokenEndpointAuthMethod: method,
    metadataUrl,
    secretFile: at(secretRaw.slice(5)),
    ...(tlsCa ? { tlsCa } : {}),
    ...(signals && raw.ssf?.transmitter ? { ssfTransmitter: raw.ssf.transmitter.replace(/\/+$/, '') } : {}),
  };
}

/** The realm's base and the origin a token is minted at. */
export function realmOf(idp: string): { origin: string; base: string } {
  const u = new URL(idp);
  if (u.protocol !== 'https:') throw new Error(`the provider must be https, not ${idp}`);
  const path = u.pathname.replace(/\/+$/, '');
  if (path && !/^\/realm\/[^/]+$/.test(path)) throw new Error(`--idp must be iya-sts's base URL or a realm's (/realm/<id>), not ${idp}`);
  return { origin: u.origin, base: `${u.origin}${path}` };
}

export interface Call {
  method: string;
  path: string;
  body?: unknown;
  why: string;
  /** create: only when the application is new. exists: only when it already is. always: either way. */
  when: 'create' | 'exists' | 'always';
}

/**
 * The application's fields, without its client secret. The secret joins the create call only as it
 * is sent (main()), so the plan, which --dry-run prints and errors quote, never holds it.
 */
export function applicationFields(files: DemoFiles): Record<string, unknown> {
  return {
    oauthClientId: files.clientId,
    oauthRedirectUri: [files.redirectUri],
    oauthPostLogoutRedirectUri: [files.postLogoutRedirectUri],
    oauthResponseType: ['code'],
    oauthGrantType: [...GRANTS],
    oauthAllowedScope: files.scopes,
    oauthTokenEndpointAuthMethod: files.tokenEndpointAuthMethod,
    // The library accepts RS256 ID tokens unless idTokenSigningAlgs widens the list.
    oauthIdTokenSignedResponseAlg: 'RS256',
  };
}

/** What a product-mode realm's attribute policy requires of every person. */
export function userAttributes(username: string): Record<string, string> {
  return {
    cn: `OIDC Demo ${username}`,
    givenName: 'OIDC',
    sn: 'Demo',
    displayName: `OIDC Demo ${username}`,
    mail: `${username}@oidc-demo.test`,
  };
}

/**
 * The management API calls. None holds the client secret: main() adds it to the create call as it
 * sends it. The calls marked `exists` add the same values, so a re-run does not rotate it.
 */
export function planFor(files: DemoFiles, base: string, testUser: string): Call[] {
  const fields = applicationFields(files);
  const calls: Call[] = [
    {
      method: 'POST', path: `${base}/admin-api/applications/create`, when: 'create',
      why: `register ${files.clientId}`,
      body: {
        identifier: files.clientId,
        name: 'oidc-caep-risc-nodejs demo',
        protocols: ['oauth2', 'oidc'],
        fields,
      },
    },
  ];
  for (const protocol of ['oauth2', 'oidc']) {
    calls.push({
      method: 'POST', path: `${base}/admin-api/applications/add`, when: 'exists',
      why: `declare protocol ${protocol}`,
      body: { application: files.clientId, attribute: 'appAllowedProtocol', value: protocol },
    });
  }
  for (const [attribute, raw] of Object.entries(fields)) {
    const values = Array.isArray(raw) ? raw.map(String) : [String(raw)];
    if (SET_ATTRIBUTES.has(attribute)) {
      calls.push({
        method: 'POST', path: `${base}/admin-api/applications/set`, when: 'exists',
        why: `set ${attribute}`,
        body: { application: files.clientId, attribute, value: values[0] },
      });
      continue;
    }
    for (const value of values) {
      calls.push({
        method: 'POST', path: `${base}/admin-api/applications/add`, when: 'exists',
        why: `add ${attribute}`,
        body: { application: files.clientId, attribute, value },
      });
    }
  }
  calls.push({
    method: 'POST', path: `${base}/admin-api/config/set`, when: 'always',
    why: 'let one browser hold several accounts',
    body: MULTIPLE_ACCOUNTS,
  });
  for (const { scope, role } of SSF_ROLES) {
    if (!files.scopes.includes(scope)) continue;
    calls.push({
      method: 'POST', path: `${base}/admin-api/roles/add-member`, when: 'always',
      why: `hold ${role}, which authorizes ${scope}`,
      body: { role, kind: 'application', member: files.clientId },
    });
  }
  if (testUser) {
    calls.push({
      method: 'POST', path: `${base}/admin-api/users/create`, when: 'always',
      why: `create the test user ${testUser}`,
      body: { username: testUser, invent: false, credential: 'generate', attributes: userAttributes(testUser) },
    });
    for (const { scope, group } of SSF_ROLES) {
      if (!files.scopes.includes(scope)) continue;
      calls.push({
        method: 'POST', path: `${base}/admin-api/groups/add-member`, when: 'always',
        why: `put ${testUser} in ${group}`,
        body: { group, member: testUser },
      });
    }
  }
  return calls;
}

/** What --pep does, for --dry-run. No key is made and no request leaves here. */
export function pepPlan(files: DemoFiles, base: string, name: string, mode: string): string[] {
  const app = files.clientId;
  return [
    `GET  ${base}/admin-api/users?user=${name}  # create the service account unless it exists`,
    `POST ${base}/admin-api/users/create  # ${name}: a service account, owned by admin-write, no credential`,
    `POST ${base}/admin-api/groups/add-member  # ${name} in ${PEP_GROUP}`,
    `# make a P-256 key in ${PEP_KEY} beside the configuration (0600) unless one is there`,
    `POST ${base}/admin-api/xacml/issue-pep-credential  # its certificate request, bound to ${app} (a new key or account)`,
    `POST ${base}/admin-api/xacml/set-pep-application  # or, with both kept, the binding to ${app} again`,
    `POST ${base}/admin-api/xacml/authzen/set-attribute  # subject.acr -> ${ACR_ATTRIBUTE}`,
    `POST ${base}/admin-api/applications/fga-create-policy  # ${app}'s own policy, unless it has one`,
    `POST ${base}/admin-api/xacml/import-alfa  # the demo policy into it (when ${app} enforces none yet, or this script's own)`,
    `POST ${base}/admin-api/applications/fga-enable  # ${app} enforces fine-grained authorization`,
    `POST ${base}/admin-api/applications/add  # ${PEP_EVENT} in ssfAllowedEvents, only if ${app} restricts them`,
    `# write "pep": {"name": "${name}", "mode": "${mode}", "assertionKey": "${PEP_KEY_IN_SECTION}"} into the configuration`,
  ];
}

/** The pep section: name, mode and the key's path. Any other member stays. */
export function writePepSection(configPath: string, name: string, mode: string): void {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as Record<string, unknown>;
  const section = raw.pep && typeof raw.pep === 'object' && !Array.isArray(raw.pep) ? { ...(raw.pep as Record<string, unknown>) } : {};
  section.name = name;
  section.mode = mode;
  section.assertionKey = PEP_KEY_IN_SECTION;
  raw.pep = section;
  writeFileSync(configPath, `${JSON.stringify(raw, null, 2)}\n`);
}

async function json(url: string, ca: string | undefined, init: { method?: string; headers?: Record<string, string>; body?: string }) {
  const answer = await send(url, init, ca ? { ca } : {}, 'config');
  let body: Record<string, unknown> = {};
  try {
    body = answer.body ? JSON.parse(answer.body) as Record<string, unknown> : {};
  } catch {
    throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status} with non-JSON: ${answer.body.slice(0, 300)}`);
  }
  if (answer.status === 401 || answer.status === 403) throw new Error(`${init.method ?? 'GET'} ${url} answered ${answer.status}: ${JSON.stringify(body).slice(0, 300)}`);
  return { status: answer.status, body };
}

/** One answer from /admin-api: the status and the JSON body ({} when there is none). */
export type AdminReply = { status: number; body: Record<string, unknown> };

/**
 * One /admin-api request, as the transaction layer sends it. `path` is under `<base>/admin-api`
 * ('' for the index, '/roles/add-member', or one with a query). `headers` are added to the
 * request's own. It answers any status; it may throw on a transport failure or a status the
 * caller treats as fatal.
 */
export type AdminSend = (method: string, path: string, token: string, body: unknown, headers: Record<string, string>) => Promise<AdminReply>;

export const TRANSACTION_HEADER = 'Iya-Transaction-ID';

/**
 * iya-sts's transaction identifiers. In product mode `transactions.enforce` is `on`, and an operation
 * the management API marks (its index row's `transaction` is `{"type":"api"}`: roles/add-member,
 * users/set-password and others) is refused with 400 `transaction_required` unless the call carries
 * an `Iya-Transaction-ID`. A program creates one per call with `POST /admin-api/transactions`
 * (`{"operation":<operationId>,"type":"api"}`), using THE SAME access token that makes the call:
 * the identifier is bound to that token's jti, and it is good for one use.
 *
 * The index (`GET /admin-api`) is read once, with the first token that asks. When it cannot be read,
 * or the create is refused (an iya-sts without rcbj/iya-sts#2761 answers 403
 * `transaction_forbidden`), the call goes without the header: under `warn` or `off` it runs, and
 * under `on` {@link adminCall} turns the refusal into a message that says what to do.
 *
 * The identifier and the status handle are secrets. Neither is logged, printed or kept.
 */
export class AdminTransactions {
  readonly #send: AdminSend;
  readonly #log: (line: string) => void;
  /** METHOD + ' ' + /admin-api path → operationId, for the marked operations only. */
  #marked: Promise<Map<string, string> | null> | undefined;

  constructor(send: AdminSend, log: (line: string) => void = (line) => console.log(line)) {
    this.#send = send;
    this.#log = log;
  }

  /** The marked operations from the index, read once; null when the index is unavailable. */
  #index(token: string): Promise<Map<string, string> | null> {
    this.#marked ??= (async () => {
      let answer: AdminReply;
      try {
        answer = await this.#send('GET', '', token, undefined, {});
      } catch (err) {
        this.#log(`  The /admin-api index could not be read (${(err as Error).message.slice(0, 200)}); calls go without a transaction identifier.`);
        return null;
      }
      const operations = answer.body.operations;
      if (answer.status !== 200 || !Array.isArray(operations)) {
        this.#log(`  The /admin-api index answered ${answer.status} without operations; calls go without a transaction identifier.`);
        return null;
      }
      const marked = new Map<string, string>();
      for (const row of operations as Array<Record<string, unknown>>) {
        const transaction = row?.transaction as { type?: unknown } | null | undefined;
        if (!transaction || transaction.type !== 'api') continue;
        if (typeof row.method !== 'string' || typeof row.path !== 'string' || typeof row.operationId !== 'string') continue;
        marked.set(`${row.method.toUpperCase()} ${row.path}`, row.operationId);
      }
      return marked;
    })();
    return this.#marked;
  }

  /** The operationId of a call when the index marks it, else undefined. */
  async operationOf(method: string, path: string, token: string): Promise<string | undefined> {
    const marked = await this.#index(token);
    return marked?.get(`${method.toUpperCase()} /admin-api${path.split('?')[0]}`);
  }

  /**
   * The headers one call needs: a fresh `Iya-Transaction-ID` for a marked operation, created with
   * `token`, the token that will make the call. {} for any other call, and when none can be created.
   */
  async headersFor(method: string, path: string, token: string): Promise<Record<string, string>> {
    const operation = await this.operationOf(method, path, token);
    if (!operation) return {};
    let answer: AdminReply;
    try {
      answer = await this.#send('POST', '/transactions', token, { operation, type: 'api' }, {});
    } catch (err) {
      this.#log(`  No transaction identifier for ${operation} (${(err as Error).message.slice(0, 200)}); calling without one.`);
      return {};
    }
    const id = answer.body.transactionId;
    if (answer.status !== 200 || typeof id !== 'string' || !id) {
      const why = typeof answer.body.error === 'string' ? answer.body.error : `status ${answer.status}`;
      this.#log(`  iya-sts did not create a transaction identifier for ${operation} (${why}); calling without one.`);
      return {};
    }
    return { [TRANSACTION_HEADER]: id };
  }
}

/** Whether iya-sts refused a call for want of a transaction identifier. */
export function transactionRequired(answer: AdminReply): boolean {
  return answer.status === 400 && answer.body.error === 'transaction_required';
}

/** What to do when a marked call was refused anyway. */
export function transactionRequiredMessage(method: string, path: string): string {
  return `${method.toUpperCase()} /admin-api${path.split('?')[0]} was refused with transaction_required: this iya-sts enforces `
    + 'transaction identifiers (transactions.enforce is on) and did not create one for this script\'s client-credentials '
    + 'token. Run an iya-sts that includes rcbj/iya-sts#2761, or set the realm\'s transactions.enforce to warn '
    + '(POST /admin-api/config/set {"key":"transactions.enforce","value":"warn"}), then run this script again.';
}

/** One /admin-api call with the transaction identifier it needs, if any; a transaction_required refusal throws. */
export async function adminCall(transactions: AdminTransactions, send: AdminSend, method: string, path: string, token: string, body?: unknown): Promise<AdminReply> {
  const headers = await transactions.headersFor(method, path, token);
  const answer = await send(method, path, token, body, headers);
  if (transactionRequired(answer)) throw new Error(transactionRequiredMessage(method, path));
  return answer;
}

const errorsOf = (body: Record<string, unknown>) => ([] as unknown[]).concat(body.errors ?? []).map(String);

async function mintAdminToken(base: string, ca: string | undefined, secret: string, scope = 'admin:read admin:write'): Promise<string> {
  const form = new URLSearchParams({ grant_type: 'client_credentials', scope, resource: `${base}/admin-api` });
  const reply = await json(`${base}/oauth2/token`, ca, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Basic ${Buffer.from(`sts-api-client:${secret}`).toString('base64')}`,
    },
    body: form.toString(),
  });
  if (reply.status !== 200 || typeof reply.body.access_token !== 'string') {
    throw new Error(`the token endpoint answered ${reply.status} ${JSON.stringify(reply.body).slice(0, 300)}`);
  }
  return reply.body.access_token;
}

/**
 * The file a generated test-user password is written to: <directory>/<username>.password. It is
 * computed apart from the password, so the path the script prints is not derived from one.
 */
export function generatedFile(directory: string, username: string): string {
  if (!username || /[/\\]/.test(username) || username === '.' || username === '..') {
    throw new Error(`${JSON.stringify(username)} cannot name a file`);
  }
  return resolve(directory, `${username}.password`);
}

/**
 * Writes text to path, readable and writable by its owner only. The file is CREATED 0600, so it is
 * never readable by anyone else, not even for a moment; an existing file is narrowed to 0600 before
 * it is rewritten. A generated password goes here and is never printed: a password does not belong
 * in a log. demo/generated never enters an image except the IdP trust chain (.dockerignore).
 */
export function writePrivate(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true });
  const fd = openSync(path, 'w', 0o600);
  try {
    fchmodSync(fd, 0o600);
    writeSync(fd, text);
  } finally {
    closeSync(fd);
  }
}

/** PORT from the running oidc-demo container, when compose has one. Docker being absent is not an error. */
export function containerPort(cwd = repoRoot): string | undefined {
  try {
    const id = execFileSync('docker', ['compose', 'ps', '-q', 'oidc-demo'], {
      cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    }).trim().split('\n')[0];
    if (!id) return undefined;
    const env = execFileSync('docker', ['inspect', '-f', '{{range .Config.Env}}{{println .}}{{end}}', id], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    });
    return env.split('\n').find((line) => line.startsWith('PORT='))?.slice('PORT='.length);
  } catch {
    return undefined;
  }
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
  const args = parseArgs(argv);
  if (args.help) {
    console.log(usage());
    return;
  }
  const files = filesOf(args.config, args.publicUrl);
  const port = demoPort(process.env.PORT, containerPort());
  const redirects = redirectsFor(files.redirectUri, files.postLogoutRedirectUri, {
    publicUrl: args.publicUrl, publicUrlGiven: args.publicUrlGiven, port,
  });
  files.redirectUri = redirects.redirectUri;
  files.postLogoutRedirectUri = redirects.postLogoutRedirectUri;
  const idp = args.idp || new URL(files.metadataUrl).origin;
  const { origin, base } = realmOf(idp);

  const onDisk = existsSync(files.secretFile) ? readFileSync(files.secretFile, 'utf8').trim() : '';
  if (args.dryRun) {
    if (files.tlsCa) console.log(`# would save ${origin}'s listener CA trust chain to ${files.tlsCa}`);
    if (!onDisk) console.log(`# would write a new client secret (mode 0600) to the file clientSecret names in ${args.config}`);
    else console.log(`# would keep the client secret in the file clientSecret names in ${args.config}`);
    // The plan holds no client secret, so nothing printed here is derived from one.
    console.log('# the create call also sends the client secret as oauthClientSecret (not shown)');
    for (const call of planFor(files, base, args.testUser)) {
      console.log(`${call.method} ${call.path}  # ${call.when}: ${call.why}\n${JSON.stringify(call.body ?? {}, null, 2)}`);
    }
    if (args.pep) {
      for (const line of pepPlan(files, base, args.pepName, args.pep)) console.log(line);
    }
    return;
  }

  let ca: string | undefined;
  if (files.tlsCa) {
    const chain = await saveTrustChain(origin, files.tlsCa);
    ca = chain.pem;
    console.log(`Saved ${origin}'s listener CA trust chain (${chain.count} certificate(s)) to ${files.tlsCa}`);
    console.log(`  ${trustNote(chain)}`);
    console.log(`  trust anchor ${chain.anchor.subject.replace(/\n/g, ', ')}`);
    console.log(`  sha256 ${chain.anchor.fingerprint256}`);
    console.log('  Compare the anchor with the Root CA on iya-sts\'s Server configuration, PKI page.');
    console.log('  The demo image build copies that trust chain in. Rebuild it after running this against another iya-sts.');
  }

  const adminSecret = process.env.ADMIN_API_CLIENT_SECRET || process.env.STS_ADMIN_API_CLIENT_SECRET || '';
  if (!adminSecret) throw new Error('neither ADMIN_API_CLIENT_SECRET nor STS_ADMIN_API_CLIENT_SECRET is set, so no /admin-api token can be minted.');
  const token = await mintAdminToken(base, ca, adminSecret);
  let securityToken = '';
  const adminSend: AdminSend = (method, path, bearer, body, extra) => json(`${base}/admin-api${path}`, ca, {
    method,
    headers: {
      accept: 'application/json',
      authorization: `Bearer ${bearer}`,
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      ...extra,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  // A marked operation (roles/add-member, users/set-password) gets a fresh Iya-Transaction-ID,
  // created with the token that makes the call.
  const transactions = new AdminTransactions(adminSend);
  const api = async (path: string, body: unknown, method = 'POST', security = false) => {
    if (security && !securityToken) securityToken = await mintAdminToken(base, ca, adminSecret, 'admin:read admin:security');
    return adminCall(transactions, adminSend, method, path, security ? securityToken : token, body);
  };

  const minted = !onDisk;
  const secret = onDisk || randomBytes(32).toString('base64url');
  const plan = planFor(files, base, args.testUser);
  const create = plan.find((call) => call.when === 'create')?.body as { fields: Record<string, unknown> };
  // The secret joins a copy of the create body as it is sent; the plan never holds it.
  const created = await api('/applications/create', { ...create, fields: { ...create.fields, oauthClientSecret: secret } });
  let fresh = false;
  if (created.body.ok) {
    fresh = true;
    if (minted) writePrivate(files.secretFile, `${secret}\n`);
    console.log(`Registered ${files.clientId}. Its client secret is in the file clientSecret names in ${args.config} (mode 0600).`);
  } else if (errorsOf(created.body).some((e) => /already in this registry/i.test(e))) {
    if (minted) {
      throw new Error(`${files.clientId} already exists, and the file clientSecret names in ${args.config} is missing. This script does not rotate the client secret. Restore that file, or set a new secret on the application, then re-run.`);
    }
    console.log(`${files.clientId} is already registered; adding the demo's values. The client secret is unchanged.`);
    for (const call of plan.filter((one) => one.when === 'exists')) {
      const added = await api(call.path.slice(`${base}/admin-api`.length), call.body);
      const errors = errorsOf(added.body).join(' ');
      if (!added.body.ok && !/already/i.test(errors)) throw new Error(`${call.why}: refused: ${JSON.stringify(added.body).slice(0, 400)}`);
    }
  } else {
    throw new Error(`iya-sts refused to create ${files.clientId}: ${JSON.stringify(created.body).slice(0, 500)}`);
  }

  for (const call of plan.filter((one) => one.when === 'always' && (one.path.endsWith('/config/set') || one.path.endsWith('/roles/add-member')))) {
    const answered = await api(call.path.slice(`${base}/admin-api`.length), call.body);
    const errors = errorsOf(answered.body).join(' ');
    if (!answered.body.ok && !/already/i.test(errors)) throw new Error(`${call.why}: refused: ${JSON.stringify(answered.body).slice(0, 400)}`);
    if (!answered.body.ok) console.log(`  ${call.why}: already so`);
  }
  if (fresh) console.log('authn.multipleAccounts is on, and the Shared Signals roles were granted for the scopes in the file.');

  if (args.testUser) {
    const found = await api(`/users?user=${encodeURIComponent(args.testUser)}`, undefined, 'GET');
    const password = process.env.OIDC_DEMO_USER_PASSWORD || '';
    if (found.body.known === true && password) {
      const set = await api('/users/set-password', { user: args.testUser, password, passwordConfirm: password });
      if (!set.body.ok) throw new Error(`setting ${args.testUser}'s password was refused: ${JSON.stringify(set.body).slice(0, 300)}`);
      console.log(`User ${args.testUser} already exists; its password is now OIDC_DEMO_USER_PASSWORD.`);
    } else if (found.body.known === true) {
      console.log(`User ${args.testUser} already exists; its password is unchanged (set OIDC_DEMO_USER_PASSWORD to replace it).`);
    } else {
      const body = password
        ? { username: args.testUser, invent: false, credential: 'password', password, passwordConfirm: password, attributes: userAttributes(args.testUser) }
        : { username: args.testUser, invent: false, credential: 'generate', attributes: userAttributes(args.testUser) };
      const made = await api('/users/create', body);
      if (!made.body.ok) throw new Error(`creating ${args.testUser} was refused: ${JSON.stringify(made.body).slice(0, 300)}`);
      console.log(`Created user ${args.testUser}.`);
      if (made.body.password) {
        // rcbj: a generated password is never printed. It goes to a file only its owner can read,
        // and only the path, which does not depend on the password, is printed.
        const saved = generatedFile(resolve(dirname(resolve(args.config)), 'generated'), args.testUser);
        writePrivate(saved, `${String(made.body.password)}\n`);
        console.log(`Generated a password for ${args.testUser}; it is in ${saved} (readable by you only).`);
      }
    }
    for (const call of plan.filter((one) => one.path.endsWith('/groups/add-member'))) {
      const added = await api('/groups/add-member', call.body);
      if (!added.body.ok) throw new Error(`adding ${args.testUser} to a group was refused: ${JSON.stringify(added.body).slice(0, 300)}`);
      const group = (call.body as { group?: string }).group;
      console.log(`${args.testUser} ${added.body.changed === false ? 'was already' : 'is now'} in ${group}.`);
    }
    await setTestAttribute(api, args.testUser);
  }
  if (args.pep) await setupPep(api, files, args.config, args.pepName, args.pep);
  console.log(`client_id: ${files.clientId}`);
  console.log(`metadata:  ${files.metadataUrl}`);
  console.log(`redirect:  ${files.redirectUri}`);
  console.log(`auth:      ${files.tokenEndpointAuthMethod}`);
  if (args.pep) console.log(`pep:       ${args.pepName}, ${args.pep} (GET /orders/42 needs a sign-in with an acr; POST is denied)`);
  console.log('Done. Start the demo with: docker compose up --build');
}

type Api = (path: string, body: unknown, method?: string, security?: boolean) => Promise<{ status: number; body: Record<string, unknown> }>;

function accepted(answer: { status: number; body: Record<string, unknown> }, what: string, allow = ''): boolean {
  if (answer.status === 200 && answer.body.ok !== false) return true;
  const words = `${errorsOf(answer.body).join(' ')} ${String(answer.body.why ?? '')}`.toLowerCase();
  if (allow && words.includes(allow)) return false;
  throw new Error(`${what}: refused (${answer.status}): ${JSON.stringify(answer.body).slice(0, 400)}`);
}

/** Define attr1 with an admin:security token and set the test user's value. A Security Administrator refusal is not fatal. */
async function setTestAttribute(api: Api, user: string): Promise<boolean> {
  let defined: { status: number; body: Record<string, unknown> };
  try {
    defined = await api('/policies/define-person-attribute', {
      name: TEST_ATTRIBUTE, label: 'Attribute 1', syntax: 'string', multiValued: false,
      description: 'The demo\'s attribute-protected resource is permitted when this is abc123.',
    }, 'POST', true);
  } catch (err) {
    const message = (err as Error).message;
    if (!message.includes('403') || !message.toLowerCase().includes('security administrator')) throw err;
    defined = { status: 403, body: { errors: ['Only a Security Administrator may make this change'] } };
  }
  const words = errorsOf(defined.body).join(' ').toLowerCase();
  const notAllowed = defined.status === 403 && words.includes('security administrator');
  if (!notAllowed && !(defined.status === 200 && defined.body.ok !== false)) {
    if (!words.includes('already') && !words.includes('exists')) {
      throw new Error(`defining the custom attribute ${TEST_ATTRIBUTE}: refused (${defined.status}): ${JSON.stringify(defined.body).slice(0, 400)}`);
    }
  }
  let answered: { status: number; body: Record<string, unknown> };
  try {
    answered = await api('/users/set-attribute', { user, attribute: TEST_ATTRIBUTE, value: TEST_ATTRIBUTE_VALUE });
  } catch (err) {
    answered = { status: 0, body: { errors: [(err as Error).message] } };
  }
  if (answered.status === 200 && answered.body.ok !== false) {
    console.log(`${user} has ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE} (a custom attribute of the realm).`);
    return true;
  }
  if (notAllowed) {
    console.log(`The custom attribute ${TEST_ATTRIBUTE} is not defined, and this credential cannot define it:`);
    console.log('sts-api-client no longer holds SECURITY_ADMIN here (iya-sts seeds it there; an operator took it');
    console.log('out). Put it back on Roles, or sign in to the console as a Security Administrator');
    console.log('(the bootstrap administrator is), open Directory > Policies > Attribute policy > Custom');
    console.log(`attributes, and add ${TEST_ATTRIBUTE} (label "Attribute 1", syntax string, one value). Then run`);
    console.log(`this script again to give ${user} ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}.`);
  } else {
    console.log(`${user} does not have ${TEST_ATTRIBUTE} yet: ${errorsOf(answered.body).join(' ').slice(0, 300)}`);
  }
  return false;
}

/**
 * A P-256 key made here with openssl, created 0600: the umask is 077 while openssl writes it (the
 * child inherits it), so the key is never readable by anyone else, not even for a moment, as in the
 * Rust library's script. The umask is restored after. The key is never printed.
 */
export function makePepKey(keyFile: string): void {
  mkdirSync(dirname(keyFile), { recursive: true });
  const previous = process.umask(0o077);
  try {
    execFileSync('openssl', ['genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', keyFile], { stdio: ['ignore', 'ignore', 'pipe'] });
  } catch {
    throw new Error('openssl could not make the PEP\'s key (is openssl installed?)');
  } finally {
    process.umask(previous);
  }
}

/** The key's certificate request, the only thing about it that is sent. */
function pepCsr(keyFile: string, name: string): string {
  const work = join(tmpdir(), `oidc-pep-csr-${process.pid}`);
  mkdirSync(work, { recursive: true });
  const csr = join(work, 'pep.csr');
  try {
    execFileSync('openssl', ['req', '-new', '-key', keyFile, '-subj', `/CN=${name}`, '-out', csr], { stdio: ['ignore', 'ignore', 'pipe'] });
    return readFileSync(csr, 'utf8');
  } catch {
    throw new Error('openssl could not make the PEP\'s certificate request from its key');
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/** docs/remote-pep.md steps 2 to 6. An account, a key and a foreign policy already there are kept. */
async function setupPep(api: Api, files: DemoFiles, configPath: string, name: string, mode: string): Promise<void> {
  const app = files.clientId;
  const found = await api(`/users?user=${encodeURIComponent(name)}`, undefined, 'GET');
  const madeAccount = found.body.known !== true;
  if (madeAccount) {
    accepted(await api('/users/create', {
      username: name, invent: false, credential: 'none', serviceAccount: true,
      owners: ['admin-write'], attributes: { cn: name, displayName: name },
    }), `creating the service account ${name}`);
    console.log(`Created the PEP's service account ${name}.`);
  } else {
    console.log(`The PEP's service account ${name} already exists.`);
  }
  accepted(await api('/groups/add-member', { group: PEP_GROUP, member: name }), `adding ${name} to ${PEP_GROUP}`);
  const keyFile = resolve(dirname(configPath), PEP_KEY);
  const madeKey = !existsSync(keyFile);
  if (madeKey) {
    makePepKey(keyFile);
    console.log(`Generated the PEP's P-256 key in ${keyFile} (readable by you only).`);
  }
  if (madeKey || madeAccount) {
    accepted(await api('/xacml/issue-pep-credential', { name, csr: pepCsr(keyFile, name), application: app }), 'certifying the PEP\'s key');
    console.log(`Certified the PEP's key and bound ${name} to ${app}.`);
  } else {
    accepted(await api('/xacml/set-pep-application', { name, application: app }), `binding ${name} to ${app}`);
    console.log(`Kept the PEP's key; ${name} is bound to ${app}.`);
  }
  accepted(await api('/xacml/authzen/set-attribute', { object: 'subject', property: 'acr', attributeId: ACR_ATTRIBUTE }), 'the catalogue row subject.acr');
  let page = ((await api(`/applications?application=${encodeURIComponent(app)}`, undefined, 'GET')).body.page ?? {}) as Record<string, unknown>;
  let fga = (page.fga ?? {}) as Record<string, unknown>;
  const policyOf = (value: Record<string, unknown>) => (value.policy ?? {}) as Record<string, unknown>;
  let currentId = String(policyOf(fga).policyId ?? '');
  if (fga.enforced === true && !OWN_POLICY_IDS.includes(currentId as typeof OWN_POLICY_IDS[number])) {
    console.log(`${app} already enforces a policy of its own (${currentId || 'unnamed'}); it is left as it is.`);
  } else if (fga.enforced === true) {
    const policy = String(policyOf(fga).name ?? '');
    accepted(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${policy}`);
    console.log(`${app} enforces this script's policy ${policy}; it now holds the current version.`);
  } else {
    accepted(await api('/applications/fga-create-policy', { application: app }), `${app}'s own policy`, 'already');
    page = ((await api(`/applications?application=${encodeURIComponent(app)}`, undefined, 'GET')).body.page ?? {}) as Record<string, unknown>;
    fga = (page.fga ?? {}) as Record<string, unknown>;
    const policy = String(policyOf(fga).name ?? fga.reference ?? '');
    if (!policy) throw new Error(`${app}'s page names no policy of its own: ${JSON.stringify(fga).slice(0, 300)}`);
    accepted(await api('/xacml/import-alfa', { name: policy, alfa: ordersPolicy() }), `writing ${policy}`);
    accepted(await api('/applications/fga-enable', { application: app }), `enforcing ${app}'s own policy`);
    console.log(`${app} now enforces its own policy ${policy}: read on an order needs an acr; read on ${ATTRIBUTE_PROTECTED} needs ${TEST_ATTRIBUTE}=${TEST_ATTRIBUTE_VALUE}; anything else is denied.`);
  }
  const attributes = (page.attributes ?? {}) as Record<string, unknown>;
  let allowed = attributes.ssfAllowedEvents ?? [];
  if (typeof allowed === 'string') allowed = [allowed];
  if (Array.isArray(allowed) && allowed.length && !allowed.map(String).includes(PEP_EVENT)) {
    accepted(await api('/applications/add', { application: app, attribute: 'ssfAllowedEvents', value: PEP_EVENT }), 'letting pep-policies-changed through ssfAllowedEvents', 'already');
    console.log(`Added ${PEP_EVENT} to ${app}'s ssfAllowedEvents.`);
  }
  writePepSection(configPath, name, mode);
  console.log(`Wrote a ${mode} pep section into ${configPath}.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((err: Error) => {
    console.error(err.message);
    process.exit(1);
  });
}
