// The embedded PEP's wiring: subject ids, the configuration, the three keys, the installed
// iya-pep, decideSession, and a pep section refused when iya-pep is not installed. The keys are
// compared against the created PEP's own thumbprint; a refused PEP is never started.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { Decision } from 'iya-pep';
import { finishConfig, MemoryTokenStore, POLICIES_CHANGED_EVENT, RelyingParty, resolveConfig, subjectId, subjectProperties, wantsEvents } from '../src/index.ts';
import { buildEmbeddedPep, IYA_PEP_PACKAGE, madeDecision, PEP_NOT_INSTALLED } from '../src/pep.ts';
import { DpopSigner } from '../src/dpop.ts';
import type { ProviderMetadata } from '../src/discovery.ts';
import type { OidcLogin } from '../src/relying-party.ts';

const metadata = {
  issuer: 'https://idp.test',
  authorization_endpoint: 'https://idp.test/authorize',
  token_endpoint: 'https://idp.test/token',
  userinfo_endpoint: 'https://idp.test/userinfo',
  jwks_uri: 'https://idp.test/jwks',
  response_types_supported: ['code'],
  subject_types_supported: ['public'],
  id_token_signing_alg_values_supported: ['RS256'],
  token_endpoint_auth_methods_supported: ['client_secret_basic', 'private_key_jwt'],
  code_challenge_methods_supported: ['S256'],
  dpop_signing_alg_values_supported: ['ES256'],
} as ProviderMetadata;

function pem(): string {
  return generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
}

function configured(over: Record<string, unknown> = {}) {
  return finishConfig({
    clientId: 'app',
    clientSecret: 'secret',
    tokenEndpointAuthMethod: 'client_secret_basic',
    redirectUri: 'http://127.0.0.1/callback',
    metadata,
    issuer: metadata.issuer,
    dpop: 'never',
    signals: false,
    ...over,
  });
}

const login = {
  subject: 'sub-1', issuer: metadata.issuer, claims: { sub: 'sub-1' },
  accessToken: 'a', idToken: 'i', tokenType: 'Bearer',
} as OidcLogin;

describe('the embedded PEP', () => {
  it('reads the subject id from username, then preferred_username, then sub', () => {
    assert.equal(subjectId({ subject: 'sub', preferredUsername: 'pref', claims: { username: 'ada' } }), 'ada');
    assert.equal(subjectId({ subject: 'sub', preferredUsername: 'pref', claims: { username: '' } }), 'pref');
    assert.equal(subjectId({ subject: 'sub' }), 'sub');
    assert.equal(POLICIES_CHANGED_EVENT, 'urn:iya:sts:secevent:event-type:pep-policies-changed');
    const properties = subjectProperties({ subject: 'sub', claims: { acr: '1', email: 'a@b' } }, { email: 'c@d', name: 'Ada' });
    assert.equal(properties.acr, '1');
    assert.equal(properties.email, 'c@d');
    assert.equal(properties.name, 'Ada');
    assert.equal(wantsEvents(undefined, undefined), true);
    assert.equal(wantsEvents('local', 0), true);
    assert.equal(wantsEvents('central', 0), false);
    assert.equal(wantsEvents('central', 1000), true);
    assert.equal(Decision.permit([], []).httpStatus(), 200);
    assert.equal(Decision.unavailable('no').httpStatus(), 403);
    assert.equal(Decision.deny('no').kind, 'Deny');
  });

  it('keeps a pep section as written and refuses a non-boolean addSubjects', () => {
    const dir = mkdtempSync(join(tmpdir(), 'oidc-pep-config-'));
    writeFileSync(join(dir, 'metadata.json'), JSON.stringify(metadata));
    const resolved = resolveConfig({
      client_id: 'app',
      clientSecret: 'secret',
      redirectUri: 'http://127.0.0.1/callback',
      metadataFile: 'metadata.json',
      signals: true,
      ssf: { transmitter: 'https://tx.test', addSubjects: false },
      pep: { name: 'pep-1', mode: 'central', assertionKey: 'demo/generated/pep-key.pem', keep: true },
    }, dir);
    assert.equal(resolved.pep?.assertionKey, 'demo/generated/pep-key.pem');
    assert.equal(resolved.pep?.keep, true);
    assert.equal(resolved.pep?.mode, 'central');
    assert.equal(resolved.ssf?.addSubjects, false);
    assert.throws(() => resolveConfig({
      client_id: 'app', clientSecret: 'secret', redirectUri: 'http://127.0.0.1/callback',
      metadataFile: 'metadata.json', ssf: { transmitter: 'https://tx.test', addSubjects: 'yes' },
    }, dir), /ssf.addSubjects must be true or false/);
    assert.throws(() => finishConfig({
      clientId: 'app', clientSecret: 'secret', redirectUri: 'http://127.0.0.1/callback', pep: [],
    }), /pep must be an object/);
  });

  it('builds no PEP without a section, and decide is then Unavailable, a 403', async () => {
    const rp = await RelyingParty.create(configured());
    assert.equal(rp.pep, null);
    const decision = await rp.decide(login, { action: 'read', resourceType: 'order', resourceId: '42' });
    assert.ok(decision instanceof Decision, 'the package\'s Decision');
    assert.equal(decision.kind, 'Unavailable');
    assert.equal(decision.isPermit(), false);
    assert.equal(decision.httpStatus(), 403);
    assert.equal(decision.why, 'no pep section is configured');
  });

  it('refuses a PEP key the relying party already uses, and runs the installed PEP when the keys differ', { timeout: 30_000 }, async () => {
    const shared = pem();
    const other = pem();
    const third = pem();
    const dpop = await DpopSigner.create(shared);
    const keys = mkdtempSync(join(tmpdir(), 'oidc-pep-keys-'));
    const sharedPath = join(keys, 'shared.pem');
    const otherPath = join(keys, 'other.pem');
    writeFileSync(sharedPath, shared);
    writeFileSync(otherPath, other);
    await assert.rejects(
      () => buildEmbeddedPep(configured({
        tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: shared,
        pep: { name: 'pep', assertionKey: sharedPath },
      }), metadata, undefined),
      /pep\.assertionKey is the private_key_jwt key; the PEP needs a key of its own/,
    );
    await assert.rejects(
      () => buildEmbeddedPep(configured({ pep: { name: 'pep', assertionKey: sharedPath } }), metadata, dpop),
      /pep\.assertionKey is the DPoP key; the PEP needs a key of its own/,
    );
    await assert.rejects(
      () => buildEmbeddedPep(configured({
        tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: shared,
        pep: { name: 'pep', assertionKey: otherPath },
      }), metadata, dpop),
      /the private_key_jwt key is the DPoP key; the three keys must be distinct/,
    );
    const dir = mkdtempSync(join(tmpdir(), 'oidc-pep-key-'));
    const path = join(dir, 'pep.pem');
    writeFileSync(path, third);
    const distinct = await DpopSigner.create(shared);
    const pep = await buildEmbeddedPep(configured({
      tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: other,
      pep: { name: 'pep', assertionKey: path, timeoutMs: 200 },
    }), metadata, distinct);
    try {
      assert.ok(pep, 'iya-pep loaded');
      assert.equal(pep.config().mode, 'local');
      assert.equal(pep.config().application, 'app');
      assert.equal(pep.config().permitCacheMs, 0);
      pep.setEventStream('requested');
      const ignored = pep.onPolicyEvent({ pep: 'someone-else' });
      assert.equal(ignored, false);
      const status = pep.status() as { name?: string; mode?: string; holdsPolicy?: boolean; eventStream?: string; decisions?: number };
      assert.equal(status.name, 'pep');
      assert.equal(status.mode, 'local');
      assert.equal(status.holdsPolicy, false);
      assert.equal(status.eventStream, 'requested');
      assert.equal(status.decisions, 0);
      const decision = await pep.decide(login, { action: 'read', resourceType: 'order', resourceId: '42' });
      assert.ok(decision instanceof Decision, 'the package\'s Decision, not a copy');
      assert.equal(decision.kind, 'Unavailable');
      assert.equal(decision.isPermit(), false);
      assert.equal(decision.httpStatus(), 403);
      assert.match(decision.why, /no policy/);
      assert.deepEqual(decision.obligations, []);
      const after = pep.status() as { decisions?: number; unavailable?: number; holdsPolicy?: boolean };
      assert.equal(after.decisions, 1);
      assert.equal(after.unavailable, 1);
      assert.equal(after.holdsPolicy, false);
      // An exception while deciding is a fault: Unavailable, never a Deny.
      const throwing = {
        get email(): string {
          throw new Error('userinfo could not be read');
        },
      };
      const faulted = await pep.decide(login, { action: 'read', resourceType: 'order', resourceId: '42' }, throwing);
      assert.equal(faulted.kind, 'Unavailable');
      assert.equal(faulted.isPermit(), false);
      assert.equal(faulted.httpStatus(), 403);
      assert.match(faulted.why, /userinfo could not be read/);
    } finally {
      await pep?.stop();
    }
  });
  it('compares an RSA private_key_jwt key and a key given as a file with the created PEP\'s thumbprint', async () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const dir = mkdtempSync(join(tmpdir(), 'oidc-pep-rsa-'));
    const path = join(dir, 'pep.pem');
    writeFileSync(path, rsa);
    await assert.rejects(
      () => buildEmbeddedPep(configured({
        tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: rsa,
        pep: { name: 'pep', assertionKey: path },
      }), metadata, undefined),
      /pep\.assertionKey is the private_key_jwt key/,
    );
    const ec = pem();
    const ecPath = join(dir, 'dpop.pem');
    writeFileSync(ecPath, ec);
    const dpop = await DpopSigner.create(ec);
    await assert.rejects(
      () => buildEmbeddedPep(configured({ pep: { name: 'pep', assertionKey: ecPath } }), metadata, dpop),
      /pep\.assertionKey is the DPoP key/,
    );
  });

  it('decideSession denies an ended or revoked session without asking the PEP, and decides a live one', { timeout: 30_000 }, async () => {
    const dir = mkdtempSync(join(tmpdir(), 'oidc-pep-session-'));
    const path = join(dir, 'pep.pem');
    writeFileSync(path, pem());
    const store = new MemoryTokenStore();
    const rp = await RelyingParty.create(configured({ pep: { name: 'pep', assertionKey: path, timeoutMs: 200 } }), { tokenStore: store });
    try {
      assert.ok(rp.pep);
      const decisions = () => (rp.pep!.status() as { decisions: number }).decisions;
      const access = { action: 'read', resourceType: 'order', resourceId: '42' };
      const cached = {
        subject: 'sub-1', issuer: metadata.issuer, idToken: 'i', claims: { sub: 'sub-1' },
        accessToken: 'a', tokenType: 'Bearer', expiresAt: Date.now() + 3_600_000,
      };

      const unknown = await rp.decideSession('no-such-session', access);
      assert.ok(unknown instanceof Decision);
      assert.equal(unknown.kind, 'Deny');
      assert.equal(unknown.why, 'no signed-in session');
      assert.equal(unknown.httpStatus(), 403);
      assert.equal(decisions(), 0, 'the PEP was not asked');

      // Signed out, or ended by a CAEP session-revoked: the receiver calls removeSession.
      await rp.storeSession('revoked', cached);
      await rp.removeSession('revoked');
      assert.equal((await rp.decideSession('revoked', access)).kind, 'Deny');
      assert.equal(decisions(), 0, 'the PEP was not asked');

      // Expired with no refresh token: accessToken() ends the session, and it is then denied.
      await rp.storeSession('expired', { ...cached, expiresAt: Date.now() - 1000 });
      await assert.rejects(() => rp.accessToken('expired'));
      assert.equal((await rp.decideSession('expired', access)).kind, 'Deny');
      assert.equal(decisions(), 0, 'the PEP was not asked');

      await rp.storeSession('live', cached);
      const live = await rp.decideSession('live', access);
      assert.equal(decisions(), 1, 'a live session is decided by the PEP');
      assert.equal(live.kind, 'Unavailable');
      assert.match(live.why, /no policy/);
    } finally {
      await rp.pep?.stop();
    }
  });

  it('without iya-pep installed the library loads and works, and a pep section is refused saying how to enable it', { timeout: 30_000 }, () => {
    assert.match(PEP_NOT_INSTALLED, /iya-pep package is not installed/);
    assert.ok(PEP_NOT_INSTALLED.endsWith(`npm install ${IYA_PEP_PACKAGE}`));
    assert.match(IYA_PEP_PACKAGE, /^github:rcbj\/iya-pep-nodejs#[0-9a-f]{40}$/, 'pinned to a commit, never a branch');
    const dir = mkdtempSync(join(tmpdir(), 'oidc-no-pep-'));
    const hook = join(dir, 'hide-iya-pep.mjs');
    writeFileSync(hook, [
      'export async function resolve(specifier, context, next) {',
      "  if (specifier === 'iya-pep' || specifier.startsWith('iya-pep/')) {",
      "    const error = new Error(`Cannot find package '${specifier}'`);",
      "    error.code = 'ERR_MODULE_NOT_FOUND';",
      '    throw error;',
      '  }',
      '  return next(specifier, context);',
      '}',
    ].join('\n'));
    const register = join(dir, 'register.mjs');
    writeFileSync(register, `import { register } from 'node:module';\nregister(${JSON.stringify(new URL(`file://${hook}`).href)});\n`);
    const keyPath = join(dir, 'pep.pem');
    writeFileSync(keyPath, pem());
    const program = `
      const { finishConfig, RelyingParty } = await import(${JSON.stringify(new URL('../src/index.ts', import.meta.url).href)});
      const base = ${JSON.stringify({
        clientId: 'app', clientSecret: 'secret', tokenEndpointAuthMethod: 'client_secret_basic',
        redirectUri: 'http://127.0.0.1/callback', metadata, issuer: metadata.issuer, dpop: 'never', signals: false,
      })};
      const out = {};
      const rp = await RelyingParty.create(finishConfig(base));
      out.pep = rp.pep;
      const decision = await rp.decide({ subject: 's', issuer: base.issuer, claims: {} }, { action: 'read', resourceType: 'order', resourceId: '1' });
      out.decision = [decision.kind, decision.httpStatus(), decision.isPermit(), decision.why];
      out.session = (await rp.decideSession('none', { action: 'read', resourceType: 'order', resourceId: '1' })).kind;
      try {
        await RelyingParty.create(finishConfig({ ...base, pep: { name: 'pep', assertionKey: ${JSON.stringify(keyPath)} } }));
        out.refused = 'created';
      } catch (err) {
        out.refused = [err.code, err.message];
      }
      try {
        await import('iya-pep');
        out.hidden = false;
      } catch {
        out.hidden = true;
      }
      process.stdout.write(JSON.stringify(out));
    `;
    const run = spawnSync(process.execPath, ['--import', register, '--input-type=module', '-e', program], { encoding: 'utf8', timeout: 25_000 });
    assert.equal(run.status, 0, run.stderr);
    const out = JSON.parse(run.stdout) as { pep: unknown; decision: unknown[]; session: string; refused: unknown; hidden: boolean };
    assert.equal(out.hidden, true, 'the hook hides iya-pep');
    assert.equal(out.pep, null);
    assert.deepEqual(out.decision, ['Unavailable', 403, false, 'no pep section is configured']);
    assert.equal(out.session, 'Deny');
    assert.deepEqual(out.refused, ['config', PEP_NOT_INSTALLED]);
  });

  it('a made decision has the package\'s shape', async () => {
    const made = await madeDecision('Deny', 'why');
    assert.ok(made instanceof Decision);
    assert.deepEqual([made.kind, made.why, made.obligations, made.advice, made.isPermit(), made.httpStatus()], ['Deny', 'why', [], [], false, 403]);
  });
});
