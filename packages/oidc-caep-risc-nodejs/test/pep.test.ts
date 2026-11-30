// The embedded PEP's wiring: subject ids, the configuration, the three keys, and the installed
// iya-pep. A section whose keys differ imports the package and runs it. Equal thumbprints are
// refused before that import.

import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { finishConfig, POLICIES_CHANGED_EVENT, RelyingParty, resolveConfig, subjectId, subjectProperties, wantsEvents } from '../src/index.ts';
import { buildEmbeddedPep, PepDecision } from '../src/pep.ts';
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
    assert.equal(new PepDecision(true, '', [], []).httpStatus(), 200);
    assert.equal(new PepDecision(false, 'no', [], [], 'Unavailable').httpStatus(), 403);
    assert.equal(new PepDecision(false, 'no', [], [], 'Deny').kind(), 'Deny');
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
    assert.equal(decision.kind(), 'Unavailable');
    assert.equal(decision.isPermit(), false);
    assert.equal(decision.httpStatus(), 403);
    assert.equal(decision.why(), 'no pep section is configured');
  });

  it('refuses shared thumbprints before importing iya-pep, and runs the installed PEP when the keys differ', { timeout: 30_000 }, async () => {
    const shared = pem();
    const other = pem();
    const third = pem();
    const dpop = await DpopSigner.create(shared);
    await assert.rejects(
      () => buildEmbeddedPep(configured({
        tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: shared,
        pep: { name: 'pep', assertionKey: shared },
      }), metadata, undefined),
      /pep\.assertionKey is the private_key_jwt key; the PEP needs a key of its own/,
    );
    await assert.rejects(
      () => buildEmbeddedPep(configured({ pep: { name: 'pep', assertionKey: shared } }), metadata, dpop),
      /pep\.assertionKey is the DPoP key; the PEP needs a key of its own/,
    );
    await assert.rejects(
      () => buildEmbeddedPep(configured({
        tokenEndpointAuthMethod: 'private_key_jwt', privateKeyPem: shared,
        pep: { name: 'pep', assertionKey: other },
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
      assert.equal(decision.kind(), 'Unavailable');
      assert.equal(decision.isPermit(), false);
      assert.equal(decision.httpStatus(), 403);
      assert.match(decision.why(), /no policy/);
      assert.deepEqual(decision.obligations(), []);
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
      assert.equal(faulted.kind(), 'Unavailable');
      assert.equal(faulted.isPermit(), false);
      assert.equal(faulted.httpStatus(), 403);
      assert.match(faulted.why(), /userinfo could not be read/);
    } finally {
      await pep?.stop();
    }
  });
});
