// authorization_grant_profiles_supported on configuration, RFC 7591 registration metadata, and a
// Client ID Metadata Document. The member is omitted unless the application sets the list.

import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  ID_JAG_GRANT_PROFILE, OidcError, RelyingParty, clientIdMetadataDocument, dynamicRegistrationMetadata,
  finishConfig, resolveConfig,
} from '../src/index.ts';
import { clientPem, config, startProvider, type Stub } from './stub-provider.ts';

const PROFILE = 'urn:ietf:params:oauth:grant-profile:id-jag';
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const GRANTS = ['authorization_code', TOKEN_EXCHANGE, JWT_BEARER];
const DOCUMENT_URL = 'https://app.example/client.json';
const DOC = { client_id: DOCUMENT_URL, token_endpoint_auth_method: 'private_key_jwt' };

const fileConfig = {
  client_id: 'app',
  clientSecret: 'secret',
  redirectUri: 'https://app.example/callback',
  metadataUrl: 'https://idp.example/.well-known/openid-configuration',
};

const rejectsConfig = (pattern: RegExp) => (err: unknown) =>
  err instanceof OidcError && err.code === 'config' && pattern.test(err.message);

describe('authorization grant profiles', () => {
  it('names the ID-JAG profile the application can advertise', () => {
    assert.equal(ID_JAG_GRANT_PROFILE, PROFILE);
  });

  it('omits the list when the configuration does not set it', () => {
    const resolved = resolveConfig(fileConfig, '/tmp');
    assert.equal(Object.hasOwn(resolved, 'authorizationGrantProfilesSupported'), false);
    const built = finishConfig({
      clientId: 'app',
      clientSecret: 'secret',
      tokenEndpointAuthMethod: 'client_secret_basic',
      redirectUri: 'https://app.example/callback',
      scopes: 'openid',
      metadataUrl: 'https://idp.example/.well-known/openid-configuration',
      allowInsecure: true,
    });
    assert.equal(Object.hasOwn(built, 'authorizationGrantProfilesSupported'), false);
  });

  it('stores a trimmed copy from either name, and drops the registration name', () => {
    const input = [' urn:example:a ', 'urn:example:a', 'urn:example:b'];
    const resolved = resolveConfig({ ...fileConfig, authorizationGrantProfilesSupported: input }, '/tmp');
    input.push('urn:example:c');
    assert.deepEqual(resolved.authorizationGrantProfilesSupported, ['urn:example:a', 'urn:example:b']);
    assert.equal(Object.hasOwn(resolved, 'authorization_grant_profiles_supported'), false);
    const fromWire = resolveConfig({
      ...fileConfig,
      authorization_grant_profiles_supported: ['urn:example:wire'],
    }, '/tmp');
    assert.deepEqual(fromWire.authorizationGrantProfilesSupported, ['urn:example:wire']);
  });

  it('refuses an empty list, a blank entry, a non-array, and two names that disagree', () => {
    assert.throws(() => resolveConfig({ ...fileConfig, authorizationGrantProfilesSupported: [] }, '/tmp'),
      rejectsConfig(/non-empty list/));
    assert.throws(() => resolveConfig({ ...fileConfig, authorizationGrantProfilesSupported: ['  '] }, '/tmp'),
      rejectsConfig(/non-empty list/));
    assert.throws(() => resolveConfig({ ...fileConfig, authorizationGrantProfilesSupported: 'urn:example:a' }, '/tmp'),
      rejectsConfig(/non-empty list/));
    assert.throws(() => resolveConfig({
      ...fileConfig,
      authorizationGrantProfilesSupported: ['urn:example:a'],
      authorization_grant_profiles_supported: ['urn:example:b'],
    }, '/tmp'), rejectsConfig(/disagree/));
  });

  it('treats an explicit undefined as unset', () => {
    const resolved = resolveConfig({
      ...fileConfig,
      authorizationGrantProfilesSupported: undefined,
      authorization_grant_profiles_supported: undefined,
    }, '/tmp');
    assert.equal(Object.hasOwn(resolved, 'authorizationGrantProfilesSupported'), false);
  });
});

describe('registration metadata and a Client ID Metadata Document', () => {
  it('omits the member until the application sets it', () => {
    const registered = dynamicRegistrationMetadata({ redirect_uris: ['https://app.example/callback'] });
    assert.equal(Object.hasOwn(registered, 'authorization_grant_profiles_supported'), false);
    const document = clientIdMetadataDocument({ ...DOC, redirect_uris: ['https://app.example/callback'] });
    assert.equal(Object.hasOwn(document, 'authorization_grant_profiles_supported'), false);
  });

  it('advertises the ID-JAG profile only with both grant types', () => {
    const fields = {
      redirect_uris: ['https://app.example/callback'],
      grant_types: GRANTS,
      authorizationGrantProfilesSupported: [PROFILE],
    };
    for (const doc of [dynamicRegistrationMetadata(fields), clientIdMetadataDocument({ ...DOC, ...fields })]) {
      assert.deepEqual(doc.authorization_grant_profiles_supported, [PROFILE]);
      assert.equal(Object.hasOwn(doc, 'authorizationGrantProfilesSupported'), false);
    }
    assert.throws(() => dynamicRegistrationMetadata({
      authorization_grant_profiles_supported: [PROFILE],
    }), rejectsConfig(/token-exchange/));
    assert.throws(() => clientIdMetadataDocument({
      ...DOC,
      authorization_grant_profiles_supported: [PROFILE],
      grant_types: [TOKEN_EXCHANGE],
    }), rejectsConfig(/jwt-bearer/));
  });

  it('takes the list from the option when the fields do not set it, and lets the fields win', () => {
    const fromOption = dynamicRegistrationMetadata({ grant_types: GRANTS }, {
      authorizationGrantProfilesSupported: [PROFILE],
    });
    assert.deepEqual(fromOption.authorization_grant_profiles_supported, [PROFILE]);
    const fromFields = dynamicRegistrationMetadata({
      authorization_grant_profiles_supported: ['urn:example:other'],
    }, { authorizationGrantProfilesSupported: [PROFILE] });
    assert.deepEqual(fromFields.authorization_grant_profiles_supported, ['urn:example:other']);
  });

  it('keeps a secret authentication method on a registration request and refuses it on a document', () => {
    const registered = dynamicRegistrationMetadata({
      token_endpoint_auth_method: 'client_secret_basic',
      client_secret: 'secret',
    });
    assert.equal(registered.token_endpoint_auth_method, 'client_secret_basic');
    assert.equal(registered.client_secret, 'secret');
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_secret: 'secret' }), rejectsConfig(/client secret/));
    for (const method of ['client_secret_basic', 'client_secret_post', 'client_secret_jwt']) {
      assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_method: method }),
        rejectsConfig(new RegExp(`token_endpoint_auth_method ${method}`)));
    }
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_secret_expires_at: 0 }), rejectsConfig(/client secret/));
    const signed = clientIdMetadataDocument(DOC);
    assert.equal(signed.token_endpoint_auth_method, 'private_key_jwt');
    const pub = clientIdMetadataDocument({ ...DOC, token_endpoint_auth_method: 'none' });
    assert.equal(pub.token_endpoint_auth_method, 'none');
  });

  it('accepts a document with either authentication member, or with neither (a public client)', () => {
    const neither = clientIdMetadataDocument({ client_id: DOCUMENT_URL });
    assert.equal(Object.hasOwn(neither, 'token_endpoint_auth_method'), false);
    assert.equal(Object.hasOwn(neither, 'token_endpoint_auth_methods_supported'), false);
    const listOnly = clientIdMetadataDocument({ client_id: DOCUMENT_URL, token_endpoint_auth_methods_supported: ['none'] });
    assert.deepEqual(listOnly.token_endpoint_auth_methods_supported, ['none']);
    assert.equal(Object.hasOwn(listOnly, 'token_endpoint_auth_method'), false);
    assert.equal(clientIdMetadataDocument({ client_id: DOCUMENT_URL, token_endpoint_auth_method: 'none' })
      .token_endpoint_auth_method, 'none');
    assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_method: 7 }), rejectsConfig(/authentication method name/));
  });

  it('refuses a secret method in token_endpoint_auth_methods_supported', () => {
    for (const method of ['client_secret_basic', 'client_secret_post', 'client_secret_jwt']) {
      assert.throws(() => clientIdMetadataDocument({
        ...DOC,
        token_endpoint_auth_methods_supported: ['private_key_jwt', method],
      }), rejectsConfig(new RegExp(`token_endpoint_auth_methods_supported ${method}`)));
    }
    assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_methods_supported: [] }),
      rejectsConfig(/non-empty list/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, token_endpoint_auth_methods_supported: 'private_key_jwt' }),
      rejectsConfig(/non-empty list/));
    const listed = clientIdMetadataDocument({ ...DOC, token_endpoint_auth_methods_supported: ['private_key_jwt', 'none'] });
    assert.deepEqual(listed.token_endpoint_auth_methods_supported, ['private_key_jwt', 'none']);
  });

  it('requires client_id to be the https URL of the document', () => {
    const { client_id: _omitted, ...noClientId } = DOC;
    assert.throws(() => clientIdMetadataDocument(noClientId), rejectsConfig(/client_id is missing/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'app' }), rejectsConfig(/client_id is not a URL/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'http://app.example/client.json' }),
      rejectsConfig(/not an https URL/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'https://app.example/client.json#x' }),
      rejectsConfig(/fragment/));
    assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: 'https://me:pw@app.example/client.json' }),
      rejectsConfig(/username or password/));
    const canonical = /is not written as the URL parser writes it/;
    for (const changed of [
      'https://app.example/a/../client.json', 'https://app.example/a/%2E%2e/client.json',
      'https://app.example/a\\..\\client.json', 'https://app.example/./client.json',
      'https://app.example/a/.\t./client.json', 'https://app.example/a/.\n./client.json',
      'https://app.example/a/.\r./client.json', ' https://app.example/client.json',
      'https://app.example/client.json ', 'HTTPS://app.example/client.json', 'https://App.example/client.json',
      'https://bücher.example/client.json',
    ]) {
      assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: changed }), rejectsConfig(canonical), JSON.stringify(changed));
    }
    for (const bare of ['https://app.example', 'https://app.example/', 'https://app.example:443/']) {
      assert.throws(() => clientIdMetadataDocument({ ...DOC, client_id: bare }), rejectsConfig(/no path other than \//));
    }
    for (const accepted of ['https://app.example:443/c', 'https://app.example:8443/c', 'https://xn--bcher-kva.example/c']) {
      assert.equal(clientIdMetadataDocument({ ...DOC, client_id: accepted }).client_id, accepted);
    }
    const longQuery = `https://app.example/client.json${'?'.repeat(100000)}`;
    assert.equal(clientIdMetadataDocument({ ...DOC, client_id: longQuery }).client_id, longQuery);
    assert.equal(clientIdMetadataDocument({ ...DOC, client_id: 'https://app.example/client.json?a=..' }).client_id,
      'https://app.example/client.json?a=..');
    assert.equal(clientIdMetadataDocument(DOC).client_id, DOCUMENT_URL);
  });
});

describe('RelyingParty client metadata', () => {
  let stub: Stub;
  before(async () => { stub = await startProvider(); });
  after(async () => { await stub.close(); });

  const signedConfig = (extra: Parameters<typeof config>[1] = {}) => config(stub, {
    clientId: DOCUMENT_URL,
    tokenEndpointAuthMethod: 'private_key_jwt',
    clientSecret: undefined,
    privateKeyPem: clientPem,
    ...extra,
  });

  it('omits the profile and the client secret, and keeps the configured authentication method', async () => {
    const rp = await RelyingParty.create(config(stub));
    const registered = rp.registrationMetadata();
    assert.equal(Object.hasOwn(registered, 'authorization_grant_profiles_supported'), false);
    assert.equal(Object.hasOwn(registered, 'client_secret'), false);
    assert.equal(Object.hasOwn(registered, 'client_id'), false);
    assert.deepEqual(registered.redirect_uris, ['http://127.0.0.1/callback']);
    assert.equal(registered.token_endpoint_auth_method, 'client_secret_basic');
  });

  it('refuses a Client ID Metadata Document for a client that authenticates with a secret', async () => {
    for (const method of ['client_secret_basic', 'client_secret_post'] as const) {
      const rp = await RelyingParty.create(config(stub, { clientId: DOCUMENT_URL, tokenEndpointAuthMethod: method }));
      assert.throws(() => rp.clientIdMetadataDocument(), rejectsConfig(new RegExp(`authenticates with ${method}`)));
      assert.throws(() => rp.clientIdMetadataDocument({ token_endpoint_auth_method: 'private_key_jwt' }),
        rejectsConfig(new RegExp(`authenticates with ${method}`)));
    }
  });

  it('advertises a configured ID-JAG profile when the grants are supplied', async () => {
    const rp = await RelyingParty.create(signedConfig({ authorizationGrantProfilesSupported: [PROFILE] }));
    assert.deepEqual(rp.config.authorizationGrantProfilesSupported, [PROFILE]);
    assert.throws(() => rp.registrationMetadata(), rejectsConfig(/token-exchange/));
    const registered = rp.registrationMetadata({ grant_types: GRANTS });
    assert.deepEqual(registered.authorization_grant_profiles_supported, [PROFILE]);
    const document = rp.clientIdMetadataDocument({ grant_types: GRANTS });
    assert.deepEqual(document.authorization_grant_profiles_supported, [PROFILE]);
    assert.equal(document.token_endpoint_auth_method, 'private_key_jwt');
  });

  it('lets fields replace the configured list, including by leaving it unset', async () => {
    const rp = await RelyingParty.create(config(stub, { authorizationGrantProfilesSupported: [PROFILE] }));
    const replaced = rp.registrationMetadata({ authorization_grant_profiles_supported: ['urn:example:other'] });
    assert.deepEqual(replaced.authorization_grant_profiles_supported, ['urn:example:other']);
    const omitted = rp.registrationMetadata({ authorizationGrantProfilesSupported: undefined });
    assert.equal(Object.hasOwn(omitted, 'authorization_grant_profiles_supported'), false);
  });

  it('includes an https client_id and private_key_jwt on the document', async () => {
    const rp = await RelyingParty.create(signedConfig());
    const document = rp.clientIdMetadataDocument();
    assert.equal(document.client_id, DOCUMENT_URL);
    assert.equal(document.token_endpoint_auth_method, 'private_key_jwt');
    assert.deepEqual(document.token_endpoint_auth_methods_supported, ['private_key_jwt']);
    assert.equal(Object.hasOwn(document, 'client_secret'), false);
    const registered = rp.registrationMetadata();
    assert.equal(Object.hasOwn(registered, 'client_id'), false);
    assert.equal(registered.token_endpoint_auth_method, 'private_key_jwt');
  });

  it('refuses a document when clientId is not an https URL, and fields that change client_id or the method', async () => {
    const plain = await RelyingParty.create(signedConfig({ clientId: 'app' }));
    assert.throws(() => plain.clientIdMetadataDocument(), rejectsConfig(/client_id is not a URL/));
    const bare = await RelyingParty.create(signedConfig({ clientId: 'https://app.example/' }));
    assert.throws(() => bare.clientIdMetadataDocument(), rejectsConfig(/no path other than \//));
    const rp = await RelyingParty.create(signedConfig());
    assert.throws(() => rp.clientIdMetadataDocument({ client_id: 'https://other.example/client.json' }),
      rejectsConfig(/configured clientId/));
    assert.throws(() => rp.clientIdMetadataDocument({ token_endpoint_auth_method: 'none' }),
      rejectsConfig(/must be private_key_jwt/));
    for (const listed of [['none'], ['private_key_jwt', 'none'], [], 'private_key_jwt']) {
      assert.throws(() => rp.clientIdMetadataDocument({ token_endpoint_auth_methods_supported: listed }),
        rejectsConfig(/must be \[private_key_jwt\]/));
    }
    assert.throws(() => rp.clientIdMetadataDocument({ client_id: `${DOCUMENT_URL} ` }), rejectsConfig(/configured clientId/));
    const same = rp.clientIdMetadataDocument({
      client_id: DOCUMENT_URL,
      token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
    });
    assert.equal(same.client_id, DOCUMENT_URL);
  });
});
