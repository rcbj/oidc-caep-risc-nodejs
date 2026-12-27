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
    const document = clientIdMetadataDocument({
      client_id: 'https://app.example/client.json',
      redirect_uris: ['https://app.example/callback'],
    });
    assert.equal(Object.hasOwn(document, 'authorization_grant_profiles_supported'), false);
  });

  it('advertises the ID-JAG profile only with both grant types', () => {
    const fields = {
      redirect_uris: ['https://app.example/callback'],
      grant_types: GRANTS,
      authorizationGrantProfilesSupported: [PROFILE],
    };
    for (const doc of [dynamicRegistrationMetadata(fields), clientIdMetadataDocument(fields)]) {
      assert.deepEqual(doc.authorization_grant_profiles_supported, [PROFILE]);
      assert.equal(Object.hasOwn(doc, 'authorizationGrantProfilesSupported'), false);
    }
    assert.throws(() => dynamicRegistrationMetadata({
      authorization_grant_profiles_supported: [PROFILE],
    }), rejectsConfig(/token-exchange/));
    assert.throws(() => clientIdMetadataDocument({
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
    assert.throws(() => clientIdMetadataDocument({ client_secret: 'secret' }), rejectsConfig(/client secret/));
    assert.throws(() => clientIdMetadataDocument({ token_endpoint_auth_method: 'client_secret_basic' }),
      rejectsConfig(/client_secret_basic/));
    assert.throws(() => clientIdMetadataDocument({ client_secret_expires_at: 0 }), rejectsConfig(/client secret/));
    const signed = clientIdMetadataDocument({ token_endpoint_auth_method: 'private_key_jwt' });
    assert.equal(signed.token_endpoint_auth_method, 'private_key_jwt');
    const pub = clientIdMetadataDocument({ token_endpoint_auth_method: 'none' });
    assert.equal(pub.token_endpoint_auth_method, 'none');
  });
});

describe('RelyingParty client metadata', () => {
  let stub: Stub;
  before(async () => { stub = await startProvider(); });
  after(async () => { await stub.close(); });

  it('omits the profile and the client secret, and keeps the configured authentication method', async () => {
    const rp = await RelyingParty.create(config(stub));
    const registered = rp.registrationMetadata();
    assert.equal(Object.hasOwn(registered, 'authorization_grant_profiles_supported'), false);
    assert.equal(Object.hasOwn(registered, 'client_secret'), false);
    assert.equal(Object.hasOwn(registered, 'client_id'), false);
    assert.deepEqual(registered.redirect_uris, ['http://127.0.0.1/callback']);
    assert.equal(registered.token_endpoint_auth_method, 'client_secret_basic');
    const document = rp.clientIdMetadataDocument();
    assert.equal(Object.hasOwn(document, 'authorization_grant_profiles_supported'), false);
    assert.equal(Object.hasOwn(document, 'token_endpoint_auth_method'), false);
    assert.equal(Object.hasOwn(document, 'client_secret'), false);
  });

  it('advertises a configured ID-JAG profile when the grants are supplied', async () => {
    const rp = await RelyingParty.create(config(stub, { authorizationGrantProfilesSupported: [PROFILE] }));
    assert.deepEqual(rp.config.authorizationGrantProfilesSupported, [PROFILE]);
    assert.throws(() => rp.registrationMetadata(), rejectsConfig(/token-exchange/));
    const registered = rp.registrationMetadata({ grant_types: GRANTS });
    assert.deepEqual(registered.authorization_grant_profiles_supported, [PROFILE]);
    const document = rp.clientIdMetadataDocument({ grant_types: GRANTS });
    assert.deepEqual(document.authorization_grant_profiles_supported, [PROFILE]);
    assert.equal(Object.hasOwn(document, 'token_endpoint_auth_method'), false);
  });

  it('lets fields replace the configured list, including by leaving it unset', async () => {
    const rp = await RelyingParty.create(config(stub, { authorizationGrantProfilesSupported: [PROFILE] }));
    const replaced = rp.registrationMetadata({ authorization_grant_profiles_supported: ['urn:example:other'] });
    assert.deepEqual(replaced.authorization_grant_profiles_supported, ['urn:example:other']);
    const omitted = rp.registrationMetadata({ authorizationGrantProfilesSupported: undefined });
    assert.equal(Object.hasOwn(omitted, 'authorization_grant_profiles_supported'), false);
  });

  it('includes an https client_id and private_key_jwt on the document', async () => {
    const rp = await RelyingParty.create(config(stub, {
      clientId: 'https://app.example/client.json',
      tokenEndpointAuthMethod: 'private_key_jwt',
      clientSecret: undefined,
      privateKeyPem: clientPem,
    }));
    const document = rp.clientIdMetadataDocument();
    assert.equal(document.client_id, 'https://app.example/client.json');
    assert.equal(document.token_endpoint_auth_method, 'private_key_jwt');
    assert.equal(Object.hasOwn(document, 'client_secret'), false);
    const registered = rp.registrationMetadata();
    assert.equal(Object.hasOwn(registered, 'client_id'), false);
    assert.equal(registered.token_endpoint_auth_method, 'private_key_jwt');
  });
});
