#!/usr/bin/env node
// Reads a configuration file and says whether it names a confidential client. It does not print secrets.

import { readConfigFile } from './config.ts';
import { OidcError } from './errors.ts';
import { SUPPORTED_JWE_ALGS, generateEncryptionKey } from './jwe.ts';
import { JwsSigningKey, SIGNING_ALGS } from './signing-key.ts';

function usage(): string {
  return `oidc-caep-risc-nodejs — a confidential OpenID Connect client

Usage
  oidc-caep-risc-nodejs check --config <file>   read the file and print the client, without its secret
  oidc-caep-risc-nodejs encryption-key <alg> [kid]
      a new private encryption JWK for one JWE alg, and the public JWK to register (JSON on stdout)
  oidc-caep-risc-nodejs signing-key <alg> [kid]
      a new private signing JWK (privateKey or dpopKey), and its public JWK (JSON on stdout)
  oidc-caep-risc-nodejs help

JWE algs: ${SUPPORTED_JWE_ALGS.join(' ')}
Signing algs: ${SIGNING_ALGS.join(' ')}

The library is RelyingParty, imported from 'oidc-caep-risc-nodejs'.`;
}

function main(argv: string[]): void {
  const command = argv[0] ?? 'help';
  if (command === 'help' || command === '--help' || command === '-h') {
    console.log(usage());
    return;
  }
  if (command === 'encryption-key' || command === 'signing-key') {
    const alg = argv[1];
    if (!alg) throw new OidcError('config', `${command} needs an algorithm\n${usage()}`);
    if (command === 'encryption-key') {
      console.log(JSON.stringify(generateEncryptionKey(alg, argv[2]), null, 2));
    } else {
      const { key, privateJwk } = JwsSigningKey.generate(alg, argv[2]);
      console.log(JSON.stringify({ privateJwk, publicJwk: { ...key.publicJwk, use: 'sig' } }, null, 2));
    }
    return;
  }
  if (command !== 'check') throw new OidcError('config', `unknown command ${command}\n${usage()}`);
  const at = argv.indexOf('--config');
  const file = at >= 0 ? argv[at + 1] : undefined;
  if (!file) throw new OidcError('config', `check needs --config <file>\n${usage()}`);
  const config = readConfigFile(file);
  console.log(`client_id:  ${config.clientId}`);
  console.log(`auth:       ${config.tokenEndpointAuthMethod}`);
  console.log(`redirect:   ${config.redirectUri}`);
  console.log(`scopes:     ${config.scopes}`);
  console.log(`metadata:   ${config.metadataUrl ?? config.metadata?.issuer ?? '(file)'}`);
  console.log(`secret:     ${config.clientSecret ? 'present' : 'absent'}`);
  console.log(`tls ca:     ${config.tlsCa ? 'present' : 'absent'}`);
  console.log(`par:        ${config.par}`);
  console.log(`dpop:       ${config.dpop}${config.dpopAlg ? ` ${config.dpopAlg}` : ''}${config.dpopKeyPem ? ' (key from dpopKey)' : ''}`);
  console.log(`assertion:  ${config.privateKeyAlg ?? (config.privateKeyPem ? "the key's algorithm" : 'n/a')}`);
  console.log(`jwe keys:   ${config.encryptionKeys ? config.encryptionKeys.map((k) => k.kid ?? k.kty).join(' ') : 'none'}${config.allowCbcJwe ? ', CBC allowed' : ''}`);
  console.log(`id token:   ${config.idTokenSignedResponseAlg ?? config.idTokenSigningAlgs.join(' ')}${config.requireIdTokenTypAndAtHash ? ', typ and at_hash required' : ''}`);
  console.log(`acr:        ${config.acrValues ?? '(not requested)'}`);
  console.log(`ssf:        ${config.ssf?.transmitter ?? 'not configured'}`);
}

try {
  main(process.argv.slice(2));
} catch (err) {
  console.error(err instanceof OidcError ? err.message : (err as Error).message);
  process.exit(1);
}
