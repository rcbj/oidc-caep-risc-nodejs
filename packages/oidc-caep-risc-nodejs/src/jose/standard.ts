// The `standard` JOSE provider: panva/jose (the `jose` package) does the cryptography for every
// algorithm algorithms.ts routes to it. It parses the token again itself, and is told the one
// algorithm (and content encryption) the caller already allowed, so its own allow-lists agree with
// the caller's policy rather than replacing it.

import { createPrivateKey } from 'node:crypto';
import { CompactSign, compactDecrypt, compactVerify, errors, importJWK, type JWK } from 'jose';
import type { DecryptInput, JoseProvider, ProviderJwk, SignInput, VerifyInput } from './provider.ts';

/** The public members of a published key: what `jose` imports (never `key_ops`, `ext` or `use`). */
const PUBLIC_MEMBERS = ['kty', 'crv', 'x', 'y', 'n', 'e', 'pub'];

function publicJwk(jwk: ProviderJwk): JWK {
  const out: Record<string, unknown> = {};
  for (const member of PUBLIC_MEMBERS) if (jwk[member] !== undefined) out[member] = jwk[member];
  // An AKP key is bound to its alg (RFC 9964), and jose checks it against the header's.
  if (jwk.kty === 'AKP') out.alg = jwk.alg;
  return out as JWK;
}

export const standardProvider: JoseProvider = Object.freeze({
  name: 'standard' as const,

  async verify(input: VerifyInput): Promise<boolean> {
    const key = Buffer.isBuffer(input.key) ? new Uint8Array(input.key) : await importJWK(publicJwk(input.key), input.alg);
    try {
      await compactVerify(input.token, key, { algorithms: [input.alg] });
      return true;
    } catch (err) {
      if (err instanceof errors.JWSSignatureVerificationFailed) return false;
      throw err;
    }
  },

  async decrypt(input: DecryptInput): Promise<Buffer> {
    if (!input.enc) throw new Error('a standard JWE algorithm needs an enc');
    const key = createPrivateKey({ key: input.jwk as never, format: 'jwk' });
    const { plaintext } = await compactDecrypt(input.token, key, {
      keyManagementAlgorithms: [input.alg],
      contentEncryptionAlgorithms: [input.enc],
    });
    return Buffer.from(plaintext);
  },

  async sign(input: SignInput): Promise<string> {
    if (!input.keyObject) throw new Error(`${input.alg} has no single private key to sign with`);
    const payload = Buffer.isBuffer(input.payload) ? input.payload : Buffer.from(JSON.stringify(input.payload), 'utf8');
    return new CompactSign(new Uint8Array(payload))
      .setProtectedHeader({ ...input.header, alg: input.alg })
      .sign(input.keyObject);
  },
});
