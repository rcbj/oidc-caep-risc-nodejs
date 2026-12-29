// The `iya` JOSE provider: this library's own node:crypto code, for the rows of jose/algorithms.ts
// that `jose` does not implement yet. Verification is jose/iya-jws.ts, decryption jose/iya-jwe.ts,
// and signing is JwsSigningKey's own signer (signing-key.ts), which also backs the synchronous
// JwsSigningKey.sign() every algorithm keeps.

import { decryptIya } from './iya-jwe.ts';
import { verifyIya } from './iya-jws.ts';
import type { DecryptInput, JoseProvider, SignInput, VerifyInput } from './provider.ts';

export const iyaProvider: JoseProvider = Object.freeze({
  name: 'iya' as const,

  async verify(input: VerifyInput): Promise<boolean> {
    if (Buffer.isBuffer(input.key)) throw new Error(`${input.alg} is not an algorithm the iya verifier does with a secret`);
    return verifyIya(input.alg, input.key, input.data, input.signature);
  },

  async decrypt(input: DecryptInput): Promise<Buffer> {
    return decryptIya(input);
  },

  async sign(input: SignInput): Promise<string> {
    return input.signer.sign(input.header, input.payload, input.alg);
  },
});
