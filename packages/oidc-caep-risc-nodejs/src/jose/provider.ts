// The JOSE provider interface: what ssf/jws.ts, jwe.ts and signing-key.ts ask of whoever does the
// cryptography for an algorithm. Two implement it: standard.ts on `jose`, and iya.ts, this
// library's own node:crypto code for what `jose` does not implement yet. algorithms.ts chooses.
//
// A provider does cryptography only. The policy (which algorithms are allowed, which key is a
// candidate, key sizes, the HMAC secret length, crit/zip/none refusals, the one JWE error) is the
// caller's and is applied before a provider is asked.

import type { KeyObject } from 'node:crypto';
import type { Provider } from './algorithms.ts';

/** A JWK, as the providers see it. */
export interface ProviderJwk {
  kty: string;
  kid?: string;
  alg?: string;
  [member: string]: unknown;
}

export interface VerifyInput {
  /** The protected header's alg, already allowed by the caller. */
  alg: string;
  /** The compact JWS, as received. */
  token: string;
  /** The JWS Signing Input (`header.payload`, ASCII) and the decoded signature. */
  data: Buffer;
  signature: Buffer;
  /** A published public JWK that fits `alg`, or for an HMAC the client secret's octets. */
  key: ProviderJwk | Buffer;
}

export interface DecryptInput {
  alg: string;
  /** The content encryption algorithm (absent for Integrated HPKE), already allowed by the caller. */
  enc: string | undefined;
  /** The compact JWE, as received, its parsed protected header and its decoded segments. */
  token: string;
  header: Record<string, unknown>;
  encryptedKey: Buffer;
  iv: Buffer;
  ciphertext: Buffer;
  tag: Buffer;
  /** The Additional Authenticated Data: the protected header segment, ASCII. */
  aad: Buffer;
  /** One of this client's private JWKs that fits `alg`. */
  jwk: ProviderJwk;
}

/** What signs: the key's node:crypto private key (absent for a composite) and today's signer. */
export interface SignInput {
  alg: string;
  header: Record<string, unknown>;
  payload: Record<string, unknown> | Buffer;
  keyObject: KeyObject | undefined;
  signer: { sign(header: Record<string, unknown>, payload: Record<string, unknown> | Buffer, alg: string): string };
}

export interface JoseProvider {
  readonly name: Provider;
  /** True when the signature verifies, false when it does not; throws when the key cannot be used. */
  verify(input: VerifyInput): Promise<boolean>;
  /** The plaintext; throws on any failure (the caller turns every failure into one error). */
  decrypt(input: DecryptInput): Promise<Buffer>;
  /** A compact JWS whose protected header is `{ ...header, alg }`. */
  sign(input: SignInput): Promise<string>;
}
