// The one table that chooses who does the cryptography for each JOSE algorithm: `standard`, the
// maintained `jose` library (panva/jose), or `iya`, this library's own code on node:crypto, kept
// for the algorithms `jose` does not implement yet (post-quantum beyond ML-DSA, the composites,
// the draft KEM and HPKE JWE, secp256k1, Ed448 and X448).
//
// Nothing else chooses a provider: ssf/jws.ts, jwe.ts and signing-key.ts ask `jwsProvider()` and
// `jweProvider()`, and the policy they apply (allowed algorithms, key sizes, refusals, the one JWE
// error) sits above both providers and does not depend on the answer.
//
// Moving a row to `standard` is a one-line change here, once the release named in its `expected`
// has shipped and the iya-sts vectors pass through it (test/jose-providers.test.ts lists every iya
// row and fails when `jose` starts to implement one, so the move is a checklist item).
//
// `jose` has no extension point for new algorithms, so the wrappers dispatch on the protected
// header's `alg` (and, for EdDSA and ECDH-ES, the key's curve) before calling it.

/** Who does the cryptography for an algorithm. */
export type Provider = 'standard' | 'iya';

/** A row: the provider, and for an `iya` row why and which `jose` release is expected to add it. */
export interface AlgorithmRow {
  provider: Provider;
  /** For `iya` rows: the `jose` (or Node) release expected to make it standard ("none announced" until one is). */
  expected?: string;
  /** For `iya` rows: why `jose` does not do it today. */
  reason?: string;
}

/** The `jose` release the `standard` rows were proved with. */
export const JOSE_RELEASE = '6.3.1';

const standard: AlgorithmRow = Object.freeze({ provider: 'standard' });
const iya = (reason: string, expected = 'none announced'): AlgorithmRow => Object.freeze({ provider: 'iya', expected, reason });

const COMPOSITE = 'draft-ietf-jose-pq-composite-sigs; jose implements no composite signature';
const SLH = 'SLH-DSA (FIPS 205); jose implements ML-DSA only, and Web Crypto has no SLH-DSA';
const ED448 = 'jose 6 implements EdDSA on Ed25519 only';
const X448 = 'jose 6 implements ECDH-ES on the P curves and X25519 only';
const MLKEM = 'draft-ietf-jose-pqc-kem (iya-sts\'s reading: header ek, KMAC256); jose implements no KEM JWE';
const HPKE_DRAFT = 'draft-ietf-jose-hpke-encrypt; jose implements no HPKE';
/**
 * jose implements ML-DSA on Web Crypto, and Node's Web Crypto ML-DSA is still experimental (it emits
 * an ExperimentalWarning). Only a stable runtime feature counts, so ML-DSA stays on node:crypto's
 * KeyObject API, which is not, until Node marks it stable.
 */
export const NODE_WEBCRYPTO_ML_DSA = 'the Node release that marks WebCrypto ML-DSA stable (none announced as of 2026-12-29)';
const ML_DSA_WEBCRYPTO = 'jose implements ML-DSA on Node\'s Web Crypto, which Node still marks experimental';

/**
 * JWS algorithms, keyed by `alg`, or `alg/crv` where the key's curve decides (EdDSA, RFC 8037).
 * A `alg/crv` row wins over the plain `alg` row.
 */
export const JWS_ALGORITHMS: Readonly<Record<string, AlgorithmRow>> = Object.freeze({
  RS256: standard, RS384: standard, RS512: standard,
  PS256: standard, PS384: standard, PS512: standard,
  ES256: standard, ES384: standard, ES512: standard,
  ES256K: iya('secp256k1 (RFC 8812); jose removed it in v5 and Web Crypto has no secp256k1'),
  EdDSA: standard,
  'EdDSA/Ed448': iya(ED448),
  Ed25519: standard,
  'ML-DSA-44': iya(ML_DSA_WEBCRYPTO, NODE_WEBCRYPTO_ML_DSA),
  'ML-DSA-65': iya(ML_DSA_WEBCRYPTO, NODE_WEBCRYPTO_ML_DSA),
  'ML-DSA-87': iya(ML_DSA_WEBCRYPTO, NODE_WEBCRYPTO_ML_DSA),
  'SLH-DSA-SHA2-128s': iya(SLH),
  'SLH-DSA-SHAKE-128s': iya(SLH),
  'ML-DSA-44-ES256': iya(COMPOSITE),
  'ML-DSA-65-ES256': iya(COMPOSITE),
  'ML-DSA-65-ES384': iya(COMPOSITE),
  'ML-DSA-87-ES384': iya(COMPOSITE),
  'ML-DSA-44-Ed25519': iya(COMPOSITE),
  'ML-DSA-65-Ed25519': iya(COMPOSITE),
  'ML-DSA-87-Ed448': iya(COMPOSITE),
  HS256: standard, HS384: standard, HS512: standard,
});

const hpkeRows = (): Record<string, AlgorithmRow> => {
  const rows: Record<string, AlgorithmRow> = {};
  for (let n = 0; n <= 16; n++) {
    rows[`HPKE-${n}`] = iya(HPKE_DRAFT);
    // HPKE-4-KE and HPKE-6-KE do not exist (draft-ietf-jose-hpke-encrypt-22).
    if (n !== 4 && n !== 6) rows[`HPKE-${n}-KE`] = iya(HPKE_DRAFT);
  }
  return rows;
};

/**
 * JWE key management algorithms, keyed by `alg`, or `alg/crv` for ECDH-ES on a curve `jose` does
 * not do. The whole JWE (key management and content) goes to the alg's provider; the content
 * encryption algorithms (`JWE_ENCRYPTIONS`) are implemented by both.
 */
export const JWE_ALGORITHMS: Readonly<Record<string, AlgorithmRow>> = Object.freeze({
  'RSA-OAEP': standard,
  'RSA-OAEP-256': standard,
  'ECDH-ES': standard,
  'ECDH-ES+A128KW': standard,
  'ECDH-ES+A192KW': standard,
  'ECDH-ES+A256KW': standard,
  'ECDH-ES/X448': iya(X448),
  'ECDH-ES+A128KW/X448': iya(X448),
  'ECDH-ES+A192KW/X448': iya(X448),
  'ECDH-ES+A256KW/X448': iya(X448),
  'ML-KEM-512': iya(MLKEM),
  'ML-KEM-768': iya(MLKEM),
  'ML-KEM-1024': iya(MLKEM),
  'ML-KEM-512+A128KW': iya(MLKEM),
  'ML-KEM-768+A192KW': iya(MLKEM),
  'ML-KEM-1024+A256KW': iya(MLKEM),
  ...hpkeRows(),
});

/** JWE content encryption algorithms: `jose` opens them under a standard alg, the iya code under an iya alg. */
export const JWE_ENCRYPTIONS: readonly string[] = Object.freeze([
  'A128GCM', 'A192GCM', 'A256GCM', 'A128CBC-HS256', 'A192CBC-HS384', 'A256CBC-HS512',
]);

function lookup(table: Readonly<Record<string, AlgorithmRow>>, alg: string, crv: unknown): AlgorithmRow | undefined {
  const qualified = typeof crv === 'string' ? `${alg}/${crv}` : undefined;
  if (qualified && Object.hasOwn(table, qualified)) return table[qualified];
  return Object.hasOwn(table, alg) ? table[alg] : undefined;
}

/** The provider of a JWS algorithm with a key on `crv` (undefined: not an algorithm this library knows). */
export function jwsProvider(alg: string, crv?: unknown): Provider | undefined {
  return lookup(JWS_ALGORITHMS, alg, crv)?.provider;
}

/** The provider of a JWE key management algorithm with a key on `crv`. */
export function jweProvider(alg: string, crv?: unknown): Provider | undefined {
  return lookup(JWE_ALGORITHMS, alg, crv)?.provider;
}

/** Every `iya` row of both tables, for the migration checklist. */
export function iyaRows(): { table: 'JWS' | 'JWE'; key: string; row: AlgorithmRow }[] {
  const out: { table: 'JWS' | 'JWE'; key: string; row: AlgorithmRow }[] = [];
  for (const [key, row] of Object.entries(JWS_ALGORITHMS)) if (row.provider === 'iya') out.push({ table: 'JWS', key, row });
  for (const [key, row] of Object.entries(JWE_ALGORITHMS)) if (row.provider === 'iya') out.push({ table: 'JWE', key, row });
  return out;
}
