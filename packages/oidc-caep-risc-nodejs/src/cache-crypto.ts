// The keys and the cipher of the token cache. Every entry the relying party writes is an envelope
// { v: 1, kid, nonce, ct }: AES-256-GCM from node:crypto, a fresh 12-byte random nonce per write, the
// 16-byte tag appended to the ciphertext, and additional authenticated data that binds the entry to
// the cache's namespace, its (hashed) slot and the key id, so an entry copied to another slot or
// another application's cache does not open. Slots are never the raw session id: they are
// HMAC-SHA-256 under the provider's index key, or SHA-256 when there is no provider.
//
// JavaScript cannot reliably wipe memory: strings are immutable and the collector copies freely.
// What this module can do, it does: the random keys are made into KeyObjects (held by OpenSSL, not
// on the JavaScript heap) and the Buffers they were made from are zero-filled; plaintext Buffers are
// zero-filled after each seal and open. That is best effort, and docs/token-cache.md says so.
//
// It is not JOSE, so it is not behind src/jose/'s providers: the envelope is this library's own
// format over node:crypto's AES-256-GCM, HMAC-SHA-256 and SHA-256 primitives, which every Node.js
// release this library supports implements, and there is no standard library to move it to.

import { createCipheriv, createDecipheriv, createHash, createHmac, createSecretKey, randomBytes, type KeyObject } from 'node:crypto';

const INSPECT = Symbol.for('nodejs.util.inspect.custom');
const AAD_LABEL = 'iya-token-cache/v1';
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

/** A cache key: 32 bytes, as bytes or a node:crypto secret KeyObject. */
export type CacheKeyMaterial = Uint8Array | KeyObject;

/** The key new entries are written under, and its id. */
export interface CacheKey {
  kid: string;
  key: CacheKeyMaterial;
}

/**
 * Where the token cache's keys come from. Entries are written with `current()` and read with the key
 * their `kid` names, so after a rotation the older entries stay readable until they expire, as long
 * as `byId()` still answers for the old id. `indexKey()` keys the HMAC of every slot and index value;
 * it must stay the same for the life of the store's entries (changing it orphans them: everyone
 * signs in once again). Each method may return a promise, so a KMS-backed provider is a few lines.
 */
export interface CacheKeyProvider {
  current(): CacheKey | Promise<CacheKey>;
  byId(kid: string): CacheKeyMaterial | undefined | Promise<CacheKeyMaterial | undefined>;
  indexKey(): CacheKeyMaterial | Promise<CacheKeyMaterial>;
}

/** The serialised form of one encrypted entry. Every member is a string except `v`. */
export interface SealedEntry {
  v: 1;
  kid: string;
  /** base64url of the 12-byte nonce. */
  nonce: string;
  /** base64url of the ciphertext with the 16-byte GCM tag appended. */
  ct: string;
  /**
   * The entry's version, also inside the ciphertext, where it is authenticated: `<generation>.<n>`,
   * a random generation made when the session's entry is created and a count of writes since.
   */
  version: string;
}

function secret(material: CacheKeyMaterial, what: string): KeyObject {
  if (material instanceof Uint8Array) {
    if (material.length !== 32) throw new TypeError(`${what} must be 32 bytes, not ${material.length}`);
    return createSecretKey(material);
  }
  if (material && typeof material === 'object' && (material as KeyObject).type === 'secret') {
    if ((material as KeyObject).symmetricKeySize !== 32) throw new TypeError(`${what} must be 32 bytes`);
    return material as KeyObject;
  }
  throw new TypeError(`${what} must be 32 bytes or a secret KeyObject`);
}

/** A 32-byte KeyObject made from fresh random bytes; the bytes are zero-filled once it exists. */
function randomSecret(): KeyObject {
  const bytes = randomBytes(32);
  try {
    return createSecretKey(bytes);
  } finally {
    bytes.fill(0);
  }
}

function redactedProvider(target: object, name: string): void {
  const text = () => `${name} { keys: [redacted] }`;
  Object.defineProperties(target, {
    toString: { value: text, enumerable: false },
    toJSON: { value: () => ({ type: name, keys: '[redacted]' }), enumerable: false },
    [INSPECT]: { value: text, enumerable: false },
  });
}

/**
 * The default key provider: a random 32-byte key and a random 32-byte index key, made when it is
 * built and held only in this process's memory. Nothing is ever exported, logged or written down,
 * so a restart (or another process) cannot read what this one wrote — which is what the library's
 * own memory store wants, and why a shared store needs a {@link StaticCacheKeyProvider} or a KMS.
 */
export class RandomCacheKeyProvider implements CacheKeyProvider {
  #kid: string;
  #key: KeyObject | undefined;
  #index: KeyObject | undefined;

  constructor() {
    this.#kid = randomBytes(8).toString('base64url');
    this.#key = randomSecret();
    this.#index = randomSecret();
    redactedProvider(this, 'RandomCacheKeyProvider');
  }

  current(): CacheKey {
    if (!this.#key) throw new Error('this cache key provider was destroyed');
    return { kid: this.#kid, key: this.#key };
  }

  byId(kid: string): KeyObject | undefined {
    return kid === this.#kid ? this.#key : undefined;
  }

  indexKey(): KeyObject {
    if (!this.#index) throw new Error('this cache key provider was destroyed');
    return this.#index;
  }

  /** Drops the keys. Every entry written under them becomes unreadable, which is the point. */
  destroy(): void {
    this.#key = undefined;
    this.#index = undefined;
  }
}

/**
 * Keys the application holds, for a shared or persistent store (several processes, or a restart):
 * `keys` maps each key id to its 32 bytes, `currentKid` names the one new entries are written with,
 * and `indexKey` keys the slot HMAC. To rotate, add the new key, make it current, and drop the old one
 * once its entries have expired. The bytes are copied into KeyObjects; zero-fill your own copies.
 */
export class StaticCacheKeyProvider implements CacheKeyProvider {
  readonly #keys = new Map<string, KeyObject>();
  readonly #current: string;
  readonly #index: KeyObject;

  constructor(keys: Record<string, CacheKeyMaterial>, currentKid: string, indexKey: CacheKeyMaterial) {
    for (const [kid, material] of Object.entries(keys)) this.#keys.set(kid, secret(material, `cache key ${kid}`));
    if (!this.#keys.has(currentKid)) throw new TypeError(`the current cache key id ${currentKid} is not among the keys`);
    this.#current = currentKid;
    this.#index = secret(indexKey, 'the cache index key');
    redactedProvider(this, 'StaticCacheKeyProvider');
  }

  current(): CacheKey {
    return { kid: this.#current, key: this.#keys.get(this.#current)! };
  }

  byId(kid: string): KeyObject | undefined {
    return this.#keys.get(kid);
  }

  indexKey(): KeyObject {
    return this.#index;
  }
}

/**
 * Strict base64url: only the alphabet, no padding, and the canonical encoding of the bytes it
 * decodes to. Buffer.from() is lenient (it skips characters it does not know and accepts padding),
 * so without this two different strings could open as the same entry. `undefined` means malformed.
 */
export function strictBase64url(text: string): Buffer | undefined {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) return undefined;
  const bytes = Buffer.from(text, 'base64url');
  return bytes.toString('base64url') === text ? bytes : undefined;
}

function lengthPrefixed(parts: string[]): Buffer {
  const chunks: Buffer[] = [];
  for (const part of parts) {
    const bytes = Buffer.from(part, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    chunks.push(length, bytes);
  }
  return Buffer.concat(chunks);
}

/** The additional authenticated data of an entry: the label, the namespace, the hashed slot, the key id. */
export function entryAad(namespace: string, slot: string, kid: string): Buffer {
  return lengthPrefixed([AAD_LABEL, namespace, slot, kid]);
}

/** A slot key or index value: base64url(HMAC-SHA-256(indexKey, id)), or base64url(SHA-256(id)) with no key. */
export function hashedSlot(id: string, indexKey?: CacheKeyMaterial): string {
  if (indexKey === undefined) return createHash('sha256').update(id, 'utf8').digest('base64url');
  return createHmac('sha256', secret(indexKey, 'the cache index key')).update(id, 'utf8').digest('base64url');
}

/** Whether a stored value is an encrypted entry. */
export function isSealed(value: unknown): value is SealedEntry {
  if (!value || typeof value !== 'object') return false;
  const entry = value as Record<string, unknown>;
  return entry.v === 1 && typeof entry.kid === 'string' && typeof entry.nonce === 'string' && typeof entry.ct === 'string';
}

/** Encrypts a JSON value under `key`. The plaintext Buffer is zero-filled before this returns. */
export function seal(value: unknown, version: string, key: CacheKey, namespace: string, slot: string): SealedEntry {
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv('aes-256-gcm', secret(key.key, 'the cache key'), nonce, { authTagLength: TAG_BYTES });
  cipher.setAAD(entryAad(namespace, slot, key.kid));
  const plain = Buffer.from(JSON.stringify({ version, value }), 'utf8');
  try {
    const ct = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
    return { v: 1, kid: key.kid, nonce: nonce.toString('base64url'), ct: ct.toString('base64url'), version };
  } finally {
    plain.fill(0);
  }
}

/**
 * Opens an entry with `key` (the key its `kid` names). Returns the value, or `undefined` when the
 * entry itself is bad: it does not authenticate (a changed byte, another slot's or namespace's
 * entry, another key under the same id), it is malformed, or its outer version is not the one sealed
 * inside. Those are the only answers on which the caller deletes the entry. A key that is not 32
 * bytes is the provider's fault, not the entry's, and throws.
 */
export function open(entry: SealedEntry, key: CacheKeyMaterial, namespace: string, slot: string): unknown {
  const material = secret(key, 'the cache key');
  let plain: Buffer | undefined;
  try {
    const nonce = strictBase64url(entry.nonce);
    const sealed = strictBase64url(entry.ct);
    if (!nonce || !sealed || nonce.length !== NONCE_BYTES || sealed.length < TAG_BYTES) return undefined;
    const decipher = createDecipheriv('aes-256-gcm', material, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(entryAad(namespace, slot, entry.kid));
    decipher.setAuthTag(sealed.subarray(sealed.length - TAG_BYTES));
    plain = Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - TAG_BYTES)), decipher.final()]);
    const inner = JSON.parse(plain.toString('utf8')) as { version?: unknown; value?: unknown };
    if (inner.version !== entry.version) return undefined;
    return inner.value;
  } catch {
    // The tag does not verify, or what it protects is not JSON: the entry is bad, never an error.
    return undefined;
  } finally {
    plain?.fill(0);
  }
}

// `session` is the application's own session id: printed nowhere either.
const TOKEN_MEMBERS = new Set(['accessToken', 'refreshToken', 'idToken', 'access_token', 'refresh_token', 'id_token', 'session']);
const SECRET_MEMBERS = new Set(['clientSecret', 'privateKeyPem', 'dpopKeyPem', 'encryptionKeys']);

function redact<T extends object>(target: T, name: string, members: Set<string>, json: boolean): T {
  const shown = () => {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(target)) out[key] = members.has(key) && value !== undefined ? '[redacted]' : value;
    return out;
  };
  Object.defineProperties(target, {
    toString: { value: () => `${name} ${JSON.stringify(shown())}`, enumerable: false, configurable: true },
    [INSPECT]: { value: () => `${name} ${JSON.stringify(shown())}`, enumerable: false, configurable: true },
    ...(json ? { toJSON: { value: shown, enumerable: false, configurable: true } } : {}),
  });
  return target;
}

/**
 * Gives an object holding tokens a `toString` and a `util.inspect` that show `[redacted]` in place of
 * each token, so a log line or a debugger never prints one. Non-enumerable, so a spread or
 * `Object.keys` sees the same members as before. `JSON.stringify` is left alone on purpose: an
 * application persists a sign-in result (in its own session store, say) with it, and needs the tokens.
 */
export function redactTokens<T extends object>(target: T, name: string): T {
  return redact(target, name, TOKEN_MEMBERS, false);
}

/**
 * The same for a configuration, `toJSON` included: the client secret and every private key show as
 * `[redacted]` however it is printed or serialised.
 */
export function redactSecrets<T extends object>(target: T, name: string): T {
  return redact(target, name, SECRET_MEMBERS, true);
}
