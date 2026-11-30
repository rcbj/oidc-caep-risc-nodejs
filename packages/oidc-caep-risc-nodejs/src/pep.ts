// The embedded iya-sts PEP. The PEP is the iya-pep package; this module only wires it. It is loaded
// by RelyingParty.create when the configuration has a pep section, and not otherwise, so a process
// with no pep section does not need the package installed. pdpUrl defaults to the provider's issuer
// and application to clientId. The assertion key, the private_key_jwt key and the DPoP key must
// have three different JWK thumbprints (RFC 7638).

import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { calculateJwkThumbprint, type JWK } from 'jose';
import type { ResolvedConfig } from './config.ts';
import type { DpopSigner } from './dpop.ts';
import { OidcError } from './errors.ts';
import type { ProviderMetadata } from './discovery.ts';
import { subjectId, subjectProperties, type PepLogin } from './pep-subject.ts';

/** What one access asks the PEP. Names are the AuthZEN ones, in camelCase. */
export interface AccessRequest {
  action: string;
  resourceType: string;
  resourceId: string;
  actionProperties?: Record<string, unknown>;
  resourceProperties?: Record<string, unknown>;
  context?: Record<string, unknown>;
}

/** The view of the PEP this library keeps. `decide` never throws. */
export interface EmbeddedPep {
  config(): { mode?: string; permitCacheMs?: number; application?: string };
  onPolicyEvent(payload: unknown): unknown;
  setEventStream(state: string): void;
  status(): unknown;
  start(): Promise<void>;
  stop(): Promise<void>;
  decide(login: PepLogin, access: AccessRequest, userinfo?: Record<string, unknown>): Promise<PepDecision>;
}

/**
 * A decision. {@link PepDecision.httpStatus} is 200 only for a permit and 403 otherwise. A failure
 * is never a 5xx a client might retry into a different answer.
 */
export class PepDecision {
  readonly #permit: boolean;
  readonly #kind: 'Permit' | 'Deny' | 'Unavailable';
  readonly #why: string;
  readonly #obligations: unknown[];
  readonly #advice: unknown[];

  constructor(permit: boolean, why: string, obligations: unknown[], advice: unknown[], kind?: 'Permit' | 'Deny' | 'Unavailable') {
    this.#permit = permit;
    this.#kind = kind ?? (permit ? 'Permit' : 'Deny');
    this.#why = why;
    this.#obligations = obligations;
    this.#advice = advice;
  }

  /** 200 for a permit, 403 for a denial and for a failure. */
  httpStatus(): number {
    return this.#permit ? 200 : 403;
  }

  /** Permit, Deny, or Unavailable. A non-permit is still {@link PepDecision.httpStatus} 403. */
  kind(): 'Permit' | 'Deny' | 'Unavailable' {
    return this.#kind;
  }

  isPermit(): boolean {
    return this.#permit;
  }

  why(): string {
    return this.#why;
  }

  obligations(): unknown[] {
    return this.#obligations;
  }

  advice(): unknown[] {
    return this.#advice;
  }
}

interface EngineConfig {
  mode?: string;
  permitCacheMs?: number;
  application?: string;
}

interface EnginePep {
  /** A method on an earlier shape; iya-pep's `Pep.config` is the configuration object. */
  config?: (() => EngineConfig) | EngineConfig;
  keyThumbprint?: () => string | Promise<string>;
  start?: () => unknown;
  stop?: () => unknown;
  decide?: (subject: unknown, access: unknown) => unknown;
  onPolicyEvent?: (payload: unknown) => unknown;
  setEventStream?: (state: unknown) => unknown;
  status?: () => unknown;
}

interface PepModule {
  Pep?: { create?: (config: unknown) => unknown };
  PepConfig?: { fromJson?: (section: unknown, pdpUrl: string, application: string) => unknown };
  Subject?: { user?: (id: string, properties: Record<string, unknown>) => unknown };
  Access?: { of?: (action: string, resourceType: string, resourceId: string) => unknown };
  /** iya-pep's exports. `PepConfig`, `Subject` and `Access` are types, so they are absent at runtime. */
  fromJson?: (section: unknown, pdpUrl: string, application: string) => unknown;
  create?: (config: unknown) => unknown;
  user?: (id: string, properties: Record<string, unknown>) => unknown;
  access?: (action: string, resourceType: string, resourceId: string) => unknown;
  EventStream?: Record<string, unknown>;
  default?: PepModule;
}

const NOT_INSTALLED = 'the iya-pep package is not installed (github:rcbj/iya-pep-nodejs#develop)';

/** The public JWK thumbprint (RFC 7638) of a PEM private key, or undefined when it cannot be read. */
export async function pemThumbprint(pem: string): Promise<string | undefined> {
  try {
    const exported = createPublicKey(pem).export({ format: 'jwk' }) as JWK;
    const jwk: JWK = { kty: exported.kty };
    if (exported.kty === 'EC' || exported.kty === 'OKP') {
      jwk.crv = exported.crv;
      jwk.x = exported.x;
      if (exported.kty === 'EC') jwk.y = exported.y;
    } else if (exported.kty === 'RSA') {
      jwk.n = exported.n;
      jwk.e = exported.e;
    } else {
      return undefined;
    }
    return await calculateJwkThumbprint(jwk, 'sha256');
  } catch {
    return undefined;
  }
}

function readAssertion(section: Record<string, unknown>): string | undefined {
  const raw = section.assertionKey;
  if (typeof raw !== 'string' || !raw.trim()) return undefined;
  if (raw.includes('-----BEGIN')) return raw;
  const path = raw.startsWith('file:') ? raw.slice(5) : raw;
  try {
    return readFileSync(isAbsolute(path) ? path : resolve(process.cwd(), path), 'utf8');
  } catch {
    return undefined;
  }
}

function detailOf(err: unknown): string {
  if (err && typeof err === 'object' && 'detail' in err && typeof (err as { detail: unknown }).detail === 'function') {
    return String((err as { detail: () => unknown }).detail());
  }
  return err instanceof Error ? err.message : String(err);
}

async function loadEngine(): Promise<PepModule> {
  // A non-literal specifier: tsc does not resolve iya-pep, so this library builds before the
  // package is published. The import runs only when a pep section is present.
  const specifier = 'iya-pep';
  try {
    return await import(specifier) as PepModule;
  } catch (err) {
    const code = (err as { code?: string }).code;
    if (code === 'ERR_MODULE_NOT_FOUND' || /cannot find package|iya-pep/i.test(detailOf(err))) {
      throw new OidcError('config', NOT_INSTALLED, { cause: err });
    }
    throw new OidcError('config', detailOf(err), { cause: err });
  }
}

function moduleOf(loaded: PepModule): PepModule {
  return loaded.Pep || loaded.PepConfig || loaded.fromJson ? loaded : (loaded.default ?? loaded);
}

function readConfig(engine: EnginePep): EngineConfig {
  const config = engine.config;
  if (typeof config === 'function') {
    try {
      const current = config();
      return current && typeof current === 'object' ? current : {};
    } catch {
      return {};
    }
  }
  if (config && typeof config === 'object') return config;
  return {};
}

function modeName(mode: unknown): string | undefined {
  if (mode === undefined || mode === null) return undefined;
  if (typeof mode === 'string') return mode.toLowerCase();
  if (typeof mode === 'object') {
    const named = (mode as { name?: unknown; asString?: () => unknown }).name;
    if (typeof named === 'string') return named.toLowerCase();
    const asString = (mode as { asString?: () => unknown }).asString;
    if (typeof asString === 'function') return String(asString.call(mode)).toLowerCase();
  }
  return String(mode).toLowerCase().replace(/.*\./, '');
}

function streamValue(mod: PepModule, state: string): unknown {
  const table = mod.EventStream;
  if (table && typeof table === 'object') {
    const named = table[state.toUpperCase()];
    if (named !== undefined) return named;
    const lower = table[state.toLowerCase()];
    if (lower !== undefined) return lower;
  }
  return state;
}

function listOf(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (value && typeof value === 'object' && typeof (value as { length?: unknown }).length === 'number') {
    return Array.from(value as ArrayLike<unknown>);
  }
  return [];
}

function kindName(value: unknown): 'Permit' | 'Deny' | 'Unavailable' | undefined {
  const text = typeof value === 'string' ? value
    : value && typeof value === 'object' && typeof (value as { name?: unknown }).name === 'string' ? (value as { name: string }).name
      : undefined;
  if (!text) return undefined;
  const upper = text.toUpperCase();
  if (upper.includes('UNAVAILABLE')) return 'Unavailable';
  if (upper.includes('PERMIT')) return 'Permit';
  if (upper.includes('DENY')) return 'Deny';
  return undefined;
}

function obligationOf(item: unknown): unknown {
  if (!item || typeof item !== 'object') return item;
  const row = item as { kind?: unknown; type?: unknown; properties?: unknown };
  const type = typeof row.kind === 'function' ? (row.kind as () => unknown)() : row.kind ?? row.type;
  const properties = typeof row.properties === 'function' ? (row.properties as () => unknown)() : row.properties;
  if (type === undefined && properties === undefined) return item;
  return { type: type === undefined ? '' : String(type), properties: properties && typeof properties === 'object' ? properties : {} };
}

/** A field, or a method of an earlier shape. A method is called with the decision as `this`. */
function memberOf(obj: object, name: string): unknown {
  const member = (obj as Record<string, unknown>)[name];
  if (typeof member !== 'function') return member;
  try {
    return (member as () => unknown).call(obj);
  } catch {
    return undefined;
  }
}

function decisionOf(raw: unknown): PepDecision {
  if (!raw || typeof raw !== 'object') return new PepDecision(false, 'no decision', [], [], 'Unavailable');
  const named = kindName(memberOf(raw, 'kind'));
  const isPermit = (raw as { isPermit?: unknown }).isPermit;
  let permit = false;
  if (typeof isPermit === 'function') {
    try {
      permit = (isPermit as () => boolean).call(raw) === true;
    } catch {
      permit = false;
    }
  } else {
    permit = named === 'Permit';
  }
  const kind = named ?? (permit ? 'Permit' : 'Deny');
  const whyRaw = memberOf(raw, 'why');
  const why = whyRaw === undefined || whyRaw === null ? '' : String(whyRaw);
  const obligations = listOf(memberOf(raw, 'obligations')).map(obligationOf);
  const advice = listOf(memberOf(raw, 'advice')).map(obligationOf);
  return new PepDecision(kind === 'Permit' && permit, why, obligations, advice, kind === 'Permit' && !permit ? 'Deny' : kind);
}

function accessOf(mod: PepModule, access: AccessRequest): unknown {
  const of = mod.Access?.of ?? mod.access;
  const made = typeof of === 'function' ? of(access.action, access.resourceType, access.resourceId) : undefined;
  const value = (made && typeof made === 'object' ? made : {
    action: access.action,
    resourceType: access.resourceType,
    resourceId: access.resourceId,
  }) as Record<string, unknown>;
  if (access.actionProperties) value.actionProperties = access.actionProperties;
  if (access.resourceProperties) value.resourceProperties = access.resourceProperties;
  if (access.context) value.context = access.context;
  return value;
}

/**
 * Builds and starts the PEP from the configuration's pep section, or returns null when there is
 * none. Refuses a section that is not an object, and refuses any two of the three keys sharing a
 * thumbprint, before the package is imported.
 */
export async function buildEmbeddedPep(config: ResolvedConfig, metadata: ProviderMetadata, dpop: DpopSigner | undefined): Promise<EmbeddedPep | null> {
  if (config.pep == null) return null;
  if (typeof config.pep !== 'object' || Array.isArray(config.pep)) throw new OidcError('config', 'pep must be an object');
  const section: Record<string, unknown> = { ...config.pep };
  if (!Object.hasOwn(section, 'signals')) section.signals = config.signals !== false;
  if (!Object.hasOwn(section, 'tlsCa') && typeof config.tlsCa === 'string' && config.tlsCa.includes('-----BEGIN')) {
    section.tlsCa = config.tlsCa;
  }
  const assertion = readAssertion(section);
  const assertionThumb = assertion ? await pemThumbprint(assertion) : undefined;
  const privateThumb = config.privateKeyPem ? await pemThumbprint(config.privateKeyPem) : undefined;
  if (assertionThumb && privateThumb && assertionThumb === privateThumb) {
    throw new OidcError('config', 'pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own');
  }
  if (assertionThumb && dpop && assertionThumb === dpop.thumbprint) {
    throw new OidcError('config', 'pep.assertionKey is the DPoP key; the PEP needs a key of its own');
  }
  if (privateThumb && dpop && privateThumb === dpop.thumbprint) {
    throw new OidcError('config', 'the private_key_jwt key is the DPoP key; the three keys must be distinct');
  }

  const loaded = moduleOf(await loadEngine());
  // PepConfig.fromJson is absent: PepConfig is a type. The package exports fromJson and Pep.create.
  // Treating that absence as "not installed" skips the PEP after a successful import.
  const fromJson = loaded.PepConfig?.fromJson ?? loaded.fromJson;
  const create = loaded.Pep?.create ?? loaded.create;
  if (typeof fromJson !== 'function' || typeof create !== 'function') throw new OidcError('config', NOT_INSTALLED);
  const issuer = metadata.issuer || config.issuer || '';
  let engineConfig: unknown;
  try {
    engineConfig = await fromJson(section, issuer, config.clientId);
  } catch (err) {
    throw new OidcError('config', detailOf(err), { cause: err });
  }
  let engine: EnginePep;
  try {
    engine = await create(engineConfig) as EnginePep;
  } catch (err) {
    throw new OidcError('config', detailOf(err), { cause: err });
  }
  try {
    await engine.start?.();
  } catch (err) {
    throw new OidcError('config', detailOf(err), { cause: err });
  }

  const view: EmbeddedPep = {
    config() {
      const current = readConfig(engine);
      return {
        mode: modeName(current.mode),
        permitCacheMs: typeof current.permitCacheMs === 'number' ? current.permitCacheMs : undefined,
        application: current.application === undefined ? undefined : String(current.application),
      };
    },
    onPolicyEvent(payload: unknown) {
      return engine.onPolicyEvent?.(payload ?? {});
    },
    setEventStream(state: string) {
      engine.setEventStream?.(streamValue(loaded, state));
    },
    status() {
      return engine.status?.();
    },
    async start() {
      await engine.start?.();
    },
    async stop() {
      await engine.stop?.();
    },
    async decide(login, access, userinfo) {
      try {
        const properties = subjectProperties(login, userinfo);
        const user = loaded.Subject?.user ?? loaded.user;
        const subject = typeof user === 'function'
          ? user(subjectId(login), properties)
          : { id: subjectId(login), properties };
        const raw = await engine.decide?.(subject, accessOf(loaded, access));
        return decisionOf(raw);
      } catch (err) {
        // An exception is a fault, not a policy answer: Unavailable, as the package's own decide.
        return new PepDecision(false, detailOf(err), [], [], 'Unavailable');
      }
    },
  };
  return view;
}
