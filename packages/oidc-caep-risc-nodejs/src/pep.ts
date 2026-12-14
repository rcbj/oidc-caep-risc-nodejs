// The embedded iya-sts PEP. The PEP is the iya-pep package; this module only wires it. It is loaded
// by RelyingParty.create when the configuration has a pep section, and not otherwise. iya-pep is an
// optional peer dependency, pinned to a commit (IYA_PEP_PACKAGE): a process with no pep section
// does not need it installed, and a pep section without it is refused at create. pdpUrl defaults to
// the provider's issuer and application to clientId. The PEP's key must differ from the
// private_key_jwt key and the DPoP key (RFC 7638 thumbprints), as in oidc-caep-risc-rust.
//
// Only types are imported from iya-pep here, and none reaches the published declarations, so
// neither loading this module nor type-checking against this library needs the package. The
// package itself is imported with a non-literal specifier when a PEP is built.

import type * as IyaPep from 'iya-pep';
import type { ResolvedConfig } from './config.ts';
import type { DpopSigner } from './dpop.ts';
import { JwsSigningKey } from './signing-key.ts';
import { OidcError } from './errors.ts';
import type { ProviderMetadata } from './discovery.ts';
import { subjectId, subjectProperties, type PepLogin } from './pep-subject.ts';

/** A JSON value, as iya-pep's `Json`. */
export type PepJson = null | boolean | number | string | PepJson[] | { [key: string]: PepJson };

/** An obligation or advice: iya-pep's `Obligation`. */
export interface Obligation {
  id: string;
  /** The Obligations Profile type, or `custom`; for an XACML advice, its id. */
  kind: string;
  properties: { [key: string]: PepJson };
}

/**
 * The decision: iya-pep's `Decision`. Every decision this library returns IS the package's
 * instance; this is its type, written out so that the published declarations do not need the
 * optional package, and held to the package's own by test/decision-shape.ts (`npm test` fails if
 * they differ). `kind` is `Permit`, `Deny` or `Unavailable`; `httpStatus()` is 200 only for a Permit.
 */
export interface Decision {
  readonly kind: 'Permit' | 'Deny' | 'Unavailable';
  readonly obligations: Obligation[];
  readonly advice: Obligation[];
  readonly why: string;
  isPermit(): boolean;
  httpStatus(): number;
}

/** {@link Decision}, under this library's earlier name. */
export type PepDecision = Decision;

/** The iya-pep commit this library is built and tested with, and the install that enables the PEP. */
export const IYA_PEP_PACKAGE = 'github:rcbj/iya-pep-nodejs#47d94f54c4b6c31f3368900c28b9b0f835dccfd2';

/** The refusal of a pep section when iya-pep is not installed. */
export const PEP_NOT_INSTALLED =
  `pep is configured, and the iya-pep package is not installed; install it to enable the embedded PEP: npm install ${IYA_PEP_PACKAGE}`;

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
  /** The RFC 7638 thumbprint of the PEP's own key. */
  keyThumbprint(): string;
  onPolicyEvent(payload: unknown): unknown;
  setEventStream(state: string): void;
  status(): unknown;
  start(): Promise<void>;
  stop(): Promise<void>;
  decide(login: PepLogin, access: AccessRequest, userinfo?: Record<string, unknown>): Promise<Decision>;
}

type PepModule = typeof IyaPep;
type Json = Parameters<typeof IyaPep.fromJson>[0];

function detailOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

let loading: Promise<PepModule> | undefined;

/** iya-pep, imported once. A missing package is the config error {@link PEP_NOT_INSTALLED}. */
function loadPepPackage(): Promise<PepModule> {
  // A non-literal specifier, so nothing resolves iya-pep until a PEP is built.
  const specifier = 'iya-pep';
  loading ??= (import(specifier) as Promise<PepModule>).catch((err: unknown) => {
    loading = undefined;
    if ((err as { code?: string }).code === 'ERR_MODULE_NOT_FOUND') {
      throw new OidcError('config', PEP_NOT_INSTALLED, { cause: err });
    }
    throw new OidcError('config', `iya-pep could not be loaded: ${detailOf(err)}`, { cause: err });
  });
  return loading;
}

/**
 * A Deny or Unavailable this library makes without asking the PEP: iya-pep's own when the package
 * can be loaded, else (no pep section and no package) an object of exactly its shape.
 */
export async function madeDecision(kind: 'Deny' | 'Unavailable', why: string): Promise<Decision> {
  try {
    const mod = await loadPepPackage();
    return kind === 'Deny' ? mod.Decision.deny(why) : mod.Decision.unavailable(why);
  } catch {
    return Object.freeze({
      kind,
      why,
      obligations: [],
      advice: [],
      isPermit: () => false,
      httpStatus: () => 403,
    }) satisfies Decision;
  }
}

function accessOf(mod: PepModule, request: AccessRequest): IyaPep.Access {
  const item = mod.access(request.action, request.resourceType, request.resourceId);
  if (request.actionProperties) item.actionProperties = request.actionProperties as IyaPep.Access['actionProperties'];
  if (request.resourceProperties) item.resourceProperties = request.resourceProperties as IyaPep.Access['resourceProperties'];
  if (request.context) item.context = request.context as IyaPep.Access['context'];
  return item;
}

/**
 * Builds and starts the PEP from the configuration's pep section, or returns null when there is
 * none. Refuses a section that is not an object, a missing iya-pep, and a PEP key that is the
 * private_key_jwt key or the DPoP key. The keys are compared after the PEP is created, against its
 * own thumbprint, and a refused PEP is never started.
 */
export async function buildEmbeddedPep(config: ResolvedConfig, metadata: ProviderMetadata, dpop: DpopSigner | undefined): Promise<EmbeddedPep | null> {
  if (config.pep == null) return null;
  if (typeof config.pep !== 'object' || Array.isArray(config.pep)) throw new OidcError('config', 'pep must be an object');
  const section: Record<string, unknown> = { ...config.pep };
  if (!Object.hasOwn(section, 'signals')) section.signals = config.signals !== false;
  if (!Object.hasOwn(section, 'tlsCa') && typeof config.tlsCa === 'string' && config.tlsCa.includes('-----BEGIN')) {
    section.tlsCa = config.tlsCa;
  }

  const mod = await loadPepPackage();
  const issuer = metadata.issuer || config.issuer || '';
  let engine: IyaPep.Pep;
  try {
    engine = mod.create(mod.fromJson(section as Json, issuer, config.clientId));
  } catch (err) {
    throw new OidcError('config', detailOf(err), { cause: err });
  }

  // Against the created PEP's own thumbprint, with the package's helper, as Rust's pep.rs does.
  const pepKey = engine.keyThumbprint();
  // RFC 7638 thumbprints from this library's own key loader, which reads every key type it signs with.
  const privateThumb = config.privateKeyPem ? JwsSigningKey.fromText(config.privateKeyPem).thumbprint : undefined;
  if (privateThumb && privateThumb === pepKey) {
    throw new OidcError('config', 'pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own');
  }
  if (dpop && dpop.thumbprint === pepKey) {
    throw new OidcError('config', 'pep.assertionKey is the DPoP key; the PEP needs a key of its own');
  }
  if (privateThumb && dpop && privateThumb === dpop.thumbprint) {
    throw new OidcError('config', 'the private_key_jwt key is the DPoP key; the three keys must be distinct');
  }

  try {
    await engine.start();
  } catch (err) {
    throw new OidcError('config', detailOf(err), { cause: err });
  }

  const view: EmbeddedPep = {
    config() {
      const current = engine.config;
      return { mode: current.mode, permitCacheMs: current.permitCacheMs, application: current.application };
    },
    keyThumbprint() {
      return engine.keyThumbprint();
    },
    onPolicyEvent(payload: unknown) {
      return engine.onPolicyEvent((payload ?? {}) as Json);
    },
    setEventStream(state: string) {
      engine.setEventStream(state as IyaPep.EventStream);
    },
    status() {
      return engine.status();
    },
    async start() {
      await engine.start();
    },
    async stop() {
      await engine.stop();
    },
    async decide(login, access, userinfo) {
      try {
        const subject = mod.user(subjectId(login), subjectProperties(login, userinfo) as IyaPep.Subject['properties']);
        return await engine.decide(subject, accessOf(mod, access));
      } catch (err) {
        // An exception is a fault, not a policy answer: Unavailable, as the package's own decide.
        return mod.Decision.unavailable(detailOf(err));
      }
    },
  };
  return view;
}
