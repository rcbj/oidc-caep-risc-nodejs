// The client libraries' AuthZEN table. The well-formed check always runs. The central-against-local
// run is scripts/live_iya_sts.py --authzen: it sets AUTHZEN_LIVE_PLAN and runs this file inside the
// image. Without that variable the live test is skipped. With it, a missing iya-pep fails the test.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { MemoryTokenStore, RelyingParty } from '../src/index.ts';
import type { Decision } from '../src/pep.ts';
import type { OidcLogin } from '../src/relying-party.ts';

const TABLE_PATH = join(dirname(fileURLToPath(import.meta.url)), 'authzen_cases.json');
const table = JSON.parse(readFileSync(TABLE_PATH, 'utf8')) as {
  applications: Record<string, { identifier: string }>;
  supportedObligations?: string[];
  cases: Array<{
    name: string;
    app: string;
    session?: string;
    login: { username?: string; claims?: Record<string, unknown> };
    access: {
      action?: string;
      type?: string;
      id?: string;
      actionProperties?: Record<string, unknown>;
      resource?: Record<string, unknown>;
      context?: Record<string, unknown>;
    };
    expect: { decision?: string; obligations?: Array<{ type?: string; properties?: Record<string, unknown> }> };
  }>;
};

function obligationsOf(list: unknown): Array<{ type: string; properties: Record<string, unknown> }> {
  const rows = Array.isArray(list) ? list : [];
  return rows.map((item) => {
    // The package's obligation names its type `kind`; the table's expectations name it `type`.
    const row = item && typeof item === 'object' ? item as { kind?: unknown; type?: unknown; properties?: unknown } : {};
    const properties = row.properties && typeof row.properties === 'object' ? row.properties as Record<string, unknown> : {};
    return { type: String(row.kind ?? row.type ?? ''), properties };
  }).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
}

function expectedOf(one: (typeof table.cases)[number]): { decision: string; obligations?: ReturnType<typeof obligationsOf> } {
  const handed = obligationsOf(one.expect.obligations);
  return handed.length ? { decision: String(one.expect.decision), obligations: handed } : { decision: String(one.expect.decision) };
}

function answerOf(decision: Decision): { decision: string; obligations?: ReturnType<typeof obligationsOf> } {
  const name = decision.kind;
  if (name !== 'Permit') return { decision: name };
  const handed = obligationsOf(decision.obligations);
  return handed.length ? { decision: 'Permit', obligations: handed } : { decision: 'Permit' };
}

describe('the AuthZEN table', () => {
  it('names each case once and each application once as a root', () => {
    assert.ok(table.cases.length >= 40, `${table.cases.length} cases`);
    const names = new Set<string>();
    for (const one of table.cases) {
      assert.equal(names.has(one.name), false, one.name);
      names.add(one.name);
      assert.ok(table.applications[one.app], one.name);
      assert.ok(['Permit', 'Deny', 'Unavailable'].includes(String(one.expect.decision)), one.name);
    }
    assert.equal(names.size, 54);
  });

  it('central equals local against a provisioned iya-sts', { timeout: 180_000, skip: process.env.AUTHZEN_LIVE_PLAN ? false : 'set AUTHZEN_LIVE_PLAN (python3 scripts/live_iya_sts.py --authzen)' }, async () => {
    const planPath = process.env.AUTHZEN_LIVE_PLAN;
    if (!planPath) throw new Error('AUTHZEN_LIVE_PLAN names the plan scripts/live_iya_sts.py --authzen wrote');
    let engine: unknown;
    try {
      const specifier = 'iya-pep';
      engine = await import(specifier);
    } catch (err) {
      throw new Error(`the iya-pep package is not installed (github:rcbj/iya-pep-nodejs#develop): ${(err as Error).message}`);
    }
    assert.ok(engine, 'iya-pep loaded');
    const plan = JSON.parse(readFileSync(planPath, 'utf8')) as {
      metadataUrl: string;
      tlsCa: string;
      supportedObligations?: string[];
      apps: Record<string, { application: string; central: { name: string; key: string }; local: { name: string; key: string } }>;
    };
    const ca = readFileSync(plan.tlsCa, 'utf8');
    const parties = new Map<string, { rp: RelyingParty; store: MemoryTokenStore }>();
    const notReady: string[] = [];
    for (const [key, app] of Object.entries(plan.apps)) {
      for (const mode of ['central', 'local'] as const) {
        const pep = app[mode];
        const store = new MemoryTokenStore();
        const rp = await RelyingParty.create({
          metadataUrl: plan.metadataUrl,
          clientId: app.application,
          clientSecret: 'unused-by-this-test',
          tokenEndpointAuthMethod: 'client_secret_basic',
          redirectUri: 'http://127.0.0.1/callback',
          tlsCa: ca,
          signals: false,
          dpop: 'never',
          pep: {
            name: pep.name,
            mode,
            assertionKey: pep.key,
            application: app.application,
            supportedObligations: plan.supportedObligations ?? table.supportedObligations ?? [],
            pollIntervalMs: 1000,
            heartbeatIntervalMs: 10000,
          },
        }, { tokenStore: store });
        const deadline = Date.now() + 60_000;
        let ready = false;
        while (Date.now() < deadline) {
          const status = rp.pep?.status() as { registered?: boolean; holdsPolicy?: boolean; lastError?: string } | undefined;
          if (status?.registered && (mode !== 'local' || status.holdsPolicy)) {
            ready = true;
            break;
          }
          await new Promise((resolve) => setTimeout(resolve, 200));
        }
        if (!ready) {
          const status = rp.pep?.status() as { lastError?: string } | undefined;
          notReady.push(`${key} ${mode}: ${status?.lastError ?? 'not ready'}`);
        }
        parties.set(`${key}:${mode}`, { rp, store });
      }
    }
    assert.deepEqual(notReady, [], `PEPs not ready: ${notReady.join('; ')}`);

    let equal = 0;
    let asExpected = 0;
    const mismatches: unknown[] = [];
    for (const [index, one] of table.cases.entries()) {
      const username = one.login.username ?? '';
      const claims: Record<string, unknown> = { ...(one.login.claims ?? {}), sub: `sub-${username}`, preferred_username: username };
      const login = {
        subject: `sub-${username}`,
        issuer: plan.metadataUrl,
        preferredUsername: username,
        claims,
        accessToken: 'access-token',
        idToken: 'id-token',
        tokenType: 'Bearer',
      } as OidcLogin;
      const access = {
        action: one.access.action ?? '',
        resourceType: one.access.type ?? '',
        resourceId: one.access.id ?? '',
        ...(one.access.actionProperties ? { actionProperties: one.access.actionProperties } : {}),
        ...(one.access.resource ? { resourceProperties: one.access.resource } : {}),
        ...(one.access.context ? { context: one.access.context } : {}),
      };
      const ask = async (slot: { rp: RelyingParty; store: MemoryTokenStore }) => {
        if (one.session === 'live' || one.session === 'ended') {
          const id = `authzen-case-${index}`;
          await slot.rp.storeSession(id, {
            subject: login.subject, issuer: login.issuer, idToken: login.idToken, claims,
            accessToken: login.accessToken, tokenType: login.tokenType, expiresAt: Date.now() + 3_600_000,
          });
          if (one.session === 'ended') {
            await slot.rp.removeSession(id);
            return slot.rp.decideSession(id, access);
          }
        }
        return slot.rp.decide(login, access);
      };
      const central = await ask(parties.get(`${one.app}:central`)!);
      const local = await ask(parties.get(`${one.app}:local`)!);
      const gotCentral = answerOf(central);
      const gotLocal = answerOf(local);
      const expected = expectedOf(one);
      if (JSON.stringify(gotCentral) === JSON.stringify(gotLocal)) equal += 1;
      if (JSON.stringify(gotCentral) === JSON.stringify(expected) && JSON.stringify(gotLocal) === JSON.stringify(expected)) asExpected += 1;
      if (JSON.stringify(gotCentral) !== JSON.stringify(gotLocal) || JSON.stringify(gotCentral) !== JSON.stringify(expected) || JSON.stringify(gotLocal) !== JSON.stringify(expected)) {
        mismatches.push({
          case: one.name, app: one.app, central: gotCentral, local: gotLocal, expected,
          centralWhy: central.why, localWhy: local.why,
        });
      }
    }
    const result = { cases: table.cases.length, centralEqualsLocal: equal, asExpected, mismatches };
    process.stdout.write(`AUTHZEN-RESULT ${JSON.stringify(result)}\n`);
    assert.deepEqual(mismatches, [], mismatches.map((row) => JSON.stringify(row)).join('\n'));
  });
});
