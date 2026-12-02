// The demo's two PEP routes when nobody is signed in. A session is 401 before any decision. The top
// bar is on the page. With no pep section the signed-in links stay off.
import assert from 'node:assert/strict';
import { type ChildProcess, spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

const SERVER = resolve(dirname(fileURLToPath(import.meta.url)), '../demo/server.ts');
const children: ChildProcess[] = [];
after(() => {
  for (const child of children) child.kill('SIGKILL');
});

function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const probe = createServer();
    probe.once('error', fail);
    probe.listen(0, '127.0.0.1', () => {
      const address = probe.address();
      probe.close(() => ok(typeof address === 'object' && address ? address.port : 0));
    });
  });
}

async function startDemo(): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'demo-pep-'));
  const port = await freePort();
  const configFile = join(dir, 'oidc.json');
  writeFileSync(configFile, JSON.stringify({
    metadataUrl: 'https://idp.test/.well-known/openid-configuration',
    client_id: 'demo',
    clientSecret: 'secret',
    redirectUri: `http://127.0.0.1:${port}/callback`,
    scopes: 'openid',
  }));
  const child = spawn(process.execPath, [SERVER], {
    env: { PATH: process.env.PATH ?? '', PORT: String(port), OIDC_CONFIG: configFile },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  children.push(child);
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${base}/healthz`)).ok) return base;
    } catch {
      // not listening yet
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('the demo did not answer /healthz');
}

describe('the demo PEP pages', () => {
  it('answers 401 when signed out and shows the top bar', async () => {
    const base = await startDemo();
    for (const path of ['/attribute-protected', '/orders/42']) {
      const response = await fetch(`${base}${path}`);
      const body = await response.text();
      assert.equal(response.status, 401, path);
      assert.match(body, /<h1>Sign in first<\/h1>/);
      assert.match(body, /<header class="topbar">/);
      assert.match(body, /<nav class="site-nav"/);
    }
    const home = await (await fetch(`${base}/`)).text();
    assert.match(home, /<header class="topbar">/);
    assert.match(home, /<nav class="site-nav"/);
    assert.doesNotMatch(home, /Attribute-protected/);
    assert.match(home, /<h1>Sign in with OpenID Connect<\/h1>/);
  });
});
