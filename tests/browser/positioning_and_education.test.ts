import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright';

async function getAvailablePort(): Promise<number> {
  const listener = createServer();
  await new Promise<void>((resolve, reject) => {
    listener.once('error', reject);
    listener.listen(0, '127.0.0.1', resolve);
  });
  const address = listener.address();
  assert.ok(address && typeof address !== 'string');
  await new Promise<void>((resolve, reject) => {
    listener.close((error) => (error ? reject(error) : resolve()));
  });
  return address.port;
}

async function startServer(): Promise<{ baseUrl: string; stop: () => Promise<void> }> {
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-pos-ui-'));
  const port = await getAvailablePort();
  const useProdDist = existsSync(join(process.cwd(), 'dist', 'index.html'));
  const child = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
    cwd: process.cwd(),
    env: {
      HOME: process.env.HOME || tmpdir(),
      PATH: process.env.PATH || '',
      PORT: String(port),
      CCK_DATA_FILE: join(dataDir, 'state.json'),
      CCK_SIGNING_SECRET: 'cck_browser_positioning_signing_32b',
      CCK_HMAC_SECRET: 'cck_browser_positioning_hmac_32bytes',
      ...(useProdDist ? { NODE_ENV: 'production' } : { CCK_DISABLE_VITE: '1' }),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout.on('data', (c: Buffer) => { logs = `${logs}${c.toString()}`.slice(-8000); });
  child.stderr.on('data', (c: Buffer) => { logs = `${logs}${c.toString()}`.slice(-8000); });
  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 30_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Server exited early:\n${logs}`);
    try {
      const r = await fetch(`${baseUrl}/api/v1/health`);
      if (r.ok) { healthy = true; break; }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  assert.ok(healthy, `Server did not become healthy:\n${logs}`);
  return {
    baseUrl,
    stop: async () => {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 200));
      await rm(dataDir, { recursive: true, force: true });
    },
  };
}

async function assertNoOverflow(page: any, label: string) {
  const overflow = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  assert.ok(
    overflow.scrollWidth <= overflow.clientWidth + 2,
    `${label}: horizontal overflow detected (${overflow.scrollWidth} > ${overflow.clientWidth})`,
  );
}

test('Mission B: Public homepage positioning, 10-step lifecycle, directory, pricing & in-app education UX', async () => {
  const server = await startServer();
  let browser: any;
  const pageErrors: string[] = [];

  try {
    const defaultExecutable = chromium.executablePath();
    const fallbackExecutable = '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell';
    const executablePath =
      process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
      (existsSync(defaultExecutable) ? defaultExecutable : existsSync(fallbackExecutable) ? fallbackExecutable : undefined);

    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const base = new URL(server.baseUrl);
    await page.route('**/*', (route: any) =>
      new URL(route.request().url()).origin === base.origin ? route.continue() : route.abort(),
    );
    page.on('pageerror', (err: any) => pageErrors.push(err.message));

    await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });

    // 1. Hero identity & promise
    await page.getByRole('heading', {
      name: /AI agents can make decisions\. CCK makes sure those decisions remain valid/i,
    }).waitFor();

    // 2. Problem section & 10-step How CCK Works + execution boundary note
    await page.getByText('An agent acts on outdated facts').waitFor();
    await page.getByText('Ten deterministic checks from agent intent to verifiable outcome').waitFor();
    await page.getByText(/Execution boundary note:/i).waitFor();

    // 3. Category comparison table
    await page.getByText('AI observability tools').waitFor();
    await page.getByText('Workflow approval tools').waitFor();

    // 4. Live Feature Directory (public mode)
    await page.getByRole('heading', { name: 'Discoverable Feature Directory' }).waitFor();
    await page.getByRole('button', { name: /Build & Test/ }).click();
    await page.getByText('Action Playground').first().waitFor();

    // 5. Transparent Pricing (live catalog)
    await page.getByText('Free & Pro Monthly — scoped per organization').waitFor();
    await page.getByText('$19').first().waitFor();

    // 6. Desktop & Mobile responsiveness
    await assertNoOverflow(page, 'Public Homepage Desktop 1440');
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(150);
    await assertNoOverflow(page, 'Public Homepage Mobile 390');
    await page.setViewportSize({ width: 1440, height: 900 });

    // 7. Quick Playground live backend call
    await page.getByRole('button', { name: 'Run Live Action Evaluation' }).click();
    await page.getByText(/DECISION:/).waitFor();

    // 8. Register & verify authenticated contextual education + directory
    await page.getByRole('button', { name: 'Create Account' }).click();
    await page.locator('input[autocomplete="name"]').fill('First Time Visitor');
    await page.locator('input[autocomplete="email"]').fill('visitor@positioning.example');
    await page.locator('input[autocomplete="new-password"]').fill('StrongPassphrase2026!');
    await page.getByRole('button', { name: 'Create My Workspace' }).click();

    await page.getByText('How CCK Protects This Workspace').waitFor();
    await page.getByRole('button', { name: 'Setup guide' }).click();
    await page.getByText('Configure first').waitFor();
    await page.getByRole('heading', { name: 'Workspace Feature Directory' }).waitFor();
    await assertNoOverflow(page, 'Authenticated Dashboard Desktop 1440');

    assert.deepEqual(pageErrors, []);
  } finally {
    await browser?.close();
    await server.stop();
  }
});
