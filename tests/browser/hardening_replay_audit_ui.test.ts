import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium, type Page } from 'playwright';

const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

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
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-hardening-ui-'));
  const port = await getAvailablePort();
  const useProdDist = existsSync(join(process.cwd(), 'dist', 'index.html'));
  const child = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
    cwd: process.cwd(),
    env: {
      HOME: process.env.HOME || tmpdir(),
      PATH: process.env.PATH || '',
      PORT: String(port),
      CCK_DATA_FILE: join(dataDir, 'state.json'),
      CCK_SIGNING_SECRET: 'cck_browser_hardening_signing_32bytes',
      CCK_HMAC_SECRET: 'cck_browser_hardening_hmac_32bytes',
      ...(useProdDist ? { NODE_ENV: 'production' } : { CCK_DISABLE_VITE: '1' }),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout.on('data', (c: Buffer) => {
    logs = `${logs}${c.toString()}`.slice(-8000);
  });
  child.stderr.on('data', (c: Buffer) => {
    logs = `${logs}${c.toString()}`.slice(-8000);
  });
  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 30_000;
  let healthy = false;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error(`Server exited early:\n${logs}`);
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) {
        healthy = true;
        break;
      }
    } catch {
      await pause(200);
    }
  }
  if (!healthy) {
    child.kill('SIGTERM');
    await rm(dataDir, { recursive: true, force: true });
    throw new Error(`Server failed healthcheck:\n${logs}`);
  }
  return {
    baseUrl,
    stop: async () => {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await new Promise<void>((r) => {
          child.once('exit', () => r());
          setTimeout(r, 2000);
        });
      }
      await rm(dataDir, { recursive: true, force: true });
    },
  };
}

function getChromiumExecutable(): string | undefined {
  const fallback = '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell';
  const def = chromium.executablePath();
  return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || (existsSync(def) ? def : existsSync(fallback) ? fallback : undefined);
}

async function assertNoHorizontalOverflow(page: Page, expectedWidth: number, label: string) {
  const { clientWidth, scrollWidth } = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  assert.equal(clientWidth, expectedWidth, `${label}: expected viewport ${expectedWidth}, got ${clientWidth}`);
  assert.equal(scrollWidth, clientWidth, `${label}: horizontal overflow at ${expectedWidth}px (scrollWidth=${scrollWidth})`);
}

test('Playwright UI audit: Audit Chain full-history rewrite protection + separated Historical Replay & Current-State Drift UI', { timeout: 120_000 }, async () => {
  const server = await startServer();
  const base = new URL(server.baseUrl);
  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const server500: string[] = [];

  try {
    const executablePath = getChromiumExecutable();
    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();

    await page.route('**/*', (route) => {
      if (new URL(route.request().url()).origin !== base.origin) return route.abort();
      return route.continue();
    });
    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('pageerror', (e) => pageErrors.push(e.message));
    page.on('response', (res) => {
      if (res.status() >= 500 && new URL(res.url()).origin === base.origin) {
        server500.push(`${res.status()} ${new URL(res.url()).pathname}`);
      }
    });

    // Register via UI
    await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: 'Create Account' }).first().click();
    await page.getByRole('heading', { name: 'Create a New Account' }).waitFor();
    await page.locator('input[autocomplete="name"]').fill('Hardening QA Owner');
    await page.locator('input[autocomplete="email"]').fill('hardening-qa@example.com');
    await page.locator('input[autocomplete="new-password"]').fill('StrongHardeningPass123!');
    await page.getByRole('button', { name: 'Create My Workspace' }).click();
    await page.getByRole('heading', { name: 'Workspace Setup & Guided Activation' }).waitFor();

    // Seed grounded entity, fact, dependency, evaluate ALLOW, then mutate fact to trigger drift
    const seededReceiptId = await page.evaluate(async () => {
      const h = { 'Content-Type': 'application/json' };
      await fetch('/api/v1/entities', {
        method: 'POST',
        headers: h,
        credentials: 'include',
        body: JSON.stringify({ entity_id: 'order:ui1', entity_type: 'order', display_name: 'UI Order 1' }),
      });
      await fetch('/api/v1/facts', {
        method: 'POST',
        headers: h,
        credentials: 'include',
        body: JSON.stringify({ entity_id: 'order:ui1', field_name: 'status', value: 'paid', source: 'stripe', source_sequence: 1, ttl_seconds: 600 }),
      });
      await fetch('/api/v1/dependencies', {
        method: 'POST',
        headers: h,
        credentials: 'include',
        body: JSON.stringify({ action_capability: 'orders.ship', required_fact_entity: 'order:ui1', required_fact_field: 'status', max_age_seconds: 600 }),
      });
      const evalRes = await fetch('/api/v1/actions/evaluate', {
        method: 'POST',
        headers: h,
        credentials: 'include',
        body: JSON.stringify({ capability: 'orders.ship', target: 'ship.label', entity_id: 'order:ui1', parameters: { order: 'ui1' } }),
      });
      const evalData = await evalRes.json();
      await fetch('/api/v1/facts', {
        method: 'POST',
        headers: h,
        credentials: 'include',
        body: JSON.stringify({ entity_id: 'order:ui1', field_name: 'status', value: 'refunded', source: 'stripe', source_sequence: 2 }),
      });
      return String(evalData?.receipt?.receipt_id || evalData?.receipt_id || '');
    });
    assert.ok(seededReceiptId.startsWith('rcpt-'), `Expected seeded receipt_id, got ${seededReceiptId}`);

    // Check Audit Ledger History Rewrite Protection UI
    await page.goto(`${server.baseUrl}/?section=audit`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: 'Verify Chain Integrity' }).click();
    await page.getByText(/Cryptographic hash chain verified/).waitFor();
    await page.getByText(/Full-History Rewrite Protection \(Ed25519 Anchor\): VERIFIED/).waitFor();
    await assertNoHorizontalOverflow(page, 1440, 'Audits Desktop');

    // Check Replay & Recovery view with separated Historical Replay & Current-State Drift Analysis
    await page.goto(`${server.baseUrl}/?section=replay`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Historical Replay vs. Current-State Causal Drift Analysis' }).waitFor();
    const receiptInput = page.locator('input[placeholder="rcpt-..."]');
    if ((await receiptInput.inputValue()) !== seededReceiptId) {
      await receiptInput.fill(seededReceiptId);
    }

    // 1. Historical Replay ONLY
    await page.getByRole('button', { name: 'Verify Historical Replay' }).click();
    await page.getByTestId('historical-replay-card').waitFor();
    await page.getByTestId('causal-drift-skipped-card').waitFor();
    await page.getByTestId('historical-replay-card').getByText('SNAPSHOT VERIFIED').waitFor();

    // 2. Current-State Drift Analysis
    await page.getByRole('button', { name: 'Analyze Current-State Drift' }).click();
    await page.getByTestId('causal-drift-card').waitFor();
    await page.getByTestId('causal-drift-card').getByText('CAUSAL DRIFT DETECTED').waitFor();
    await assertNoHorizontalOverflow(page, 1440, 'Replay & Drift Desktop');

    // 3. Receipt Detail Modal -> separated ReceiptCausalChainPanel controls
    await page.goto(`${server.baseUrl}/?section=receipts`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: 'Inspect Receipt' }).first().click();
    await page.getByRole('button', { name: 'Verify Historical Replay' }).click();
    await page.getByTestId('panel-historical-replay').waitFor();
    await page.getByTestId('panel-drift-skipped').waitFor();
    await page.getByRole('button', { name: 'Analyze Current-State Drift' }).click();
    await page.getByTestId('panel-causal-drift').waitFor();
    await page.getByTestId('panel-causal-drift').getByText('DRIFT DETECTED').waitFor();
    await page.getByRole('button', { name: 'Close modal' }).click();
    await assertNoHorizontalOverflow(page, 1440, 'Receipts Modal Desktop');

    // 4. Register an agent and verify AgentPlaygroundModal live scenarios + real SDK snippets
    await page.evaluate(async () => {
      const projects = await (await fetch('/api/v1/projects', { credentials: 'include' })).json();
      const projectId = Array.isArray(projects) && projects[0]?.project_id ? projects[0].project_id : '';
      await fetch('/api/v1/agents', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          project_id: projectId,
          name: 'PlaywrightGuardBot',
          framework: 'openai',
          target_capability: 'orders.refund',
          target_resource: 'order:cust_1099',
        }),
      });
    });
    await page.goto(`${server.baseUrl}/?section=agents`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: 'Playground & SDK' }).first().click();
    await page.getByRole('button', { name: /Metadata SSRF/i }).click();
    await page.getByRole('button', { name: 'Evaluate Action Gate' }).click();
    await page.getByText('VERDICT: BLOCK').waitFor();
    await page.getByRole('button', { name: 'Integration Code' }).click();
    await page.getByText(/from cck_sdk import CCKClient, AgentAction, AgentIdentity/).waitFor();
    await page.getByRole('button', { name: 'typescript' }).click();
    await page.getByText(/import \{ CCKClient \} from '\.\/packages\/cck-ts-sdk\/dist\/index\.js'/).waitFor();
    await page.getByRole('button', { name: 'Close modal' }).click();
    await assertNoHorizontalOverflow(page, 1440, 'Agents Playground Desktop');

    // 5. Verify key navigation routes across desktop and mobile viewports
    for (const sec of ['playground', 'github_impact', 'causal_room', 'diagnostics', 'settings']) {
      await page.setViewportSize({ width: 1440, height: 900 });
      await page.goto(`${server.baseUrl}/?section=${sec}`, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(150);
      await assertNoHorizontalOverflow(page, 1440, `${sec} Desktop`);

      await page.setViewportSize({ width: 360, height: 800 });
      await page.waitForTimeout(150);
      await assertNoHorizontalOverflow(page, 360, `${sec} Mobile`);
    }

    assert.deepEqual(server500, []);
    assert.deepEqual(pageErrors, []);
    const badConsole = consoleErrors.filter((c) => !c.startsWith('Failed to load resource: net::ERR_'));
    assert.deepEqual(badConsole, []);
  } finally {
    await browser?.close();
    await server.stop();
  }
});
