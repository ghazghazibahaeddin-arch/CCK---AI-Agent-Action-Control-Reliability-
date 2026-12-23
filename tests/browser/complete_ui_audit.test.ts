import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright';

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

async function startSyntheticServer() {
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-ui-audit-'));
  const port = await getAvailablePort();
  const useProdDist = existsSync(join(process.cwd(), 'dist', 'index.html'));
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', join(process.cwd(), 'server.ts')],
    {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        PORT: String(port),
        CCK_DATA_FILE: join(dataDir, 'state.json'),
        ...(useProdDist ? { NODE_ENV: 'production' } : { CCK_DISABLE_VITE: '1' }),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  let serverOutput = '';
  const capture = (c: Buffer) => {
    serverOutput = `${serverOutput}${c.toString()}`.slice(-8000);
  };
  child.stdout.on('data', capture);
  child.stderr.on('data', capture);
  const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.once('exit', (code, signal) => resolve({ code, signal }));
  });
  const baseUrl = `http://127.0.0.1:${port}`;

  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`UI audit server exited early:\n${serverOutput}`);
    }
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) break;
    } catch {
      await pause(200);
    }
  }
  const health = await fetch(`${baseUrl}/health`).catch(() => null);
  assert.ok(health?.ok, `UI audit server did not become healthy:\n${serverOutput}`);

  return {
    baseUrl,
    stop: async () => {
      child.kill('SIGTERM');
      const stopped = await Promise.race([exit.then(() => true), pause(5_000).then(() => false)]);
      if (!stopped) {
        child.kill('SIGKILL');
        await exit;
      }
      await rm(dataDir, { recursive: true, force: true });
    },
  };
}

test('real browser UI/UX interactive workflows, URL routing, reload persistence, Back/Forward, and cross-section state sync', { timeout: 150_000 }, async () => {
  const server = await startSyntheticServer();
  const base = new URL(server.baseUrl);
  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const unexpectedResponses: string[] = [];

  try {
    const fallbackExecutable = '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell';
    const defaultExecutable = chromium.executablePath();
    const executablePath =
      process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
      (existsSync(defaultExecutable)
        ? defaultExecutable
        : existsSync(fallbackExecutable)
        ? fallbackExecutable
        : undefined);

    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });

    await page.route('**/*', (route) => {
      if (new URL(route.request().url()).origin !== base.origin) {
        return route.abort();
      }
      return route.continue();
    });
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });
    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('response', (res) => {
      const path = new URL(res.url()).pathname;
      const status = res.status();
      if (new URL(res.url()).origin === base.origin && status >= 500) {
        if (!(status === 503 && path === '/api/v1/billing/checkout')) {
          unexpectedResponses.push(`${status} ${path}`);
        }
      }
    });

    // 1. Register persistent user (org_owner / supervisor)
    await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: 'Create Account' }).click();
    await page.locator('input[autocomplete="name"]').fill('Audit UI Engineer');
    await page.locator('input[autocomplete="email"]').fill('ui-audit@example.com');
    await page.locator('input[autocomplete="new-password"]').fill('StrongPassphrase123!');
    await page.getByRole('button', { name: 'Create My Workspace' }).click();
    await page.getByRole('heading', { name: 'Connect Your First Autonomous Agent' }).waitFor();

    // 2. Direct URL Navigation + Reload Persistence + Browser Back/Forward (Defect #1 fix verification)
    await page.goto(`${server.baseUrl}/?section=actiongate`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Live Action Gate Console' }).waitFor();

    const nav = page.locator('aside nav').first();
    await nav.getByRole('button', { name: 'Facts, Evidence & Conflicts', exact: false }).click();
    await page.getByRole('heading', { name: 'Facts & Evidence Registry' }).waitFor();
    assert.match(page.url(), /\?section=facts/);

    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Facts & Evidence Registry' }).waitFor();

    await page.goBack({ waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Live Action Gate Console' }).waitFor();

    await page.goForward({ waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: 'Facts & Evidence Registry' }).waitFor();

    // 3. Create Fact via Modal + Bind Dependency via Modal + Evaluate Action Gate ALLOW + Inspect Receipt + Human Approval Queue
    await page.getByRole('button', { name: 'Record Fact' }).click();
    await page.getByRole('heading', { name: 'Record New Grounded Fact' }).waitFor();
    const factModal = page.locator('form').filter({ hasText: 'Save Fact' });
    await factModal.locator('input[placeholder*="order:1099"]').fill('order:1099');
    await factModal.locator('input[placeholder*="status"]').fill('status');
    await factModal.locator('input[placeholder*="paid"]').fill('paid');
    await factModal.getByRole('button', { name: 'Save Fact' }).click();
    await page.getByText('Fact recorded successfully in the Grounded Registry.').waitFor();

    await nav.getByRole('button', { name: 'Dependency Graph', exact: false }).click();
    await page.getByRole('button', { name: 'Bind Dependency' }).click();
    await page.locator('input[placeholder*="logistics.ship"]').fill('logistics.ship');
    await page.locator('input[placeholder*="order:1099"]').fill('order:1099');
    await page.locator('input[placeholder*="status"]').fill('status');
    await page.getByRole('button', { name: 'Save Dependency' }).click();
    await page.getByText('VALID (Action Permitted)').first().waitFor();

    await nav.getByRole('button', { name: 'Action Gate', exact: false }).click();
    await page.getByRole('button', { name: 'Execute via Gateway Proxy' }).isDisabled();
    await page.getByRole('button', { name: /Shipment \(order:1099\)/ }).click();
    await page.getByRole('button', { name: 'Evaluate Action' }).click();
    await page.getByText('ALLOW', { exact: true }).first().waitFor();
    await page.getByRole('button', { name: /Inspect Receipt/ }).click();
    await page.getByRole('heading', { name: 'CCK DECISION RECEIPT' }).waitFor();
    await page.keyboard.press('Escape');

    // Trigger REQUIRE_APPROVAL preset and approve in Approval Queue (Defect #2 verification)
    await page.getByRole('button', { name: /systemctl stop/ }).click();
    await page.getByRole('button', { name: 'Evaluate Action' }).click();
    await page.getByText('REQUIRE_APPROVAL', { exact: true }).first().waitFor();

    await nav.getByRole('button', { name: 'Approval Queue', exact: false }).click();
    await page.getByRole('button', { name: 'Sign & Approve' }).first().click();
    await page.getByText('Queue Empty').waitFor();

    // 4. Policy Studio Quick Firewall Test on BLOCK decision (Defect #6 fix verification)
    await nav.getByRole('button', { name: 'Policy Studio & CI Gate', exact: false }).click();
    await page.getByRole('heading', { name: /Programmable Policy Firewall/ }).waitFor();
    await page.getByRole('button', { name: 'Add Policy Rule to Action Gate' }).click();
    await page.getByText('Custom Firewall Policy created and synced with Action Gate.').waitFor();
    await page.getByRole('button', { name: 'Evaluate via Action Gate' }).click();
    await page.locator('span.text-rose-400', { hasText: /^BLOCK$/ }).waitFor();

    // 5. Connect Agent Hub live MCP + SDK probes
    await nav.getByRole('button', { name: 'Connect & MCP Gateway', exact: false }).click();
    await page.getByRole('button', { name: 'Mint Key & Load' }).click();
    await page.getByRole('button', { name: 'Test MCP Connection' }).click();
    await page.getByText(/MCP connected & verified/).waitFor();
    await page.getByRole('button', { name: 'SDK Integration' }).click();
    await page.getByRole('button', { name: 'Run Live SDK Check' }).click();
    await page.getByText(/SDK endpoints verified live/).waitFor();

    // 6. Organizations & Team secure invitation verification (no plaintext password field)
    await nav.getByRole('button', { name: 'Organizations & Team', exact: false }).click();
    assert.equal(await page.locator('input[placeholder="Min 6 chars"]').count(), 0);
    await page.locator('input[placeholder="secops@company.com"]').fill('invited-ui@company.com');
    await page.locator('input[placeholder="Security Admin"]').fill('Invited Reviewer');
    await page.getByRole('button', { name: 'Send Invite' }).click();
    await page.getByText(/One-time invite link generated/).waitFor();

    // 7. Billing view check (Defect #5 fix) + checkout CTA works or surfaces explicit fail-closed Whop config error
    await nav.getByRole('button', { name: 'Billing & Plans', exact: false }).click();
    await page.getByRole('button', { name: /Upgrade to Pro Monthly/ }).click();
    await page.getByText(/Whop checkout session created|WHOP_API_KEY is not configured/).first().waitFor();

    // 8. Mobile 360x800 layout check across key interactive sections
    await page.setViewportSize({ width: 360, height: 800 });
    for (const sec of ['overview', 'actiongate', 'facts', 'policystudio', 'billing', 'playground', 'github_impact', 'causal_room']) {
      await page.goto(`${server.baseUrl}/?section=${sec}`, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(250);
      const dims = await page.evaluate(() => ({
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));
      assert.equal(dims.clientWidth, 360);
      assert.equal(dims.scrollWidth, 360, `Mobile overflow detected on ?section=${sec}: scrollWidth=${dims.scrollWidth}`);
    }

    assert.deepEqual(unexpectedResponses, []);
    assert.deepEqual(pageErrors, []);
    const filteredConsole = consoleErrors.filter(
      (m) =>
        !m.startsWith('Failed to load resource: net::ERR_') &&
        !m.includes('status of 403') &&
        !m.includes('status of 503')
    );
    assert.deepEqual(filteredConsole, []);
  } finally {
    await browser?.close();
    await server.stop();
  }
});
