import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { existsSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright';

const sections = [
  'Overview',
  'Action Playground',
  'Pre-Flight Simulator',
  'Testing Labs & Benchmark',
  'Doctor & Trust Registry',
  'Connect & MCP Gateway',
  'Facts, Evidence & Conflicts',
  'Dependency Graph',
  'Policy Studio & CI Gate',
  'Contracts & Mandates',
  'Runtime Budgets',
  'Runtime & Data Guard',
  'Action Gate',
  'Approval Queue',
  'AI Agents',
  'Incidents & Replay Packs',
  'Causal Room',
  'Kill Switch & Breakers',
  'Receipts & Proofs',
  'Audit Ledger',
  'Replay & Recovery',
  'Skills & Evaluations',
  'Organizations & Team',
  'Projects',
  'API Keys',
  'GitHub Change Impact',
  'Billing & Plans',
  'Settings',
  'Diagnostics & Health',
];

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

async function startSyntheticServer(options?: { productionDist?: boolean }) {
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-browser-'));
  const port = await getAvailablePort();
  const useProdDist = Boolean(options?.productionDist && existsSync(join(process.cwd(), 'dist', 'index.html')));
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
  const captureOutput = (chunk: Buffer) => {
    serverOutput = `${serverOutput}${chunk.toString()}`.slice(-8000);
  };
  child.stdout.on('data', captureOutput);
  child.stderr.on('data', captureOutput);
  const exit = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) => {
    child.once('exit', (code, signal) => resolve({ code, signal }));
  });
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      if (child.exitCode !== null) {
        throw new Error(`Synthetic CCK server exited early:\n${serverOutput}`);
      }
      try {
        const response = await fetch(`${baseUrl}/health`);
        if (response.ok) break;
      } catch {
        await pause(200);
      }
    }
    const health = await fetch(`${baseUrl}/health`).catch(() => null);
    assert.ok(health?.ok, `Synthetic CCK server did not become healthy:\n${serverOutput}`);
  } catch (error) {
    child.kill('SIGTERM');
    await Promise.race([exit, pause(5_000)]);
    await rm(dataDir, { recursive: true, force: true });
    throw error;
  }

  return {
    baseUrl,
    diagnostics: () => serverOutput,
    exitStatus: () => ({ code: child.exitCode, signal: child.signalCode }),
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

test('real browser: anonymous session, restored sandbox, and all navigation sections at desktop/mobile', { timeout: 120_000 }, async (t) => {
  const server = await startSyntheticServer();
  const base = new URL(server.baseUrl);
  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const failedResponses: string[] = [];
  const failedRequests: string[] = [];
  const failedExternalRequests: string[] = [];
  const blockedExternalOrigins = new Set<string>();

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
    const page = await browser.newPage({ viewport: { width: 360, height: 800 } });
    await page.route('**/*', (route) => {
      if (new URL(route.request().url()).origin !== base.origin) {
        blockedExternalOrigins.add(new URL(route.request().url()).origin);
        return route.abort();
      }
      return route.continue();
    });
    page.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });
    page.on('pageerror', (error) => pageErrors.push(error.message));
    page.on('response', (response) => {
      if (response.status() >= 400 && new URL(response.url()).origin === base.origin) {
        failedResponses.push(`${response.status()} ${new URL(response.url()).pathname}`);
      }
    });
    page.on('requestfailed', (request) => {
      const requestUrl = new URL(request.url());
      if (requestUrl.origin === base.origin) {
        failedRequests.push(
          `${request.method()} ${requestUrl.pathname}: ${request.failure()?.errorText || 'unknown'}`
        );
      } else {
        failedExternalRequests.push(
          `${requestUrl.origin}: ${request.failure()?.errorText || 'unknown'}`
        );
      }
    });

    await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
    const anonymousSessionResponse = await page.request.get(`${server.baseUrl}/api/v1/auth/session`);
    const anonymousSession = await anonymousSessionResponse.json();
    const privateAuthResponse = await page.request.get(`${server.baseUrl}/api/v1/auth/me`);
    assert.equal(anonymousSessionResponse.status(), 200);
    assert.equal(anonymousSession.authenticated, false);
    assert.equal(privateAuthResponse.status(), 401);

    // Verify Google sign-in is completely removed and email-only + Show Password + Forgot Password work
    await page.getByRole('heading', { name: 'Sign In to Your Account' }).waitFor();
    assert.equal(await page.getByRole('button', { name: /Google/i }).count(), 0);
    const emailInput = page.locator('input[type="email"]');
    await emailInput.waitFor();
    assert.equal(await emailInput.count(), 1);

    const passwordInput = page.locator('input[autocomplete="current-password"]');
    await passwordInput.fill('SecretTest123!');
    assert.equal(await passwordInput.getAttribute('type'), 'password');
    await page.getByRole('button', { name: 'Show password' }).click();
    assert.equal(await passwordInput.getAttribute('type'), 'text');
    await page.getByRole('button', { name: 'Hide password' }).click();
    assert.equal(await passwordInput.getAttribute('type'), 'password');

    const forgotBtn = page.getByRole('button', { name: 'Forgot password?' });
    const signInBtn = page.getByRole('button', { name: 'Sign In', exact: true });
    const pwBox = await passwordInput.boundingBox();
    const forgotBox = await forgotBtn.boundingBox();
    const signInBox = await signInBtn.boundingBox();
    assert.ok(pwBox && forgotBox && signInBox, 'Password input, Forgot password? link, and Sign In button must have bounding boxes');
    assert.ok(
      forgotBox.y >= pwBox.y + pwBox.height - 2 && forgotBox.y < signInBox.y,
      `Forgot password? (y=${forgotBox.y}) must appear directly below the password input (bottom=${pwBox.y + pwBox.height}) and above Sign In (y=${signInBox.y})`
    );

    await forgotBtn.click();
    await page.getByRole('heading', { name: 'Reset Your Password' }).waitFor();
    await page.locator('input[type="email"]').fill('reset-check@example.com');
    await page.getByRole('button', { name: 'Send Reset Instructions' }).click();
    await page.getByText(/Recovery request recorded|password reset instructions/i).waitFor();
    await page.getByRole('button', { name: 'Back to Sign In' }).click();
    await page.getByRole('heading', { name: 'Sign In to Your Account' }).waitFor();

    await page.getByRole('button', { name: 'Launch Isolated Sandbox' }).click();
    await page.getByText('Isolated Sandbox Mode', { exact: false }).waitFor();
    assert.equal(await page.getByRole('button', { name: /Google/i }).count(), 0);

    await page.getByRole('button', { name: /Account \(/ }).click();
    assert.equal(await page.getByRole('button', { name: /Google/i }).count(), 0);
    await page.getByText('Save Sandbox Workspace to Email Account').waitFor();
    await page.getByText('Session Expires:').waitFor();
    await page.getByRole('button', { name: 'Switch to Persistent Email Account' }).waitFor();
    await page.getByRole('textbox', { name: 'Display name', exact: true }).fill('Browser Sandbox Profile');
    await page.getByRole('textbox', { name: 'Email', exact: true }).fill('browser-profile@example.com');
    await page.getByRole('button', { name: 'Save Profile' }).click();
    await page.getByText('Browser Sandbox Profile', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Close modal' }).click();

    const nav = page.locator('aside nav').first();
    assert.equal(await nav.locator('button').count(), sections.length);

    const menuToggle = page.getByRole('button', { name: 'Toggle menu' });
    await menuToggle.focus();
    await page.keyboard.press('Enter');
    await nav.getByRole('button', { name: sections[0], exact: false }).waitFor();
    await nav.getByRole('button', { name: sections[0], exact: false }).click();
    assert.equal(await page.locator('aside').isVisible(), false);

    const checkMobileLayout = async (section: string) => {
      const { clientWidth, scrollWidth } = await page.evaluate(() => ({
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));
      assert.equal(clientWidth, 360);
      assert.equal(
        scrollWidth,
        clientWidth,
        `${section}: mobile page must not overflow horizontally (scroll width ${scrollWidth}).`
      );
    };

    for (const section of sections) {
      await page.getByRole('button', { name: 'Toggle menu' }).click();
      await nav.getByRole('button', { name: section, exact: false }).click();
      await page.waitForTimeout(250);
      assert.equal(await page.locator('aside').isVisible(), false, `${section}: mobile menu should close after navigation`);
      await checkMobileLayout(section);
    }

    try {
      await page.reload({ waitUntil: 'domcontentloaded' });
    } catch (error) {
      const health = await fetch(`${server.baseUrl}/health`)
        .then((response) => `HTTP ${response.status}`)
        .catch((healthError: unknown) => `unavailable (${String(healthError)})`);
      throw new Error(
        `Browser reload failed; health=${health}; child=${JSON.stringify(server.exitStatus())}; logs:\n${server.diagnostics()}\n${String(error)}`
      );
    }
    await page.getByText('Isolated Sandbox Mode', { exact: false }).waitFor();
    const restoredSession = await page.evaluate(async () => {
      const response = await fetch('/api/v1/auth/session', { credentials: 'include' });
      return { status: response.status, body: await response.json() };
    });
    assert.equal(restoredSession.status, 200);
    assert.equal(restoredSession.body.authenticated, true);

    await page.setViewportSize({ width: 1440, height: 900 });
    assert.equal(await nav.locator('button').count(), sections.length);
    for (const section of sections) {
      await nav.getByRole('button', { name: section, exact: false }).click();
      await page.waitForTimeout(120);
      const { clientWidth, scrollWidth } = await page.evaluate(() => ({
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));
      assert.equal(clientWidth, 1440);
      assert.equal(scrollWidth, clientWidth, `${section}: desktop page must not overflow horizontally.`);
    }

    // Verify Command Palette via Ctrl+K on desktop & navigate to Testing Labs Benchmark
    await page.keyboard.press('Control+k');
    await page.getByRole('dialog', { name: 'Quick command palette' }).waitFor();
    await page.getByLabel('Command palette search').fill('Benchmark');
    await page.keyboard.press('Enter');
    await page.getByRole('button', { name: 'Benchmark', exact: true }).waitFor();

    // Verify Connect & MCP Gateway vendor webhook adapter (Stripe)
    await nav.getByRole('button', { name: 'Connect & MCP Gateway', exact: false }).click();
    await page.getByRole('button', { name: 'MCP & Webhooks', exact: true }).click();
    await page.getByRole('button', { name: 'Stripe', exact: true }).click();
    await page.getByRole('button', { name: 'Send Live stripe Webhook' }).click();
    await page.getByText(/✓ Ingested Evidence \(stripe\):/).waitFor();

    // Verify Command Palette layout safety on mobile 360px
    await page.setViewportSize({ width: 360, height: 800 });
    await page.keyboard.press('Control+k');
    await page.getByRole('dialog', { name: 'Quick command palette' }).waitFor();
    const mobilePaletteBox = await page.evaluate(() => ({
      clientWidth: document.documentElement.clientWidth,
      scrollWidth: document.documentElement.scrollWidth,
    }));
    assert.equal(mobilePaletteBox.scrollWidth, mobilePaletteBox.clientWidth);
    await page.keyboard.press('Escape');
    await page.setViewportSize({ width: 1440, height: 900 });

    // Verify Diagnostics live probe button and Testing Labs Benchmark sub-tab
    await nav.getByRole('button', { name: 'Diagnostics & Health', exact: false }).click();
    await page.getByRole('button', { name: 'Run Live Connectivity Check' }).click();
    await page.getByText('Live connector diagnostics check completed.').waitFor();

    await page.goto(`${server.baseUrl}/?section=failurelab`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: 'Benchmark', exact: true }).click();
    await page.getByText('Not Run Yet').first().waitFor();
    await page.getByRole('button', { name: 'Run 100-Eval Benchmark' }).click();
    await page.getByText(/p95:/).waitFor();

    assert.deepEqual(failedResponses, []);
    assert.deepEqual(failedRequests, []);
    assert.deepEqual(pageErrors, []);
    const unexpectedConsoleErrors = consoleErrors.filter(
      (message) => !message.startsWith('Failed to load resource: net::ERR_')
    );
    assert.deepEqual(unexpectedConsoleErrors, []);
    t.diagnostic(
      `Blocked non-loopback browser requests to ${[...blockedExternalOrigins].join(', ') || '(none)'}; ${failedExternalRequests.length} external requests were intentionally aborted, and all same-origin requests succeeded.`
    );
  } finally {
    await browser?.close();
    await server.stop();
  }
});

test('real browser (production dist): clean real-user workspace, iframe/cache headers, and file uploads', { timeout: 120_000 }, async () => {
  const server = await startSyntheticServer({ productionDist: true });
  const base = new URL(server.baseUrl);
  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const failedResponses: string[] = [];
  const failedRequests: string[] = [];

  try {
    // Verify iframe-friendly headers and non-cached HTML on root route
    const rootRes = await fetch(server.baseUrl);
    assert.equal(rootRes.status, 200);
    const xfo = (rootRes.headers.get('x-frame-options') || '').toUpperCase();
    assert.ok(xfo !== 'SAMEORIGIN' && xfo !== 'DENY', `Expected root UI to allow iframe embedding, got X-Frame-Options=${xfo}`);
    const csp = rootRes.headers.get('content-security-policy') || '';
    assert.match(csp, /frame-ancestors/);
    const cacheControl = rootRes.headers.get('cache-control') || '';
    assert.match(cacheControl, /no-store/i);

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
    page.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });
    page.on('pageerror', (error) => pageErrors.push(error.message));
    page.on('response', (response) => {
      if (response.status() >= 400 && new URL(response.url()).origin === base.origin) {
        failedResponses.push(`${response.status()} ${new URL(response.url()).pathname}`);
      }
    });
    page.on('requestfailed', (request) => {
      const requestUrl = new URL(request.url());
      if (requestUrl.origin === base.origin) {
        failedRequests.push(`${request.method()} ${requestUrl.pathname}: ${request.failure()?.errorText || 'unknown'}`);
      }
    });

    await page.goto(
      `${server.baseUrl}/?error=access_denied&error_code=otp_expired&error_description=Email+link+is+invalid+or+has+expired`,
      { waitUntil: 'domcontentloaded' }
    );
    await page.getByText(/verification or reset link has expired/i).waitFor();
    assert.equal(new URL(page.url()).search, '', 'Callback error parameters should be cleaned from the address bar');

    await page.getByRole('button', { name: 'Create Account' }).click();
    await page.getByRole('heading', { name: 'Create a New Account' }).waitFor();
    assert.equal(await page.getByText(/verification or reset link has expired/i).count(), 0);

    await page.locator('input[autocomplete="name"]').fill('Real Browser User');
    await page.locator('input[autocomplete="email"]').fill('real-user-browser@example.com');
    await page.locator('input[autocomplete="new-password"]').fill('StrongPassphrase123!');
    await page.getByRole('button', { name: 'Create My Workspace' }).click();

    // Real user workspace starts clean with 0 fake agents
    await page.getByRole('heading', { name: 'Connect Your First Autonomous Agent' }).waitFor();
    assert.equal(await page.getByText('SupportGuardianBot').count(), 0);

    // Upload a real evidence file in Facts & Evidence Registry & register an explicit Entity
    const nav = page.locator('aside nav').first();
    await nav.getByRole('button', { name: 'Facts, Evidence & Conflicts', exact: false }).click();
    await page.getByText('No evidence files or sensor observations recorded in this workspace yet', { exact: false }).waitFor();

    await page.locator('input[placeholder*="order:2048"]').fill('order:2048');
    await page.locator('input[placeholder="Order #2048"]').fill('Browser Test Order 2048');
    await page.getByRole('button', { name: 'Register Entity' }).click();
    await page.getByText('order:2048', { exact: false }).first().waitFor();

    const evidenceFileInput = page.locator('input[type="file"][accept*=".csv"]');
    await evidenceFileInput.setInputFiles({
      name: 'sensor-reading.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify({ status: 'DELIVERED', tracking_id: 'TRK-9001' })),
    });
    await page.getByText(/file_upload:sensor-reading\.json/).first().waitFor();
    await page.getByText(/SHA-256:/).first().waitFor();

    // Visit Organizations & Team, Replay & Recovery, and Workspace Settings
    await nav.getByRole('button', { name: 'Organizations & Team', exact: false }).click();
    await page.getByRole('heading', { name: /Organizations & 7-Role RBAC Team/ }).waitFor();

    await nav.getByRole('button', { name: 'Settings', exact: false }).click();
    await page.getByRole('heading', { name: /Workspace Security & Gateway Settings/ }).waitFor();
    await page.getByRole('button', { name: 'Save Workspace Settings' }).click();
    await page.getByText('Workspace security and gateway settings saved.').waitFor();

    await nav.getByRole('button', { name: 'Replay & Recovery', exact: false }).click();
    await page.getByRole('heading', { name: /Replay, Recovery & Compensation/ }).waitFor();

    // Upload a real MCP config file in Doctor & Trust Registry -> CLI Scanner
    await nav.getByRole('button', { name: 'Doctor & Trust Registry', exact: false }).click();
    await page.getByRole('button', { name: /CLI Scanner/ }).click();
    const scannerFileInput = page.locator('input[type="file"][accept*=".sarif"]');
    await scannerFileInput.setInputFiles({
      name: 'mcp.json',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          mcpServers: {
            billing: {
              command: 'npx',
              args: ['-y', '@acme/billing-mcp'],
            },
          },
        })
      ),
    });
    await page.getByText(/Scan Report scan-/).first().waitFor();
    await page.getByText(/1 scanned/).first().waitFor();

    assert.deepEqual(failedResponses, []);
    assert.deepEqual(failedRequests, []);
    assert.deepEqual(pageErrors, []);
    const unexpectedConsoleErrors = consoleErrors.filter(
      (message) => !message.startsWith('Failed to load resource: net::ERR_')
    );
    assert.deepEqual(unexpectedConsoleErrors, []);
  } finally {
    await browser?.close();
    await server.stop();
  }
});
