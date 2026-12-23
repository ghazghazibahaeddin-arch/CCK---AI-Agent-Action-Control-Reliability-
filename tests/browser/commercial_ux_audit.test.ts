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

async function startServerWithEnv(extraEnv: Record<string, string> = {}) {
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-commercial-ux-'));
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
        CCK_SIGNING_SECRET: 'cck_browser_ux_signing_secret_32bytes_min',
        CCK_HMAC_SECRET: 'cck_browser_ux_hmac_secret_32bytes_min',
        ...(useProdDist ? { NODE_ENV: 'production' } : { CCK_DISABLE_VITE: '1' }),
        ...extraEnv,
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

function getChromiumExecutable(): string | undefined {
  const fallbackExecutable = '/ms-playwright/chrome-headless-shell-linux64/chrome-headless-shell';
  const defaultExecutable = chromium.executablePath();
  return (
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH ||
    (existsSync(defaultExecutable)
      ? defaultExecutable
      : existsSync(fallbackExecutable)
        ? fallbackExecutable
        : undefined)
  );
}

async function assertNoHorizontalOverflow(page: Page, expectedWidth: number, label: string) {
  const { clientWidth, scrollWidth } = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  assert.equal(clientWidth, expectedWidth, `${label}: expected viewport width ${expectedWidth}, got ${clientWidth}`);
  assert.equal(
    scrollWidth,
    clientWidth,
    `${label}: page overflowed horizontally at ${expectedWidth}px (scrollWidth=${scrollWidth})`
  );
}

test('commercial UX audit: 10-section Public Homepage, Guided Onboarding, Scenarios honest status, multi-role RBAC & responsive checks', { timeout: 150_000 }, async () => {
  const server = await startServerWithEnv({
    WHOP_SANDBOX: 'true',
    WHOP_API_KEY: 'whop_sandbox_browser_key',
    WHOP_PRO_MONTHLY_PLAN_ID: 'plan_sandbox_monthly_19',
    WHOP_WEBHOOK_SECRET: 'whsec_browser_audit_secret_123456',
  });
  const base = new URL(server.baseUrl);
  let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const server500Responses: string[] = [];

  try {
    const executablePath = getChromiumExecutable();
    browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();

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
      if (res.status() >= 500 && new URL(res.url()).origin === base.origin) {
        server500Responses.push(`${res.status()} ${new URL(res.url()).pathname}`);
      }
    });

    // 1. Public Homepage Verification (Desktop 1440x900)
    await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: 'Start Free' }).first().waitFor();
    await page.getByRole('button', { name: 'Try the Action Playground' }).waitFor();
    await page.getByRole('heading', { name: /Free & Pro Monthly — scoped per organization/i }).waitFor();
    await page.getByRole('heading', { name: /Connect via MCP, TypeScript SDK, Python SDK, or REST API/i }).waitFor();
    await page.getByRole('heading', { name: 'Discoverable Feature Directory' }).waitFor();
    assert.equal(await page.getByRole('button', { name: /Google/i }).count(), 0);
    assert.equal(await page.getByText(/Team Plan/i).count(), 0);

    // Code tab switcher works on public homepage
    await page.getByRole('button', { name: 'Python', exact: true }).click();
    await page.getByText('from cck_sdk import CCKClient').waitFor();

    await assertNoHorizontalOverflow(page, 1440, 'PublicHomepage Desktop');

    // Public Homepage on Mobile (360x800)
    await page.setViewportSize({ width: 360, height: 800 });
    await page.waitForTimeout(150);
    await assertNoHorizontalOverflow(page, 360, 'PublicHomepage Mobile');

    // Verify Free Public Playground launches without login
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.getByRole('button', { name: 'Try the Action Playground' }).click();
    await page.getByRole('heading', { name: 'CCK Action Playground' }).waitFor();
    await page.getByRole('button', { name: 'Back', exact: true }).click();
    await page.getByRole('heading', { name: 'Sign In to Your Account' }).waitFor();

    // 2. Register New Owner Account -> Guided Onboarding (Stage B) & Focused Sidebar
    await page.getByRole('button', { name: 'Create Account' }).click();
    await page.getByRole('heading', { name: 'Create a New Account' }).waitFor();
    const ownerEmail = 'ux-owner@example.com';
    await page.locator('input[autocomplete="name"]').fill('UX Audit Owner');
    await page.locator('input[autocomplete="email"]').fill(ownerEmail);
    await page.locator('input[autocomplete="new-password"]').fill('StrongOwnerPass123!');
    await page.getByRole('button', { name: 'Create My Workspace' }).click();

    await page.getByRole('heading', { name: 'Workspace Setup & Guided Activation' }).waitFor();
    await page.getByRole('heading', { name: 'Guided Setup Checklist (9 Steps)' }).waitFor();
    await page.getByRole('heading', { name: 'Connect Your First Autonomous Agent' }).waitFor();
    await page.getByText('Supervisor').first().waitFor();

    const navButtonsFocused = await page.locator('aside nav button').count();
    assert.ok(navButtonsFocused < 29, `Expected focused sidebar (<29) during incomplete onboarding, got ${navButtonsFocused}`);

    // Expand Advanced Modules -> shows all 29 -> return to Guided Setup
    await page.getByRole('button', { name: /Show Advanced Modules/ }).click();
    const navButtonsExpanded = await page.locator('aside nav button').count();
    assert.equal(navButtonsExpanded, 29);

    // Check Scenarios Testing Lab renders READY (NOT YET RUN) before execution, and PASS after clicking Run
    await page.locator('aside nav').getByRole('button', { name: 'Testing Labs & Benchmark', exact: false }).click();
    await page.getByRole('button', { name: 'Scenarios Suite', exact: true }).click();
    await page.getByRole('heading', { name: /Scenarios Testing Lab/ }).waitFor();
    await page.getByText('READY (NOT YET RUN)').first().waitFor();
    await page.getByRole('button', { name: 'Run Scenarios Suite' }).click();
    await page.getByText(/Test Execution Report:/).waitFor();
    await page.getByText(/PASS \(/).first().waitFor();

    // Check Benchmark tab does not display fabricated numbers pre-run and shows real percentiles post-run
    await page.getByRole('button', { name: 'Benchmark', exact: true }).click();
    assert.equal(await page.getByText('260,000+').count(), 0);
    await page.getByText('Not Run Yet').first().waitFor();
    await page.getByRole('button', { name: 'Run 100-Eval Benchmark' }).click();
    await page.getByText(/p95:/).waitFor();
    await page.getByText(/Scope Notice:/).waitFor();

    // Provision 2 Free-tier members (3/3 total) via secure invitation + acceptance -> triggers Team Members 100% Free limit warning in Billing UI
    const ownerInviteBundle = await page.evaluate(async () => {
      const me = await fetch('/api/v1/auth/me', { credentials: 'include' });
      const meJson = await me.json();
      const specs = [
        { email: 'ux-auditor@example.com', password: 'RoleUserPassphrase!', display_name: 'Audit Reviewer', role: 'auditor' },
        { email: 'ux-billing@example.com', password: 'RoleUserPassphrase!', display_name: 'Finance Billing', role: 'billing_admin' },
      ];
      const issued: Array<{ invite_token: string; email: string; password: string; display_name: string; role: string }> = [];
      for (const s of specs) {
        const r = await fetch('/api/v1/auth/invitations', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({ email: s.email, display_name: s.display_name, role: s.role }),
        });
        if (r.status !== 201) throw new Error(`Invitation creation failed ${s.role}: ${r.status}`);
        const d = await r.json();
        issued.push({ invite_token: d.invite_token, ...s });
      }
      return { tenantId: meJson.user?.tenant_id as string, issued };
    });
    const ownerTenantId = ownerInviteBundle.tenantId;
    for (const inv of ownerInviteBundle.issued) {
      const acc = await fetch(`${server.baseUrl}/api/v1/auth/invitations/accept`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token: inv.invite_token,
          email: inv.email,
          password: inv.password,
          display_name: inv.display_name,
        }),
      });
      assert.equal(acc.status, 201, `Invitation accept failed for ${inv.role}`);
    }
    assert.ok(ownerTenantId);

    // Check BillingPricingView shows Team Members quota warning & Upgrade CTA
    await page.locator('aside nav').getByRole('button', { name: 'Billing & Plans', exact: false }).click();
    await page.getByText(/Team Members reached 100% of Free limit/i).waitFor();
    await page.getByRole('button', { name: /Upgrade to Pro/ }).first().waitFor();
    await assertNoHorizontalOverflow(page, 1440, 'Owner Workspace Desktop');

    // Upgrade Owner to Pro via signed Whop webhook so a 4th team member (approver) can be added cleanly
    const { Webhook } = await import('standardwebhooks');
    const now = new Date();
    const whBody = JSON.stringify({
      id: 'evt_browser_pro_1',
      type: 'payment.succeeded',
      timestamp: now.toISOString(),
      data: {
        id: 'pay_browser_pro_1',
        membership_id: 'mem_browser_pro_1',
        total: 19,
        currency: 'usd',
        metadata: { cck_tenant_id: ownerTenantId, cck_plan_key: 'pro_monthly' },
      },
    });
    const sig = new Webhook(Buffer.from('whsec_browser_audit_secret_123456', 'utf8').toString('base64')).sign(
      'msg_browser_pro_1',
      now,
      whBody
    );
    const whRes = await fetch(`${server.baseUrl}/api/v1/billing/whop/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': 'msg_browser_pro_1',
        'webhook-timestamp': String(Math.floor(now.getTime() / 1000)),
        'webhook-signature': sig,
      },
      body: whBody,
    });
    assert.equal(whRes.status, 200);

    // Reload -> PRO badge renders & add 4th member (approver)
    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.getByText('PRO').first().waitFor();
    const approverInvite = await page.evaluate(async () => {
      const r = await fetch('/api/v1/auth/invitations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({
          email: 'ux-approver@example.com',
          display_name: 'Risk Approver',
          role: 'approver',
        }),
      });
      if (r.status !== 201) return { status: r.status, token: '' };
      const d = await r.json();
      return { status: r.status, token: d.invite_token as string };
    });
    assert.equal(approverInvite.status, 201);
    const approverAccept = await fetch(`${server.baseUrl}/api/v1/auth/invitations/accept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token: approverInvite.token,
        email: 'ux-approver@example.com',
        password: 'RoleUserPassphrase!',
        display_name: 'Risk Approver',
      }),
    });
    assert.equal(approverAccept.status, 201);

    const signOutViaModal = async () => {
      await page.getByRole('button', { name: 'Account and workspace profile' }).click();
      await page.getByRole('button', { name: 'Sign Out' }).click();
      await page.getByRole('heading', { name: 'Sign In to Your Account' }).waitFor();
    };

    // Log out owner
    await signOutViaModal();

    // 3. Log in as Auditor -> Read-only Billing & Route Guard
    await page.locator('input[type="email"]').fill('ux-auditor@example.com');
    await page.locator('input[autocomplete="current-password"]').fill('RoleUserPassphrase!');
    await page.getByRole('button', { name: 'Sign In', exact: true }).click();

    await page.getByText('Auditor (Read-Only)').first().waitFor();
    assert.equal(await page.locator('aside nav').getByRole('button', { name: 'Policy Studio & CI Gate' }).count(), 0);

    await page.locator('aside nav').getByRole('button', { name: 'Billing & Plans', exact: false }).click();
    await page.getByText(/Billing Read-Only Mode/i).waitFor();
    assert.equal(await page.getByRole('button', { name: /Upgrade to Pro/ }).count(), 0);

    // Direct URL navigation to restricted section must trigger Route Guard
    await page.goto(`${server.baseUrl}/?section=policystudio`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: /Section Restricted for Role \(Auditor \(Read-Only\)\)/ }).waitFor();
    await page.getByRole('button', { name: 'Return to Overview' }).click();
    await signOutViaModal();

    // 4. Log in as Billing Admin -> Upgrade/Active Pro plan management visible, Action Gate blocked
    await page.locator('input[type="email"]').fill('ux-billing@example.com');
    await page.locator('input[autocomplete="current-password"]').fill('RoleUserPassphrase!');
    await page.getByRole('button', { name: 'Sign In', exact: true }).click();

    await page.getByText('Billing Admin').first().waitFor();
    assert.equal(await page.locator('aside nav').getByRole('button', { name: 'Action Gate' }).count(), 0);
    await page.locator('aside nav').getByRole('button', { name: 'Billing & Plans', exact: false }).click();
    await page.getByRole('heading', { name: /Plans, Whop Billing & Entitlements/ }).waitFor();
    assert.equal(await page.getByText(/Billing Read-Only Mode/i).count(), 0);
    await page.goto(`${server.baseUrl}/?section=actiongate`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: /Section Restricted for Role \(Billing Admin\)/ }).waitFor();
    await page.getByRole('button', { name: 'Return to Overview' }).click();
    await signOutViaModal();

    // 5. Log in as Approver -> Approval Queue visible, Billing route guarded
    await page.locator('input[type="email"]').fill('ux-approver@example.com');
    await page.locator('input[autocomplete="current-password"]').fill('RoleUserPassphrase!');
    await page.getByRole('button', { name: 'Sign In', exact: true }).click();

    await page.getByText('Human Approver').first().waitFor();
    await page.locator('aside nav').getByRole('button', { name: 'Approval Queue', exact: false }).waitFor();
    await page.goto(`${server.baseUrl}/?section=billing`, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: /Section Restricted for Role \(Human Approver\)/ }).waitFor();

    // Mobile responsive check on restricted & overview view
    await page.getByRole('button', { name: 'Return to Overview' }).click();
    await page.setViewportSize({ width: 360, height: 800 });
    await page.waitForTimeout(150);
    await assertNoHorizontalOverflow(page, 360, 'Approver Overview Mobile');

    assert.deepEqual(server500Responses, []);
    assert.deepEqual(pageErrors, []);
    const unexpectedConsoleErrors = consoleErrors.filter(
      (msg) => !msg.startsWith('Failed to load resource: net::ERR_')
    );
    assert.deepEqual(unexpectedConsoleErrors, []);
  } finally {
    await browser?.close();
    await server.stop();
  }
});
