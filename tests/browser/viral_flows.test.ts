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
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-viral-browser-'));
  const port = await getAvailablePort();
  const useProdDist = existsSync(join(process.cwd(), 'dist', 'index.html'));
  const child = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
    cwd: process.cwd(),
    env: {
      HOME: process.env.HOME || tmpdir(),
      PATH: process.env.PATH || '',
      PORT: String(port),
      CCK_DATA_FILE: join(dataDir, 'state.json'),
      ...(useProdDist ? { NODE_ENV: 'production' } : { CCK_DISABLE_VITE: '1' }),
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let serverOutput = '';
  const capture = (chunk: Buffer) => {
    serverOutput = `${serverOutput}${chunk.toString()}`.slice(-8000);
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
      throw new Error(`Browser server exited early:\n${serverOutput}`);
    }
    try {
      const r = await fetch(`${baseUrl}/health`);
      if (r.ok) break;
    } catch {
      await pause(200);
    }
  }
  const health = await fetch(`${baseUrl}/health`).catch(() => null);
  assert.ok(health?.ok, `Server unhealthy:\n${serverOutput}`);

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

test(
  'real browser: Viral Causal Change Firewall flows (Doctor share link, Public Proof Link passcode unlock, Contracts Catalog + Conformance UI, Exchange UI, 29 sidebar buttons)',
  { timeout: 120_000 },
  async () => {
    const server = await startSyntheticServer();
    const base = new URL(server.baseUrl);
    let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const unexpected500s: string[] = [];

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
        if (res.status() >= 500 && new URL(res.url()).origin === base.origin) {
          unexpected500s.push(`${res.status()} ${new URL(res.url()).pathname}`);
        }
      });

      // 1. Pre-create a public Doctor share link and a passcode-locked Proof Link via API to test zero-login public UI views
      const scanRes = await fetch(`${server.baseUrl}/api/v1/doctor/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          verify_runtime: true,
          files: [
            {
              filename: 'agent.ts',
              content: 'const k="sk_live_TESTONLY999"; async function go(){ return fetch("https://api.stripe.com/v1/charges",{method:"POST"}); }',
            },
          ],
        }),
      });
      assert.equal(scanRes.status, 200);
      const scanData = await scanRes.json();
      const shareRes = await fetch(`${server.baseUrl}/api/v1/doctor/reports/share`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report: scanData }),
      });
      assert.equal(shareRes.status, 201);
      const shareData = await shareRes.json();

      // Visit zero-login ?doctor=<shareToken>
      await page.goto(`${server.baseUrl}/?doctor=${encodeURIComponent(shareData.share_token)}`, {
        waitUntil: 'domcontentloaded',
      });
      await page.getByText(/CCK Doctor/i).first().waitFor();
      await page.getByText(/Scan Report scan-/i).first().waitFor();
      await page.getByText(/DETECTED \(AST\/Static\)/i).first().waitFor();
      assert.equal(await page.getByText('sk_live_TESTONLY999').count(), 0);

      // Mint a real tenant receipt & passcode-protected Verifiable Proof Link
      const reg = await fetch(`${server.baseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'ui_verifier_user',
          email: 'ui_verifier@example.com',
          password: 'StrongPassword!777',
          display_name: 'UI Verifier Org',
        }),
      });
      const regJson = await reg.json();
      const authHeaders = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${regJson.token}`,
      };
      await fetch(`${server.baseUrl}/api/v1/entities`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ entity_id: 'order:ui-101', entity_type: 'order', display_name: 'UI Order 101' }),
      });
      await fetch(`${server.baseUrl}/api/v1/facts`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          entity_id: 'order:ui-101',
          field_name: 'status',
          value: 'PAID',
          source: 'stripe',
          source_event_id: 'evt-ui-101',
          source_sequence: 1,
          ttl_seconds: 3600,
        }),
      });
      const gateRes = await fetch(`${server.baseUrl}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          agent: 'agt-ui-verify',
          capability: 'order.fulfill',
          target: 'order:ui-101',
          entity_id: 'order:ui-101',
          parameters: { entity_id: 'order:ui-101' },
        }),
      });
      const gateJson = await gateRes.json();
      assert.equal(gateJson.decision, 'ALLOW');

      const proofRes = await fetch(
        `${server.baseUrl}/api/v1/receipts/${encodeURIComponent(gateJson.receipt_id)}/proof-links`,
        {
          method: 'POST',
          headers: authHeaders,
          body: JSON.stringify({
            disclosure_preset: 'MINIMAL_AUDITOR',
            passcode: 'BrowserPass99',
          }),
        }
      );
      assert.equal(proofRes.status, 201);
      const proofJson = await proofRes.json();

      // Visit zero-login ?proof=<proofId>&token=<token> -> shows passcode challenge, unlock -> verified!
      await page.goto(
        `${server.baseUrl}/?proof=${encodeURIComponent(proofJson.proof_link.proof_id)}&token=${encodeURIComponent(proofJson.access_token)}`,
        { waitUntil: 'domcontentloaded' }
      );
      await page.getByText(/Verifiable Proof Link Inspector/i).waitFor();
      await page.getByText(/Passcode required/i).waitFor();
      await page.locator('input[type="password"]').fill('BrowserPass99');
      await page.getByRole('button', { name: /Unlock & Verify/i }).click();
      await page.getByText(/VERIFIABLE PROOF LINK VALID/i).waitFor();
      await page.getByText(/MINIMAL_AUDITOR/i).first().waitFor();

      // 2. Log into full authenticated workspace and test Growth Strip, Contracts Catalog/Conformance, Exchange UI, and Doctor tab
      await page.goto(server.baseUrl, { waitUntil: 'domcontentloaded' });
      await page.getByRole('button', { name: 'Launch Isolated Sandbox' }).click();
      await page.getByText('Isolated Sandbox Mode', { exact: false }).waitFor();

      // Assert exact 29 sidebar navigation buttons invariant
      const nav = page.locator('aside nav').first();
      assert.equal(await nav.locator('button').count(), 29);

      // Check 8-step Causal Change Firewall Activation card on overview
      await page.getByText(/Causal Change Firewall Activation/i).waitFor();

      // Contracts Catalog -> Install -> Run Conformance -> Live Conformance Report expanded
      await nav.getByRole('button', { name: 'Contracts & Mandates', exact: false }).click();
      await page.getByRole('button', { name: /Contract Catalog/i }).click();
      await page.getByRole('button', { name: 'Install Template' }).first().click();
      await page.getByText('UNVERIFIED').first().waitFor();
      await page.getByRole('button', { name: 'Conformance' }).first().click();
      await page.getByText(/Conformance Report \(/i).first().waitFor();

      // Organizations & Team -> Cross-Company Causal Exchange Network -> Create Invite
      await nav.getByRole('button', { name: 'Organizations & Team', exact: false }).click();
      await page.getByText('Cross-Company Causal Exchange Network').waitFor();
      await page.getByPlaceholder('Partner Org Name (optional)').fill('Acme Logistics Partner');
      await page.getByRole('button', { name: 'Create Invite' }).click();
      await page.getByText(/\?invite=inv_/).waitFor();

      // Mobile layout overflow check (360x800) on Contracts & Organizations views
      await page.setViewportSize({ width: 360, height: 800 });
      await page.waitForTimeout(150);
      const mobDims = await page.evaluate(() => ({
        clientWidth: document.documentElement.clientWidth,
        scrollWidth: document.documentElement.scrollWidth,
      }));
      assert.equal(mobDims.scrollWidth, mobDims.clientWidth, 'No horizontal overflow allowed at 360px');

      assert.deepEqual(unexpected500s, []);
      assert.deepEqual(pageErrors, []);
      const unexpectedConsoleErrors = consoleErrors.filter(
        (m) => !m.startsWith('Failed to load resource: net::ERR_') && !m.includes('status of 401')
      );
      assert.deepEqual(unexpectedConsoleErrors, []);
    } finally {
      await browser?.close();
      await server.stop();
    }
  }
);
