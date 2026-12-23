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
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-exp-browser-'));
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
  'real browser: Zero-registration Action Playground, GitHub Change Impact UI, Causal Room UI & responsive 360px layout',
  { timeout: 120_000 },
  async () => {
    const server = await startSyntheticServer();
    const base = new URL(server.baseUrl);
    let browser: Awaited<ReturnType<typeof chromium.launch>> | undefined;
    const consoleErrors: string[] = [];
    const pageErrors: string[] = [];
    const server500s: string[] = [];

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
          server500s.push(`${res.status()} ${new URL(res.url()).pathname}`);
        }
      });

      // 1. Zero-registration Action Playground entry from pre-auth screen
      await page.goto(server.baseUrl, { waitUntil: 'networkidle' });
      const openPgBtn = page.getByRole('button', { name: /Try the Action Playground/i }).first();
      await openPgBtn.waitFor({ state: 'visible', timeout: 15_000 });
      await openPgBtn.click();

      await page.getByRole('heading', { name: 'CCK Action Playground' }).waitFor({ state: 'visible', timeout: 10_000 });
      await page.getByText('LIVE_CCK_EXECUTION').first().waitFor({ state: 'visible', timeout: 10_000 });

      // Switch to Beneficiary trigger and run NL parse
      await page.getByRole('button', { name: /2\. Beneficiary Changed After Payment Approval/i }).click();
      await page.getByText(/iban:XX99-OFFSHORE/i).first().waitFor({ state: 'visible', timeout: 10_000 });

      // Generate sanitized share link directly in browser
      await page.getByRole('button', { name: /Share Sanitized Report/i }).click();
      await page.getByText(/Sanitized Share URL:/i).waitFor({ state: 'visible', timeout: 10_000 });
      const shareBannerText = (await page.getByText(/Sanitized Share URL:/i).textContent()) || '';
      const pgTokenMatch = shareBannerText.match(/playground=([a-zA-Z0-9_]+)/);
      assert.ok(pgTokenMatch?.[1], 'Expected ?playground= share token rendered');

      // Visit shared URL unauthenticated
      await page.goto(`${server.baseUrl}/?playground=${pgTokenMatch[1]}`, { waitUntil: 'networkidle' });
      await page.getByRole('heading', { name: 'CCK Action Playground' }).waitFor({ state: 'visible', timeout: 10_000 });

      // Mobile 360px overflow check on zero-registration Playground
      await page.setViewportSize({ width: 360, height: 800 });
      await pause(200);
      const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      assert.ok(mobileOverflow <= 2, `Expected no horizontal overflow at 360px, got ${mobileOverflow}px`);
      await page.setViewportSize({ width: 1440, height: 900 });

      // 2. Launch Sandbox and test all 3 authenticated entry points on Overview
      await page.goto(server.baseUrl, { waitUntil: 'networkidle' });
      await page.getByRole('button', { name: /Launch Isolated Sandbox/i }).click();
      await page.getByRole('button', { name: /Review a Change — GitHub Impact/i }).waitFor({ state: 'visible', timeout: 15_000 });

      // Navigate into GitHub Change Impact & analyze unmapped vs mapped diff
      await page.getByRole('button', { name: /Review a Change — GitHub Impact/i }).click();
      await page.getByRole('heading', { name: 'CCK GitHub Change Impact' }).waitFor({ state: 'visible', timeout: 10_000 });
      await page.getByRole('button', { name: /Analyze PR Change Impact/i }).click();
      await page.getByText(/VERDICT:/i).first().waitFor({ state: 'visible', timeout: 10_000 });

      // Navigate to Causal Room via primary sidebar navigation
      await page.locator('aside nav').first().getByRole('button', { name: 'Causal Room', exact: false }).click();
      await page.getByRole('heading', { name: 'CCK Causal Room' }).waitFor({ state: 'visible', timeout: 10_000 });

      // 3. Seed a Causal Room share URL via API and open zero-login ?room=&token= view in a fresh anonymous context
      const anonPage = await browser.newPage({ viewport: { width: 1280, height: 800 } });
      await anonPage.route('**/*', (route) => {
        if (new URL(route.request().url()).origin !== base.origin) return route.abort();
        return route.continue();
      });

      const hostRes = await fetch(`${server.baseUrl}/api/v1/auth/sandbox`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(hostRes.status, 200);
      const hostAuth = (await hostRes.json()) as { token: string; user: { tenant_id: string } };
      const partnerRes = await fetch(`${server.baseUrl}/api/v1/auth/sandbox`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(partnerRes.status, 200);
      const partnerAuth = (await partnerRes.json()) as { token: string; user: { tenant_id: string } };

      const invRes = await fetch(`${server.baseUrl}/api/v1/exchange/invitations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hostAuth.token}`, 'x-tenant-id': hostAuth.user.tenant_id },
        body: JSON.stringify({ target_org_name: 'Partner Browser Org' }),
      });
      assert.equal(invRes.status, 201);
      const invJson = (await invRes.json()) as { invitation: { invitation_id: string } };
      const accRes = await fetch(`${server.baseUrl}/api/v1/exchange/invitations/${encodeURIComponent(invJson.invitation.invitation_id)}/accept`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${partnerAuth.token}`, 'x-tenant-id': partnerAuth.user.tenant_id },
      });
      assert.equal(accRes.status, 200);
      const listP = await (await fetch(`${server.baseUrl}/api/v1/exchange/partners`, {
        headers: { Authorization: `Bearer ${hostAuth.token}`, 'x-tenant-id': hostAuth.user.tenant_id },
      })).json();
      const createRoomRes = await fetch(`${server.baseUrl}/api/v1/causal-rooms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${hostAuth.token}`, 'x-tenant-id': hostAuth.user.tenant_id },
        body: JSON.stringify({
          partner_id: listP[0].partner_id,
          entity_id: 'order:browser-room-1',
          field_name: 'payment_status',
          capability: 'logistics.ship_order',
        }),
      });
      assert.equal(createRoomRes.status, 201);
      const roomCreated = (await createRoomRes.json()) as { share_url: string; room: { room_id: string } };

      await anonPage.goto(`${server.baseUrl}${roomCreated.share_url}`, { waitUntil: 'networkidle' });
      await anonPage.getByText('READ-ONLY PARTNER VIEW').waitFor({ state: 'visible', timeout: 10_000 });
      await anonPage.getByText(roomCreated.room.room_id).waitFor({ state: 'visible', timeout: 10_000 });
      await anonPage.close();

      const unexpectedConsoleErrors = consoleErrors.filter(
        (m) => !m.startsWith('Failed to load resource: net::ERR_')
      );
      assert.deepEqual(unexpectedConsoleErrors, [], `Console errors: ${unexpectedConsoleErrors.join('; ')}`);
      assert.deepEqual(pageErrors, [], `Page errors: ${pageErrors.join('; ')}`);
      assert.deepEqual(server500s, [], `Unexpected 5xx responses: ${server500s.join('; ')}`);
    } finally {
      if (browser) await browser.close();
      await server.stop();
    }
  }
);
