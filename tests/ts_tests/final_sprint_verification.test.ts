import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { spawn, type ChildProcess } from 'node:child_process';
import { Webhook } from 'standardwebhooks';
import { createPGliteExecutor } from '../../src/storage/postgres_driver.ts';
import { PostgresStorageStore } from '../../src/storage/postgres_store.ts';
import { validatePasswordPolicy } from '../../src/utils/password_policy.ts';
import { isSectionAllowedForRole } from '../../src/utils/rbac.ts';

function pickPort(): number {
  return 5300 + Math.floor(Math.random() * 500);
}

async function waitForHealth(baseUrl: string, child: ChildProcess, logsRef: () => string, timeoutMs = 30000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (child.exitCode !== null) {
      throw new Error(`Server exited early with code ${child.exitCode}:\n${logsRef()}`);
    }
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/health:\n${logsRef()}`);
}

function startServer(params: {
  port: number;
  pgliteDir: string;
  whopWebhookSecret: string;
  whopPlanId: string;
}): { child: ChildProcess; getLogs: () => string } {
  let logs = '';
  const child = spawn(process.execPath, ['--import', 'tsx', path.join(process.cwd(), 'server.ts')], {
    cwd: process.cwd(),
    env: {
      HOME: process.env.HOME || os.tmpdir(),
      PATH: process.env.PATH || '',
      PORT: String(params.port),
      NODE_ENV: 'test',
      CCK_DISABLE_VITE: '1',
      CCK_AUTH_MODE: 'production',
      CCK_EMBEDDED_PGLITE_DIR: params.pgliteDir,
      CCK_SIGNING_SECRET: 'cck_test_signing_secret_final_sprint_32b',
      WHOP_API_KEY: 'whop_test_key_final_sprint',
      WHOP_WEBHOOK_SECRET: params.whopWebhookSecret,
      WHOP_PRO_MONTHLY_PLAN_ID: params.whopPlanId,
      WHOP_SANDBOX: 'true',
      CCK_ALLOW_LOOPBACK_DOWNSTREAM: 'true',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout?.on('data', (c: Buffer) => { logs = (logs + c.toString()).slice(-8000); });
  child.stderr?.on('data', (c: Buffer) => { logs = (logs + c.toString()).slice(-8000); });
  return { child, getLogs: () => logs };
}

async function stopServer(child: ChildProcess): Promise<void> {
  if (child.killed || child.exitCode !== null) return;
  child.kill('SIGTERM');
  await new Promise<void>((resolve) => {
    const t = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      resolve();
    }, 5000);
    child.once('exit', () => {
      clearTimeout(t);
      resolve();
    });
  });
}

async function apiJson(
  baseUrl: string,
  method: string,
  route: string,
  token?: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
): Promise<{ status: number; json: any }> {
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(extraHeaders || {}),
    },
    ...(body !== undefined ? { body: typeof body === 'string' ? body : JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let json: any = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, json };
}

function signWhopPayload(secret: string, webhookId: string, body: string): Record<string, string> {
  const wh = new Webhook(Buffer.from(secret, 'utf8').toString('base64'));
  const ts = new Date();
  const sig = wh.sign(webhookId, ts, body);
  return {
    'Content-Type': 'application/json',
    'webhook-id': webhookId,
    'webhook-timestamp': String(Math.floor(ts.getTime() / 1000)),
    'webhook-signature': sig,
  };
}

function runMcpStdioOnce(env: Record<string, string>, requestLine: string): Promise<any> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--import', 'tsx', path.join(process.cwd(), 'src/mcp/stdio_server.ts')], {
      cwd: process.cwd(),
      env: { HOME: process.env.HOME || os.tmpdir(), PATH: process.env.PATH || '', ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`stdio_server timeout. stdout=${out} stderr=${err}`));
    }, 10000);
    child.stdout.on('data', (c: Buffer) => {
      out += c.toString();
      const nl = out.indexOf('\n');
      if (nl >= 0) {
        clearTimeout(timer);
        const line = out.slice(0, nl).trim();
        child.kill('SIGTERM');
        try {
          resolve(JSON.parse(line));
        } catch (e) {
          reject(new Error(`Invalid JSON from stdio_server: ${line}`));
        }
      }
    });
    child.stderr.on('data', (c: Buffer) => { err += c.toString(); });
    child.stdin.write(requestLine + '\n');
  });
}

test('Unified password policy: 15-128 Unicode code points, blocklist, no composition rules', () => {
  const weakPw = validatePasswordPolicy('14charsExact!2');
  assert.equal(weakPw.ok, false);
  if (!weakPw.ok) assert.equal(weakPw.error, 'WEAK_PASSWORD');

  // 15 lowercase characters allowed (no arbitrary composition rules)
  assert.equal(validatePasswordPolicy('correcthorsefly').ok, true);
  assert.equal(validatePasswordPolicy('a'.repeat(128)).ok, false); // repetitive chars rejected
  assert.equal(validatePasswordPolicy('correcthorse-123-'.repeat(7) + '123456789').codePoints, 128);
  assert.equal(validatePasswordPolicy('correcthorse-123-'.repeat(7) + '123456789').ok, true);
  assert.equal(validatePasswordPolicy('correcthorse-123-'.repeat(7) + '1234567890').ok, false);

  // Unicode code points: 15 emoji = 15 code points (30 UTF-16 code units!)
  const emoji14 = '🛡️🔒🧠🚀⚡🌊🔥🌲💎🎯🔑🧭🪐🎨';
  const emoji15 = '🛡️🔒🧠🚀⚡🌊🔥🌲💎🎯🔑🧭🪐🎨🌟';
  // Note: some emoji include VS16 variation selector; use plain single code point emoji
  const cp14 = '🔒🧠🚀⚡🌊🔥🌲💎🎯🔑🧭🪐🎨🌟';
  const cp15 = '🔒🧠🚀⚡🌊🔥🌲💎🎯🔑🧭🪐🎨🌟🍀';
  assert.equal(Array.from(cp14).length, 14);
  assert.equal(Array.from(cp15).length, 15);
  assert.equal(validatePasswordPolicy(cp14).ok, false);
  assert.equal(validatePasswordPolicy(cp15).ok, true);

  // Arabic passphrase (15+ code points)
  const ar15 = 'كلمةمرورقويةجدا';
  assert.ok(Array.from(ar15).length >= 15);
  assert.equal(validatePasswordPolicy(ar15).ok, true);
  assert.equal(Boolean(emoji14 && emoji15), true);

  // Offline blocklist rejection
  assert.equal(validatePasswordPolicy('password12345678').ok, false);
  assert.equal(validatePasswordPolicy('1234567890123456').ok, false);
  assert.equal(validatePasswordPolicy('qwertyuiopasdfgh').ok, false);
});

test('Whop webhook atomic lease state machine on real PGlite Postgres', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cck-whop-sm-'));
  const exec = await createPGliteExecutor(tmpDir);
  try {
    const store = new PostgresStorageStore(exec);
    await store.runMigrations();

    const key = 'whop_evt_sm_1';
    const nowIso = new Date().toISOString();

    // 1. Initial claim stores outcome='processing' (NEVER 'applied')
    const claim1 = await store.claimProcessedWebhook({
      dedup_key: key,
      webhook_id: 'msg_1',
      event_id: 'evt_1',
      event_type: 'membership.activated',
      tenant_id: null,
      occurred_at_ms: Date.now(),
      processed_at: nowIso,
    });
    assert.equal(claim1.claimed, true);

    const row1 = await exec.query(`SELECT outcome FROM cck_processed_webhooks WHERE dedup_key = $1`, [key]);
    assert.equal(row1.rows[0].outcome, 'processing');

    // 2. Concurrent duplicate claim while processing is rejected
    const claim2 = await store.claimProcessedWebhook({
      dedup_key: key,
      webhook_id: 'msg_1',
      event_id: 'evt_1',
      event_type: 'membership.activated',
      tenant_id: null,
      occurred_at_ms: Date.now(),
      processed_at: nowIso,
    });
    assert.equal(claim2.claimed, false);
    assert.equal(claim2.existingOutcome, 'processing');

    // 3. Finalizing as failed_retryable allows safe retry
    await store.finalizeProcessedWebhook({
      dedup_key: key,
      outcome: 'failed_retryable',
      tenant_id: null,
      processed_at: new Date().toISOString(),
    });
    const claim3 = await store.claimProcessedWebhook({
      dedup_key: key,
      webhook_id: 'msg_1',
      event_id: 'evt_1',
      event_type: 'membership.activated',
      tenant_id: null,
      occurred_at_ms: Date.now(),
      processed_at: new Date().toISOString(),
    });
    assert.equal(claim3.claimed, true);

    // 4. Stale processing lock (> 300s old) can be reclaimed
    const staleIso = new Date(Date.now() - 10 * 60 * 1000).toISOString();
    await exec.query(`UPDATE cck_processed_webhooks SET outcome = 'processing', processed_at = $2 WHERE dedup_key = $1`, [key, staleIso]);
    const claim4 = await store.claimProcessedWebhook({
      dedup_key: key,
      webhook_id: 'msg_1',
      event_id: 'evt_1',
      event_type: 'membership.activated',
      tenant_id: 'tenant_abc',
      occurred_at_ms: Date.now(),
      processed_at: new Date().toISOString(),
      staleLockSeconds: 300,
    });
    assert.equal(claim4.claimed, true);

    // 5. Finalizing as applied permanently blocks duplicate replay
    await store.finalizeProcessedWebhook({
      dedup_key: key,
      outcome: 'applied',
      tenant_id: 'tenant_abc',
      processed_at: new Date().toISOString(),
    });
    const claim5 = await store.claimProcessedWebhook({
      dedup_key: key,
      webhook_id: 'msg_1',
      event_id: 'evt_1',
      event_type: 'membership.activated',
      tenant_id: 'tenant_abc',
      occurred_at_ms: Date.now(),
      processed_at: new Date().toISOString(),
    });
    assert.equal(claim5.claimed, false);
    assert.equal(claim5.existingOutcome, 'applied');
  } finally {
    await exec.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Full sprint live server suite: Tenant isolation, Guardrail modes, Audit scope, Whop lifecycle, RBAC, Invites, MCP stdio', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cck-final-sprint-'));
  const pgliteDir = path.join(tmpDir, 'pglite');
  const port = pickPort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const whopSecret = `whsec_${Buffer.from('final_sprint_whop_secret_32bytes').toString('base64')}`;
  const whopPlanId = 'plan_final_sprint_pro_monthly';

  // Local mock downstream receiver to assert zero downstream dispatch on BLOCK / REQUIRE_APPROVAL
  let downstreamHits = 0;
  const downstreamServer = http.createServer((_req, res) => {
    downstreamHits += 1;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, hit: downstreamHits }));
  });
  await new Promise<void>((resolve) => downstreamServer.listen(0, '127.0.0.1', resolve));
  const downstreamPort = (downstreamServer.address() as any).port;
  const downstreamUrl = `http://127.0.0.1:${downstreamPort}/hook`;

  const { child: proc, getLogs } = startServer({ port, pgliteDir, whopWebhookSecret: whopSecret, whopPlanId });
  try {
    await waitForHealth(baseUrl, proc, getLogs);

    // 1. Register Tenant A and Tenant B with 15+ char passwords (14-char rejected)
    const weakReg = await apiJson(baseUrl, 'POST', '/api/v1/auth/register', undefined, {
      username: 'weak-sprint@example.com',
      email: 'weak-sprint@example.com',
      password: '14charsOnly!23',
      display_name: 'Weak',
    });
    assert.equal(weakReg.status, 400);
    assert.equal(weakReg.json.error, 'WEAK_PASSWORD');

    const regA = await apiJson(baseUrl, 'POST', '/api/v1/auth/register', undefined, {
      username: 'owner-a@sprint.test',
      email: 'owner-a@sprint.test',
      password: 'TenantA-Passphrase-2026!',
      display_name: 'Tenant A Org',
    });
    assert.equal(regA.status, 201, getLogs());
    const tenantA = { token: regA.json.token as string, tenantId: regA.json.user.tenant_id as string };

    const regB = await apiJson(baseUrl, 'POST', '/api/v1/auth/register', undefined, {
      username: 'owner-b@sprint.test',
      email: 'owner-b@sprint.test',
      password: 'TenantB-Passphrase-2026!',
      display_name: 'Tenant B Org',
    });
    assert.equal(regB.status, 201);
    const tenantB = { token: regB.json.token as string, tenantId: regB.json.user.tenant_id as string };

    // 2. Team invitation reports honest manual copy-link email_delivery status
    const invRes = await apiJson(baseUrl, 'POST', '/api/v1/auth/invitations', tenantA.token, {
      email: 'auditor-a@sprint.test',
      display_name: 'Auditor A',
      role: 'auditor',
    });
    assert.equal(invRes.status, 201);
    assert.equal(invRes.json.email_delivery.delivered, false);
    assert.equal(invRes.json.email_delivery.configured, false);
    assert.equal(invRes.json.email_delivery.mode, 'manual_copy_link');
    assert.ok(!getLogs().includes(invRes.json.invite_token), 'Raw invitation token must never appear in server logs');

    const acceptAud = await apiJson(baseUrl, 'POST', '/api/v1/auth/invitations/accept', undefined, {
      token: invRes.json.invite_token,
      email: 'auditor-a@sprint.test',
      password: 'AuditorPassphrase-2026!',
      display_name: 'Auditor A',
    });
    assert.equal(acceptAud.status, 201);
    const auditorA = { token: acceptAud.json.token as string };

    // 3. RBAC checks: auditor can read agents/facts/audits/verify-chain but CANNOT mutate settings/actions/facts
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/audits/verify-chain', auditorA.token)).status, 200);
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/facts', auditorA.token)).status, 200);
    assert.equal((await apiJson(baseUrl, 'PUT', '/api/v1/settings', auditorA.token, { default_guardrail_mode: 'OBSERVE_ONLY' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', auditorA.token, { capability: 'db.read', target: 'orders' })).status, 403);
    assert.equal(isSectionAllowedForRole('auditor', 'auditor') || isSectionAllowedForRole('facts', 'auditor'), true);
    assert.equal(isSectionAllowedForRole('settings', 'developer'), false);
    assert.equal(isSectionAllowedForRole('billing', 'security_admin'), false);

    // 4. Tenant Isolation: Tenant B creates resources; Tenant A cannot read/modify/delete/switch/bypass
    const projBRes = await apiJson(baseUrl, 'GET', '/api/v1/projects', tenantB.token);
    const projBId = projBRes.json[0].project_id as string;
    const keyBRes = await apiJson(baseUrl, 'POST', `/api/v1/projects/${projBId}/keys`, tenantB.token, { name: 'key-b' });
    assert.equal(keyBRes.status, 200);
    const apiKeyB = keyBRes.json.token as string;
    assert.ok(apiKeyB);

    const agentBRes = await apiJson(baseUrl, 'POST', '/api/v1/agents', tenantB.token, {
      name: 'Agent B',
      framework: 'custom_http',
      target_capability: 'system.service.manage',
      project_id: projBId,
      guardrail_mode: 'ENFORCE_AND_BLOCK',
    });
    assert.ok(agentBRes.status === 200 || agentBRes.status === 201, JSON.stringify(agentBRes.json));
    const agentBId = (agentBRes.json.agent?.agent_id || agentBRes.json.agent_id) as string;

    const evalB = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', tenantB.token, {
      agent: agentBId,
      capability: 'system.service.manage',
      target: 'svc-payments',
      command: 'systemctl stop payments',
      severity: 'DESTRUCTIVE',
    });
    assert.equal(evalB.status, 200);
    assert.equal(evalB.json.decision, 'REQUIRE_APPROVAL');
    const receiptBId = evalB.json.receipt_id as string;
    const approvalBId = evalB.json.approval_id as string;

    // Cross-tenant attempts by Tenant A must fail closed (403/404)
    assert.equal((await apiJson(baseUrl, 'GET', `/api/v1/receipts/${receiptBId}`, tenantA.token)).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', `/api/v1/approvals/${approvalBId}/resolve`, tenantA.token, { approved: true })).status, 403);
    assert.equal((await apiJson(baseUrl, 'GET', `/api/v1/agents?tenant_id=${tenantB.tenantId}`, tenantA.token)).status, 403);
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/audits/export', tenantA.token, undefined, { 'x-tenant-id': tenantB.tenantId })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/ci/gate-check', tenantA.token, { agent_id: agentBId })).status, 403);

    // Tenant B API key cannot access Tenant A tenant_id
    assert.equal((await apiJson(baseUrl, 'GET', `/api/v1/facts?tenant_id=${tenantA.tenantId}`, apiKeyB)).status, 403);

    // Missing / invalid auth fails closed
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/freshness/policies')).status, 401);
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/facts', 'invalid_token_xyz')).status, 401);

    // Freshness policies must never leak tenant_default policies to Tenant A
    const freshA = await apiJson(baseUrl, 'GET', '/api/v1/freshness/policies', tenantA.token);
    assert.equal(freshA.status, 200);
    assert.ok((freshA.json as any[]).every((p) => p.tenant_id === tenantA.tenantId || p.tenant_id === '*'));

    // 5. Tenant-scoped audit chain verification leaks ZERO global metadata
    const verifyA = await apiJson(baseUrl, 'GET', '/api/v1/audits/verify-chain', tenantA.token);
    assert.equal(verifyA.status, 200);
    assert.equal(verifyA.json.verified, true);
    assert.equal(verifyA.json.scope, 'tenant_scoped_with_boolean_platform_health');
    assert.equal('global_chain_records' in verifyA.json, false);
    assert.equal('genesis_hash' in verifyA.json, false);
    assert.equal('chain_anchor' in verifyA.json, false);
    assert.equal(typeof verifyA.json.platform_chain_health.verified, 'boolean');

    const dashA = await apiJson(baseUrl, 'GET', '/api/v1/dashboard/summary', tenantA.token);
    assert.equal(dashA.status, 200);
    assert.equal(dashA.json.health.audit_chain_scope, 'tenant_scoped_with_boolean_platform_health');
    assert.equal(typeof dashA.json.health.platform_chain_healthy, 'boolean');

    // 6. Guardrail Mode precedence & enforcement
    const projARes = await apiJson(baseUrl, 'GET', '/api/v1/projects', tenantA.token);
    const projAId = projARes.json[0].project_id as string;
    const agentAReqAppr = await apiJson(baseUrl, 'POST', '/api/v1/agents', tenantA.token, {
      name: 'Agent A Approval',
      framework: 'custom_http',
      target_capability: 'order.read',
      project_id: projAId,
      guardrail_mode: 'REQUIRE_APPROVAL',
    });
    const agentAId = (agentAReqAppr.json.agent?.agent_id || agentAReqAppr.json.agent_id) as string;

    // Invalid default_guardrail_mode on settings -> 400
    const badSet = await apiJson(baseUrl, 'PUT', '/api/v1/settings', tenantA.token, { default_guardrail_mode: 'YOLO' });
    assert.equal(badSet.status, 400);
    assert.equal(badSet.json.error, 'INVALID_GUARDRAIL_MODE');

    // Invalid explicit request mode -> 400 fail-closed
    const badEval = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', tenantA.token, {
      agent: agentAId,
      capability: 'order.read',
      target: 'order:1',
      mode: 'BOGUS_MODE',
    });
    assert.equal(badEval.status, 400);
    assert.equal(badEval.json.error, 'INVALID_GUARDRAIL_MODE');

    // Agent REQUIRE_APPROVAL cannot be downgraded by request mode='OBSERVE'
    const noDowngrade = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', tenantA.token, {
      agent: agentAId,
      capability: 'order.read',
      target: 'order:1',
      mode: 'OBSERVE',
    });
    assert.equal(noDowngrade.status, 200);
    assert.equal(noDowngrade.json.decision, 'REQUIRE_APPROVAL');
    assert.equal(noDowngrade.json.authorization_granted, false);
    assert.equal(noDowngrade.json.enforced, true);
    assert.equal(noDowngrade.json.guardrail_downgrade_prevented, true);

    // Org enforce_guardrail_floor=true blocks downgrade on ENFORCE_AND_BLOCK
    await apiJson(baseUrl, 'PUT', '/api/v1/settings', tenantA.token, {
      default_guardrail_mode: 'ENFORCE_AND_BLOCK',
      enforce_guardrail_floor: true,
    });
    const agentAEnforce = await apiJson(baseUrl, 'POST', '/api/v1/agents', tenantA.token, {
      name: 'Agent A Enforce',
      framework: 'custom_http',
      target_capability: 'bash.execute',
      project_id: projAId,
      guardrail_mode: 'ENFORCE_AND_BLOCK',
    });
    const agentAEnforceId = (agentAEnforce.json.agent?.agent_id || agentAEnforce.json.agent_id) as string;
    const floorRes = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', tenantA.token, {
      agent: agentAEnforceId,
      capability: 'bash.execute',
      target: 'host-1',
      command: 'rm -rf /',
      mode: 'OBSERVE',
    });
    assert.equal(floorRes.status, 200);
    assert.equal(floorRes.json.decision, 'BLOCK');
    assert.equal(floorRes.json.guardrail_downgrade_prevented, true);

    // When floor is unlocked, explicit OBSERVE returns enforced=false & authorization_granted=false
    await apiJson(baseUrl, 'PUT', '/api/v1/settings', tenantA.token, {
      default_guardrail_mode: 'ENFORCE_AND_BLOCK',
      enforce_guardrail_floor: false,
    });
    const obsRes = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', tenantA.token, {
      agent: agentAEnforceId,
      capability: 'order.read',
      target: 'order:42',
      mode: 'OBSERVE',
    });
    assert.equal(obsRes.status, 200);
    assert.equal(obsRes.json.enforced, false);
    assert.equal(obsRes.json.authorization_granted, false);
    assert.equal(obsRes.json.guardrail_mode_effective, 'OBSERVE_ONLY');

    // /api/v1/actions/execute ALWAYS forces ENFORCE_AND_BLOCK and never dispatches downstream on REQUIRE_APPROVAL/BLOCK
    const beforeHits = downstreamHits;
    const execReqAppr = await apiJson(baseUrl, 'POST', '/api/v1/actions/execute', tenantA.token, {
      agent: agentAId,
      capability: 'order.read',
      target: 'order:99',
      mode: 'OBSERVE',
      downstream_url: downstreamUrl,
      allow_loopback: true,
    });
    assert.equal(execReqAppr.json.decision, 'REQUIRE_APPROVAL');
    assert.equal(execReqAppr.json.downstream_called, false);
    assert.equal(downstreamHits, beforeHits);

    // 7. Whop Webhook lifecycle: structural invalid -> 400; payment.requires.action stays Free; activation -> Pro; secondary org stays Free
    const invalidBody = JSON.stringify({ id: 'evt_bad_struct' });
    const badWh = await apiJson(baseUrl, 'POST', '/api/v1/billing/whop/webhook', undefined, invalidBody, signWhopPayload(whopSecret, 'msg_bad_struct', invalidBody));
    assert.equal(badWh.status, 400);

    const reqActionBody = JSON.stringify({
      id: 'evt_req_action_1',
      type: 'payment.requires.action',
      created_at: new Date().toISOString(),
      data: {
        id: 'pay_ra_1',
        plan: { id: whopPlanId },
        metadata: { cck_tenant_id: tenantA.tenantId },
      },
    });
    const raWh = await apiJson(baseUrl, 'POST', '/api/v1/billing/whop/webhook', undefined, reqActionBody, signWhopPayload(whopSecret, 'msg_ra_1', reqActionBody));
    assert.equal(raWh.status, 200);
    assert.equal(raWh.json.outcome, 'applied');
    const subAfterRa = await apiJson(baseUrl, 'GET', '/api/v1/billing/subscription', tenantA.token);
    assert.equal(subAfterRa.json.entitlements.is_pro, false, 'payment.requires.action must NOT elevate tenant to Pro');

    const activateBody = JSON.stringify({
      id: 'evt_act_a_1',
      type: 'membership.activated',
      created_at: new Date(Date.now() + 1000).toISOString(),
      data: {
        id: 'mem_a_1',
        status: 'active',
        plan: { id: whopPlanId },
        metadata: { cck_tenant_id: tenantA.tenantId },
      },
    });
    const actWh = await apiJson(baseUrl, 'POST', '/api/v1/billing/whop/webhook', undefined, activateBody, signWhopPayload(whopSecret, 'msg_act_a_1', activateBody));
    assert.equal(actWh.status, 200);
    assert.equal(actWh.json.outcome, 'applied');

    const subAPro = await apiJson(baseUrl, 'GET', '/api/v1/billing/subscription', tenantA.token);
    assert.equal(subAPro.json.entitlements.is_pro, true);
    assert.equal(subAPro.json.entitlements.secondary_free_org_policy, 'independent_org_billing_no_inherited_pro');

    // Duplicate replay blocked cleanly
    const dupWh = await apiJson(baseUrl, 'POST', '/api/v1/billing/whop/webhook', undefined, activateBody, signWhopPayload(whopSecret, 'msg_act_a_1', activateBody));
    assert.equal(dupWh.status, 200);
    assert.equal(dupWh.json.outcome, 'ignored_duplicate');

    // 8. MCP stdio bridge fail-closed & header propagation
    const missingUrlResp = await runMcpStdioOnce(
      { CCK_REQUIRE_BASE_URL: 'true' },
      JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'cck_evaluate_action', arguments: {} } })
    );
    assert.equal(missingUrlResp.result.isError, true);
    assert.equal(JSON.parse(missingUrlResp.result.content[0].text).downstream_dispatched, false);

    const malformedUrlResp = await runMcpStdioOnce(
      { CCK_BASE_URL: 'ftp://invalid.host:9999' },
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })
    );
    assert.equal(malformedUrlResp.error.code, -32002);

    const unreachableResp = await runMcpStdioOnce(
      { CCK_BASE_URL: 'http://127.0.0.1:1', CCK_MCP_TIMEOUT_MS: '600' },
      JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'cck_evaluate_action', arguments: {} } })
    );
    assert.equal(unreachableResp.result.isError, true);
    assert.equal(JSON.parse(unreachableResp.result.content[0].text).decision, 'BLOCK');

    // Live propagation to /mcp with Tenant B API key
    const liveMcpResp = await runMcpStdioOnce(
      { CCK_BASE_URL: baseUrl, CCK_API_KEY: apiKeyB },
      JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/list' })
    );
    assert.ok(Array.isArray(liveMcpResp.result?.tools), `Expected tools array from /mcp, got: ${JSON.stringify(liveMcpResp)}`);
    assert.ok(liveMcpResp.result.tools.some((t: any) => t.name === 'cck_evaluate_action'));
  } finally {
    await stopServer(proc);
    downstreamServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
