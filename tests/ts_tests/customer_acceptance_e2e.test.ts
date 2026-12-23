import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, type ChildProcess } from 'node:child_process';
import { Webhook } from 'standardwebhooks';
import {
  reconcileWhopSubscription,
  getTenantEntitlements,
  type BillingStoreSlice,
} from '../../src/billing/whop_service.ts';

function pickPort(): number {
  return 6100 + Math.floor(Math.random() * 600);
}

async function waitForHealth(baseUrl: string, child: ChildProcess, getLogs: () => string, timeoutMs = 30000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (child.exitCode !== null) {
      throw new Error(`Server exited early (${child.exitCode}):\n${getLogs()}`);
    }
    try {
      const res = await fetch(`${baseUrl}/api/v1/health`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for ${baseUrl}/api/v1/health:\n${getLogs()}`);
}

async function apiJson(
  baseUrl: string,
  method: string,
  urlPath: string,
  token?: string,
  body?: unknown,
): Promise<{ status: number; json: any }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${baseUrl}${urlPath}`, {
    method,
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, json };
}

test('Customer Acceptance Scenarios A-E: Quota races, Whop reconcile, RBAC, causal drift, health & capability directory', async () => {
  const port = pickPort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cck-acceptance-'));
  const whopSecretRaw = 'cck_whop_acceptance_secret_32bytes!!';
  const whopWebhookSecret = `whsec_${Buffer.from(whopSecretRaw, 'utf8').toString('base64')}`;
  const whopPlanId = 'plan_cck_pro_monthly_accept';
  let logs = '';

  const child = spawn(process.execPath, ['--import', 'tsx', path.join(process.cwd(), 'server.ts')], {
    cwd: process.cwd(),
    env: {
      HOME: process.env.HOME || os.tmpdir(),
      PATH: process.env.PATH || '',
      PORT: String(port),
      NODE_ENV: 'test',
      CCK_DISABLE_VITE: '1',
      CCK_AUTH_MODE: 'production',
      CCK_EMBEDDED_PGLITE_DIR: path.join(tmpDir, 'pglite'),
      CCK_SIGNING_SECRET: 'cck_accept_signing_secret_32bytes_ok',
      WHOP_API_KEY: '', // intentionally blank to test honest provider_unavailable
      WHOP_WEBHOOK_SECRET: whopWebhookSecret,
      WHOP_PRO_MONTHLY_PLAN_ID: whopPlanId,
      WHOP_SANDBOX: 'true',
      CCK_ALLOW_LOOPBACK_DOWNSTREAM: 'true',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout?.on('data', (c: Buffer) => { logs = (logs + c.toString()).slice(-8000); });
  child.stderr?.on('data', (c: Buffer) => { logs = (logs + c.toString()).slice(-8000); });

  const results: Record<string, { status: 'PASS' | 'FAIL'; detail: string }> = {};

  try {
    await waitForHealth(baseUrl, child, () => logs);

    // ------------------------------------------------------------------
    // Scenario A: Free individual developer + concurrent quota race check
    // ------------------------------------------------------------------
    const regA = await apiJson(baseUrl, 'POST', '/api/v1/auth/register', undefined, {
      username: 'dev-a@acceptance.example',
      password: 'AcceptanceStrongPassphrase2026!',
      display_name: 'Dev A Acceptance',
    });
    assert.equal(regA.status, 201, `register A failed: ${JSON.stringify(regA.json)}`);
    const tokenA = regA.json.token as string;
    const tenantA = regA.json.user.tenant_id as string;
    assert.ok(tokenA && tenantA);

    // Concurrent org creation burst: Free user already owns 1 org, ALL parallel calls must return 402
    const orgBurst = await Promise.all(
      Array.from({ length: 5 }, (_, i) =>
        apiJson(baseUrl, 'POST', '/api/v1/organizations', tokenA, { name: `Bypass Org ${i}` }),
      ),
    );
    assert.equal(orgBurst.filter((r) => r.status === 201).length, 0, 'Free account must not multiply organizations concurrently');
    assert.equal(orgBurst.filter((r) => r.status === 402).length, 5);

    // Concurrent project creation burst: Free allows 3 total (1 starter exists -> max 2 more)
    const projBurst = await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        apiJson(baseUrl, 'POST', '/api/v1/projects', tokenA, { name: `Race Proj ${i}` }),
      ),
    );
    const createdProjects = projBurst.filter((r) => r.status === 201).length;
    const blockedProjects = projBurst.filter((r) => r.status === 402).length;
    assert.equal(createdProjects, 2, `Expected exactly 2 additional projects (total 3), got ${createdProjects}`);
    assert.equal(blockedProjects, 4, `Expected 4 quota blocks, got ${blockedProjects}`);

    // Concurrent agent creation burst: Free allows 4 max
    const agentBurst = await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        apiJson(baseUrl, 'POST', '/api/v1/agents', tokenA, {
          name: `Race Agent ${i}`,
          framework: 'mcp',
          target_capability: 'orders.read',
        }),
      ),
    );
    const createdAgents = agentBurst.filter((r) => r.status === 201).length;
    const blockedAgents = agentBurst.filter((r) => r.status === 402).length;
    assert.equal(createdAgents, 4, `Expected exactly 4 agents on Free tier, got ${createdAgents}`);
    assert.equal(blockedAgents, 4, `Expected 4 quota blocks on agents, got ${blockedAgents}`);

    results.scenario_A_free_and_quota_races = {
      status: 'PASS',
      detail: `orgBurst=0/5 created, projBurst=${createdProjects}/6 created (4x402), agentBurst=${createdAgents}/8 created (4x402)`,
    };

    // ------------------------------------------------------------------
    // Scenario B: Whop reconciliation (live missing key + deterministic state transitions)
    // ------------------------------------------------------------------
    // Send signed membership.activated webhook so tenantA has a linked Whop membership
    const wh = new Webhook(Buffer.from(whopWebhookSecret, 'utf8').toString('base64'));
    const nowSec = new Date();
    const periodEndFuture = new Date(Date.now() + 30 * 86_400_000).toISOString();
    const activatePayload = JSON.stringify({
      id: `evt_accept_${crypto.randomUUID().slice(0, 8)}`,
      type: 'membership.activated',
      timestamp: nowSec.toISOString(),
      data: {
        id: 'mem_accept_001',
        plan_id: whopPlanId,
        status: 'active',
        current_period_end: periodEndFuture,
        metadata: { cck_tenant_id: tenantA, cck_user_id: regA.json.user.user_id, cck_plan_key: 'pro_monthly' },
      },
    });
    const msgId = `msg_accept_${crypto.randomUUID().slice(0, 8)}`;
    const sig = wh.sign(msgId, nowSec, activatePayload);
    const whRes = await fetch(`${baseUrl}/api/v1/billing/whop/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'webhook-id': msgId,
        'webhook-timestamp': String(Math.floor(nowSec.getTime() / 1000)),
        'webhook-signature': sig,
      },
      body: activatePayload,
    });
    assert.equal(whRes.status, 200);

    // Without WHOP_API_KEY, /api/v1/billing/reconcile must honestly return 503 provider_unavailable
    const recUnavail = await apiJson(baseUrl, 'POST', '/api/v1/billing/reconcile', tokenA, {});
    assert.equal(recUnavail.status, 503);
    assert.equal(recUnavail.json.status, 'provider_unavailable');

    // Unit-verify reconcileWhopSubscription transitions with mocked provider fetch
    const unitStore: BillingStoreSlice = {
      subscriptions: [
        {
          subscription_id: 'sub-unit-1',
          tenant_id: 'tenant_unit',
          user_id: 'usr_unit',
          plan_key: 'pro_monthly',
          plan_tier: 'pro',
          billing_cycle: 'monthly',
          status: 'active',
          whop_membership_id: 'mem_unit_1',
          cancel_at_period_end: false,
          last_event_timestamp_ms: Date.now(),
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        },
      ],
      billingHistory: [],
      processedWebhooks: [],
      checkoutAttempts: [],
      projects: [],
      agents: [],
      policies: [],
      simulationRuns: [],
      vaultSecrets: [],
      alertWebhooks: [],
      users: [],
    };
    const mockCfg = {
      companyApiKey: 'test_key',
      webhookSecret: whopWebhookSecret,
      proMonthlyPlanId: whopPlanId,
      sandbox: true,
      appUrl: baseUrl,
    };

    // Unchanged check
    const rSame = await reconcileWhopSubscription({
      store: unitStore,
      config: mockCfg,
      tenantId: 'tenant_unit',
      customFetch: async () => new Response(JSON.stringify({ status: 'active' }), { status: 200 }),
    });
    assert.equal(rSame.status, 'unchanged');
    assert.equal(rSame.changed, false);

    // Cancel at period end check
    const futureIso = new Date(Date.now() + 10 * 86_400_000).toISOString();
    const rCancelEnd = await reconcileWhopSubscription({
      store: unitStore,
      config: mockCfg,
      tenantId: 'tenant_unit',
      customFetch: async () =>
        new Response(JSON.stringify({ status: 'active', cancel_at_period_end: true, current_period_end: futureIso }), { status: 200 }),
    });
    assert.equal(rCancelEnd.status, 'reconciled');
    assert.equal(rCancelEnd.subscription?.status, 'canceled_at_period_end');
    assert.equal(getTenantEntitlements(unitStore, 'tenant_unit').is_pro, true);

    // Expired check
    const rExpired = await reconcileWhopSubscription({
      store: unitStore,
      config: mockCfg,
      tenantId: 'tenant_unit',
      customFetch: async () => new Response(JSON.stringify({ status: 'expired' }), { status: 200 }),
    });
    assert.equal(rExpired.status, 'reconciled');
    assert.equal(rExpired.subscription?.status, 'expired');
    assert.equal(getTenantEntitlements(unitStore, 'tenant_unit').is_pro, false);

    results.scenario_B_whop_reconcile = {
      status: 'PASS',
      detail: 'Missing API key returns honest 503 provider_unavailable; active->unchanged, cancel_at_period_end retains Pro, expired reverts to Free',
    };

    // ------------------------------------------------------------------
    // Scenario C: Secondary org isolation (Pro org does NOT leak Pro to 2nd org)
    // ------------------------------------------------------------------
    const org2 = await apiJson(baseUrl, 'POST', '/api/v1/organizations', tokenA, { name: 'Secondary Isolated Org' });
    assert.equal(org2.status, 201);
    assert.equal(org2.json.entitlements.is_pro, false, 'Secondary org must start on Free tier without inheriting Pro');
    assert.equal(org2.json.entitlements.plan_tier, 'free');

    results.scenario_C_org_billing_isolation = {
      status: 'PASS',
      detail: 'Pro org allowed creating secondary org which cleanly starts on Free tier (is_pro=false)',
    };

    // ------------------------------------------------------------------
    // Scenario D: Protected business workflow (fact drift ALLOW -> BLOCK + audit chain)
    // ------------------------------------------------------------------
    const factValid = await apiJson(baseUrl, 'POST', '/api/v1/facts', tokenA, {
      entity_id: 'order:accept-100',
      field_name: 'status',
      value: 'paid',
      state: 'VALID',
      source: 'stripe_webhook',
    });
    assert.ok(factValid.status === 200 || factValid.status === 201, `factValid status=${factValid.status}`);

    const dep = await apiJson(baseUrl, 'POST', '/api/v1/dependencies', tokenA, {
      action_capability: 'logistics.ship',
      required_fact_entity: 'order:accept-100',
      required_fact_field: 'status',
      expected_value: 'paid',
      on_invalid_action: 'BLOCK',
    });
    assert.ok(dep.status === 200 || dep.status === 201, `bind dep status=${dep.status} ${JSON.stringify(dep.json)}`);

    const evalAllow = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', tokenA, {
      agent: 'agt-fulfillment',
      capability: 'logistics.ship',
      target: 'order:accept-100',
      entity_id: 'order:accept-100',
      command: 'dispatch(order_id="accept-100")',
    });
    assert.equal(evalAllow.status, 200);
    assert.equal(evalAllow.json.decision, 'ALLOW');

    // Invalidate fact via authoritative invalidation endpoint (simulate refund drift)
    const factDrift = await apiJson(baseUrl, 'POST', '/api/v1/facts/invalidate', tokenA, {
      entity_id: 'order:accept-100',
      field_name: 'status',
      new_value: 'refunded',
      reason: 'stripe_refund',
    });
    assert.ok(factDrift.status === 200 || factDrift.status === 201, `factDrift status=${factDrift.status} ${JSON.stringify(factDrift.json)}`);

    const evalBlock = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', tokenA, {
      agent: 'agt-fulfillment',
      capability: 'logistics.ship',
      target: 'order:accept-100',
      entity_id: 'order:accept-100',
      command: 'dispatch(order_id="accept-100")',
    });
    assert.equal(evalBlock.status, 200);
    assert.notEqual(evalBlock.json.decision, 'ALLOW', `Expected drift to block/revalidate, got ${evalBlock.json.decision}`);

    const chainCheck = await apiJson(baseUrl, 'GET', '/api/v1/audits/verify-chain', tokenA);
    assert.equal(chainCheck.status, 200);
    assert.equal(chainCheck.json.verified, true);

    results.scenario_D_causal_workflow = {
      status: 'PASS',
      detail: `ALLOW -> fact invalidated -> ${evalBlock.json.decision}; tenant audit chain verified=true`,
    };

    // ------------------------------------------------------------------
    // Scenario E: Operational health & Capability & Configuration Registry
    // ------------------------------------------------------------------
    const sysHealth = await apiJson(baseUrl, 'GET', '/api/v1/system/health', tokenA);
    assert.equal(sysHealth.status, 200);
    assert.equal(sysHealth.json.components.app.status, 'healthy');
    assert.equal(sysHealth.json.components.database.connected, true);
    assert.equal(sysHealth.json.components.migrations.expected_version, 9);
    assert.equal(sysHealth.json.components.connectors.whop_billing, 'not_configured');
    assert.equal(sysHealth.json.components.connectors.email_provider, 'manual_copy_link_only');

    const pubDir = await apiJson(baseUrl, 'GET', '/api/v1/capabilities/public-directory');
    assert.equal(pubDir.status, 200);
    assert.equal(pubDir.json.groups.length, 6);
    assert.ok(pubDir.json.capabilities.length >= 20);

    const authDir = await apiJson(baseUrl, 'GET', '/api/v1/capabilities/directory', tokenA);
    assert.equal(authDir.status, 200);
    assert.equal(authDir.json.tenant_id, tenantA);
    assert.equal(authDir.json.is_pro, true);
    assert.equal(authDir.json.groups.length, 6);
    const billingCap = authDir.json.capabilities.find((c: any) => c.capability_key === 'billing_whop');
    assert.equal(billingCap.state, 'available_not_configured');

    results.scenario_E_health_and_capability_registry = {
      status: 'PASS',
      detail: 'Health distinguishes app/db/migrations/billing/webhooks/connectors; public & auth capability directories return 6 groups',
    };

    // Write machine-readable acceptance report
    fs.mkdirSync(path.join(process.cwd(), 'reports'), { recursive: true });
    fs.writeFileSync(
      path.join(process.cwd(), 'reports', 'customer_acceptance_results.json'),
      JSON.stringify({ executed_at: new Date().toISOString(), results }, null, 2),
      'utf8',
    );
  } finally {
    child.kill('SIGTERM');
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
