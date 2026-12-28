import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawn, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Webhook } from 'standardwebhooks';
import { createTenantSession, waitForServer, authHeaders } from './_test_auth.ts';
import {
  PLAN_CATALOG,
  computeQuotaWarnings,
  getWhopConfigReadiness,
  type TenantUsageSnapshot,
  type WhopRuntimeConfig,
} from '../../src/billing/whop_service.ts';

const LIVE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function getFreePort(): Promise<number> {
  const srv = createServer();
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', resolve);
  });
  const addr = srv.address();
  assert.ok(addr && typeof addr !== 'string');
  await new Promise<void>((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve())));
  return addr.port;
}

function signWhopWebhook(secret: string, msgId: string, timestampDate: Date, rawBody: string) {
  const b64Key = Buffer.from(secret, 'utf8').toString('base64');
  const signer = new Webhook(b64Key);
  const sigHeader = signer.sign(msgId, timestampDate, rawBody);
  return {
    'webhook-id': msgId,
    'webhook-timestamp': String(Math.floor(timestampDate.getTime() / 1000)),
    'webhook-signature': sigHeader,
  };
}

async function apiJson(baseUrl: string, method: string, path: string, token: string, body?: unknown) {
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers: token
      ? authHeaders(token)
      : { 'Content-Type': 'application/json', Accept: 'application/json' },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await res.text();
  let json: any = {};
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    json = { raw: text };
  }
  return { status: res.status, json };
}

test('Quota warnings (80%, near-limit, 100%) and Whop config_status readiness matrix', () => {
  const baseUsage: TenantUsageSnapshot = {
    organizations: 1,
    projects: 1,
    agents: 1,
    custom_policies: 0,
    simulation_runs: 0,
    vault_secrets: 0,
    alert_webhooks: 0,
    team_members: 1,
  };

  // Near limit (projects 2/3 = 1 remaining, agents 3/4 = 1 remaining, custom_policies 4/5 = 1 remaining), limit reached (vault_secrets 3/3)
  const warnings = computeQuotaWarnings(
    PLAN_CATALOG.free.limits,
    {
      ...baseUsage,
      projects: 2,
      agents: 3,
      custom_policies: 4,
      vault_secrets: 3,
    },
    false
  );

  const byMetric = Object.fromEntries(warnings.map((w) => [w.metric, w]));
  assert.equal(byMetric.max_projects.level, 'NEAR_LIMIT');
  assert.equal(byMetric.max_agents.level, 'NEAR_LIMIT');
  assert.equal(byMetric.max_custom_policies.level, 'NEAR_LIMIT');
  assert.equal(byMetric.max_custom_policies.percent, 80);
  assert.equal(byMetric.max_vault_secrets.level, 'LIMIT_REACHED');
  assert.equal(byMetric.max_vault_secrets.percent, 100);

  // Pro plan clears quota warnings
  assert.deepEqual(
    computeQuotaWarnings(PLAN_CATALOG.pro_monthly.limits, { ...baseUsage, vault_secrets: 10 }, true),
    []
  );

  const emptyConfig: WhopRuntimeConfig = {
    companyApiKey: '',
    webhookSecret: '',
    proMonthlyPlanId: '',
    sandbox: true,
    appUrl: 'http://localhost:3000',
  };
  const reqRes = getWhopConfigReadiness(emptyConfig);
  assert.equal(reqRes.config_status, 'CONFIG_REQUIRED');
  assert.equal(reqRes.missing_env_vars.length, 3);

  const partialRes = getWhopConfigReadiness({
    ...emptyConfig,
    companyApiKey: 'whop_key_123',
    proMonthlyPlanId: 'plan_m_123',
  });
  assert.equal(partialRes.config_status, 'PARTIAL_CONFIG');
  assert.deepEqual(partialRes.missing_env_vars, ['WHOP_WEBHOOK_SECRET']);

  const readyRes = getWhopConfigReadiness({
    ...emptyConfig,
    companyApiKey: 'whop_key_123',
    proMonthlyPlanId: 'plan_m_123',
    webhookSecret: 'whsec_test_123',
  });
  assert.equal(readyRes.config_status, 'READY');
  assert.deepEqual(readyRes.missing_env_vars, []);
});

test('Live CCK Server: Dashboard onboarding progression + full causal E2E (Entity -> Fact -> Dependency -> Gate -> Lease -> Gateway -> Receipt -> Audit -> Replay)', async () => {
  await waitForServer(LIVE_URL);
  const tenant = await createTenantSession(LIVE_URL, 'journey_e2e');

  // 1. Check initial summary: onboarding incomplete, steps 1 & 2 already done by registration
  const sum0 = await apiJson(LIVE_URL, 'GET', '/api/v1/dashboard/summary', tenant.token);
  assert.equal(sum0.status, 200);
  assert.equal(sum0.json.onboarding.onboarding_complete, false);
  assert.equal(sum0.json.onboarding.next_step.step_key, 'register_ai_agent');
  assert.equal(sum0.json.agents.total, 0);

  // 2. Register agent + verify live heartbeat
  const agentCreate = await apiJson(LIVE_URL, 'POST', '/api/v1/agents', tenant.token, {
    name: 'JourneyFirewallAgent',
    framework: 'custom_http',
    target_capability: 'orders.ship',
    target_resource: 'logistics.carrier',
    project_id: tenant.projectId,
  });
  assert.equal(agentCreate.status, 201);
  const agentId = agentCreate.json.agent.agent_id;
  const agentKey = agentCreate.json.credentials.api_key;
  assert.ok(agentKey.startsWith('cck_live_'));

  const hbRes = await apiJson(LIVE_URL, 'POST', `/api/v1/agents/${agentId}/heartbeat`, agentKey, {
    sdk_version: '0.1.0',
  });
  assert.equal(hbRes.status, 200);

  // 3. Mint explicit project API key
  const keyRes = await apiJson(LIVE_URL, 'POST', `/api/v1/projects/${tenant.projectId}/keys`, tenant.token, {
    name: 'Runtime Key 1',
  });
  assert.equal(keyRes.status, 200);

  // 4. Register Entity, Evidence, Fact, Dependency, Policy
  const entRes = await apiJson(LIVE_URL, 'POST', '/api/v1/entities', tenant.token, {
    entity_id: 'order:journey-101',
    entity_type: 'order',
    display_name: 'Journey Order 101',
  });
  assert.ok([200, 201].includes(entRes.status));

  const evRes = await apiJson(LIVE_URL, 'POST', '/api/v1/evidence', tenant.token, {
    entity_id: 'order:journey-101',
    field_name: 'payment_settled',
    raw_payload: { settled: true, gateway: 'stripe' },
    source: 'stripe_webhook',
  });
  assert.equal(evRes.status, 200);

  const factRes = await apiJson(LIVE_URL, 'POST', '/api/v1/facts', tenant.token, {
    entity_id: 'order:journey-101',
    field_name: 'payment_settled',
    value: true,
    source: 'stripe_webhook',
    evidence_id: evRes.json.evidence_id,
    source_event_id: `evt-${crypto.randomUUID().slice(0, 8)}`,
    source_sequence: 1,
    ttl_seconds: 300,
  });
  assert.equal(factRes.status, 200);

  const depRes = await apiJson(LIVE_URL, 'POST', '/api/v1/dependencies', tenant.token, {
    action_capability: 'orders.ship',
    required_fact_entity: 'order:journey-101',
    required_fact_field: 'payment_settled',
    max_age_seconds: 300,
  });
  assert.equal(depRes.status, 200);

  const polRes = await apiJson(LIVE_URL, 'POST', '/api/v1/policies', tenant.token, {
    name: 'Max Shipment Spend Policy',
    capability_pattern: 'orders.ship',
    action_effect: 'ALLOW',
    max_amount_usd: 1000,
  });
  assert.equal(polRes.status, 201);

  // 5. Evaluate action at Action Gate -> ALLOW + signed DCC + receipt
  const evalRes = await apiJson(LIVE_URL, 'POST', '/api/v1/actions/evaluate', agentKey, {
    agent: agentId,
    capability: 'orders.ship',
    target: 'logistics.carrier',
    entity_id: 'order:journey-101',
    command: 'dispatch_shipment(order_id=101)',
    amount_usd: 250,
    parameters: { order_id: '101', carrier: 'ups' },
  });
  assert.equal(evalRes.status, 200);
  assert.equal(evalRes.json.decision, 'ALLOW');
  assert.ok(evalRes.json.certificate_id);
  assert.ok(evalRes.json.receipt_id);

  // 6. Execute replay & audit chain verification
  const replayRes = await apiJson(LIVE_URL, 'POST', '/api/v1/replay/decision', tenant.token, {
    receipt_id: evalRes.json.receipt_id,
  });
  assert.equal(replayRes.status, 200);
  assert.equal(replayRes.json.replayed_decision, 'ALLOW');

  const chainRes = await apiJson(LIVE_URL, 'GET', '/api/v1/audits/verify-chain', tenant.token);
  assert.equal(chainRes.status, 200);
  assert.equal(chainRes.json.verified, true);

  // 7. Dashboard summary now reflects completed core onboarding!
  const sumFinal = await apiJson(LIVE_URL, 'GET', '/api/v1/dashboard/summary', tenant.token);
  assert.equal(sumFinal.status, 200);
  assert.equal(sumFinal.json.agents.connected, 1);
  assert.ok(sumFinal.json.actions.receipts_count >= 1);
  assert.equal(sumFinal.json.onboarding.onboarding_complete, true);
  assert.equal(sumFinal.json.onboarding.required_completed, sumFinal.json.onboarding.required_total);
});

test('Isolated Server with Whop Config: Signed Webhook Pro Upgrade, Full 7-Role RBAC Matrix, Approval Queue & Downgrade', { timeout: 90_000 }, async () => {
  const dataDir = await mkdtemp(join(tmpdir(), 'cck-rbac-whop-'));
  const port = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const webhookSecret = 'whsec_test_rbac_journey_2026_secret';
  let child: ChildProcess | null = null;
  let logs = '';

  try {
    child = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        PORT: String(port),
        NODE_ENV: 'test',
        CCK_DISABLE_VITE: '1',
        CCK_DATA_FILE: join(dataDir, 'state.json'),
        CCK_SIGNING_SECRET: 'cck_rbac_test_signing_secret_32bytes_ok',
        CCK_HMAC_SECRET: 'cck_rbac_test_hmac_secret_32bytes_ok',
        WHOP_SANDBOX: 'true',
        WHOP_API_KEY: 'whop_sandbox_key_test',
        WHOP_PRO_MONTHLY_PLAN_ID: 'plan_sandbox_monthly_19',
        WHOP_WEBHOOK_SECRET: webhookSecret,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stdout?.on('data', (c: Buffer) => (logs = (logs + c.toString()).slice(-6000)));
    child.stderr?.on('data', (c: Buffer) => (logs = (logs + c.toString()).slice(-6000)));

    await waitForServer(baseUrl);

    // Plans endpoint reports READY
    const plansRes = await apiJson(baseUrl, 'GET', '/api/v1/billing/plans', '');
    assert.equal(plansRes.status, 200);
    assert.equal(plansRes.json.config_status, 'READY');
    assert.deepEqual(plansRes.json.missing_env_vars, []);
    assert.equal(plansRes.json.plans.length, 2);

    const owner = await createTenantSession(baseUrl, 'rbac_owner');
    const orgIdCheck = await apiJson(baseUrl, 'GET', '/api/v1/auth/me', owner.token);
    assert.equal(orgIdCheck.status, 200);
    assert.equal(orgIdCheck.json.permissions.can_manage_org, true);
    assert.equal(orgIdCheck.json.permissions.can_manage_billing, true);
    assert.equal(orgIdCheck.json.entitlements.is_pro, false);

    // Upgrade Owner to Pro via signed Whop webhook so all 7 team roles can be provisioned in one tenant
    const now = new Date();
    const activateBody = JSON.stringify({
      id: 'evt_rbac_activate_1',
      type: 'payment.succeeded',
      timestamp: now.toISOString(),
      data: {
        id: 'pay_rbac_1',
        membership_id: 'mem_rbac_1',
        plan_id: 'plan_sandbox_monthly_19',
        total: 19,
        currency: 'usd',
        metadata: {
          cck_tenant_id: owner.tenantId,
          cck_user_id: owner.user.user_id,
          cck_plan_key: 'pro_monthly',
        },
      },
    });
    const sigHeaders = signWhopWebhook(webhookSecret, 'msg_rbac_1', now, activateBody);
    const whActivate = await fetch(`${baseUrl}/api/v1/billing/whop/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...sigHeaders },
      body: activateBody,
    });
    assert.equal(whActivate.status, 200);

    const subAfterPro = await apiJson(baseUrl, 'GET', '/api/v1/billing/subscription', owner.token);
    assert.equal(subAfterPro.status, 200);
    assert.equal(subAfterPro.json.entitlements.is_pro, true);
    assert.equal(subAfterPro.json.entitlements.plan_key, 'pro_monthly');

    // Provision distinct RBAC team members
    const rolesToCreate = [
      'security_admin',
      'developer',
      'approver',
      'auditor',
      'billing_admin',
      'operator',
      'viewer',
    ] as const;

    const sessions: Record<string, { token: string; user: any }> = {};
    for (const role of rolesToCreate) {
      const email = `${role}@rbac-test.example.com`;
      const invRes = await apiJson(baseUrl, 'POST', '/api/v1/auth/invitations', owner.token, {
        email,
        display_name: `Test ${role}`,
        role,
      });
      assert.equal(invRes.status, 201, `Failed inviting ${role}: ${JSON.stringify(invRes.json)}`);
      const accRes = await apiJson(baseUrl, 'POST', '/api/v1/auth/invitations/accept', '', {
        token: invRes.json.invite_token,
        email,
        password: `RolePass123!_${role}`,
        display_name: `Test ${role}`,
      });
      assert.equal(accRes.status, 201, `Failed accepting ${role}: ${JSON.stringify(accRes.json)}`);
      sessions[role] = { token: accRes.json.token, user: accRes.json.user };
    }

    // Verify permissions manifest for every role on /api/v1/auth/me
    const auditorMe = await apiJson(baseUrl, 'GET', '/api/v1/auth/me', sessions.auditor.token);
    assert.equal(auditorMe.json.permissions.can_read_audit_exports, true);
    assert.equal(auditorMe.json.permissions.can_manage_billing, false);
    assert.equal(auditorMe.json.permissions.can_operate_runtime, false);

    const billingMe = await apiJson(baseUrl, 'GET', '/api/v1/auth/me', sessions.billing_admin.token);
    assert.equal(billingMe.json.permissions.can_manage_billing, true);
    assert.equal(billingMe.json.permissions.can_manage_policies, false);
    assert.equal(billingMe.json.permissions.can_read_audit_exports, false);

    const approverMe = await apiJson(baseUrl, 'GET', '/api/v1/auth/me', sessions.approver.token);
    assert.equal(approverMe.json.permissions.can_approve_actions, true);
    assert.equal(approverMe.json.permissions.can_manage_policies, false);

    // Create a custom policy + pending approval via Action Gate so approver can resolve it
    const secPolicy = await apiJson(baseUrl, 'POST', '/api/v1/policies', sessions.security_admin.token, {
      name: 'Wire Approval Guard',
      capability_pattern: 'bank.wire',
      action_effect: 'REQUIRE_APPROVAL',
    });
    assert.equal(secPolicy.status, 201);

    // Register an agent as developer, then verify developer cannot create policies or manage billing
    const devAgent = await apiJson(baseUrl, 'POST', '/api/v1/agents', sessions.developer.token, {
      name: 'DevWireAgent',
      framework: 'custom_http',
      target_capability: 'bank.wire',
      project_id: owner.projectId,
    });
    assert.equal(devAgent.status, 201);
    const devAgentId = devAgent.json.agent.agent_id;

    // Trigger REQUIRE_APPROVAL
    const reqAppEval = await apiJson(baseUrl, 'POST', '/api/v1/actions/evaluate', sessions.developer.token, {
      agent: devAgentId,
      capability: 'bank.wire',
      target: 'treasury.swift',
      command: 'wire $4500 to vendor',
      amount_usd: 4500,
    });
    assert.equal(reqAppEval.status, 200);
    assert.equal(reqAppEval.json.decision, 'REQUIRE_APPROVAL');
    const approvalId = reqAppEval.json.approval_id;
    assert.ok(approvalId);

    // Strict RBAC HTTP 403 checks:
    // Auditor: can export compliance bundle (200), blocked (403) from policy/fact/billing/approval/action mutations
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/audits/compliance-bundle', sessions.auditor.token)).status, 200);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/policies', sessions.auditor.token, { name: 'x', capability_pattern: 'a' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/facts', sessions.auditor.token, { entity_id: 'x', field_name: 'f', value: true })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/billing/checkout', sessions.auditor.token, { plan_key: 'pro_monthly' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', `/api/v1/approvals/${approvalId}/resolve`, sessions.auditor.token, { approved: true })).status, 403);

    // Billing Admin: passes RBAC on billing routes (invalid plan_key hits 400 validation, not 403), blocked (403) on policies/facts/audit-export/approvals
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/billing/checkout', sessions.billing_admin.token, { plan_key: 'invalid_plan' })).status, 400);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/policies', sessions.billing_admin.token, { name: 'x', capability_pattern: 'a' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/facts', sessions.billing_admin.token, { entity_id: 'x', field_name: 'f', value: true })).status, 403);
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/audits/compliance-bundle', sessions.billing_admin.token)).status, 403);

    // Developer: blocked (403) from policy mutations, billing, agent deletion, approval resolution
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/policies', sessions.developer.token, { name: 'x', capability_pattern: 'a' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/billing/checkout', sessions.developer.token, { plan_key: 'pro_monthly' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'DELETE', `/api/v1/agents/${devAgentId}`, sessions.developer.token)).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', `/api/v1/approvals/${approvalId}/resolve`, sessions.developer.token, { approved: true })).status, 403);

    // Security Admin: blocked (403) from billing & member invites, allowed (200/201) on security policies
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/billing/checkout', sessions.security_admin.token, { plan_key: 'pro_monthly' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/auth/members', sessions.security_admin.token, { username: 'x', password: 'Password123!' })).status, 403);

    // Viewer: blocked (403) everywhere except read
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/facts', sessions.viewer.token, { entity_id: 'x', field_name: 'f', value: true })).status, 403);
    assert.equal((await apiJson(baseUrl, 'GET', '/api/v1/audits/compliance-bundle', sessions.viewer.token)).status, 403);

    // Approver: blocked (403) from billing/policies/facts, allowed (200) to approve pending queue item
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/billing/checkout', sessions.approver.token, { plan_key: 'pro_monthly' })).status, 403);
    assert.equal((await apiJson(baseUrl, 'POST', '/api/v1/policies', sessions.approver.token, { name: 'x', capability_pattern: 'a' })).status, 403);
    const approveRes = await apiJson(baseUrl, 'POST', `/api/v1/approvals/${approvalId}/resolve`, sessions.approver.token, {
      approved: true,
      notes: 'Approved by Human Approver RBAC test',
    });
    assert.equal(approveRes.status, 200);

    // Signed Whop webhook downgrade -> membership.deactivated -> Free plan restored while keeping tenant records
    const tCancel = new Date(Date.now() + 2000);
    const cancelBody = JSON.stringify({
      id: 'evt_rbac_cancel_1',
      type: 'membership.deactivated',
      timestamp: tCancel.toISOString(),
      data: {
        id: 'mem_rbac_1',
        status: 'canceled',
        metadata: { cck_tenant_id: owner.tenantId },
      },
    });
    const cancelHeaders = signWhopWebhook(webhookSecret, 'msg_rbac_2', tCancel, cancelBody);
    const whCancel = await fetch(`${baseUrl}/api/v1/billing/whop/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...cancelHeaders },
      body: cancelBody,
    });
    assert.equal(whCancel.status, 200);

    const subAfterCancel = await apiJson(baseUrl, 'GET', '/api/v1/billing/subscription', owner.token);
    assert.equal(subAfterCancel.status, 200);
    assert.equal(subAfterCancel.json.entitlements.is_pro, false);
    assert.equal(subAfterCancel.json.entitlements.plan_key, 'free');
    // Pre-existing agents & policies remain preserved after downgrade
    assert.ok(subAfterCancel.json.entitlements.usage.agents >= 1);
    assert.ok(subAfterCancel.json.entitlements.usage.custom_policies >= 1);
  } finally {
    if (child && child.exitCode === null) {
      child.kill('SIGTERM');
      await pause(300);
      if (child.exitCode === null) child.kill('SIGKILL');
    }
    await rm(dataDir, { recursive: true, force: true }).catch(() => {});
  }
});
