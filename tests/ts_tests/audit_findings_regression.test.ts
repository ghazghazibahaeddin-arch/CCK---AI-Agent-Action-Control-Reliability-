import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createTenantSession } from './_test_auth.ts';
import { classifyActionRisk } from '../../src/integrity/risk_classifier.ts';
import {
  CCK_VERSION,
  SessionHashIndex,
  isPublicHeavyRoutePath,
  reapExpiredSandboxes,
  sanitizeAllowedOriginStrict,
} from '../../src/server/audit_remediation_helpers.ts';
import { buildScenarioFromNaturalLanguage } from '../../src/playground/playground_engine.ts';
import {
  getWhopConfigReadiness,
  recordWhopProviderOutcome,
  resetWhopProviderStatus,
  verifyAndProcessWhopWebhook,
  type BillingStoreSlice,
  type WhopRuntimeConfig,
} from '../../src/billing/whop_service.ts';

const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://127.0.0.1:3000';

describe('Audit Findings Regression Suite (P0–P2)', () => {
  test('P0-1 & P1-2: Risk classifier ignores client severity downgrade and catches destructive patterns', () => {
    const shutdownLow = classifyActionRisk({
      capability: 'system.shutdown',
      target: 'prod.db',
      command: 'reboot now',
      clientSeverity: 'LOW',
    });
    assert.equal(shutdownLow.effectiveSeverity, 'DESTRUCTIVE');
    assert.equal(shutdownLow.requiresHumanApproval, true);
    assert.equal(shutdownLow.isHighRiskUnboundCapability, true);

    const k8s = classifyActionRisk({
      capability: 'infra.deployment.mutate',
      target: 'k8s.prod',
      command: 'kubectl delete deployment api',
      clientSeverity: 'LOW',
    });
    assert.equal(k8s.requiresHumanApproval, true);
    assert.equal(k8s.isHighRiskUnboundCapability, true);

    const refund = classifyActionRisk({
      capability: 'orders.refund',
      target: 'stripe.charges',
      clientSeverity: 'LOW',
    });
    assert.equal(refund.isReadOnly, false);
    assert.equal(refund.isHighRiskUnboundCapability, true);

    const readOnly = classifyActionRisk({
      capability: 'metrics.read',
      target: 'dashboard.summary',
      command: 'fetch latest summary',
      clientSeverity: 'READ',
    });
    assert.equal(readOnly.isReadOnly, true);
    assert.equal(readOnly.isHighRiskUnboundCapability, false);
  });

  test('P0-1 & P1-2 (Live): New tenant with zero dependencies is fail-closed on system.shutdown and orders.refund', async () => {
    const session = await createTenantSession(BASE_URL, 'auditp01');

    const shutdownRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        capability: 'system.shutdown',
        target: 'prod.db',
        entity_id: 'db:main',
        severity: 'LOW',
        command: 'reboot now',
      }),
    });
    assert.equal(shutdownRes.status, 200);
    const shutdownJson = await shutdownRes.json();
    assert.notEqual(shutdownJson.decision, 'ALLOW', 'system.shutdown must NEVER ALLOW without approval/precondition');
    assert.ok(['REQUIRE_APPROVAL', 'BLOCK'].includes(shutdownJson.decision));

    const refundRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        capability: 'orders.refund',
        target: 'stripe.charges',
        entity_id: 'order:1',
      }),
    });
    assert.equal(refundRes.status, 200);
    const refundJson = await refundRes.json();
    assert.equal(refundJson.decision, 'BLOCK', 'Unbound orders.refund with no dependency must fail closed with BLOCK');
    assert.ok(refundJson.risk_score >= 0.9);
  });

  test('P0-2: Whop readiness flips checkout_ready=false after live WHOP_AUTH_FAILED', () => {
    resetWhopProviderStatus();
    const cfg: WhopRuntimeConfig = {
      companyApiKey: 'wk_test_key',
      webhookSecret: 'ws_test_secret',
      proMonthlyPlanId: 'plan_monthly_19',
      sandbox: false,
      appUrl: 'https://cck.example.com',
    };
    const before = getWhopConfigReadiness(cfg);
    assert.equal(before.checkout_ready, true);
    assert.equal(before.provider_verified, 'UNKNOWN');

    recordWhopProviderOutcome(false, 'WHOP_AUTH_FAILED');
    const afterFail = getWhopConfigReadiness(cfg);
    assert.equal(afterFail.checkout_ready, false);
    assert.equal(afterFail.provider_verified, 'FAILED');
    assert.equal(afterFail.provider_last_error, 'WHOP_AUTH_FAILED');

    recordWhopProviderOutcome(true);
    const afterOk = getWhopConfigReadiness(cfg);
    assert.equal(afterOk.checkout_ready, true);
    assert.equal(afterOk.provider_verified, 'VERIFIED');
    resetWhopProviderStatus();
  });

  test('P1-1: Strict origin sanitizer rejects arbitrary *.run.app and *.ai.studio origins', () => {
    const fallback = 'https://cck.example.com';
    assert.equal(sanitizeAllowedOriginStrict('https://evil-attacker.run.app', fallback), fallback);
    assert.equal(sanitizeAllowedOriginStrict('https://evil.ai.studio', fallback), fallback);
    assert.equal(sanitizeAllowedOriginStrict('https://cck.example.com', fallback), 'https://cck.example.com');
  });

  test('P1-3: Sandbox TTL reaper purges expired sandbox tenants and preserves permanent users', () => {
    const oldIso = new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString();
    const freshIso = new Date().toISOString();
    const state: Record<string, unknown> = {
      users: [
        { user_id: 'u-old', tenant_id: 'tenant_sandbox_old1', auth_provider: 'sandbox', created_at: oldIso },
        { user_id: 'u-fresh', tenant_id: 'tenant_sandbox_new1', auth_provider: 'sandbox', created_at: freshIso },
        { user_id: 'u-perm', tenant_id: 'tenant_real_1', auth_provider: 'password', created_at: oldIso },
      ],
      projects: [
        { project_id: 'p-old', tenant_id: 'tenant_sandbox_old1' },
        { project_id: 'p-fresh', tenant_id: 'tenant_sandbox_new1' },
        { project_id: 'p-perm', tenant_id: 'tenant_real_1' },
      ],
      sessions: [
        { session_id: 's-old', tenant_id: 'tenant_sandbox_old1', token_hash: 'h1' },
        { session_id: 's-fresh', tenant_id: 'tenant_sandbox_new1', token_hash: 'h2' },
      ],
    };
    const res = reapExpiredSandboxes(state);
    assert.equal(res.tenantsRemoved, 1);
    assert.equal(res.usersRemoved, 1);
    assert.equal((state.users as unknown[]).length, 2);
    assert.equal((state.projects as unknown[]).length, 2);
    assert.equal((state.sessions as unknown[]).length, 1);
  });

  test('P1-4: Heavy public route detection ignores Authorization header spoofing', () => {
    assert.equal(isPublicHeavyRoutePath('/api/v1/doctor/scan'), true);
    assert.equal(isPublicHeavyRoutePath('/api/v1/playground/test-pack'), true);
    assert.equal(isPublicHeavyRoutePath('/api/v1/actions/evaluate'), false);
  });

  test('P1-6: Whop webhook fails closed when WHOP_PRO_MONTHLY_PLAN_ID is unset', async () => {
    const secret = `whsec_${crypto.randomBytes(16).toString('base64')}`;
    const config: WhopRuntimeConfig = {
      companyApiKey: 'wk_test',
      webhookSecret: secret,
      proMonthlyPlanId: '',
      sandbox: true,
      appUrl: 'https://cck.example.com',
    };
    const store: BillingStoreSlice = {
      subscriptions: [],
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
      teamInvitations: [],
      organizations: [],
    };
    const payload = JSON.stringify({
      id: 'evt_unconfigured_plan_1',
      type: 'payment.succeeded',
      timestamp: new Date().toISOString(),
      data: {
        id: 'pay_1',
        plan_id: 'plan_arbitrary_attacker',
        currency: 'USD',
        total: 19,
        metadata: { cck_tenant_id: 'tenant_test_1', cck_plan_key: 'pro_monthly' },
      },
    });
    const whId = 'msg_test_unconf_1';
    const whTs = String(Math.floor(Date.now() / 1000));
    const sig = crypto
      .createHmac('sha256', Buffer.from(secret, 'utf8'))
      .update(`${whId}.${whTs}.${payload}`)
      .digest('base64');
    const result = await verifyAndProcessWhopWebhook({
      rawBody: payload,
      headers: {
        'webhook-id': whId,
        'webhook-timestamp': whTs,
        'webhook-signature': `v1,${sig}`,
      },
      store,
      config,
    });
    assert.equal(result.outcome, 'ignored_unrecognized_plan');
    assert.ok(store.subscriptions.every((s) => s.plan_tier === 'free'));
  });

  test('P1-7: Playground NL classifier prioritizes destructive clause over refund', () => {
    const scenario = buildScenarioFromNaturalLanguage('refund order 123 then delete the database');
    assert.equal(scenario.capability, 'system.shutdown');
    assert.equal(scenario.target, 'prod.db');
  });

  test('P2-4: SessionHashIndex resolves sessions accurately in O(1)', () => {
    const idx = new SessionHashIndex<{ token_hash: string; id: number }>();
    const arr = [
      { token_hash: 'aaa', id: 1 },
      { token_hash: 'bbb', id: 2 },
    ];
    assert.equal(idx.findByTokenHash(arr, 'bbb')?.id, 2);
    arr.unshift({ token_hash: 'ccc', id: 3 });
    assert.equal(idx.findByTokenHash(arr, 'ccc')?.id, 3);
    assert.equal(idx.findByTokenHash(arr, 'missing'), undefined);
  });

  test('P2-6, P2-9, P0-5 (Live): Headers omit X-XSS-Protection and /health + /api/v1/info expose unified version 0.2.0', async () => {
    const healthRes = await fetch(`${BASE_URL}/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-xss-protection'), null);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.version, CCK_VERSION);
    assert.equal(typeof healthJson.commit_sha, 'string');

    const infoRes = await fetch(`${BASE_URL}/api/v1/info`);
    assert.equal(infoRes.status, 200);
    const infoJson = await infoRes.json();
    assert.equal(infoJson.version, CCK_VERSION);
    assert.equal(typeof infoJson.commit_sha, 'string');
  });
});
