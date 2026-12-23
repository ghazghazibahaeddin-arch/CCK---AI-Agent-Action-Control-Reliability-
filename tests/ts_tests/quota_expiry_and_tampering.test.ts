import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createTenantSession, waitForServer } from './_test_auth.ts';
import {
  type BillingStoreSlice,
  type WhopRuntimeConfig,
  getTenantEntitlements,
  checkTenantQuota,
  createWhopCheckoutSession,
} from '../../src/billing/whop_service.ts';

const LIVE_URL = process.env.CCK_TEST_BASE_URL || 'http://127.0.0.1:3000';

function makeStore(): BillingStoreSlice {
  return {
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
  };
}

test('Quota Expiry: active within 3-day renewal grace stays Pro and reports grace metadata', () => {
  const store = makeStore();
  const nowMs = Date.now();
  const periodEnd = new Date(nowMs - 86_400_000).toISOString(); // 1 day past period end
  store.subscriptions.push({
    subscription_id: 'sub-grace-1',
    tenant_id: 't-grace',
    user_id: 'u-grace',
    plan_key: 'pro_monthly',
    plan_tier: 'pro',
    billing_cycle: 'monthly',
    status: 'active',
    cancel_at_period_end: false,
    current_period_end: periodEnd,
    last_event_timestamp_ms: nowMs - 86_400_000 * 31,
    created_at: new Date(nowMs - 86_400_000 * 31).toISOString(),
    updated_at: new Date(nowMs - 86_400_000).toISOString(),
  });

  const ent = getTenantEntitlements(store, 't-grace', nowMs);
  assert.equal(ent.is_pro, true);
  assert.equal(ent.plan_key, 'pro_monthly');
  assert.equal(ent.in_grace_period, true);
  assert.ok(ent.grace_period_ends_at);
  assert.match(ent.expiry_note, /grace/i);
  assert.equal(ent.quota_reset_policy, 'capacity_active_counts');
});

test('Quota Expiry: lapsed active subscription flips status to expired and unlocks re-checkout', async () => {
  const store = makeStore();
  const nowMs = Date.now();
  const lapsedEnd = new Date(nowMs - 86_400_000 * 4).toISOString(); // 4 days past period end (>3d grace)
  store.subscriptions.push({
    subscription_id: 'sub-lapsed-1',
    tenant_id: 't-lapsed',
    user_id: 'u-lapsed',
    plan_key: 'pro_monthly',
    plan_tier: 'pro',
    billing_cycle: 'monthly',
    status: 'active',
    cancel_at_period_end: false,
    current_period_end: lapsedEnd,
    last_event_timestamp_ms: nowMs - 86_400_000 * 34,
    created_at: new Date(nowMs - 86_400_000 * 34).toISOString(),
    updated_at: new Date(nowMs - 86_400_000 * 4).toISOString(),
  });

  const ent = getTenantEntitlements(store, 't-lapsed', nowMs);
  assert.equal(ent.is_pro, false);
  assert.equal(ent.plan_key, 'free');
  assert.equal(ent.status, 'expired');
  assert.equal(ent.in_grace_period, false);
  assert.match(ent.expiry_note, /ended|reverted/i);

  // Confirm lapsed same-plan checkout is NOT rejected with 409 ALREADY_SUBSCRIBED_TO_PLAN
  const config: WhopRuntimeConfig = {
    companyApiKey: 'test_key_123',
    webhookSecret: 'whsec_test',
    proMonthlyPlanId: 'plan_monthly_test',
    sandbox: true,
    appUrl: 'http://localhost:3000',
  };
  const fakeFetch: typeof fetch = async () =>
    new Response(
      JSON.stringify({ id: 'ch_recheckout_1', purchase_url: 'https://sandbox.whop.com/checkout/ch_recheckout_1' }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  const res = await createWhopCheckoutSession({
    store,
    config,
    tenantId: 't-lapsed',
    userId: 'u-lapsed',
    planKey: 'pro_monthly',
    customFetch: fakeFetch,
  });
  assert.equal(res.ok, true);
});

test('Quota Expiry: canceled_at_period_end revokes strictly at period end with no grace window', () => {
  const store = makeStore();
  const nowMs = Date.now();
  const justEnded = new Date(nowMs - 60_000).toISOString(); // 1 minute past period end
  store.subscriptions.push({
    subscription_id: 'sub-cancel-1',
    tenant_id: 't-cancel',
    user_id: 'u-cancel',
    plan_key: 'pro_monthly',
    plan_tier: 'pro',
    billing_cycle: 'monthly',
    status: 'canceled_at_period_end',
    cancel_at_period_end: true,
    current_period_end: justEnded,
    last_event_timestamp_ms: nowMs - 86_400_000,
    created_at: new Date(nowMs - 86_400_000 * 30).toISOString(),
    updated_at: new Date(nowMs - 86_400_000).toISOString(),
  });

  const ent = getTenantEntitlements(store, 't-cancel', nowMs);
  assert.equal(ent.is_pro, false);
  assert.equal(ent.plan_key, 'free');
  assert.equal(ent.status, 'expired');
  assert.equal(ent.in_grace_period, false);
  assert.equal(ent.action_gate_fail_closed, true);

  // Quota check enforces Free limit after strict expiry
  store.projects.push({ tenant_id: 't-cancel' }, { tenant_id: 't-cancel' }, { tenant_id: 't-cancel' });
  const quota = checkTenantQuota(store, 't-cancel', 'max_projects');
  assert.equal(quota.allowed, false);
  if (!quota.allowed) {
    assert.equal(quota.statusCode, 402);
    assert.equal(quota.body.error, 'PRO_PLAN_REQUIRED');
  }
});

test('Live CCK Server: Free org creation cap, nonexistent project_id check, and anti-tampering', async () => {
  await waitForServer(LIVE_URL);
  const tenant = await createTenantSession(LIVE_URL, 'quota_tamper');

  // Verify expiry metadata is returned on live entitlements endpoint
  const subRes = await fetch(`${LIVE_URL}/api/v1/billing/subscription`, { headers: tenant.headers });
  assert.equal(subRes.status, 200);
  const subBody = (await subRes.json()) as {
    entitlements: {
      plan_key: string;
      quota_reset_policy: string;
      expiry_note: string;
      action_gate_fail_closed: boolean;
    };
  };
  assert.equal(subBody.entitlements.plan_key, 'free');
  assert.equal(subBody.entitlements.quota_reset_policy, 'capacity_active_counts');
  assert.ok(subBody.entitlements.expiry_note.length > 10);
  assert.equal(subBody.entitlements.action_gate_fail_closed, true);

  // Explicit nonexistent project_id must fail closed with 404 PROJECT_NOT_FOUND
  const badProjAgentRes = await fetch(`${LIVE_URL}/api/v1/agents`, {
    method: 'POST',
    headers: tenant.headers,
    body: JSON.stringify({
      name: 'Orphan Agent Test',
      target_capability: 'billing.refund',
      project_id: `proj-nonexistent-${crypto.randomUUID().slice(0, 6)}`,
    }),
  });
  assert.equal(badProjAgentRes.status, 404);
  const badProjErr = (await badProjAgentRes.json()) as { error?: string };
  assert.equal(badProjErr.error, 'PROJECT_NOT_FOUND');

  // Free user starts with 1 starter org; attempting to create a 2nd Free org hits 402 (prevents quota multiplication)
  const orgListRes = await fetch(`${LIVE_URL}/api/v1/organizations`, { headers: tenant.headers });
  assert.equal(orgListRes.status, 200);
  const orgList = (await orgListRes.json()) as { organizations: Array<{ org_id: string }> };
  assert.equal(orgList.organizations.length, 1);

  const blockedOrgRes = await fetch(`${LIVE_URL}/api/v1/organizations`, {
    method: 'POST',
    headers: tenant.headers,
    body: JSON.stringify({ name: 'Free Bypass Org 2' }),
  });
  assert.equal(blockedOrgRes.status, 402);
  const blockedOrgBody = (await blockedOrgRes.json()) as { error?: string; quota_metric?: string; limit?: number };
  assert.equal(blockedOrgBody.error, 'PRO_PLAN_REQUIRED');
  assert.equal(blockedOrgBody.quota_metric, 'max_organizations');
  assert.equal(blockedOrgBody.limit, 1);
});
