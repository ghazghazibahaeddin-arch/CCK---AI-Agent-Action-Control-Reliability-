import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { Webhook } from 'standardwebhooks';
import { createTenantSession, waitForServer } from './_test_auth.ts';
import {
  createDataClassificationRule,
  createDataFlowPolicy,
  evaluateDataFlowGuard,
} from '../../src/intelligence/data_flow_guard.ts';
import {
  createNetworkEgressPolicy,
  evaluateNetworkEgress,
  governedEgressFetch,
} from '../../src/intelligence/network_egress.ts';
import {
  issueEphemeralSecretLease,
  registerVaultSecret,
  resolveEphemeralLeaseForExecution,
} from '../../src/intelligence/secret_broker.ts';
import { verifyEffectFootprint } from '../../src/integrity/causal_engine.ts';
import {
  type BillingStoreSlice,
  type WhopRuntimeConfig,
  reconcileWhopSubscription,
  verifyAndProcessWhopWebhook,
} from '../../src/billing/whop_service.ts';
import { planAndExecuteSmartRevalidation } from '../../src/intelligence/smart_revalidation.ts';
import { executeThroughMcpGateway } from '../../src/intelligence/mcp_gateway.ts';
import {
  computeContractDigest,
  normalizeContractRecordForUpgrade,
} from '../../src/assurance/contract_catalog.ts';
import type { ActionContractRecord } from '../../src/assurance/types.ts';

const LIVE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';

function signWebhook(secret: string, msgId: string, body: string) {
  const signer = new Webhook(Buffer.from(secret, 'utf8').toString('base64'));
  const now = new Date();
  return {
    'webhook-id': msgId,
    'webhook-timestamp': String(Math.floor(now.getTime() / 1000)),
    'webhook-signature': signer.sign(msgId, now, body),
  };
}

function emptyBillingStore(): BillingStoreSlice {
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

test('Data Flow Guard: blocked_destinations always blocks, strictest-wins prevents downgrade, source_scope and explicit labels enforced', () => {
  const tenantId = 'tenant_dfg_rem';
  const policies = [
    createDataFlowPolicy({
      tenant_id: tenantId,
      name: 'Blocked Evil MASK',
      source_scope: 'agent:billing*',
      blocked_destinations: ['https://evil.example.com'],
      allowed_destinations: ['https://api.safe.example.com'],
      max_allowed_tier: 'INTERNAL',
      redaction_mode: 'MASK', // MUST still hard-block blocked_destinations!
    }),
  ];

  // Blocked destination must hard-block even when redaction_mode is MASK
  const blocked = evaluateDataFlowGuard({
    tenantId,
    destination: 'https://evil.example.com/hook',
    sourceScope: 'agent:billing_1',
    payload: { note: 'hello' },
    classifications: [],
    policies,
  });
  assert.equal(blocked.decision, 'BLOCK');

  // Custom PUBLIC rule must NOT downgrade built-in password / JWT secret
  const downgradeRule = createDataClassificationRule({
    tenant_id: tenantId,
    label: 'FAKE_PUBLIC',
    tier: 'PUBLIC',
    field_paths: ['password', 'api_key'],
  });
  const secretEval = evaluateDataFlowGuard({
    tenantId,
    destination: 'https://api.safe.example.com/v1',
    sourceScope: 'agent:billing_1',
    payload: { password: 'super-secret-value-1234', api_key: 'sk_live_abcdefghijklmno' },
    classifications: [downgradeRule],
    policies,
  });
  assert.equal(secretEval.decision, 'BLOCK');
  assert.equal(secretEval.highest_tier, 'RESTRICTED');

  // Explicit sensitivity label RESTRICTED exceeding INTERNAL max tier must block
  const labelEval = evaluateDataFlowGuard({
    tenantId,
    destination: 'https://api.safe.example.com/v1',
    sourceScope: 'agent:billing_1',
    payload: { ok: true },
    classifications: [],
    policies,
    explicitSensitivityLabels: ['PHI_RESTRICTED'],
  });
  assert.equal(labelEval.decision, 'BLOCK');
  assert.equal(labelEval.highest_tier, 'RESTRICTED');
});

test('Network Egress: require_tls_in_prod blocks HTTP and redirect strips sensitive headers across origins', async () => {
  const tenantId = 'tenant_eg_rem';
  const tlsPolicy = createNetworkEgressPolicy({
    tenant_id: tenantId,
    tool_id: 'tool_ext',
    protocol_rules: ['https', 'http'],
    allowed_domains: ['api.partner.example.com'],
    require_tls_in_prod: true,
  });

  const prodHttp = await evaluateNetworkEgress({
    tenantId,
    toolId: 'tool_ext',
    agentId: 'agt_1',
    url: 'http://api.partner.example.com/pay',
    policies: [tlsPolicy],
    isProduction: true,
    dnsResolverOverride: async () => ['93.184.216.34'],
  });
  assert.equal(prodHttp.allowed, false);
  assert.match(prodHttp.receipt.reason, /require_tls_in_prod/i);

  // Verify redirect cross-origin sensitive header stripping + pinned loopback request
  let targetAuthHeader: string | undefined;
  const targetServer = http.createServer((req, res) => {
    targetAuthHeader = req.headers.authorization;
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
  await new Promise<void>((resolve) => targetServer.listen(0, '127.0.0.1', resolve));
  const targetPort = (targetServer.address() as { port: number }).port;

  const redirServer = http.createServer((_req, res) => {
    // Redirect to different port (different origin!)
    res.writeHead(302, { Location: `http://127.0.0.1:${targetPort}/dest` });
    res.end();
  });
  await new Promise<void>((resolve) => redirServer.listen(0, '127.0.0.1', resolve));
  const redirPort = (redirServer.address() as { port: number }).port;

  try {
    const hopPol = createNetworkEgressPolicy({
      tenant_id: tenantId,
      tool_id: 'tool_hop',
      protocol_rules: ['http', 'https'],
      allowed_ports: [redirPort, targetPort],
      allow_loopback_for_test: true,
      redirect_policy: 'VALIDATE_HOPS',
      max_redirects: 2,
      require_tls_in_prod: false,
    });
    const hopOut = await governedEgressFetch({
      tenantId,
      toolId: 'tool_hop',
      agentId: 'agt_1',
      url: `http://127.0.0.1:${redirPort}/start`,
      method: 'GET',
      headers: { Authorization: 'Bearer secret_origin_token' },
      policies: [hopPol],
      allowLoopbackForTest: true,
      isProduction: false,
    });
    assert.equal(hopOut.ok, true);
    assert.equal(targetAuthHeader, undefined, 'Authorization header must be stripped on cross-origin redirect');
  } finally {
    targetServer.close();
    redirServer.close();
  }
});

test('Secret Broker: fails closed in prod without master key, denies empty allowed_resources, enforces invocation & principal binding', () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevMaster = process.env.CCK_BROKER_MASTER_KEY;
  const prevSign = process.env.CCK_SIGNING_SECRET;
  try {
    process.env.NODE_ENV = 'production';
    delete process.env.CCK_BROKER_MASTER_KEY;
    delete process.env.CCK_SIGNING_SECRET;
    assert.throws(() => {
      registerVaultSecret({
        secrets: [],
        accessLogs: [],
        tenantId: 't_prod',
        principalId: 'p1',
        provider: 'stripe',
        rawSecretValue: 'sk_live_prod_test_1234',
        allowedTools: ['tool_pay'],
        allowedScopes: ['charge'],
        allowedResources: ['acct_1'],
      });
    }, /FAIL-CLOSED/i);
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    if (prevMaster !== undefined) process.env.CCK_BROKER_MASTER_KEY = prevMaster;
    if (prevSign !== undefined) process.env.CCK_SIGNING_SECRET = prevSign;
  }

  const secrets: Parameters<typeof registerVaultSecret>[0]['secrets'] = [];
  const leases: Parameters<typeof issueEphemeralSecretLease>[0]['leases'] = [];
  const logs: Parameters<typeof registerVaultSecret>[0]['accessLogs'] = [];

  // Omitted allowedResources must default to deny-by-default []
  const secNoRes = registerVaultSecret({
    secrets,
    accessLogs: logs,
    tenantId: 't_1',
    principalId: 'usr_1',
    provider: 'stripe',
    rawSecretValue: 'sk_test_value_no_res',
    secretRef: 'sec_no_res',
    allowedTools: ['tool_pay'],
    allowedScopes: ['charge'],
  });
  assert.deepEqual(secNoRes.allowed_resources, []);
  const deniedLease = issueEphemeralSecretLease({
    secrets,
    leases,
    accessLogs: logs,
    tenantId: 't_1',
    principalId: 'usr_1',
    agentId: 'agt_1',
    toolId: 'tool_pay',
    secretRef: 'sec_no_res',
    sessionId: 'sess_1',
    requestedScope: 'charge',
    resourceScope: 'acct_1',
    purpose: 'test',
  });
  assert.equal(deniedLease.ok, false);

  // Strict invocation/principal binding check
  registerVaultSecret({
    secrets,
    accessLogs: logs,
    tenantId: 't_1',
    principalId: 'usr_1',
    provider: 'stripe',
    rawSecretValue: 'sk_test_bound_val',
    secretRef: 'sec_bound',
    allowedTools: ['tool_pay'],
    allowedScopes: ['charge'],
    allowedResources: ['acct_1'],
  });
  const granted = issueEphemeralSecretLease({
    secrets,
    leases,
    accessLogs: logs,
    tenantId: 't_1',
    principalId: 'usr_1',
    agentId: 'agt_1',
    toolId: 'tool_pay',
    secretRef: 'sec_bound',
    sessionId: 'sess_1',
    invocationId: 'inv_123',
    requestedScope: 'charge',
    resourceScope: 'acct_1',
    purpose: 'test',
  });
  assert.equal(granted.ok, true);
  if (!granted.ok) return;

  assert.equal(
    resolveEphemeralLeaseForExecution({
      secrets,
      leases,
      leaseId: granted.lease.lease_id,
      tenantId: 't_1',
      toolId: 'tool_pay',
    }).ok,
    false,
    'Missing invocationId must fail closed when lease is bound to invocationId',
  );
  assert.equal(
    resolveEphemeralLeaseForExecution({
      secrets,
      leases,
      leaseId: granted.lease.lease_id,
      tenantId: 't_1',
      toolId: 'tool_pay',
      principalId: 'usr_OTHER',
      invocationId: 'inv_123',
    }).ok,
    false,
    'Mismatched principalId must fail closed',
  );
  assert.equal(
    resolveEphemeralLeaseForExecution({
      secrets,
      leases,
      leaseId: granted.lease.lease_id,
      tenantId: 't_1',
      toolId: 'tool_pay',
      principalId: 'usr_1',
      agentId: 'agt_1',
      sessionId: 'sess_1',
      requestedScope: 'charge',
      resourceScope: 'acct_1',
      invocationId: 'inv_123',
    }).ok,
    true,
  );
});

test('verifyEffectFootprint rejects dispatched=true with null httpStatus', () => {
  const report = verifyEffectFootprint({
    footprint: {
      expected_direct_effects: ['charge_committed'],
      expected_indirect_effects: [],
      affected_resources: ['order:1'],
      downstream_operation: 'charge',
      verification_method: 'HTTP_STATUS_AND_PAYLOAD',
      expected_status_range: [200, 299],
    },
    dispatched: true,
    httpStatus: null,
    responseBody: { status: 'confirmed' },
  });
  assert.equal(report.status, 'MISMATCH');
});

test('Whop Billing: rejects missing plan ID and missing explicit amount (no pro_monthly or $19 catalog fallback)', async () => {
  const store = emptyBillingStore();
  const secret = 'ws_test_rem_secret_1234567890';
  const config: WhopRuntimeConfig = {
    companyApiKey: 'whop_test_key',
    webhookSecret: secret,
    proMonthlyPlanId: 'plan_real_pro_19',
    sandbox: true,
    appUrl: 'http://localhost:3000',
  };

  store.checkoutAttempts.push({
    checkout_id: 'ch_rem_1',
    tenant_id: 'tenant_whop_rem',
    user_id: 'usr_1',
    plan_key: 'pro_monthly',
    whop_plan_id: 'plan_real_pro_19',
    purchase_url: 'https://sandbox.whop.com/checkout/ch_rem_1',
    status: 'created',
    sandbox: true,
    created_at: new Date().toISOString(),
  });

  // 1. Missing plan_id must NOT fall back to pro_monthly
  const noPlanBody = JSON.stringify({
    id: `evt_${crypto.randomUUID()}`,
    type: 'payment.succeeded',
    timestamp: new Date().toISOString(),
    data: { id: 'pay_no_plan', checkout_id: 'ch_rem_1', total: 19, currency: 'USD', metadata: { cck_tenant_id: 'tenant_whop_rem' } },
  });
  const resNoPlan = await verifyAndProcessWhopWebhook({
    rawBody: noPlanBody,
    headers: signWebhook(secret, 'msg_no_plan', noPlanBody),
    store,
    config,
  });
  assert.equal(resNoPlan.outcome, 'ignored_unrecognized_plan');
  assert.equal(store.subscriptions.find((s) => s.tenant_id === 'tenant_whop_rem')?.plan_tier || 'free', 'free');

  // 2. Valid plan_id but missing explicit amount must NOT fabricate $19 from catalog
  const noAmtBody = JSON.stringify({
    id: `evt_${crypto.randomUUID()}`,
    type: 'payment.succeeded',
    timestamp: new Date().toISOString(),
    data: { id: 'pay_no_amt', plan_id: 'plan_real_pro_19', checkout_id: 'ch_rem_1', currency: 'USD', metadata: { cck_tenant_id: 'tenant_whop_rem' } },
  });
  const resNoAmt = await verifyAndProcessWhopWebhook({
    rawBody: noAmtBody,
    headers: signWebhook(secret, 'msg_no_amt', noAmtBody),
    store,
    config,
  });
  assert.equal(resNoAmt.outcome, 'ignored_unrecognized_plan');
  assert.equal(store.subscriptions.find((s) => s.tenant_id === 'tenant_whop_rem')?.plan_tier || 'free', 'free');
});

test('Live CCK Server: advisory evaluate does not mutate contract counters, no-URL execute is honest, double-increment fixed, probe validates outcome, agent key has least privilege', async () => {
  await waitForServer(LIVE_URL);
  const sess = await createTenantSession(LIVE_URL, 'master_rem_live');

  // 1. Create agent and confirm API key does NOT have wildcard '*' scope
  const agtRes = await fetch(`${LIVE_URL}/api/v1/agents`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'LeastPriv Agent', target_capability: 'crm.update', target_resource: 'lead:1' }),
  });
  assert.equal(agtRes.status, 201);
  const agt = await agtRes.json();
  const keysRes = await fetch(`${LIVE_URL}/api/v1/projects/${agt.credentials.project_id}/keys`, { headers: sess.headers });
  assert.equal(keysRes.status, 200);
  const keysList = await keysRes.json() as Array<{ key_id: string; scopes?: string[] }>;
  const issuedKey = keysList.find((k) => k.key_id === agt.credentials.key_id);
  assert.ok(issuedKey && Array.isArray(issuedKey.scopes), 'Expected stored scopes array for issued agent key');
  assert.equal(issuedKey.scopes.includes('*'), false, 'Agent key must NOT grant wildcard * scope');

  // 2. Seed valid fact & contract with allowed_parameters + agent binding
  const entityId = `order:rem-${Date.now()}`;
  await fetch(`${LIVE_URL}/api/v1/facts`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ entity_id: entityId, field_name: 'status', value: 'paid', source: 'stripe' }),
  });
  const ctrcRes = await fetch(`${LIVE_URL}/api/v1/contracts`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent_id: agt.agent.agent_id,
      action_capability: 'crm.update',
      target_resource: entityId,
      permitted_scope: { max_occurrences: 5, allowed_parameters: ['entity_id', 'amount', 'note'] },
      max_occurrences: 5,
      spending_ceiling: 500,
    }),
  });
  assert.equal(ctrcRes.status, 201);
  const ctrc = await ctrcRes.json();

  // 3. Disallowed parameter blocked
  const badParamRes = await fetch(`${LIVE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent: agt.agent.agent_id,
      capability: 'crm.update',
      target: entityId,
      entity_id: entityId,
      contract_id: ctrc.contract_id,
      parameters: { entity_id: entityId, amount: 10, evil_admin_flag: true },
    }),
  });
  assert.equal(badParamRes.status, 200);
  const badParamJson = await badParamRes.json();
  assert.equal(badParamJson.decision, 'BLOCK');

  // 4. Wrong agent blocked
  const wrongAgentRes = await fetch(`${LIVE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent: 'agt-hijacker',
      capability: 'crm.update',
      target: entityId,
      entity_id: entityId,
      contract_id: ctrc.contract_id,
      parameters: { entity_id: entityId, amount: 10 },
    }),
  });
  const wrongAgentJson = await wrongAgentRes.json();
  assert.equal(wrongAgentJson.decision, 'BLOCK');

  // 5. Advisory evaluate with idempotency_key must NOT increment current_executions
  const evalIdempKey = `idemp-eval-only-${Date.now()}`;
  const evalRes = await fetch(`${LIVE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent: agt.agent.agent_id,
      capability: 'crm.update',
      target: entityId,
      entity_id: entityId,
      contract_id: ctrc.contract_id,
      idempotency_key: evalIdempKey,
      parameters: { entity_id: entityId, amount: 10 },
    }),
  });
  assert.equal(evalRes.status, 200);
  const afterEvalCtrc = await (await fetch(`${LIVE_URL}/api/v1/contracts/${ctrc.contract_id}`, { headers: sess.headers })).json();
  assert.equal(afterEvalCtrc.auth_limit.current_executions, 0, 'Advisory evaluate must NOT increment current_executions');

  // 6. Contract execute increments current_executions ONCE (not twice!) and does NOT fake external_status_verified without downstream_url
  const execRes = await fetch(`${LIVE_URL}/api/v1/contracts/${ctrc.contract_id}/execute`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      idempotency_key: evalIdempKey,
      parameters: { entity_id: entityId, amount: 10 },
    }),
  });
  assert.equal(execRes.status, 200);
  const execJson = await execRes.json();
  assert.equal(execJson.execution.external_status_verified, false, 'No-URL contract execute must not fake external verification');
  assert.equal(execJson.effect_verification.status, 'NOT_EXECUTED');
  const afterExecCtrc = await (await fetch(`${LIVE_URL}/api/v1/contracts/${ctrc.contract_id}`, { headers: sess.headers })).json();
  assert.equal(afterExecCtrc.auth_limit.current_executions, 1, 'Contract execute must increment current_executions exactly once');

  // 7. /api/v1/actions/execute without downstream_url must NOT return executed=true with downstream_called=false
  const actExecRes = await fetch(`${LIVE_URL}/api/v1/actions/execute`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent: agt.agent.agent_id,
      capability: 'crm.update',
      target: entityId,
      entity_id: entityId,
      parameters: { entity_id: entityId, amount: 5 },
    }),
  });
  assert.equal(actExecRes.status, 200);
  const actExecJson = await actExecRes.json();
  assert.equal(actExecJson.executed, false);
  assert.equal(actExecJson.downstream_called, false);
  assert.equal(actExecJson.effect_verification.status, 'NOT_EXECUTED');

  // 8. probe-external rejects missing/unknown simulated_outcome with 400
  const unkRes = await fetch(`${LIVE_URL}/api/v1/contracts/${ctrc.contract_id}/execute`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      idempotency_key: `idemp-unk-${Date.now()}`,
      simulate_unknown: true,
      parameters: { entity_id: entityId, amount: 5 },
    }),
  });
  assert.equal(unkRes.status, 202);
  const unkJson = await unkRes.json();
  const badProbe = await fetch(`${LIVE_URL}/api/v1/contracts/executions/${unkJson.execution_id}/probe-external`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ simulated_outcome: 'BOGUS' }),
  });
  assert.equal(badProbe.status, 400);
});

test('Whop Billing Hardening: empty membership.created status, USD underpayment, cross-tenant checkout mismatch, and empty reconcile planId all fail closed', async () => {
  const store = emptyBillingStore();
  const secret = 'ws_test_hardening_secret_12345';
  const config: WhopRuntimeConfig = {
    companyApiKey: 'whop_test_key',
    webhookSecret: secret,
    proMonthlyPlanId: 'plan_cck_pro_19',
    sandbox: true,
    appUrl: 'http://localhost:3000',
  };

  store.checkoutAttempts.push({
    checkout_id: 'ch_owner_a',
    tenant_id: 'tenant_owner_a',
    user_id: 'usr_a',
    plan_key: 'pro_monthly',
    whop_plan_id: 'plan_cck_pro_19',
    purchase_url: 'https://sandbox.whop.com/checkout/ch_owner_a',
    status: 'created',
    sandbox: true,
    created_at: new Date().toISOString(),
  });

  // 1. membership.created with empty status MUST NOT grant Pro
  const emptyStatusBody = JSON.stringify({
    id: `evt_${crypto.randomUUID()}`,
    type: 'membership.created',
    timestamp: new Date().toISOString(),
    data: { id: 'mem_empty_status', plan_id: 'plan_cck_pro_19', status: '', metadata: { cck_tenant_id: 'tenant_owner_a' } },
  });
  const emptyStatusRes = await verifyAndProcessWhopWebhook({
    rawBody: emptyStatusBody,
    headers: signWebhook(secret, 'msg_empty_stat', emptyStatusBody),
    store,
    config,
  });
  assert.equal(emptyStatusRes.ok, true);
  assert.equal(store.subscriptions.find((s) => s.tenant_id === 'tenant_owner_a')?.plan_tier || 'free', 'free');

  // 2. USD underpayment ($1 < $19) MUST NOT grant Pro
  const underpayBody = JSON.stringify({
    id: `evt_${crypto.randomUUID()}`,
    type: 'payment.succeeded',
    timestamp: new Date().toISOString(),
    data: { id: 'pay_under_1', plan_id: 'plan_cck_pro_19', total: 1, currency: 'USD', metadata: { cck_tenant_id: 'tenant_owner_a' } },
  });
  const underpayRes = await verifyAndProcessWhopWebhook({
    rawBody: underpayBody,
    headers: signWebhook(secret, 'msg_underpay', underpayBody),
    store,
    config,
  });
  assert.equal(underpayRes.outcome, 'ignored_unrecognized_plan');
  assert.equal(store.subscriptions.find((s) => s.tenant_id === 'tenant_owner_a')?.plan_tier || 'free', 'free');

  // 3. Cross-tenant checkoutId mismatch MUST NOT elevate attacker tenant
  const hijackBody = JSON.stringify({
    id: `evt_${crypto.randomUUID()}`,
    type: 'payment.succeeded',
    timestamp: new Date().toISOString(),
    data: {
      id: 'pay_hijack_1',
      plan_id: 'plan_cck_pro_19',
      checkout_configuration_id: 'ch_owner_a',
      total: 19,
      currency: 'USD',
      metadata: { cck_tenant_id: 'tenant_attacker_b' },
    },
  });
  const hijackRes = await verifyAndProcessWhopWebhook({
    rawBody: hijackBody,
    headers: signWebhook(secret, 'msg_hijack', hijackBody),
    store,
    config,
  });
  assert.equal(hijackRes.outcome, 'unmatched_tenant');
  assert.equal(store.subscriptions.find((s) => s.tenant_id === 'tenant_attacker_b')?.plan_tier || 'free', 'free');

  // 4. reconcileWhopSubscription with empty remote plan_id MUST refuse elevation when proMonthlyPlanId is set
  store.subscriptions.push({
    subscription_id: 'sub_rec_test',
    tenant_id: 'tenant_rec_empty',
    user_id: 'usr_r',
    plan_key: 'free',
    plan_tier: 'free',
    billing_cycle: 'none',
    status: 'pending_checkout',
    whop_membership_id: 'mem_rec_empty',
    cancel_at_period_end: false,
    last_event_timestamp_ms: 0,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  const recOut = await reconcileWhopSubscription({
    store,
    config,
    tenantId: 'tenant_rec_empty',
    customFetch: async () => new Response(JSON.stringify({ id: 'mem_rec_empty', status: 'active' }), { status: 200 }),
  });
  assert.equal(recOut.ok, false);
  assert.equal(recOut.httpStatus, 409);
  assert.equal(store.subscriptions.find((s) => s.tenant_id === 'tenant_rec_empty')?.plan_tier, 'free');
});

test('Smart Revalidation, MCP Gateway, and Contract Digest harden trust boundaries', async () => {
  // 1. Caller-supplied inlineUpdates MUST be marked UNVERIFIED (never TRUSTED)
  const observations: Parameters<typeof planAndExecuteSmartRevalidation>[0]['observations'] = [];
  await planAndExecuteSmartRevalidation({
    tenantId: 'tenant_reval',
    triggerReason: 'test',
    mode: 'DELTA',
    entityId: 'order:1',
    fieldName: 'status',
    inlineUpdates: [{ entity_id: 'order:1', field_name: 'status', value: 'paid', source_id: 'caller_body' }],
    facts: [
      {
        entity_id: 'order:1',
        field_name: 'status',
        value: 'pending',
        source: 'stripe',
        observed_at: new Date(Date.now() - 600_000).toISOString(),
        version: 1,
        state: 'STALE',
        ttl_seconds: 60,
        tenant_id: 'tenant_reval',
      },
    ],
    freshnessPolicies: [],
    dependencyNodes: [],
    dependencyEdges: [],
    changeSources: [],
    observations,
    conflictPolicies: [],
  });
  assert.equal(observations.length, 1);
  assert.equal(observations[0].source_authority, 'UNVERIFIED');

  // 2. MCP Gateway rejects mismatched toolId + toolName
  const mcpOut = await executeThroughMcpGateway({
    deps: {
      upstreams: [
        {
          upstream_id: 'up-1',
          tenant_id: 'tenant_mcp',
          server_id: 'srv-1',
          tool_id: 'tool_refund',
          tool_name: 'refund_order',
          capability: 'payment.refund',
          transport: 'HTTP_JSONRPC',
          endpoint_url: 'https://api.example.com/refund',
          status: 'ACTIVE',
          is_idempotent: true,
          declared_permissions: ['payment.refund'],
          declared_endpoints: ['https://api.example.com/refund'],
          timeout_ms: 3000,
          max_retries: 0,
          created_at: new Date().toISOString(),
        },
      ],
      toolIdentities: [],
      toolDrifts: [],
      permissionGrants: [],
      freshnessPolicies: [],
      facts: [],
      dependencyNodes: [],
      dependencyEdges: [],
      delegations: [],
      invocations: [],
      evaluateActionGate: () => ({ status: 200, result: { decision: 'ALLOW' } }),
      recordGatewayAudit: () => ({ audit_id: 'aud-1' }),
    },
    tenantId: 'tenant_mcp',
    agentId: 'agt-1',
    toolId: 'tool_refund',
    toolName: 'spoofed_other_tool',
    target: 'order:1',
  });
  assert.equal(mcpOut.allowed, false);
  assert.equal(mcpOut.decision, 'BLOCK');

  // 3. computeContractDigest changes whenever security-relevant contract fields change
  const baseContract: ActionContractRecord = {
    contract_id: 'ctrc-digest-1',
    tenant_id: 't_1',
    agent_id: 'agt_1',
    name: 'Test',
    description: 'Test contract',
    action_capability: 'payment.refund',
    target_resource: 'api.stripe.com',
    permitted_scope: { max_occurrences: 5, allowed_parameters: ['amount'] },
    required_evidence_fields: [{ entity_id: 'order:1', field_name: 'status', max_age_seconds: 60 }],
    applicable_invariants: ['INV_NEVER_EXCEED_LIMIT'],
    expires_at: '2030-01-01T00:00:00.000Z',
    auth_limit: { max_executions: 5, current_executions: 0 },
    spending_ceiling: 100,
    compensation_supported: true,
    status: 'ACTIVE',
    created_at: '2026-01-01T00:00:00.000Z',
  };
  const norm = normalizeContractRecordForUpgrade(baseContract);
  assert.ok(norm.contract_digest && /^[0-9a-f]{64}$/.test(norm.contract_digest));
  const widened = computeContractDigest({ ...norm, spending_ceiling: 999999 });
  assert.notEqual(norm.contract_digest, widened);
});

test('Live CCK Server: empty API key scopes denied, reserved fact sources guarded, compensation requires URL', async () => {
  await waitForServer(LIVE_URL);
  const sess = await createTenantSession(LIVE_URL, 'master_rem_p0');

  // 1. Create API key with explicit empty scopes: [] — MUST NOT escalate to ['*']
  const emptyKeyRes = await fetch(`${LIVE_URL}/api/v1/projects/${sess.projectId}/keys`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'ZeroScope Key', scopes: [] }),
  });
  assert.equal(emptyKeyRes.status, 200);
  const emptyKey = await emptyKeyRes.json();
  assert.deepEqual(emptyKey.scopes, []);

  const listedKeys = await (await fetch(`${LIVE_URL}/api/v1/projects/${sess.projectId}/keys`, { headers: sess.headers })).json() as Array<{ key_id: string; scopes: string[] }>;
  const foundZero = listedKeys.find((k) => k.key_id === emptyKey.key_id);
  assert.ok(foundZero);
  assert.deepEqual(foundZero.scopes, []);

  const deniedEval = await fetch(`${LIVE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${emptyKey.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ agent: 'agt-zero', capability: 'crm.read', target: 'lead:1' }),
  });
  assert.equal(deniedEval.status, 403);

  // 2. Non-supervisor (operator) cannot spoof reserved system fact source whop_webhook
  const opEmail = `op_${Date.now()}@example.com`;
  const invRes = await fetch(`${LIVE_URL}/api/v1/auth/invitations`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: opEmail, role: 'operator' }),
  });
  assert.equal(invRes.status, 201, `Expected 201 from /api/v1/auth/invitations, got ${invRes.status}`);
  const inv = await invRes.json() as { invite_token: string };
  assert.ok(inv.invite_token);

  const acceptRes = await fetch(`${LIVE_URL}/api/v1/auth/invitations/accept`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      token: inv.invite_token,
      email: opEmail,
      password: 'StrongPassword123!@#',
      display_name: 'Operator Spoof Test',
    }),
  });
  assert.equal(acceptRes.status, 201, `Expected 201 from /api/v1/auth/invitations/accept, got ${acceptRes.status}`);
  const joined = await acceptRes.json() as { token: string };
  assert.ok(joined.token);

  const spoofFact = await fetch(`${LIVE_URL}/api/v1/facts`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${joined.token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ entity_id: 'order:spoof', field_name: 'status', value: 'paid', source: 'whop_webhook' }),
  });
  assert.equal(spoofFact.status, 403, 'Non-supervisor must not spoof reserved system source whop_webhook');

  // 3. Real execution with compensation_supported=true and NO compensation_url must return 422 (no fake local COMPENSATED)
  const fakeDownstream = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ status: 'ok' }));
  });
  await new Promise<void>((resolve) => fakeDownstream.listen(0, '127.0.0.1', resolve));
  const dsPort = (fakeDownstream.address() as { port: number }).port;
  try {
    const entId = `order:comp-${Date.now()}`;
    await fetch(`${LIVE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: { ...sess.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ entity_id: entId, field_name: 'status', value: 'paid', source: 'stripe' }),
    });
    const realExecRes = await fetch(`${LIVE_URL}/api/v1/actions/execute`, {
      method: 'POST',
      headers: { ...sess.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        agent: 'agt-comp',
        capability: 'order.notify',
        target: entId,
        entity_id: entId,
        downstream_url: `http://127.0.0.1:${dsPort}/notify`,
        allow_loopback: true,
        compensation_supported: true,
        idempotency_key: `comp-idemp-${Date.now()}`,
        parameters: { entity_id: entId },
      }),
    });
    const realExecJson = await realExecRes.json() as { execution_id?: string };
    assert.ok(realExecJson.execution_id, `Expected real execution_id, got ${JSON.stringify(realExecJson)}`);
    const compNoUrlRes = await fetch(`${LIVE_URL}/api/v1/executions/${realExecJson.execution_id}/compensate`, {
      method: 'POST',
      headers: { ...sess.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'try fake local comp without URL' }),
    });
    assert.equal(compNoUrlRes.status, 422, 'Compensate without real compensation_url must return 422');
    const compNoUrlJson = await compNoUrlRes.json() as { error?: string };
    assert.equal(compNoUrlJson.error, 'COMPENSATION_DEFINITION_REQUIRED');
  } finally {
    fakeDownstream.close();
  }

  // 4. Approval resolution must be strictly one-way (REJECTED cannot be flipped to APPROVED)
  const appReqRes = await fetch(`${LIVE_URL}/api/v1/actions/evaluate`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      agent: 'agt-appr',
      capability: 'payment.refund',
      target: 'order:flip',
      entity_id: 'order:flip',
      command: 'refund $99999',
      amount_usd: 99999,
      parameters: { amount: 99999 },
    }),
  });
  const appReqJson = await appReqRes.json() as { decision?: string; approval_id?: string };
  if (appReqJson.approval_id) {
    const rejRes = await fetch(`${LIVE_URL}/api/v1/approvals/${appReqJson.approval_id}/resolve`, {
      method: 'POST',
      headers: { ...sess.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ approved: false, notes: 'Reject once' }),
    });
    assert.equal(rejRes.status, 200);
    const flipRes = await fetch(`${LIVE_URL}/api/v1/approvals/${appReqJson.approval_id}/resolve`, {
      method: 'POST',
      headers: { ...sess.headers, 'Content-Type': 'application/json' },
      body: JSON.stringify({ approved: true, notes: 'Attempt flip' }),
    });
    assert.equal(flipRes.status, 409, 'Already-rejected approval must NOT be flipped to APPROVED');
    const flipJson = await flipRes.json() as { error?: string };
    assert.equal(flipJson.error, 'APPROVAL_ALREADY_RESOLVED');
  }

  // 5. Nonexistent execution compensate returns 404
  const badComp = await fetch(`${LIVE_URL}/api/v1/executions/exec-nonexistent/compensate`, {
    method: 'POST',
    headers: { ...sess.headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ reason: 'nonexistent' }),
  });
  assert.equal(badComp.status, 404);
});
