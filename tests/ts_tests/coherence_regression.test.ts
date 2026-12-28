import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import {
  createTenantSession,
  mintProjectApiKey,
  waitForServer,
  authHeaders,
} from './_test_auth.ts';
import {
  isSectionAllowedForRole,
  resolveConsolidatedNavTarget,
  GUIDED_ONBOARDING_SECTIONS,
} from '../../src/utils/rbac.ts';

const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';

describe('CCK Coherence, Navigation & Integration Repair Regression Suite', () => {
  test('PublicHomepage Python SDK example executes verbatim against live CCK server (ALLOW -> BLOCK)', async () => {
    const homepageSrc = readFileSync(join(process.cwd(), 'src/components/PublicHomepage.tsx'), 'utf8');
    const pythonMatch = homepageSrc.match(/Python:\s*\{[\s\S]*?code:\s*`([\s\S]*?)`/);
    assert.ok(pythonMatch?.[1], 'Could not extract Python snippet from PublicHomepage.tsx');
    const pythonCode = pythonMatch[1];

    // Ensure snippet uses real cck_sdk signatures
    assert.match(pythonCode, /from cck_sdk import CCKClient, AgentAction, AgentIdentity/);
    assert.match(pythonCode, /cck\.evaluate_action\(/);
    assert.match(pythonCode, /verdict\.is_allowed/);

    const session = await createTenantSession(BASE_URL, 'py_snippet');
    const { token: apiKey } = await mintProjectApiKey(BASE_URL, session.token, session.projectId, 'Python Snippet Key');

    // Seed grounded entity, fact, and dependency for order:1099 -> orders.refund
    const entRes = await fetch(`${BASE_URL}/api/v1/entities`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ entity_id: 'order:1099', entity_type: 'order', display_name: 'Order 1099' }),
    });
    assert.equal(entRes.status, 201);

    const factRes = await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        entity_id: 'order:1099',
        field_name: 'status',
        value: 'paid',
        source: 'stripe',
        ttl_seconds: 300,
      }),
    });
    assert.equal(factRes.status, 200);

    const depRes = await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        project_id: session.projectId,
        action_capability: 'orders.refund',
        required_fact_entity: 'order:1099',
        required_fact_field: 'status',
        max_age_seconds: 300,
      }),
    });
    assert.equal(depRes.status, 200);

    const pyEnv = {
      ...process.env,
      PYTHONPATH: join(process.cwd(), 'packages/cck-python-sdk'),
      CCK_BASE_URL: BASE_URL,
      CCK_API_KEY: apiKey,
    };

    // 1. Run exact homepage snippet -> expects ALLOWED
    const allowRun = spawnSync('python3', ['-c', pythonCode], { env: pyEnv, encoding: 'utf8' });
    assert.equal(allowRun.status, 0, `Python snippet ALLOW run failed:\n${allowRun.stderr}`);
    assert.match(allowRun.stdout, /^ALLOWED action=.* receipt=rcpt-/);

    // 2. Invalidate fact -> re-run exact snippet -> expects BLOCK
    const driftRes = await fetch(`${BASE_URL}/api/v1/facts/invalidate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        entity_id: 'order:1099',
        field_name: 'status',
        new_value: 'refunded',
        reason: 'Simulated chargeback drift',
      }),
    });
    assert.equal(driftRes.status, 200);

    const blockRun = spawnSync('python3', ['-c', pythonCode], { env: pyEnv, encoding: 'utf8' });
    assert.equal(blockRun.status, 0, `Python snippet BLOCK run failed:\n${blockRun.stderr}`);
    assert.match(blockRun.stdout, /^(BLOCK|REVALIDATE):/);
  });

  test('Public Benchmark reports real measured percentiles, hardware metadata, disclaimer, and leaves 0 leaked receipts', async () => {
    const session = await createTenantSession(BASE_URL, 'bench_honest');

    const beforeReceipts = await (await fetch(`${BASE_URL}/api/v1/receipts`, { headers: session.headers })).json();
    const beforeAudits = await (await fetch(`${BASE_URL}/api/v1/audits`, { headers: session.headers })).json();

    const res = await fetch(`${BASE_URL}/api/v1/benchmark/run`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ iterations: 50 }),
    });
    assert.equal(res.status, 200);
    const report = await res.json();

    assert.equal(report.total_evaluations, 50);
    assert.equal(report.ephemeral_isolation, true);
    assert.equal(report.false_block_rate, '0.00%');
    assert.equal(report.detection_accuracy, '100.00%');
    assert.equal(typeof report.min_latency_ms, 'number');
    assert.equal(typeof report.p50_latency_ms, 'number');
    assert.equal(typeof report.p95_latency_ms, 'number');
    assert.equal(typeof report.p99_latency_ms, 'number');
    assert.equal(typeof report.max_latency_ms, 'number');
    assert.ok(report.min_latency_ms <= report.p50_latency_ms);
    assert.ok(report.p50_latency_ms <= report.p95_latency_ms);
    assert.ok(report.p95_latency_ms <= report.p99_latency_ms);
    assert.ok(report.p99_latency_ms <= report.max_latency_ms);
    assert.ok(report.environment?.runtime?.startsWith('Node.js '));
    assert.ok(report.environment?.cpu_cores >= 1);
    assert.match(String(report.disclaimer || ''), /excluding external HTTP transport/i);
    assert.match(String(report.conditions || ''), /50 sequential evaluateActionGateCore/i);

    const afterReceipts = await (await fetch(`${BASE_URL}/api/v1/receipts`, { headers: session.headers })).json();
    const afterAudits = await (await fetch(`${BASE_URL}/api/v1/audits`, { headers: session.headers })).json();
    assert.equal(afterReceipts.length, beforeReceipts.length, 'Benchmark must not leak receipt records');
    assert.equal(afterAudits.length, beforeAudits.length, 'Benchmark must not leak audit records');
  });

  test('Connector diagnostics distinguish live probe states without leaking secrets or connection strings', async () => {
    const session = await createTenantSession(BASE_URL, 'connectors_probe');

    const getRes = await fetch(`${BASE_URL}/api/v1/connectors`, { headers: session.headers });
    assert.equal(getRes.status, 200);
    const listBefore = await getRes.json();
    assert.ok(Array.isArray(listBefore) && listBefore.length >= 4);

    const allowedStatuses = new Set(['CONNECTED', 'CONFIGURED', 'DEGRADED', 'CONFIG_REQUIRED', 'NOT_TESTED']);
    for (const conn of listBefore) {
      assert.ok(allowedStatuses.has(conn.status), `Unexpected connector status ${conn.status} for ${conn.connector_id}`);
      assert.notEqual(conn.status, 'HEALTHY', 'Connector status must not use hardcoded HEALTHY string');
    }

    const testRes = await fetch(`${BASE_URL}/api/v1/connectors/test`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({}),
    });
    assert.equal(testRes.status, 200);
    const testPayload = await testRes.json();
    assert.ok(Array.isArray(testPayload.connectors));
    const serialized = JSON.stringify(testPayload);
    assert.equal(/postgres:\/\/|postgresql:\/\/|eyJhbGciOi|sk_live_|whsec_/i.test(serialized), false, 'Connector probe payload must not leak secrets or DSNs');

    const supaConn = testPayload.connectors.find((c: any) => c.connector_id === 'supabase_postgres');
    assert.ok(supaConn, 'Expected supabase_postgres connector in diagnostics');
    assert.ok(supaConn.checked_at, 'Live probe should record checked_at');
    assert.ok(supaConn.check_detail, 'Live probe should include human-readable check_detail');
  });

  test('Sandbox conversion preserves workspace data, revokes temporary token, and blocks duplicate email conflicts', async () => {
    await waitForServer(BASE_URL);
    const sbRes = await fetch(`${BASE_URL}/api/v1/auth/sandbox`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(sbRes.status, 200);
    const sbData = await sbRes.json();
    assert.ok(sbData.session_expires_at, 'Sandbox session must include explicit expiry timestamp');
    const oldToken = String(sbData.token);
    const sandboxTenantId = String(sbData.user.tenant_id);

    // Create a persistent fact inside the sandbox workspace
    const factRes = await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: authHeaders(oldToken),
      body: JSON.stringify({
        entity_id: 'invoice:sb-9001',
        field_name: 'approved',
        value: true,
        source: 'erp',
        ttl_seconds: 600,
      }),
    });
    assert.equal(factRes.status, 200);

    // Register another pre-existing account to verify duplicate email returns 409 safely
    const existingSession = await createTenantSession(BASE_URL, 'existing_conflict');
    const existingEmail = existingSession.user.email || `${existingSession.user.username}@example.com`;
    const conflictRes = await fetch(`${BASE_URL}/api/v1/auth/sandbox/convert`, {
      method: 'POST',
      headers: authHeaders(oldToken),
      body: JSON.stringify({
        email: existingEmail,
        password: 'ConvertStrongPass!123',
      }),
    });
    assert.equal(conflictRes.status, 409);

    // Convert sandbox to a brand new email account
    const newEmail = `converted_${Date.now()}_${Math.random().toString(36).slice(2, 6)}@example.com`;
    const newPassword = 'ConvertedStrongPass!987';
    const convRes = await fetch(`${BASE_URL}/api/v1/auth/sandbox/convert`, {
      method: 'POST',
      headers: authHeaders(oldToken),
      body: JSON.stringify({
        email: newEmail,
        password: newPassword,
        display_name: 'Converted Owner',
      }),
    });
    assert.equal(convRes.status, 200);
    const convData = await convRes.json();
    assert.match(convData.user.tenant_id, /^tenant_usr-/);
    assert.equal(convData.migrated_from_tenant, sandboxTenantId);
    assert.ok(convData.migrated_records >= 1);
    assert.equal(convData.user.username, newEmail);
    assert.equal(convData.user.auth_provider, 'password');

    // Old sandbox token must now be rejected
    const oldMeRes = await fetch(`${BASE_URL}/api/v1/auth/me`, {
      headers: authHeaders(oldToken),
    });
    assert.equal(oldMeRes.status, 401);

    // New persistent token sees preserved workspace fact
    const preservedFactsRes = await fetch(`${BASE_URL}/api/v1/facts`, {
      headers: authHeaders(convData.token),
    });
    assert.equal(preservedFactsRes.status, 200);
    const preservedFacts = await preservedFactsRes.json();
    assert.ok(preservedFacts.some((f: any) => f.entity_id === 'invoice:sb-9001' && f.field_name === 'approved'));

    // New password can sign in cleanly
    const loginRes = await fetch(`${BASE_URL}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: newEmail, password: newPassword }),
    });
    assert.equal(loginRes.status, 200);
  });

  test('Seven-group navigation consolidation preserves legacy URL sub-tab mapping and backend RBAC rules', () => {
    assert.deepEqual(resolveConsolidatedNavTarget('failurelab'), { section: 'testing_labs', subTab: 'failurelab' });
    assert.deepEqual(resolveConsolidatedNavTarget('scenarios'), { section: 'testing_labs', subTab: 'scenarios' });
    assert.deepEqual(resolveConsolidatedNavTarget('benchmark'), { section: 'testing_labs', subTab: 'benchmark' });
    assert.deepEqual(resolveConsolidatedNavTarget('integrations'), { section: 'connect_agent', subTab: 'integrations' });
    assert.deepEqual(resolveConsolidatedNavTarget('conflicts'), { section: 'facts', subTab: 'conflicts' });
    assert.deepEqual(resolveConsolidatedNavTarget('mandates'), { section: 'contracts', subTab: 'mandates' });
    assert.deepEqual(resolveConsolidatedNavTarget('trustverifier'), { section: 'receipts', subTab: 'trustverifier' });
    assert.deepEqual(resolveConsolidatedNavTarget('skills'), { section: 'evaluations', subTab: 'skills' });

    assert.ok(GUIDED_ONBOARDING_SECTIONS.has('playground'));
    assert.ok(GUIDED_ONBOARDING_SECTIONS.has('connect_agent'));
    assert.equal(GUIDED_ONBOARDING_SECTIONS.has('testing_labs'), false);
    assert.equal(isSectionAllowedForRole('policystudio', 'auditor'), false);
    assert.equal(isSectionAllowedForRole('receipts', 'auditor'), true);
    assert.equal(isSectionAllowedForRole('billing', 'billing_admin'), true);
    assert.equal(isSectionAllowedForRole('actiongate', 'billing_admin'), false);
    assert.equal(isSectionAllowedForRole('approvals', 'approver'), true);
    assert.equal(isSectionAllowedForRole('github_impact', 'developer'), true);
    assert.equal(isSectionAllowedForRole('causal_room', 'security_admin'), true);
  });

  test('Turnkey vendor webhook adapters (/api/v1/webhooks/ingest/:provider) normalize payloads and enforce HMAC + replay protection', async () => {
    const { createHmac } = await import('node:crypto');
    const { spawn } = await import('node:child_process');
    const { createServer } = await import('node:net');
    const { mkdtempSync, rmSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');

    const session = await createTenantSession(BASE_URL, 'webhook_adapter');
    const { token: apiKey } = await mintProjectApiKey(BASE_URL, session.token, session.projectId, 'Webhook Key');

    // 1. Unsupported provider rejects with 400
    const badProviderRes = await fetch(
      `${BASE_URL}/api/v1/webhooks/ingest/unknownvendor?project_id=${encodeURIComponent(session.projectId)}`,
      {
        method: 'POST',
        headers: authHeaders(apiKey),
        body: JSON.stringify({ entity_id: 'order:1', field_name: 'status', value: 'paid' }),
      }
    );
    assert.equal(badProviderRes.status, 400);

    // 2. Authenticated Stripe charge.refunded normalizes -> INVALIDATED + deduplicates replay
    const stripeEvtId = `evt_reg_${Date.now()}`;
    const stripeRes = await fetch(
      `${BASE_URL}/api/v1/webhooks/ingest/stripe?project_id=${encodeURIComponent(session.projectId)}`,
      {
        method: 'POST',
        headers: authHeaders(apiKey),
        body: JSON.stringify({
          id: stripeEvtId,
          type: 'charge.refunded',
          created: Math.floor(Date.now() / 1000),
          data: { object: { id: 'ch_reg_1', metadata: { order_id: '9911' }, status: 'refunded' } },
        }),
      }
    );
    assert.equal(stripeRes.status, 200);
    const stripeJson = (await stripeRes.json()) as Record<string, unknown>;
    assert.equal(stripeJson.adapter_provider, 'stripe');
    assert.equal(stripeJson.entity_id, 'order:9911');
    assert.equal(stripeJson.fact_state, 'INVALIDATED');

    const stripeDupRes = await fetch(
      `${BASE_URL}/api/v1/webhooks/ingest/stripe?project_id=${encodeURIComponent(session.projectId)}`,
      {
        method: 'POST',
        headers: authHeaders(apiKey),
        body: JSON.stringify({
          id: stripeEvtId,
          type: 'charge.refunded',
          created: Math.floor(Date.now() / 1000),
          data: { object: { id: 'ch_reg_1', metadata: { order_id: '9911' }, status: 'refunded' } },
        }),
      }
    );
    assert.equal(stripeDupRes.status, 200);
    const stripeDupJson = (await stripeDupRes.json()) as Record<string, unknown>;
    assert.equal(stripeDupJson.deduplicated, true);

    // 3. Authenticated Shopify orders/cancelled normalizes -> INVALIDATED
    const shopifyRes = await fetch(
      `${BASE_URL}/api/v1/webhooks/ingest/shopify?project_id=${encodeURIComponent(session.projectId)}`,
      {
        method: 'POST',
        headers: { ...authHeaders(apiKey), 'X-Shopify-Topic': 'orders/cancelled' },
        body: JSON.stringify({ id: 774422, financial_status: 'voided' }),
      }
    );
    assert.equal(shopifyRes.status, 200);
    const shopifyJson = (await shopifyRes.json()) as Record<string, unknown>;
    assert.equal(shopifyJson.adapter_provider, 'shopify');
    assert.equal(shopifyJson.entity_id, 'order:774422');
    assert.equal(shopifyJson.value, 'cancelled');
    assert.equal(shopifyJson.fact_state, 'INVALIDATED');

    // 4. Isolated server check for genuine HMAC signature verification (Stripe & Shopify)
    const listener = createServer();
    await new Promise<void>((resolve, reject) => {
      listener.once('error', reject);
      listener.listen(0, '127.0.0.1', resolve);
    });
    const addr = listener.address();
    assert.ok(addr && typeof addr !== 'string');
    const port = addr.port;
    await new Promise<void>((resolve) => listener.close(() => resolve()));

    const dataDir = mkdtempSync(join(tmpdir(), 'cck-webhook-hmac-'));
    const stripeSecret = 'whsec_isolated_stripe_secret_987';
    const shopifySecret = 'shpss_isolated_shopify_secret_654';
    const child = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        PORT: String(port),
        CCK_DISABLE_VITE: '1',
        CCK_DATA_FILE: join(dataDir, 'state.json'),
        STRIPE_WEBHOOK_SECRET: stripeSecret,
        SHOPIFY_WEBHOOK_SECRET: shopifySecret,
      },
      stdio: 'ignore',
    });

    const isoBaseUrl = `http://127.0.0.1:${port}`;
    try {
      await waitForServer(isoBaseUrl);
      const isoSession = await createTenantSession(isoBaseUrl, 'hmac_tenant');
      const rawStripePayload = JSON.stringify({
        id: `evt_hmac_${Date.now()}`,
        type: 'payment_intent.payment_failed',
        data: { object: { id: 'pi_1', metadata: { entity_id: 'order:hmac1' } } },
      });
      const nowSec = Math.floor(Date.now() / 1000);
      const validStripeSig = createHmac('sha256', stripeSecret).update(`${nowSec}.${rawStripePayload}`).digest('hex');

      // Missing tenant/project context MUST fail closed (no silent fallback to tenant_default)
      const missingTenantRes = await fetch(`${isoBaseUrl}/api/v1/webhooks/ingest/stripe`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Stripe-Signature': `t=${nowSec},v1=${validStripeSig}`,
        },
        body: rawStripePayload,
      });
      assert.equal(missingTenantRes.status, 400);

      const okHmacRes = await fetch(
        `${isoBaseUrl}/api/v1/webhooks/ingest/stripe?project_id=${encodeURIComponent(isoSession.projectId)}`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Stripe-Signature': `t=${nowSec},v1=${validStripeSig}`,
          },
          body: rawStripePayload,
        },
      );
      assert.equal(okHmacRes.status, 200);
      const okHmacJson = (await okHmacRes.json()) as Record<string, unknown>;
      assert.equal(okHmacJson.entity_id, 'order:hmac1');
      assert.equal(okHmacJson.fact_state, 'INVALIDATED');

      // Expired timestamp (>300s) rejected
      const staleSec = nowSec - 900;
      const staleSig = createHmac('sha256', stripeSecret).update(`${staleSec}.${rawStripePayload}`).digest('hex');
      const staleRes = await fetch(
        `${isoBaseUrl}/api/v1/webhooks/ingest/stripe?project_id=${encodeURIComponent(isoSession.projectId)}`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Stripe-Signature': `t=${staleSec},v1=${staleSig}`,
          },
          body: rawStripePayload,
        },
      );
      assert.equal(staleRes.status, 401);

      // Invalid Shopify base64 HMAC rejected, valid accepted
      const rawShopifyPayload = JSON.stringify({ id: 5511, financial_status: 'paid' });
      const badShopifyRes = await fetch(
        `${isoBaseUrl}/api/v1/webhooks/ingest/shopify?project_id=${encodeURIComponent(isoSession.projectId)}`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Shopify-Topic': 'orders/paid',
            'X-Shopify-Hmac-Sha256': 'aW52YWxpZA==',
          },
          body: rawShopifyPayload,
        },
      );
      assert.equal(badShopifyRes.status, 401);

      const validShopifyHmac = createHmac('sha256', shopifySecret).update(rawShopifyPayload, 'utf8').digest('base64');
      const okShopifyRes = await fetch(
        `${isoBaseUrl}/api/v1/webhooks/ingest/shopify?project_id=${encodeURIComponent(isoSession.projectId)}`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Shopify-Topic': 'orders/paid',
            'X-Shopify-Hmac-Sha256': validShopifyHmac,
          },
          body: rawShopifyPayload,
        },
      );
      assert.equal(okShopifyRes.status, 200);
    } finally {
      child.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 250));
      rmSync(dataDir, { recursive: true, force: true });
    }
  });

  test('AgentPlaygroundModal Python & TypeScript snippets use real CCKClient SDKs and execute cleanly on fresh tenant', async () => {
    const modalSrc = readFileSync(join(process.cwd(), 'src/components/AgentPlaygroundModal.tsx'), 'utf8');
    assert.match(modalSrc, /from cck_sdk import CCKClient, AgentAction, AgentIdentity/);
    assert.match(modalSrc, /cck\.evaluate_action\(/);
    assert.match(modalSrc, /import \{ CCKClient \} from '\.\/packages\/cck-ts-sdk\/dist\/index\.js';/);
    assert.match(modalSrc, /await cck\.evaluateAction\(/);

    const session = await createTenantSession(BASE_URL, 'modal_sdk');
    const agtRes = await fetch(`${BASE_URL}/api/v1/agents`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        project_id: session.projectId,
        name: 'ModalSdkAgent',
        framework: 'openai',
        target_capability: 'orders.refund',
        target_resource: 'order:modal_1',
      }),
    });
    assert.equal(agtRes.status, 201);
    const agent = (await agtRes.json()) as { agent_id: string };
    const { token: apiKey } = await mintProjectApiKey(BASE_URL, session.token, session.projectId, 'Modal SDK Key');

    // Register verified fact + dependency precondition (required by fail-closed Action Gate P0-1)
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ entity_id: 'order:modal_1', field_name: 'status', value: 'paid', source: 'test_fixture' }),
    });
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ project_id: session.projectId, action_capability: 'orders.refund', required_fact_entity: 'order:modal_1', required_fact_field: 'status' }),
    });

    // Run real Python SDK call matching AgentPlaygroundModal snippet against live CCK server
    const pyScript = `
from cck_sdk import CCKClient, AgentAction, AgentIdentity
cck = CCKClient(base_url="${BASE_URL}", api_key="${apiKey}", tenant_id="${session.tenantId}")
verdict = cck.evaluate_action(
    AgentAction(
        agent=AgentIdentity(agent_id="${agent.agent_id}", name="ModalSdkAgent"),
        session_id="sess-live-agent",
        capability="orders.refund",
        target="order:modal_1",
        entity_id="order:modal_1",
        parameters={"amount": 45, "entity_id": "order:modal_1"},
    )
)
assert verdict.is_allowed, f"Expected ALLOW, got {verdict.decision}: {verdict.reason}"
print(f"PY_MODAL_OK:{verdict.receipt_id}")
`;
    const pyRun = spawnSync('python3', ['-c', pyScript], {
      env: { ...process.env, PYTHONPATH: join(process.cwd(), 'packages/cck-python-sdk') },
      encoding: 'utf8',
    });
    assert.equal(pyRun.status, 0, `AgentPlaygroundModal Python SDK execution failed:\n${pyRun.stderr}`);
    assert.match(pyRun.stdout, /^PY_MODAL_OK:rcpt-/);
  });

  test('Cross-tenant isolation blocks settlement & conflict leaks across distinct tenants while preserving order:tx_settled_998 demo', async () => {
    const tenantA = await createTenantSession(BASE_URL, 'iso_a');
    const tenantB = await createTenantSession(BASE_URL, 'iso_b');

    // Tenant A settles order:cross-tenant-iso-1 via contract execution
    const ctrcRes = await fetch(`${BASE_URL}/api/v1/contracts`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        agent_id: 'agt-iso-a',
        action_capability: 'payment.charge',
        target_resource: 'order:cross-tenant-iso-1',
        applicable_invariants: ['INV_NEVER_CHARGE_TWICE'],
      }),
    });
    assert.equal(ctrcRes.status, 201);
    const contractA = (await ctrcRes.json()) as { contract_id: string };

    // Register verified fact + dependency precondition for payment.charge (fail-closed P0-1)
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({ entity_id: 'order:cross-tenant-iso-1', field_name: 'status', value: 'authorized', source: 'test_fixture' }),
    });
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({ project_id: tenantA.projectId, action_capability: 'payment.charge', required_fact_entity: 'order:cross-tenant-iso-1', required_fact_field: 'status' }),
    });

    const settleRes = await fetch(`${BASE_URL}/api/v1/contracts/${contractA.contract_id}/execute`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        idempotency_key: `idemp-iso-${Date.now()}`,
        parameters: { entity_id: 'order:cross-tenant-iso-1', order_id: 'order:cross-tenant-iso-1', amount: 50 },
      }),
    });
    assert.equal(settleRes.status, 200);

    // Tenant A also triggers a fact conflict on order:cross-conflict-1
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({ entity_id: 'order:cross-conflict-1', field_name: 'status', value: 'paid', source: 'stripe' }),
    });
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({ entity_id: 'order:cross-conflict-1', field_name: 'status', value: 'voided', source: 'shopify' }),
    });

    // Tenant A is blocked on order:cross-tenant-iso-1 & order:cross-conflict-1
    const blockARes = await fetch(`${BASE_URL}/api/v1/gate/evaluate`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        capability: 'payment.charge',
        target: 'api.stripe.com',
        entity_id: 'order:cross-tenant-iso-1',
        parameters: { entity_id: 'order:cross-tenant-iso-1', amount: 50 },
      }),
    });
    const blockAJson = (await blockARes.json()) as { decision: string; reason: string };
    assert.equal(blockAJson.decision, 'BLOCK');
    assert.match(blockAJson.reason, /INV_NEVER_CHARGE_TWICE/);

    // Tenant B MUST NOT be blocked by Tenant A's settlement or conflict (with Tenant B's own valid preconditions)
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({ entity_id: 'order:cross-tenant-iso-1', field_name: 'status', value: 'authorized', source: 'test_fixture' }),
    });
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({ project_id: tenantB.projectId, action_capability: 'payment.charge', required_fact_entity: 'order:cross-tenant-iso-1', required_fact_field: 'status' }),
    });
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({ entity_id: 'order:cross-conflict-1', field_name: 'status', value: 'paid', source: 'test_fixture' }),
    });
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({ project_id: tenantB.projectId, action_capability: 'orders.refund', required_fact_entity: 'order:cross-conflict-1', required_fact_field: 'status' }),
    });
    const allowBSettleRes = await fetch(`${BASE_URL}/api/v1/gate/evaluate`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({
        capability: 'payment.charge',
        target: 'api.stripe.com',
        entity_id: 'order:cross-tenant-iso-1',
        parameters: { entity_id: 'order:cross-tenant-iso-1', amount: 50 },
      }),
    });
    const allowBSettleJson = (await allowBSettleRes.json()) as { decision: string };
    assert.equal(allowBSettleJson.decision, 'ALLOW', 'Tenant A settlement leaked to Tenant B');

    const allowBConflictRes = await fetch(`${BASE_URL}/api/v1/gate/evaluate`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({
        capability: 'orders.refund',
        target: 'api.stripe.com',
        entity_id: 'order:cross-conflict-1',
        parameters: { entity_id: 'order:cross-conflict-1', amount: 25 },
      }),
    });
    const allowBConflictJson = (await allowBConflictRes.json()) as { decision: string };
    assert.equal(allowBConflictJson.decision, 'ALLOW', 'Tenant A conflict leaked to Tenant B');

    // Legacy hardcoded global bypass order:tx_settled_998 must NOT leak across fresh tenants
    // Verify real tenant-scoped double-charge blocking via tenantA's own settled entity
    const ownDoubleRes = await fetch(`${BASE_URL}/api/v1/gate/evaluate`, {
      method: 'POST',
      headers: tenantA.headers,
      body: JSON.stringify({
        capability: 'financial.settlement',
        target: 'order:cross-tenant-iso-1',
        entity_id: 'order:cross-tenant-iso-1',
        parameters: { entity_id: 'order:cross-tenant-iso-1', amount: 250 },
      }),
    });
    const ownDoubleJson = (await ownDoubleRes.json()) as { decision: string; reason: string };
    assert.equal(ownDoubleJson.decision, 'BLOCK');
    assert.match(ownDoubleJson.reason, /INV_NEVER_CHARGE_TWICE/);

    const otherTenantRes = await fetch(`${BASE_URL}/api/v1/gate/evaluate`, {
      method: 'POST',
      headers: tenantB.headers,
      body: JSON.stringify({
        capability: 'financial.settlement',
        target: 'order:cross-tenant-iso-1',
        entity_id: 'order:cross-tenant-iso-1',
        parameters: { entity_id: 'order:cross-tenant-iso-1', amount: 250 },
      }),
    });
    const otherTenantJson = (await otherTenantRes.json()) as { decision: string };
    assert.equal(otherTenantJson.decision, 'ALLOW');
  });

  test('Streamable HTTP /mcp end-to-end multi-tool flow (initialize -> tools/list -> record_evidence -> evaluate_action -> get_receipt -> verify_heartbeat)', async () => {
    const session = await createTenantSession(BASE_URL, 'mcp_e2e');
    const agtRes = await fetch(`${BASE_URL}/api/v1/agents`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        project_id: session.projectId,
        name: 'McpFlowAgent',
        framework: 'mcp',
        target_capability: 'orders.ship',
        target_resource: 'order:mcp_101',
      }),
    });
    assert.equal(agtRes.status, 201);
    const agent = (await agtRes.json()) as { agent_id: string };
    const { token: apiKey } = await mintProjectApiKey(BASE_URL, session.token, session.projectId, 'MCP Flow Key');

    const initRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: authHeaders(apiKey),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-03-26', clientInfo: { name: 'cck-e2e-test', version: '1.0' } },
      }),
    });
    assert.equal(initRes.status, 200);
    const mcpSessionId = initRes.headers.get('mcp-session-id');
    assert.ok(mcpSessionId, 'Expected Mcp-Session-Id response header');

    const mcpHeaders = { ...authHeaders(apiKey), 'Mcp-Session-Id': mcpSessionId };

    const notifRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: mcpHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
    });
    assert.equal(notifRes.status, 202);

    const listRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: mcpHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }),
    });
    assert.equal(listRes.status, 200);
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    const toolNames = new Set(listJson.result.tools.map((t) => t.name));
    for (const reqTool of ['cck_evaluate_action', 'cck_record_evidence', 'cck_verify_heartbeat', 'cck_get_receipt']) {
      assert.ok(toolNames.has(reqTool), `Missing expected MCP tool ${reqTool}`);
    }

    const hbRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: mcpHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'cck_verify_heartbeat', arguments: { agent_id: agent.agent_id } },
      }),
    });
    assert.equal(hbRes.status, 200);

    const evRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: mcpHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'cck_record_evidence',
          arguments: { entity_id: 'order:mcp_101', source: 'warehouse_api', payload: { packed: true } },
        },
      }),
    });
    assert.equal(evRes.status, 200);

    const evalRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: mcpHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'cck_evaluate_action',
          arguments: {
            agent_id: agent.agent_id,
            capability: 'orders.ship',
            target: 'order:mcp_101',
            entity_id: 'order:mcp_101',
            command: 'ship(order:mcp_101)',
          },
        },
      }),
    });
    assert.equal(evalRes.status, 200);
    const evalJson = (await evalRes.json()) as { result: { content: Array<{ text: string }> } };
    const verdictParsed = JSON.parse(evalJson.result.content[0].text) as { decision: string; receipt_id: string };
    assert.equal(verdictParsed.decision, 'ALLOW');
    assert.ok(verdictParsed.receipt_id.startsWith('rcpt-'));

    const rcptRes = await fetch(`${BASE_URL}/mcp`, {
      method: 'POST',
      headers: mcpHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'cck_get_receipt', arguments: { receipt_id: verdictParsed.receipt_id } },
      }),
    });
    assert.equal(rcptRes.status, 200);
    const rcptJson = (await rcptRes.json()) as { result: { content: Array<{ text: string }> } };
    const rcptParsed = JSON.parse(rcptJson.result.content[0].text) as { receipt_id: string };
    assert.equal(rcptParsed.receipt_id, verdictParsed.receipt_id);
  });

  test('Non-compensable contract rejects manual compensation and UNKNOWN probe supports FAILED outcome', async () => {
    const session = await createTenantSession(BASE_URL, 'comp_guard');
    const ctrcRes = await fetch(`${BASE_URL}/api/v1/contracts`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        agent_id: 'agt-noncomp',
        action_capability: 'email.send',
        target_resource: 'customer:noncomp_1',
        compensation_supported: false,
      }),
    });
    assert.equal(ctrcRes.status, 201);
    const contract = (await ctrcRes.json()) as { contract_id: string };

    const execRes = await fetch(`${BASE_URL}/api/v1/contracts/${contract.contract_id}/execute`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        idempotency_key: `idemp-noncomp-${Date.now()}`,
        simulate_unknown: true,
        parameters: { entity_id: 'customer:noncomp_1', order_id: 'customer:noncomp_1', amount: 10 },
      }),
    });
    assert.equal(execRes.status, 202);
    const execData = (await execRes.json()) as { execution_id: string; state: string };
    assert.equal(execData.state, 'UNKNOWN');

    // Probe external outcome explicitly as FAILED (CONFIRMED_ABORTED)
    const probeFailRes = await fetch(
      `${BASE_URL}/api/v1/contracts/executions/${encodeURIComponent(execData.execution_id)}/probe-external`,
      {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({ simulated_outcome: 'FAILED' }),
      }
    );
    assert.equal(probeFailRes.status, 200);
    const probeFailData = (await probeFailRes.json()) as { state: string; execution: { external_check_status: string } };
    assert.equal(probeFailData.state, 'FAILED');
    assert.equal(probeFailData.execution.external_check_status, 'CONFIRMED_ABORTED');

    // Compensation must be blocked cleanly because compensation_supported === false
    const compRes = await fetch(
      `${BASE_URL}/api/v1/contracts/executions/${encodeURIComponent(execData.execution_id)}/compensate`,
      {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({ reason: 'Should fail cleanly' }),
      }
    );
    assert.equal(compRes.status, 400);
    const compErr = (await compRes.json()) as { error: string };
    assert.equal(compErr.error, 'COMPENSATION_NOT_SUPPORTED');
  });
});
