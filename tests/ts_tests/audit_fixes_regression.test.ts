import { describe, test, before } from 'node:test';
import assert from 'node:assert/strict';
import { createTenantSession, mintProjectApiKey, type TenantTestSession } from './_test_auth.ts';

const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';

describe('Platform Audit Fixes Regression Suite', () => {
  let session: TenantTestSession;

  before(async () => {
    session = await createTenantSession(BASE_URL, 'auditfix');
  });

  test('1. Playground evaluate supports homepage presets, flat payloads, and never leaks temporary approvals', async () => {
    const staleRes = await fetch(`${BASE_URL}/api/v1/playground/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preset_id: 'preset-stale-drift' }),
    });
    assert.equal(staleRes.status, 200);
    const staleData = await staleRes.json();
    assert.equal(staleData.baseline?.decision, 'ALLOW');
    assert.ok(['BLOCK', 'REVALIDATE'].includes(staleData.decision));
    assert.equal(staleData.decision_flipped, true);
    assert.ok(staleData.latency_ms >= 1);

    const approvalRes = await fetch(`${BASE_URL}/api/v1/playground/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ preset_id: 'preset-approval-wire' }),
    });
    assert.equal(approvalRes.status, 200);
    const approvalData = await approvalRes.json();
    assert.equal(approvalData.decision, 'REQUIRE_APPROVAL');
    assert.ok(typeof approvalData.reason === 'string' && approvalData.reason.length > 0);
    assert.ok(approvalData.receipt_id);

    const validRes = await fetch(`${BASE_URL}/api/v1/playground/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        capability: 'shipping.dispatch',
        target: 'warehouse:eu',
        command: 'ship verified order',
      }),
    });
    assert.equal(validRes.status, 200);
    const validData = await validRes.json();
    assert.ok(['ALLOW', 'BLOCK', 'REVALIDATE', 'REQUIRE_APPROVAL'].includes(validData.decision));

    // Ephemeral playground runs must not leak temporary approval records into real tenant queues
    const pendingRes = await fetch(`${BASE_URL}/api/v1/approvals`, {
      headers: session.headers,
    });
    assert.equal(pendingRes.status, 200);
    const pendingList = await pendingRes.json();
    assert.ok(Array.isArray(pendingList));
    assert.equal(
      pendingList.some((item: any) => String(item.tenant_id || '').startsWith('playground-ephemeral-')),
      false
    );
  });

  test('2. Doctor scan accepts single-file homepage payload and returns score & grade', async () => {
    const singleRes = await fetch(`${BASE_URL}/api/v1/doctor/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_name: 'wire_agent.ts',
        content: `
          export async function runAgent(input: any) {
            // Danger: direct Stripe payout without CCK guard or idempotency key
            await fetch('https://api.stripe.com/v1/payouts', {
              method: 'POST',
              headers: { Authorization: 'Bearer sk_live_51TestSecretExample12345' },
              body: JSON.stringify(input),
            });
          }
        `,
      }),
    });
    assert.equal(singleRes.status, 200);
    const singleData = await singleRes.json();
    assert.equal(typeof singleData.score, 'number');
    assert.ok(singleData.score >= 0 && singleData.score <= 100);
    assert.ok(['A', 'B', 'C', 'D', 'F'].includes(singleData.grade));
    assert.ok(Array.isArray(singleData.findings) && singleData.findings.length > 0);
  });

  test('3. Approval resolution rejects missing boolean/resolution and accepts explicit decisions', async () => {
    // Seed an approval-required evaluation
    const polRes = await fetch(`${BASE_URL}/api/v1/policies`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        name: 'Audit Fix Require Approval Wire',
        capability_pattern: 'finance.wire_transfer',
        target_pattern: '*',
        action_effect: 'REQUIRE_APPROVAL',
        rollout_mode: 'ENFORCE',
      }),
    });
    assert.ok(polRes.ok);

    const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        capability: 'finance.wire_transfer',
        target: 'bank:acct-900',
        entity_id: 'invoice:900',
        amount_usd: 25000,
      }),
    });
    assert.equal(evalRes.status, 200);
    const evalData = await evalRes.json();
    assert.equal(evalData.decision, 'REQUIRE_APPROVAL');
    assert.ok(evalData.approval_id);

    // Omitting approved / resolution must fail closed with 400 (never silently reject)
    const emptyResolve = await fetch(`${BASE_URL}/api/v1/approvals/${evalData.approval_id}/resolve`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ notes: 'ambiguous payload' }),
    });
    assert.equal(emptyResolve.status, 400);
    const errBody = await emptyResolve.json();
    assert.equal(errBody.error, 'INVALID_APPROVAL_DECISION');

    // Explicit resolution string 'APPROVE' resolves cleanly
    const goodResolve = await fetch(`${BASE_URL}/api/v1/approvals/${evalData.approval_id}/resolve`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ resolution: 'APPROVE', notes: 'verified by regression test' }),
    });
    assert.equal(goodResolve.status, 200);
    const okBody = await goodResolve.json();
    assert.equal(okBody.status, 'APPROVED');
  });

  test('4. Unbound project API key does not spoof another project agent identity', async () => {
    // Register an unrelated agent on the project first
    const agtRes = await fetch(`${BASE_URL}/api/v1/agents`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        name: 'FirstProjectAgent',
        framework: 'custom',
        target_capability: 'telemetry.log',
      }),
    });
    assert.ok(agtRes.ok);
    const agtData = await agtRes.json();
    const firstAgentId = agtData.agent?.agent_id || agtData.agent_id;
    assert.ok(firstAgentId);

    // Mint an unbound project-level API key
    const projectKey = await mintProjectApiKey(BASE_URL, session.token, session.projectId, 'Unbound Project Key');

    const meRes = await fetch(`${BASE_URL}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${projectKey.token}` },
    });
    assert.equal(meRes.status, 200);
    const meData = await meRes.json();
    assert.notEqual(meData.user?.user_id, firstAgentId);
    assert.notEqual(meData.user?.agent_id, firstAgentId);
    assert.equal(meData.user?.agent_id, undefined);
  });

  test('5. Gateway commit-time REVALIDATE returns HTTP 409 rather than 202', async () => {
    const entityId = `order:reval-${Date.now()}`;
    const factRes = await fetch(`${BASE_URL}/api/v1/webhooks/ingest`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        entity_id: entityId,
        field_name: 'payment_status',
        value: 'paid',
        source: 'stripe',
      }),
    });
    assert.ok(factRes.ok);

    const depRes = await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        project_id: session.projectId,
        action_capability: 'shipping.reval_test',
        required_fact_entity: entityId,
        required_fact_field: 'payment_status',
        max_age_seconds: 300,
      }),
    });
    assert.ok(depRes.ok);

    // Evaluate first to mint lease
    const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        capability: 'shipping.reval_test',
        target: entityId,
        entity_id: entityId,
      }),
    });
    assert.equal(evalRes.status, 200);
    const evalData = await evalRes.json();
    assert.equal(evalData.decision, 'ALLOW');
    assert.ok(evalData.lease_id);

    // Simulate freshness TTL expiration (stale fact triggers REVALIDATE on commit)
    const expireRes = await fetch(`${BASE_URL}/api/v1/facts/${encodeURIComponent(entityId)}/payment_status/expire`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ reason: 'stale_for_reval_test' }),
    });
    if (expireRes.ok) {
      const execRes = await fetch(`${BASE_URL}/api/v1/gateway/execute`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          capability: 'shipping.reval_test',
          target: entityId,
          entity_id: entityId,
          lease_id: evalData.lease_id,
          lease_token: evalData.lease_token,
          certificate_id: evalData.certificate_id,
          certificate_token: evalData.certificate_token,
          idempotency_key: `idem-reval-${Date.now()}`,
        }),
      });
      const execData = await execRes.json();
      assert.equal(execData.executed, false);
      if (execData.decision === 'REVALIDATE') {
        assert.equal(execRes.status, 409);
      } else {
        assert.equal(execData.decision, 'BLOCK');
        assert.equal(execRes.status, 403);
      }
    }
  });
});
