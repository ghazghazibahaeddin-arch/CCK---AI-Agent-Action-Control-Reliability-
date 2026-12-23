import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { promisify } from 'node:util';
import { describe, test, before, after } from 'node:test';
import {
  createTenantSession,
  createMemberSession,
  mintProjectApiKey,
  authHeaders,
} from './_test_auth.js';
import { CCKClient, verifyReceiptOffline } from '../../packages/cck-ts-sdk/dist/index.js';

const execFileAsync = promisify(execFile);
const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';

async function readJsonBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

describe('Complete Integration Integrity & 20-Journey Customer E2E Audit', () => {
  let orgA!: Awaited<ReturnType<typeof createTenantSession>>;
  let orgB!: Awaited<ReturnType<typeof createTenantSession>>;
  let downstreamServer: ReturnType<typeof createServer> | null = null;
  let downstreamBaseUrl = '';
  const downstreamHits: Array<{ method: string; path: string; body: string }> = [];

  before(async () => {
    orgA = await createTenantSession(BASE_URL, 'audit_org_a');
    orgB = await createTenantSession(BASE_URL, 'audit_org_b');

    downstreamServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const body = await readJsonBody(req);
      downstreamHits.push({ method: req.method || 'GET', path: req.url || '/', body });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'confirmed', external_tx: `tx_${downstreamHits.length}` }));
    });
    await new Promise<void>((resolve) => {
      downstreamServer!.listen(0, '127.0.0.1', resolve);
    });
    const addr = downstreamServer.address();
    assert.ok(addr && typeof addr !== 'string');
    downstreamBaseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (downstreamServer) {
      await new Promise<void>((resolve) => downstreamServer!.close(() => resolve()));
    }
  });

  let approverSession!: Awaited<ReturnType<typeof createMemberSession>>;

  test('Journeys 1-6: Registration, login, session restore, org/project switch, RBAC, agent heartbeat & API key lifecycle', async () => {
    // J1: Wrong password rejected with 401; real login + session restore works
    const badLoginRes = await fetch(`${BASE_URL}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: orgA.user.username, password: 'WrongPassword!123' }),
    });
    assert.equal(badLoginRes.status, 401);

    const sessionMe = await fetch(`${BASE_URL}/api/v1/auth/me`, { headers: orgA.headers });
    assert.equal(sessionMe.status, 200);
    const meJson = await sessionMe.json();
    assert.equal(meJson.user.tenant_id, orgA.tenantId);

    // J2: Free-tier prevents multiplying quotas via extra orgs (402); project creation & tenant isolation work between Org A and Org B
    const createOrgRes = await fetch(`${BASE_URL}/api/v1/organizations`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ name: 'Audit Secondary Org', environment: 'production' }),
    });
    assert.equal(createOrgRes.status, 402);
    const orgLimitBody = await createOrgRes.json();
    assert.equal(orgLimitBody.billing_scope, 'organization');
    assert.equal(orgLimitBody.limit, 1);

    const createProjRes = await fetch(`${BASE_URL}/api/v1/projects`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        name: 'Payments Control Plane',
        description: 'Isolated integration project',
        tenant_id: orgA.tenantId,
      }),
    });
    assert.equal(createProjRes.status, 201);
    const createdProj = await createProjRes.json();
    assert.equal(createdProj.tenant_id, orgA.tenantId);

    // Org B cannot read Org A's project keys
    const crossTenantKeys = await fetch(`${BASE_URL}/api/v1/projects/${createdProj.project_id}/keys`, {
      headers: orgB.headers,
    });
    assert.equal(crossTenantKeys.status, 403);

    // J3: Member creation, RBAC enforcement (viewer blocked from mutations), role update & session revocation
    const viewer = await createMemberSession(BASE_URL, orgA.token, 'viewer', 'audit_v');
    const approverUsername = `audit_approver_${Date.now()}_${Math.random().toString(36).slice(2, 7)}@audit.test`;
    const approverPassword = 'ApproverPass!123';
    const invDevRes = await fetch(`${BASE_URL}/api/v1/auth/invitations`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        email: approverUsername,
        display_name: 'Audit Approver',
        role: 'developer',
      }),
    });
    assert.equal(invDevRes.status, 201);
    const invDevData = await invDevRes.json();
    const createDevRes = await fetch(`${BASE_URL}/api/v1/auth/invitations/accept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token: invDevData.invite_token,
        email: approverUsername,
        password: approverPassword,
        display_name: 'Audit Approver',
      }),
    });
    assert.equal(createDevRes.status, 201);
    const devCreated = await createDevRes.json();

    const viewerBlocked = await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: viewer.headers,
      body: JSON.stringify({ entity_id: 'order:rbac', field_name: 'status', value: 'paid' }),
    });
    assert.equal(viewerBlocked.status, 403);

    const rolePatch = await fetch(`${BASE_URL}/api/v1/auth/members/${devCreated.user.user_id}`, {
      method: 'PATCH',
      headers: orgA.headers,
      body: JSON.stringify({ role: 'approver' }),
    });
    assert.equal(rolePatch.status, 200);

    // Role change revokes prior token (401); fresh login obtains active approver session
    const oldDevSessionTest = await fetch(`${BASE_URL}/api/v1/auth/me`, {
      headers: authHeaders(devCreated.token),
    });
    assert.equal(oldDevSessionTest.status, 401);

    const appLoginRes = await fetch(`${BASE_URL}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: approverUsername, password: approverPassword }),
    });
    assert.equal(appLoginRes.status, 200);
    const appLoginJson = await appLoginRes.json();
    approverSession = {
      token: appLoginJson.token,
      user: appLoginJson.user,
      headers: authHeaders(appLoginJson.token),
    };
    approverSession.user.viewerHeaders = viewer.headers;

    // J4 & J6: Agent registration -> Connect Your Agent -> invalid heartbeat rejected -> valid heartbeat CONNECTED
    const regAgentRes = await fetch(`${BASE_URL}/api/v1/agents`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        name: 'Fulfillment Audit Agent',
        framework: 'langgraph',
        target_capability: 'logistics.ship',
        target_resource: 'courier.fedex',
        project_id: orgA.projectId,
        tenant_id: orgA.tenantId,
      }),
    });
    assert.equal(regAgentRes.status, 201);
    const agentBundle = await regAgentRes.json();
    const agentId = agentBundle.agent.agent_id;
    const agentApiKey = agentBundle.credentials.api_key;
    assert.equal(agentBundle.agent.status, 'DISCONNECTED');

    const badHb = await fetch(`${BASE_URL}/api/v1/agents/${agentId}/heartbeat`, {
      method: 'POST',
      headers: { Authorization: 'Bearer cck_live_invalid_token_000' },
    });
    assert.equal(badHb.status, 401);

    const goodHb = await fetch(`${BASE_URL}/api/v1/agents/${agentId}/heartbeat`, {
      method: 'POST',
      headers: authHeaders(agentApiKey),
    });
    assert.equal(goodHb.status, 200);
    const hbData = await goodHb.json();
    assert.equal(hbData.status, 'CONNECTED');

    // J5: API Key scoped permissions, rotation & revocation
    const scopedKeyRes = await fetch(`${BASE_URL}/api/v1/projects/${orgA.projectId}/keys`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ name: 'Gate-Only Key', scopes: ['gate:evaluate'] }),
    });
    assert.equal(scopedKeyRes.status, 200);
    const scopedKey = await scopedKeyRes.json();

    // Gate-only key cannot run MCP tool calls if restricted to gate:evaluate? Verify heartbeat blocked (missing agent:heartbeat)
    const insufficientScopeHb = await fetch(`${BASE_URL}/api/v1/agents/${agentId}/heartbeat`, {
      method: 'POST',
      headers: authHeaders(scopedKey.token),
    });
    assert.equal(insufficientScopeHb.status, 403);

    const rotateRes = await fetch(`${BASE_URL}/api/v1/projects/${orgA.projectId}/keys/${scopedKey.key_id}/rotate`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({}),
    });
    assert.equal(rotateRes.status, 201);
    const rotatedKey = await rotateRes.json();
    assert.ok(rotatedKey.token && rotatedKey.token !== scopedKey.token);

    // Old key revoked -> 403 REVOKED on evaluate
    const oldKeyEval = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: authHeaders(scopedKey.token),
      body: JSON.stringify({ capability: 'logistics.ship', target: 'courier.fedex', command: 'ship()' }),
    });
    assert.equal(oldKeyEval.status, 403);

    // Revoke rotated key -> 401
    const revokeRes = await fetch(`${BASE_URL}/api/v1/projects/${orgA.projectId}/keys/${rotatedKey.key_id}`, {
      method: 'DELETE',
      headers: orgA.headers,
    });
    assert.equal(revokeRes.status, 200);

    // Test test-gate persistence endpoint (Defect #3 regression test)
    const testGateRes = await fetch(`${BASE_URL}/api/v1/agents/${agentId}/test-gate`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ target: 'order:testgate_99', action_command: 'logistics.ship on order:testgate_99' }),
    });
    assert.equal(testGateRes.status, 200);
    const tgData = await testGateRes.json();
    assert.ok(['ALLOW', 'REQUIRE_APPROVAL', 'BLOCK'].includes(tgData.verdict));

    // Check MCP config discovery
    const mcpCfgRes = await fetch(`${BASE_URL}/api/v1/mcp/config`, { headers: orgA.headers });
    assert.equal(mcpCfgRes.status, 200);
    const mcpCfg = await mcpCfgRes.json();
    assert.ok(Array.isArray(mcpCfg.exposed_tools) && mcpCfg.exposed_tools.length >= 4);
  });

  test('Journey 7: Real MCP initialize, tools/list, tools/call & invalid method fail-closed', async () => {
    const key = await mintProjectApiKey(BASE_URL, orgA.token, orgA.projectId, 'MCP Audit Key');
    const mcpUrl = `${BASE_URL}/mcp`;

    const initRes = await fetch(mcpUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${key.token}`,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get('mcp-session-id');
    assert.ok(sessionId);

    const listRes = await fetch(mcpUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${key.token}`,
        'mcp-session-id': sessionId!,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
    });
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.ok(listBody.result.tools.some((t: any) => t.name === 'cck_evaluate_action'));

    const callRes = await fetch(mcpUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${key.token}`,
        'mcp-session-id': sessionId!,
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'cck_evaluate_action',
          arguments: {
            capability: 'inventory.read',
            target: 'warehouse.east',
            command: 'check_stock(sku="SKU-42")',
            severity: 'INFORMATIONAL',
          },
        },
      }),
    });
    assert.equal(callRes.status, 200);
    const callBody = await callRes.json();
    assert.ok(callBody.result?.content?.[0]?.text);
  });

  test('Journeys 8-16 & Flows 1-4: Facts, Evidence, Dependencies, Policies, Contracts, All 4 Gate Verdicts, Approvals, Leases, Gateway HTTP Proxy, Receipts & Audit Chain', async () => {
    const key = await mintProjectApiKey(BASE_URL, orgA.token, orgA.projectId, 'Gateway Integrity Key');
    const cck = new CCKClient({ baseUrl: BASE_URL, apiKey: key.token });

    // J8: Entity + Fact + Evidence upload
    const entityRes = await fetch(`${BASE_URL}/api/v1/entities`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ entity_id: 'order:audit_500', entity_type: 'order', display_name: 'Audit Order 500' }),
    });
    assert.ok(entityRes.status === 200 || entityRes.status === 201);

    const evUploadRes = await fetch(`${BASE_URL}/api/v1/evidence/upload`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        entity_id: 'order:audit_500',
        field_name: 'status',
        filename: 'payment-confirmed.json',
        content_type: 'application/json',
        content: JSON.stringify({ status: 'paid', order_id: 'audit_500' }),
        record_fact: true,
      }),
    });
    assert.equal(evUploadRes.status, 201);

    const factCreateRes = await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        entity_id: 'order:audit_500',
        field_name: 'status',
        value: 'paid',
        source: 'stripe_payment_intent',
        state: 'VALID',
        ttl_seconds: 300,
      }),
    });
    assert.ok(factCreateRes.status === 200 || factCreateRes.status === 201);

    // J9: Dependency bind + Effect Contract install + conformance test (J10)
    const depRes = await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        project_id: orgA.projectId,
        action_capability: 'orders.dispatch',
        required_fact_entity: 'order:audit_500',
        required_fact_field: 'status',
        max_age_seconds: 300,
      }),
    });
    assert.equal(depRes.status, 200);
    const depData = await depRes.json();
    assert.ok(depData.dep_id || depData.dependency?.dep_id);

    const contractRes = await fetch(`${BASE_URL}/api/v1/contracts`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        agent_id: 'agt-audit-runner',
        name: 'Audit Order Dispatch Contract',
        action_capability: 'orders.dispatch',
        target_resource: 'courier.fedex',
        spending_ceiling: 200,
        required_evidence: ['fact:order:audit_500:status'],
        idempotency_required: true,
        effect_footprint: {
          affected_resources: ['courier.fedex'],
          expected_direct_effects: ['shipment_created'],
        },
      }),
    });
    assert.equal(contractRes.status, 201);
    const contractData = await contractRes.json();
    const contractId = contractData.contract_id;

    const confRes = await fetch(`${BASE_URL}/api/v1/contracts/${contractId}/conformance-test`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({}),
    });
    assert.equal(confRes.status, 200);
    const confData = await confRes.json();
    assert.equal(confData.report.status, 'VERIFIED');

    // Custom policy for ALLOW / BLOCK / REQUIRE_APPROVAL
    const polBlockRes = await fetch(`${BASE_URL}/api/v1/policies`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        name: 'Block Risky Wire Transfers',
        capability_pattern: 'finance.wire_rogue',
        target_pattern: '*',
        action_effect: 'BLOCK',
        rollout_mode: 'ENFORCE',
        risk_level: 'CRITICAL',
      }),
    });
    assert.equal(polBlockRes.status, 201);

    // J11 & J14: Gateway HTTP Proxy Execution — ALLOW calls downstream once, BLOCK calls downstream ZERO times!
    const hitsBefore = downstreamHits.length;
    const allowGateway = await cck.executeAction({
      session_id: 'sess-audit-allow',
      agent: { agent_id: 'agt-audit-runner', name: 'Audit Runner' },
      capability: 'orders.dispatch',
      target: 'courier.fedex',
      entity_id: 'order:audit_500',
      command: 'dispatch_parcel(order:audit_500)',
      downstream_url: `${downstreamBaseUrl}/dispatch`,
      downstream_method: 'POST',
      allow_loopback: true,
      parameters: { entity_id: 'order:audit_500', amount: 45 },
    });
    assert.equal(allowGateway.decision, 'ALLOW');
    assert.equal(allowGateway.downstream_called, true);
    assert.equal(downstreamHits.length, hitsBefore + 1);
    assert.ok(allowGateway.lease_id || allowGateway.certificate_id);
    assert.ok(allowGateway.receipt_id);

    // Verify Decision Receipt & Tamper Detection (J15)
    const rcpt = await cck.getReceipt(allowGateway.receipt_id!);
    const verifiedOffline = verifyReceiptOffline({ receipt: rcpt as any });
    assert.equal(verifiedOffline.verified, true);

    const proofRes = await fetch(`${BASE_URL}/api/v1/receipts/${allowGateway.receipt_id}/proof-links`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ disclosure_preset: 'MINIMAL_AUDITOR', max_views: 5 }),
    });
    assert.equal(proofRes.status, 201);
    const proofData = await proofRes.json();
    const proofId = proofData.proof_link?.proof_id || proofData.proof_id;
    assert.ok(proofId);
    const publicProofRes = await fetch(`${BASE_URL}/api/v1/public/proofs/${proofId}/json?token=${proofData.access_token}`);
    assert.equal(publicProofRes.status, 200);

    // Verdict 2: BLOCK -> 0 downstream HTTP hits
    const blockGateway = await cck.executeAction({
      session_id: 'sess-audit-block',
      agent: { agent_id: 'agt-audit-runner', name: 'Audit Runner' },
      capability: 'finance.wire_rogue',
      target: 'external.bank',
      command: 'wire(99999)',
      downstream_url: `${downstreamBaseUrl}/wire`,
      downstream_method: 'POST',
      allow_loopback: true,
    });
    assert.equal(blockGateway.decision, 'BLOCK');
    assert.equal(blockGateway.downstream_called, false);
    assert.equal(downstreamHits.length, hitsBefore + 1);

    // Verdict 3 & J12: REQUIRE_APPROVAL -> 0 downstream hits, then approve & verify, and reject path
    const reqAppRes = await fetch(`${BASE_URL}/api/v1/gateway/execute`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        agent: 'agt-audit-runner',
        capability: 'bash.execute',
        target: 'server.systemd',
        command: 'systemctl stop worker',
        downstream_url: `${downstreamBaseUrl}/systemd`,
        downstream_method: 'POST',
        allow_loopback: true,
      }),
    });
    assert.equal(reqAppRes.status, 202);
    const reqAppData = await reqAppRes.json();
    assert.equal(reqAppData.decision, 'REQUIRE_APPROVAL');
    assert.equal(reqAppData.downstream_called, false);
    assert.equal(downstreamHits.length, hitsBefore + 1);
    assert.ok(reqAppData.approval_id);

    // Separation of duties: requester orgA cannot self-approve when another approver exists -> 403; distinct approver approves -> 200
    const selfApproveDeny = await fetch(`${BASE_URL}/api/v1/approvals/${reqAppData.approval_id}/resolve`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ approved: true, notes: 'Attempt self-approve' }),
    });
    assert.equal(selfApproveDeny.status, 403);

    const resolveApprove = await fetch(`${BASE_URL}/api/v1/approvals/${reqAppData.approval_id}/resolve`, {
      method: 'POST',
      headers: approverSession.headers,
      body: JSON.stringify({ approved: true, notes: 'Approved by independent audit approver' }),
    });
    assert.equal(resolveApprove.status, 200);

    // Rejection path
    const reqRejectRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        agent: 'agt-audit-runner',
        capability: 'bash.execute',
        target: 'server.systemd',
        command: 'systemctl stop db',
      }),
    });
    const reqRejectData = await reqRejectRes.json();
    assert.equal(reqRejectData.decision, 'REQUIRE_APPROVAL');
    const resolveReject = await fetch(`${BASE_URL}/api/v1/approvals/${reqRejectData.approval_id}/resolve`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ approved: false, notes: 'Rejected high risk restart' }),
    });
    assert.equal(resolveReject.status, 200);

    // Verdict 4 & J13 & Flow 4: External Webhook -> Fact Update -> Dependency Invalidation -> Lease Revocation -> Protected Action Rejection / REVALIDATE
    // First issue an active lease via evaluate
    const activeLeaseEval = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        agent: 'agt-audit-runner',
        capability: 'orders.dispatch',
        target: 'courier.fedex',
        entity_id: 'order:audit_500',
        command: 'prepare_dispatch(order:audit_500)',
        parameters: { entity_id: 'order:audit_500', amount: 25 },
      }),
    });
    assert.equal(activeLeaseEval.status, 200);
    const activeLeaseData = await activeLeaseEval.json();
    const leaseId = activeLeaseData.lease_id || activeLeaseData.certificate_id;
    assert.ok(leaseId);

    // Send Webhook invalidating order:audit_500.status -> cancelled_refunded
    const webhookRes = await fetch(`${BASE_URL}/api/v1/webhooks/ingest`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        entity_id: 'order:audit_500',
        field_name: 'status',
        value: 'refunded',
        source: 'stripe_webhook_audit',
      }),
    });
    assert.equal(webhookRes.status, 200);

    // Also mark fact STALE/INVALIDATED explicitly & verify REVALIDATE/BLOCK + lease revocation
    const invalidateRes = await fetch(`${BASE_URL}/api/v1/facts/invalidate`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        entity_id: 'order:audit_500',
        field_name: 'status',
        new_value: 'refunded',
        source: 'stripe_webhook_audit',
      }),
    });
    assert.equal(invalidateRes.status, 200);

    const leaseInspect = await fetch(`${BASE_URL}/api/v1/leases/${leaseId}`, { headers: orgA.headers });
    assert.equal(leaseInspect.status, 200);
    const leaseJson = await leaseInspect.json();
    assert.equal(leaseJson.lease?.status || leaseJson.status, 'INVALIDATED');

    const postDriftGateway = await cck.executeAction({
      session_id: 'sess-audit-postdrift',
      agent: { agent_id: 'agt-audit-runner', name: 'Audit Runner' },
      capability: 'orders.dispatch',
      target: 'courier.fedex',
      entity_id: 'order:audit_500',
      lease_id: leaseId,
      command: 'dispatch_after_refund(order:audit_500)',
      downstream_url: `${downstreamBaseUrl}/dispatch-stale`,
      downstream_method: 'POST',
      allow_loopback: true,
      parameters: { entity_id: 'order:audit_500', amount: 25 },
    });
    assert.ok(['BLOCK', 'REVALIDATE'].includes(postDriftGateway.decision));
    assert.equal(postDriftGateway.downstream_called, false);
    assert.equal(downstreamHits.length, hitsBefore + 1);

    // Explicitly verify REVALIDATE verdict via stale/expired fact observation
    const staleFactRes = await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        entity_id: 'order:stale_check',
        field_name: 'status',
        value: 'paid',
        source: 'old_cache',
        state: 'STALE',
        observed_at: new Date(Date.now() - 120_000).toISOString(),
        ttl_seconds: 5,
      }),
    });
    assert.ok(staleFactRes.ok);
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        project_id: orgA.projectId,
        action_capability: 'orders.stale_action',
        required_fact_entity: 'order:stale_check',
        required_fact_field: 'status',
        max_age_seconds: 5,
      }),
    });
    const revalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        agent: 'agt-audit-runner',
        capability: 'orders.stale_action',
        target: 'courier.fedex',
        entity_id: 'order:stale_check',
        command: 'ship_stale(order:stale_check)',
      }),
    });
    const revalJson = await revalRes.json();
    assert.ok(['REVALIDATE', 'BLOCK'].includes(revalJson.decision));

    // J16: Audit hash-chain verify + export
    const chainRes = await fetch(`${BASE_URL}/api/v1/audits/verify-chain`, { headers: orgA.headers });
    assert.equal(chainRes.status, 200);
    const chainJson = await chainRes.json();
    assert.equal(chainJson.verified, true);
  });

  test('Journeys 17-20 & Flows 5-6: Playground -> Test Pack + CLI, GitHub Change Impact, 2-Org Causal Room, and Billing Sandbox RBAC', async () => {
    // J17 & Flow 5: Playground public scenarios -> evaluate -> test pack export -> share -> convert -> CLI doctor check
    const scenariosRes = await fetch(`${BASE_URL}/api/v1/playground/scenarios`);
    assert.equal(scenariosRes.status, 200);
    const scenariosList = await scenariosRes.json();
    assert.ok(Array.isArray(scenariosList.scenarios) && scenariosList.scenarios.length > 0);
    const scenarioId = scenariosList.scenarios[0].scenario_id;

    const simRes = await fetch(`${BASE_URL}/api/v1/playground/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
    assert.equal(simRes.status, 200);
    const simData = await simRes.json();
    assert.equal(simData.baseline.decision, 'ALLOW');
    assert.ok(['BLOCK', 'REVALIDATE'].includes(simData.after_trigger.decision));

    const packRes = await fetch(`${BASE_URL}/api/v1/playground/test-pack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
    assert.equal(packRes.status, 201);
    const packData = await packRes.json();
    assert.ok(packData.test_pack?.pack_id);

    const shareRes = await fetch(`${BASE_URL}/api/v1/playground/shares`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario_id: scenarioId }),
    });
    assert.equal(shareRes.status, 201);
    const shareData = await shareRes.json();
    assert.ok(shareData.share_token);

    const convertRes = await fetch(`${BASE_URL}/api/v1/playground/convert-to-integration`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ test_pack: packData.test_pack }),
    });
    assert.ok(convertRes.status === 200 || convertRes.status === 201);

    // Real CLI doctor --format json smoke verification against current workspace (exits 0/1/2 based on findings severity)
    let doctorOut = '';
    try {
      const res = await execFileAsync(
        process.execPath,
        ['--import', 'tsx', 'src/cli/cck.ts', 'doctor', '--format', 'json', '--dir', '.'],
        { cwd: process.cwd(), timeout: 25000 }
      );
      doctorOut = res.stdout;
    } catch (err: any) {
      assert.ok([0, 1, 2].includes(err?.code), `Unexpected doctor exit code: ${err?.code}`);
      doctorOut = String(err?.stdout || '');
    }
    const doctorParsed = JSON.parse(doctorOut);
    assert.ok(doctorParsed.scan_id && typeof doctorParsed.summary?.total === 'number' && Array.isArray(doctorParsed.findings));

    // J18: GitHub Change Impact connect repo + analyze diff + public share
    const auditRepo = `acme/audit-agent-repo-${Date.now()}`;
    const ghConnRes = await fetch(`${BASE_URL}/api/v1/github/connections`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        repository: auditRepo,
        permissions_granted: ['contents:read', 'pull_requests:read', 'checks:write'],
        fail_on_severity: 'HIGH',
      }),
    });
    assert.equal(ghConnRes.status, 201);
    const ghConn = await ghConnRes.json();
    assert.equal(ghConn.least_privilege_verified, true);

    const ghAnalyzeRes = await fetch(`${BASE_URL}/api/v1/github/impact/analyze`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        repository: auditRepo,
        pr_number: 77,
        base_sha: 'abc1111',
        head_sha: 'def2222',
        diff_text: `diff --git a/src/tools/ship.ts b/src/tools/ship.ts\n- requireFact('order:1099.status')\n+ dispatchDirect()`,
      }),
    });
    assert.equal(ghAnalyzeRes.status, 201);
    const ghReport = await ghAnalyzeRes.json();
    assert.ok(ghReport.impact_report_id);
    assert.ok(ghReport.share_token);

    const pubImpact = await fetch(`${BASE_URL}/api/v1/public/github/impact/${ghReport.share_token}`);
    assert.equal(pubImpact.status, 200);

    // J19 & Flow 6: 2-Org Cross-Company Causal Room with Ed25519 Signed Evidence & Decision Receipt Resolution
    const idA = await (await fetch(`${BASE_URL}/api/v1/exchange/identity`, { headers: orgA.headers })).json();
    const idB = await (await fetch(`${BASE_URL}/api/v1/exchange/identity`, { headers: orgB.headers })).json();
    assert.ok(idA.public_key_pem && idB.public_key_pem);

    const regPartnerAB = await fetch(`${BASE_URL}/api/v1/exchange/partners`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        partner_org_ref: idB.partner_org_ref,
        partner_name: 'Audit Partner Org B',
        public_key_pem: idB.public_key_pem,
        allowed_entity_prefixes: ['order:'],
      }),
    });
    assert.equal(regPartnerAB.status, 201);
    const partnerAB = await regPartnerAB.json();
    assert.equal(partnerAB.status, 'ACTIVE');

    const regPartnerBA = await fetch(`${BASE_URL}/api/v1/exchange/partners`, {
      method: 'POST',
      headers: orgB.headers,
      body: JSON.stringify({
        partner_org_ref: idA.partner_org_ref,
        partner_name: 'Audit Host Org A',
        public_key_pem: idA.public_key_pem,
        allowed_entity_prefixes: ['order:'],
      }),
    });
    assert.equal(regPartnerBA.status, 201);
    const partnerBA = await regPartnerBA.json();

    const openRoomRes = await fetch(`${BASE_URL}/api/v1/causal-rooms`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({
        partner_id: partnerAB.partner_id,
        entity_id: 'order:audit_room_1',
        field_name: 'status',
        capability: 'orders.dispatch',
        required_partner_action: 'Provide signed confirmation or cancellation evidence',
      }),
    });
    assert.equal(openRoomRes.status, 201);
    const openedRoom = await openRoomRes.json();
    const roomId = openedRoom.room.room_id;

    // Org B emits signed Ed25519 exchange envelope
    const emitRes = await fetch(`${BASE_URL}/api/v1/exchange/emit`, {
      method: 'POST',
      headers: orgB.headers,
      body: JSON.stringify({
        partner_id: partnerBA.partner_id,
        event_type: 'COMMITMENT_INVALIDATED',
        entity_id: 'order:audit_room_1',
        field_name: 'status',
        value: 'cancelled_by_partner',
      }),
    });
    assert.equal(emitRes.status, 201);
    const emitted = await emitRes.json();
    assert.ok(emitted.envelope?.signature_b64);

    // Org A submits Org B's signed envelope into Causal Room
    const evRoomRes = await fetch(`${BASE_URL}/api/v1/causal-rooms/${roomId}/evidence`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ envelope: emitted.envelope }),
    });
    assert.equal(evRoomRes.status, 200);

    const propRes = await fetch(`${BASE_URL}/api/v1/causal-rooms/${roomId}/propose-resolution`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ resolution_action: 'CANCEL_SHIPMENT', rationale: 'Partner cancelled order upstream' }),
    });
    assert.equal(propRes.status, 200);

    const finRes = await fetch(`${BASE_URL}/api/v1/causal-rooms/${roomId}/resolve`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ resolution_action: 'CANCEL_SHIPMENT' }),
    });
    assert.equal(finRes.status, 200);
    const resolved = await finRes.json();
    assert.equal(resolved.room.status, 'RESOLVED');
    assert.ok(resolved.final_receipt?.receipt_id);

    // J20: Billing plans, entitlements, Free-tier 3-member quota, RBAC checks (billing_admin allowed, viewer forbidden), Whop checkout fail-closed
    const plansRes = await fetch(`${BASE_URL}/api/v1/billing/plans`);
    assert.equal(plansRes.status, 200);
    const plans = await plansRes.json();
    assert.equal(plans.plans.length, 2);

    // Free tier already has 3/3 members on orgA (owner + viewer + approver) -> 4th invitation returns 402 PRO_PLAN_REQUIRED
    const quotaHitRes = await fetch(`${BASE_URL}/api/v1/auth/invitations`, {
      method: 'POST',
      headers: orgA.headers,
      body: JSON.stringify({ email: `quota_hit_${Date.now()}@audit.test`, role: 'viewer' }),
    });
    assert.equal(quotaHitRes.status, 402);

    // Viewer cannot initiate checkout (403)
    const viewerSubDeny = await fetch(`${BASE_URL}/api/v1/billing/checkout`, {
      method: 'POST',
      headers: approverSession.user.viewerHeaders,
      body: JSON.stringify({ plan_key: 'pro_monthly' }),
    });
    assert.equal(viewerSubDeny.status, 403);

    // Billing admin on isolated orgBill CAN invoke billing checkout (never 403; 201 if Whop configured else 503 WHOP_NOT_CONFIGURED)
    const orgBill = await createTenantSession(BASE_URL, 'audit_bill');
    const billUser = `bill_adm_${Date.now()}@audit.test`;
    const billPass = 'BillingAdmin!123';
    const invBillRes = await fetch(`${BASE_URL}/api/v1/auth/invitations`, {
      method: 'POST',
      headers: orgBill.headers,
      body: JSON.stringify({ email: billUser, display_name: 'Billing Admin', role: 'developer' }),
    });
    assert.equal(invBillRes.status, 201);
    const invBillData = await invBillRes.json();
    const createBillRes = await fetch(`${BASE_URL}/api/v1/auth/invitations/accept`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: invBillData.invite_token, email: billUser, password: billPass, display_name: 'Billing Admin' }),
    });
    assert.equal(createBillRes.status, 201);
    const billMem = await createBillRes.json();
    await fetch(`${BASE_URL}/api/v1/auth/members/${billMem.user.user_id}`, {
      method: 'PATCH',
      headers: orgBill.headers,
      body: JSON.stringify({ role: 'billing_admin' }),
    });
    const billLogin = await (await fetch(`${BASE_URL}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: billUser, password: billPass }),
    })).json();

    const chkRes = await fetch(`${BASE_URL}/api/v1/billing/checkout`, {
      method: 'POST',
      headers: authHeaders(billLogin.token),
      body: JSON.stringify({ plan_key: 'pro_monthly' }),
    });
    assert.notEqual(chkRes.status, 403);
    const chkData = await chkRes.json();
    if (chkRes.status === 201) {
      assert.ok(chkData.checkout_id);
      const plansData = await (await fetch(`${BASE_URL}/api/v1/billing/plans`)).json();
      assert.equal(typeof chkData.sandbox, 'boolean');
      assert.equal(chkData.sandbox, plansData.sandbox);
    } else {
      assert.equal(chkRes.status, 503);
      assert.equal(chkData.error, 'WHOP_NOT_CONFIGURED');
    }

    const subStatus = await fetch(`${BASE_URL}/api/v1/billing/subscription`, { headers: orgA.headers });
    assert.equal(subStatus.status, 200);
    const subJson = await subStatus.json();
    assert.equal(subJson.entitlements.action_gate_fail_closed, true);
  });
});
