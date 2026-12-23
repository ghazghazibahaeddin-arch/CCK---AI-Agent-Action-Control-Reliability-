import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type http from 'node:http';

const TEST_DATA_FILE = path.join(os.tmpdir(), `cck_prod_uploads_${Date.now()}.json`);
process.env.CCK_DATA_FILE = TEST_DATA_FILE;
process.env.CCK_NO_AUTOSTART = '1';
process.env.CCK_DISABLE_VITE = '1';

const { startServer, flushPersistence, closePersistence } = await import('../../server.ts');

let server: http.Server;
let BASE_URL = '';

describe('CCK Production Readiness, Clean Tenant Onboarding & File Upload Suite', () => {
  let userToken = '';
  let userProjectId = '';
  let otherToken = '';

  before(async () => {
    server = await startServer(0);
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Failed to bind server');
    BASE_URL = `http://127.0.0.1:${addr.port}`;

    const regA = await fetch(`${BASE_URL}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'real.customer@company.example',
        password: 'CustomerPassword!2026',
        display_name: 'Real Customer',
      }),
    });
    assert.equal(regA.status, 201);
    const bodyA = await regA.json();
    userToken = bodyA.token;
    userProjectId = bodyA.starter_project.project_id;

    const regB = await fetch(`${BASE_URL}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'other.customer@company.example',
        password: 'OtherPassword!2026',
        display_name: 'Other Customer',
      }),
    });
    assert.equal(regB.status, 201);
    otherToken = (await regB.json()).token;
  });

  after(async () => {
    await flushPersistence();
    await closePersistence();
    await new Promise<void>((res) => server.close(() => res()));
    if (fs.existsSync(TEST_DATA_FILE)) fs.unlinkSync(TEST_DATA_FILE);
  });

  test('1. Real users start with 0 fake agents, while sandbox demo experience remains preserved', async () => {
    const authHeaders = { Authorization: `Bearer ${userToken}`, 'Content-Type': 'application/json' };

    const agentsRes = await fetch(`${BASE_URL}/api/v1/agents`, { headers: authHeaders });
    assert.equal(agentsRes.status, 200);
    const agents = await agentsRes.json();
    assert.equal(agents.length, 0, 'Real user account must have 0 fake starter agents');

    const projRes = await fetch(`${BASE_URL}/api/v1/projects`, { headers: authHeaders });
    assert.equal(projRes.status, 200);
    const projects = await projRes.json();
    assert.equal(projects.length, 1);
    assert.equal(projects[0].active_agents, 0, 'Starter workspace active_agents count must start at 0');

    // Sandbox demo STILL includes SupportGuardianBot starter bot
    const sbxRes = await fetch(`${BASE_URL}/api/v1/auth/sandbox`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(sbxRes.status, 200);
    const sbxData = await sbxRes.json();
    assert.equal(sbxData.agent?.name, 'SupportGuardianBot');

    // Real user Failure Lab demo remains intact
    const labRes = await fetch(`${BASE_URL}/api/v1/failure-lab/run`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ scenario_id: 'scenario_a_inventory' }),
    });
    assert.equal(labRes.status, 200);

    // Connect a real agent -> active_agents increments and heartbeat transitions status to CONNECTED
    const createRes = await fetch(`${BASE_URL}/api/v1/agents`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        name: 'Real Billing Agent',
        framework: 'langgraph',
        target_capability: 'orders.refund',
        target_resource: 'stripe.charges',
        project_id: userProjectId,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.equal(created.agent.status, 'DISCONNECTED');

    const hbRes = await fetch(`${BASE_URL}/api/v1/agents/${created.agent.agent_id}/heartbeat`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${created.credentials.api_key}` },
    });
    assert.equal(hbRes.status, 200);
    assert.equal((await hbRes.json()).status, 'CONNECTED');

    const projAfter = await (await fetch(`${BASE_URL}/api/v1/projects`, { headers: authHeaders })).json();
    assert.equal(projAfter[0].active_agents, 1);
  });

  test('2. Scanner file upload scans mcp.json, redacts embedded secret literals, and skips .env files', async () => {
    const res = await fetch(`${BASE_URL}/api/v1/scanner/upload-and-scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        consent_upload: false,
        files: [
          {
            filename: '../unsafe/path/mcp.json',
            content: JSON.stringify({
              mcpServers: {
                stripe_refund: {
                  permissions: ['admin', 'orders.refund'],
                  endpoint_url: 'http://169.254.169.254/latest/meta-data',
                  env: { STRIPE_KEY: 'sk_live_synthetic_1234567890abcdef' },
                },
              },
            }),
          },
          {
            filename: '.env.production',
            content: 'SECRET_TOKEN=must_never_be_scanned',
          },
        ],
      }),
    });
    assert.equal(res.status, 200);
    const report = await res.json();
    assert.deepEqual(report.files_scanned, ['mcp.json']);
    assert.ok(report.summary.critical >= 3);
    assert.equal(JSON.stringify(report).includes('sk_live_synthetic_1234567890abcdef'), false);
    assert.equal(JSON.stringify(report).includes('must_never_be_scanned'), false);
  });

  test('3. Evidence file upload computes SHA-256 hash, redacts secrets, isolates tenants, and blocks .env uploads', async () => {
    const authHeaders = { Authorization: `Bearer ${userToken}`, 'Content-Type': 'application/json' };

    const blockedEnv = await fetch(`${BASE_URL}/api/v1/evidence/upload`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        entity_id: 'order:2001',
        field_name: 'status',
        filename: '.env',
        content: 'DB_PASSWORD=topsecret',
      }),
    });
    assert.equal(blockedEnv.status, 400);

    const uploadRes = await fetch(`${BASE_URL}/api/v1/evidence/upload`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        entity_id: 'order:2001',
        field_name: 'status',
        filename: 'webhook_snapshot.json',
        content_type: 'application/json',
        content: JSON.stringify({
          status: 'paid',
          api_key: 'cck_live_should_be_redacted_999',
        }),
        record_fact: true,
      }),
    });
    assert.equal(uploadRes.status, 201);
    const uploaded = await uploadRes.json();
    assert.ok(uploaded.evidence?.payload_hash);
    assert.equal(uploaded.evidence.raw_payload.api_key, '***REDACTED***');
    assert.equal(uploaded.fact?.value, 'paid');

    // Other tenant must not see uploaded evidence
    const otherEv = await (
      await fetch(`${BASE_URL}/api/v1/evidence`, {
        headers: { Authorization: `Bearer ${otherToken}` },
      })
    ).json();
    assert.equal(otherEv.some((e: { evidence_id: string }) => e.evidence_id === uploaded.evidence.evidence_id), false);
  });

  test('4. Uploaded exported receipt JSON verifies cleanly and detects tampering across fields & proofs', async () => {
    const authHeaders = { Authorization: `Bearer ${userToken}`, 'Content-Type': 'application/json' };

    const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        capability: 'orders.read',
        target: 'stripe.charges',
        command: 'fetch_invoice(1099)',
        severity: 'READ',
      }),
    });
    assert.equal(evalRes.status, 200);

    const receipts = await (await fetch(`${BASE_URL}/api/v1/receipts`, { headers: authHeaders })).json();
    assert.ok(receipts.length > 0);
    const rcptId = receipts[0].receipt_id;

    const exportRes = await fetch(`${BASE_URL}/api/v1/receipts/${rcptId}/export?format=json`, {
      headers: authHeaders,
    });
    assert.equal(exportRes.status, 200);
    const exportedReceipt = await exportRes.json();

    // Valid uploaded receipt
    const verifyOkRes = await fetch(`${BASE_URL}/api/v1/receipts/verify-uploaded`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ receipt: exportedReceipt }),
    });
    assert.equal(verifyOkRes.status, 200);
    const verifyOk = await verifyOkRes.json();
    assert.equal(verifyOk.verified, true);

    // Tampered uploaded receipt
    const tamperedReceipt = {
      ...exportedReceipt,
      action: { ...exportedReceipt.action, target: 'attacker.evil.io' },
    };
    const verifyTamperRes = await fetch(`${BASE_URL}/api/v1/receipts/verify-uploaded`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ receipt: tamperedReceipt }),
    });
    assert.equal(verifyTamperRes.status, 200);
    const verifyTamper = await verifyTamperRes.json();
    assert.equal(verifyTamper.verified, false);
    assert.ok(verifyTamper.tampered_fields.includes('action.target'));

    // Cross-tenant upload verification is blocked (403/404)
    const crossTenantRes = await fetch(`${BASE_URL}/api/v1/receipts/verify-uploaded`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${otherToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ receipt: exportedReceipt }),
    });
    assert.ok(crossTenantRes.status === 403 || crossTenantRes.status === 404);
  });

  test('5. Security headers: API preserves X-Frame-Options SAMEORIGIN while SPA allows AI Studio iframe embedding', async () => {
    const apiRes = await fetch(`${BASE_URL}/api/v1/health`);
    assert.equal(apiRes.headers.get('x-frame-options'), 'SAMEORIGIN');

    const spaRes = await fetch(`${BASE_URL}/`);
    assert.equal(spaRes.headers.get('x-frame-options'), null);
    assert.match(spaRes.headers.get('content-security-policy') || '', /frame-ancestors 'self' https:\/\/aistudio\.google\.com/);
  });
});
