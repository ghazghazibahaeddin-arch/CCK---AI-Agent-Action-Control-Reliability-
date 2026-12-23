import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, test, before, after } from 'node:test';
import { CCKClient } from '../../packages/cck-ts-sdk/dist/index.js';

const execFileAsync = promisify(execFile);
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function getFreePort(): Promise<number> {
  const srv = createNetServer();
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', resolve);
  });
  const addr = srv.address();
  assert.ok(addr && typeof addr !== 'string');
  await new Promise<void>((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve())));
  return addr.port;
}

describe('CCK Real TCP/HTTP Proxy, Action Gateway, RBAC, SDKs & MCP E2E Suite', () => {
  let cckBaseUrl = '';
  let downstreamBaseUrl = '';
  let reverseProxyUrl = '';
  let dataDir = '';
  let cckChild: ReturnType<typeof spawn> | null = null;
  let downstreamServer: ReturnType<typeof createServer> | null = null;
  let reverseProxyServer: ReturnType<typeof createServer> | null = null;

  const downstreamHits: Array<{
    method: string;
    url: string;
    headers: Record<string, string | string[] | undefined>;
    body: string;
  }> = [];

  let ownerToken = '';
  let tenantId = '';
  let agentId = '';
  let agentApiKey = '';
  let allowReceiptId = '';
  let pendingApprovalId = '';

  before(async () => {
    dataDir = await mkdtemp(join(tmpdir(), 'cck-real-proxy-'));
    const cckPort = await getFreePort();
    const downstreamPort = await getFreePort();
    const proxyPort = await getFreePort();

    cckBaseUrl = `http://127.0.0.1:${cckPort}`;
    downstreamBaseUrl = `http://127.0.0.1:${downstreamPort}`;
    reverseProxyUrl = `http://127.0.0.1:${proxyPort}`;

    // 1. Real Downstream Business API & MCP Upstream Server
    downstreamServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        downstreamHits.push({
          method: req.method || 'GET',
          url: req.url || '/',
          headers: req.headers,
          body: bodyStr,
        });

        if (req.url === '/mcp-upstream') {
          let rpc: Record<string, any> = {};
          try {
            rpc = JSON.parse(bodyStr);
          } catch {
            // ignore
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id || 1,
              result: {
                executed: true,
                secret_injected: req.headers['authorization'] === 'Bearer sk_live_REAL_VAULT_SECRET_999',
                tool: rpc.params?.name,
              },
            })
          );
          return;
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            downstream_ok: true,
            path: req.url,
            cck_action_id: req.headers['x-cck-action-id'] || null,
            cck_receipt_id: req.headers['x-cck-receipt-id'] || null,
            echo: bodyStr ? JSON.parse(bodyStr) : null,
          })
        );
      });
    });
    await new Promise<void>((resolve) => downstreamServer!.listen(downstreamPort, '127.0.0.1', resolve));

    // 2. Real Agent Reverse HTTP Proxy sitting in front of CCK Gateway
    reverseProxyServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', async () => {
        try {
          const authHeader = String(req.headers['authorization'] || '');
          const upstreamRes = await fetch(`${cckBaseUrl}/api/v1/gateway/execute`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(authHeader ? { Authorization: authHeader } : {}),
            },
            body: Buffer.concat(chunks).toString('utf8'),
          });
          const respText = await upstreamRes.text();
          res.writeHead(upstreamRes.status, {
            'Content-Type': 'application/json',
            'X-Proxy-Enforced-By': 'CCK-Reverse-Proxy',
          });
          res.end(respText);
        } catch (err) {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'PROXY_ERROR', detail: String(err) }));
        }
      });
    });
    await new Promise<void>((resolve) => reverseProxyServer!.listen(proxyPort, '127.0.0.1', resolve));

    // 3. Real CCK Control Plane Process (isolated port + tmp storage)
    let logs = '';
    cckChild = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        PORT: String(cckPort),
        NODE_ENV: 'test',
        CCK_DISABLE_VITE: '1',
        CCK_DATA_FILE: join(dataDir, 'cck_proxy_test.json'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    cckChild.stdout?.on('data', (c: Buffer) => (logs = (logs + c.toString()).slice(-6000)));
    cckChild.stderr?.on('data', (c: Buffer) => (logs = (logs + c.toString()).slice(-6000)));

    const deadline = Date.now() + 30_000;
    let healthy = false;
    while (Date.now() < deadline) {
      if (cckChild.exitCode !== null) {
        throw new Error(`CCK server exited prematurely:\n${logs}`);
      }
      try {
        const h = await fetch(`${cckBaseUrl}/health`);
        if (h.ok) {
          healthy = true;
          break;
        }
      } catch {
        await pause(200);
      }
    }
    assert.ok(healthy, `CCK server failed to start:\n${logs}`);
  });

  after(async () => {
    if (reverseProxyServer) await new Promise<void>((r) => reverseProxyServer!.close(() => r()));
    if (downstreamServer) await new Promise<void>((r) => downstreamServer!.close(() => r()));
    if (cckChild && cckChild.exitCode === null) {
      cckChild.kill('SIGTERM');
      await pause(300);
    }
    await rm(dataDir, { recursive: true, force: true });
  });

  test('1. Register real workspace owner, register Entity, connect AI Agent, verify heartbeat', async () => {
    const regRes = await fetch(`${cckBaseUrl}/api/v1/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: 'proxy-owner@example.com',
        email: 'proxy-owner@example.com',
        password: 'StrongPassword123!',
        display_name: 'Proxy Owner',
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = await regRes.json();
    ownerToken = regData.token;
    tenantId = regData.user.tenant_id;
    const projectId = regData.starter_project.project_id;

    // Register explicit Entity
    const entRes = await fetch(`${cckBaseUrl}/api/v1/entities`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        entity_id: 'order:777',
        entity_type: 'order',
        display_name: 'High-Value Order #777',
        metadata: { amount_usd: 420 },
      }),
    });
    assert.equal(entRes.status, 201);

    const entListRes = await fetch(`${cckBaseUrl}/api/v1/entities`, {
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    assert.equal(entListRes.status, 200);
    const entList = await entListRes.json();
    assert.ok(entList.some((e: any) => e.entity_id === 'order:777' && e.entity_type === 'order'));

    // Connect real AI Agent
    const agtRes = await fetch(`${cckBaseUrl}/api/v1/agents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        name: 'OrderDispatcherProxyAgent',
        framework: 'custom_http',
        target_capability: 'logistics.ship',
        target_resource: 'courier.fedex',
        project_id: projectId,
      }),
    });
    assert.equal(agtRes.status, 201);
    const agtData = await agtRes.json();
    agentId = agtData.agent.agent_id;
    agentApiKey = agtData.credentials.api_key;
    assert.ok(agentApiKey.startsWith('cck_live_'));

    // Live authenticated heartbeat transitions DISCONNECTED -> CONNECTED
    const hbRes = await fetch(`${cckBaseUrl}/api/v1/agents/${encodeURIComponent(agentId)}/heartbeat`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${agentApiKey}` },
    });
    assert.equal(hbRes.status, 200);
    const hbData = await hbRes.json();
    assert.equal(hbData.status, 'CONNECTED');
  });

  test('2. SSRF fail-closed & 4 Action Gate Decisions (BLOCK, REQUIRE_APPROVAL, REVALIDATE, ALLOW) through real Reverse Proxy', async () => {
    const startHits = downstreamHits.length;

    // A) SSRF guard: omit allow_loopback against 127.0.0.1 -> BLOCKED (0 downstream hits)
    const ssrfRes = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'logistics.ship',
        target: 'courier.fedex',
        command: 'ship(order:777)',
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
      }),
    });
    assert.equal(ssrfRes.status, 403);
    const ssrfJson = await ssrfRes.json();
    assert.equal(ssrfJson.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // B) BLOCK decision (destructive root command) -> 403 + 0 downstream TCP hits
    const blockRes = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'bash.execute',
        target: 'server.root',
        command: 'rm -rf /',
        severity: 'DESTRUCTIVE',
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
        allow_loopback: true,
      }),
    });
    assert.equal(blockRes.status, 403);
    const blockData = await blockRes.json();
    assert.equal(blockData.decision, 'BLOCK');
    assert.equal(blockData.executed, false);
    assert.equal(blockData.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // C) REQUIRE_APPROVAL decision -> 202 + 0 downstream TCP hits
    const apprRes = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'bash.execute',
        target: 'server.systemd',
        command: 'systemctl stop worker',
        severity: 'MUTATION',
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
        allow_loopback: true,
      }),
    });
    assert.equal(apprRes.status, 202);
    const apprData = await apprRes.json();
    assert.equal(apprData.decision, 'REQUIRE_APPROVAL');
    assert.equal(apprData.downstream_called, false);
    assert.ok(apprData.approval_id);
    pendingApprovalId = apprData.approval_id;
    assert.equal(downstreamHits.length, startHits);

    // D) REVALIDATE decision via expired Freshness TTL (REVALIDATE_ON_STALE) -> 202 + 0 downstream TCP hits
    await fetch(`${cckBaseUrl}/api/v1/freshness/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        fact_type: 'status',
        entity_pattern: 'order:777',
        risk_class: 'HIGH',
        min_ttl_seconds: 1,
        default_ttl_seconds: 1,
        max_ttl_seconds: 1,
        stale_grace_seconds: 0,
        fail_mode: 'REVALIDATE_ON_STALE',
      }),
    });
    await fetch(`${cckBaseUrl}/api/v1/dependencies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        action_capability: 'logistics.ship',
        required_fact_entity: 'order:777',
        required_fact_field: 'status',
        max_age_seconds: 1,
      }),
    });
    await fetch(`${cckBaseUrl}/api/v1/facts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        entity_id: 'order:777',
        field_name: 'status',
        value: 'paid',
        source: 'stripe_payment_intent',
        ttl_seconds: 1,
      }),
    });
    await pause(2200);

    const revalRes = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'logistics.ship',
        target: 'courier.fedex',
        entity_id: 'order:777',
        command: 'dispatch_parcel(order_id="777")',
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
        allow_loopback: true,
      }),
    });
    assert.equal(revalRes.status, 202);
    const revalData = await revalRes.json();
    assert.equal(revalData.decision, 'REVALIDATE');
    assert.equal(revalData.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // E) Refresh fact via webhook ingest -> ALLOW -> Proxy dispatches REAL HTTP call downstream!
    const ingestRes = await fetch(`${cckBaseUrl}/api/v1/webhooks/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        entity_id: 'order:777',
        field_name: 'status',
        value: 'paid',
        source: 'stripe_webhook_confirmed',
        ttl_seconds: 120,
      }),
    });
    assert.equal(ingestRes.status, 200);

    // Update dependency max_age_seconds to allow fresh fact cleanly
    await fetch(`${cckBaseUrl}/api/v1/freshness/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        fact_type: 'status',
        entity_pattern: 'order:777',
        risk_class: 'HIGH',
        min_ttl_seconds: 60,
        default_ttl_seconds: 120,
        max_ttl_seconds: 300,
        stale_grace_seconds: 30,
        fail_mode: 'REVALIDATE_ON_STALE',
      }),
    });
    await fetch(`${cckBaseUrl}/api/v1/dependencies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        action_capability: 'logistics.ship',
        required_fact_entity: 'order:777',
        required_fact_field: 'status',
        max_age_seconds: 120,
      }),
    });

    const allowRes = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'logistics.ship',
        target: 'courier.fedex',
        entity_id: 'order:777',
        command: 'dispatch_parcel(order_id="777")',
        idempotency_key: 'ship-order-777-v1',
        parameters: { order_id: '777', carrier: 'fedex' },
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
        allow_loopback: true,
      }),
    });
    assert.equal(allowRes.status, 200);
    const allowData = await allowRes.json();
    assert.equal(allowData.decision, 'ALLOW');
    assert.equal(allowData.executed, true);
    assert.equal(allowData.downstream_called, true);
    assert.equal(allowData.upstream_status, 200);
    assert.ok(allowData.receipt_id);
    allowReceiptId = allowData.receipt_id;
    assert.equal(downstreamHits.length, startHits + 1);
    assert.equal(downstreamHits[startHits].headers['x-cck-receipt-id'], allowReceiptId);
  });

  test('3. Idempotency replay, Causal Drift Detection via Replay, Invalidation blocks downstream & Per-Project Rate Limiting (429)', async () => {
    const hitsBefore = downstreamHits.length;

    // Idempotent retry must NOT re-call downstream TCP server
    const retryRes = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'logistics.ship',
        target: 'courier.fedex',
        entity_id: 'order:777',
        command: 'dispatch_parcel(order_id="777")',
        idempotency_key: 'ship-order-777-v1',
        parameters: { order_id: '777', carrier: 'fedex' },
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
        allow_loopback: true,
      }),
    });
    assert.equal(retryRes.status, 200);
    const retryData = await retryRes.json();
    assert.equal(retryData.idempotency_replay, true);
    assert.equal(retryData.downstream_called, false);
    assert.equal(downstreamHits.length, hitsBefore);

    // Same idempotency key with mutated parameters -> 409 CONFLICT
    const conflictRes = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'logistics.ship',
        target: 'courier.fedex',
        entity_id: 'order:777',
        command: 'dispatch_parcel(order_id="777-OTHER")',
        idempotency_key: 'ship-order-777-v1',
        parameters: { order_id: '999' },
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
        allow_loopback: true,
      }),
    });
    assert.equal(conflictRes.status, 409);
    assert.equal(downstreamHits.length, hitsBefore);

    // Invalidate order:777 fact -> replay original ALLOW receipt -> detects CAUSAL DRIFT -> subsequent proxy request BLOCKED
    const invRes = await fetch(`${cckBaseUrl}/api/v1/facts/invalidate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        entity_id: 'order:777',
        field_name: 'status',
        new_value: 'refunded',
        source: 'stripe_refund_webhook',
      }),
    });
    assert.equal(invRes.status, 200);

    const replayRes = await fetch(`${cckBaseUrl}/api/v1/replay/decision`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ receipt_id: allowReceiptId }),
    });
    assert.equal(replayRes.status, 200);
    const replayData = await replayRes.json();
    assert.equal(replayData.original_decision, 'ALLOW');
    assert.equal(replayData.replayed_decision, 'BLOCK');
    assert.equal(replayData.drift_detected, true);

    const postDriftProxy = await fetch(`${reverseProxyUrl}/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        capability: 'logistics.ship',
        target: 'courier.fedex',
        entity_id: 'order:777',
        command: 'dispatch_parcel(order_id="777")',
        downstream_url: `${downstreamBaseUrl}/orders/ship`,
        allow_loopback: true,
      }),
    });
    assert.equal(postDriftProxy.status, 403);
    assert.equal(downstreamHits.length, hitsBefore);

    // Per-project Rate Limit enforcement -> 429 RATE_LIMIT_EXCEEDED
    const rlProjRes = await fetch(`${cckBaseUrl}/api/v1/projects`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ name: 'Strict Rate Limit Project', rate_limit_per_minute: 2 }),
    });
    assert.equal(rlProjRes.status, 201);
    const rlProj = await rlProjRes.json();

    const rlKeyRes = await fetch(`${cckBaseUrl}/api/v1/projects/${rlProj.project_id}/keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ name: 'rl-test-key', scopes: ['gate:execute'] }),
    });
    assert.equal(rlKeyRes.status, 200);
    const rlKey = (await rlKeyRes.json()).token;

    const r1 = await fetch(`${cckBaseUrl}/api/v1/gateway/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rlKey}` },
      body: JSON.stringify({ capability: 'read.only', target: 'catalog' }),
    });
    const r2 = await fetch(`${cckBaseUrl}/api/v1/gateway/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rlKey}` },
      body: JSON.stringify({ capability: 'read.only', target: 'catalog' }),
    });
    const r3 = await fetch(`${cckBaseUrl}/api/v1/gateway/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${rlKey}` },
      body: JSON.stringify({ capability: 'read.only', target: 'catalog' }),
    });
    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 429);
    assert.ok(r3.headers.get('retry-after'));
  });

  test('4. 7-Role RBAC Enforcement, Quota Guard, Organizations Switch, Workspace Settings, Approval & Audit Hash Chain Verification', async () => {
    const createMember = async (tok: string, email: string, role: string) => {
      const inv = await fetch(`${cckBaseUrl}/api/v1/auth/invitations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({ email, display_name: role, role }),
      });
      assert.equal(inv.status, 201, `Failed inviting role ${role}: status=${inv.status}`);
      const invData = await inv.json();
      const r = await fetch(`${cckBaseUrl}/api/v1/auth/invitations/accept`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token: invData.invite_token,
          email,
          password: 'MemberPassphrase!',
          display_name: role,
        }),
      });
      assert.equal(r.status, 201, `Failed accepting role ${role}: status=${r.status}`);
      return (await r.json()).token as string;
    };

    const registerWorkspace = async (email: string) => {
      const r = await fetch(`${cckBaseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: email, email, password: 'StrongPassword123!', display_name: email }),
      });
      assert.equal(r.status, 201);
      return (await r.json()).token as string;
    };

    // Keep within Free plan max_team_members (3 per tenant):
    // Workspace 1: ownerToken + operator + approver -> tests pendingApprovalId in Workspace 1
    const opToken = await createMember(ownerToken, 'op@example.com', 'operator');
    const apprToken = await createMember(ownerToken, 'appr@example.com', 'approver');
    // Inviting a 4th team member on a Free workspace enforces 402 Quota Exceeded cleanly
    const overQuotaRes = await fetch(`${cckBaseUrl}/api/v1/auth/invitations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ email: 'extra@example.com', display_name: 'Extra', role: 'developer' }),
    });
    assert.equal(overQuotaRes.status, 402);

    // Workspace 2: security_admin + billing_admin
    const owner2Token = await registerWorkspace('owner2@example.com');
    const secToken = await createMember(owner2Token, 'sec@example.com', 'security_admin');
    const billToken = await createMember(owner2Token, 'bill@example.com', 'billing_admin');

    // Workspace 3: auditor + developer
    const owner3Token = await registerWorkspace('owner3@example.com');
    const audToken = await createMember(owner3Token, 'aud@example.com', 'auditor');
    const devToken = await createMember(owner3Token, 'dev@example.com', 'developer');

    // Operator cannot resolve approvals or create policies
    const opAppr = await fetch(`${cckBaseUrl}/api/v1/approvals/${pendingApprovalId}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${opToken}` },
      body: JSON.stringify({ approved: true }),
    });
    assert.equal(opAppr.status, 403);

    // Approver CAN resolve pending approval cleanly
    const apprResolve = await fetch(`${cckBaseUrl}/api/v1/approvals/${pendingApprovalId}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apprToken}` },
      body: JSON.stringify({ approved: true, notes: 'Verified in proxy E2E' }),
    });
    assert.equal(apprResolve.status, 200);

    // Security Admin CAN create policy & update workspace settings, CANNOT access billing checkout
    const secPol = await fetch(`${cckBaseUrl}/api/v1/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secToken}` },
      body: JSON.stringify({ name: 'Sec Rule', capability_pattern: 'x.y', target_pattern: '*', action_effect: 'BLOCK' }),
    });
    assert.equal(secPol.status, 201);
    const secBill = await fetch(`${cckBaseUrl}/api/v1/billing/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secToken}` },
      body: JSON.stringify({ plan_key: 'pro_monthly' }),
    });
    assert.equal(secBill.status, 403);

    // Billing Admin CANNOT execute Action Gate, CAN reach billing route (503 if Whop unconfigured, NOT 403)
    const billGate = await fetch(`${cckBaseUrl}/api/v1/gateway/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${billToken}` },
      body: JSON.stringify({ capability: 'read.only', target: 'x' }),
    });
    assert.equal(billGate.status, 403);
    const billCheckout = await fetch(`${cckBaseUrl}/api/v1/billing/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${billToken}` },
      body: JSON.stringify({ plan_key: 'pro_monthly' }),
    });
    assert.notEqual(billCheckout.status, 403);

    // Auditor CAN export audit ledger, CANNOT mutate entities
    const audExport = await fetch(`${cckBaseUrl}/api/v1/audits/export`, {
      headers: { Authorization: `Bearer ${audToken}` },
    });
    assert.equal(audExport.status, 200);
    const audWrite = await fetch(`${cckBaseUrl}/api/v1/entities`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${audToken}` },
      body: JSON.stringify({ entity_id: 'order:forbidden' }),
    });
    assert.equal(audWrite.status, 403);

    // Developer CAN register entities, CANNOT create team members
    const devEnt = await fetch(`${cckBaseUrl}/api/v1/entities`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${devToken}` },
      body: JSON.stringify({ entity_id: 'service:billing', entity_type: 'service' }),
    });
    assert.equal(devEnt.status, 201);
    const devMem = await fetch(`${cckBaseUrl}/api/v1/auth/members`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${devToken}` },
      body: JSON.stringify({ username: 'nope@example.com', password: 'Password123!' }),
    });
    assert.equal(devMem.status, 403);

    // Audit Hash Chain Integrity
    const verifyRes = await fetch(`${cckBaseUrl}/api/v1/audits/verify-chain`, {
      headers: { Authorization: `Bearer ${audToken}` },
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.verified, true);
    assert.equal(verifyData.tamper_detected, false);

    // Workspace Settings GET & PUT (on Workspace 2)
    const putSetRes = await fetch(`${cckBaseUrl}/api/v1/settings`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${secToken}` },
      body: JSON.stringify({ default_guardrail_mode: 'REQUIRE_APPROVAL', fail_closed_on_stale: true }),
    });
    assert.equal(putSetRes.status, 200);
    const getSetRes = await fetch(`${cckBaseUrl}/api/v1/settings`, {
      headers: { Authorization: `Bearer ${owner2Token}` },
    });
    assert.equal(getSetRes.status, 200);
    assert.equal((await getSetRes.json()).settings.default_guardrail_mode, 'REQUIRE_APPROVAL');

    // Organizations Free-tier quota enforcement & isolation (Workspace 1 is Free -> 1 org limit)
    const orgRes = await fetch(`${cckBaseUrl}/api/v1/organizations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({ name: 'Second Isolated Org', environment: 'sandbox' }),
    });
    assert.equal(orgRes.status, 402);
    const orgErr = await orgRes.json();
    assert.equal(orgErr.billing_scope, 'organization');
    assert.equal(orgErr.limit, 1);
    const listOrgsRes = await fetch(`${cckBaseUrl}/api/v1/organizations`, {
      headers: { Authorization: `Bearer ${ownerToken}` },
    });
    assert.equal(listOrgsRes.status, 200);
    const listOrgsJson = await listOrgsRes.json();
    assert.ok(Array.isArray(listOrgsJson.organizations));
    assert.equal(listOrgsJson.organizations.length, 1);
    assert.equal(listOrgsJson.organizations[0].tenant_id, tenantId);
  });

  test('5. TypeScript SDK, Python SDK, MCP Gateway with Secret Lease, and MCP stdio_server child process', async () => {
    const hitsBefore = downstreamHits.length;

    // A) Real TypeScript SDK executeAction -> real downstream TCP hit
    const sdk = new CCKClient({ baseUrl: cckBaseUrl, apiKey: agentApiKey });
    const allowRes = await sdk.executeAction({
      session_id: 'ts-sdk-proxy-1',
      agent: { agent_id: agentId, name: 'TS-Proxy-Agent' },
      capability: 'billing.read',
      target: 'stripe.invoices',
      command: 'list_invoices()',
      downstream_url: `${downstreamBaseUrl}/payments/refund`,
      downstream_method: 'POST',
      parameters: { invoice: 'inv_1' },
      allow_loopback: true,
    });
    assert.equal(allowRes.decision, 'ALLOW');
    assert.equal(allowRes.executed, true);
    assert.equal(allowRes.downstream_called, true);
    assert.equal(downstreamHits.length, hitsBefore + 1);

    const blockRes = await sdk.executeAction({
      session_id: 'ts-sdk-proxy-2',
      agent: { agent_id: agentId, name: 'TS-Proxy-Agent' },
      capability: 'bash.execute',
      target: 'server.root',
      command: 'rm -rf /',
      downstream_url: `${downstreamBaseUrl}/payments/refund`,
      allow_loopback: true,
    });
    assert.equal(blockRes.decision, 'BLOCK');
    assert.equal(blockRes.downstream_called, false);
    assert.equal(downstreamHits.length, hitsBefore + 1);

    // B) Real Python SDK execution via python3 subprocess (if available)
    const pyCheck = await execFileAsync('python3', ['--version']).catch(() => null);
    if (pyCheck) {
      const pyScript = `
import json, sys
sys.path.insert(0, "${join(process.cwd(), 'packages', 'cck-python-sdk').replace(/\\/g, '\\\\')}")
from cck_sdk import CCKClient, AgentAction, AgentIdentity
client = CCKClient(base_url="${cckBaseUrl}", api_key="${agentApiKey}")
res_allow = client.execute_action(
    AgentAction(agent=AgentIdentity(agent_id="${agentId}", name="PyAgent"), session_id="py-1", capability="billing.read", target="stripe.invoices", parameters={"from": "python"}),
    downstream_url="${downstreamBaseUrl}/payments/refund",
    allow_loopback=True
)
res_block = client.execute_action(
    AgentAction(agent=AgentIdentity(agent_id="${agentId}", name="PyAgent"), session_id="py-2", capability="bash.execute", target="server.root", command="rm -rf /"),
    downstream_url="${downstreamBaseUrl}/payments/refund",
    allow_loopback=True
)
print(json.dumps({"allow": res_allow, "block": res_block}))
`;
      const { stdout } = await execFileAsync('python3', ['-c', pyScript]);
      const parsed = JSON.parse(stdout.trim());
      assert.equal(parsed.allow.decision, 'ALLOW');
      assert.equal(parsed.allow.downstream_called, true);
      assert.equal(parsed.block.decision, 'BLOCK');
      assert.equal(parsed.block.downstream_called, false);
      assert.equal(downstreamHits.length, hitsBefore + 2);
    }

    // C) MCP Upstream Gateway with Explicit Least-Privilege Grant & Ephemeral Secret Injection
    const secRegRes = await fetch(`${cckBaseUrl}/api/v1/secrets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        secret_ref: 'sec_billing_proxy',
        provider: 'stripe',
        secret_value: 'sk_live_REAL_VAULT_SECRET_999',
        allowed_tools: ['billing_charge'],
        allowed_scopes: ['charge:execute'],
      }),
    });
    assert.equal(secRegRes.status, 201);

    const grantRes = await fetch(`${cckBaseUrl}/api/v1/permissions/grants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        agent_id: agentId,
        tool_id: 'billing_charge',
        resource_pattern: 'stripe.*',
        action: 'billing.charge',
        scopes: ['billing.charge', 'charge:execute'],
      }),
    });
    assert.equal(grantRes.status, 201);

    const upRes = await fetch(`${cckBaseUrl}/api/v1/mcp/gateway/upstreams`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ownerToken}` },
      body: JSON.stringify({
        tool_name: 'billing_charge',
        capability: 'billing.charge',
        transport: 'HTTP_JSONRPC',
        server_id: 'mcp-srv-billing',
        endpoint_url: `${downstreamBaseUrl}/mcp-upstream`,
        allow_loopback: true,
      }),
    });
    assert.equal(upRes.status, 201);

    const mcpGwRes = await fetch(`${cckBaseUrl}/api/v1/mcp/gateway/invoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${agentApiKey}` },
      body: JSON.stringify({
        agent_id: agentId,
        tool_name: 'billing_charge',
        capability: 'billing.charge',
        target: 'stripe.charges',
        requested_scopes: ['charge:execute'],
        secret_ref: 'sec_billing_proxy',
        secret_scope: 'charge:execute',
        arguments: { amount: 42 },
        allow_loopback_upstream: true,
      }),
    });
    assert.equal(mcpGwRes.status, 200);
    const mcpGwData = await mcpGwRes.json();
    assert.equal(mcpGwData.allowed, true);
    assert.equal(mcpGwData.decision, 'ALLOW');
    assert.equal(mcpGwData.downstream_result?.secret_injected, true);
    assert.equal(JSON.stringify(mcpGwData).includes('sk_live_REAL_VAULT_SECRET_999'), false);

    // D) Real MCP stdio_server.ts child process smoke test
    const stdioChild = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'src', 'mcp', 'stdio_server.ts')], {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        CCK_BASE_URL: cckBaseUrl,
        CCK_API_KEY: agentApiKey,
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdioOut = '';
    stdioChild.stdout.on('data', (d: Buffer) => (stdioOut += d.toString()));
    stdioChild.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) + '\n');
    stdioChild.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n');
    const stdioDeadline = Date.now() + 8000;
    while (stdioOut.trim().split('\n').filter(Boolean).length < 2 && Date.now() < stdioDeadline) {
      await pause(50);
    }
    stdioChild.stdin.end();
    if (stdioChild.exitCode === null) {
      stdioChild.kill('SIGTERM');
    }
    const lines = stdioOut
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l));
    assert.equal(lines.length, 2);
    const initResp = lines.find((l) => l.id === 1);
    const listResp = lines.find((l) => l.id === 2);
    assert.equal(initResp?.result?.serverInfo?.name, 'cck-mcp-server');
    assert.ok(listResp?.result?.tools?.some((t: any) => t.name === 'cck_evaluate_action'));
  });
});
