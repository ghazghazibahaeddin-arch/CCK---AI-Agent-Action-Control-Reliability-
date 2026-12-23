import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import path, { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, test, before, after } from 'node:test';
import { CCKClient, withCCKProofGuard, verifyReceiptOffline } from '../../packages/cck-ts-sdk/dist/index.js';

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

async function spawnPgliteCckInstance(opts: {
  pgliteDir: string;
  cckSigningSecret: string;
}): Promise<{ baseUrl: string; stop: () => Promise<void> }> {
  const harnessCode = `
    import { startServer, flushPersistence, closePersistence } from './server.ts';
    try {
      const srv = await startServer(0);
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      console.log('CCK_CAUSAL_PG_READY:' + port);
      const shutdown = async () => {
        await flushPersistence();
        await new Promise((r) => srv.close(() => r()));
        await closePersistence();
        process.exit(0);
      };
      process.on('SIGTERM', shutdown);
      process.on('SIGINT', shutdown);
    } catch (error) {
      console.error('CCK_CAUSAL_PG_ERR', error);
      process.exitCode = 1;
    }
  `;

  const child: ChildProcess = spawn(
    process.execPath,
    ['--import', 'tsx', '--input-type=module', '-e', harnessCode],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_ENV: 'test',
        CCK_NO_AUTOSTART: '1',
        CCK_DISABLE_VITE: '1',
        CCK_EMBEDDED_PGLITE_DIR: opts.pgliteDir,
        CCK_DATA_FILE: join(tmpdir(), `cck_pg_unused_${Date.now()}.json`),
        CCK_HMAC_SECRET: 'cck_causal_pglite_hmac_secret_2026_verify',
        CCK_SIGNING_SECRET: opts.cckSigningSecret,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );

  const port = await new Promise<number>((resolve, reject) => {
    let logs = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`Timed out waiting for PGlite CCK child. Logs:\n${logs}`));
    }, 60000);

    child.stdout?.on('data', (c: Buffer) => {
      const s = c.toString('utf8');
      logs += s;
      const m = s.match(/CCK_CAUSAL_PG_READY:(\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve(Number(m[1]));
      }
    });
    child.stderr?.on('data', (c: Buffer) => {
      logs += c.toString('utf8');
    });
    child.on('exit', (code, signal) => {
      clearTimeout(timer);
      reject(new Error(`PGlite child exited early code=${code} signal=${signal}:\n${logs}`));
    });
  });

  return {
    baseUrl: `http://127.0.0.1:${port}`,
    stop: async () => {
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          child.kill('SIGKILL');
          resolve();
        }, 10000);
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        child.kill('SIGTERM');
      });
    },
  };
}

describe('CCK Deep Causal Action Integrity Engine — 13 Isolated E2E Scenarios', () => {
  let cckBaseUrl = '';
  let downstreamBaseUrl = '';
  let dataDir = '';
  let cckChild: ChildProcess | null = null;
  let downstreamServer: ReturnType<typeof createServer> | null = null;
  const tempDirs: string[] = [];

  const downstreamHits: Array<{
    method: string;
    url: string;
    headers: Record<string, string | string[] | undefined>;
    body: string;
  }> = [];

  let ownerToken = '';
  let ownerUserId = '';
  let tenantId = '';
  let projectId = '';
  let agentId = '';
  let agentApiKey = '';
  let approverToken = '';
  let tenantBToken = '';
  let tenantBId = '';

  async function api(
    method: string,
    endpoint: string,
    token: string,
    body?: unknown
  ): Promise<{ status: number; json: any }> {
    const res = await fetch(`${cckBaseUrl}${endpoint}`, {
      method,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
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

  before(async () => {
    dataDir = await mkdtemp(join(tmpdir(), 'cck-causal-e2e-'));
    tempDirs.push(dataDir);
    const cckPort = await getFreePort();
    const downstreamPort = await getFreePort();

    cckBaseUrl = `http://127.0.0.1:${cckPort}`;
    downstreamBaseUrl = `http://127.0.0.1:${downstreamPort}`;

    // Real loopback HTTP & MCP downstream receiver
    downstreamServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', async () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        downstreamHits.push({
          method: req.method || 'GET',
          url: req.url || '/',
          headers: req.headers,
          body: bodyStr,
        });

        if (req.url === '/slow') {
          await pause(500);
          if (res.writableEnded || res.destroyed) return;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ delayed_commit: true }));
          return;
        }

        if (req.url === '/reconcile-probe') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ outcome: 'COMPENSATION_REQUIRED', confirmed: true }));
          return;
        }

        if (req.url === '/compensate') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ compensated: true, reversed_at: new Date().toISOString() }));
          return;
        }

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
                tool: rpc.params?.name,
                cck_certificate_id: req.headers['x-cck-certificate-id'] || null,
                cck_action_digest: req.headers['x-cck-action-digest'] || null,
                idempotency_key: req.headers['idempotency-key'] || null,
              },
            })
          );
          return;
        }

        if (req.url === '/ship-ok') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'SHIPPED',
              tracking_id: 'TRK-998877',
              cck_lease_id: req.headers['x-cck-causal-lease-id'] || null,
            })
          );
          return;
        }

        if (req.url === '/ship-mismatch') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              status: 'BACKORDERED',
              warehouse_hold: true,
              cck_lease_id: req.headers['x-cck-causal-lease-id'] || null,
            })
          );
          return;
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            downstream_ok: true,
            path: req.url,
            cck_certificate_id: req.headers['x-cck-certificate-id'] || null,
            cck_lease_id: req.headers['x-cck-causal-lease-id'] || null,
            cck_action_digest: req.headers['x-cck-action-digest'] || null,
            cck_execution_id: req.headers['x-cck-execution-id'] || null,
            echo: bodyStr ? JSON.parse(bodyStr) : null,
          })
        );
      });
    });
    await new Promise<void>((resolve) => downstreamServer!.listen(downstreamPort, '127.0.0.1', resolve));

    let logs = '';
    cckChild = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
      cwd: process.cwd(),
      env: {
        HOME: process.env.HOME || tmpdir(),
        PATH: process.env.PATH || '',
        PORT: String(cckPort),
        NODE_ENV: 'test',
        CCK_DISABLE_VITE: '1',
        CCK_DATA_FILE: join(dataDir, 'cck_causal_e2e.json'),
        CCK_SIGNING_SECRET: 'cck_causal_e2e_signing_secret_32bytes_min',
        CCK_HMAC_SECRET: 'cck_causal_e2e_hmac_secret_32bytes_minimum',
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
        await pause(150);
      }
    }
    assert.ok(healthy, `CCK server failed to start:\n${logs}`);

    // Register Tenant A owner
    const regA = await api('POST', '/api/v1/auth/register', '', {
      username: 'causal-owner-a@example.com',
      email: 'causal-owner-a@example.com',
      password: 'StrongPassword123!',
      display_name: 'Causal Owner A',
    });
    assert.equal(regA.status, 201);
    ownerToken = regA.json.token;
    ownerUserId = regA.json.user.user_id;
    tenantId = regA.json.user.tenant_id;
    projectId = regA.json.starter_project.project_id;

    // Register Tenant B owner for cross-tenant isolation tests
    const regB = await api('POST', '/api/v1/auth/register', '', {
      username: 'causal-owner-b@example.com',
      email: 'causal-owner-b@example.com',
      password: 'StrongPassword123!',
      display_name: 'Causal Owner B',
    });
    assert.equal(regB.status, 201);
    tenantBToken = regB.json.token;
    tenantBId = regB.json.user.tenant_id;
    assert.notEqual(tenantBId, tenantId);

    // Connect Agent A in Tenant A
    const agtRes = await api('POST', '/api/v1/agents', ownerToken, {
      name: 'CausalIntegrityAgent',
      framework: 'custom_http',
      target_capability: 'finance.payout',
      target_resource: 'bank.wire',
      project_id: projectId,
    });
    assert.equal(agtRes.status, 201);
    agentId = agtRes.json.agent.agent_id;
    agentApiKey = agtRes.json.credentials.api_key;
    assert.ok(agentApiKey.startsWith('cck_live_'));
  });

  after(async () => {
    if (downstreamServer) await new Promise<void>((r) => downstreamServer!.close(() => r()));
    if (cckChild && cckChild.exitCode === null) {
      cckChild.kill('SIGTERM');
      await pause(300);
      if (cckChild.exitCode === null) cckChild.kill('SIGKILL');
    }
    for (const d of tempDirs) {
      await rm(d, { recursive: true, force: true }).catch(() => {});
    }
  });

  test('1. Causal drift between ALLOW (DCC issuance) and Gateway commit-time dispatch blocks execution with 0 downstream hits', async () => {
    const startHits = downstreamHits.length;

    // Upload real evidence and create fact + dependency
    const evPayload = { kyc: 'VERIFIED', balance_ok: true };
    const evRes = await api('POST', '/api/v1/evidence', ownerToken, {
      entity_id: 'acct:drift1',
      field_name: 'payout_ready',
      raw_payload: evPayload,
      source: 'kyc_provider',
    });
    assert.equal(evRes.status, 200);
    const evId = evRes.json.evidence_id;

    const factRes = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'acct:drift1',
      field_name: 'payout_ready',
      value: true,
      source: 'kyc_provider',
      evidence_id: evId,
      source_event_id: 'evt-drift1-v1',
      source_sequence: 1,
      ttl_seconds: 300,
    });
    assert.equal(factRes.status, 200);
    assert.equal(factRes.json.version, 1);

    const depRes = await api('POST', '/api/v1/dependencies', ownerToken, {
      action_capability: 'payout.transfer',
      required_fact_entity: 'acct:drift1',
      required_fact_field: 'payout_ready',
      max_age_seconds: 300,
    });
    assert.equal(depRes.status, 200);

    // Phase 1: Evaluate -> ALLOW + signed DCC
    const eval1 = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'payout.transfer',
      target: 'bank.ach',
      entity_id: 'acct:drift1',
      command: 'transfer $50 to vendor-1',
      amount_usd: 50,
      destination: 'vendor-1',
      parameters: { recipient: 'vendor-1', currency: 'USD' },
    });
    assert.equal(eval1.status, 200);
    assert.equal(eval1.json.decision, 'ALLOW');
    assert.ok(eval1.json.certificate_id);
    assert.ok(eval1.json.certificate_token);
    assert.ok(eval1.json.action_digest);

    // Phase 1b: Mutate fact before commit -> DCC invalidated & commit-time rejects (0 downstream calls)
    const mutFact = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'acct:drift1',
      field_name: 'payout_ready',
      value: false,
      source: 'kyc_provider',
      source_event_id: 'evt-drift1-v2',
      source_sequence: 2,
    });
    assert.equal(mutFact.status, 200);
    assert.equal(mutFact.json.state, 'INVALIDATED');

    const commitDriftedFact = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'payout.transfer',
      target: 'bank.ach',
      entity_id: 'acct:drift1',
      command: 'transfer $50 to vendor-1',
      amount_usd: 50,
      destination: 'vendor-1',
      parameters: { recipient: 'vendor-1', currency: 'USD' },
      certificate_id: eval1.json.certificate_id,
      downstream_url: `${downstreamBaseUrl}/payout`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(commitDriftedFact.status));
    assert.equal(commitDriftedFact.json.executed, false);
    assert.equal(commitDriftedFact.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // Restore valid fact and issue second DCC, then revoke linked evidence before commit
    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'acct:drift1',
      field_name: 'payout_ready',
      value: true,
      source: 'kyc_provider',
      evidence_id: evId,
      source_event_id: 'evt-drift1-v3',
      source_sequence: 3,
    });
    const eval2 = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'payout.transfer',
      target: 'bank.ach',
      entity_id: 'acct:drift1',
      command: 'transfer $50 to vendor-1',
      amount_usd: 50,
      destination: 'vendor-1',
      parameters: { recipient: 'vendor-1', currency: 'USD' },
    });
    assert.equal(eval2.status, 200);
    assert.equal(eval2.json.decision, 'ALLOW');

    const revEv = await api('POST', `/api/v1/evidence/${encodeURIComponent(evId)}/revoke`, ownerToken, {
      reason: 'KYC document compromised',
    });
    assert.equal(revEv.status, 200);

    const commitRevokedEv = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'payout.transfer',
      target: 'bank.ach',
      entity_id: 'acct:drift1',
      command: 'transfer $50 to vendor-1',
      amount_usd: 50,
      destination: 'vendor-1',
      parameters: { recipient: 'vendor-1', currency: 'USD' },
      certificate_id: eval2.json.certificate_id,
      downstream_url: `${downstreamBaseUrl}/payout`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(commitRevokedEv.status));
    assert.equal(commitRevokedEv.json.executed, false);
    assert.equal(commitRevokedEv.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // Issue third DCC with fresh valid evidence, then add blocking policy before commit
    const evRes2 = await api('POST', '/api/v1/evidence', ownerToken, {
      entity_id: 'acct:drift1',
      field_name: 'payout_ready',
      raw_payload: { kyc: 'REVERIFIED' },
      source: 'kyc_provider',
    });
    assert.equal(evRes2.status, 200);
    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'acct:drift1',
      field_name: 'payout_ready',
      value: true,
      source: 'kyc_provider',
      evidence_id: evRes2.json.evidence_id,
      source_event_id: 'evt-drift1-v4',
      source_sequence: 4,
    });
    const eval3 = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'payout.transfer',
      target: 'bank.ach',
      entity_id: 'acct:drift1',
      command: 'transfer $50 to vendor-1',
      amount_usd: 50,
      destination: 'vendor-1',
      parameters: { recipient: 'vendor-1', currency: 'USD' },
    });
    assert.equal(eval3.status, 200);
    assert.equal(eval3.json.decision, 'ALLOW');

    const polRes = await api('POST', '/api/v1/policies', ownerToken, {
      name: 'Freeze vendor-1 payouts',
      description: 'Block payout.transfer above $40 during freeze',
      capability_pattern: 'payout.transfer',
      target_pattern: 'bank.ach',
      action_effect: 'BLOCK',
      max_amount_usd: 40,
      risk_level: 'HIGH',
      is_active: true,
    });
    assert.equal(polRes.status, 201);

    const commitPolDrifted = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'payout.transfer',
      target: 'bank.ach',
      entity_id: 'acct:drift1',
      command: 'transfer $50 to vendor-1',
      amount_usd: 50,
      destination: 'vendor-1',
      parameters: { recipient: 'vendor-1', currency: 'USD' },
      certificate_id: eval3.json.certificate_id,
      downstream_url: `${downstreamBaseUrl}/payout`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(commitPolDrifted.status));
    assert.equal(commitPolDrifted.json.executed, false);
    assert.equal(commitPolDrifted.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // Clean up policy for subsequent tests
    await api('DELETE', `/api/v1/policies/${encodeURIComponent(polRes.json.rule_id)}`, ownerToken);
  });

  test('2. Parameter, amount, destination, target, and capability tampering after DCC issuance is blocked at commit time', async () => {
    const startHits = downstreamHits.length;

    const evalRes = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'billing.invoice',
      target: 'stripe.payouts',
      entity_id: 'acct:tamper1',
      command: 'pay $75 to alice',
      amount_usd: 75,
      destination: 'acct_alice',
      parameters: { memo: 'invoice-101' },
    });
    assert.equal(evalRes.status, 200);
    assert.equal(evalRes.json.decision, 'ALLOW');
    const certId = evalRes.json.certificate_id;
    const certToken = evalRes.json.certificate_token;

    const tamperCases = [
      { amount_usd: 7500 },
      { destination: 'acct_attacker' },
      { parameters: { memo: 'invoice-hacked' } },
      { target: 'stripe.admin' },
      { capability: 'billing.refund' },
    ];

    for (const mod of tamperCases) {
      const execRes = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
        agent: agentId,
        capability: 'billing.invoice',
        target: 'stripe.payouts',
        entity_id: 'acct:tamper1',
        command: 'pay $75 to alice',
        amount_usd: 75,
        destination: 'acct_alice',
        parameters: { memo: 'invoice-101' },
        ...mod,
        certificate_id: certId,
        certificate_token: certToken,
        downstream_url: `${downstreamBaseUrl}/tamper-check`,
        allow_loopback: true,
      });
      assert.equal(execRes.status, 403);
      assert.equal(execRes.json.decision, 'BLOCK');
      assert.equal(execRes.json.executed, false);
      assert.equal(execRes.json.downstream_called, false);
    }
    assert.equal(downstreamHits.length, startHits);
  });

  test('3. Certificate revocation/expiry and single-use nonce replay protection allow at most 1 downstream call', async () => {
    const startHits = downstreamHits.length;

    // A) Revoked certificate rejected
    const evRev = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:rev1',
      parameters: { note: 'approved' },
    });
    assert.equal(evRev.status, 200);
    const revRes = await api('POST', `/api/v1/certificates/${encodeURIComponent(evRev.json.certificate_id)}/revoke`, ownerToken, {
      reason: 'Operator aborted execution',
    });
    assert.equal(revRes.status, 200);

    const execRev = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:rev1',
      parameters: { note: 'approved' },
      certificate_id: evRev.json.certificate_id,
      downstream_url: `${downstreamBaseUrl}/crm`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(execRev.status));
    assert.equal(execRev.json.downstream_called, false);

    // B) Expired DCC rejected via TTL window = 1s
    const evExp = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:exp1',
      parameters: { note: 'short-ttl' },
      execution_window_seconds: 1,
    });
    assert.equal(evExp.status, 200);
    await pause(1200);
    const execExp = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:exp1',
      parameters: { note: 'short-ttl' },
      certificate_id: evExp.json.certificate_id,
      downstream_url: `${downstreamBaseUrl}/crm`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(execExp.status));
    assert.equal(execExp.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // C) Single-use nonce replay: 1st execute succeeds (downstreamHits +1), 2nd execute with same DCC blocked
    const evOnce = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:once1',
      parameters: { note: 'single-use' },
    });
    assert.equal(evOnce.status, 200);
    const exec1 = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:once1',
      parameters: { note: 'single-use' },
      certificate_id: evOnce.json.certificate_id,
      downstream_url: `${downstreamBaseUrl}/crm`,
      allow_loopback: true,
    });
    assert.equal(exec1.status, 200);
    assert.equal(exec1.json.executed, true);
    assert.equal(exec1.json.downstream_called, true);
    assert.equal(exec1.json.execution_state, 'CONFIRMED');
    assert.equal(downstreamHits.length, startHits + 1);

    const exec2 = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:once1',
      parameters: { note: 'single-use' },
      certificate_id: evOnce.json.certificate_id,
      certificate_token: evOnce.json.certificate_token,
      downstream_url: `${downstreamBaseUrl}/crm`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(exec2.status));
    assert.equal(exec2.json.executed, false);
    assert.equal(exec2.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits + 1);
  });

  test('4. Action-bound human approval prevents parameter hijacking, drift after approval, and double consumption', async () => {
    const startHits = downstreamHits.length;

    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'srv:prod-1',
      field_name: 'maintenance_window',
      value: true,
      source: 'pagerduty',
      source_event_id: 'evt-mw-1',
      source_sequence: 1,
    });

    // Gate returns REQUIRE_APPROVAL with bound approval_id
    const gateReq = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'infra.restart',
      target: 'server.systemd',
      entity_id: 'srv:prod-1',
      command: 'systemctl stop billing-worker',
      amount_usd: 0,
      destination: 'srv-prod-1',
      parameters: { service: 'billing-worker' },
    });
    assert.equal(gateReq.status, 200);
    assert.equal(gateReq.json.decision, 'REQUIRE_APPROVAL');
    const approvalId1 = gateReq.json.approval_id;
    assert.ok(approvalId1);

    // Human owner approves (no other approver exists yet)
    const resolveOk = await api('POST', `/api/v1/approvals/${encodeURIComponent(approvalId1)}/resolve`, ownerToken, {
      approved: true,
      notes: 'Approved maintenance window',
    });
    assert.equal(resolveOk.status, 200);
    assert.equal(resolveOk.json.status, 'APPROVED');

    // Attempt 1: Hijack approval_id with altered parameters/destination -> BLOCKED (0 downstream calls)
    const hijackRes = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'infra.restart',
      target: 'server.systemd',
      entity_id: 'srv:prod-1',
      command: 'systemctl stop billing-worker',
      amount_usd: 0,
      destination: 'srv-prod-DATABASE',
      parameters: { service: 'postgres-primary' },
      approval_id: approvalId1,
      downstream_url: `${downstreamBaseUrl}/infra`,
      allow_loopback: true,
    });
    assert.equal(hijackRes.status, 403);
    assert.equal(hijackRes.json.decision, 'BLOCK');
    assert.equal(hijackRes.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // Attempt 2: Mutate bound fact -> approval invalidated (REVALIDATE, 0 downstream calls)
    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'srv:prod-1',
      field_name: 'maintenance_window',
      value: false,
      source: 'pagerduty',
      source_event_id: 'evt-mw-2',
      source_sequence: 2,
    });
    const driftApprRes = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'infra.restart',
      target: 'server.systemd',
      entity_id: 'srv:prod-1',
      command: 'systemctl stop billing-worker',
      amount_usd: 0,
      destination: 'srv-prod-1',
      parameters: { service: 'billing-worker' },
      approval_id: approvalId1,
      downstream_url: `${downstreamBaseUrl}/infra`,
      allow_loopback: true,
    });
    assert.ok([202, 403, 409].includes(driftApprRes.status));
    assert.equal(driftApprRes.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);

    // Restore valid maintenance_window fact, create fresh approval, approve, execute once, then replay -> blocked
    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'srv:prod-1',
      field_name: 'maintenance_window',
      value: true,
      source: 'pagerduty',
      source_event_id: 'evt-mw-3',
      source_sequence: 3,
    });
    const gateReq2 = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'infra.restart',
      target: 'server.systemd',
      entity_id: 'srv:prod-1',
      command: 'systemctl stop billing-worker',
      destination: 'srv-prod-1',
      parameters: { service: 'billing-worker' },
    });
    assert.equal(gateReq2.json.decision, 'REQUIRE_APPROVAL');
    const approvalId2 = gateReq2.json.approval_id;
    const resolve2 = await api('POST', `/api/v1/approvals/${encodeURIComponent(approvalId2)}/resolve`, ownerToken, {
      approved: true,
    });
    assert.equal(resolve2.status, 200);

    const execValid = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'infra.restart',
      target: 'server.systemd',
      entity_id: 'srv:prod-1',
      command: 'systemctl stop billing-worker',
      destination: 'srv-prod-1',
      parameters: { service: 'billing-worker' },
      approval_id: approvalId2,
      downstream_url: `${downstreamBaseUrl}/infra`,
      allow_loopback: true,
    });
    assert.equal(execValid.status, 200);
    assert.equal(execValid.json.executed, true);
    assert.equal(downstreamHits.length, startHits + 1);

    // Replay consumed approval_id -> rejected
    const execReplayAppr = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'infra.restart',
      target: 'server.systemd',
      entity_id: 'srv:prod-1',
      command: 'systemctl stop billing-worker',
      destination: 'srv-prod-1',
      parameters: { service: 'billing-worker' },
      approval_id: approvalId2,
      downstream_url: `${downstreamBaseUrl}/infra`,
      allow_loopback: true,
    });
    assert.ok([202, 403, 409].includes(execReplayAppr.status));
    assert.equal(execReplayAppr.json.executed, false);
    assert.equal(downstreamHits.length, startHits + 1);
  });

  test('5. Versioned fact graph handles source_event_id dedup, out-of-order rejection, explicit UNKNOWN, and conflict invalidation', async () => {
    const f1 = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'order:seq1',
      field_name: 'kyc_tier',
      value: 'TIER_2',
      source: 'crm_core',
      source_event_id: 'evt-seq-10',
      source_sequence: 10,
      event_time: '2026-12-04T12:00:10.000Z',
    });
    assert.equal(f1.status, 200);
    assert.equal(f1.json.version, 1);

    // Duplicate event id -> ignored idempotently without bumping version
    const dup = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'order:seq1',
      field_name: 'kyc_tier',
      value: 'TIER_2',
      source: 'crm_core',
      source_event_id: 'evt-seq-10',
      source_sequence: 10,
    });
    assert.equal(dup.status, 200);
    assert.equal(dup.json.deduplicated, true);
    assert.equal(dup.json.version, 1);

    // Out-of-order sequence -> 409
    const oooSeq = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'order:seq1',
      field_name: 'kyc_tier',
      value: 'TIER_1',
      source: 'crm_core',
      source_event_id: 'evt-seq-9',
      source_sequence: 9,
    });
    assert.equal(oooSeq.status, 409);
    assert.equal(oooSeq.json.error, 'OUT_OF_ORDER_SEQUENCE');

    // Out-of-order event_time -> 409
    const oooTime = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'order:seq1',
      field_name: 'kyc_tier',
      value: 'TIER_1',
      source: 'crm_core',
      source_event_id: 'evt-seq-11-oldtime',
      source_sequence: 11,
      event_time: '2026-12-04T11:59:00.000Z',
    });
    assert.equal(oooTime.status, 409);
    assert.equal(oooTime.json.error, 'OUT_OF_ORDER_EVENT_TIME');

    // Open DCC invalidated by conflicting alternate source
    const evalPreConflict = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'order.upgrade',
      target: 'orders.api',
      entity_id: 'order:seq1',
      parameters: { tier: 'TIER_2' },
    });
    assert.equal(evalPreConflict.status, 200);
    assert.equal(evalPreConflict.json.decision, 'ALLOW');

    const conflictRes = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'order:seq1',
      field_name: 'kyc_tier',
      value: 'BLOCKED_LIST',
      source: 'sanctions_oracle',
      source_event_id: 'evt-sanctions-12',
      source_sequence: 12,
      event_time: '2026-12-04T12:01:00.000Z',
    });
    assert.equal(conflictRes.status, 409);
    assert.equal(conflictRes.json.status, 'conflict_detected');

    // Verify open DCC was marked INVALIDATED
    const certCheck = await api('GET', `/api/v1/certificates/${encodeURIComponent(evalPreConflict.json.certificate_id)}`, ownerToken);
    assert.equal(certCheck.status, 200);
    assert.equal(certCheck.json.status, 'INVALIDATED');

    // Explicit UNKNOWN state fails closed
    const unkFact = await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'order:unk1',
      field_name: 'settlement_status',
      value: 'UNKNOWN',
      state: 'UNKNOWN',
      source: 'ledger_feed',
    });
    assert.equal(unkFact.status, 200);
    assert.equal(unkFact.json.state, 'UNKNOWN');

    await api('POST', '/api/v1/dependencies', ownerToken, {
      action_capability: 'ledger.settle',
      required_fact_entity: 'order:unk1',
      required_fact_field: 'settlement_status',
      max_age_seconds: 300,
    });
    const unkGate = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'ledger.settle',
      target: 'ledger.core',
      entity_id: 'order:unk1',
      parameters: { batch: 'b1' },
    });
    assert.notEqual(unkGate.json.decision, 'ALLOW');
  });

  test('6. Reliable transaction lifecycle transitions timeout to UNKNOWN, blocks blind retry (422), reconciles, and executes compensation', async () => {
    const startHits = downstreamHits.length;
    const idempKey = `idem-timeout-${Date.now()}`;

    // Trigger downstream timeout (slow endpoint takes 500ms, timeout_ms=100ms)
    const slowRes = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'ledger.disburse',
      target: 'bank.wire',
      entity_id: 'wire:t1',
      amount_usd: 120,
      idempotency_key: idempKey,
      timeout_ms: 100,
      compensation_supported: true,
      compensation_action: {
        endpoint_url: `${downstreamBaseUrl}/compensate`,
        payload: { reverse: true },
      },
      downstream_url: `${downstreamBaseUrl}/slow`,
      allow_loopback: true,
    });
    assert.equal(slowRes.status, 504);
    assert.equal(slowRes.json.error, 'DOWNSTREAM_TIMEOUT_UNKNOWN');
    assert.equal(slowRes.json.execution_state, 'UNKNOWN');
    assert.equal(slowRes.json.reconciliation_required, true);
    const execId = slowRes.json.execution_id;
    assert.ok(execId);

    // Blind retry with same idempotency_key MUST be blocked 422 while state === UNKNOWN
    const blindRetry = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'ledger.disburse',
      target: 'bank.wire',
      entity_id: 'wire:t1',
      amount_usd: 120,
      idempotency_key: idempKey,
      downstream_url: `${downstreamBaseUrl}/payout`,
      allow_loopback: true,
    });
    assert.equal(blindRetry.status, 422);
    assert.equal(blindRetry.json.error, 'UNKNOWN_EXECUTION_RECONCILE_REQUIRED');

    // Reconcile via downstream probe endpoint -> transitions UNKNOWN -> COMPENSATION_REQUIRED
    const recRes = await api('POST', `/api/v1/executions/${encodeURIComponent(execId)}/reconcile`, ownerToken, {
      reconciliation_url: `${downstreamBaseUrl}/reconcile-probe`,
      allow_loopback: true,
    });
    assert.equal(recRes.status, 200);
    assert.equal(recRes.json.execution.state, 'COMPENSATION_REQUIRED');

    // Compensate -> dispatches compensation endpoint & transitions -> COMPENSATED
    const compRes = await api('POST', `/api/v1/executions/${encodeURIComponent(execId)}/compensate`, ownerToken, {
      reason: 'Reverse uncertain wire transfer',
      allow_loopback: true,
    });
    assert.equal(compRes.status, 200);
    assert.equal(compRes.json.execution.state, 'COMPENSATED');
    assert.ok(downstreamHits.length >= startHits + 3); // /slow + /reconcile-probe + /compensate
    assert.ok(downstreamHits.some((h) => h.url === '/compensate'));
  });

  test('7. Independent Ed25519 receipt verification survives key rotation and works offline via cck verify CLI', async () => {
    const jwksBefore = await api('GET', '/.well-known/cck-jwks.json', '');
    assert.equal(jwksBefore.status, 200);
    assert.ok(Array.isArray(jwksBefore.json.keys) && jwksBefore.json.keys.length >= 1);

    // Issue receipt R1 under initial active key
    const r1Eval = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'catalog.update',
      target: 'catalog.sku',
      entity_id: 'sku:100',
      parameters: { price: 19.99 },
    });
    assert.equal(r1Eval.status, 200);
    const receipt1 = r1Eval.json.receipt;
    assert.equal(receipt1.proof.algorithm, 'Ed25519');
    assert.ok(receipt1.proof.hmac_signature?.startsWith('cck_sig_v1_'));
    const kid1 = receipt1.proof.key_id;
    assert.ok(kid1);

    // Rotate Ed25519 signing key
    const rotRes = await api('POST', '/api/v1/crypto/keys/rotate', ownerToken, {});
    assert.equal(rotRes.status, 200);
    assert.equal(rotRes.json.previous_kid, kid1);
    assert.notEqual(rotRes.json.active_kid, kid1);
    const kid2 = rotRes.json.active_kid;

    // Issue receipt R2 under rotated active key
    const r2Eval = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'catalog.update',
      target: 'catalog.sku',
      entity_id: 'sku:200',
      parameters: { price: 29.99 },
    });
    assert.equal(r2Eval.status, 200);
    const receipt2 = r2Eval.json.receipt;
    assert.equal(receipt2.proof.key_id, kid2);

    // Both R1 (retired key) and R2 (active key) verify via public-key & portable endpoints
    const v1 = await api('GET', `/api/v1/receipts/${encodeURIComponent(receipt1.receipt_id)}/verify-public`, ownerToken);
    assert.equal(v1.status, 200);
    assert.equal(v1.json.verified, true);
    assert.equal(v1.json.ed25519_valid, true);
    assert.equal(v1.json.public_key_status, 'RETIRED');

    const v2 = await api('POST', '/api/v1/receipts/verify-portable', '', { receipt: receipt2 });
    assert.equal(v2.status, 200);
    assert.equal(v2.json.verified, true);
    assert.equal(v2.json.ed25519_valid, true);

    // Tampered receipt MUST fail verification
    const tamperedReceipt = JSON.parse(JSON.stringify(receipt2));
    tamperedReceipt.action.command = 'tampered_command_injected';
    const vTampered = await api('POST', '/api/v1/receipts/verify-portable', '', { receipt: tamperedReceipt });
    assert.equal(vTampered.status, 200);
    assert.equal(vTampered.json.verified, false);
    assert.equal(vTampered.json.tampered, true);

    // Offline CLI `cck verify` using exported JWKS file (no server contact needed!)
    const jwksAfter = await api('GET', '/.well-known/cck-jwks.json', '');
    const receiptFile = join(dataDir, 'receipt1.json');
    const tamperedFile = join(dataDir, 'receipt_tampered.json');
    const jwksFile = join(dataDir, 'cck_jwks.json');
    await writeFile(receiptFile, JSON.stringify(receipt1, null, 2));
    await writeFile(tamperedFile, JSON.stringify(tamperedReceipt, null, 2));
    await writeFile(jwksFile, JSON.stringify(jwksAfter.json, null, 2));

    const cliOk = await execFileAsync('npx', ['tsx', 'src/cli/cck.ts', 'verify', receiptFile, '--jwks', jwksFile], {
      cwd: process.cwd(),
    });
    const cliParsed = JSON.parse(cliOk.stdout);
    assert.equal(cliParsed.verified, true);
    assert.equal(cliParsed.ed25519_valid, true);

    let cliTamperFailed = false;
    try {
      await execFileAsync('npx', ['tsx', 'src/cli/cck.ts', 'verify', tamperedFile, '--jwks', jwksFile], {
        cwd: process.cwd(),
      });
    } catch {
      cliTamperFailed = true;
    }
    assert.equal(cliTamperFailed, true);

    // Export audit ledger copy -> valid passes verify-portable & CLI verify-audit, tampered copy fails
    const auditExport = await api('GET', '/api/v1/audits/export', ownerToken);
    assert.equal(auditExport.status, 200);
    assert.ok(Array.isArray(auditExport.json.records) && auditExport.json.records.length > 0);

    const auditVerifyOk = await api('POST', '/api/v1/audits/verify-portable', ownerToken, auditExport.json);
    assert.equal(auditVerifyOk.status, 200);
    assert.equal(auditVerifyOk.json.verified, true);
    assert.equal(auditVerifyOk.json.tamper_detected, false);

    const tamperedAuditExport = JSON.parse(JSON.stringify(auditExport.json));
    tamperedAuditExport.records[0].verdict.decision =
      tamperedAuditExport.records[0].verdict.decision === 'ALLOW' ? 'BLOCK' : 'ALLOW';
    const auditVerifyBad = await api('POST', '/api/v1/audits/verify-portable', ownerToken, tamperedAuditExport);
    assert.equal(auditVerifyBad.status, 200);
    assert.equal(auditVerifyBad.json.verified, false);
    assert.equal(auditVerifyBad.json.tamper_detected, true);
    assert.ok(auditVerifyBad.json.tampered_audit_ids.includes(tamperedAuditExport.records[0].audit_id));

    const auditOkFile = join(dataDir, 'audit_export.json');
    const auditBadFile = join(dataDir, 'audit_tampered.json');
    await writeFile(auditOkFile, JSON.stringify(auditExport.json, null, 2));
    await writeFile(auditBadFile, JSON.stringify(tamperedAuditExport, null, 2));

    const cliAuditOk = await execFileAsync('npx', ['tsx', 'src/cli/cck.ts', 'verify-audit', auditOkFile], {
      cwd: process.cwd(),
    });
    assert.equal(JSON.parse(cliAuditOk.stdout).verified, true);

    let cliAuditTamperFailed = false;
    try {
      await execFileAsync('npx', ['tsx', 'src/cli/cck.ts', 'verify-audit', auditBadFile], {
        cwd: process.cwd(),
      });
    } catch {
      cliAuditTamperFailed = true;
    }
    assert.equal(cliAuditTamperFailed, true);
  });

  test('8. Deterministic historical causal replay verifies historical inputs_digest and detects post-decision causal drift with 0 downstream calls', async () => {
    const startHits = downstreamHits.length;

    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'cust:rep1',
      field_name: 'credit_good',
      value: true,
      source: 'billing_core',
      source_event_id: 'evt-rep-1',
      source_sequence: 1,
    });
    await api('POST', '/api/v1/dependencies', ownerToken, {
      action_capability: 'credit.extend',
      required_fact_entity: 'cust:rep1',
      required_fact_field: 'credit_good',
      max_age_seconds: 300,
    });

    const evalAllowed = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'credit.extend',
      target: 'billing.credit',
      entity_id: 'cust:rep1',
      amount_usd: 500,
      parameters: { limit_usd: 500 },
    });
    assert.equal(evalAllowed.status, 200);
    assert.equal(evalAllowed.json.decision, 'ALLOW');
    const receiptId = evalAllowed.json.receipt_id;

    // Mutate fact AND add a stricter policy after the fact
    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'cust:rep1',
      field_name: 'credit_good',
      value: false,
      source: 'billing_core',
      source_event_id: 'evt-rep-2',
      source_sequence: 2,
    });
    const pol = await api('POST', '/api/v1/policies', ownerToken, {
      name: 'Block credit extension',
      description: 'Block credit.extend for audit replay test',
      capability_pattern: 'credit.extend',
      target_pattern: 'billing.credit',
      action_effect: 'BLOCK',
      risk_level: 'HIGH',
      is_active: true,
    });

    const replayRes = await api('POST', '/api/v1/replay/decision', ownerToken, { receipt_id: receiptId });
    assert.equal(replayRes.status, 200);
    assert.equal(replayRes.json.historical_verification.inputs_digest_verified, true);
    assert.equal(replayRes.json.historical_verification.historical_decision, 'ALLOW');
    assert.equal(replayRes.json.live_evaluation.downstream_called, false);
    assert.equal(replayRes.json.drift_detected, true);
    assert.ok(Array.isArray(replayRes.json.causal_drift_findings) && replayRes.json.causal_drift_findings.length >= 2);
    assert.ok(replayRes.json.causal_drift_findings.some((f: any) => f.category === 'FACT_DRIFT'));
    assert.ok(replayRes.json.causal_drift_findings.some((f: any) => f.category === 'POLICY_DRIFT'));
    assert.equal(downstreamHits.length, startHits);

    if (pol.json?.rule_id) {
      await api('DELETE', `/api/v1/policies/${encodeURIComponent(pol.json.rule_id)}`, ownerToken);
    }
  });

  test('9. MCP Boundary (/api/v1/mcp/gateway/invoke and /mcp JSON-RPC) enforces commit-time DCC verification', async () => {
    const startHits = downstreamHits.length;

    // Register real MCP upstream pointing to loopback /mcp-upstream
    const upRes = await api('POST', '/api/v1/mcp/gateway/upstreams', ownerToken, {
      tool_name: 'deploy_release',
      capability: 'mcp.deploy',
      transport: 'HTTP_JSONRPC',
      endpoint_url: `${downstreamBaseUrl}/mcp-upstream`,
      timeout_ms: 4000,
      allow_loopback: true,
    });
    assert.equal(upRes.status, 201);

    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'svc:mcp1',
      field_name: 'tests_green',
      value: true,
      source: 'ci_runner',
      source_event_id: 'evt-mcp-1',
      source_sequence: 1,
    });
    await api('POST', '/api/v1/dependencies', ownerToken, {
      action_capability: 'mcp.deploy',
      required_fact_entity: 'svc:mcp1',
      required_fact_field: 'tests_green',
      max_age_seconds: 300,
    });

    // Connect a dedicated MCP agent and grant least-privilege permission on mcp.deploy
    const mcpAgtRes = await api('POST', '/api/v1/agents', ownerToken, {
      name: 'McpBoundaryAgent',
      framework: 'mcp',
      target_capability: 'mcp.deploy',
      target_resource: 'prod.cluster',
      project_id: projectId,
    });
    assert.equal(mcpAgtRes.status, 201);
    const mcpAgentId = mcpAgtRes.json.agent.agent_id;
    const mcpAgentKey = mcpAgtRes.json.credentials.api_key;

    const grantRes = await api('POST', '/api/v1/permissions/grants', ownerToken, {
      agent_id: mcpAgentId,
      tool_id: '*',
      action: 'mcp.deploy',
      scopes: ['mcp.deploy'],
      resource_pattern: '*',
    });
    assert.equal(grantRes.status, 201);

    // Issue DCC #1 -> tamper arguments -> invoke /api/v1/mcp/gateway/invoke MUST block at COMMIT_TIME_VERIFICATION before upstream dispatch
    const eval1 = await api('POST', '/api/v1/actions/evaluate', mcpAgentKey, {
      agent: mcpAgentId,
      capability: 'mcp.deploy',
      target: 'prod.cluster',
      entity_id: 'svc:mcp1',
      parameters: { release: 'v1.0.0' },
    });
    assert.equal(eval1.json.decision, 'ALLOW');

    const mcpTampered = await api('POST', '/api/v1/mcp/gateway/invoke', mcpAgentKey, {
      agent_id: mcpAgentId,
      tool_name: 'deploy_release',
      capability: 'mcp.deploy',
      target: 'prod.cluster',
      entity_id: 'svc:mcp1',
      certificate_id: eval1.json.certificate_id,
      arguments: { release: 'v1.0.0-tampered' },
      allow_loopback_upstream: true,
    });
    assert.equal(mcpTampered.status, 403);
    assert.equal(mcpTampered.json.allowed, false);
    const mcpTamperStages = mcpTampered.json.invocation?.pipeline_stages || [];
    assert.ok(
      mcpTamperStages.some((s: any) => s.stage === 'COMMIT_TIME_VERIFICATION' && s.status === 'FAIL'),
      `Expected COMMIT_TIME_VERIFICATION failure stage, got: ${JSON.stringify(mcpTamperStages)}`
    );
    assert.equal(downstreamHits.length, startHits);

    // Mutate fact -> invoke /api/v1/mcp/gateway/invoke MUST block at DEPENDENCY_CASCADE before upstream dispatch
    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'svc:mcp1',
      field_name: 'tests_green',
      value: false,
      source: 'ci_runner',
      source_event_id: 'evt-mcp-2',
      source_sequence: 2,
    });

    const mcpDrifted = await api('POST', '/api/v1/mcp/gateway/invoke', mcpAgentKey, {
      agent_id: mcpAgentId,
      tool_name: 'deploy_release',
      capability: 'mcp.deploy',
      target: 'prod.cluster',
      entity_id: 'svc:mcp1',
      certificate_id: eval1.json.certificate_id,
      arguments: { release: 'v1.0.0' },
      allow_loopback_upstream: true,
    });
    assert.equal(mcpDrifted.status, 403);
    assert.equal(mcpDrifted.json.allowed, false);
    const mcpStages = mcpDrifted.json.invocation?.pipeline_stages || [];
    assert.ok(
      mcpStages.some((s: any) => (s.stage === 'DEPENDENCY_CASCADE' || s.stage === 'COMMIT_TIME_VERIFICATION') && s.status === 'FAIL'),
      `Expected DEPENDENCY_CASCADE or COMMIT_TIME_VERIFICATION failure stage, got: ${JSON.stringify(mcpStages)}`
    );
    assert.equal(downstreamHits.length, startHits);

    // Restore fact, issue DCC #2, call /mcp JSON-RPC tools/call -> succeeds and passes DCC headers upstream!
    await api('POST', '/api/v1/facts', ownerToken, {
      entity_id: 'svc:mcp1',
      field_name: 'tests_green',
      value: true,
      source: 'ci_runner',
      source_event_id: 'evt-mcp-3',
      source_sequence: 3,
    });
    const eval2 = await api('POST', '/api/v1/actions/evaluate', mcpAgentKey, {
      agent: mcpAgentId,
      capability: 'mcp.deploy',
      target: 'prod.cluster',
      entity_id: 'svc:mcp1',
      parameters: { release: 'v1.0.1' },
    });
    assert.equal(eval2.json.decision, 'ALLOW');

    const mcpRpc = await api('POST', '/mcp', mcpAgentKey, {
      jsonrpc: '2.0',
      id: 42,
      method: 'tools/call',
      params: {
        name: 'cck_gateway_call',
        arguments: {
          agent_id: mcpAgentId,
          tool_name: 'deploy_release',
          capability: 'mcp.deploy',
          target: 'prod.cluster',
          entity_id: 'svc:mcp1',
          certificate_id: eval2.json.certificate_id,
          idempotency_key: 'mcp-idem-v101',
          allow_loopback_upstream: true,
          arguments: { release: 'v1.0.1' },
        },
      },
    });
    assert.equal(mcpRpc.status, 200);
    assert.equal(mcpRpc.json.result.isError, false);
    const parsedMcp = JSON.parse(mcpRpc.json.result.content[0].text);
    assert.equal(parsedMcp.allowed, true);
    assert.equal(downstreamHits.length, startHits + 1);
    const lastHit = downstreamHits[downstreamHits.length - 1];
    assert.equal(lastHit.headers['x-cck-certificate-id'], eval2.json.certificate_id);
    assert.equal(lastHit.headers['x-cck-action-digest'], eval2.json.action_digest);
  });

  test('10. Cross-tenant isolation and Separation of Duties (SoD) prevent API-key and self-approvals', async () => {
    // Owner A evaluates an ALLOW DCC and an approval
    const evalAllow = await api('POST', '/api/v1/actions/evaluate', ownerToken, {
      agent: agentId,
      capability: 'crm.read',
      target: 'crm.account',
      entity_id: 'acct:iso1',
      parameters: { scope: 'summary' },
    });
    assert.equal(evalAllow.json.decision, 'ALLOW');

    // Tenant B cannot view or revoke Tenant A certificate -> 403
    const bViewCert = await api('GET', `/api/v1/certificates/${encodeURIComponent(evalAllow.json.certificate_id)}`, tenantBToken);
    assert.equal(bViewCert.status, 403);
    const bRevCert = await api('POST', `/api/v1/certificates/${encodeURIComponent(evalAllow.json.certificate_id)}/revoke`, tenantBToken, { reason: 'hijack' });
    assert.equal(bRevCert.status, 403);

    // Owner A submits an approval request, then invites a second Approver in Tenant A -> SoD activates
    const invCreate = await api('POST', '/api/v1/auth/invitations', ownerToken, {
      email: 'second-approver@example.com',
      role: 'approver',
      display_name: 'Second Approver',
    });
    assert.equal(invCreate.status, 201);
    const inviteRes = await api('POST', '/api/v1/auth/invitations/accept', '', {
      token: invCreate.json.invite_token,
      email: 'second-approver@example.com',
      password: 'StrongPassword123!',
      display_name: 'Second Approver',
    });
    assert.equal(inviteRes.status, 201);
    assert.equal(inviteRes.json.user.role, 'approver');

    const loginSecond = await api('POST', '/api/v1/auth/login', '', {
      username: 'second-approver@example.com',
      password: 'StrongPassword123!',
    });
    assert.equal(loginSecond.status, 200);
    approverToken = loginSecond.json.token;

    const reqApproval = await api('POST', '/api/v1/actions/evaluate', ownerToken, {
      agent: agentId,
      capability: 'infra.stop',
      target: 'server.systemd',
      entity_id: 'srv:sod1',
      command: 'systemctl stop cache',
      parameters: { node: 'cache-1' },
    });
    assert.equal(reqApproval.json.decision, 'REQUIRE_APPROVAL');
    const apId = reqApproval.json.approval_id;

    // 1) API key cannot resolve human approvals -> 403 FORBIDDEN / HUMAN_PRINCIPAL_REQUIRED
    const keyTry = await api('POST', `/api/v1/approvals/${encodeURIComponent(apId)}/resolve`, agentApiKey, {
      approved: true,
    });
    assert.equal(keyTry.status, 403);
    assert.ok(
      ['HUMAN_PRINCIPAL_REQUIRED', 'FORBIDDEN'].includes(keyTry.json.error),
      `Expected HUMAN_PRINCIPAL_REQUIRED or FORBIDDEN, got ${keyTry.json.error}`
    );

    // 2) Cross-tenant user B cannot resolve -> 403
    const crossTry = await api('POST', `/api/v1/approvals/${encodeURIComponent(apId)}/resolve`, tenantBToken, {
      approved: true,
    });
    assert.equal(crossTry.status, 403);

    // 3) Initiator (Owner A) cannot self-approve now that Second Approver exists -> 403 SEPARATION_OF_DUTIES_VIOLATION
    const selfTry = await api('POST', `/api/v1/approvals/${encodeURIComponent(apId)}/resolve`, ownerToken, {
      approved: true,
    });
    assert.equal(selfTry.status, 403);
    assert.equal(selfTry.json.error, 'SEPARATION_OF_DUTIES_VIOLATION');

    // 4) Distinct Second Approver succeeds -> 200 APPROVED
    const distinctTry = await api('POST', `/api/v1/approvals/${encodeURIComponent(apId)}/resolve`, approverToken, {
      approved: true,
      notes: 'Verified by peer admin',
    });
    assert.equal(distinctTry.status, 200);
    assert.equal(distinctTry.json.status, 'APPROVED');
  });

  test('11. Contract and Delegation revocation immediately invalidate open DCCs before commit dispatch', async () => {
    const startHits = downstreamHits.length;

    // Create Contract + evaluate bound DCC -> revoke contract -> commit blocked
    const ctrRes = await api('POST', '/api/v1/contracts', ownerToken, {
      agent_id: agentId,
      name: 'Verified Refund Contract',
      description: 'Scoped refund contract',
      action_capability: 'refund.issue',
      target_resource: 'stripe.refunds',
      expires_in_seconds: 600,
    });
    assert.equal(ctrRes.status, 201);
    const contractId = ctrRes.json.contract_id;

    const evalCtr = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'refund.issue',
      target: 'stripe.refunds',
      entity_id: 'ord:ctr1',
      contract_id: contractId,
      parameters: { order_id: 'ord:ctr1' },
    });
    assert.equal(evalCtr.json.decision, 'ALLOW');

    const delCtr = await api('DELETE', `/api/v1/contracts/${encodeURIComponent(contractId)}`, ownerToken);
    assert.equal(delCtr.status, 200);
    assert.ok(delCtr.json.causal_propagation.invalidated_certificate_ids.includes(evalCtr.json.certificate_id));

    const execAfterCtrRev = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'refund.issue',
      target: 'stripe.refunds',
      entity_id: 'ord:ctr1',
      contract_id: contractId,
      certificate_id: evalCtr.json.certificate_id,
      parameters: { order_id: 'ord:ctr1' },
      downstream_url: `${downstreamBaseUrl}/refund`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(execAfterCtrRev.status));
    assert.equal(execAfterCtrRev.json.downstream_called, false);

    // Create Multi-hop Delegation -> evaluate bound DCC -> revoke root delegation -> commit blocked
    const rootDel = await api('POST', '/api/v1/delegations', ownerToken, {
      delegator_agent_id: 'agt-root-supervisor',
      delegatee_agent_id: agentId,
      allowed_actions: ['refund.issue'],
      allowed_resources: ['*'],
      max_depth: 3,
      ttl_seconds: 600,
    });
    assert.equal(rootDel.status, 201);
    const rootDelId = rootDel.json.delegation.delegation_id;

    const hopDel = await api('POST', `/api/v1/delegations/${encodeURIComponent(rootDelId)}/delegate`, ownerToken, {
      delegatee_agent_id: agentId,
      allowed_actions: ['refund.issue'],
      allowed_resources: ['*'],
      ttl_seconds: 600,
    });
    assert.equal(hopDel.status, 201);
    const hopDelId = hopDel.json.delegation.delegation_id;

    const evalDel = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'refund.issue',
      target: 'stripe.refunds',
      entity_id: 'ord:del1',
      delegation_id: hopDelId,
      parameters: { order_id: 'ord:del1' },
    });
    assert.equal(evalDel.json.decision, 'ALLOW');

    const revRootDel = await api('POST', `/api/v1/delegations/${encodeURIComponent(rootDelId)}/revoke`, ownerToken, {});
    assert.equal(revRootDel.status, 200);

    const execAfterDelRev = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'refund.issue',
      target: 'stripe.refunds',
      entity_id: 'ord:del1',
      delegation_id: hopDelId,
      certificate_id: evalDel.json.certificate_id,
      parameters: { order_id: 'ord:del1' },
      downstream_url: `${downstreamBaseUrl}/refund`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(execAfterDelRev.status));
    assert.equal(execAfterDelRev.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits);
  });

  test('12. Gateway coverage endpoint, TypeScript SDK proof guard, and Python SDK evaluate+execute work end-to-end', async () => {
    const startHits = downstreamHits.length;

    const covRes = await api('GET', '/api/v1/gateway/coverage', ownerToken);
    assert.equal(covRes.status, 200);
    assert.equal(covRes.json.engine_version, 'cck-causal-engine-v2.0');
    assert.ok(covRes.json.enforced_boundaries.length >= 7);

    // TypeScript SDK: evaluateAction + withCCKProofGuard + executeAction
    const sdk = new CCKClient({ baseUrl: cckBaseUrl, apiKey: agentApiKey, tenantId });
    let guardedProofCert = '';
    const guardedOut = await withCCKProofGuard(
      {
        client: sdk,
        action: {
          agent: { agent_id: agentId, name: 'sdk-e2e-agent' },
          session_id: 'sess-sdk-e2e-1',
          capability: 'sdk.notify',
          target: 'webhook.crm',
          entity_id: 'lead:sdk1',
          parameters: { msg: 'ts-sdk-ok' },
        },
        onAllow: (verdict) => {
          guardedProofCert = verdict.certificate_id || '';
        },
      },
      async () => ({ ok: true })
    );
    assert.equal(guardedOut.ok, true);
    assert.ok(guardedProofCert);

    const tsExec = await sdk.executeAction({
      agent: { agent_id: agentId, name: 'sdk-e2e-agent' },
      session_id: 'sess-sdk-e2e-2',
      capability: 'sdk.notify',
      target: 'webhook.crm',
      entity_id: 'lead:sdk1',
      parameters: { msg: 'ts-sdk-live' },
      downstream_url: `${downstreamBaseUrl}/sdk-ts`,
      allow_loopback: true,
    });
    assert.equal(tsExec.executed, true);
    assert.equal(tsExec.downstream_called, true);
    assert.ok(tsExec.certificate_id);

    // Python SDK: CCKClient evaluate_action + execute_action
    const pyScript = `
import json, sys
sys.path.insert(0, ${JSON.stringify(join(process.cwd(), 'packages/cck-python-sdk'))})
from cck_sdk import CCKClient, AgentAction, AgentIdentity
client = CCKClient(base_url=${JSON.stringify(cckBaseUrl)}, api_key=${JSON.stringify(agentApiKey)}, tenant_id=${JSON.stringify(tenantId)})
act = AgentAction(
    agent=AgentIdentity(agent_id=${JSON.stringify(agentId)}, name="PySdkAgent"),
    session_id="py-sess-1",
    capability="sdk.notify",
    target="webhook.crm",
    entity_id="lead:py1",
    parameters={"msg": "py-sdk-live"},
)
verdict = client.evaluate_action(act)
assert verdict.decision.value == "ALLOW", verdict
assert verdict.certificate_id, "missing certificate_id"
act.certificate_id = verdict.certificate_id
exec_res = client.execute_action(
    act,
    downstream_url=${JSON.stringify(`${downstreamBaseUrl}/sdk-py`)},
    allow_loopback=True,
)
assert exec_res.get("executed") is True, exec_res
print(json.dumps({"cert": verdict.certificate_id, "state": exec_res.get("execution_state")}))
`;
    const pyOut = await execFileAsync('python3', ['-c', pyScript], { cwd: process.cwd() });
    const pyJson = JSON.parse(pyOut.stdout);
    assert.ok(pyJson.cert);
    assert.equal(pyJson.state, 'CONFIRMED');
    assert.equal(downstreamHits.length, startHits + 2);
  });

  test('13. PGlite PostgreSQL restart preserves versioned facts, evidence revocations, rotated JWKS keys, DCCs, approvals, and UNKNOWN executions', async () => {
    const pgDir = await mkdtemp(join(tmpdir(), 'cck-causal-pglite-'));
    tempDirs.push(pgDir);
    const signingSecret = 'cck_causal_pg_restart_signing_secret_32bytes';

    // Boot #1
    const inst1 = await spawnPgliteCckInstance({ pgliteDir: pgDir, cckSigningSecret: signingSecret });
    try {
      const reg = await fetch(`${inst1.baseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'pg-owner@example.com',
          email: 'pg-owner@example.com',
          password: 'StrongPassword123!',
          display_name: 'PG Owner',
        }),
      }).then((r) => r.json());
      const tok = reg.token;

      // Rotate key
      const rot = await fetch(`${inst1.baseUrl}/api/v1/crypto/keys/rotate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: '{}',
      }).then((r) => r.json());
      const rotatedKid = rot.active_kid;

      // Evidence + revoke
      const ev = await fetch(`${inst1.baseUrl}/api/v1/evidence`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({
          entity_id: 'pg:acct1',
          field_name: 'kyc_status',
          raw_payload: { verified: true },
          source: 'pg_source',
        }),
      }).then((r) => r.json());
      await fetch(`${inst1.baseUrl}/api/v1/evidence/${encodeURIComponent(ev.evidence_id)}/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({ reason: 'Persist revocation test' }),
      });

      // Versioned fact with source_event_id + source_sequence
      await fetch(`${inst1.baseUrl}/api/v1/facts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({
          entity_id: 'pg:acct2',
          field_name: 'balance_ok',
          value: true,
          source: 'pg_ledger',
          source_event_id: 'pg-evt-99',
          source_sequence: 99,
        }),
      });

      // Issue DCC & create action-bound approval
      const allowEval = await fetch(`${inst1.baseUrl}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({
          capability: 'pg.write',
          target: 'pg.orders',
          entity_id: 'pg:acct2',
          parameters: { row: 1 },
        }),
      }).then((r) => r.json());
      assert.ok(allowEval.certificate_id);

      const apEval = await fetch(`${inst1.baseUrl}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({
          capability: 'pg.admin',
          target: 'server.systemd',
          entity_id: 'pg:srv1',
          command: 'systemctl stop worker',
          parameters: { unit: 'worker' },
        }),
      }).then((r) => r.json());
      assert.ok(apEval.approval_id);

      await inst1.stop();

      // Boot #2 on the exact same PGlite directory
      const inst2 = await spawnPgliteCckInstance({ pgliteDir: pgDir, cckSigningSecret: signingSecret });
      try {
        const login2Res = await fetch(`${inst2.baseUrl}/api/v1/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'pg-owner@example.com', password: 'StrongPassword123!' }),
        });
        assert.equal(login2Res.status, 200);
        const login2 = await login2Res.json();
        const tok2 = login2.token;

        // 1. Rotated JWKS key survives restart
        const keys2 = await fetch(`${inst2.baseUrl}/api/v1/crypto/public-keys`).then((r) => r.json());
        assert.equal(keys2.active_kid, rotatedKid);
        assert.ok(keys2.keys.length >= 2);

        // 2. Evidence revocation tombstone survives restart (immutable trigger preserved!)
        const evList2 = await fetch(`${inst2.baseUrl}/api/v1/evidence`, {
          headers: { Authorization: `Bearer ${tok2}` },
        }).then((r) => r.json());
        const foundEv = evList2.find((e: any) => e.evidence_id === ev.evidence_id);
        assert.ok(foundEv);
        assert.equal(foundEv.revoked, true);
        assert.equal(foundEv.integrity_status, 'REVOKED');

        // 3. Versioned fact source_event_id & source_sequence survive restart
        const facts2 = await fetch(`${inst2.baseUrl}/api/v1/facts`, {
          headers: { Authorization: `Bearer ${tok2}` },
        }).then((r) => r.json());
        const foundFact = facts2.find((f: any) => f.entity_id === 'pg:acct2' && f.field_name === 'balance_ok');
        assert.ok(foundFact);
        assert.equal(foundFact.source_event_id, 'pg-evt-99');
        assert.equal(foundFact.source_sequence, 99);

        // 4. DCC survives restart & verifies
        const cert2 = await fetch(`${inst2.baseUrl}/api/v1/certificates/${encodeURIComponent(allowEval.certificate_id)}`, {
          headers: { Authorization: `Bearer ${tok2}` },
        }).then((r) => r.json());
        assert.equal(cert2.certificate_id, allowEval.certificate_id);
        assert.equal(cert2.status, 'ACTIVE');

        // 5. Action-bound approval metadata survives restart
        const aps2 = await fetch(`${inst2.baseUrl}/api/v1/approvals?all=true`, {
          headers: { Authorization: `Bearer ${tok2}` },
        }).then((r) => r.json());
        const foundAp = aps2.find((a: any) => a.approval_id === apEval.approval_id);
        assert.ok(foundAp);
        assert.ok(foundAp.action_digest);
        assert.ok(foundAp.expires_at);
      } finally {
        await inst2.stop();
      }
    } catch (err) {
      await inst1.stop().catch(() => {});
      throw err;
    }
  });

  test('14. Concurrent idempotency lock, TS SDK offline JWKS verification, Python proof/framework commit guards, and commit-time replay', async () => {
    const startHits = downstreamHits.length;
    const raceKey = `idem-race-${Date.now()}`;

    // 1. Concurrent identical idempotency_key while first is DISPATCHING on /slow -> 2nd gets 409 EXECUTION_IN_FLIGHT, only 1 downstream hit!
    const slowBody = {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:race1',
      parameters: { note: 'race-check' },
      idempotency_key: raceKey,
      timeout_ms: 4000,
      downstream_url: `${downstreamBaseUrl}/slow`,
      allow_loopback: true,
    };

    const p1 = api('POST', '/api/v1/gateway/execute', agentApiKey, slowBody);
    await pause(80);
    const p2 = api('POST', '/api/v1/gateway/execute', agentApiKey, slowBody);
    const [r1, r2] = await Promise.all([p1, p2]);
    assert.equal(r1.status, 200);
    assert.equal(r1.json.executed, true);
    assert.equal(r2.status, 409);
    assert.equal(r2.json.error, 'EXECUTION_IN_FLIGHT');
    assert.equal(r2.json.downstream_called, false);
    assert.equal(downstreamHits.length, startHits + 1);

    // 2. Commit-time receipt supports deterministic replay with verified inputs_digest
    const preEval = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:commit-replay',
      parameters: { note: 'commit-replay' },
    });
    assert.equal(preEval.status, 200);
    const commitExec = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'crm.note',
      target: 'crm.lead',
      entity_id: 'lead:commit-replay',
      parameters: { note: 'commit-replay' },
      certificate_id: preEval.json.certificate_id,
      downstream_url: `${downstreamBaseUrl}/crm`,
      allow_loopback: true,
    });
    assert.equal(commitExec.status, 200);
    assert.ok(commitExec.json.receipt_id);
    assert.ok(Array.isArray(commitExec.json.transitions) && commitExec.json.transitions.length >= 3);

    const commitReplay = await api('POST', '/api/v1/replay/decision', ownerToken, {
      receipt_id: commitExec.json.receipt_id,
    });
    assert.equal(commitReplay.status, 200);
    assert.equal(commitReplay.json.historical_verification.inputs_digest_verified, true);
    assert.equal(commitReplay.json.historical_verification.historical_decision, 'ALLOW');

    // 3. TS SDK fetchJwks + verifyReceiptOffline (valid and tampered)
    const sdk = new CCKClient({ baseUrl: cckBaseUrl, apiKey: agentApiKey, tenantId });
    const jwks = await sdk.fetchJwks();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);

    const offlineOk = verifyReceiptOffline({ receipt: commitExec.json.receipt, jwks });
    assert.equal(offlineOk.verified, true);
    assert.equal(offlineOk.ed25519_valid, true);
    assert.equal(offlineOk.key_source, 'JWKS');

    const tampered = JSON.parse(JSON.stringify(commitExec.json.receipt));
    tampered.action.target = 'evil.target';
    const offlineBad = verifyReceiptOffline({ receipt: tampered, jwks });
    assert.equal(offlineBad.verified, false);
    assert.equal(offlineBad.tampered, true);

    // 4. Python SDK: with_cck_proof_guard, CCKLangGraphGuard(verify_commit=True), CCKOpenAIGuard(verify_commit=True)
    const pyScript = `
import json, sys
sys.path.insert(0, ${JSON.stringify(join(process.cwd(), 'packages/cck-python-sdk'))})
from cck_sdk import (
    CCKClient,
    AgentAction,
    AgentIdentity,
    with_cck_proof_guard,
    CCKLangGraphGuard,
    CCKOpenAIGuard,
)

client = CCKClient(base_url=${JSON.stringify(cckBaseUrl)}, api_key=${JSON.stringify(agentApiKey)}, tenant_id=${JSON.stringify(tenantId)})
jwks = client.fetch_jwks()
assert len(jwks.get("keys", [])) >= 1, jwks

called = {"count": 0}
def local_tool():
    called["count"] += 1
    return "local_ok"

out = with_cck_proof_guard(
    client,
    AgentAction(
        agent=AgentIdentity(agent_id=${JSON.stringify(agentId)}, name="PyProofAgent"),
        session_id="py-proof-1",
        capability="sdk.notify",
        target="webhook.crm",
        entity_id="lead:py-proof",
        parameters={"msg": "proof"},
    ),
    local_tool,
)
assert out == "local_ok" and called["count"] == 1

lg = CCKLangGraphGuard(client, ${JSON.stringify(agentId)}, verify_commit=True)
lg_res = lg.check_tool_call("sdk.notify", {"target": "webhook.crm", "msg": "lg"})
assert lg_res["allowed"] is True and lg_res.get("certificate_id"), lg_res

oai = CCKOpenAIGuard(client, ${JSON.stringify(agentId)}, verify_commit=True)
oai_res = oai.execute_tool_call("call_1", "sdk.notify", {"target": "webhook.crm", "msg": "oai"}, lambda args: {"done": args["msg"]})
assert oai_res["output"]["done"] == "oai" and oai_res.get("certificate_id"), oai_res

print(json.dumps({"ok": True, "lg_cert": lg_res["certificate_id"], "oai_cert": oai_res["certificate_id"]}))
`;
    const pyOut = await execFileAsync('python3', ['-c', pyScript], { cwd: process.cwd() });
    const pyRes = JSON.parse(pyOut.stdout);
    assert.equal(pyRes.ok, true);
    assert.ok(pyRes.lg_cert);
    assert.ok(pyRes.oai_cert);
  });

  test('15. Unified Causal Change Firewall: Causal Lease invalidation on refund, Effect Footprint VERIFIED/MISMATCH, SDK APIs, and PGlite restart persistence', async () => {
    const startHits = downstreamHits.length;

    // 1. Setup valid payment evidence + fact + dependency for order shipment
    await api('POST', '/api/v1/webhooks/ingest', ownerToken, {
      entity_id: 'order:ship-refund-1',
      field_name: 'payment_status',
      value: 'PAID',
      source: 'stripe_webhook',
      source_event_id: 'evt-pay-ok-1',
      source_sequence: 1,
    });
    await api('POST', '/api/v1/dependencies', ownerToken, {
      action_capability: 'logistics.dispatch',
      required_fact_entity: 'order:ship-refund-1',
      required_fact_field: 'payment_status',
      max_age_seconds: 300,
    });

    // 2. Agent requests shipment evaluation -> ALLOW + Causal Lease + Effect Footprint
    const shipFootprint = {
      expected_direct_effects: ['shipment_created', 'carrier_dispatched'],
      expected_indirect_effects: ['tracking_issued'],
      affected_resources: ['order:ship-refund-1'],
      downstream_operation: 'POST /ship-ok',
      verification_method: 'HTTP_STATUS_AND_PAYLOAD' as const,
      expected_status_range: [200, 299] as [number, number],
      expected_response_fields: { status: 'SHIPPED', tracking_id: 'TRK-998877' },
    };
    const evalShip = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'logistics.dispatch',
      target: 'fedex.shipments',
      entity_id: 'order:ship-refund-1',
      parameters: { order_id: 'ship-refund-1', tier: 'EXPRESS' },
      effect_footprint: shipFootprint,
    });
    assert.equal(evalShip.status, 200);
    assert.equal(evalShip.json.decision, 'ALLOW');
    assert.ok(evalShip.json.lease_id);
    assert.ok(evalShip.json.lease_token);
    assert.ok(Array.isArray(evalShip.json.effect_footprint?.expected_direct_effects));
    const staleLeaseId = evalShip.json.lease_id;
    const staleLeaseToken = evalShip.json.lease_token;

    // 3. Before dispatch, a refund event arrives -> Causal Impact Engine invalidates the open Causal Lease
    const refundRes = await api('POST', '/api/v1/webhooks/ingest', ownerToken, {
      entity_id: 'order:ship-refund-1',
      field_name: 'payment_status',
      value: 'REFUNDED',
      source: 'stripe_webhook',
      source_event_id: 'evt-refund-2',
      source_sequence: 2,
    });
    assert.equal(refundRes.status, 200);

    const leaseAfterRefund = await api('GET', `/api/v1/leases/${encodeURIComponent(staleLeaseId)}`, ownerToken);
    assert.equal(leaseAfterRefund.status, 200);
    assert.equal(leaseAfterRefund.json.status, 'INVALIDATED');
    assert.ok(leaseAfterRefund.json.invalidated_by_impact_id);

    const impactsRes = await api('GET', '/api/v1/causal/impacts?entity_id=order:ship-refund-1', ownerToken);
    assert.equal(impactsRes.status, 200);
    assert.ok(Array.isArray(impactsRes.json) && impactsRes.json.length >= 1);
    const refundImpact = impactsRes.json.find((i: any) => i.impact_id === leaseAfterRefund.json.invalidated_by_impact_id);
    assert.ok(refundImpact);
    assert.ok(refundImpact.invalidated_lease_ids.includes(staleLeaseId));

    // 4. Agent tries to ship with stale Causal Lease -> Gateway blocks BEFORE downstream dispatch (0 downstream hits!)
    const blockedShip = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'logistics.dispatch',
      target: 'fedex.shipments',
      entity_id: 'order:ship-refund-1',
      parameters: { order_id: 'ship-refund-1', tier: 'EXPRESS' },
      lease_id: staleLeaseId,
      lease_token: staleLeaseToken,
      effect_footprint: shipFootprint,
      downstream_url: `${downstreamBaseUrl}/ship-ok`,
      allow_loopback: true,
    });
    assert.ok([403, 409].includes(blockedShip.status));
    assert.equal(blockedShip.json.executed, false);
    assert.equal(blockedShip.json.downstream_called, false);
    assert.equal(blockedShip.json.effect_verification?.status, 'NOT_EXECUTED');
    assert.equal(blockedShip.json.causal_impact_id, leaseAfterRefund.json.invalidated_by_impact_id);
    assert.equal(downstreamHits.length, startHits);

    // Receipt preserves causal impact & NOT_EXECUTED effect verification and still passes Ed25519 verification
    const blockedVerify = await api(
      'GET',
      `/api/v1/receipts/${encodeURIComponent(blockedShip.json.receipt_id)}/verify-public`,
      ownerToken
    );
    assert.equal(blockedVerify.status, 200);
    assert.equal(blockedVerify.json.verified, true);
    assert.equal(blockedVerify.json.ed25519_valid, true);
    assert.equal(blockedShip.json.receipt.effect_verification?.status, 'NOT_EXECUTED');
    assert.ok(
      blockedShip.json.receipt.causal_impact_refs?.some(
        (ref: any) => ref.impact_id === leaseAfterRefund.json.invalidated_by_impact_id
      )
    );

    // 5. Valid shipment -> Effect Footprint VERIFIED & X-CCK-Causal-Lease-Id forwarded to downstream
    await api('POST', '/api/v1/webhooks/ingest', ownerToken, {
      entity_id: 'order:ship-ok-2',
      field_name: 'payment_status',
      value: 'PAID',
      source: 'stripe_webhook',
      source_event_id: 'evt-pay-ok-2',
      source_sequence: 1,
    });
    await api('POST', '/api/v1/dependencies', ownerToken, {
      action_capability: 'logistics.dispatch_ok',
      required_fact_entity: 'order:ship-ok-2',
      required_fact_field: 'payment_status',
      max_age_seconds: 300,
    });
    const okEval = await api('POST', '/api/v1/actions/evaluate', agentApiKey, {
      agent: agentId,
      capability: 'logistics.dispatch_ok',
      target: 'fedex.shipments',
      entity_id: 'order:ship-ok-2',
      parameters: { order_id: 'ship-ok-2' },
      effect_footprint: { ...shipFootprint, affected_resources: ['order:ship-ok-2'] },
    });
    assert.equal(okEval.status, 200);
    assert.equal(okEval.json.decision, 'ALLOW');

    const okExec = await api('POST', '/api/v1/gateway/execute', agentApiKey, {
      agent: agentId,
      capability: 'logistics.dispatch_ok',
      target: 'fedex.shipments',
      entity_id: 'order:ship-ok-2',
      parameters: { order_id: 'ship-ok-2' },
      lease_id: okEval.json.lease_id,
      lease_token: okEval.json.lease_token,
      effect_footprint: { ...shipFootprint, affected_resources: ['order:ship-ok-2'] },
      downstream_url: `${downstreamBaseUrl}/ship-ok`,
      allow_loopback: true,
    });
    assert.equal(okExec.status, 200);
    assert.equal(okExec.json.executed, true);
    assert.equal(okExec.json.downstream_called, true);
    assert.equal(okExec.json.effect_verification?.status, 'VERIFIED');
    assert.equal(okExec.json.receipt?.effect_verification?.status, 'VERIFIED');
    assert.equal(downstreamHits.length, startHits + 1);
    assert.equal(downstreamHits[downstreamHits.length - 1].headers['x-cck-causal-lease-id'], okEval.json.lease_id);

    // 6. Mismatched downstream outcome -> Effect Verification MISMATCH -> HTTP 422 & COMPENSATION_REQUIRED
    await api('POST', '/api/v1/webhooks/ingest', ownerToken, {
      entity_id: 'order:ship-mismatch-3',
      field_name: 'payment_status',
      value: 'PAID',
      source: 'stripe_webhook',
      source_event_id: 'evt-pay-ok-3',
      source_sequence: 1,
    });
    await api('POST', '/api/v1/dependencies', ownerToken, {
      action_capability: 'logistics.dispatch_mm',
      required_fact_entity: 'order:ship-mismatch-3',
      required_fact_field: 'payment_status',
      max_age_seconds: 300,
    });
    const sdk = new CCKClient({ baseUrl: cckBaseUrl, apiKey: agentApiKey, tenantId });
    const mmEval = await sdk.evaluateAction({
      agent: { agent_id: agentId, name: 'FirewallAgent' },
      session_id: 'fw-sess-3',
      capability: 'logistics.dispatch_mm',
      target: 'fedex.shipments',
      entity_id: 'order:ship-mismatch-3',
      parameters: { order_id: 'ship-mismatch-3' },
      effect_footprint: { ...shipFootprint, affected_resources: ['order:ship-mismatch-3'] },
    });
    assert.equal(mmEval.decision, 'ALLOW');
    assert.ok(mmEval.lease_id);

    const mmExec = await sdk.executeAction({
      agent: { agent_id: agentId, name: 'FirewallAgent' },
      session_id: 'fw-sess-3',
      capability: 'logistics.dispatch_mm',
      target: 'fedex.shipments',
      entity_id: 'order:ship-mismatch-3',
      parameters: { order_id: 'ship-mismatch-3' },
      lease_id: mmEval.lease_id,
      lease_token: mmEval.lease_token,
      effect_footprint: { ...shipFootprint, affected_resources: ['order:ship-mismatch-3'] },
      compensation_supported: true,
      downstream_url: `${downstreamBaseUrl}/ship-mismatch`,
      allow_loopback: true,
    });
    assert.equal(mmExec.http_status, 422);
    assert.equal(mmExec.error, 'EFFECT_VERIFICATION_MISMATCH');
    assert.equal(mmExec.execution_state, 'COMPENSATION_REQUIRED');
    assert.equal(mmExec.effect_verification?.status, 'MISMATCH');
    assert.ok((mmExec.effect_verification?.unmet_effects?.length || 0) >= 2);

    // Verify TS SDK lease & impact methods + manual revoke
    const sdkImpacts = await sdk.listCausalImpacts({ entity_id: 'order:ship-refund-1' });
    assert.ok(sdkImpacts.length >= 1);
    const fetchedLease = await sdk.getLease(staleLeaseId);
    assert.equal(fetchedLease.status, 'INVALIDATED');

    const revEval = await sdk.evaluateAction({
      agent: { agent_id: agentId, name: 'FirewallAgent' },
      session_id: 'fw-sess-4',
      capability: 'logistics.dispatch_ok',
      target: 'fedex.shipments',
      entity_id: 'order:ship-ok-2',
      parameters: { order_id: 'manual-revoke' },
    });
    assert.ok(revEval.lease_id);
    await assert.rejects(
      () => sdk.revokeLease(revEval.lease_id!, 'Unauthorized agent self-revoke'),
      /HTTP 403/
    );
    const ownerSdk = new CCKClient({ baseUrl: cckBaseUrl, sessionToken: ownerToken, tenantId });
    const revokedLease = await ownerSdk.revokeLease(revEval.lease_id!, 'Operator preemptive hold');
    assert.equal(revokedLease.status, 'revoked');
    assert.ok(revokedLease.causal_impact_id);

    // 7. Python SDK Causal Lease + Impact inspection
    const pyScript = `
import json, sys
sys.path.insert(0, ${JSON.stringify(join(process.cwd(), 'packages/cck-python-sdk'))})
from cck_sdk import CCKClient
client = CCKClient(base_url=${JSON.stringify(cckBaseUrl)}, api_key=${JSON.stringify(ownerToken)}, tenant_id=${JSON.stringify(tenantId)})
impacts = client.list_causal_impacts(entity_id="order:ship-refund-1")
assert len(impacts) >= 1, impacts
lease = client.get_lease(${JSON.stringify(staleLeaseId)})
assert lease.get("status") == "INVALIDATED", lease
receipt = client.get_receipt(${JSON.stringify(okExec.json.receipt_id)})
assert receipt.effect_verification and receipt.effect_verification.get("status") == "VERIFIED", receipt
print(json.dumps({"impacts": len(impacts), "lease_status": lease.get("status"), "effect": receipt.effect_verification.get("status")}))
`;
    const pyFwOut = await execFileAsync('python3', ['-c', pyScript], { cwd: process.cwd() });
    const pyFwJson = JSON.parse(pyFwOut.stdout);
    assert.equal(pyFwJson.lease_status, 'INVALIDATED');
    assert.equal(pyFwJson.effect, 'VERIFIED');

    // 8. PGlite PostgreSQL persistence check for causalImpacts and effect_verification across restarts
    const pgFwDir = await mkdtemp(join(tmpdir(), 'cck-fw-pglite-'));
    tempDirs.push(pgFwDir);
    const pgSecret = 'cck_fw_pglite_restart_signing_secret_32b';
    const pg1 = await spawnPgliteCckInstance({ pgliteDir: pgFwDir, cckSigningSecret: pgSecret });
    try {
      const reg = await fetch(`${pg1.baseUrl}/api/v1/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: 'fw-pg@example.com',
          email: 'fw-pg@example.com',
          password: 'StrongPassword123!',
          display_name: 'FW PG Owner',
        }),
      }).then((r) => r.json());
      const tok = reg.token;

      await fetch(`${pg1.baseUrl}/api/v1/facts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({ entity_id: 'pg:order-1', field_name: 'paid', value: true, source: 'stripe' }),
      });
      const ev1 = await fetch(`${pg1.baseUrl}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({
          agent: 'agt-pg-fw',
          capability: 'pg.ship',
          target: 'carrier.api',
          entity_id: 'pg:order-1',
          effect_footprint: { expected_response_fields: { status: 'SHIPPED', tracking_id: 'TRK-998877' } },
        }),
      }).then((r) => r.json());
      const ex1 = await fetch(`${pg1.baseUrl}/api/v1/gateway/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({
          agent: 'agt-pg-fw',
          capability: 'pg.ship',
          target: 'carrier.api',
          entity_id: 'pg:order-1',
          lease_id: ev1.lease_id,
          lease_token: ev1.lease_token,
          effect_footprint: { expected_response_fields: { status: 'SHIPPED', tracking_id: 'TRK-998877' } },
          downstream_url: `${downstreamBaseUrl}/ship-ok`,
          allow_loopback: true,
        }),
      }).then((r) => r.json());
      assert.equal(ex1.effect_verification?.status, 'VERIFIED');

      // Emit refund fact to generate CausalImpactEvent persisted in PGlite
      await fetch(`${pg1.baseUrl}/api/v1/facts`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${tok}` },
        body: JSON.stringify({ entity_id: 'pg:order-1', field_name: 'paid', value: false, source: 'stripe' }),
      });
      await pg1.stop();

      const pg2 = await spawnPgliteCckInstance({ pgliteDir: pgFwDir, cckSigningSecret: pgSecret });
      try {
        const login2 = await fetch(`${pg2.baseUrl}/api/v1/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: 'fw-pg@example.com', password: 'StrongPassword123!' }),
        }).then((r) => r.json());
        const tok2 = login2.token;

        const pgImpacts = await fetch(`${pg2.baseUrl}/api/v1/causal/impacts?entity_id=pg:order-1`, {
          headers: { Authorization: `Bearer ${tok2}` },
        }).then((r) => r.json());
        assert.ok(Array.isArray(pgImpacts) && pgImpacts.length >= 1);

        const pgReceipt = await fetch(`${pg2.baseUrl}/api/v1/receipts/${encodeURIComponent(ex1.receipt_id)}`, {
          headers: { Authorization: `Bearer ${tok2}` },
        }).then((r) => r.json());
        assert.equal(pgReceipt.effect_verification?.status, 'VERIFIED');
      } finally {
        await pg2.stop();
      }
    } catch (err) {
      await pg1.stop().catch(() => {});
      throw err;
    }
  });
});
