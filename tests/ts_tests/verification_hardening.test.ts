import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createTenantSession, mintProjectApiKey, waitForServer, authHeaders } from './_test_auth.ts';

const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://localhost:3000';

async function getFreePort(): Promise<number> {
  const srv = createNetServer();
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', resolve);
  });
  const addr = srv.address();
  assert.ok(addr && typeof addr !== 'string');
  await new Promise<void>((resolve) => srv.close(() => resolve()));
  return addr.port;
}

async function startIsolatedCckServer(stateFile: string, extraEnv: Record<string, string> = {}) {
  const port = await getFreePort();
  const child = spawn(process.execPath, ['--import', 'tsx', join(process.cwd(), 'server.ts')], {
    cwd: process.cwd(),
    env: {
      HOME: process.env.HOME || tmpdir(),
      PATH: process.env.PATH || '',
      PORT: String(port),
      NODE_ENV: 'test',
      CCK_DISABLE_VITE: '1',
      CCK_DATA_FILE: stateFile,
      CCK_SIGNING_SECRET: 'cck_hardening_signing_secret_32bytes_min',
      CCK_HMAC_SECRET: 'cck_hardening_hmac_secret_32bytes_min',
      ...extraEnv,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  child.stdout?.on('data', (c: Buffer) => {
    logs = (logs + c.toString()).slice(-8000);
  });
  child.stderr?.on('data', (c: Buffer) => {
    logs = (logs + c.toString()).slice(-8000);
  });
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    await waitForServer(baseUrl);
  } catch (err) {
    child.kill('SIGTERM');
    throw new Error(`Isolated CCK server failed to start:\n${logs}\n${err}`);
  }
  return {
    baseUrl,
    stop: async () => {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await new Promise<void>((resolve) => {
          child.once('exit', () => resolve());
          setTimeout(resolve, 1500);
        });
      }
    },
  };
}

describe('CCK Final Consistency & Security Hardening Verification (#10–#13 + SDK/MCP Live)', () => {
  test('#12 Audit Chain protects against BOTH single-record edit AND complete history rewrite (API + Portable Export + CLI)', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'cck-audit-rewrite-'));
    const stateFile = join(tempDir, 'state.json');
    let server = await startIsolatedCckServer(stateFile);

    try {
      const session = await createTenantSession(server.baseUrl, 'audit_rewrite');

      // Generate real audit trail entries in this isolated instance
      for (let i = 0; i < 3; i++) {
        const evalRes = await fetch(`${server.baseUrl}/api/v1/actions/evaluate`, {
          method: 'POST',
          headers: session.headers,
          body: JSON.stringify({
            capability: 'records.read',
            target: `doc:${i}`,
            entity_id: `doc:${i}`,
            parameters: { seq: i },
          }),
        });
        assert.equal(evalRes.status, 200);
      }

      // 1. Untampered chain verifies link chain + Ed25519 tip anchor
      const verifyOk = await (await fetch(`${server.baseUrl}/api/v1/audits/verify-chain`, { headers: session.headers })).json();
      assert.equal(verifyOk.verified, true);
      assert.equal(verifyOk.tamper_detected, false);
      assert.equal(verifyOk.history_rewrite_detected, false);
      assert.equal(verifyOk.tip_anchor_verified, true);
      assert.equal(verifyOk.history_rewrite_protection.protected_against_single_record_edit, true);
      assert.equal(verifyOk.history_rewrite_protection.protected_against_complete_history_rewrite, true);
      assert.ok(verifyOk.history_rewrite_protection.ed25519_record_seals_verified >= 3);

      // 2. Portable export verifies untampered AND rejects complete history rewrite (all hashes recomputed from 0^64)
      const exportBundle = await (await fetch(`${server.baseUrl}/api/v1/audits/export`, { headers: session.headers })).json();
      assert.ok(exportBundle.export_seal?.signature, 'Export bundle must include Ed25519 export_seal');
      assert.ok(exportBundle.chain_anchor?.signature, 'Export bundle must include chain_anchor');

      const portableOk = await (
        await fetch(`${server.baseUrl}/api/v1/audits/verify-portable`, {
          method: 'POST',
          headers: session.headers,
          body: JSON.stringify(exportBundle),
        })
      ).json();
      assert.equal(portableOk.verified, true);
      assert.equal(portableOk.history_rewrite_detected, false);
      assert.equal(portableOk.export_seal_verified, true);

      // Forge a completely valid SHA-256 chain from genesis ('0'.repeat(64)) without touching any single link mismatch
      const forgedExport = structuredClone(exportBundle);
      let prev = '0'.repeat(64);
      const oldestFirst = [...forgedExport.records].reverse();
      for (const rec of oldestFirst) {
        rec.previous_hash = prev;
        rec.verdict.reasoning = 'REWRITTEN HISTORY RECORD';
        const raw = `${rec.previous_hash}|${rec.audit_id}|${rec.action_id}|${rec.agent_id}|${rec.verdict.decision}|${rec.verdict.risk_score}|${rec.recorded_at}`;
        rec.action_hash = createHash('sha256').update(raw).digest('hex');
        prev = rec.action_hash;
      }
      forgedExport.records = oldestFirst.reverse();

      const portableForged = await (
        await fetch(`${server.baseUrl}/api/v1/audits/verify-portable`, {
          method: 'POST',
          headers: session.headers,
          body: JSON.stringify(forgedExport),
        })
      ).json();
      assert.equal(portableForged.verified, false, `Expected forged export to fail: ${JSON.stringify(portableForged)}`);
      assert.equal(portableForged.tamper_detected, true);
      assert.equal(portableForged.history_rewrite_detected, true);
      assert.equal(portableForged.export_seal_verified, false);

      // CLI offline verify-audit catches the complete history rewrite
      const okExportFile = join(tempDir, 'export-ok.json');
      const forgedExportFile = join(tempDir, 'export-forged.json');
      writeFileSync(okExportFile, JSON.stringify(exportBundle));
      writeFileSync(forgedExportFile, JSON.stringify(forgedExport));

      const cliOk = spawnSync('npx', ['tsx', join(process.cwd(), 'src/cli/cck.ts'), 'verify-audit', okExportFile], {
        encoding: 'utf8',
      });
      assert.equal(cliOk.status, 0, `CLI verify-audit failed on valid export:\n${cliOk.stderr}\n${cliOk.stdout}`);

      const cliForged = spawnSync('npx', ['tsx', join(process.cwd(), 'src/cli/cck.ts'), 'verify-audit', forgedExportFile], {
        encoding: 'utf8',
      });
      assert.notEqual(cliForged.status, 0, 'CLI verify-audit MUST fail when full history is rewritten');

      // 3. Restart isolated server with complete storage-level history rewrite (valid links from 0^64 + stripped anchor)
      await server.stop();
      const persisted = JSON.parse(readFileSync(stateFile, 'utf8'));
      const fullOldestFirst = [...persisted.auditLedger].reverse();
      let pHash = '0'.repeat(64);
      for (const rec of fullOldestFirst) {
        rec.previous_hash = pHash;
        rec.verdict.reasoning = 'ATTACKER REGENERATED COMPLETE HISTORY';
        const raw = `${rec.previous_hash}|${rec.audit_id}|${rec.action_id}|${rec.agent_id}|${rec.verdict.decision}|${rec.verdict.risk_score}|${rec.recorded_at}`;
        rec.action_hash = createHash('sha256').update(raw).digest('hex');
        delete rec.chain_seal;
        delete rec.chain_kid;
        pHash = rec.action_hash;
      }
      persisted.auditLedger = fullOldestFirst.reverse();
      persisted.lastChainHash = pHash;
      // Keep original persisted.auditAnchor (attacker doesn't have server Ed25519 signing key!)
      const rewrittenStateFile = join(tempDir, 'state-rewritten.json');
      writeFileSync(rewrittenStateFile, JSON.stringify(persisted));

      server = await startIsolatedCckServer(rewrittenStateFile);
      const verifyRewritten = await (await fetch(`${server.baseUrl}/api/v1/audits/verify-chain`, { headers: session.headers })).json();
      assert.equal(verifyRewritten.link_chain_verified, true, 'All individual SHA-256 links are mathematically valid after full rewrite');
      assert.equal(verifyRewritten.tip_anchor_verified, false, 'Ed25519 Chain Tip Anchor MUST detect full history replacement');
      assert.equal(verifyRewritten.history_rewrite_detected, true);
      assert.equal(verifyRewritten.tamper_detected, true);
      assert.equal(verifyRewritten.verified, false);
    } finally {
      await server.stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test('#13 Historical Replay is cleanly separated from Current-State Causal Drift Analysis', async () => {
    const session = await createTenantSession(BASE_URL, 'replay_split');
    await fetch(`${BASE_URL}/api/v1/entities`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({ entity_id: 'acct:split1', entity_type: 'account', display_name: 'Split Account' }),
    });
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        entity_id: 'acct:split1',
        field_name: 'kyc_status',
        value: 'verified',
        source: 'kyc_core',
        source_sequence: 1,
        ttl_seconds: 600,
      }),
    });
    await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        project_id: session.projectId,
        action_capability: 'payout.transfer',
        required_fact_entity: 'acct:split1',
        required_fact_field: 'kyc_status',
        max_age_seconds: 600,
      }),
    });

    const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        capability: 'payout.transfer',
        target: 'bank.payout',
        entity_id: 'acct:split1',
        amount_usd: 250,
        parameters: { amount_usd: 250 },
      }),
    });
    assert.equal(evalRes.status, 200);
    const evalJson = await evalRes.json();
    assert.equal(evalJson.decision, 'ALLOW');
    const receiptId = evalJson.receipt_id;

    // Now mutate live state (fact invalidated + BLOCK policy added)
    await fetch(`${BASE_URL}/api/v1/facts`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        entity_id: 'acct:split1',
        field_name: 'kyc_status',
        value: 'revoked',
        source: 'kyc_core',
        source_sequence: 2,
      }),
    });
    const polRes = await fetch(`${BASE_URL}/api/v1/policies`, {
      method: 'POST',
      headers: session.headers,
      body: JSON.stringify({
        name: 'Freeze payout transfers',
        capability_pattern: 'payout.transfer',
        target_pattern: 'bank.payout',
        action_effect: 'BLOCK',
        risk_level: 'HIGH',
        is_active: true,
      }),
    });
    const polJson = await polRes.json();

    try {
      // 1. Historical Replay ONLY -> must NOT query live state or report current drift
      const histRes = await fetch(`${BASE_URL}/api/v1/replay/decision`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({ receipt_id: receiptId, analysis_mode: 'historical' }),
      });
      assert.equal(histRes.status, 200);
      const histJson = await histRes.json();
      assert.equal(histJson.analysis_mode, 'historical');
      assert.equal(histJson.historical_only, true);
      assert.equal(histJson.historical_replay.mode, 'HISTORICAL_SNAPSHOT_ONLY');
      assert.equal(histJson.historical_replay.live_state_queried, false);
      assert.equal(histJson.historical_replay.inputs_digest_verified, true);
      assert.equal(histJson.historical_replay.historical_decision, 'ALLOW');
      assert.equal(histJson.causal_drift_analysis, undefined);
      assert.equal(histJson.live_evaluation, undefined);

      // 2. Current-State Drift Analysis -> must compare snapshot against live state
      const driftRes = await fetch(`${BASE_URL}/api/v1/replay/decision`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({ receipt_id: receiptId, analysis_mode: 'drift' }),
      });
      assert.equal(driftRes.status, 200);
      const driftJson = await driftRes.json();
      assert.equal(driftJson.analysis_mode, 'drift');
      assert.equal(driftJson.historical_only, false);
      assert.equal(driftJson.causal_drift_analysis.mode, 'CURRENT_LIVE_STATE');
      assert.equal(driftJson.causal_drift_analysis.live_state_queried, true);
      assert.equal(driftJson.causal_drift_analysis.downstream_called, false);
      assert.equal(driftJson.causal_drift_analysis.original_decision, 'ALLOW');
      assert.equal(driftJson.causal_drift_analysis.live_decision, 'BLOCK');
      assert.equal(driftJson.causal_drift_analysis.drift_detected, true);
      assert.ok(driftJson.causal_drift_analysis.findings.some((f: any) => f.category === 'FACT_DRIFT'));
      assert.ok(driftJson.causal_drift_analysis.findings.some((f: any) => f.category === 'POLICY_DRIFT'));
    } finally {
      if (polJson?.rule_id) {
        await fetch(`${BASE_URL}/api/v1/policies/${encodeURIComponent(polJson.rule_id)}`, {
          method: 'DELETE',
          headers: session.headers,
        });
      }
    }
  });

  test('#10 Webhook Ingestion verifies rawBody HMAC, expired replay timestamps, deduplication, and provider out-of-order rejection', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'cck-wh-order-'));
    const webhookSecret = 'cck_wh_hardening_secret_987_32bytes_ok';
    const githubSecret = 'gh_wh_hardening_secret_654_32bytes_ok';
    const server = await startIsolatedCckServer(join(tempDir, 'state.json'), {
      CCK_WEBHOOK_SECRET: webhookSecret,
      GITHUB_WEBHOOK_SECRET: githubSecret,
    });

    try {
      const session = await createTenantSession(server.baseUrl, 'wh_hardening');
      const nowSec = Math.floor(Date.now() / 1000);

      // 1. Pretty-printed rawBody HMAC on /api/v1/webhooks/ingest passes
      const prettyPayload = JSON.stringify(
        {
          tenant_id: session.tenantId,
          entity_id: 'order:raw1',
          field_name: 'status',
          value: 'paid',
          source_sequence: 10,
          idempotency_key: 'raw-idem-10',
        },
        null,
        2
      );
      const rawSig = createHmac('sha256', webhookSecret).update(prettyPayload, 'utf8').digest('hex');
      const okRawRes = await fetch(`${server.baseUrl}/api/v1/webhooks/ingest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CCK-Signature': `sha256=${rawSig}`,
          'X-CCK-Timestamp': String(nowSec),
        },
        body: prettyPayload,
      });
      assert.equal(okRawRes.status, 200);

      // 2. Duplicate replay returns deduplicated: true
      const dupRes = await fetch(`${server.baseUrl}/api/v1/webhooks/ingest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CCK-Signature': `sha256=${rawSig}`,
          'X-CCK-Timestamp': String(nowSec),
        },
        body: prettyPayload,
      });
      assert.equal(dupRes.status, 200);
      const dupJson = await dupRes.json();
      assert.equal(dupJson.deduplicated, true);

      // 3. Stale timestamp (>300s) rejected 401
      const expiredRes = await fetch(`${server.baseUrl}/api/v1/webhooks/ingest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CCK-Signature': `sha256=${rawSig}`,
          'X-CCK-Timestamp': String(nowSec - 900),
        },
        body: prettyPayload,
      });
      assert.equal(expiredRes.status, 401);

      // 4. Stale sequence number (9 < 10) rejected 409 out_of_order_rejected
      const staleSeqPayload = JSON.stringify({
        tenant_id: session.tenantId,
        entity_id: 'order:raw1',
        field_name: 'status',
        value: 'pending',
        source_sequence: 9,
        idempotency_key: 'raw-idem-9',
      });
      const staleSeqSig = createHmac('sha256', webhookSecret).update(staleSeqPayload, 'utf8').digest('hex');
      const oooRes = await fetch(`${server.baseUrl}/api/v1/webhooks/ingest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CCK-Signature': `sha256=${staleSeqSig}`,
          'X-CCK-Timestamp': String(nowSec),
        },
        body: staleSeqPayload,
      });
      assert.equal(oooRes.status, 409);
      const oooJson = await oooRes.json();
      assert.equal(oooJson.status, 'out_of_order_rejected');

      // 5. GitHub provider webhook preserves source_sequence and rejects out-of-order delivery (409)
      const ghBody1 = JSON.stringify({
        tenant_id: session.tenantId,
        repository: { full_name: 'acme/api' },
        delivery_id: 'gh-del-20',
        workflow_run: { conclusion: 'success' },
        source_sequence: 20,
      });
      const ghSig1 = createHmac('sha256', githubSecret).update(ghBody1, 'utf8').digest('hex');
      const ghRes1 = await fetch(`${server.baseUrl}/api/v1/webhooks/ingest/github?project_id=${encodeURIComponent(session.projectId)}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Hub-Signature-256': `sha256=${ghSig1}`,
          'X-GitHub-Event': 'workflow_run',
          'X-GitHub-Delivery': 'gh-del-20',
        },
        body: ghBody1,
      });
      assert.equal(ghRes1.status, 200);

      const ghBodyStale = JSON.stringify({
        tenant_id: session.tenantId,
        repository: { full_name: 'acme/api' },
        delivery_id: 'gh-del-15',
        workflow_run: { conclusion: 'failure' },
        source_sequence: 15,
      });
      const ghSigStale = createHmac('sha256', githubSecret).update(ghBodyStale, 'utf8').digest('hex');
      const ghResStale = await fetch(`${server.baseUrl}/api/v1/webhooks/ingest/github?project_id=${encodeURIComponent(session.projectId)}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Hub-Signature-256': `sha256=${ghSigStale}`,
          'X-GitHub-Event': 'workflow_run',
          'X-GitHub-Delivery': 'gh-del-15',
        },
        body: ghBodyStale,
      });
      assert.equal(ghResStale.status, 409);
      assert.equal((await ghResStale.json()).status, 'out_of_order_rejected');
    } finally {
      await server.stop();
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  test('#11 Concurrent Causal Lease race (10x parallel execute -> 1 win, 9 fail closed) & Mid-Flight Causal Drift compensation trigger', async () => {
    // Local loopback downstream server capturing hits + optional delay
    let fastHits = 0;
    let slowHits = 0;
    let onSlowArrived: (() => void) | null = null;
    let releaseSlowResponse: (() => void) | null = null;
    const downstream = createHttpServer(async (req: IncomingMessage, res: ServerResponse) => {
      if (req.url === '/slow') {
        slowHits += 1;
        if (onSlowArrived) onSlowArrived();
        await new Promise<void>((r) => {
          releaseSlowResponse = r;
          setTimeout(r, 3000);
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, hit: slowHits }));
        return;
      }
      fastHits += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, hit: fastHits }));
    });
    await new Promise<void>((resolve) => downstream.listen(0, '127.0.0.1', resolve));
    const dsAddr = downstream.address();
    assert.ok(dsAddr && typeof dsAddr !== 'string');
    const dsBaseUrl = `http://127.0.0.1:${dsAddr.port}`;

    try {
      const session = await createTenantSession(BASE_URL, 'concurrent_lease');
      await fetch(`${BASE_URL}/api/v1/entities`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({ entity_id: 'order:race1', entity_type: 'order', display_name: 'Race Order' }),
      });
      await fetch(`${BASE_URL}/api/v1/facts`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          entity_id: 'order:race1',
          field_name: 'status',
          value: 'paid',
          source: 'stripe',
          source_sequence: 1,
          ttl_seconds: 600,
        }),
      });
      await fetch(`${BASE_URL}/api/v1/dependencies`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          project_id: session.projectId,
          action_capability: 'orders.ship',
          required_fact_entity: 'order:race1',
          required_fact_field: 'status',
          max_age_seconds: 600,
        }),
      });

      // Evaluate once -> obtain single-use Causal Lease
      const evalRes = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          capability: 'orders.ship',
          target: 'warehouse.dispatch',
          entity_id: 'order:race1',
          parameters: { order_id: 'race1' },
        }),
      });
      assert.equal(evalRes.status, 200);
      const evalJson = await evalRes.json();
      assert.equal(evalJson.decision, 'ALLOW');
      const leaseId = evalJson.lease_id || evalJson.certificate_id;
      const leaseToken = evalJson.lease_token || evalJson.certificate_token;
      assert.ok(leaseId && leaseToken);

      // Part A: Fire 10 simultaneous execute requests sharing the SAME lease_id
      const concurrentResponses = await Promise.all(
        Array.from({ length: 10 }, () =>
          fetch(`${BASE_URL}/api/v1/gateway/execute`, {
            method: 'POST',
            headers: session.headers,
            body: JSON.stringify({
              capability: 'orders.ship',
              target: 'warehouse.dispatch',
              entity_id: 'order:race1',
              parameters: { order_id: 'race1' },
              lease_id: leaseId,
              lease_token: leaseToken,
              downstream_url: `${dsBaseUrl}/fast`,
              allow_loopback: true,
            }),
          }).then(async (r) => ({ status: r.status, body: await r.json() }))
        )
      );

      const allowedCount = concurrentResponses.filter((r) => r.status === 200 && r.body.executed === true).length;
      const blockedCount = concurrentResponses.filter((r) => r.status === 403 && r.body.downstream_called === false).length;
      assert.equal(allowedCount, 1, `Exactly 1 concurrent execute should consume lease; got ${allowedCount}. Responses: ${JSON.stringify(concurrentResponses.slice(0, 2))}`);
      assert.equal(blockedCount, 9, `Remaining 9 concurrent executes must fail closed 403; got ${blockedCount}`);
      assert.equal(fastHits, 1, `Downstream must receive strictly 1 dispatch; got ${fastHits}`);

      // Part B: Mid-flight webhook invalidation during slow downstream execution
      const eval2 = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          capability: 'orders.ship',
          target: 'warehouse.dispatch',
          entity_id: 'order:race1',
          parameters: { order_id: 'race1_slow' },
        }),
      });
      const eval2Json = await eval2.json();
      assert.equal(eval2Json.decision, 'ALLOW');

      const slowArrived = new Promise<void>((resolve) => {
        onSlowArrived = resolve;
      });
      const slowExecPromise = fetch(`${BASE_URL}/api/v1/gateway/execute`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          capability: 'orders.ship',
          target: 'warehouse.dispatch',
          entity_id: 'order:race1',
          parameters: { order_id: 'race1_slow' },
          lease_id: eval2Json.lease_id || eval2Json.certificate_id,
          lease_token: eval2Json.lease_token || eval2Json.certificate_token,
          downstream_url: `${dsBaseUrl}/slow`,
          allow_loopback: true,
          compensation_supported: true,
        }),
      }).then(async (r) => ({ status: r.status, body: await r.json() }));

      await slowArrived;
      const invRes = await fetch(`${BASE_URL}/api/v1/webhooks/ingest`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          entity_id: 'order:race1',
          field_name: 'status',
          value: 'refunded',
          source: 'stripe',
          source_sequence: 2,
          idempotency_key: `race-inv-${Date.now()}`,
        }),
      });
      assert.equal(invRes.status, 200);
      if (releaseSlowResponse) (releaseSlowResponse as () => void)();

      const slowExecRes = await slowExecPromise;
      assert.equal(slowExecRes.body.causal_drift_during_execution, true);
      assert.equal(slowExecRes.body.execution_state, 'COMPENSATION_REQUIRED');
      assert.equal(slowExecRes.body.compensation_required, true);
      assert.equal(slowHits, 1);

      // Subsequent evaluate or pre-issued lease attempt MUST fail closed after fact invalidation
      const eval3 = await fetch(`${BASE_URL}/api/v1/actions/evaluate`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          capability: 'orders.ship',
          target: 'warehouse.dispatch',
          entity_id: 'order:race1',
          parameters: { order_id: 'race1_after' },
        }),
      });
      const eval3Json = await eval3.json();
      assert.notEqual(eval3Json.decision, 'ALLOW');
    } finally {
      await new Promise<void>((resolve) => downstream.close(() => resolve()));
    }
  });

  test('Live TypeScript SDK, Python SDK & MCP Stdio Bridge end-to-end integration against running CCK server', async () => {
    // 1. Live loopback upstream HTTP server for MCP governed tool execution
    let mcpToolHits = 0;
    const mcpUpstream = createHttpServer((_req, res) => {
      mcpToolHits += 1;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: 'up-1', result: { deployed: true, hit: mcpToolHits } }));
    });
    await new Promise<void>((resolve) => mcpUpstream.listen(0, '127.0.0.1', resolve));
    const mcpAddr = mcpUpstream.address();
    assert.ok(mcpAddr && typeof mcpAddr !== 'string');
    const mcpUpstreamUrl = `http://127.0.0.1:${mcpAddr.port}/rpc`;

    try {
      const session = await createTenantSession(BASE_URL, 'sdk_mcp_live');
      const { token: apiKey } = await mintProjectApiKey(BASE_URL, session.token, session.projectId, 'SDK+MCP Key');

      // Register entity, fact, dependency, and MCP upstream
      await fetch(`${BASE_URL}/api/v1/entities`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({ entity_id: 'rel:sdk1', entity_type: 'release', display_name: 'SDK Release 1' }),
      });
      await fetch(`${BASE_URL}/api/v1/facts`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          entity_id: 'rel:sdk1',
          field_name: 'ci_status',
          value: 'green',
          source: 'github',
          source_sequence: 1,
          ttl_seconds: 600,
        }),
      });
      await fetch(`${BASE_URL}/api/v1/dependencies`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          project_id: session.projectId,
          action_capability: 'deploy.prod',
          required_fact_entity: 'rel:sdk1',
          required_fact_field: 'ci_status',
          max_age_seconds: 600,
        }),
      });
      const upReg = await fetch(`${BASE_URL}/api/v1/mcp/gateway/upstreams`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          tool_name: 'ship_build',
          capability: 'deploy.prod',
          transport: 'HTTP_JSONRPC',
          endpoint_url: mcpUpstreamUrl,
          timeout_ms: 4000,
          allow_loopback: true,
        }),
      });
      assert.equal(upReg.status, 201);

      // 2. Execute live compiled TypeScript SDK
      const sdkModuleUrl = new URL('../../packages/cck-ts-sdk/dist/index.js', import.meta.url).href;
      const { CCKClient } = await import(sdkModuleUrl);
      const tsClient = new CCKClient({ baseUrl: BASE_URL, apiKey });
      const tsEval = await tsClient.evaluateAction({
        capability: 'deploy.prod',
        target: 'prod-us-east',
        entity_id: 'rel:sdk1',
        parameters: { version: '2.0.1' },
      });
      assert.equal(tsEval.decision, 'ALLOW');
      assert.ok(tsEval.receipt_id);

      const tsHistReplay = await tsClient.replayDecision({ receipt_id: tsEval.receipt_id, analysis_mode: 'historical' });
      assert.equal(tsHistReplay.historical_only, true);
      assert.equal((tsHistReplay.historical_replay as any).inputs_digest_verified, true);

      // 3. Execute live Python SDK full flow
      const pyScript = `
import os, json
from cck_sdk import CCKClient, AgentAction, AgentIdentity

client = CCKClient(base_url=os.environ["CCK_BASE_URL"], api_key=os.environ["CCK_API_KEY"])
verdict = client.evaluate_action(
    AgentAction(
        agent=AgentIdentity(agent_id="py-e2e-agent", name="Python E2E Agent"),
        session_id="sess-py-e2e-1",
        capability="deploy.prod",
        target="prod-eu",
        entity_id="rel:sdk1",
        parameters={"version": "2.0.2"},
    )
)
assert verdict.is_allowed, f"Expected ALLOW, got {verdict.decision}: {verdict.reason}"
hist = client.replay_decision(receipt_id=verdict.receipt_id, analysis_mode="historical")
assert hist["historical_only"] is True
assert hist["historical_replay"]["inputs_digest_verified"] is True
pub = client.verify_receipt_public(receipt_id=verdict.receipt_id)
assert pub.get("verified") is True
print(json.dumps({"receipt_id": verdict.receipt_id, "decision": verdict.decision}))
`;
      const pyRun = spawnSync('python3', ['-c', pyScript], {
        env: {
          ...process.env,
          PYTHONPATH: join(process.cwd(), 'packages/cck-python-sdk'),
          CCK_BASE_URL: BASE_URL,
          CCK_API_KEY: apiKey,
        },
        encoding: 'utf8',
      });
      assert.equal(pyRun.status, 0, `Python SDK live flow failed:\n${pyRun.stderr}`);
      const pyOut = JSON.parse(pyRun.stdout.trim());
      assert.equal(pyOut.decision, 'ALLOW');

      const mcpAgtRes = await fetch(`${BASE_URL}/api/v1/agents`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          name: 'StdioMcpAgent',
          framework: 'mcp',
          target_capability: 'deploy.prod',
          target_resource: 'rel:sdk1',
          project_id: session.projectId,
        }),
      });
      assert.equal(mcpAgtRes.status, 201);
      const mcpAgtData = await mcpAgtRes.json();
      const mcpAgentId = mcpAgtData.agent.agent_id;
      const mcpAgentKey = mcpAgtData.credentials.api_key;

      const grantRes = await fetch(`${BASE_URL}/api/v1/permissions/grants`, {
        method: 'POST',
        headers: session.headers,
        body: JSON.stringify({
          agent_id: mcpAgentId,
          tool_id: '*',
          action: 'deploy.prod',
          scopes: ['deploy.prod'],
          resource_pattern: '*',
        }),
      });
      assert.equal(grantRes.status, 201);

      // 4. Execute live MCP Stdio server (piped JSON-RPC over stdin/stdout)
      const stdioPayload = [
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'cck-test-client', version: '1.0' } },
        }),
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
        JSON.stringify({
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'ship_build',
            arguments: {
              agent_id: mcpAgentId,
              entity_id: 'rel:sdk1',
              allow_loopback_upstream: true,
              version: '3.0.0',
            },
          },
        }),
      ].join('\n') + '\n';

      const runMcpStdioAsync = async (stdinText: string, extraEnv: Record<string, string>) => {
        return await new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve, reject) => {
          const proc = spawn('npx', ['tsx', join(process.cwd(), 'src/mcp/stdio_server.ts')], {
            cwd: process.cwd(),
            env: {
              ...process.env,
              ...extraEnv,
            },
            stdio: ['pipe', 'pipe', 'pipe'],
          });
          let stdout = '';
          let stderr = '';
          proc.stdout.on('data', (c: Buffer) => {
            stdout += c.toString();
          });
          proc.stderr.on('data', (c: Buffer) => {
            stderr += c.toString();
          });
          proc.once('error', reject);
          proc.once('close', (code) => resolve({ status: code, stdout, stderr }));
          proc.stdin.write(stdinText);
          proc.stdin.end();
        });
      };

      const mcpStdioOk = await runMcpStdioAsync(stdioPayload, {
        CCK_BASE_URL: BASE_URL,
        CCK_API_KEY: mcpAgentKey,
      });
      assert.equal(mcpStdioOk.status, 0, `MCP stdio failed:\n${mcpStdioOk.stderr}`);
      const mcpLines = mcpStdioOk.stdout
        .trim()
        .split('\n')
        .map((line) => JSON.parse(line));
      assert.equal(mcpLines.length, 3);
      assert.ok(mcpLines[0]?.result?.serverInfo?.name, `Unexpected MCP init line: ${mcpStdioOk.stdout}`);
      assert.ok(Array.isArray(mcpLines[1].result?.tools) && mcpLines[1].result.tools.some((t: any) => t.name === 'ship_build'));
      const toolResultText = JSON.parse(mcpLines[2].result.content[0].text);
      assert.equal(toolResultText.allowed, true, `Expected MCP tool allowed=true, got: ${JSON.stringify(toolResultText)}`);
      assert.equal(toolResultText.invocation?.downstream_dispatched, true);
      assert.equal(toolResultText.downstream_result?.deployed, true);
      assert.equal(mcpToolHits, 1);

      // Fail-closed test: MCP Stdio server against unreachable port MUST return BLOCK + downstream_dispatched: false
      const deadPort = await getFreePort();
      const mcpFailClosed = await runMcpStdioAsync(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: { name: 'ship_build', arguments: { agent_id: mcpAgentId, entity_id: 'rel:sdk1' } },
        }) + '\n',
        {
          CCK_BASE_URL: `http://127.0.0.1:${deadPort}`,
          CCK_API_KEY: mcpAgentKey,
          CCK_MCP_TIMEOUT_MS: '600',
        }
      );
      assert.equal(mcpFailClosed.status, 0);
      const failLine = JSON.parse(mcpFailClosed.stdout.trim());
      assert.equal(failLine.result.isError, true);
      const failPayload = JSON.parse(failLine.result.content[0].text);
      assert.equal(failPayload.allowed, false);
      assert.equal(failPayload.decision, 'BLOCK');
      assert.equal(failPayload.downstream_dispatched, false);
      assert.equal(mcpToolHits, 1);
    } finally {
      await new Promise<void>((resolve) => mcpUpstream.close(() => resolve()));
    }
  });
});
