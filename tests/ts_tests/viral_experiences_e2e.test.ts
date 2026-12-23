import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, test, before, after } from 'node:test';
import { CCKClient } from '../../packages/cck-ts-sdk/dist/index.js';
import { createTenantSession, waitForServer } from './_test_auth.ts';
import {
  createGitHubAppJwt,
  fetchGitHubPullRequestFiles,
  getGitHubAppReadiness,
  getGitHubAppRuntimeConfig,
  listGitHubAppInstallationsAndRepos,
  postGitHubPullRequestComment,
  publishGitHubCheckRun,
} from '../../src/github/github_app.ts';
import { buildGitHubChangeImpactReport, mapDiffToCckSurface, parseUnifiedGitDiff } from '../../src/github/change_impact.ts';

const execFileAsync = promisify(execFile);
const BASE_URL = process.env.CCK_TEST_BASE_URL || 'http://127.0.0.1:3000';

async function runCliCommand(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const res = await execFileAsync(process.execPath, ['--import', 'tsx', 'src/cli/cck.ts', ...args], {
      cwd: process.cwd(),
      timeout: 30_000,
    });
    return { code: 0, stdout: res.stdout, stderr: res.stderr };
  } catch (err: any) {
    return {
      code: typeof err?.code === 'number' ? err.code : 1,
      stdout: String(err?.stdout || ''),
      stderr: String(err?.stderr || ''),
    };
  }
}

describe('CCK Three Viral Product Experiences — Real E2E Verification', () => {
  let tempDir = '';
  let sessionHost!: Awaited<ReturnType<typeof createTenantSession>>;
  let sessionPartner!: Awaited<ReturnType<typeof createTenantSession>>;
  let sdkHost!: CCKClient;
  let sdkPartner!: CCKClient;

  before(async () => {
    await waitForServer(BASE_URL);
    tempDir = await mkdtemp(join(tmpdir(), 'cck-viral-exp-e2e-'));
    sessionHost = await createTenantSession(BASE_URL, 'exp_host_org');
    sessionPartner = await createTenantSession(BASE_URL, 'exp_partner_org');
    sdkHost = new CCKClient({
      baseUrl: BASE_URL,
      sessionToken: sessionHost.token,
      tenantId: sessionHost.tenantId,
    });
    sdkPartner = new CCKClient({
      baseUrl: BASE_URL,
      sessionToken: sessionPartner.token,
      tenantId: sessionPartner.tenantId,
    });
  });

  after(async () => {
    if (tempDir) {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {});
    }
  });

  test('1. Action Playground: zero-registration NL builder, all 7 triggers, Test Pack CLI runner, share link, & live workspace conversion', async () => {
    // 1a. Fetch built-in scenarios with ZERO auth headers
    const scenariosRes = await fetch(`${BASE_URL}/api/v1/playground/scenarios`);
    assert.equal(scenariosRes.status, 200);
    const scenariosJson = (await scenariosRes.json()) as { scenarios: any[] };
    assert.equal(scenariosJson.scenarios.length, 7);

    // 1b. Deterministic NL parser
    const parseRes = await fetch(`${BASE_URL}/api/v1/playground/parse-nl`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        prompt: 'Allow an AI agent to ship an order only when payment is confirmed and the shipping address is approved',
      }),
    });
    assert.equal(parseRes.status, 200);
    const parsed = (await parseRes.json()) as { execution_mode: string; scenario: any };
    assert.equal(parsed.execution_mode, 'STATIC_ANALYSIS');
    assert.equal(parsed.scenario.capability, 'logistics.ship_order');
    assert.ok(parsed.scenario.facts.length >= 2);

    // 1c. Evaluate all 7 scenarios against real CCK Causal Engine & verify each flips/blocks safely
    for (const scn of scenariosJson.scenarios) {
      const evRes = await fetch(`${BASE_URL}/api/v1/playground/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario: scn }),
      });
      assert.equal(evRes.status, 200);
      const ev = (await evRes.json()) as any;
      assert.equal(ev.baseline.decision, 'ALLOW', `Expected ALLOW baseline for ${scn.trigger_type}`);
      assert.ok(
        ['BLOCK', 'REVALIDATE'].includes(ev.after_trigger.decision),
        `Expected BLOCK/REVALIDATE after trigger for ${scn.trigger_type}, got ${ev.after_trigger.decision}`
      );
      assert.equal(ev.decision_flipped, true);
      assert.equal(ev.after_trigger.downstream_dispatched, false);
      assert.ok(ev.causal_chain.length >= 5);
    }

    // 1d. Verify audit hash chain on main DB was NOT corrupted by ephemeral playground runs
    const statusRes = await fetch(`${BASE_URL}/api/v1/system/status`, {
      headers: { Authorization: `Bearer ${sessionHost.token}`, 'x-tenant-id': sessionHost.tenantId },
    });
    assert.equal(statusRes.status, 200);
    const statusJson = (await statusRes.json()) as { audit_chain_verified: boolean };
    assert.equal(statusJson.audit_chain_verified, true);

    // 1e. Export cck.testpack.v1 & execute via real CLI both offline & live
    const packRes = await fetch(`${BASE_URL}/api/v1/playground/test-pack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: scenariosJson.scenarios[1] }),
    });
    assert.equal(packRes.status, 201);
    const { test_pack } = (await packRes.json()) as { test_pack: any };
    assert.equal(test_pack.pack_format, 'cck.testpack.v1');

    const packFile = join(tempDir, 'beneficiary_pack.json');
    await writeFile(packFile, JSON.stringify(test_pack, null, 2), 'utf8');

    const cliLocal = await runCliCommand(['test-pack', 'run', packFile]);
    assert.equal(cliLocal.code, 0, `CLI local failed: ${cliLocal.stderr}`);
    const localOut = JSON.parse(cliLocal.stdout);
    assert.equal(localOut.execution_mode, 'LOCAL_SIMULATION');
    assert.equal(localOut.digest_verified, true);
    assert.equal(localOut.passed, true);

    const cliLive = await runCliCommand(['test-pack', 'run', packFile, '--base-url', BASE_URL]);
    assert.equal(cliLive.code, 0, `CLI live failed: ${cliLive.stderr}`);
    const liveOut = JSON.parse(cliLive.stdout);
    assert.equal(liveOut.execution_mode, 'LIVE_CCK_EXECUTION');
    assert.equal(liveOut.passed, true);

    // 1f. Create sanitized public share link + convert to live tenant workspace
    const shareRes = await fetch(`${BASE_URL}/api/v1/playground/shares`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scenario: parsed.scenario }),
    });
    assert.equal(shareRes.status, 201);
    const shareData = (await shareRes.json()) as { share_token: string; share_url: string };
    assert.ok(shareData.share_url.includes('?playground='));

    const pubRes = await fetch(`${BASE_URL}/api/v1/public/playground/shares/${encodeURIComponent(shareData.share_token)}`);
    assert.equal(pubRes.status, 200);
    const pubJson = (await pubRes.json()) as { views_count: number; evaluation: any };
    assert.equal(pubJson.views_count, 1);
    assert.equal(pubJson.evaluation.scenario.capability, 'logistics.ship_order');

    const convertRes = await fetch(`${BASE_URL}/api/v1/playground/convert-to-integration`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionHost.token}`,
        'x-tenant-id': sessionHost.tenantId,
      },
      body: JSON.stringify({ scenario: parsed.scenario }),
    });
    assert.equal(convertRes.status, 200);
    const convertData = (await convertRes.json()) as { converted: boolean; created_facts: string[]; created_dependencies: string[] };
    assert.equal(convertData.converted, true);
    assert.ok(convertData.created_facts.length >= 2);
    assert.ok(convertData.created_dependencies.length >= 2);
  });

  test('2. GitHub Change Impact: least-privilege connect, HMAC-SHA256 webhook verification, PR causal regression, & unmapped honesty', async () => {
    // Install and publish a wire transfer Effect Contract in host tenant so diff mapping matches real contract
    const installed = (await sdkHost.installContractTemplate('tpl-wire-transfer-v1', {
      agent_id: 'agt-treasury',
    })) as { contract_id: string };
    await sdkHost.publishContract(installed.contract_id);

    const ghSecret = 'gh_whsec_super_secure_test_key_2026';
    const repo = `acme/treasury-agents-${Date.now()}-${Math.floor(Math.random() * 10000)}`;

    // 2a. Connect repository with over-privileged permission flag check first
    const warnConnRes = await fetch(`${BASE_URL}/api/v1/github/connections`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionHost.token}`,
        'x-tenant-id': sessionHost.tenantId,
      },
      body: JSON.stringify({
        repository: repo,
        permissions_granted: ['contents:read', 'contents:write', 'pull_requests:write', 'checks:write'],
        webhook_secret: ghSecret,
      }),
    });
    assert.equal(warnConnRes.status, 201);
    const warnConn = (await warnConnRes.json()) as any;
    assert.equal(warnConn.least_privilege_verified, false);
    assert.ok(warnConn.permission_warnings.length >= 1);
    assert.equal(warnConn.webhook_secret_ciphertext, undefined);

    // Re-save with strict least privilege
    const lpConnRes = await fetch(`${BASE_URL}/api/v1/github/connections`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionHost.token}`,
        'x-tenant-id': sessionHost.tenantId,
      },
      body: JSON.stringify({
        repository: repo,
        permissions_granted: ['contents:read', 'pull_requests:write', 'checks:write'],
        webhook_secret: ghSecret,
      }),
    });
    assert.equal(lpConnRes.status, 201);
    const lpConn = (await lpConnRes.json()) as any;
    assert.equal(lpConn.least_privilege_verified, true);
    assert.equal(lpConn.webhook_secret_configured, true);

    const webhookPayloadObj = {
      action: 'opened',
      repository: { full_name: repo },
      pull_request: {
        number: 108,
        base: { sha: '1111aaaa2222bbbb' },
        head: { sha: '3333cccc4444dddd' },
      },
      diff_text: [
        'diff --git a/src/payments/wire_transfer.ts b/src/payments/wire_transfer.ts',
        '--- a/src/payments/wire_transfer.ts',
        '+++ b/src/payments/wire_transfer.ts',
        '@@ -10,4 +10,5 @@',
        '+ const cap = "payment.wire_transfer";',
        '+ const destination = req.beneficiary_iban;',
      ].join('\n'),
    };
    const rawWebhookBody = JSON.stringify(webhookPayloadObj);

    // 2b. Fail-closed check: forged / missing X-Hub-Signature-256 rejected 401
    const badSigRes = await fetch(`${BASE_URL}/api/v1/github/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-hub-signature-256': 'sha256=deadbeefdeadbeefdeadbeef',
      },
      body: rawWebhookBody,
    });
    assert.equal(badSigRes.status, 401);

    // 2c. Valid HMAC-SHA256 webhook verified -> evaluates PR impact + beneficiary regression test
    const validSig = 'sha256=' + crypto.createHmac('sha256', ghSecret).update(rawWebhookBody, 'utf8').digest('hex');
    const okWebhookRes = await fetch(`${BASE_URL}/api/v1/github/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-hub-signature-256': validSig,
      },
      body: rawWebhookBody,
    });
    assert.equal(okWebhookRes.status, 200);
    const whResult = (await okWebhookRes.json()) as { verified: boolean; report: any };
    assert.equal(whResult.verified, true);
    assert.ok(whResult.report.affected_protected_actions.some((a: any) => a.capability === 'payment.wire_transfer'));
    assert.ok(
      !whResult.report.affected_protected_actions.some((a: any) => a.capability === 'infra.deployment.mutate'),
      'Unrelated capabilities must not be flagged'
    );
    assert.ok(whResult.report.regression_tests.some((t: any) => t.test_id === 'reg-beneficiary-substitution' && t.passed));
    assert.ok(whResult.report.share_token);

    // 2d. Sanitized public share endpoint exposes report without leaking webhook secrets
    const pubImpactRes = await fetch(
      `${BASE_URL}/api/v1/public/github/impact/${encodeURIComponent(whResult.report.share_token)}`
    );
    assert.equal(pubImpactRes.status, 200);
    const pubImpactText = await pubImpactRes.text();
    assert.ok(!pubImpactText.includes(ghSecret), 'Webhook secret must NEVER leak into public impact reports');

    // 2e. Arbitrary unmapped diff explicitly reports UNKNOWN coverage
    const unmappedDiff = [
      'diff --git a/src/utils/string_pad.ts b/src/utils/string_pad.ts',
      '--- a/src/utils/string_pad.ts',
      '+++ b/src/utils/string_pad.ts',
      '@@ -1,2 +1,2 @@',
      '-export const pad = (s: string) => s;',
      '+export const pad = (s: string) => s.trim();',
    ].join('\n');
    const unmappedReport = await sdkHost.analyzeGitHubChangeImpact({
      repository: repo,
      pr_number: 109,
      diff_text: unmappedDiff,
    });
    assert.equal(unmappedReport.coverage_status, 'UNKNOWN');
    assert.equal(unmappedReport.verdict, 'UNKNOWN');
    assert.equal(unmappedReport.unmapped_changes[0]?.status, 'UNKNOWN');

    // 2f. CLI github-impact command
    const diffFile = join(tempDir, 'sample.diff');
    await writeFile(diffFile, unmappedDiff, 'utf8');
    const cliImpact = await runCliCommand(['github-impact', '--diff', diffFile, '--repo', repo]);
    assert.equal(cliImpact.code, 0);
    const cliReport = JSON.parse(cliImpact.stdout);
    assert.equal(cliReport.coverage_status, 'UNKNOWN');
  });

  test('3. Causal Room: partner invalidation auto-opens room, zero-login partner view, unsigned claim rejected, signed evidence & verified receipt resolution', async () => {
    const idHost = await sdkHost.getExchangeIdentity();
    const idPartner = await sdkPartner.getExchangeIdentity();

    // Establish reciprocal partner trust via invitation
    const invite = (await sdkHost.createPartnerInvitation({
      target_org_name: idPartner.org_name,
      allowed_entity_prefixes: ['shipment:'],
      allowed_event_types: ['COMMITMENT_INVALIDATED', 'FACT_UPDATE', 'EVIDENCE_REVOKED'],
    })) as { invitation: { invitation_id: string } };
    await sdkPartner.acceptPartnerInvitation(invite.invitation.invitation_id);

    // Host issues an active Causal Lease bound to shipment:8821.customs_clearance
    await sdkHost.recordEvidence({
      entity_id: 'shipment:8821',
      field_name: 'customs_clearance',
      value: 'cleared',
      source: idPartner.partner_org_ref,
    });
    const depRes = await fetch(`${BASE_URL}/api/v1/dependencies`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionHost.token}`,
        'x-tenant-id': sessionHost.tenantId,
      },
      body: JSON.stringify({
        action_capability: 'logistics.customs_release',
        required_fact_entity: 'shipment:8821',
        required_fact_field: 'customs_clearance',
        max_age_seconds: 600,
      }),
    });
    assert.ok(depRes.ok);

    const baseVerdict = await sdkHost.evaluateAction({
      agent: { agent_id: 'agt-customs-bot', name: 'CustomsBot' },
      session_id: 'sess-room-e2e',
      capability: 'logistics.customs_release',
      target: 'api.freight.internal',
      entity_id: 'shipment:8821',
      command: 'Release bonded container shipment:8821',
    });
    assert.equal(baseVerdict.decision, 'ALLOW');
    assert.ok(baseVerdict.lease_id);

    // Partner emits signed Ed25519 COMMITMENT_INVALIDATED -> Host receives -> auto-opens Causal Room
    const emittedInvalidation = (await sdkPartner.emitExchangeEvent({
      target_partner_ref: idHost.partner_org_ref,
      event_type: 'COMMITMENT_INVALIDATED',
      entity_id: 'shipment:8821',
      field_name: 'customs_clearance',
      value: 'hold_inspection_required',
      source_sequence: 1,
    })) as { envelope: Record<string, unknown> };

    const received = (await sdkHost.receiveExchangeEvent(emittedInvalidation.envelope)) as {
      accepted: boolean;
      invalidated_lease_ids: string[];
      causal_room?: { room_id: string; room_url: string };
    };
    assert.equal(received.accepted, true);
    assert.ok(received.invalidated_lease_ids.includes(baseVerdict.lease_id!));
    assert.ok(received.causal_room?.room_id);
    assert.ok(received.causal_room?.room_url);

    const roomId = received.causal_room!.room_id;
    const rawToken = new URL(received.causal_room!.room_url, BASE_URL).searchParams.get('token') || '';
    assert.ok(rawToken.length > 8);

    // Zero-login partner read-only view: invalid token rejected 403, valid token returns sanitized projection
    const badRoomRes = await fetch(`${BASE_URL}/api/v1/public/causal-rooms/${encodeURIComponent(roomId)}?token=bad_tok`);
    assert.equal(badRoomRes.status, 403);

    const publicRoom = await sdkPartner.getPublicCausalRoom(roomId, rawToken);
    assert.equal(publicRoom.room_id, roomId);
    assert.equal(publicRoom.access_mode, 'READ_ONLY_EXTERNAL_PARTNER_VIEW');
    assert.ok(Array.isArray(publicRoom.invalidated_lease_ids) && publicRoom.invalidated_lease_ids.includes(baseVerdict.lease_id));

    // Reject unsigned partner evidence claim (401 UNSIGNED_PARTNER_CLAIM_REJECTED)
    const unsignedRes = await fetch(`${BASE_URL}/api/v1/causal-rooms/${encodeURIComponent(roomId)}/evidence`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionPartner.token}`,
        'x-tenant-id': sessionPartner.tenantId,
      },
      body: JSON.stringify({ entity_id: 'shipment:8821', field_name: 'customs_clearance', value: 'cleared_without_sig' }),
    });
    assert.equal(unsignedRes.status, 401);

    // Partner emits signed replacement FACT_UPDATE envelope & submits into Causal Room
    const replacementEmit = (await sdkPartner.emitExchangeEvent({
      target_partner_ref: idHost.partner_org_ref,
      event_type: 'FACT_UPDATE',
      entity_id: 'shipment:8821',
      field_name: 'customs_clearance',
      value: 'cleared_after_reinspection',
      source_sequence: 2,
    })) as { envelope: Record<string, unknown> };

    const attachRes = (await sdkPartner.submitCausalRoomEvidence(roomId, replacementEmit.envelope)) as {
      verified: boolean;
      room: { selective_evidence: any[]; status: string };
    };
    assert.equal(attachRes.verified, true);
    assert.equal(attachRes.room.status, 'EVIDENCE_SUBMITTED');
    assert.equal(attachRes.room.selective_evidence.length, 2);

    // Propose and resolve room -> emits cryptographically verifiable DecisionReceipt
    const propRes = await fetch(`${BASE_URL}/api/v1/causal-rooms/${encodeURIComponent(roomId)}/propose-resolution`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionHost.token}`,
        'x-tenant-id': sessionHost.tenantId,
      },
      body: JSON.stringify({
        resolution_action: 'REPLACE_EVIDENCE_AND_REISSUE',
        rationale: 'Inspection cleared with signed partner customs certificate',
      }),
    });
    assert.equal(propRes.status, 200);

    const resolved = (await sdkHost.resolveCausalRoom(roomId, 'REPLACE_EVIDENCE_AND_REISSUE')) as {
      resolved: boolean;
      final_receipt: { receipt_id: string };
    };
    assert.equal(resolved.resolved, true);
    assert.ok(resolved.final_receipt.receipt_id);

    const verifiedReceipt = (await sdkHost.verifyReceiptPublic(resolved.final_receipt.receipt_id)) as {
      verified: boolean;
    };
    assert.equal(verifiedReceipt.verified, true);

    // Verify activation telemetry accurately tracks all real conversions
    const journey = await sdkHost.getGrowthJourney();
    assert.ok(journey.activation_metrics);
    assert.ok((journey.activation_metrics?.github_install_to_first_analysis || 0) >= 1);
    assert.ok((journey.activation_metrics?.pr_regression_tests_run || 0) >= 1);
    assert.ok((journey.activation_metrics?.causal_room_invites_opened || 0) >= 1);
    assert.ok((journey.activation_metrics?.invited_orgs_converted || 0) >= 1);
    assert.ok((journey.activation_metrics?.protected_actions_verified || 0) >= 1);
  });

  test('4. GitHub App: RSA JWT signing, Check Run publish, /api/integrations/github/webhook alias, ping event & /auth/github/callback', async () => {
    const { privateKey } = crypto.generateKeyPairSync('rsa', {
      modulusLength: 2048,
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      publicKeyEncoding: { type: 'spki', format: 'pem' },
    });
    const spaceFlattenedPem = privateKey.replace(/\n/g, ' ');

    const ghConfig = getGitHubAppRuntimeConfig({
      GITHUB_APP_ID: '1234567',
      GITHUB_PRIVATE_KEY: spaceFlattenedPem,
      GITHUB_APP_CLIENT_ID: 'Iv1.testclientid123',
      GITHUB_APP_CLIENT_SECRET: 'gh_client_secret_test_value_12345',
      GITHUB_WEBHOOK_SECRET: 'short_wh_sec_12',
    } as unknown as NodeJS.ProcessEnv);

    const readiness = getGitHubAppReadiness(ghConfig);
    assert.equal(readiness.app_id_configured, true);
    assert.equal(readiness.private_key_valid, true);
    assert.equal(readiness.jwt_signing_ready, true);
    assert.equal(readiness.oauth_callback_ready, true);
    assert.equal(readiness.webhook_secret_configured, true);

    const b64Config = getGitHubAppRuntimeConfig({
      GITHUB_APP_ID: '1234567',
      GITHUB_APP_PRIVATE_KEY_BASE64: Buffer.from(privateKey, 'utf8').toString('base64'),
    } as unknown as NodeJS.ProcessEnv);
    assert.equal(getGitHubAppReadiness(b64Config).jwt_signing_ready, true);

    const jwt = createGitHubAppJwt(ghConfig);
    assert.equal(jwt.split('.').length, 3);

    const parsed = parseUnifiedGitDiff({ diffText: '+ const cap = "payment.wire_transfer";' });
    const mapping = mapDiffToCckSurface({ parsed, contracts: [], dependencies: [], policies: [] });
    const sampleReport = buildGitHubChangeImpactReport({
      repository: 'acme/app-check-test',
      prNumber: 77,
      baseSha: 'aaaa1111',
      headSha: 'bbbb2222',
      parsed,
      mapping,
      regressionTests: [],
    });

    const ghApiCalls: string[] = [];
    const mockGhFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      ghApiCalls.push(url);
      if (url.endsWith('/access_tokens')) {
        return new Response(JSON.stringify({ token: 'ghs_inst_mock_token' }), { status: 201 });
      }
      if (url.endsWith('/check-runs')) {
        return new Response(JSON.stringify({ id: 987654, html_url: 'https://github.com/acme/app-check-test/runs/987654' }), {
          status: 201,
        });
      }
      return new Response('{}', { status: 404 });
    };

    const checkPublish = await publishGitHubCheckRun({
      config: ghConfig,
      installationId: 555666,
      repositoryFullName: 'acme/app-check-test',
      report: sampleReport,
      customFetch: mockGhFetch,
    });
    assert.equal(checkPublish.published, true);
    assert.equal(checkPublish.check_run_id, 987654);
    assert.equal(ghApiCalls.length, 2);

    // Live server: /api/v1/github/app/status, /api/integrations/github/webhook alias & /auth/github/callback
    const sess = await createTenantSession(BASE_URL, 'gh-app-alias');
    const appStatusRes = await fetch(`${BASE_URL}/api/v1/github/app/status`, {
      headers: { Authorization: `Bearer ${sess.token}`, 'x-tenant-id': sess.tenantId },
    });
    assert.equal(appStatusRes.status, 200);
    const appStatus = (await appStatusRes.json()) as { webhook_paths: string[]; callback_path: string };
    assert.ok(appStatus.webhook_paths.includes('/api/integrations/github/webhook'));
    assert.equal(appStatus.callback_path, '/auth/github/callback');

    const repo = `acme/alias-webhook-repo-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const whSecret = 'alias_whsec_super_secure_987654';
    const connRes = await fetch(`${BASE_URL}/api/v1/github/connections`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sess.token}`,
        'x-tenant-id': sess.tenantId,
      },
      body: JSON.stringify({
        repository: repo,
        permissions_granted: ['contents:read', 'pull_requests:write', 'checks:write'],
        webhook_secret: whSecret,
      }),
    });
    assert.equal(connRes.status, 201);

    const pingPayload = JSON.stringify({ zen: 'Responsive is better than fast.', hook_id: 42, repository: { full_name: repo } });
    const pingSig = 'sha256=' + crypto.createHmac('sha256', whSecret).update(pingPayload, 'utf8').digest('hex');
    const pingRes = await fetch(`${BASE_URL}/api/integrations/github/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-github-event': 'ping',
        'x-hub-signature-256': pingSig,
      },
      body: pingPayload,
    });
    assert.equal(pingRes.status, 200);
    const pingJson = (await pingRes.json()) as { verified: boolean; event: string };
    assert.equal(pingJson.verified, true);
    assert.equal(pingJson.event, 'ping');

    const cbJsonRes = await fetch(`${BASE_URL}/auth/github/callback?installation_id=445566&setup_action=install&format=json`);
    assert.equal(cbJsonRes.status, 200);
    const cbJson = (await cbJsonRes.json()) as { ok: boolean; status: string; installation_id: string };
    assert.equal(cbJson.ok, true);
    assert.equal(cbJson.status, 'installed_install');
    assert.equal(cbJson.installation_id, '445566');

    const cbRedirectRes = await fetch(`${BASE_URL}/auth/github/callback?installation_id=445566&setup_action=install`, {
      redirect: 'manual',
    });
    assert.equal(cbRedirectRes.status, 302);
    assert.match(cbRedirectRes.headers.get('location') || '', /section=github_impact/);

    // New PR lifecycle helpers: list installed repos, fetch PR files, post & update PR comment
    const helperCalls: Array<{ method: string; url: string }> = [];
    const mockLifecycleFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method || 'GET').toUpperCase();
      helperCalls.push({ method, url });
      if (url.endsWith('/app/installations?per_page=50')) {
        return new Response(JSON.stringify([{ id: 778899, account: { login: 'acme' } }]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/access_tokens')) {
        return new Response(JSON.stringify({ token: 'ghs_lifecycle_tok' }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/installation/repositories')) {
        return new Response(
          JSON.stringify({
            repositories: [{ full_name: 'acme/agent-repo', private: true, default_branch: 'main' }],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/pulls/12')) {
        return new Response(JSON.stringify({ base: { sha: 'base12' }, head: { sha: 'head12' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/pulls/12/files')) {
        return new Response(
          JSON.stringify([
            {
              filename: 'src/payments/transfer.ts',
              patch: '@@ -1,2 +1,3 @@\n+const capability = "payment.wire_transfer";',
            },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/issues/12/comments') && method === 'GET') {
        const hasExisting = helperCalls.some((c) => c.method === 'POST' && c.url.includes('/issues/12/comments'));
        return new Response(
          JSON.stringify(hasExisting ? [{ id: 321, body: '<!-- cck-causal-impact-report -->\nold' }] : []),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/issues/12/comments') && method === 'POST') {
        return new Response(JSON.stringify({ id: 321, html_url: 'https://github.com/acme/agent-repo/pull/12#issuecomment-321' }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/issues/comments/321') && method === 'PATCH') {
        return new Response(JSON.stringify({ id: 321, html_url: 'https://github.com/acme/agent-repo/pull/12#issuecomment-321' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response('{}', { status: 404 });
    };

    const reposList = await listGitHubAppInstallationsAndRepos(ghConfig, mockLifecycleFetch);
    assert.equal(reposList.ok, true);
    assert.equal(reposList.repositories.length, 1);
    assert.equal(reposList.repositories[0].full_name, 'acme/agent-repo');
    assert.equal(reposList.repositories[0].installation_id, '778899');

    const prFiles = await fetchGitHubPullRequestFiles({
      config: ghConfig,
      installationId: 778899,
      repositoryFullName: 'acme/agent-repo',
      prNumber: 12,
      customFetch: mockLifecycleFetch,
    });
    assert.equal(prFiles.ok, true);
    assert.deepEqual(prFiles.changed_files, ['src/payments/transfer.ts']);
    assert.match(prFiles.diff_text, /diff --git a\/src\/payments\/transfer\.ts/);

    const c1 = await postGitHubPullRequestComment({
      config: ghConfig,
      installationId: 778899,
      repositoryFullName: 'acme/agent-repo',
      prNumber: 12,
      markdownBody: 'CCK Report v1',
      customFetch: mockLifecycleFetch,
    });
    assert.equal(c1.posted, true);
    assert.equal(c1.updated, false);

    const c2 = await postGitHubPullRequestComment({
      config: ghConfig,
      installationId: 778899,
      repositoryFullName: 'acme/agent-repo',
      prNumber: 12,
      markdownBody: 'CCK Report v2',
      customFetch: mockLifecycleFetch,
    });
    assert.equal(c2.posted, true);
    assert.equal(c2.updated, true);

    // Webhook: delivery deduplication + skip non-code pull_request action
    const labeledPayload = JSON.stringify({
      action: 'labeled',
      repository: { full_name: repo },
      pull_request: { number: 7 },
    });
    const labeledSig = 'sha256=' + crypto.createHmac('sha256', whSecret).update(labeledPayload, 'utf8').digest('hex');
    const labeledDeliveryId = `deliv-labeled-${Date.now()}-${Math.floor(Math.random() * 10000)}`;
    const labeledRes = await fetch(`${BASE_URL}/api/v1/github/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-github-event': 'pull_request',
        'x-github-delivery': labeledDeliveryId,
        'x-hub-signature-256': labeledSig,
      },
      body: labeledPayload,
    });
    assert.equal(labeledRes.status, 200);
    const labeledJson = (await labeledRes.json()) as { skipped?: boolean };
    assert.equal(labeledJson.skipped, true);

    const dupDelivRes = await fetch(`${BASE_URL}/api/v1/github/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-github-event': 'pull_request',
        'x-github-delivery': labeledDeliveryId,
        'x-hub-signature-256': labeledSig,
      },
      body: labeledPayload,
    });
    assert.equal(dupDelivRes.status, 200);
    const dupDelivJson = (await dupDelivRes.json()) as { duplicate?: boolean };
    assert.equal(dupDelivJson.duplicate, true);
  });
});
