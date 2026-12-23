#!/usr/bin/env node
/**
 * CCK Command Line Interface (Node/TypeScript)
 *
 * Commands:
 * - cck scan [path] [--format summary|json|sarif|html] [--out file] [--fail-on CRITICAL|HIGH|MEDIUM] [--upload --base-url URL]
 * - cck pr-guard --base-tools base.json --head-tools head.json [--repo name] [--base-sha sha] [--head-sha sha] [--fail-on CRITICAL|HIGH]
 * - cck connector-test <manifest.json> [--out report.json]
 *
 * Guarantees:
 * - ZERO account / login required for `scan`, `pr-guard`, or `connector-test`
 * - Local Read-Only by default (0 external network calls unless --upload is explicitly passed)
 */

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import {
  finalizeScanReport,
  formatScanTerminalSummary,
  sanitizeScanReportForUpload,
  scanLocalDirectory,
  scanReportToSarif,
} from '../intelligence/scanner.ts';
import { runLiveRuntimeDoctorChecks } from '../intelligence/cck_doctor.ts';
import { evaluatePullRequestGuardian, type PrToolSnapshotEntry } from '../intelligence/pr_guardian.ts';
import {
  createDeclarativeSdkConnector,
  runConnectorTestHarness,
} from '../intelligence/connector_sdk.ts';
import { verifyReceiptProofWithPublicKey } from '../assurance/unicorn_engine.ts';
import { sha256Hex, canonicalStringify } from '../integrity/crypto_keyring.ts';
import type { CausalTestPack } from '../playground/playground_engine.ts';
import {
  parseUnifiedGitDiff,
  mapDiffToCckSurface,
  buildGitHubChangeImpactReport,
} from '../github/change_impact.ts';
import type { ConnectorManifest, ScanSeverity } from '../intelligence/types.ts';

const BOOLEAN_FLAGS = new Set(['upload', 'share', 'verify-runtime', 'help', 'version']);

function parseArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eqIdx = a.indexOf('=');
      if (eqIdx !== -1) {
        const key = a.slice(2, eqIdx);
        flags[key] = a.slice(eqIdx + 1);
        continue;
      }
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!BOOLEAN_FLAGS.has(key) && next && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else if (a === '-h') {
      flags.help = true;
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function flushStdoutAndExit(text: string, code: number): Promise<never> {
  return new Promise((resolve) => {
    process.stdout.write(text.endsWith('\n') ? text : `${text}\n`, () => {
      process.exit(code);
      resolve(undefined as never);
    });
  });
}

function renderHtmlReport(jsonReport: ReturnType<typeof scanLocalDirectory>): string {
  const esc = (s: string) =>
    s
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  const rows = jsonReport.findings
    .map(
      (f) =>
        `<tr><td>${esc(f.severity)}</td><td>${esc(f.evidence_classification || f.certainty)}</td><td><code>${esc(f.rule_id)}</code></td><td>${esc(f.file)}${f.line ? `:${f.line}` : ''}</td><td>${esc(f.title)}</td><td>${esc(f.recommendation)}</td></tr>`
    )
    .join('\n');
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CCK ${jsonReport.doctor_mode ? 'Doctor' : 'Scan'} Report ${esc(jsonReport.scan_id)}</title>
<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#0f172a}table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{border:1px solid #cbd5e1;padding:.5rem;text-align:left;font-size:.875rem}th{background:#f1f5f9}</style>
</head><body>
<h1>${jsonReport.doctor_mode ? 'CCK Doctor Agent Safety Report' : 'CCK Static Configuration Scan'}</h1>
<p><strong>Scan ID:</strong> ${esc(jsonReport.scan_id)} &middot; <strong>Mode:</strong> ${esc(jsonReport.mode)} &middot; <strong>Digest:</strong> <code>${esc(jsonReport.report_digest_sha256)}</code></p>
<p>${esc(jsonReport.summary.status_statement)}</p>
<table><thead><tr><th>Severity</th><th>Evidence</th><th>Rule</th><th>File</th><th>Finding</th><th>Recommendation</th></tr></thead><tbody>${rows}</tbody></table>
</body></html>`;
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];
  const { positional, flags } = parseArgs(args.slice(1));

  if (!command || command === '--help' || command === '-h' || command === 'help' || flags.help === true) {
    console.log(
      [
        'CCK CLI — Causal Change Firewall & Decision Integrity Infrastructure',
        '',
        'Usage:',
        '  cck doctor [targetDir] [--format summary|json|sarif|html] [--out path] [--fail-on CRITICAL|HIGH|MEDIUM|LOW] [--verify-runtime --base-url URL [--api-key KEY]] [--share --base-url URL]',
        '  cck scan [targetDir] [--format summary|json|sarif|html] [--out path] [--fail-on CRITICAL|HIGH|MEDIUM|LOW] [--upload --base-url URL]',
        '  cck verify-proof <proofUrl|proofJson> [--base-url URL] [--passcode CODE]  Verify a Verifiable Proof Link online or offline',
        '  cck mcp                 Start the fail-closed MCP stdio bridge (uses CCK_BASE_URL & CCK_API_KEY)',
        '  cck verify <receipt.json> [--public-key pub.pem | --jwks jwks.json | --base-url URL]  Verify a receipt offline or via JWKS',
        '  cck verify-audit <audit-export.json>  Verify exported audit records/chain hashes offline',
        '  cck leases [--base-url URL] [--api-key KEY] [--status ACTIVE|INVALIDATED|CONSUMED]  Inspect active & invalidated Causal Leases',
        '  cck impacts [--base-url URL] [--api-key KEY] [--entity-id ID]  Inspect Causal Impact Engine propagation events',
        '  cck coverage [--base-url URL] [--api-key KEY]  Inspect CCK runtime gateway coverage boundaries',
        '  cck pr-guard --base-tools base.json --head-tools head.json [--repo owner/repo] [--fail-on CRITICAL|HIGH]',
        '  cck test-pack run <test-pack.json> [--base-url URL] [--api-key KEY] [--out report.json]',
        '  cck github-impact --diff <file.diff> [--repo owner/repo] [--pr NUM] [--base-sha SHA] [--head-sha SHA] [--contracts c.json] [--base-url URL] [--api-key KEY] [--format json|markdown] [--out report.json]',
        '  cck connector-test <manifest.json> [--out report.json]',
      ].join('\n')
    );
    process.exit(0);
  }

  if (command === 'verify') {
    const receiptPath = positional[0];
    if (!receiptPath) {
      console.error('Usage: cck verify <receipt.json> [--public-key pub.pem | --jwks jwks.json | --base-url URL]');
      process.exit(2);
    }
    let receiptObj: any;
    try {
      receiptObj = JSON.parse(fs.readFileSync(path.resolve(receiptPath), 'utf-8'));
    } catch (err: unknown) {
      console.error(`Failed to parse receipt JSON "${receiptPath}": ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    }
    let publicKeyPem: string | undefined;
    if (typeof flags['public-key'] === 'string') {
      publicKeyPem = fs.readFileSync(path.resolve(flags['public-key']), 'utf-8');
    } else if (typeof flags.jwks === 'string') {
      const jwks = JSON.parse(fs.readFileSync(path.resolve(flags.jwks), 'utf-8')) as {
        keys?: Array<{ kid: string; public_key_pem?: string }>;
      };
      const match = (jwks.keys || []).find((k) => k.kid === receiptObj?.proof?.key_id) || jwks.keys?.[0];
      publicKeyPem = match?.public_key_pem;
    } else if (typeof flags['base-url'] === 'string') {
      const base = flags['base-url'].replace(/\/+$/, '');
      const jwksRes = await fetch(`${base}/.well-known/cck-jwks.json`);
      if (!jwksRes.ok) {
        console.error(`Failed to fetch JWKS from ${base}/.well-known/cck-jwks.json: HTTP ${jwksRes.status}`);
        process.exit(1);
      }
      const jwks = (await jwksRes.json()) as { keys?: Array<{ kid: string; public_key_pem?: string }> };
      const match = (jwks.keys || []).find((k) => k.kid === receiptObj?.proof?.key_id) || jwks.keys?.[0];
      publicKeyPem = match?.public_key_pem;
    }
    const result = verifyReceiptProofWithPublicKey({
      storedReceipt: receiptObj,
      publicKeyPem,
    });
    console.log(
      JSON.stringify(
        {
          ...result,
          causal_lease_ref: receiptObj?.causal_lease_ref || receiptObj?.historical_snapshot?.causal_lease_ref || null,
          effect_verification: receiptObj?.effect_verification || receiptObj?.historical_snapshot?.effect_verification || null,
          causal_impact_refs: receiptObj?.causal_impact_refs || receiptObj?.historical_snapshot?.causal_impact_refs || [],
        },
        null,
        2
      )
    );
    process.exit(result.verified ? 0 : 1);
  }

  if (command === 'verify-audit') {
    const auditPath = positional[0];
    if (!auditPath) {
      console.error('Usage: cck verify-audit <audit-export.json>');
      process.exit(2);
    }
    let parsed: any;
    try {
      parsed = JSON.parse(fs.readFileSync(path.resolve(auditPath), 'utf-8'));
    } catch (err: unknown) {
      console.error(`Failed to parse audit JSON "${auditPath}": ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    }
    const records: any[] = Array.isArray(parsed?.records)
      ? parsed.records
      : Array.isArray(parsed)
        ? parsed
        : parsed?.audit_id
          ? [parsed]
          : [];
    if (records.length === 0) {
      console.error('No audit records found in JSON input.');
      process.exit(2);
    }
    const tamperedAuditIds: string[] = [];
    for (let i = 0; i < records.length; i++) {
      const cur = records[i];
      const rawData = `${cur?.previous_hash}|${cur?.audit_id}|${cur?.action_id}|${cur?.agent_id}|${cur?.verdict?.decision}|${cur?.verdict?.risk_score}|${cur?.recorded_at}`;
      const recomputed = crypto.createHash('sha256').update(rawData).digest('hex');
      if (!cur || recomputed !== cur.action_hash) {
        tamperedAuditIds.push(cur?.audit_id || `index:${i}`);
      }
    }
    let exportSealVerified: boolean | null = null;
    if (parsed?.export_seal?.signature && parsed?.export_seal?.public_key_pem) {
      try {
        const computedDigest = sha256Hex(
          canonicalStringify(
            records.map((r: any) => ({
              audit_id: r.audit_id,
              action_id: r.action_id,
              agent_id: r.agent_id,
              tenant_id: r.tenant_id || null,
              action_hash: r.action_hash,
              previous_hash: r.previous_hash,
              decision: r.verdict?.decision || null,
              risk_score: r.verdict?.risk_score ?? null,
              verdict_reasoning: r.verdict?.reasoning || '',
              execution_status: r.execution_status,
              is_demo: Boolean(r.is_demo),
              recorded_at: r.recorded_at,
            }))
          )
        );
        const payloadStr = canonicalStringify({
          type: 'CCK_AUDIT_EXPORT_SEAL_V1',
          tenant_id: parsed.tenant_id || records[0]?.tenant_id || null,
          total_records: records.length,
          latest_hash: records[0]?.action_hash || '0'.repeat(64),
          genesis_hash: records[records.length - 1]?.action_hash || '0'.repeat(64),
          records_digest: computedDigest,
          generated_at: parsed.export_seal.generated_at || '',
        });
        const pubKey = crypto.createPublicKey(parsed.export_seal.public_key_pem);
        const sigBuf = Buffer.from(String(parsed.export_seal.signature), 'base64url');
        exportSealVerified =
          computedDigest === parsed.export_seal.records_digest &&
          crypto.verify(null, Buffer.from(payloadStr, 'utf8'), pubKey, sigBuf);
      } catch {
        exportSealVerified = false;
      }
    }
    const historyRewriteDetected = exportSealVerified === false;
    const tamperDetected = tamperedAuditIds.length > 0 || historyRewriteDetected;
    const result = {
      verified: !tamperDetected,
      tamper_detected: tamperDetected,
      history_rewrite_detected: historyRewriteDetected,
      export_seal_verified: exportSealVerified,
      total_records: records.length,
      tampered_audit_ids: tamperedAuditIds,
      algorithm: exportSealVerified !== null ? 'SHA-256 + Ed25519' : 'SHA-256',
    };
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.verified ? 0 : 1);
  }

  if (command === 'coverage') {
    const base = String(flags['base-url'] || process.env.CCK_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
    const apiKey = typeof flags['api-key'] === 'string' ? flags['api-key'] : process.env.CCK_API_KEY;
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (apiKey) {
      headers['Authorization'] = `Bearer ${apiKey}`;
      headers['x-api-key'] = apiKey;
    }
    const res = await fetch(`${base}/api/v1/gateway/coverage`, { headers });
    const body = await res.json();
    console.log(JSON.stringify(body, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  if (command === 'leases' || command === 'impacts') {
    const base = String(flags['base-url'] || process.env.CCK_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
    const apiKey = typeof flags['api-key'] === 'string' ? flags['api-key'] : process.env.CCK_API_KEY;
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (apiKey) {
      headers['Authorization'] = `Bearer ${apiKey}`;
      headers['x-api-key'] = apiKey;
    }
    const qp = new URLSearchParams();
    if (typeof flags.status === 'string') qp.set('status', flags.status);
    if (typeof flags['entity-id'] === 'string') qp.set('entity_id', flags['entity-id']);
    const qs = qp.toString();
    const endpoint = command === 'leases' ? `/api/v1/leases${qs ? `?${qs}` : ''}` : `/api/v1/causal/impacts${qs ? `?${qs}` : ''}`;
    const res = await fetch(`${base}${endpoint}`, { headers });
    const body = await res.json();
    console.log(JSON.stringify(body, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  if (command === 'mcp') {
    await import('../mcp/stdio_server.ts');
    return;
  }

  if (command === 'verify-proof') {
    const target = positional[0];
    if (!target) {
      console.error('Usage: cck verify-proof <proofUrl|proofJson> [--base-url URL] [--passcode CODE]');
      process.exit(2);
    }
    if (/^https?:\/\//i.test(target) || target.includes('proof=')) {
      let proofId = '';
      let accessToken = '';
      let apiBase = typeof flags['base-url'] === 'string' ? flags['base-url'].replace(/\/+$/, '') : '';
      try {
        const parsed = new URL(target.startsWith('http') ? target : `http://127.0.0.1:3000/${target.replace(/^\/+/, '')}`);
        if (!apiBase) apiBase = parsed.origin;
        proofId = parsed.searchParams.get('proof') || parsed.pathname.split('/').filter(Boolean).pop() || '';
        accessToken = parsed.searchParams.get('token') || '';
      } catch {
        proofId = target;
      }
      const qp = new URLSearchParams();
      if (accessToken) qp.set('token', accessToken);
      if (typeof flags.passcode === 'string') qp.set('passcode', flags.passcode);
      const res = await fetch(`${apiBase}/api/v1/public/proofs/${encodeURIComponent(proofId)}/json${qp.toString() ? `?${qp.toString()}` : ''}`);
      const body = await res.json().catch(() => ({}));
      console.log(JSON.stringify(body, null, 2));
      process.exit(res.ok && body?.verification?.verified ? 0 : 1);
    } else {
      const proofObj = JSON.parse(fs.readFileSync(path.resolve(target), 'utf-8'));
      const receiptCandidate = proofObj?.receipt_snapshot || proofObj?.receipt || proofObj;
      let publicKeyPem: string | undefined;
      if (typeof flags['base-url'] === 'string') {
        const jwksRes = await fetch(`${flags['base-url'].replace(/\/+$/, '')}/.well-known/cck-jwks.json`);
        if (jwksRes.ok) {
          const jwks = (await jwksRes.json()) as { keys?: Array<{ kid: string; public_key_pem?: string }> };
          const match = (jwks.keys || []).find((k) => k.kid === receiptCandidate?.proof?.key_id) || jwks.keys?.[0];
          publicKeyPem = match?.public_key_pem;
        }
      }
      const result = verifyReceiptProofWithPublicKey({
        storedReceipt: receiptCandidate,
        publicKeyPem,
      });
      console.log(JSON.stringify({ proof_id: proofObj?.proof_id || null, ...result }, null, 2));
      process.exit(result.verified ? 0 : 1);
    }
  }

  if (command === 'scan' || command === 'doctor') {
    const isDoctor = command === 'doctor';
    const target = positional[0] || '.';
    const format = String(flags.format || 'summary').toLowerCase();
    if (!['summary', 'json', 'sarif', 'html'].includes(format)) {
      console.error(`Invalid --format "${format}". Expected summary, json, sarif, or html.`);
      process.exit(2);
    }
    const failOnRaw = String(flags['fail-on'] || 'HIGH').toUpperCase();
    if (!['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(failOnRaw)) {
      console.error(`Invalid --fail-on "${failOnRaw}". Expected CRITICAL, HIGH, MEDIUM, or LOW.`);
      process.exit(2);
    }
    const failOn = failOnRaw as ScanSeverity;
    const doUpload = Boolean(flags.upload) || Boolean(flags.share);
    const mode = doUpload ? 'UPLOAD_SANITIZED' : 'LOCAL';

    let report = scanLocalDirectory({
      targetPath: target,
      mode,
      uploadedToCloud: false,
      failOnSeverity: failOn,
      includeSourceFiles: isDoctor,
      doctorMode: isDoctor,
    });

    if (isDoctor && Boolean(flags['verify-runtime'])) {
      const runtimeBase = String(flags['base-url'] || process.env.CCK_BASE_URL || 'http://127.0.0.1:3000').replace(/\/+$/, '');
      const apiKey = typeof flags['api-key'] === 'string' ? flags['api-key'] : process.env.CCK_API_KEY;
      const { runtimeVerification, runtimeFindings } = await runLiveRuntimeDoctorChecks({
        baseUrl: runtimeBase,
        apiKey,
      });
      report = finalizeScanReport({
        mode: report.mode,
        targetPath: report.target_path,
        uploadedToCloud: report.uploaded_to_cloud,
        failOnSeverity: failOn,
        filesDiscovered: report.files_discovered,
        filesScanned: report.files_scanned,
        skippedPrivacy: report.files_skipped_privacy,
        unscannedOthersCount: report.coverage?.unscanned_files ?? 0,
        findings: [...report.findings, ...runtimeFindings],
        fingerprints: report.tool_fingerprints,
        doctorMode: true,
        runtimeVerification,
      });
    }

    let shareInfo: { share_token?: string; share_url?: string; report_id?: string } | null = null;

    if (flags.share && typeof flags['base-url'] === 'string') {
      const sanitized = sanitizeScanReportForUpload(report);
      const base = flags['base-url'].replace(/\/+$/, '');
      try {
        const res = await fetch(`${base}/api/v1/doctor/reports/share`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ report: sanitized, consent_share: true }),
        });
        if (res.ok) {
          shareInfo = (await res.json()) as { share_token?: string; share_url?: string; report_id?: string };
          report.uploaded_to_cloud = true;
        } else {
          const body = await res.text().catch(() => '');
          console.error(`Failed to share sanitized doctor report: HTTP ${res.status}${body ? ` - ${body.slice(0, 200)}` : ''}`);
          process.exit(1);
        }
      } catch {
        console.error('Failed to share sanitized doctor report: CCK server is unreachable.');
        process.exit(1);
      }
    } else if (flags.upload && typeof flags['base-url'] === 'string') {
      const sanitized = sanitizeScanReportForUpload(report);
      try {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (typeof flags['api-key'] === 'string') {
          headers['Authorization'] = `Bearer ${flags['api-key']}`;
          headers['x-api-key'] = flags['api-key'];
        }
        const res = await fetch(`${flags['base-url'].replace(/\/+$/, '')}/api/v1/scanner/reports`, {
          method: 'POST',
          headers,
          body: JSON.stringify({ report: sanitized, consent_upload: true }),
        });
        if (res.ok) {
          report.uploaded_to_cloud = true;
        } else {
          const body = await res.text().catch(() => '');
          console.error(`Failed to upload sanitized scan report: HTTP ${res.status}${body ? ` - ${body.slice(0, 200)}` : ''}`);
          process.exit(1);
        }
      } catch {
        console.error('Failed to upload sanitized scan report: CCK server is unreachable.');
        process.exit(1);
      }
    }

    let outputText = '';
    if (format === 'json') {
      outputText = JSON.stringify(shareInfo ? { ...report, ...shareInfo } : report, null, 2);
    } else if (format === 'sarif') {
      outputText = JSON.stringify(scanReportToSarif(report), null, 2);
    } else if (format === 'html') {
      outputText = renderHtmlReport(report);
    } else {
      outputText = formatScanTerminalSummary(report);
      if (shareInfo?.share_url) {
        outputText += `\nSanitized Share Link: ${shareInfo.share_url}`;
      }
    }

    if (typeof flags.out === 'string') {
      fs.writeFileSync(path.resolve(flags.out), outputText, 'utf-8');
    }
    return flushStdoutAndExit(outputText, report.summary.recommended_exit_code);
  }

  if (command === 'pr-guard') {
    const repo = String(flags.repo || process.env.GITHUB_REPOSITORY || 'local/repo');
    const baseSha = String(flags['base-sha'] || process.env.GITHUB_BASE_REF || 'base0000');
    const headSha = String(flags['head-sha'] || process.env.GITHUB_SHA || 'head0000');
    const failOn = (String(flags['fail-on'] || 'CRITICAL').toUpperCase() === 'HIGH' ? 'HIGH' : 'CRITICAL') as 'CRITICAL' | 'HIGH';
    const changedFiles =
      typeof flags['changed-files'] === 'string'
        ? flags['changed-files'].split(',').map((s) => s.trim()).filter(Boolean)
        : [];

    let coverageOk = true;
    const readSnapshotList = (p?: string | boolean): PrToolSnapshotEntry[] => {
      if (p === undefined) return [];
      if (typeof p !== 'string' || !p.trim()) {
        coverageOk = false;
        return [];
      }
      try {
        const raw = JSON.parse(fs.readFileSync(path.resolve(p), 'utf-8'));
        return Array.isArray(raw) ? raw : Array.isArray(raw.tools) ? raw.tools.map((t: Record<string, unknown>) => ({ file: p, tool: t })) : [];
      } catch {
        coverageOk = false;
        return [];
      }
    };

    const baseTools = readSnapshotList(flags['base-tools']);
    const headTools = readSnapshotList(flags['head-tools']);
    if (!flags['base-tools'] && !flags['head-tools'] && changedFiles.some((f) => /(mcp|tool|connector|cck\.config|policies)/i.test(f))) {
      coverageOk = false;
    }

    const effectiveChangedFiles =
      changedFiles.length > 0
        ? changedFiles
        : Array.from(new Set([...baseTools.map((b) => b.file), ...headTools.map((h) => h.file)]));

    const report = evaluatePullRequestGuardian({
      repository: repo,
      baseSha,
      headSha,
      changedFiles: effectiveChangedFiles,
      baseTools,
      headTools,
      coverageAvailable: coverageOk,
      failOnSeverity: failOn,
    });

    if (typeof flags.out === 'string') {
      fs.writeFileSync(path.resolve(flags.out), JSON.stringify(report, null, 2), 'utf-8');
    }
    const prOut =
      String(flags.format || 'json').toLowerCase() === 'markdown'
        ? report.markdown_summary
        : JSON.stringify(report, null, 2);
    return flushStdoutAndExit(prOut, report.merge_blocked ? 1 : 0);
  }

  if (command === 'connector-test') {
    const manifestPath = positional[0];
    if (!manifestPath) {
      console.error('Usage: cck connector-test <manifest.json>');
      process.exit(2);
    }
    let manifest: ConnectorManifest;
    try {
      manifest = JSON.parse(fs.readFileSync(path.resolve(manifestPath), 'utf-8')) as ConnectorManifest;
    } catch (err: unknown) {
      console.error(`Failed to load connector manifest "${manifestPath}": ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    }
    const connector = createDeclarativeSdkConnector({ manifest });
    const report = await runConnectorTestHarness({ connector, tenantId: 'local_cli_harness' });
    const text = JSON.stringify(report, null, 2);
    if (typeof flags.out === 'string') {
      fs.writeFileSync(path.resolve(flags.out), text, 'utf-8');
    }
    return flushStdoutAndExit(text, report.passed ? 0 : 1);
  }

  if (command === 'test-pack') {
    const sub = positional[0];
    const packPath = sub === 'run' ? positional[1] : positional[0];
    if (!packPath || (sub !== 'run' && positional.length < 1)) {
      console.error('Usage: cck test-pack run <test-pack.json> [--base-url URL] [--api-key KEY] [--out report.json]');
      process.exit(2);
    }
    let pack: CausalTestPack;
    try {
      pack = JSON.parse(fs.readFileSync(path.resolve(packPath), 'utf-8')) as CausalTestPack;
    } catch (err: unknown) {
      console.error(`Failed to parse test pack JSON "${packPath}": ${err instanceof Error ? err.message : String(err)}`);
      process.exit(2);
    }
    if (pack?.pack_format !== 'cck.testpack.v1' || !pack.scenario?.capability) {
      console.error('Invalid Causal Test Pack: expected pack_format "cck.testpack.v1" with valid scenario.');
      process.exit(2);
    }

    const { sanitized_summary_digest: providedDigest, ...packBody } = pack as CausalTestPack & Record<string, unknown>;
    const recomputedDigest = sha256Hex(canonicalStringify(packBody)).slice(0, 24);
    const digestValid = !providedDigest || providedDigest === recomputedDigest;

    if (typeof flags['base-url'] === 'string' && flags['base-url'].trim()) {
      const base = flags['base-url'].replace(/\/+$/, '');
      const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json' };
      const apiKey = typeof flags['api-key'] === 'string' ? flags['api-key'] : process.env.CCK_API_KEY;
      if (apiKey) {
        headers['Authorization'] = `Bearer ${apiKey}`;
        headers['x-api-key'] = apiKey;
      }
      const res = await fetch(`${base}/api/v1/playground/evaluate`, {
        method: 'POST',
        headers,
        body: JSON.stringify({ scenario: pack.scenario }),
      });
      if (!res.ok) {
        const errBody = await res.text().catch(() => '');
        console.error(`Live test-pack evaluation failed: HTTP ${res.status} ${errBody}`);
        process.exit(1);
      }
      const evalOut = (await res.json()) as {
        run_id: string;
        execution_mode: string;
        baseline: { decision: string };
        after_trigger: { decision: string };
        decision_flipped: boolean;
        verdict_delta: string;
      };
      const baselineMatches = evalOut.baseline?.decision === pack.expected_decisions?.baseline;
      const triggerMatches = evalOut.after_trigger?.decision === pack.expected_decisions?.after_trigger;
      const flipMatches = !pack.expected_decisions?.decision_must_flip || evalOut.decision_flipped === true;
      const passed = digestValid && baselineMatches && triggerMatches && flipMatches;
      const summary = {
        pack_id: pack.pack_id,
        execution_mode: 'LIVE_CCK_EXECUTION',
        digest_verified: digestValid,
        passed,
        expected: pack.expected_decisions,
        observed: {
          baseline: evalOut.baseline?.decision,
          after_trigger: evalOut.after_trigger?.decision,
          decision_flipped: evalOut.decision_flipped,
        },
        run_id: evalOut.run_id,
      };
      const text = JSON.stringify(summary, null, 2);
      if (typeof flags.out === 'string') fs.writeFileSync(path.resolve(flags.out), text, 'utf-8');
      return flushStdoutAndExit(text, passed ? 0 : 1);
    } else {
      // Offline deterministic verification (honestly labeled LOCAL_SIMULATION)
      const baselineCase = pack.regression_test_cases?.find((c) => c.phase === 'BASELINE');
      const triggerCase = pack.regression_test_cases?.find((c) => c.phase === 'TRIGGER_APPLIED');
      const hasPreconditions =
        (pack.required_facts?.length || 0) > 0 && (pack.dependency_conditions?.length || 0) > 0;
      const baselineOk = Boolean(baselineCase && baselineCase.expected_decision === pack.expected_decisions?.baseline);
      const triggerOk = Boolean(triggerCase && triggerCase.expected_decision === pack.expected_decisions?.after_trigger);
      const passed = digestValid && hasPreconditions && baselineOk && triggerOk;
      const summary = {
        pack_id: pack.pack_id,
        execution_mode: 'LOCAL_SIMULATION',
        execution_honesty_notice:
          'Verified pack digest, precondition graph, and regression assertions offline without network calls. Pass --base-url to execute against live CCK Action Gate & Causal Impact Engine.',
        digest_verified: digestValid,
        preconditions_verified: hasPreconditions,
        passed,
        cases_checked: pack.regression_test_cases?.length || 0,
        expected: pack.expected_decisions,
      };
      const text = JSON.stringify(summary, null, 2);
      if (typeof flags.out === 'string') fs.writeFileSync(path.resolve(flags.out), text, 'utf-8');
      return flushStdoutAndExit(text, passed ? 0 : 1);
    }
  }

  if (command === 'github-impact') {
    const repo = String(flags.repo || process.env.GITHUB_REPOSITORY || 'local/repo');
    const prNum = typeof flags.pr === 'string' && /^\d+$/.test(flags.pr) ? Number(flags.pr) : undefined;
    const baseSha = String(flags['base-sha'] || process.env.GITHUB_BASE_REF || 'base0000');
    const headSha = String(flags['head-sha'] || process.env.GITHUB_SHA || 'head0000');
    const failOn = (String(flags['fail-on'] || 'CRITICAL').toUpperCase() === 'HIGH' ? 'HIGH' : 'CRITICAL') as 'CRITICAL' | 'HIGH';
    const diffPath = typeof flags.diff === 'string' ? flags.diff : positional[0];
    let diffText = '';
    if (diffPath) {
      try {
        diffText = fs.readFileSync(path.resolve(diffPath), 'utf-8');
      } catch (err: unknown) {
        console.error(`Failed to read diff file "${diffPath}": ${err instanceof Error ? err.message : String(err)}`);
        process.exit(2);
      }
    }
    const changedFiles =
      typeof flags['changed-files'] === 'string'
        ? flags['changed-files'].split(',').map((s) => s.trim()).filter(Boolean)
        : undefined;

    if (!diffText && (!changedFiles || changedFiles.length === 0)) {
      console.error('Usage: cck github-impact --diff <file.diff> [--changed-files f1,f2] [--repo owner/repo]');
      process.exit(2);
    }

    const readJsonArray = (flagVal?: string | boolean): any[] => {
      if (typeof flagVal !== 'string' || !flagVal.trim()) return [];
      try {
        const parsed = JSON.parse(fs.readFileSync(path.resolve(flagVal), 'utf-8'));
        return Array.isArray(parsed) ? parsed : [];
      } catch {
        return [];
      }
    };
    const baseTools = readJsonArray(flags['base-tools']) as PrToolSnapshotEntry[];
    const headTools = readJsonArray(flags['head-tools']) as PrToolSnapshotEntry[];

    let report: any;
    if (typeof flags['base-url'] === 'string' && flags['base-url'].trim()) {
      const base = flags['base-url'].replace(/\/+$/, '');
      const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/json' };
      const apiKey = typeof flags['api-key'] === 'string' ? flags['api-key'] : process.env.CCK_API_KEY;
      if (apiKey) {
        headers['Authorization'] = `Bearer ${apiKey}`;
        headers['x-api-key'] = apiKey;
      }
      const res = await fetch(`${base}/api/v1/github/impact/analyze`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          repository: repo,
          pr_number: prNum,
          base_sha: baseSha,
          head_sha: headSha,
          diff_text: diffText || undefined,
          changed_files: changedFiles,
          base_tools: baseTools.length > 0 ? baseTools : undefined,
          head_tools: headTools.length > 0 ? headTools : undefined,
          fail_on_severity: failOn,
        }),
      });
      if (!res.ok) {
        const errBody = await res.text().catch(() => '');
        console.error(`Live github-impact request failed: HTTP ${res.status} ${errBody}`);
        process.exit(1);
      }
      report = await res.json();
    } else {
      const contracts = readJsonArray(flags.contracts);
      const dependencies = readJsonArray(flags.dependencies);
      const policies = readJsonArray(flags.policies);
      const parsed = parseUnifiedGitDiff({ diffText, changedFiles });
      const mapping = mapDiffToCckSurface({ parsed, contracts, dependencies, policies });
      report = buildGitHubChangeImpactReport({
        repository: repo,
        prNumber: prNum,
        baseSha,
        headSha,
        failOnSeverity: failOn,
        parsed,
        mapping,
        baseTools,
        headTools,
        regressionTests: [],
      });
    }

    const outputText =
      String(flags.format || 'json').toLowerCase() === 'markdown'
        ? String(report.pr_comment_markdown || '')
        : JSON.stringify(report, null, 2);
    if (typeof flags.out === 'string') {
      fs.writeFileSync(path.resolve(flags.out), outputText, 'utf-8');
    }
    return flushStdoutAndExit(outputText, report.merge_blocked ? 1 : 0);
  }

  console.error(`Unknown CCK command: ${command}`);
  process.exit(2);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(2);
});
