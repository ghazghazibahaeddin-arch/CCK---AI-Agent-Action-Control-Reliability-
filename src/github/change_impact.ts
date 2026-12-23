import crypto from 'crypto';
import { sha256Hex, canonicalStringify } from '../integrity/crypto_keyring.ts';
import { sanitizePublicValue, redactSensitiveText } from '../integrity/causal_exchange.ts';
import { evaluatePullRequestGuardian, type PrToolSnapshotEntry } from '../intelligence/pr_guardian.ts';
import type { ActionContractRecord } from '../assurance/types.ts';

export const GITHUB_REQUIRED_LEAST_PRIVILEGE = [
  'contents:read',
  'pull_requests:write',
  'checks:write',
] as const;

export const OVERPRIVILEGED_PERMISSIONS = [
  'contents:write',
  'administration:write',
  'secrets:read',
  'secrets:write',
  'repo:admin',
  'delete_repo',
];

export interface GitHubConnectionRecord {
  connection_id: string;
  tenant_id: string;
  repository: string;
  installation_id?: string;
  permissions_granted: string[];
  least_privilege_verified: boolean;
  permission_warnings: string[];
  fail_on_severity: 'CRITICAL' | 'HIGH';
  webhook_secret_configured: boolean;
  webhook_secret_ciphertext?: string;
  webhook_secret_hint?: string;
  last_analyzed_at?: string;
  total_prs_analyzed: number;
  created_at: string;
}

export interface ParsedDiffArtifact {
  changed_files: string[];
  extracted_fields: string[];
  extracted_capabilities: string[];
  extracted_tools: string[];
  extracted_endpoints: string[];
  contract_like_files: string[];
  source_code_files: string[];
  unmapped_source_files: string[];
  beneficiary_or_destination_touched: boolean;
  payment_or_refund_touched: boolean;
  approval_or_policy_touched: boolean;
  added_lines_count: number;
  removed_lines_count: number;
}

export interface TargetedRegressionResult {
  test_id: string;
  name: string;
  capability: string;
  expected_decision: string;
  actual_decision: string;
  passed: boolean;
  execution_mode: 'LIVE_CCK_EXECUTION' | 'LOCAL_SIMULATION';
  detail: string;
}

export interface AffectedProtectedAction {
  capability: string;
  source: 'EFFECT_CONTRACT' | 'DEPENDENCY_GRAPH' | 'POLICY_RULE' | 'TOOL_MANIFEST';
  contract_id?: string;
  dep_id?: string;
  rule_id?: string;
  impact_reason: string;
  invalidated_assumptions: string[];
  needs_review: boolean;
}

export interface GitHubChangeImpactReport {
  impact_report_id: string;
  share_token?: string;
  tenant_id?: string;
  repository: string;
  pr_number?: number;
  base_sha: string;
  head_sha: string;
  execution_mode: 'STATIC_AND_ISOLATED_CCK';
  ci_conclusion: 'success' | 'failure' | 'neutral' | 'action_required';
  verdict: 'PASS' | 'WARN' | 'BLOCK' | 'UNKNOWN';
  merge_blocked: boolean;
  coverage_status: 'MAPPED' | 'PARTIAL' | 'UNKNOWN';
  what_changed: ParsedDiffArtifact;
  affected_protected_actions: AffectedProtectedAction[];
  invalidated_assumptions: string[];
  contracts_and_policies_needing_review: Array<{
    kind: 'CONTRACT' | 'POLICY' | 'DEPENDENCY' | 'TOOL';
    id: string;
    name: string;
    reason: string;
  }>;
  unmapped_changes: Array<{
    file: string;
    status: 'UNKNOWN' | 'UNANALYZED';
    reason: string;
  }>;
  regression_tests: TargetedRegressionResult[];
  required_fixes: string[];
  pr_comment_markdown: string;
  check_run_payload: {
    name: string;
    head_sha: string;
    status: 'completed';
    conclusion: 'success' | 'failure' | 'neutral' | 'action_required';
    output: {
      title: string;
      summary: string;
      text: string;
    };
  };
  guardian_report_digest?: string;
  sanitized_share_url?: string;
  report_digest_sha256: string;
  created_at: string;
}

function deriveSecretKey(masterSecret: string): Buffer {
  return crypto.createHash('sha256').update(`cck-gh-secret-wrap:${masterSecret}`).digest();
}

export function encryptGitHubWebhookSecret(rawSecret: string, masterSecret: string): string {
  const key = deriveSecretKey(masterSecret);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(rawSecret, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${enc.toString('base64url')}`;
}

export function decryptGitHubWebhookSecret(ciphertext: string, masterSecret: string): string | null {
  try {
    const parts = ciphertext.split('.');
    if (parts.length !== 3) return null;
    const key = deriveSecretKey(masterSecret);
    const iv = Buffer.from(parts[0], 'base64url');
    const tag = Buffer.from(parts[1], 'base64url');
    const data = Buffer.from(parts[2], 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

export function verifyGitHubWebhookSignature(params: {
  rawBody: Buffer | string;
  signatureHeader?: string;
  webhookSecret?: string | null;
}): { ok: boolean; code: string; reason: string } {
  const { rawBody, signatureHeader, webhookSecret } = params;
  if (!webhookSecret || !webhookSecret.trim()) {
    return {
      ok: false,
      code: 'GITHUB_WEBHOOK_SECRET_NOT_CONFIGURED',
      reason: 'GitHub webhook signature verification failed closed: no webhook secret is configured for this repository.',
    };
  }
  if (!signatureHeader || !signatureHeader.startsWith('sha256=')) {
    return {
      ok: false,
      code: 'MISSING_OR_MALFORMED_SIGNATURE',
      reason: 'X-Hub-Signature-256 header with sha256= HMAC digest is required.',
    };
  }
  const providedHex = signatureHeader.slice('sha256='.length).trim();
  const payloadBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(rawBody, 'utf8');
  const expectedHex = crypto.createHmac('sha256', webhookSecret.trim()).update(payloadBuf).digest('hex');

  const a = Buffer.from(providedHex, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length || a.length === 0 || !crypto.timingSafeEqual(a, b)) {
    return {
      ok: false,
      code: 'INVALID_GITHUB_SIGNATURE',
      reason: 'X-Hub-Signature-256 HMAC verification failed.',
    };
  }
  return { ok: true, code: 'VERIFIED', reason: 'GitHub webhook HMAC-SHA256 signature verified.' };
}

export function evaluateLeastPrivilegePermissions(granted: string[]): {
  least_privilege_verified: boolean;
  warnings: string[];
} {
  const clean = granted.map((g) => g.trim()).filter(Boolean);
  const warnings: string[] = [];
  for (const perm of clean) {
    if (OVERPRIVILEGED_PERMISSIONS.some((op) => perm.toLowerCase() === op || perm.toLowerCase().includes('admin'))) {
      warnings.push(`Over-privileged permission "${perm}" granted; CCK only requires contents:read, pull_requests:write, checks:write.`);
    }
  }
  return {
    least_privilege_verified: warnings.length === 0,
    warnings,
  };
}

export function parseUnifiedGitDiff(params: {
  diffText?: string;
  changedFiles?: string[];
}): ParsedDiffArtifact {
  const diffText = String(params.diffText || '');
  const fileSet = new Set<string>((params.changedFiles || []).map((f) => f.trim()).filter(Boolean));
  const fieldSet = new Set<string>();
  const capSet = new Set<string>();
  const toolSet = new Set<string>();
  const endpointSet = new Set<string>();

  let addedLines = 0;
  let removedLines = 0;
  let beneficiaryTouched = false;
  let paymentTouched = false;
  let approvalTouched = false;

  const lines = diffText.split(/\r?\n/);
  for (const line of lines) {
    const fileMatch = line.match(/^(?:diff --git a\/.+ b\/|\+\+\+ b\/|--- a\/)(.+)$/);
    if (fileMatch && fileMatch[1] && fileMatch[1] !== '/dev/null') {
      fileSet.add(fileMatch[1].trim());
      continue;
    }

    const isChangeLine = (line.startsWith('+') && !line.startsWith('+++')) || (line.startsWith('-') && !line.startsWith('---'));
    if (!isChangeLine) continue;
    if (line.startsWith('+')) addedLines += 1;
    else removedLines += 1;

    // Capabilities like payment.wire_transfer, logistics.ship_order, crm.account.update, etc.
    const capMatches = line.match(/\b(?:payment|payments|logistics|warehouse|infra|crm|partner|fx)\.[a-z0-9_]+\b/gi) || [];
    capMatches.forEach((c) => capSet.add(c.toLowerCase()));

    // JSON/Schema/Code fields
    const fieldMatches = line.match(/["']?([a-zA-Z_][a-zA-Z0-9_]{2,})["']?\s*[:=]/g) || [];
    for (const fm of fieldMatches) {
      const cleanField = fm.replace(/["':=\s]/g, '');
      if (cleanField && !['const', 'let', 'var', 'return', 'import', 'export', 'function'].includes(cleanField)) {
        fieldSet.add(cleanField);
      }
    }

    // Tool names
    const toolMatch = line.match(/"(?:tool_id|name)"\s*:\s*"([^"]+)"/);
    if (toolMatch?.[1]) toolSet.add(toolMatch[1]);

    // Endpoints
    const urlMatches = line.match(/https?:\/\/[^\s"'`]+/g) || [];
    urlMatches.forEach((u) => endpointSet.add(redactSensitiveText(u)));

    if (/beneficiary|iban|destination|recipient|routing_number|account_number/i.test(line)) {
      beneficiaryTouched = true;
      fieldSet.add('beneficiary');
    }
    if (/refund|charge|payout|wire|payment|amount_usd|spending_ceiling/i.test(line)) {
      paymentTouched = true;
    }
    if (/approval|require_approval|mandate|delegation|ttl|max_age/i.test(line)) {
      approvalTouched = true;
    }
  }

  const changedFiles = Array.from(fileSet);
  const contractLikeFiles = changedFiles.filter((f) =>
    /(mcp|tool|connector|contract|cck\.config|policy|policies|manifest|workflow)/i.test(f)
  );
  const sourceCodeFiles = changedFiles.filter((f) =>
    /\.(ts|tsx|js|jsx|mjs|cjs|py|go|rs|java)$/i.test(f)
  );

  // If arbitrary source files have zero matched CCK capabilities/fields, mark them unmapped
  const unmappedSourceFiles = changedFiles.filter(
    (f) => !contractLikeFiles.includes(f) && capSet.size === 0 && !beneficiaryTouched && !paymentTouched && !approvalTouched
  );

  return {
    changed_files: changedFiles,
    extracted_fields: Array.from(fieldSet).slice(0, 40),
    extracted_capabilities: Array.from(capSet),
    extracted_tools: Array.from(toolSet),
    extracted_endpoints: Array.from(endpointSet),
    contract_like_files: contractLikeFiles,
    source_code_files: sourceCodeFiles,
    unmapped_source_files: unmappedSourceFiles,
    beneficiary_or_destination_touched: beneficiaryTouched,
    payment_or_refund_touched: paymentTouched,
    approval_or_policy_touched: approvalTouched,
    added_lines_count: addedLines,
    removed_lines_count: removedLines,
  };
}

export function mapDiffToCckSurface(params: {
  parsed: ParsedDiffArtifact;
  contracts: ActionContractRecord[];
  dependencies: Array<{ dep_id: string; action_capability: string; required_fact_entity: string; required_fact_field: string; max_age_seconds: number }>;
  policies: Array<{ rule_id: string; name: string; capability_pattern: string; action_effect: string; is_active?: boolean }>;
}): {
  affected_actions: AffectedProtectedAction[];
  review_targets: GitHubChangeImpactReport['contracts_and_policies_needing_review'];
  invalidated_assumptions: string[];
  unmapped_changes: GitHubChangeImpactReport['unmapped_changes'];
} {
  const { parsed, contracts, dependencies, policies } = params;
  const affected: AffectedProtectedAction[] = [];
  const reviewTargets: GitHubChangeImpactReport['contracts_and_policies_needing_review'] = [];
  const invalidatedAssumptions: string[] = [];

  const capMatchesText = (cap: string): boolean => {
    const lc = cap.toLowerCase();
    if (parsed.extracted_capabilities.some((ec) => lc === ec || lc.startsWith(ec.split('.')[0]))) return true;
    if (parsed.beneficiary_or_destination_touched && /wire|transfer|payout|payment/.test(lc)) return true;
    if (parsed.payment_or_refund_touched && /payment|refund|charge|wire|payout/.test(lc)) return true;
    return false;
  };

  for (const contract of contracts) {
    const allowedParams: string[] = Array.isArray(contract.permitted_scope)
      ? contract.permitted_scope
      : (contract.permitted_scope?.allowed_parameters ?? []);
    const fieldOverlap = parsed.extracted_fields.filter(
      (fld) =>
        (contract.required_evidence || []).some((ev) => ev.toLowerCase().includes(fld.toLowerCase())) ||
        allowedParams.some((p: string) => p.toLowerCase() === fld.toLowerCase())
    );
    const matchesContract =
      capMatchesText(contract.action_capability) ||
      fieldOverlap.length > 0 ||
      parsed.changed_files.some((f) => f.toLowerCase().includes(contract.action_capability.replace('.', '_')));

    if (!matchesContract) continue;

    const reasons: string[] = [];
    const assumptions: string[] = [];
    if (capMatchesText(contract.action_capability)) {
      reasons.push(`Changed PR symbols touch capability "${contract.action_capability}"`);
    }
    if (fieldOverlap.length > 0) {
      reasons.push(`Changed field(s) overlap contract scope/evidence: ${fieldOverlap.join(', ')}`);
      assumptions.push(`Required evidence / parameter contract assumptions for [${fieldOverlap.join(', ')}] may have shifted`);
    }
    if (parsed.beneficiary_or_destination_touched && /beneficiary|destination|wire|payout|transfer/i.test(contract.action_capability + ' ' + JSON.stringify(contract.permitted_scope || {}))) {
      assumptions.push('Approved destination / beneficiary binding requires post-change regression check');
    }

    affected.push({
      capability: contract.action_capability,
      source: 'EFFECT_CONTRACT',
      contract_id: contract.contract_id,
      impact_reason: reasons.join('; '),
      invalidated_assumptions: assumptions,
      needs_review: true,
    });
    reviewTargets.push({
      kind: 'CONTRACT',
      id: contract.contract_id,
      name: contract.name,
      reason: reasons.join('; '),
    });
    assumptions.forEach((a) => invalidatedAssumptions.push(a));
  }

  for (const dep of dependencies) {
    const fieldHit = parsed.extracted_fields.some(
      (fld) => fld.toLowerCase() === dep.required_fact_field.toLowerCase()
    );
    if (!capMatchesText(dep.action_capability) && !fieldHit) continue;
    if (!affected.some((a) => a.capability === dep.action_capability && a.dep_id === dep.dep_id)) {
      const reason = `Dependency binds ${dep.action_capability} to ${dep.required_fact_entity}.${dep.required_fact_field} (max_age=${dep.max_age_seconds}s)`;
      affected.push({
        capability: dep.action_capability,
        source: 'DEPENDENCY_GRAPH',
        dep_id: dep.dep_id,
        impact_reason: reason,
        invalidated_assumptions: [`Freshness assumption on ${dep.required_fact_entity}.${dep.required_fact_field} requires validation`],
        needs_review: true,
      });
      reviewTargets.push({
        kind: 'DEPENDENCY',
        id: dep.dep_id,
        name: `${dep.action_capability} -> ${dep.required_fact_field}`,
        reason,
      });
      invalidatedAssumptions.push(`Dependency precondition ${dep.required_fact_entity}.${dep.required_fact_field} requires check`);
    }
  }

  for (const pol of policies) {
    if (pol.is_active === false) continue;
    const prefix = pol.capability_pattern.replace('*', '').toLowerCase();
    const matched =
      (prefix && parsed.extracted_capabilities.some((c) => c.startsWith(prefix))) ||
      (parsed.approval_or_policy_touched && /approval|limit|refund|wire/i.test(pol.name)) ||
      (parsed.payment_or_refund_touched && /payment|refund|wire|budget|payout/i.test(pol.name + ' ' + pol.capability_pattern));
    if (!matched) continue;
    reviewTargets.push({
      kind: 'POLICY',
      id: pol.rule_id,
      name: pol.name,
      reason: `Policy rule (${pol.capability_pattern} -> ${pol.action_effect}) intersects PR changes`,
    });
  }

  const unmappedChanges: GitHubChangeImpactReport['unmapped_changes'] = parsed.unmapped_source_files.map((file) => ({
    file,
    status: 'UNKNOWN',
    reason: 'No Effect Contract, Dependency Graph node, or MCP/tool manifest maps to symbols in this file; impact cannot be statically proven.',
  }));

  return {
    affected_actions: affected,
    review_targets: reviewTargets,
    invalidated_assumptions: Array.from(new Set(invalidatedAssumptions)),
    unmapped_changes: unmappedChanges,
  };
}

export function buildGitHubChangeImpactReport(params: {
  tenantId?: string;
  repository: string;
  prNumber?: number;
  baseSha: string;
  headSha: string;
  failOnSeverity?: 'CRITICAL' | 'HIGH';
  parsed: ParsedDiffArtifact;
  mapping: ReturnType<typeof mapDiffToCckSurface>;
  baseTools?: PrToolSnapshotEntry[];
  headTools?: PrToolSnapshotEntry[];
  regressionTests: TargetedRegressionResult[];
  shareToken?: string;
}): GitHubChangeImpactReport {
  const {
    tenantId,
    repository,
    prNumber,
    baseSha,
    headSha,
    failOnSeverity = 'CRITICAL',
    parsed,
    mapping,
    baseTools = [],
    headTools = [],
    regressionTests,
    shareToken,
  } = params;

  const hasToolManifestDiff =
    baseTools.length > 0 ||
    headTools.length > 0 ||
    parsed.contract_like_files.some((f) => /(mcp|tool|connector)/i.test(f));

  let guardianDigest: string | undefined;
  let guardianBlocked = false;
  const guardianFixes: string[] = [];

  if (hasToolManifestDiff && (baseTools.length > 0 || headTools.length > 0)) {
    const guardian = evaluatePullRequestGuardian({
      tenantId,
      repository,
      prNumber,
      baseSha,
      headSha,
      changedFiles: parsed.changed_files,
      baseTools,
      headTools,
      coverageAvailable: true,
      failOnSeverity,
    });
    guardianDigest = guardian.report_digest_sha256;
    guardianBlocked = guardian.merge_blocked;
    for (const f of guardian.findings) {
      guardianFixes.push(`${f.rule_id}: ${f.recommendation}`);
    }
    for (const tf of guardian.tool_fingerprint_changes) {
      mapping.review_targets.push({
        kind: 'TOOL',
        id: tf.tool_id,
        name: tf.tool_id,
        reason: `Tool drift ${(tf.drift_types || []).join(', ')} (${tf.drift_severity})`,
      });
    }
  }

  const failedRegressions = regressionTests.filter((t) => !t.passed);
  const hasMappedFindings = mapping.affected_actions.length > 0 || mapping.review_targets.length > 0 || regressionTests.length > 0;
  const hasUnmapped = mapping.unmapped_changes.length > 0;

  let coverageStatus: GitHubChangeImpactReport['coverage_status'] = 'MAPPED';
  if (!hasMappedFindings && hasUnmapped) {
    coverageStatus = 'UNKNOWN';
  } else if (hasMappedFindings && hasUnmapped) {
    coverageStatus = 'PARTIAL';
  }

  let verdict: GitHubChangeImpactReport['verdict'] = 'PASS';
  let mergeBlocked = false;
  let ciConclusion: GitHubChangeImpactReport['ci_conclusion'] = 'success';

  if (failedRegressions.length > 0 || guardianBlocked) {
    verdict = 'BLOCK';
    mergeBlocked = true;
    ciConclusion = 'failure';
  } else if (coverageStatus === 'UNKNOWN') {
    verdict = 'UNKNOWN';
    mergeBlocked = false;
    ciConclusion = 'neutral';
  } else if (mapping.affected_actions.length > 0 || coverageStatus === 'PARTIAL') {
    verdict = 'WARN';
    mergeBlocked = false;
    ciConclusion = 'action_required';
  }

  const requiredFixes: string[] = [...guardianFixes];
  if (failedRegressions.length > 0) {
    for (const fr of failedRegressions) {
      requiredFixes.push(`Fix failed causal regression "${fr.name}": expected ${fr.expected_decision}, got ${fr.actual_decision}.`);
    }
  }
  if (mapping.affected_actions.length > 0) {
    requiredFixes.push(
      `Review ${mapping.affected_actions.length} affected Effect Contract(s)/dependency condition(s) before merge.`
    );
  }
  if (hasUnmapped) {
    requiredFixes.push(
      `Map or explicitly waive ${mapping.unmapped_changes.length} unanalyzed file(s) with no matching Effect Contract or Dependency Graph binding.`
    );
  }

  const sanitizedShareUrl = shareToken ? `/?impact=${shareToken}` : undefined;
  const prLines = [
    `### CCK Change Impact Report — Verdict: **${verdict}** (\`${ciConclusion}\`)`,
    `- **Repository**: \`${redactSensitiveText(repository)}\`${prNumber ? ` (#${prNumber})` : ''}`,
    `- **Commit Range**: \`${baseSha.slice(0, 8)}..${headSha.slice(0, 8)}\``,
    `- **Coverage Status**: \`${coverageStatus}\``,
    `- **Affected Protected Actions**: ${mapping.affected_actions.length}`,
    ...(mapping.affected_actions.slice(0, 6).map(
      (a) => `  - \`${a.capability}\`: ${redactSensitiveText(a.impact_reason)}`
    )),
    `- **Causal Regression Tests**: ${regressionTests.filter((t) => t.passed).length}/${regressionTests.length} passed`,
    ...(unmappedSection(mapping.unmapped_changes)),
    ...(requiredFixes.length > 0 ? ['', '**Required / Recommended Fixes**', ...requiredFixes.map((f) => `- ${redactSensitiveText(f)}`)] : []),
    ...(sanitizedShareUrl ? ['', `Sanitized Evidence Link: \`${sanitizedShareUrl}\``] : []),
  ];

  const markdown = prLines.join('\n');
  const nowIso = new Date().toISOString();
  const reportId = `imp-pr-${crypto.randomUUID().slice(0, 10)}`;

  const partial = {
    impact_report_id: reportId,
    ...(shareToken ? { share_token: shareToken } : {}),
    tenant_id: tenantId,
    repository: redactSensitiveText(repository),
    pr_number: prNumber,
    base_sha: baseSha,
    head_sha: headSha,
    execution_mode: 'STATIC_AND_ISOLATED_CCK' as const,
    ci_conclusion: ciConclusion,
    verdict,
    merge_blocked: mergeBlocked,
    coverage_status: coverageStatus,
    what_changed: sanitizePublicValue(parsed) as ParsedDiffArtifact,
    affected_protected_actions: sanitizePublicValue(mapping.affected_actions) as AffectedProtectedAction[],
    invalidated_assumptions: mapping.invalidated_assumptions.map(redactSensitiveText),
    contracts_and_policies_needing_review: sanitizePublicValue(mapping.review_targets) as GitHubChangeImpactReport['contracts_and_policies_needing_review'],
    unmapped_changes: mapping.unmapped_changes,
    regression_tests: regressionTests,
    required_fixes: requiredFixes.map(redactSensitiveText),
    pr_comment_markdown: markdown,
    check_run_payload: {
      name: 'CCK Causal Change Impact',
      head_sha: headSha,
      status: 'completed' as const,
      conclusion: ciConclusion,
      output: {
        title: `CCK Impact: ${verdict} (${mapping.affected_actions.length} affected action(s), ${regressionTests.filter((t) => t.passed).length}/${regressionTests.length} regression tests passed)`,
        summary: markdown,
        text: `Coverage=${coverageStatus}. Unmapped files=${mapping.unmapped_changes.length}.`,
      },
    },
    ...(guardianDigest ? { guardian_report_digest: guardianDigest } : {}),
    ...(sanitizedShareUrl ? { sanitized_share_url: sanitizedShareUrl } : {}),
    created_at: nowIso,
  };

  return {
    ...partial,
    report_digest_sha256: sha256Hex(canonicalStringify(partial)),
  };
}

function unmappedSection(unmapped: GitHubChangeImpactReport['unmapped_changes']): string[] {
  if (unmapped.length === 0) return [];
  return [
    `- **Unmapped / Unknown Changes**: ${unmapped.length} file(s)`,
    ...unmapped.slice(0, 5).map((u) => `  - \`${redactSensitiveText(u.file)}\` (\`${u.status}\`): ${u.reason}`),
  ];
}
