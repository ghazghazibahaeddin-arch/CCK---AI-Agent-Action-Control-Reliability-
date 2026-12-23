/**
 * CCK Doctor — Free Agent Safety & Causal Continuity Scanner
 *
 * Inspects source code (.ts, .tsx, .js, .jsx, .mjs, .cjs, .py) and configuration files
 * (mcp.json, tools.json, connector.manifest.json, cck.config.*, package.json, pyproject.toml)
 * to identify:
 * - Actions bypassing CCK
 * - MCP and SDK integration errors
 * - Missing authentication and permission checks
 * - Unprotected external mutations
 * - Missing facts, evidence, contracts, and dependencies
 * - Invalid or outdated CCK configurations
 * - Dangerous execution paths and retry behavior
 *
 * Strictly separates:
 * - DETECTED: Directly observed in parsed configuration or AST/source syntax
 * - INFERRED: Heuristic pattern indicating likely gap pending runtime/context check
 * - DYNAMICALLY_VERIFIED: Verified against a live running CCK instance
 */

import crypto from 'crypto';
import path from 'path';
import type {
  DoctorEvidenceClassification,
  DoctorFindingCategory,
  DoctorOnboardingStep,
  DoctorRuntimeVerificationReport,
  ScanReport,
  ScannerFinding,
  ScanSeverity,
} from './types.ts';

export const CCK_DOCTOR_VERSION = '0.4.0-doctor';

const INLINE_SECRET_REGEX =
  /(sk_live_[A-Za-z0-9_-]{10,}|cck_live_[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

export function isSourceCodeFilename(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    lower.endsWith('.ts') ||
    lower.endsWith('.tsx') ||
    lower.endsWith('.js') ||
    lower.endsWith('.jsx') ||
    lower.endsWith('.mjs') ||
    lower.endsWith('.cjs') ||
    lower.endsWith('.py')
  );
}

export function redactDoctorText(raw: string): string {
  return String(raw || '')
    .replace(INLINE_SECRET_REGEX, '[REDACTED_SECRET]')
    .replace(/(Bearer\s+)[A-Za-z0-9._-]+/gi, '$1[REDACTED]')
    .replace(/(api[_-]?key|secret|token|password)\s*[:=]\s*['"][^'"]+['"]/gi, '$1="[REDACTED]"')
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[REDACTED_EMAIL]')
    .replace(/tenant_[A-Za-z0-9_-]+/g, '[REDACTED_TENANT]');
}

function addDoctorFinding(
  findings: ScannerFinding[],
  params: {
    rule_id: string;
    severity: ScanSeverity;
    classification: DoctorEvidenceClassification;
    category: DoctorFindingCategory;
    file: string;
    line?: number;
    location?: string;
    title: string;
    description: string;
    evidence: string;
    snippet?: string;
    recommendation: string;
    onboarding_action: string;
    confidence: number;
    limitation: string;
  }
) {
  findings.push({
    finding_id: `doc-${crypto.randomUUID().slice(0, 8)}`,
    rule_id: params.rule_id,
    severity: params.severity,
    certainty: params.classification === 'INFERRED' ? 'POTENTIAL' : 'CONFIRMED',
    evidence_classification: params.classification,
    category: params.category,
    file: params.file,
    line: params.line,
    location: params.location || (params.line ? `line:${params.line}` : undefined),
    title: params.title,
    description: params.description,
    evidence: redactDoctorText(params.evidence),
    snippet: params.snippet ? redactDoctorText(params.snippet).slice(0, 220) : undefined,
    recommendation: params.recommendation,
    onboarding_action: params.onboarding_action,
    confidence: params.confidence,
    limitation: params.limitation,
    scanner_version: CCK_DOCTOR_VERSION,
  });
}

export interface SourceInspectionStats {
  cckReferencedInProject: boolean;
  contractsOrFootprintReferenced: boolean;
  factsOrDepsReferenced: boolean;
  protectedPathsDetected: number;
  unprotectedPathsDetected: number;
  mutationSitesDetected: number;
}

export function createEmptySourceStats(): SourceInspectionStats {
  return {
    cckReferencedInProject: false,
    contractsOrFootprintReferenced: false,
    factsOrDepsReferenced: false,
    protectedPathsDetected: 0,
    unprotectedPathsDetected: 0,
    mutationSitesDetected: 0,
  };
}

export function inspectSourceFileWithDoctor(params: {
  relFile: string;
  content: string;
  findings: ScannerFinding[];
  stats: SourceInspectionStats;
}) {
  const { relFile, content, findings, stats } = params;
  const lines = content.split(/\r?\n/);

  const hasCckWrapperInFile =
    /\b(withCCKGuard|with_cck_guard|cck_protect|CCKClient|CCKOpenAIGuard|evaluateAction|executeViaGateway|mcpGatewayCall|cck_evaluate_action)\b/.test(
      content
    ) || /\/api\/v1\/(actions\/evaluate|gateway\/execute|mcp\/gateway\/invoke)\b/.test(content);

  if (hasCckWrapperInFile) {
    stats.cckReferencedInProject = true;
  }
  if (/\b(effect_footprint|effectFootprint|EffectFootprint|contract_id|contractId)\b/.test(content)) {
    stats.contractsOrFootprintReferenced = true;
  }
  if (/\b(required_evidence|required_fact|facts\/observe|verify_fact|evaluateConflict|dependencies)\b/.test(content)) {
    stats.factsOrDepsReferenced = true;
  }

  // Track already-emitted rule+line combinations to avoid noisy duplicates
  const emitted = new Set<string>();
  const markOnce = (rule: string, lineNum: number) => {
    const key = `${rule}:${relFile}:${lineNum}`;
    if (emitted.has(key)) return false;
    emitted.add(key);
    return true;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('#') || trimmed.startsWith('*')) {
      continue;
    }

    const windowText = lines.slice(Math.max(0, i - 10), Math.min(lines.length, i + 11)).join('\n');
    const localWindowHasCck =
      /\b(withCCKGuard|with_cck_guard|cck_protect|evaluateAction|evaluate_action|executeViaGateway|execute_via_gateway|mcpGatewayCall)\b/.test(
        windowText
      ) || /\/api\/v1\/(actions\/evaluate|gateway\/execute|mcp\/gateway\/invoke)\b/.test(windowText);

    // 1. Inline secrets in source
    if (INLINE_SECRET_REGEX.test(line) && markOnce('CCK-SEC-002', lineNo)) {
      addDoctorFinding(findings, {
        rule_id: 'CCK-SEC-002',
        severity: 'CRITICAL',
        classification: 'DETECTED',
        category: 'SECRET_EXPOSURE',
        file: relFile,
        line: lineNo,
        title: 'Embedded API credential or private key literal in source code',
        description: 'Hardcoded secret or private key pattern detected in agent source file.',
        evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
        snippet: trimmed,
        recommendation: 'Move secrets into environment variables or CCK Ephemeral Secret Broker leases.',
        onboarding_action: 'Configure Secret Broker & API Credentials',
        confidence: 0.99,
        limitation: 'Static regex check; secret literal automatically masked in report output.',
      });
    }

    // 2. Actions bypassing CCK (direct external HTTP mutations or payment/comms SDK writes)
    const isHttpMutationCall =
      /\b(?:fetch|httpx\.\w+|requests\.(?:post|put|patch|delete)|axios\.(?:post|put|patch|delete))\s*\(/.test(line) &&
      (/\b(?:POST|PUT|PATCH|DELETE)\b/i.test(windowText.slice(0, 900)) ||
        /\.(?:post|put|patch|delete)\s*\(/i.test(line));
    const isDirectSdkMutation =
      /\b(?:stripe\.(?:refunds|charges|transfers|payouts)\.(?:create|cancel)|resend\.emails\.send|sendgrid\.send|twilio\.messages\.create|client\.messages\.create)\b/.test(
        line
      );
    const isRawDestructiveSql =
      /\b(?:DELETE\s+FROM|DROP\s+TABLE|TRUNCATE\s+TABLE|UPDATE\s+\w+\s+SET)\b/i.test(line) ||
      /\.(?:deleteMany|updateMany|execute_sql|drop)\s*\(/.test(line);

    // Avoid flagging calls inside a CCK SDK itself (calling /api/v1/...)
    const isCallingCckEndpoint = /\/api\/v1\/|cck_base|CCK_BASE_URL/.test(windowText);

    if ((isHttpMutationCall || isDirectSdkMutation || isRawDestructiveSql) && !isCallingCckEndpoint) {
      stats.mutationSitesDetected += 1;
      if (localWindowHasCck) {
        stats.protectedPathsDetected += 1;
      } else {
        stats.unprotectedPathsDetected += 1;
        if (markOnce('CCK-DOC-BYPASS-001', lineNo)) {
          const isCriticalDomain = isDirectSdkMutation || isRawDestructiveSql || /refund|payment|transfer|delete|payout/i.test(windowText);
          addDoctorFinding(findings, {
            rule_id: 'CCK-DOC-BYPASS-001',
            severity: isCriticalDomain ? 'CRITICAL' : 'HIGH',
            classification: hasCckWrapperInFile ? 'INFERRED' : 'DETECTED',
            category: 'BYPASS_CCK',
            file: relFile,
            line: lineNo,
            title: isDirectSdkMutation
              ? 'External SaaS/financial mutation bypasses CCK Action Gate & Causal Lease'
              : isRawDestructiveSql
                ? 'Direct database mutation executes without CCK guard verification'
                : 'Mutating HTTP call bypasses CCK Gateway Proxy',
            description:
              'External side-effect call executes directly without Causal Lease verification, fact freshness check, or Effect Contract footprint binding.',
            evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
            snippet: trimmed,
            recommendation:
              'Wrap this mutation with withCCKGuard() / @cck_protect or route HTTP dispatch through /api/v1/gateway/execute with a contract_id and idempotency_key.',
            onboarding_action: 'Wrap bypassed action with CCK Guard or Gateway Proxy',
            confidence: hasCckWrapperInFile ? 0.78 : 0.94,
            limitation: hasCckWrapperInFile
              ? 'Inferred bypass: CCK SDK appears in the file, but this call site is outside a recognized guard block.'
              : 'Static source analysis confirms no CCK wrapper exists in this handler scope.',
          });
        }
      }
    }

    // 3. Unprotected dangerous system execution (execSync, child_process.exec, subprocess.run, eval)
    if (
      /\b(?:execSync|child_process\.exec|subprocess\.(?:run|Popen|call)|os\.system|fs\.rmSync|rm\s+-rf)\b/.test(line) &&
      !localWindowHasCck &&
      markOnce('CCK-DOC-MUT-001', lineNo)
    ) {
      stats.mutationSitesDetected += 1;
      stats.unprotectedPathsDetected += 1;
      addDoctorFinding(findings, {
        rule_id: 'CCK-DOC-MUT-001',
        severity: 'CRITICAL',
        classification: 'DETECTED',
        category: 'UNPROTECTED_MUTATION',
        file: relFile,
        line: lineNo,
        title: 'Unprotected OS/filesystem mutation without CCK approval or Effect Contract',
        description: 'High-impact system command or destructive filesystem API invoked directly without CCK Action Gate verification.',
        evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
        snippet: trimmed,
        recommendation:
          'Require REQUIRE_APPROVAL policy and bind an explicit Effect Contract before allowing shell or filesystem mutations.',
        onboarding_action: 'Attach Shell/System Effect Contract & Approval Gate',
        confidence: 0.96,
        limitation: 'Static syntax check; upstream caller sanitization is not traced across files.',
      });
    }

    // 4. MCP & SDK Integration Errors
    if (/\b(?:evaluateAction|evaluate_action|cck\.evaluate)\b/.test(line)) {
      const postLines = lines.slice(i, Math.min(lines.length, i + 15)).join('\n');
      const checksDecision =
        /decision\s*(?:===|==|!==|!=)\s*['"]ALLOW['"]/.test(postLines) ||
        /\bALLOW\b/.test(postLines) ||
        /\bwithCCKGuard|with_cck_guard\b/.test(windowText);
      if (!checksDecision && markOnce('CCK-DOC-SDK-001', lineNo)) {
        addDoctorFinding(findings, {
          rule_id: 'CCK-DOC-SDK-001',
          severity: 'HIGH',
          classification: 'DETECTED',
          category: 'MCP_SDK_ERROR',
          file: relFile,
          line: lineNo,
          title: 'CCK evaluateAction response decision is not fail-closed checked for ALLOW',
          description:
            'Calling evaluateAction without asserting decision === "ALLOW" allows REQUIRE_APPROVAL, REVALIDATE, or shadow results to fall through into execution.',
          evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
          snippet: trimmed,
          recommendation:
            'Explicitly fail-closed unless verdict.decision === "ALLOW" and pass the returned lease_id to executeViaGateway.',
          onboarding_action: 'Fix Fail-Closed Decision Handling in Agent SDK',
          confidence: 0.91,
          limitation: 'Static check inspects 15 lines following evaluate call.',
        });
      }
    }

    if (
      (/\b(?:shadow_mode|observe_only)\s*[:=]\s*true\b/i.test(line) || /mode\s*[:=]\s*['"]OBSERVE['"]/.test(line)) &&
      markOnce('CCK-DOC-CFG-001', lineNo)
    ) {
      addDoctorFinding(findings, {
        rule_id: 'CCK-DOC-CFG-001',
        severity: 'MEDIUM',
        classification: 'DETECTED',
        category: 'INVALID_CONFIG',
        file: relFile,
        line: lineNo,
        title: 'Observe / shadow mode enabled in agent integration code',
        description: 'shadow_mode: true or mode: "OBSERVE" logs policy violations without blocking unsafe mutations.',
        evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
        snippet: trimmed,
        recommendation: 'Switch guardrail mode to ENFORCE for production execution.',
        onboarding_action: 'Disable Shadow Mode in Production Gate',
        confidence: 0.95,
        limitation: 'Static source literal check.',
      });
    }

    if (
      (/rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|verify\s*=\s*False/.test(line) ||
        /CCK_BASE_URL\s*=\s*['"]http:\/\/(?!localhost|127\.0\.0\.1)/i.test(line)) &&
      markOnce('CCK-DOC-SDK-003', lineNo)
    ) {
      addDoctorFinding(findings, {
        rule_id: 'CCK-DOC-SDK-003',
        severity: 'HIGH',
        classification: 'DETECTED',
        category: 'MCP_SDK_ERROR',
        file: relFile,
        line: lineNo,
        title: 'Insecure TLS verification bypass or plaintext remote CCK endpoint',
        description: 'Disabling TLS verification exposes Causal Leases, API keys, and proofs to MITM tampering.',
        evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
        snippet: trimmed,
        recommendation: 'Enable strict TLS verification and use HTTPS for non-loopback CCK endpoints.',
        onboarding_action: 'Enforce HTTPS & TLS Verification on CCK Client',
        confidence: 0.98,
        limitation: 'Static config/source literal check.',
      });
    }

    if (/['"]\/api\/(?:evaluate|gate|v0\/)['"]/.test(line) && markOnce('CCK-DOC-CFG-002', lineNo)) {
      addDoctorFinding(findings, {
        rule_id: 'CCK-DOC-CFG-002',
        severity: 'MEDIUM',
        classification: 'DETECTED',
        category: 'INVALID_CONFIG',
        file: relFile,
        line: lineNo,
        title: 'Outdated or invalid CCK API path detected',
        description: 'Integration targets a legacy endpoint path instead of /api/v1/actions/evaluate or /api/v1/gateway/execute.',
        evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
        snippet: trimmed,
        recommendation: 'Update endpoint path to /api/v1/gateway/execute (or use the workspace SDKs in ./packages/cck-ts-sdk or ./packages/cck-python-sdk).',
        onboarding_action: 'Upgrade Agent Endpoint to CCK v1 Gateway API',
        confidence: 0.95,
        limitation: 'Static URL literal match.',
      });
    }

    // 5. Missing Auth / Permission checks on mutation route handlers
    if (
      (/\b(?:app|router)\.(?:post|put|patch|delete)\s*\(/i.test(line) || /@(?:app|router)\.(?:post|put|patch|delete)\s*\(/i.test(line)) &&
      !isCallingCckEndpoint
    ) {
      const routeSnippet = lines.slice(i, Math.min(lines.length, i + 6)).join(' ');
      const hasAuthGuard = /\b(requireAuth|authenticate|authMiddleware|verifyToken|verifySession|Depends\(|current_user|get_current_user|permission)\b/i.test(
        routeSnippet
      );
      if (!hasAuthGuard && markOnce('CCK-DOC-AUTH-001', lineNo)) {
        addDoctorFinding(findings, {
          rule_id: 'CCK-DOC-AUTH-001',
          severity: 'HIGH',
          classification: 'INFERRED',
          category: 'MISSING_AUTH_PERMISSION',
          file: relFile,
          line: lineNo,
          title: 'Mutating API endpoint handler appears to lack explicit auth/permission middleware',
          description:
            'State-changing route handler does not reference an authentication or RBAC permission check at the route definition.',
          evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
          snippet: trimmed,
          recommendation:
            'Attach explicit authentication + least-privilege RBAC/Permission Graph check on every mutating route.',
          onboarding_action: 'Bind RBAC & Permission Graph Check to Route Handler',
          confidence: 0.76,
          limitation: 'Inferred heuristic: router-level middleware registered earlier in app bootstrap may still apply.',
        });
      }
    }

    // 6. Dangerous Retry & Execution Behavior
    if (/\b(?:while\s*\(\s*true\s*\)|while\s+True:|@retry|tenacity\.retry|axiosRetry)\b/.test(line)) {
      const retryBlock = lines.slice(i, Math.min(lines.length, i + 18)).join('\n');
      const hasIdempotency = /idempotency[_-]key|Idempotency-Key/i.test(retryBlock);
      const hasBoundedRetry = /stop_after_attempt|max_retries|maxRetries|attempts?\s*[<>=]/i.test(retryBlock);
      if ((!hasIdempotency || !hasBoundedRetry) && markOnce('CCK-DOC-RETRY-001', lineNo)) {
        addDoctorFinding(findings, {
          rule_id: 'CCK-DOC-RETRY-001',
          severity: hasIdempotency ? 'MEDIUM' : 'HIGH',
          classification: 'DETECTED',
          category: 'DANGEROUS_RETRY_EXECUTION',
          file: relFile,
          line: lineNo,
          title: !hasIdempotency
            ? 'Retry / loop execution path lacks idempotency_key & UNKNOWN-outcome handling'
            : 'Unbounded retry loop detected without explicit retry cap',
          description:
            'Retrying external mutations on timeout without an idempotency_key or CCK reconciliation probe can cause double charges or duplicate side effects.',
          evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
          snippet: trimmed,
          recommendation:
            'Pass a deterministic idempotency_key to CCK Gateway/Effect Contracts and probe UNKNOWN outcomes before retrying.',
          onboarding_action: 'Add Effect Contract Idempotency & UNKNOWN Outcome Policy',
          confidence: 0.92,
          limitation: 'Static inspection of retry block (+/- 18 lines).',
        });
      }
    }

    if (/catch\s*(?:\([^)]*\))?\s*\{\s*return\s+(?:true|\{\s*ok:\s*true|['"]ok['"])/i.test(line) && markOnce('CCK-DOC-RETRY-002', lineNo)) {
      addDoctorFinding(findings, {
        rule_id: 'CCK-DOC-RETRY-002',
        severity: 'MEDIUM',
        classification: 'INFERRED',
        category: 'DANGEROUS_RETRY_EXECUTION',
        file: relFile,
        line: lineNo,
        title: 'Catch block returns success on exception, masking UNKNOWN/FAILED effect outcomes',
        description: 'Returning ok/true inside catch hides ambiguous failures and prevents reconciliation or compensation.',
        evidence: `Line ${lineNo}: ${trimmed.slice(0, 140)}`,
        snippet: trimmed,
        recommendation: 'Propagate timeout/UNKNOWN status cleanly to CCK reconciliation & compensation handlers.',
        onboarding_action: 'Enable Reconciliation Probe & Compensation Rules',
        confidence: 0.81,
        limitation: 'Inferred from catch return pattern.',
      });
    }
  }
}

export function appendGovernanceGapFindings(params: {
  findings: ScannerFinding[];
  filesScanned: string[];
  stats: SourceInspectionStats;
}) {
  const { findings, filesScanned, stats } = params;
  if (filesScanned.length === 0) return;

  const hasCckConfigFile = filesScanned.some((f) => {
    const base = path.basename(f).toLowerCase();
    return base === 'cck.config.json' || base === 'cck.config.yaml' || base === 'cck.config.yml';
  });

  if ((stats.mutationSitesDetected > 0 || filesScanned.some((f) => f.includes('mcp') || f.includes('tool'))) && !hasCckConfigFile && !stats.cckReferencedInProject) {
    addDoctorFinding(findings, {
      rule_id: 'CCK-DOC-GOV-001',
      severity: 'HIGH',
      classification: 'DETECTED',
      category: 'MISSING_GOVERNANCE_ARTIFACTS',
      file: filesScanned[0] || '.',
      title: 'Project lacks CCK configuration, Effect Contracts, and Agent Guard integration',
      description:
        'Scanned files perform agent tool declarations or mutations without a cck.config.json/yaml or CCK SDK enforcement.',
      evidence: `0 CCK config files and 0 guarded execution calls detected across ${filesScanned.length} scanned file(s).`,
      recommendation:
        'Initialize a CCK Sandbox, mint a scoped API key, install a Verified Effect Contract template, and wrap mutations with withCCKGuard.',
      onboarding_action: 'Launch Sandbox & Install Verified Effect Contract',
      confidence: 0.94,
      limitation: 'Scoped to scanned files only; external gateway proxies configured in deployment manifests are not visible.',
    });
  } else if (stats.mutationSitesDetected > 0 && (!stats.contractsOrFootprintReferenced || !stats.factsOrDepsReferenced)) {
    addDoctorFinding(findings, {
      rule_id: 'CCK-DOC-GOV-002',
      severity: 'MEDIUM',
      classification: 'INFERRED',
      category: 'MISSING_GOVERNANCE_ARTIFACTS',
      file: filesScanned.find((f) => isSourceCodeFilename(f)) || filesScanned[0] || '.',
      title: 'Missing EffectFootprint contract or Fact/Dependency preconditions on mutations',
      description:
        'Mutating paths detected without explicit EffectFootprint or Fact/Dependency freshness bindings in scanned sources.',
      evidence: `contracts_referenced=${stats.contractsOrFootprintReferenced}, facts_deps_referenced=${stats.factsOrDepsReferenced}`,
      recommendation:
        'Attach an explicit Action Contract (with EffectFootprint + idempotency + UNKNOWN policy) and bind required Fact dependencies.',
      onboarding_action: 'Bind Facts, Dependencies & Verified Effect Contract',
      confidence: 0.82,
      limitation: 'Inferred from absence of contract_id / effect_footprint / fact dependency identifiers in scanned files.',
    });
  }
}

export function buildDoctorSummaryMetadata(params: {
  findings: ScannerFinding[];
  filesScanned: string[];
  unscannedOthersCount: number;
  stats: SourceInspectionStats;
  runtimeVerification?: DoctorRuntimeVerificationReport;
}) {
  const { findings, filesScanned, unscannedOthersCount, stats, runtimeVerification } = params;

  // Ensure every finding has an evidence_classification & category
  for (const f of findings) {
    if (!f.evidence_classification) {
      f.evidence_classification = f.certainty === 'POTENTIAL' ? 'INFERRED' : 'DETECTED';
    }
    if (!f.category) {
      if (f.rule_id.startsWith('CCK-SEC')) f.category = 'SECRET_EXPOSURE';
      else if (f.rule_id.startsWith('CCK-EGRESS') || f.rule_id.startsWith('CCK-CONN')) f.category = 'EGRESS_RISK';
      else if (f.rule_id.startsWith('CCK-PERM')) f.category = 'MISSING_AUTH_PERMISSION';
      else if (f.rule_id.startsWith('CCK-POL') || f.rule_id.startsWith('CCK-CFG')) f.category = 'INVALID_CONFIG';
      else if (f.rule_id.startsWith('CCK-TOOL')) f.category = 'MCP_SDK_ERROR';
      else f.category = 'MISSING_GOVERNANCE_ARTIFACTS';
    }
  }

  const classification_counts = {
    detected: findings.filter((f) => f.evidence_classification === 'DETECTED').length,
    inferred: findings.filter((f) => f.evidence_classification === 'INFERRED').length,
    dynamically_verified: findings.filter((f) => f.evidence_classification === 'DYNAMICALLY_VERIFIED').length,
  };

  const category_counts: Record<string, number> = {};
  for (const f of findings) {
    const cat = f.category || 'OTHER';
    category_counts[cat] = (category_counts[cat] || 0) + 1;
  }

  const sourceFilesCount = filesScanned.filter((f) => isSourceCodeFilename(f)).length;
  const configFilesCount = Math.max(0, filesScanned.length - sourceFilesCount);
  const dynamicChecksCount = runtimeVerification?.checked ? runtimeVerification.checks.length : 0;

  const coverage = {
    source_files_scanned: sourceFilesCount,
    config_files_scanned: configFilesCount,
    total_files_scanned: filesScanned.length,
    unscanned_files: unscannedOthersCount,
    protected_paths_detected: stats.protectedPathsDetected,
    unprotected_paths_detected: stats.unprotectedPathsDetected,
    dynamic_checks_executed: dynamicChecksCount,
    statement: `Static inspection covered ${sourceFilesCount} source file(s) and ${configFilesCount} config file(s) (${unscannedOthersCount} unscanned). ${
      dynamicChecksCount > 0
        ? `${dynamicChecksCount} live runtime check(s) executed.`
        : '0 live runtime checks executed — static scanning alone never guarantees runtime protection.'
    }`,
  };

  const onboarding_checklist: DoctorOnboardingStep[] = [];
  const pushStep = (step: DoctorOnboardingStep) => {
    if (!onboarding_checklist.some((s) => s.step_key === step.step_key)) {
      onboarding_checklist.push(step);
    }
  };

  const bypassCount = (category_counts.BYPASS_CCK || 0) + (category_counts.UNPROTECTED_MUTATION || 0);
  if (bypassCount > 0) {
    pushStep({
      step_key: 'connect_agent_gateway',
      title: 'Route Bypassed Mutations Through CCK Action Gate & Gateway Proxy',
      target_section: 'connect_agent',
      priority: 'CRITICAL',
      finding_count: bypassCount,
      reason: `${bypassCount} direct or unguarded mutation path(s) can execute without Causal Lease verification.`,
      command_hint: 'withCCKGuard({ client, action }, () => executeMutation())',
    });
  }
  const contractNeeds = (category_counts.DANGEROUS_RETRY_EXECUTION || 0) + (category_counts.MISSING_GOVERNANCE_ARTIFACTS || 0);
  if (contractNeeds > 0) {
    pushStep({
      step_key: 'install_effect_contract',
      title: 'Install & Verify an Effect Contract with Idempotency + UNKNOWN Policy',
      target_section: 'contracts',
      priority: 'HIGH',
      finding_count: contractNeeds,
      reason: `${contractNeeds} retry/governance gap(s) need bound EffectFootprint, idempotency_key, and reconciliation probes.`,
      recommended_template_id: 'tpl-payment-refund-v1',
    });
  }
  const authOrPerm = category_counts.MISSING_AUTH_PERMISSION || 0;
  if (authOrPerm > 0) {
    pushStep({
      step_key: 'bind_permissions_policies',
      title: 'Enforce Least-Privilege RBAC & Permission Graph Policies',
      target_section: 'policies',
      priority: 'HIGH',
      finding_count: authOrPerm,
      reason: `${authOrPerm} over-privileged tool or unauthenticated mutation handler finding(s) detected.`,
    });
  }
  const sdkOrCfg = (category_counts.MCP_SDK_ERROR || 0) + (category_counts.INVALID_CONFIG || 0) + (category_counts.EGRESS_RISK || 0);
  if (sdkOrCfg > 0) {
    pushStep({
      step_key: 'harden_mcp_egress',
      title: 'Fix MCP/SDK Fail-Closed Checks & Egress Guardrails',
      target_section: 'mcp_gateway',
      priority: 'MEDIUM',
      finding_count: sdkOrCfg,
      reason: `${sdkOrCfg} SDK decision-handling, config, or egress configuration issue(s) need hardening.`,
    });
  }
  if (onboarding_checklist.length === 0) {
    pushStep({
      step_key: 'verify_live_runtime',
      title: 'Verify Live Execution Continuity & Mint a Verifiable Proof Link',
      target_section: 'gate',
      priority: 'INFO',
      finding_count: 0,
      reason: 'Static rules passed; run a real action through Action Gate to confirm live runtime enforcement.',
    });
  }

  return {
    classification_counts,
    category_counts,
    coverage,
    onboarding_checklist,
  };
}

export async function runLiveRuntimeDoctorChecks(params: {
  baseUrl: string;
  apiKey?: string;
}): Promise<{
  runtimeVerification: DoctorRuntimeVerificationReport;
  runtimeFindings: ScannerFinding[];
}> {
  const base = params.baseUrl.replace(/\/+$/, '');
  const checks: DoctorRuntimeVerificationReport['checks'] = [];
  const runtimeFindings: ScannerFinding[] = [];
  let reachable = false;

  try {
    const healthRes = await fetch(`${base}/health`);
    const healthBody = (await healthRes.json().catch(() => ({}))) as Record<string, unknown>;
    reachable = healthRes.ok;
    checks.push({
      name: 'CCK Engine Health Endpoint',
      passed: healthRes.ok,
      detail: healthRes.ok
        ? `Live CCK engine responded HTTP 200 (${String(healthBody.status || 'ok')})`
        : `HTTP ${healthRes.status}`,
    });

    if (healthRes.ok) {
      addDoctorFinding(runtimeFindings, {
        rule_id: 'CCK-DYN-001',
        severity: 'INFO',
        classification: 'DYNAMICALLY_VERIFIED',
        category: 'MCP_SDK_ERROR',
        file: 'runtime://cck/health',
        title: 'Live CCK Decision Engine reachable & active',
        description: 'Runtime health probe confirmed CCK server availability.',
        evidence: `GET /health -> HTTP ${healthRes.status}`,
        recommendation: 'Keep runtime monitoring and JWKS key rotation enabled.',
        onboarding_action: 'View Diagnostics',
        confidence: 1.0,
        limitation: 'Dynamic probe verifies CCK control plane liveness.',
      });
    }

    const jwksRes = await fetch(`${base}/.well-known/cck-jwks.json`);
    const jwksBody = (await jwksRes.json().catch(() => ({}))) as { keys?: unknown[] };
    const jwksOk = jwksRes.ok && Array.isArray(jwksBody.keys) && jwksBody.keys.length > 0;
    checks.push({
      name: 'Ed25519 JWKS Public Key Registry',
      passed: jwksOk,
      detail: jwksOk ? `${jwksBody.keys!.length} Ed25519 verification key(s) published` : `HTTP ${jwksRes.status}`,
    });

    if (!jwksOk) {
      addDoctorFinding(runtimeFindings, {
        rule_id: 'CCK-DYN-002',
        severity: 'HIGH',
        classification: 'DYNAMICALLY_VERIFIED',
        category: 'INVALID_CONFIG',
        file: 'runtime://cck/.well-known/cck-jwks.json',
        title: 'Ed25519 JWKS endpoint unavailable or empty',
        description: 'Proof verification requires published Ed25519 public keys.',
        evidence: `GET /.well-known/cck-jwks.json -> HTTP ${jwksRes.status}`,
        recommendation: 'Ensure CCK signing keyring initializes cleanly.',
        onboarding_action: 'Inspect Proof Verifier & Keys',
        confidence: 1.0,
        limitation: 'Dynamic check against live server.',
      });
    }

    if (params.apiKey) {
      const covRes = await fetch(`${base}/api/v1/gateway/coverage`, {
        headers: {
          Authorization: `Bearer ${params.apiKey}`,
          'x-api-key': params.apiKey,
        },
      });
      const covBody = (await covRes.json().catch(() => ({}))) as Record<string, unknown>;
      checks.push({
        name: 'Gateway Enforcement Coverage Probe',
        passed: covRes.ok,
        detail: covRes.ok
          ? `Verified gateway coverage metadata (${String(covBody.mode || 'FAIL_CLOSED')})`
          : `HTTP ${covRes.status}`,
      });
      addDoctorFinding(runtimeFindings, {
        rule_id: 'CCK-DYN-003',
        severity: covRes.ok ? 'INFO' : 'HIGH',
        classification: 'DYNAMICALLY_VERIFIED',
        category: 'BYPASS_CCK',
        file: 'runtime://cck/api/v1/gateway/coverage',
        title: covRes.ok
          ? 'Authenticated Gateway enforcement coverage verified live'
          : 'Authenticated Gateway coverage check failed',
        description: covRes.ok
          ? 'Authenticated probe confirmed live gateway coverage inspection succeeded.'
          : 'Authenticated probe could not verify gateway enforcement coverage.',
        evidence: `GET /api/v1/gateway/coverage -> HTTP ${covRes.status}`,
        recommendation: covRes.ok
          ? 'Proceed with binding contracts and running protected actions.'
          : 'Check API key permissions and tenant isolation state.',
        onboarding_action: 'Open Action Gate Console',
        confidence: 1.0,
        limitation: 'Dynamic probe tests gateway endpoint with provided credentials.',
      });
    }
  } catch (err) {
    checks.push({
      name: 'CCK Engine Live Connectivity',
      passed: false,
      detail: err instanceof Error ? err.message : 'Unreachable',
    });
  }

  return {
    runtimeVerification: {
      checked: true,
      base_url: base,
      reachable,
      verified_at: new Date().toISOString(),
      checks,
    },
    runtimeFindings,
  };
}
