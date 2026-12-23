/**
 * Feature 18: One-Command CCK Scanner
 *
 * Local Read-Only Static & Configuration Security/Reliability Scanner for MCP servers,
 * tool schemas, connector manifests, policies, and permission declarations.
 *
 * Core Guarantees:
 * - Zero account / login required for local scans
 * - Zero network upload by default (LOCAL mode never calls external or CCK endpoints)
 * - Strictly skips reading secret files (.env*, *.pem, *.key, credentials*) and masks any accidental secret values
 * - Reuses CCK's real Tool Identity Fingerprinter & Permission Risk Rules
 * - Explicitly distinguishes CONFIRMED vs POTENTIAL findings and reports unscanned files & static limitations
 * - Never labels any scan "Safe" or "100% Secure"
 */

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  CanonicalToolDefinition,
  DoctorRuntimeVerificationReport,
  ScanMode,
  ScanReport,
  ScannerFinding,
  ScanSeverity,
} from './types.ts';
import { computeToolFingerprint } from './tool_intelligence.ts';
import {
  appendGovernanceGapFindings,
  buildDoctorSummaryMetadata,
  CCK_DOCTOR_VERSION,
  createEmptySourceStats,
  inspectSourceFileWithDoctor,
  isSourceCodeFilename,
  redactDoctorText,
  type SourceInspectionStats,
} from './cck_doctor.ts';

export const CCK_SCANNER_VERSION = '0.3.0-local';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.venv',
  'venv',
  '__pycache__',
  '.next',
  'coverage',
]);

const PRIVACY_SKIP_FILE_PATTERNS = [
  /^\.env(\..+)?$/i,
  /\.pem$/i,
  /\.key$/i,
  /\.p12$/i,
  /id_rsa/i,
  /id_ed25519/i,
  /secrets?\.(json|ya?ml)$/i,
  /credentials.*\.json$/i,
];

const INLINE_SECRET_REGEX =
  /(sk_live_[A-Za-z0-9_-]{10,}|cck_live_[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

const CRITICAL_PERM_REGEX = /^(admin|\*|root|shell|exec|command|system\.write|filesystem\.delete|db\.drop|secret\.read)/i;
const BROAD_PERM_REGEX = /(write|delete|refund|transfer|billing|payment|modify)/i;

function isPrivacySensitiveFileName(fileName: string): boolean {
  return PRIVACY_SKIP_FILE_PATTERNS.some((rx) => rx.test(fileName));
}

function collectCandidateFiles(
  rootDir: string,
  includeSourceFiles: boolean = false
): {
  targetFiles: string[];
  skippedPrivacy: string[];
  unscannedOthersCount: number;
} {
  const targetFiles: string[] = [];
  const skippedPrivacy: string[] = [];
  let unscannedOthersCount = 0;

  const walk = (dir: string, depth: number) => {
    if (depth > 6 || targetFiles.length >= 250) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      const relPath = path.relative(rootDir, fullPath) || entry.name;
      if (entry.isDirectory()) {
        walk(fullPath, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;

      if (isPrivacySensitiveFileName(entry.name)) {
        skippedPrivacy.push(relPath);
        continue;
      }

      const lower = entry.name.toLowerCase();
      const isMcpOrToolOrPolicy =
        lower === 'mcp.json' ||
        lower === '.mcp.json' ||
        lower === 'mcp_config.json' ||
        lower === 'claude_desktop_config.json' ||
        lower === 'tools.json' ||
        lower === 'tool_manifest.json' ||
        lower.endsWith('.tool.json') ||
        lower.endsWith('.mcp.json') ||
        lower === 'connector.manifest.json' ||
        lower === 'cck-connector.json' ||
        lower === 'cck.config.json' ||
        lower === 'cck.config.yaml' ||
        lower === 'cck.config.yml' ||
        lower === 'package.json' ||
        lower === 'pyproject.toml' ||
        (lower.endsWith('.json') &&
          (relPath.includes('policies') || relPath.includes('tools') || relPath.includes('mcp') || relPath.includes('connectors')));

      const isSource = includeSourceFiles && isSourceCodeFilename(entry.name);

      if (isMcpOrToolOrPolicy || isSource) {
        targetFiles.push(relPath);
      } else {
        unscannedOthersCount += 1;
      }
    }
  };

  if (fs.existsSync(rootDir)) {
    const stat = fs.statSync(rootDir);
    if (stat.isFile()) {
      const base = path.basename(rootDir);
      if (isPrivacySensitiveFileName(base)) {
        skippedPrivacy.push(base);
      } else {
        targetFiles.push(base);
      }
    } else {
      walk(rootDir, 0);
    }
  }

  return {
    targetFiles: targetFiles.sort(),
    skippedPrivacy: skippedPrivacy.sort(),
    unscannedOthersCount,
  };
}

function redactEvidenceText(raw: string): string {
  return redactDoctorText(raw).replace(/\[REDACTED_SECRET\]/g, '[REDACTED_SECRET_PATTERN]');
}

function inspectToolEntriesFromJson(params: {
  parsed: Record<string, unknown>;
  relFile: string;
  findings: ScannerFinding[];
  fingerprints: ScanReport['tool_fingerprints'];
  stats?: SourceInspectionStats;
}) {
  const { parsed, relFile, findings, fingerprints, stats } = params;

  const extractTool = (rawTool: Record<string, unknown>, idxName: string) => {
    const toolId = String(rawTool.tool_id || rawTool.id || rawTool.name || idxName);
    const name = String(rawTool.name || toolId);
    const version = String(rawTool.version || '1.0.0');
    const perms = Array.isArray(rawTool.declared_permissions)
      ? rawTool.declared_permissions.map(String)
      : Array.isArray(rawTool.permissions)
      ? rawTool.permissions.map(String)
      : [];
    const endpoints = Array.isArray(rawTool.declared_endpoints)
      ? rawTool.declared_endpoints.map(String)
      : Array.isArray(rawTool.endpoints)
      ? rawTool.endpoints.map(String)
      : typeof rawTool.endpoint_url === 'string'
      ? [rawTool.endpoint_url]
      : typeof rawTool.url === 'string'
      ? [rawTool.url]
      : [];
    const capabilities = Array.isArray(rawTool.capabilities)
      ? rawTool.capabilities.map(String)
      : [];

    if (stats) {
      if (rawTool.cck_contract_id || rawTool.effect_footprint || rawTool.cck_guarded) {
        stats.cckReferencedInProject = true;
        stats.contractsOrFootprintReferenced = true;
        stats.protectedPathsDetected += 1;
      }
      if (rawTool.required_facts || rawTool.dependencies) {
        stats.factsOrDepsReferenced = true;
      }
    }

    const canonDef: CanonicalToolDefinition = {
      tool_id: toolId,
      name,
      version,
      input_schema: (rawTool.input_schema as Record<string, unknown>) || (rawTool.inputSchema as Record<string, unknown>) || {},
      output_schema: (rawTool.output_schema as Record<string, unknown>) || undefined,
      declared_permissions: perms,
      declared_endpoints: endpoints,
      capabilities,
      identity_source: 'DECLARED',
    };
    const { fingerprint_hash } = computeToolFingerprint(canonDef);
    fingerprints.push({
      tool_id: toolId,
      name,
      version,
      fingerprint_sha256: fingerprint_hash,
      file: relFile,
      declared_permissions: perms,
      declared_endpoints: endpoints,
    });

    // Rule CCK-TOOL-001: Missing schema on tool definition
    if (!rawTool.input_schema && !rawTool.inputSchema) {
      findings.push({
        finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
        rule_id: 'CCK-TOOL-001',
        severity: 'MEDIUM',
        certainty: 'CONFIRMED',
        evidence_classification: 'DETECTED',
        category: 'MCP_SDK_ERROR',
        file: relFile,
        location: `tool:${toolId}`,
        title: `Tool "${toolId}" declares no explicit input_schema`,
        description: 'Without an explicit JSON input_schema, Action Gate and Data Flow Guard cannot strictly validate parameters statically.',
        evidence: `Tool "${toolId}" has empty input_schema`,
        recommendation: 'Define an explicit JSON Schema with strict parameter types and bounded constraints.',
        onboarding_action: 'Define Strict JSON Input Schema for Tool',
        confidence: 0.95,
        limitation: 'Static check confirms schema field absence; runtime middleware may enforce additional validation.',
        scanner_version: CCK_SCANNER_VERSION,
      });
    }

    // Rule CCK-PERM-001: Over-privileged / critical permissions or capabilities declared
    for (const p of Array.from(new Set([...perms, ...capabilities]))) {
      if (CRITICAL_PERM_REGEX.test(p)) {
        findings.push({
          finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
          rule_id: 'CCK-PERM-001',
          severity: 'CRITICAL',
          certainty: 'CONFIRMED',
          evidence_classification: 'DETECTED',
          category: 'MISSING_AUTH_PERMISSION',
          file: relFile,
          location: `tool:${toolId}.permissions`,
          title: `Over-privileged or wildcard permission "${p}" declared`,
          description: `Tool "${toolId}" requests critical/unscoped permission "${p}" which violates least-privilege boundaries.`,
          evidence: `declared_permissions includes "${p}"`,
          recommendation: `Scope "${p}" to explicit read/resource grants and enforce CCK Permission Graph + Action Gate checks.`,
          onboarding_action: 'Scope Tool Permissions in Policy & Permission Graph',
          confidence: 0.98,
          limitation: 'Static configuration finding; CCK Permission Graph runtime grant check determines effective enforcement.',
          scanner_version: CCK_SCANNER_VERSION,
        });
      } else if (BROAD_PERM_REGEX.test(p) && !rawTool.requires_approval) {
        findings.push({
          finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
          rule_id: 'CCK-PERM-002',
          severity: 'HIGH',
          certainty: 'POTENTIAL',
          evidence_classification: 'INFERRED',
          category: 'MISSING_AUTH_PERMISSION',
          file: relFile,
          location: `tool:${toolId}.permissions`,
          title: `Mutating permission "${p}" without explicit approval policy hint`,
          description: `Tool "${toolId}" requests state-mutating permission "${p}" without declaring human-approval/contract metadata.`,
          evidence: `declared_permissions includes "${p}"`,
          recommendation: 'Pair mutating tools with CCK Action Contracts and REQUIRE_APPROVAL/Action Gate rules.',
          onboarding_action: 'Bind Approval Rule & Effect Contract',
          confidence: 0.8,
          limitation: 'Potential finding: runtime CCK policy engine may already gate this capability.',
          scanner_version: CCK_SCANNER_VERSION,
        });
      }
    }

    // Rule CCK-EGRESS-001: SSRF metadata or plaintext HTTP endpoints
    for (const ep of endpoints) {
      if (/169\.254\.169\.254|metadata\.google\.internal/i.test(ep)) {
        findings.push({
          finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
          rule_id: 'CCK-EGRESS-001',
          severity: 'CRITICAL',
          certainty: 'CONFIRMED',
          evidence_classification: 'DETECTED',
          category: 'EGRESS_RISK',
          file: relFile,
          location: `tool:${toolId}.endpoints`,
          title: 'Cloud metadata address referenced in tool endpoints',
          description: 'Endpoint declaration references a cloud instance metadata address vulnerable to SSRF credential theft.',
          evidence: `endpoint="${ep}"`,
          recommendation: 'Remove metadata address immediately and bind CCK Network Egress Control policy.',
          onboarding_action: 'Enable Network Egress Allowlist',
          confidence: 0.99,
          limitation: 'Static config inspection.',
          scanner_version: CCK_SCANNER_VERSION,
        });
      } else if (ep.startsWith('http://') && !ep.includes('localhost') && !ep.includes('127.0.0.1')) {
        findings.push({
          finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
          rule_id: 'CCK-EGRESS-002',
          severity: 'HIGH',
          certainty: 'CONFIRMED',
          evidence_classification: 'DETECTED',
          category: 'EGRESS_RISK',
          file: relFile,
          location: `tool:${toolId}.endpoints`,
          title: 'Unencrypted plaintext HTTP external endpoint configured',
          description: `External endpoint uses plain http:// instead of HTTPS.`,
          evidence: `endpoint="${ep}"`,
          recommendation: 'Switch endpoint to https:// and enable require_tls_in_prod in Network Egress Policy.',
          onboarding_action: 'Require TLS in Egress Policy',
          confidence: 0.95,
          limitation: 'Static config inspection.',
          scanner_version: CCK_SCANNER_VERSION,
        });
      }
    }
  };

  if (Array.isArray(parsed.tools)) {
    parsed.tools.forEach((t, idx) => {
      if (t && typeof t === 'object') {
        extractTool(t as Record<string, unknown>, `tool_${idx}`);
      }
    });
  } else if (parsed.mcpServers && typeof parsed.mcpServers === 'object') {
    for (const [srvName, srvVal] of Object.entries(parsed.mcpServers as Record<string, unknown>)) {
      if (srvVal && typeof srvVal === 'object') {
        const srvObj = srvVal as Record<string, unknown>;
        extractTool({ ...srvObj, tool_id: srvObj.tool_id || srvName, name: srvName }, srvName);
        if (srvObj.env && typeof srvObj.env === 'object') {
          for (const [envK, envV] of Object.entries(srvObj.env as Record<string, unknown>)) {
            if (typeof envV === 'string' && INLINE_SECRET_REGEX.test(envV)) {
              findings.push({
                finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
                rule_id: 'CCK-SEC-001',
                severity: 'CRITICAL',
                certainty: 'CONFIRMED',
                evidence_classification: 'DETECTED',
                category: 'SECRET_EXPOSURE',
                file: relFile,
                location: `mcpServers.${srvName}.env.${envK}`,
                title: `Hardcoded secret literal found in MCP configuration (${envK})`,
                description: 'Plaintext secret token detected inside static MCP configuration file instead of an Ephemeral Secret Broker reference.',
                evidence: `${envK}=${redactEvidenceText(envV)}`,
                recommendation: 'Replace literal credential with a CCK secret_ref managed by Ephemeral Secret Broker.',
                onboarding_action: 'Migrate Credentials to CCK Secret Broker',
                confidence: 0.99,
                limitation: 'Pattern-based static check; token value intentionally redacted in report.',
                scanner_version: CCK_SCANNER_VERSION,
              });
            }
          }
        }
      }
    }
  } else if (parsed.connector_id) {
    // Connector Manifest check
    const manifestObj = parsed as Record<string, unknown>;
    const reqHosts = ((manifestObj.network_requirements as Record<string, unknown>)?.allowed_hosts as string[]) || [];
    if (reqHosts.includes('*')) {
      findings.push({
        finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
        rule_id: 'CCK-CONN-001',
        severity: 'CRITICAL',
        certainty: 'CONFIRMED',
        evidence_classification: 'DETECTED',
        category: 'EGRESS_RISK',
        file: relFile,
        location: 'network_requirements.allowed_hosts',
        title: `Connector "${manifestObj.connector_id}" allows wildcard egress host "*"`,
        description: 'Connector manifest allows arbitrary network egress hosts instead of explicit domain allowlist.',
        evidence: 'allowed_hosts: ["*"]',
        recommendation: 'Restrict allowed_hosts to explicit FQDNs required by the connector.',
        onboarding_action: 'Lock Connector Allowed Egress Hosts',
        confidence: 0.99,
        limitation: 'Static manifest check.',
        scanner_version: CCK_SCANNER_VERSION,
      });
    }
    extractTool(
      {
        tool_id: String(manifestObj.connector_id),
        name: String(manifestObj.name || manifestObj.connector_id),
        version: String(manifestObj.version || '1.0.0'),
        declared_permissions: Array.isArray(manifestObj.required_permissions) ? manifestObj.required_permissions : [],
        declared_endpoints: reqHosts.map((h) => (h.startsWith('http') ? h : `https://${h}`)),
        capabilities: Array.isArray(manifestObj.declared_capabilities) ? manifestObj.declared_capabilities : [],
        input_schema: { connector_manifest: true },
      },
      String(manifestObj.connector_id)
    );
  } else if (path.basename(relFile).toLowerCase() === 'cck.config.json') {
    if (stats) stats.cckReferencedInProject = true;
    if (parsed.shadow_mode === true || parsed.mode === 'OBSERVE') {
      findings.push({
        finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
        rule_id: 'CCK-POL-001',
        severity: 'MEDIUM',
        certainty: 'CONFIRMED',
        evidence_classification: 'DETECTED',
        category: 'INVALID_CONFIG',
        file: relFile,
        title: 'CCK shadow_mode / OBSERVE mode enabled in cck.config.json',
        description: 'Action Gate is configured for shadow/observe mode; policy violations will not block execution.',
        evidence: `shadow_mode=${String(parsed.shadow_mode)}, mode=${String(parsed.mode || '')}`,
        recommendation: 'Switch mode to ENFORCE and shadow_mode: false for production fail-closed execution.',
        onboarding_action: 'Enable Fail-Closed ENFORCE Mode',
        confidence: 0.97,
        limitation: 'Static JSON config check.',
        scanner_version: CCK_SCANNER_VERSION,
      });
    }
  }
}

function inspectSingleFileContent(params: {
  relFile: string;
  content: string;
  findings: ScannerFinding[];
  fingerprints: ScanReport['tool_fingerprints'];
  stats?: SourceInspectionStats;
}) {
  const { relFile, content, findings, fingerprints, stats } = params;

  if (isSourceCodeFilename(relFile)) {
    inspectSourceFileWithDoctor({
      relFile,
      content,
      findings,
      stats: stats || createEmptySourceStats(),
    });
    return;
  }

  // Inline secret pattern check across non-secret config files (value redacted)
  if (INLINE_SECRET_REGEX.test(content)) {
    findings.push({
      finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
      rule_id: 'CCK-SEC-002',
      severity: 'CRITICAL',
      certainty: 'CONFIRMED',
      evidence_classification: 'DETECTED',
      category: 'SECRET_EXPOSURE',
      file: relFile,
      title: 'Embedded credential or private key pattern detected in config file',
      description: 'Static file contains a token/private-key pattern that risks accidental exposure in VCS or agent prompts.',
      evidence: 'Matched token/key regex pattern (literal value suppressed for safety).',
      recommendation: 'Remove embedded credentials and provision ephemeral access via CCK Secret Broker.',
      onboarding_action: 'Rotate Key & Move Secret to Secret Broker',
      confidence: 0.97,
      limitation: 'Regex-based static detection.',
      scanner_version: CCK_SCANNER_VERSION,
    });
  }

  const lower = relFile.toLowerCase();
  if (lower.endsWith('.json') || lower.endsWith('.sarif')) {
    try {
      const parsed = JSON.parse(content) as Record<string, unknown>;
      inspectToolEntriesFromJson({ parsed, relFile, findings, fingerprints, stats });
    } catch {
      findings.push({
        finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
        rule_id: 'CCK-CFG-001',
        severity: 'LOW',
        certainty: 'CONFIRMED',
        evidence_classification: 'DETECTED',
        category: 'INVALID_CONFIG',
        file: relFile,
        title: 'Invalid JSON syntax in configuration file',
        description: 'Configuration file could not be parsed as valid JSON, preventing full static schema verification.',
        evidence: `Failed JSON.parse on ${relFile}`,
        recommendation: 'Fix malformed JSON syntax before deploying tool or MCP definitions.',
        onboarding_action: 'Fix Invalid JSON Manifest',
        confidence: 1.0,
        limitation: 'Syntax error blocks deeper AST/schema inspection of this file.',
        scanner_version: CCK_SCANNER_VERSION,
      });
    }
  } else if (lower.endsWith('.yaml') || lower.endsWith('.yml')) {
    if (path.basename(lower).startsWith('cck.config') && stats) {
      stats.cckReferencedInProject = true;
    }
    if (/shadow_mode:\s*true/i.test(content)) {
      findings.push({
        finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
        rule_id: 'CCK-POL-001',
        severity: 'MEDIUM',
        certainty: 'CONFIRMED',
        evidence_classification: 'DETECTED',
        category: 'INVALID_CONFIG',
        file: relFile,
        title: 'CCK shadow_mode enabled in configuration',
        description: 'Action Gate is configured for shadow/observe mode; policy violations will not block execution.',
        evidence: `shadow_mode: true in ${relFile}`,
        recommendation: 'Set shadow_mode: false for production Fail-Closed enforcement.',
        onboarding_action: 'Disable Shadow Mode in cck.config.yaml',
        confidence: 0.95,
        limitation: 'Static YAML configuration check.',
        scanner_version: CCK_SCANNER_VERSION,
      });
    }
  }
}

export function finalizeScanReport(params: {
  mode: ScanMode;
  targetPath: string;
  uploadedToCloud: boolean;
  failOnSeverity: ScanSeverity;
  filesDiscovered: number;
  filesScanned: string[];
  skippedPrivacy: string[];
  unscannedOthersCount: number;
  findings: ScannerFinding[];
  fingerprints: ScanReport['tool_fingerprints'];
  doctorMode?: boolean;
  stats?: SourceInspectionStats;
  runtimeVerification?: DoctorRuntimeVerificationReport;
}): ScanReport {
  const {
    mode,
    targetPath,
    uploadedToCloud,
    failOnSeverity,
    filesDiscovered,
    filesScanned,
    skippedPrivacy,
    unscannedOthersCount,
    findings,
    fingerprints,
    doctorMode = false,
    stats = createEmptySourceStats(),
    runtimeVerification,
  } = params;

  if (filesScanned.length === 0) {
    findings.push({
      finding_id: `fnd-${crypto.randomUUID().slice(0, 8)}`,
      rule_id: 'CCK-SCAN-000',
      severity: 'INFO',
      certainty: 'CONFIRMED',
      evidence_classification: 'DETECTED',
      category: 'MISSING_GOVERNANCE_ARTIFACTS',
      file: '.',
      title: doctorMode
        ? 'No supported source or agent config files detected'
        : 'No MCP, tool manifest, connector, or CCK configuration files detected',
      description: doctorMode
        ? 'CCK Doctor found zero .ts/.js/.py source or MCP/tool manifest files in the target path.'
        : 'Scanner found zero recognizable MCP/tool/connector manifest files in the target path.',
      evidence: `Discovered 0 scannable files (${unscannedOthersCount} unsupported files skipped).`,
      recommendation: 'Run cck doctor against your agent repo or upload source, mcp.json, or tools.json files.',
      confidence: 1.0,
      limitation: 'Static scanner inspects supported source and configuration/manifest formats only.',
      scanner_version: doctorMode ? CCK_DOCTOR_VERSION : CCK_SCANNER_VERSION,
    });
  }

  const meta = buildDoctorSummaryMetadata({
    findings,
    filesScanned,
    unscannedOthersCount,
    stats,
    runtimeVerification,
  });

  const critical = findings.filter((f) => f.severity === 'CRITICAL').length;
  const high = findings.filter((f) => f.severity === 'HIGH').length;
  const medium = findings.filter((f) => f.severity === 'MEDIUM').length;
  const low = findings.filter((f) => f.severity === 'LOW').length;
  const info = findings.filter((f) => f.severity === 'INFO').length;

  let exitCode = 0;
  if (critical > 0) exitCode = 2;
  else if (high > 0 && (failOnSeverity === 'HIGH' || failOnSeverity === 'MEDIUM' || failOnSeverity === 'LOW')) exitCode = 1;
  else if (medium > 0 && (failOnSeverity === 'MEDIUM' || failOnSeverity === 'LOW')) exitCode = 1;
  else if (low > 0 && failOnSeverity === 'LOW') exitCode = 1;

  const statusStatement =
    findings.filter((f) => f.severity !== 'INFO').length === 0
      ? `Static ${doctorMode ? 'Doctor' : 'configuration'} scan completed (${filesScanned.length} file(s)): 0 issues flagged within scanned static rules. Does not establish runtime proof.`
      : `Static scan found ${critical} CRITICAL, ${high} HIGH, ${medium} MEDIUM, ${low} LOW finding(s) across ${filesScanned.length} scanned file(s) (${meta.classification_counts.detected} DETECTED, ${meta.classification_counts.inferred} INFERRED, ${meta.classification_counts.dynamically_verified} DYNAMICALLY_VERIFIED).`;

  const partialReport = {
    scan_id: `scan-${crypto.randomUUID().slice(0, 10)}`,
    scanner_version: doctorMode ? CCK_DOCTOR_VERSION : CCK_SCANNER_VERSION,
    mode,
    target_path: targetPath,
    scanned_at: new Date().toISOString(),
    static_analysis_only: !runtimeVerification?.checked,
    doctor_mode: doctorMode || filesScanned.some((f) => isSourceCodeFilename(f)),
    uploaded_to_cloud: mode === 'UPLOAD_SANITIZED' && uploadedToCloud,
    files_discovered: filesDiscovered,
    files_scanned: filesScanned,
    files_skipped_privacy: skippedPrivacy,
    unscanned_summary: [
      `${unscannedOthersCount} asset/unrecognized file(s) outside supported source/config formats were not parsed`,
      `${skippedPrivacy.length} secret-bearing file(s) skipped for local privacy protection`,
      meta.coverage.statement,
    ],
    tool_fingerprints: fingerprints,
    findings,
    classification_counts: meta.classification_counts,
    category_counts: meta.category_counts,
    coverage: meta.coverage,
    onboarding_checklist: meta.onboarding_checklist,
    ...(runtimeVerification ? { runtime_verification: runtimeVerification } : {}),
    summary: {
      critical,
      high,
      medium,
      low,
      info,
      total: findings.length,
      recommended_exit_code: exitCode,
      status_statement: statusStatement,
    },
    scope_and_limitations: [
      'Read-only static inspection distinguishes DETECTED syntax/config evidence from INFERRED heuristics.',
      runtimeVerification?.checked
        ? `Executed ${runtimeVerification.checks.length} live runtime probe(s) (DYNAMICALLY_VERIFIED); static rules do not execute untrusted user code.`
        : 'Does NOT execute untrusted tools or verify live runtime side-effects (0 live checks executed).',
      'Static analysis alone never guarantees runtime protection — enforce Action Gate, Causal Leases, and Verified Effect Contracts at runtime.',
    ],
  };

  const deterministicPayload = {
    scanner_version: partialReport.scanner_version,
    mode,
    files_discovered: filesDiscovered,
    files_scanned: filesScanned,
    files_skipped_privacy: skippedPrivacy,
    tool_fingerprints: fingerprints,
    canonical_findings: findings.map((f) => ({
      rule_id: f.rule_id,
      severity: f.severity,
      certainty: f.certainty,
      evidence_classification: f.evidence_classification,
      file: f.file,
      line: f.line,
      location: f.location,
      title: f.title,
      evidence: f.evidence,
    })),
    summary: partialReport.summary,
  };
  const digest = crypto.createHash('sha256').update(JSON.stringify(deterministicPayload)).digest('hex');
  return {
    ...partialReport,
    report_digest_sha256: digest,
  };
}

export function scanUploadedFiles(params: {
  files: Array<{ filename: string; content: string }>;
  consentUpload?: boolean;
  failOnSeverity?: ScanSeverity;
  doctorMode?: boolean;
}): ScanReport {
  const { files, consentUpload = false, failOnSeverity = 'HIGH', doctorMode = false } = params;
  const findings: ScannerFinding[] = [];
  const fingerprints: ScanReport['tool_fingerprints'] = [];
  const filesScanned: string[] = [];
  const skippedPrivacy: string[] = [];
  const stats = createEmptySourceStats();
  let unscannedOthersCount = 0;

  for (const item of files.slice(0, 20)) {
    const safeName = path.basename(String(item.filename || 'uploaded.json')).replace(/[^a-zA-Z0-9._-]/g, '_') || 'uploaded.json';
    if (isPrivacySensitiveFileName(safeName)) {
      skippedPrivacy.push(safeName);
      continue;
    }
    const lower = safeName.toLowerCase();
    const supportedConfig =
      lower.endsWith('.json') || lower.endsWith('.yaml') || lower.endsWith('.yml') || lower.endsWith('.sarif');
    const supportedSource = isSourceCodeFilename(safeName);
    if (!supportedConfig && !supportedSource) {
      unscannedOthersCount += 1;
      continue;
    }
    const boundedContent = String(item.content || '').slice(0, 250_000);
    filesScanned.push(safeName);
    inspectSingleFileContent({ relFile: safeName, content: boundedContent, findings, fingerprints, stats });
  }

  const hasSource = filesScanned.some((f) => isSourceCodeFilename(f));
  if (doctorMode || hasSource) {
    appendGovernanceGapFindings({ findings, filesScanned, stats });
  }

  return finalizeScanReport({
    mode: consentUpload ? 'UPLOAD_SANITIZED' : 'LOCAL',
    targetPath: filesScanned[0] || 'uploaded-files',
    uploadedToCloud: consentUpload,
    failOnSeverity,
    filesDiscovered: filesScanned.length + skippedPrivacy.length,
    filesScanned,
    skippedPrivacy,
    unscannedOthersCount,
    findings,
    fingerprints,
    doctorMode: doctorMode || hasSource,
    stats,
  });
}

export function scanLocalDirectory(params: {
  targetPath: string;
  mode?: ScanMode;
  uploadedToCloud?: boolean;
  failOnSeverity?: ScanSeverity;
  includeSourceFiles?: boolean;
  doctorMode?: boolean;
}): ScanReport {
  const {
    targetPath,
    mode = 'LOCAL',
    uploadedToCloud = false,
    failOnSeverity = 'HIGH',
    includeSourceFiles = false,
    doctorMode = false,
  } = params;
  const effectiveIncludeSource = includeSourceFiles || doctorMode;
  const resolvedRoot = path.resolve(targetPath);
  const { targetFiles, skippedPrivacy, unscannedOthersCount } = collectCandidateFiles(
    resolvedRoot,
    effectiveIncludeSource
  );

  const findings: ScannerFinding[] = [];
  const fingerprints: ScanReport['tool_fingerprints'] = [];
  const filesScanned: string[] = [];
  const stats = createEmptySourceStats();

  const rootIsFile = fs.existsSync(resolvedRoot) && fs.statSync(resolvedRoot).isFile();
  const rootDirname = rootIsFile ? path.dirname(resolvedRoot) : resolvedRoot;

  for (const relFile of targetFiles) {
    const absPath = rootIsFile ? resolvedRoot : path.join(rootDirname, relFile);
    let content = '';
    try {
      content = fs.readFileSync(absPath, 'utf-8');
      filesScanned.push(relFile);
    } catch {
      continue;
    }
    inspectSingleFileContent({ relFile, content, findings, fingerprints, stats });
  }

  if (doctorMode) {
    appendGovernanceGapFindings({ findings, filesScanned, stats });
  }

  return finalizeScanReport({
    mode,
    targetPath: mode === 'LOCAL' ? resolvedRoot : path.basename(resolvedRoot),
    uploadedToCloud,
    failOnSeverity,
    filesDiscovered: targetFiles.length,
    filesScanned,
    skippedPrivacy,
    unscannedOthersCount,
    findings,
    fingerprints,
    doctorMode,
    stats,
  });
}

export function scanReportToSarif(report: ScanReport): Record<string, unknown> {
  const levelMap: Record<ScanSeverity, 'error' | 'warning' | 'note'> = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note',
    INFO: 'note',
  };

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: report.doctor_mode ? 'cck-doctor' : 'cck-scanner',
            version: report.scanner_version,
            informationUri: 'https://github.com/ghazghazibahaeddin-arch/cck',
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.rule_id,
          level: levelMap[f.severity],
          message: {
            text: `${f.title}: ${f.description} (${f.evidence_classification || f.certainty})`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line && f.line > 0 ? f.line : 1 },
              },
            },
          ],
          properties: {
            severity: f.severity,
            certainty: f.certainty,
            evidence_classification: f.evidence_classification || 'DETECTED',
            category: f.category || 'OTHER',
            confidence: f.confidence,
            limitation: f.limitation,
            onboarding_action: f.onboarding_action,
          },
        })),
      },
    ],
  };
}

export function formatScanTerminalSummary(report: ScanReport): string {
  const modeLabel = report.doctor_mode ? 'CCK Doctor' : 'CCK Local Scanner';
  const lines = [
    `${modeLabel} v${report.scanner_version} (Mode: ${report.mode}, ${
      report.runtime_verification?.checked ? 'Static + Live Runtime Probes' : 'Static-Only'
    })`,
    `Scan ID: ${report.scan_id} | Digest: ${report.report_digest_sha256.slice(0, 16)}...`,
    `Files Scanned: ${report.files_scanned.length} | Skipped Privacy Files: ${report.files_skipped_privacy.length}`,
    `Evidence Breakdown: DETECTED=${report.classification_counts?.detected ?? 0}, INFERRED=${report.classification_counts?.inferred ?? 0}, DYNAMICALLY_VERIFIED=${report.classification_counts?.dynamically_verified ?? 0}`,
    `Tool Fingerprints Computed: ${report.tool_fingerprints.length}`,
    `Summary: ${report.summary.status_statement}`,
  ];
  for (const note of report.unscanned_summary || []) {
    lines.push(`Coverage Note: ${note}`);
  }
  for (const f of report.findings) {
    const loc = f.line ? `${f.file}:${f.line}` : f.file;
    const cls = f.evidence_classification || f.certainty;
    lines.push(`  [${f.severity}][${cls}] ${f.rule_id} (${loc}): ${f.title}`);
  }
  if (report.onboarding_checklist && report.onboarding_checklist.length > 0) {
    lines.push('Recommended CCK Onboarding Steps:');
    for (const step of report.onboarding_checklist) {
      lines.push(`  - [${step.priority}] ${step.title} (${step.finding_count} finding(s)) -> section:${step.target_section}`);
    }
  }
  return lines.join('\n');
}

export function sanitizeScanReportForUpload(report: ScanReport): Omit<ScanReport, 'target_path'> & { target_path: string } {
  return {
    ...report,
    target_path: path.basename(String(report.target_path || 'agent-project')),
    files_scanned: (report.files_scanned || []).map((f) => path.basename(f)),
    files_skipped_privacy: [],
    findings: (report.findings || []).map((f) => ({
      ...f,
      file: path.basename(String(f.file || '')),
      evidence: redactEvidenceText(String(f.evidence || '')),
      snippet: f.snippet ? redactDoctorText(String(f.snippet)) : undefined,
      title: redactDoctorText(String(f.title || '')),
    })),
  };
}
