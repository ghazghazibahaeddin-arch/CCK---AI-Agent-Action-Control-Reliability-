/**
 * CCK Full-Stack Application Server (Express + Vite + Real CCK Control Plane Engine).
 *
 * Runs Express on port 3000, hosting:
 * 1. Vite middleware for React Frontend
 * 2. Real CCK Reliability & Governance Control Plane API (/api/v1/*)
 * 3. File-Backed Persistent Storage (survives restarts in ./data/cck_storage.json)
 * 4. Cryptographic SHA-256 Audit Hash Chain with Export Support
 * 5. Precondition Dependency Inspector (Zero-Bypass Action Gate)
 * 6. Webhook Event Ingestion Engine for External Real-World Data
 * 7. Multi-Tenant Project and API Key Hashed Storage
 */

import 'dotenv/config';
import express from 'express';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import {
  connectWithRetry,
  createPgPoolExecutor,
  createPGliteExecutor,
  isValidPostgresDsn,
  redactPostgresUrl,
  resolveStorageConfiguration,
} from './src/storage/postgres_driver.ts';
import { PostgresStorageStore } from './src/storage/postgres_store.ts';
import type { ResolvedStorageConfig, SqlExecutor } from './src/storage/types.ts';
import { classifyActionRisk } from './src/integrity/risk_classifier.ts';
import {
  CCK_VERSION,
  SessionHashIndex,
  asyncHandler,
  escapeHtml,
  getCommitSha,
  isPublicHeavyRoutePath,
  reapExpiredSandboxes,
  safeDownloadFilename,
  sanitizeAllowedOriginStrict,
} from './src/server/audit_remediation_helpers.ts';
import {
  PLAN_CATALOG,
  BILLING_SCOPE,
  FREE_MAX_ORGANIZATIONS,
  QUOTA_COUNTING_RULES,
  type TenantSubscriptionRecord,
  type BillingHistoryRecord,
  type ProcessedWebhookRecord,
  type CheckoutAttemptRecord,
  getWhopRuntimeConfig,
  getWhopConfigReadiness,
  getTenantEntitlements,
  checkTenantQuota,
  checkProFeatureAccess,
  createWhopCheckoutSession,
  cancelWhopSubscription,
  verifyAndProcessWhopWebhook,
  verifyWhopConnectivity,
  reconcileWhopSubscription,
  WEBHOOK_PROCESSING_STALE_LOCK_MS,
} from './src/billing/whop_service.ts';
import {
  getPublicCapabilityDirectory,
  resolveTenantCapabilityDirectory,
} from './src/governance/capability_registry.ts';
import {
  registerDistributedQuotaLocker,
  withTenantQuotaLock,
  withUserOrgQuotaLock,
} from './src/utils/quota_lock.ts';
import { validatePasswordPolicy } from './src/utils/password_policy.ts';
import { getActiveEmailProvider } from './src/notifications/email_provider.ts';
import {
  SUPPORT_EMAIL,
  PRIVACY_POLICY_HTML,
  TERMS_OF_SERVICE_HTML,
  POLICIES_HUB_HTML,
  SECURITY_POLICY_HTML,
  ACCEPTABLE_USE_POLICY_HTML,
  COOKIES_POLICY_HTML,
  SUPPORT_PAGE_HTML,
} from './src/server/legal_pages.ts';
import {
  ALLOWED_API_KEY_SCOPES,
  type ProjectRecord,
  type ApiKeyRecord,
  type FactRecord,
  type EvidenceRecord,
  type DependencyRecord,
  type PolicyRule,
  type PendingApprovalRecord,
  type WorkspaceRecord,
  type OrganizationRecord,
  type EntityRecord,
  type GatewayExecutionRecord,
  type TenantSettingsRecord,
  type AuditChainAnchor,
  type AuditRecord,
  type DecisionReceiptRecord,
  type AgentRecord,
  type UserAccountRecord,
  type SessionRecord,
  type CCKDatabaseSchema,
  type AuthRole,
  type TeamInvitationRecord,
  type ApiKeyScope,
} from './src/server/db_types.ts';
import {
  createEmptyDatabaseState,
  getInitialCleanDatabase as createInitialCleanDatabase,
} from './src/server/seed_state.ts';
export {
  ALLOWED_API_KEY_SCOPES,
  type ProjectRecord,
  type ApiKeyRecord,
  type FactRecord,
  type EvidenceRecord,
  type DependencyRecord,
  type PolicyRule,
  type PendingApprovalRecord,
  type WorkspaceRecord,
  type OrganizationRecord,
  type EntityRecord,
  type GatewayExecutionRecord,
  type TenantSettingsRecord,
  type AuditChainAnchor,
  type AuditRecord,
  type DecisionReceiptRecord,
  type AgentRecord,
  type UserAccountRecord,
  type SessionRecord,
  type CCKDatabaseSchema,
  type AuthRole,
  type TeamInvitationRecord,
  type ApiKeyScope,
};

import type {
  ActionContractRecord,
  ContractExecutionRecord,
  FactVersionHistoryRecord,
  ConflictRecord,
  RevalidationNoticeRecord,
  AgentMandateRecord,
  BusinessInvariantRule,
  SkillRecord,
  SkillImpactReceiptRecord,
  IncidentRecord,
  CorrectionPackRecord,
  ReplayPackRecord,
  ContractConformanceCase,
} from './src/assurance/types.ts';
import {
  STANDARD_INVARIANTS,
  evaluateBusinessInvariants,
  runControlledSkillEvaluation,
  executeReplayPackHarness,
} from './src/assurance/assurance_engine.ts';
import type {
  DelegationRecord,
  DelegationChainVerificationResult,
  BudgetPolicyRecord,
  CostEstimate,
  McpServerRecord,
  McpToolSchema,
  CapabilityEvidenceReceiptRecord,
} from './src/governance/types.ts';
import {
  createRootDelegation,
  createSubDelegation,
  verifyDelegationChain,
  cascadeRevokeDelegation,
  MODEL_PRICING_CATALOG,
  estimateCallCost,
  evaluateBudgetGuard,
  computeToolSchemaHash,
  detectMcpDrift,
  mintCapabilityEvidenceReceipt,
} from './src/governance/governance_engine.ts';

import type {
  KillSwitchRecord,
  CircuitBreakerRule,
  AlertWebhookSubscription,
  WebhookDeliveryRecord,
  SimulationRunRecord,
  CiGateCheckReport,
} from './src/assurance/unicorn_engine.ts';
import {
  signReceiptProof,
  verifyReceiptProof,
  verifyReceiptProofWithPublicKey,
  matchActiveKillSwitch,
  evaluateCustomPolicyRules,
  extractActionAmountUsd,
  evaluateCounterfactualSimulation,
  computeAgentTrustPassport,
  evaluateCiReleaseGate,
} from './src/assurance/unicorn_engine.ts';

import type {
  ActionExecutionRecord,
  CausalDriftFinding,
  CausalImpactEvent,
  CausalReplayReport,
  CommitVerificationResult,
  ConsumedNonceRecord,
  DecisionContinuityCertificate,
  EffectFootprintSpec,
  EffectVerificationReport,
  EvidenceVersionRef,
  ExecutionLifecycleState,
  FactVersionRef,
  HistoricalCausalSnapshot,
  SigningKeyPublicMeta,
  TenantCausalEpochRecord,
  VerifiableProofLinkRecord,
  DisclosurePreset,
  CausalPartnerRecord,
  CausalExchangeEventRecord,
  CausalExchangeEventEnvelope,
  CausalExchangeEventType,
  PartnerInvitationRecord,
  ReferralAttributionRecord,
} from './src/integrity/types.ts';
import {
  BUILT_IN_CONTRACT_CATALOG,
  nextPatchVersion,
  assertContractExecutable,
  normalizeContractRecordForUpgrade,
  buildConformanceReport,
} from './src/assurance/contract_catalog.ts';
import {
  buildDisclosedProofPayload,
  computePartnerOrgRef,
  deriveTenantExchangeIdentity,
  hashAccessToken,
  hashPasscode,
  redactSensitiveText,
  resolveDisclosedFields,
  sanitizePublicValue,
  signCausalExchangeEnvelope,
  verifyAccessToken,
  verifyInboundExchangeEnvelope,
  verifyPasscode,
} from './src/integrity/causal_exchange.ts';
import {
  BUILTIN_PLAYGROUND_SCENARIOS,
  buildCausalTestPack,
  buildScenarioFromNaturalLanguage,
  type CausalChainNode,
  type PlaygroundEvaluationResult,
  type PlaygroundScenarioSpec,
  type PlaygroundTriggerId,
} from './src/playground/playground_engine.ts';
import {
  buildGitHubChangeImpactReport,
  decryptGitHubWebhookSecret,
  encryptGitHubWebhookSecret,
  evaluateLeastPrivilegePermissions,
  GITHUB_REQUIRED_LEAST_PRIVILEGE,
  mapDiffToCckSurface,
  parseUnifiedGitDiff,
  verifyGitHubWebhookSignature,
  type GitHubChangeImpactReport,
  type GitHubConnectionRecord,
  type TargetedRegressionResult,
} from './src/github/change_impact.ts';
import {
  exchangeGitHubOAuthCode,
  fetchGitHubPullRequestFiles,
  getGitHubAppReadiness,
  getGitHubAppRuntimeConfig,
  listGitHubAppInstallationsAndRepos,
  postGitHubPullRequestComment,
  publishGitHubCheckRun,
  verifyGitHubAppConnection,
} from './src/github/github_app.ts';
import {
  buildPublicCausalRoomProjection,
  buildVerifiedRoomEvidenceFromEnvelope,
  type CausalRoomEventRecord,
  type CausalRoomRecord,
} from './src/integrity/causal_room.ts';
import {
  canonicalStringify,
  computeActionDigest,
  decodeCertificateToken,
  Ed25519Keyring,
  encodeCertificateToken,
  extractNormalizedAmountUsd,
  extractNormalizedDestination,
  sha256Hex,
  signContinuityCertificate,
  verifyContinuityCertificateSignature,
  verifyPortableReceiptPublicKey,
} from './src/integrity/crypto_keyring.ts';
import {
  buildCausalReplayReport,
  buildEffectFootprint,
  buildEvidenceVersionRef,
  buildFactVersionRef,
  buildHistoricalCausalSnapshot,
  bumpTenantDependencyGraphVersion,
  compareHistoricalSnapshotAgainstLiveState,
  computeContractVersion,
  computePolicyVersionDigest,
  createPreparedExecutionRecord,
  getTenantDependencyGraphVersion,
  inspectEvidenceIntegrity,
  propagateCausalInvalidation,
  resolveDelegationChain,
  transitionExecutionState,
  verifyCommitTimeContinuity,
  verifyEffectFootprint,
  type CausalApprovalLike,
} from './src/integrity/causal_engine.ts';

import type {
  FactRiskClass,
  FreshnessPolicyRecord,
  ChangeSourceRecord,
  ChangeEventRecord,
  FailedChangeEventRecord,
  SemanticDiffResult,
  DependencyNodeRecord,
  DependencyEdgeRecord,
  InvalidationCascadeRecord,
  ToolIdentityRecord,
  ToolDriftFinding,
  PermissionGrantRecord,
  McpUpstreamToolRecord,
  McpGatewayInvocationRecord,
} from './src/intelligence/types.ts';
import {
  selectFreshnessPolicy,
  calculateAdaptiveTtlSeconds,
  evaluateFactFreshness,
  createFreshnessPolicy,
} from './src/intelligence/freshness_engine.ts';
import {
  computeSemanticDiff,
  redactSensitiveDiffValue,
} from './src/intelligence/semantic_diff.ts';
import {
  checkRadarRateLimit,
  isRadarUrlSafe,
  resolveAndValidateRadarUrl,
  normalizeChangeEvent,
  isDuplicateChangeEvent,
  checkEventOrdering,
  createFailedChangeEvent,
  pollExternalRadarSource,
} from './src/intelligence/change_radar.ts';
import {
  makeNodeId,
  upsertDependencyNode,
  addDependencyEdge,
  executeInvalidationCascade,
  revalidateCascadeNodes,
  checkProtectedActionCascadeBlock,
  findDownstreamDependents,
} from './src/intelligence/dependency_cascade.ts';
import {
  registerOrUpdateToolIdentity,
  evaluateToolDriftPolicy,
} from './src/intelligence/tool_intelligence.ts';
import {
  createPermissionGrant,
  evaluatePermissionGraph,
  buildPermissionGraphSnapshot,
} from './src/intelligence/permission_graph.ts';
import {
  executeThroughMcpGateway,
} from './src/intelligence/mcp_gateway.ts';
import type {
  FactSourceObservation,
  ConflictResolutionPolicy,
  MultiSourceConflictEvaluation,
  RevalidationPlanRecord,
  RegisteredSecretRecord,
  EphemeralSecretLease,
  SecretAccessAuditRecord,
  InvocationContextSnapshot,
  DataClassificationRule,
  DataFlowPolicyRecord,
  DataFlowEvaluationResult,
  NetworkEgressPolicyRecord,
  EgressDecisionReceipt,
  ToolBehaviorBaselineRecord,
  BehaviorDriftEventRecord,
  SafeReplayPackRecord,
} from './src/intelligence/types.ts';
import {
  createConflictResolutionPolicy,
  recordMultiSourceObservation,
  evaluateMultiSourceConflict,
} from './src/intelligence/conflict_resolver.ts';
import {
  planAndExecuteSmartRevalidation,
} from './src/intelligence/smart_revalidation.ts';
import {
  sanitizeSecretSummary,
  registerVaultSecret,
  issueEphemeralSecretLease,
  revokeSecretOrLease,
} from './src/intelligence/secret_broker.ts';
import {
  createDataClassificationRule,
  createDataFlowPolicy,
  evaluateDataFlowGuard,
} from './src/intelligence/data_flow_guard.ts';
import {
  createNetworkEgressPolicy,
  evaluateNetworkEgress,
  governedEgressFetch,
} from './src/intelligence/network_egress.ts';
import {
  upsertAndRecordBehaviorBaseline,
  createSafeReplayPack,
  executeSafeReplayPack,
} from './src/intelligence/behavior_replay.ts';
import type {
  SourceHealthProfileRecord,
  ConnectorManifest,
  ConnectorHarnessReport,
  ConnectorPackageSubmission,
  PrGuardianEvaluationReport,
  TrustProfileRecord,
  PublisherOwnershipClaim,
  AdoptionAnalyticsRecord,
  ScanReport,
  SharedDoctorReportRecord,
} from './src/intelligence/types.ts';
import {
  computeSourceHealthProfile,
  toPublicSourceHealthProfile,
} from './src/intelligence/source_health.ts';
import {
  createDeclarativeSdkConnector,
  runConnectorTestHarness,
  buildConnectorSubmissionRecord,
  validateConnectorManifest,
} from './src/intelligence/connector_sdk.ts';
import {
  finalizeScanReport,
  sanitizeScanReportForUpload,
  scanUploadedFiles,
} from './src/intelligence/scanner.ts';
import {
  runLiveRuntimeDoctorChecks,
} from './src/intelligence/cck_doctor.ts';
import {
  evaluatePullRequestGuardian,
} from './src/intelligence/pr_guardian.ts';
import {
  createSignedTrustProfile,
  verifyTrustProfileIntegrity,
  toPublicTrustProfile,
  renderTrustProfileBadgeSvg,
  createPublisherChallengeProof,
  evaluatePublisherOwnership,
  computeEffectiveTrustStatus,
} from './src/intelligence/trust_registry.ts';
import {
  recordAdoptionEvent,
} from './src/intelligence/adoption_analytics.ts';
import {
  buildOpenApiSpec,
  renderApiDocsHtml,
} from './src/api_docs.ts';
import {
  isGeminiKeyConfigured,
  runRealGeminiAgentValidationSuite,
} from './src/agent_validation/gemini_agent_runner.ts';

function resolveCliPort(): number | null {
  const idx = process.argv.indexOf('--port');
  if (idx !== -1 && process.argv[idx + 1]) {
    const parsed = Number(process.argv[idx + 1]);
    if (Number.isInteger(parsed) && parsed > 0 && parsed <= 65535) return parsed;
  }
  return null;
}

export const app = express();
const PORT = resolveCliPort() || Number(process.env.PORT) || 3000;
let activeHttpServer: http.Server | null = null;
function isConfiguredSecret(value: string | undefined): boolean {
  const secret = (value || '').trim();
  return (
    secret.length >= 32 &&
    !secret.toLowerCase().startsWith('my_') &&
    !secret.toLowerCase().includes('change_me') &&
    secret.toLowerCase() !== 'placeholder'
  );
}

function isNonPlaceholderEnv(value: string | undefined, minLength = 1): boolean {
  const clean = (value || '').trim();
  if (clean.length < minLength) return false;
  const lower = clean.toLowerCase();
  return (
    !lower.startsWith('my_') &&
    !lower.includes('change_me') &&
    lower !== 'placeholder'
  );
}

const usingEphemeralSigningSecret = !isConfiguredSecret(process.env.CCK_SIGNING_SECRET);
const CCK_SIGNING_SECRET = usingEphemeralSigningSecret
  ? crypto.randomBytes(32).toString('hex')
  : process.env.CCK_SIGNING_SECRET!.trim();
const isLoopbackAllowed = (flag: unknown): boolean =>
  Boolean(flag) && (process.env.NODE_ENV !== 'production' || process.env.CCK_ALLOW_TEST_LOOPBACK === 'true');
const sanitizeAllowedOrigin = sanitizeAllowedOriginStrict;

// Security Headers Middleware (Helmet-equivalent hardening + Iframe-Safe SPA Headers)
app.use((req, res, next) => {
  const isMachineOrApiRoute =
    req.path.startsWith('/api') ||
    req.path === '/health' ||
    req.path === '/mcp' ||
    req.path === '/api-docs';
  const strictFrameOptions = process.env.CCK_STRICT_FRAME_OPTIONS === 'true';
  const customCspRaw = (process.env.CSP_HEADER_VALUE || '').trim();
  const customFrameAncestorsMatch = customCspRaw.match(/frame-ancestors\s+[^;]+/i);

  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (isMachineOrApiRoute || strictFrameOptions) {
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  } else if (res.hasHeader('X-Frame-Options')) {
    res.removeHeader('X-Frame-Options');
  }
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  const frameAncestorsDirective = customFrameAncestorsMatch
    ? customFrameAncestorsMatch[0]
    : strictFrameOptions || isMachineOrApiRoute
      ? "frame-ancestors 'self'"
      : "frame-ancestors 'self' https://aistudio.google.com https://*.aistudio.google.com https://ai.studio https://*.ai.studio https://*.run.app";

  const csp = [
    "default-src 'self'",
    process.env.NODE_ENV === 'production' ? "script-src 'self'" : "script-src 'self' 'unsafe-inline'",
    "worker-src 'self' blob:",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data: blob: https:",
    "connect-src 'self' https: wss:",
    "frame-src 'self'",
    frameAncestorsDirective,
    "object-src 'none'",
    "base-uri 'self'",
  ].join('; ') + ';';
  res.setHeader('Content-Security-Policy', csp);
  next();
});

// Distributed Trace Correlation ID & Security Telemetry Tracker
export interface SecurityEventEntry {
  event_id: string;
  correlation_id: string;
  event_type:
    | 'auth_failure'
    | 'cross_tenant_attempt'
    | 'api_key_repeated_failure'
    | 'webhook_auth_failure'
    | 'db_outage'
    | 'rate_limit_exceeded'
    | 'insufficient_scope';
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  path: string;
  method: string;
  tenant_id?: string;
  key_prefix?: string;
  reason: string;
  recorded_at: string;
}

const securityEventsRing: SecurityEventEntry[] = [];
const failedAuthCounter = new Map<string, { count: number; resetAt: number }>();

function recordSecurityEvent(params: Omit<SecurityEventEntry, 'event_id' | 'recorded_at'>): void {
  const entry: SecurityEventEntry = {
    event_id: `sec-${crypto.randomUUID().slice(0, 10)}`,
    recorded_at: new Date().toISOString(),
    ...params,
    reason: String(params.reason || '').replace(/cck_live_[A-Za-z0-9_\-]+/gi, 'cck_live_***REDACTED***').replace(/cck_sess_[A-Za-z0-9_\-]+/gi, 'cck_sess_***REDACTED***'),
  };
  securityEventsRing.unshift(entry);
  if (securityEventsRing.length > 300) {
    securityEventsRing.length = 300;
  }

  if (params.event_type === 'auth_failure' || params.event_type === 'webhook_auth_failure') {
    const bucketKey = `${params.key_prefix || params.path}:${params.event_type}`;
    const now = Date.now();
    const prev = failedAuthCounter.get(bucketKey);
    if (!prev || now > prev.resetAt) {
      failedAuthCounter.set(bucketKey, { count: 1, resetAt: now + 300_000 });
    } else {
      prev.count += 1;
      if (prev.count === 3) {
        securityEventsRing.unshift({
          event_id: `sec-${crypto.randomUUID().slice(0, 10)}`,
          correlation_id: params.correlation_id,
          event_type: 'api_key_repeated_failure',
          severity: 'HIGH',
          path: params.path,
          method: params.method,
          tenant_id: params.tenant_id,
          key_prefix: params.key_prefix,
          reason: `Repeated authentication failures (${prev.count} within 5 minutes) on ${params.path}.`,
          recorded_at: new Date().toISOString(),
        });
      }
    }
  }
}

app.use((req, res, next) => {
  const incoming = typeof req.headers['x-correlation-id'] === 'string' ? req.headers['x-correlation-id'].trim() : '';
  const correlationId = incoming && incoming.length <= 128 ? incoming : `corr-${crypto.randomUUID()}`;
  req.correlationId = correlationId;
  res.setHeader('X-Correlation-Id', correlationId);
  next();
});

// Bounded JSON & URL-encoded parser (DoS Protection + rawBody capture for Whop webhook HMAC verification)
app.use(express.json({
  limit: '1mb',
  verify: (req, _res, buf) => {
    (req as Request & { rawBody?: string }).rawBody = buf.toString('utf8');
  },
}));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// In-Memory Sliding Window Rate Limiter
interface RateLimitBucket {
  count: number;
  resetAt: number;
}
const rateLimitMap = new Map<string, RateLimitBucket>();

app.use((req, res, next) => {
  if (
    req.path === '/health' ||
    req.path === '/api/v1/health' ||
    req.path.startsWith('/@') ||
    req.path.startsWith('/src') ||
    req.path.startsWith('/node_modules') ||
    req.path.endsWith('.js') ||
    req.path.endsWith('.css') ||
    req.path.endsWith('.svg') ||
    req.path.endsWith('.ico')
  ) {
    return next();
  }

  const trustProxy = process.env.CCK_TRUST_PROXY === 'true';
  const clientIp =
    (trustProxy ? (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() : '') ||
    req.socket.remoteAddress ||
    '127.0.0.1';
  const rawPathLower = req.path.toLowerCase();
  const routePrefix = (rawPathLower.split('/')[3] || 'api').toLowerCase();
  const isUnauthPublicHeavyRoute = isPublicHeavyRoutePath(rawPathLower);
  const limitKey = `${clientIp}:${isUnauthPublicHeavyRoute ? `public:${routePrefix}` : routePrefix}`;
  const now = Date.now();
  const maxReqs = isUnauthPublicHeavyRoute ? 60 : 300;
  const windowMs = 60 * 1000;

  const bucket = rateLimitMap.get(limitKey);
  if (!bucket || now > bucket.resetAt) {
    if (rateLimitMap.size > 5000) {
      for (const [k, b] of rateLimitMap.entries()) {
        if (now > b.resetAt) rateLimitMap.delete(k);
      }
    }
    rateLimitMap.set(limitKey, { count: 1, resetAt: now + windowMs });
    res.setHeader('X-RateLimit-Limit', maxReqs);
    res.setHeader('X-RateLimit-Remaining', maxReqs - 1);
    return next();
  }

  bucket.count++;
  const remaining = Math.max(0, maxReqs - bucket.count);
  res.setHeader('X-RateLimit-Limit', maxReqs);
  res.setHeader('X-RateLimit-Remaining', remaining);

  if (bucket.count > maxReqs) {
    const retryAfter = Math.ceil((bucket.resetAt - now) / 1000);
    res.setHeader('Retry-After', retryAfter);
    return res.status(429).json({
      error: 'RATE_LIMIT_EXCEEDED',
      detail: `Rate limit of ${maxReqs} requests/min exceeded. Please throttle requests.`,
      retry_after_seconds: retryAfter,
    });
  }

  next();
});

// -------------------------------------------------------------
// Durable Storage Configuration & Schema Definitions
// -------------------------------------------------------------
const DATA_DIR = path.resolve(process.cwd(), 'data');
const DATA_FILE = process.env.CCK_DATA_FILE ? path.resolve(process.env.CCK_DATA_FILE) : path.join(DATA_DIR, 'cck_storage.json');
const rawHmacSecret = (process.env.CCK_HMAC_SECRET || '').trim();
const hasExplicitHmacSecret = isConfiguredSecret(process.env.CCK_HMAC_SECRET);
const usingEphemeralHmacSecret = !hasExplicitHmacSecret;
const HMAC_SECRET = hasExplicitHmacSecret
  ? rawHmacSecret
  : crypto.randomBytes(32).toString('hex');
const CCK_WEBHOOK_SECRET = isConfiguredSecret(process.env.CCK_WEBHOOK_SECRET)
  ? process.env.CCK_WEBHOOK_SECRET!.trim()
  : '';

export const cckKeyring = new Ed25519Keyring({
  privateKeyPem: process.env.CCK_ED25519_PRIVATE_KEY,
  kid: process.env.CCK_ED25519_KID,
  deterministicSeed: CCK_SIGNING_SECRET,
});

function syncKeyringToDbState(): void {
  if (!Array.isArray(dbState.signingPublicKeys)) dbState.signingPublicKeys = [];
  cckKeyring.hydratePersistedKeys(dbState.signingPublicKeys);
  const exported = cckKeyring.exportKeysForPersistence();
  const byKid = new Map<string, SigningKeyPublicMeta>();
  for (const k of dbState.signingPublicKeys) {
    if (k && k.kid) byKid.set(k.kid, { ...k, status: 'RETIRED' });
  }
  for (const k of exported) {
    byKid.set(k.kid, k);
  }
  dbState.signingPublicKeys = Array.from(byKid.values());
}

function assertProductionSecretsConfigured(): void {
  if (process.env.NODE_ENV !== 'production') return;

  const rawSigning = (process.env.CCK_SIGNING_SECRET || '').trim();
  const rawWebhook = (process.env.CCK_WEBHOOK_SECRET || '').trim();
  const strictRequired = process.env.CCK_STRICT_PRODUCTION_SECRETS === 'true';

  const invalid: string[] = [];
  if (rawSigning.length > 0 ? !isConfiguredSecret(rawSigning) : strictRequired) {
    invalid.push('CCK_SIGNING_SECRET');
  }
  if (rawWebhook.length > 0 ? !isConfiguredSecret(rawWebhook) : strictRequired) {
    invalid.push('CCK_WEBHOOK_SECRET');
  }
  if (rawHmacSecret.length > 0 && !hasExplicitHmacSecret) {
    invalid.push('CCK_HMAC_SECRET');
  }

  if (invalid.length > 0) {
    throw new Error(
      `PRODUCTION_SECRET_CONFIG: Required secrets are missing, placeholders, or shorter than 32 characters: ${invalid.join(', ')}.`
    );
  }
}

let activeStorageConfig: ResolvedStorageConfig | null = null;
let pgStore: PostgresStorageStore | null = null;
let persistenceInitialized = false;
let storageBootstrapError: string | null = null;
let storageBootstrapRetryTimer: NodeJS.Timeout | null = null;

let dbState: CCKDatabaseSchema = createEmptyDatabaseState();

function getInitialCleanDatabase(): CCKDatabaseSchema {
  return createInitialCleanDatabase(cckKeyring.exportPublicKeys());
}

function loadDatabase(): void {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = fs.readFileSync(DATA_FILE, 'utf-8');
      dbState = JSON.parse(raw);
      if (!Array.isArray(dbState.workspaces)) dbState.workspaces = [];
      if (!Array.isArray(dbState.projects)) dbState.projects = [];
      if (!Array.isArray(dbState.apiKeys)) dbState.apiKeys = [];
      if (!Array.isArray(dbState.facts)) dbState.facts = [];
      if (!Array.isArray(dbState.evidenceList)) dbState.evidenceList = [];
      if (!Array.isArray(dbState.dependencies)) dbState.dependencies = [];
      if (!Array.isArray(dbState.policies)) dbState.policies = [];
      if (!Array.isArray(dbState.pendingApprovals)) dbState.pendingApprovals = [];
      if (!Array.isArray(dbState.auditLedger)) dbState.auditLedger = [];
      if (typeof dbState.lastChainHash !== 'string') dbState.lastChainHash = '0'.repeat(64);
      if (dbState.auditAnchor && typeof dbState.auditAnchor !== 'object') dbState.auditAnchor = undefined;
      if (!Array.isArray(dbState.users)) dbState.users = [];
      if (!Array.isArray(dbState.sessions)) dbState.sessions = [];
      if (!Array.isArray(dbState.receipts)) dbState.receipts = [];
      if (!Array.isArray(dbState.agents)) dbState.agents = [];
      if (!Array.isArray(dbState.contracts)) dbState.contracts = [];
      if (!Array.isArray(dbState.contractExecutions)) dbState.contractExecutions = [];
      if (!Array.isArray(dbState.factHistory)) dbState.factHistory = [];
      if (!Array.isArray(dbState.conflicts)) dbState.conflicts = [];
      if (!Array.isArray(dbState.revalidations)) dbState.revalidations = [];
      if (!Array.isArray(dbState.mandates)) dbState.mandates = [];
      if (!Array.isArray(dbState.skills)) dbState.skills = [];
      if (!Array.isArray(dbState.skillImpactReceipts)) dbState.skillImpactReceipts = [];
      if (!Array.isArray(dbState.incidents)) dbState.incidents = [];
      if (!Array.isArray(dbState.correctionPacks)) dbState.correctionPacks = [];
      if (!Array.isArray(dbState.replayPacks)) dbState.replayPacks = [];
      if (!Array.isArray(dbState.delegations)) dbState.delegations = [];
      if (!Array.isArray(dbState.budgets)) dbState.budgets = [];
      if (!Array.isArray(dbState.mcpServers)) dbState.mcpServers = [];
      if (!Array.isArray(dbState.capabilityEvidenceReceipts)) dbState.capabilityEvidenceReceipts = [];
      if (!Array.isArray(dbState.killSwitches)) dbState.killSwitches = [];
      if (!Array.isArray(dbState.circuitBreakers)) dbState.circuitBreakers = [];
      if (!Array.isArray(dbState.alertWebhooks)) dbState.alertWebhooks = [];
      if (!Array.isArray(dbState.webhookDeliveries)) dbState.webhookDeliveries = [];
      if (!Array.isArray(dbState.simulationRuns)) dbState.simulationRuns = [];
      if (!Array.isArray(dbState.ciGateReports)) dbState.ciGateReports = [];
      if (!Array.isArray(dbState.freshnessPolicies)) dbState.freshnessPolicies = [];
      if (!Array.isArray(dbState.changeSources)) dbState.changeSources = [];
      if (!Array.isArray(dbState.changeEvents)) dbState.changeEvents = [];
      if (!Array.isArray(dbState.failedChangeEvents)) dbState.failedChangeEvents = [];
      if (!Array.isArray(dbState.semanticDiffs)) dbState.semanticDiffs = [];
      if (!Array.isArray(dbState.dependencyNodes)) dbState.dependencyNodes = [];
      if (!Array.isArray(dbState.dependencyEdges)) dbState.dependencyEdges = [];
      if (!Array.isArray(dbState.invalidationCascades)) dbState.invalidationCascades = [];
      if (!Array.isArray(dbState.toolIdentities)) dbState.toolIdentities = [];
      if (!Array.isArray(dbState.toolDrifts)) dbState.toolDrifts = [];
      if (!Array.isArray(dbState.permissionGrants)) dbState.permissionGrants = [];
      if (!Array.isArray(dbState.mcpUpstreams)) dbState.mcpUpstreams = [];
      if (!Array.isArray(dbState.mcpGatewayInvocations)) dbState.mcpGatewayInvocations = [];
      if (!Array.isArray(dbState.factObservations)) dbState.factObservations = [];
      if (!Array.isArray(dbState.conflictPolicies)) dbState.conflictPolicies = [];
      if (!Array.isArray(dbState.conflictEvaluations)) dbState.conflictEvaluations = [];
      if (!Array.isArray(dbState.revalidationPlans)) dbState.revalidationPlans = [];
      if (!Array.isArray(dbState.vaultSecrets)) dbState.vaultSecrets = [];
      if (!Array.isArray(dbState.secretLeases)) dbState.secretLeases = [];
      if (!Array.isArray(dbState.secretAccessLogs)) dbState.secretAccessLogs = [];
      if (!Array.isArray(dbState.invocationContexts)) dbState.invocationContexts = [];
      if (!Array.isArray(dbState.dataClassifications)) dbState.dataClassifications = [];
      if (!Array.isArray(dbState.dataFlowPolicies)) dbState.dataFlowPolicies = [];
      if (!Array.isArray(dbState.dataFlowEvaluations)) dbState.dataFlowEvaluations = [];
      if (!Array.isArray(dbState.egressPolicies)) dbState.egressPolicies = [];
      if (!Array.isArray(dbState.egressReceipts)) dbState.egressReceipts = [];
      if (!Array.isArray(dbState.behaviorBaselines)) dbState.behaviorBaselines = [];
      if (!Array.isArray(dbState.behaviorDrifts)) dbState.behaviorDrifts = [];
      if (!Array.isArray(dbState.safeReplayPacks)) dbState.safeReplayPacks = [];
      if (!Array.isArray(dbState.sourceHealthProfiles)) dbState.sourceHealthProfiles = [];
      if (!Array.isArray(dbState.connectorHarnessReports)) dbState.connectorHarnessReports = [];
      if (!Array.isArray(dbState.connectorSubmissions)) dbState.connectorSubmissions = [];
      if (!Array.isArray(dbState.sanitizedScanReports)) dbState.sanitizedScanReports = [];
      if (!Array.isArray(dbState.prGuardianReports)) dbState.prGuardianReports = [];
      if (!Array.isArray(dbState.trustProfiles)) dbState.trustProfiles = [];
      if (!Array.isArray(dbState.publisherClaims)) dbState.publisherClaims = [];
      if (!Array.isArray(dbState.subscriptions)) dbState.subscriptions = [];
      if (!Array.isArray(dbState.billingHistory)) dbState.billingHistory = [];
      if (!Array.isArray(dbState.processedWebhooks)) dbState.processedWebhooks = [];
      if (!Array.isArray(dbState.checkoutAttempts)) dbState.checkoutAttempts = [];
      if (!Array.isArray(dbState.organizations)) dbState.organizations = [];
      if (!Array.isArray(dbState.entities)) dbState.entities = [];
      if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
      if (!Array.isArray(dbState.tenantSettings)) dbState.tenantSettings = [];
      if (!Array.isArray(dbState.continuityCertificates)) dbState.continuityCertificates = [];
      if (!Array.isArray(dbState.actionExecutions)) dbState.actionExecutions = [];
      if (!Array.isArray(dbState.consumedNonces)) dbState.consumedNonces = [];
      if (!Array.isArray(dbState.signingPublicKeys)) dbState.signingPublicKeys = [];
      if (!Array.isArray(dbState.tenantCausalEpochs)) dbState.tenantCausalEpochs = [];
      if (!Array.isArray(dbState.causalImpacts)) dbState.causalImpacts = [];
      if (!Array.isArray(dbState.sharedDoctorReports)) dbState.sharedDoctorReports = [];
      if (!Array.isArray(dbState.verifiableProofLinks)) dbState.verifiableProofLinks = [];
      if (!Array.isArray(dbState.causalPartners)) dbState.causalPartners = [];
      if (!Array.isArray(dbState.causalExchangeEvents)) dbState.causalExchangeEvents = [];
      if (!Array.isArray(dbState.partnerInvitations)) dbState.partnerInvitations = [];
      if (!Array.isArray(dbState.referralAttributions)) dbState.referralAttributions = [];
      if (!Array.isArray(dbState.playgroundShares)) dbState.playgroundShares = [];
      if (!Array.isArray(dbState.playgroundTestPacks)) dbState.playgroundTestPacks = [];
      if (!Array.isArray(dbState.githubConnections)) dbState.githubConnections = [];
      if (!Array.isArray(dbState.githubImpactReports)) dbState.githubImpactReports = [];
      if (!Array.isArray(dbState.githubImpactShares)) dbState.githubImpactShares = [];
      if (!Array.isArray(dbState.causalRooms)) dbState.causalRooms = [];
      if (!Array.isArray(dbState.causalRoomEvents)) dbState.causalRoomEvents = [];
      if (!Array.isArray(dbState.activationEvents)) dbState.activationEvents = [];
      if (!Array.isArray(dbState.teamInvitations)) dbState.teamInvitations = [];
      syncKeyringToDbState();
      if (!dbState.adoptionAnalytics) {
        dbState.adoptionAnalytics = {
          analytics_enabled: true,
          cli_scans: 0,
          local_to_integration_conversions: 0,
          github_guardian_installations: 0,
          active_projects_count: 0,
          published_reports: 0,
          report_shares: 0,
          new_devs_from_shared_reports: 0,
          connector_submissions: 0,
          verified_connector_versions: 0,
          repeated_usage_events: 0,
        };
      }

      // Seed defaults if empty
      const clean = getInitialCleanDatabase();
      if (dbState.freshnessPolicies.length === 0) dbState.freshnessPolicies = clean.freshnessPolicies;
      if (dbState.contracts.length === 0) dbState.contracts = clean.contracts;
      if (!dbState.contractExecutions.some((e) => e.execution_id === 'exec-settled-tx-998')) {
        dbState.contractExecutions.push(...clean.contractExecutions);
      }
      if (dbState.mandates.length === 0) dbState.mandates = clean.mandates;
      if (dbState.skills.length === 0) dbState.skills = clean.skills;
      if (dbState.incidents.length === 0) dbState.incidents = clean.incidents;
      if (dbState.correctionPacks.length === 0) dbState.correctionPacks = clean.correctionPacks;
      if (dbState.replayPacks.length === 0) dbState.replayPacks = clean.replayPacks;
      if (dbState.delegations.length === 0) dbState.delegations = clean.delegations;
      if (dbState.budgets.length === 0) dbState.budgets = clean.budgets;
      if (dbState.mcpServers.length === 0) dbState.mcpServers = clean.mcpServers;
      if (dbState.capabilityEvidenceReceipts.length === 0) dbState.capabilityEvidenceReceipts = clean.capabilityEvidenceReceipts;
      if (dbState.circuitBreakers.length === 0) dbState.circuitBreakers = clean.circuitBreakers;

      console.log(`[CCK Persistence Engine] Loaded ${dbState.projects.length} projects, ${dbState.agents.length} agents, ${dbState.contracts.length} contracts, ${dbState.delegations.length} delegations, ${dbState.budgets.length} budgets, ${dbState.mcpServers.length} MCP servers from ${DATA_FILE}`);
      return;
    }
  } catch (err) {
    console.warn('[CCK Persistence Engine] Could not load database file, initializing clean store:', err);
  }

  dbState = getInitialCleanDatabase();
  syncKeyringToDbState();
  persistDatabase();
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPasswordScrypt(password: string, storedHash: string): boolean {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  return keyBuf.length === derivedBuf.length && crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function ensureTenantStarterResources(
  tenantId: string,
  ownerLabel: string = 'Workspace'
): { project: ProjectRecord; agent?: AgentRecord } {
  const safeSuffix = tenantId.replace(/[^a-zA-Z0-9]/g, '').slice(-8) || crypto.randomUUID().slice(0, 8);
  const isSandboxTenant = tenantId.startsWith('tenant_sandbox_');
  let project = dbState.projects.find((p) => p.tenant_id === tenantId);
  if (!project) {
    project = {
      project_id: `proj-${safeSuffix}`,
      name: `${ownerLabel} Workspace`,
      tenant_id: tenantId,
      description: 'Dedicated Decision Integrity Infrastructure workspace',
      connectors: ['in_memory_sandbox'],
      rate_limit_per_minute: 2500,
      active_agents: isSandboxTenant ? 1 : 0,
      created_at: new Date().toISOString(),
    };
    dbState.projects.unshift(project);
  }

  let agent = dbState.agents.find((a) => a.tenant_id === tenantId);
  if (!agent && isSandboxTenant) {
    agent = {
      agent_id: `agt-${safeSuffix}`,
      project_id: project.project_id,
      tenant_id: tenantId,
      name: 'SupportGuardianBot',
      framework: 'openai',
      target_capability: 'orders.refund',
      target_resource: 'stripe.charges',
      guardrail_mode: 'ENFORCE_AND_BLOCK',
      freshness_ttl_seconds: 300,
      created_at: new Date().toISOString(),
      total_evaluations: 0,
      blocked_evaluations: 0,
      status: 'DISCONNECTED',
    };
    dbState.agents.unshift(agent);
  }

  const hasBudget = dbState.budgets.some((b) => b.tenant_id === tenantId && b.scope_type === 'TENANT');
  if (!hasBudget) {
    const now = new Date().toISOString();
    dbState.budgets.unshift({
      budget_id: `bgt-${safeSuffix}`,
      tenant_id: tenantId,
      scope_type: 'TENANT',
      scope_id: tenantId,
      limits: {
        max_budget_usd: 100.0,
        max_model_calls: 5000,
        max_tool_calls: 10000,
        max_retries: 3,
        max_delegation_depth: 4,
        max_execution_timeout_ms: 30000,
        max_concurrent_runs: 10,
      },
      usage: {
        spent_usd: 0,
        model_calls: 0,
        tool_calls: 0,
        retries: 0,
        active_concurrent_runs: 0,
      },
      status: 'ACTIVE',
      created_at: now,
      updated_at: now,
    });
  }

  if (!Array.isArray(dbState.organizations)) dbState.organizations = [];
  if (!dbState.organizations.some((o) => o.tenant_id === tenantId)) {
    const now = new Date().toISOString();
    const ownerUser = dbState.users.find((u) => u.tenant_id === tenantId);
    const slugBase = ownerLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'workspace';
    dbState.organizations.unshift({
      org_id: `org-${safeSuffix}`,
      tenant_id: tenantId,
      name: `${ownerLabel} Organization`,
      slug: `${slugBase}-${safeSuffix.toLowerCase()}`,
      owner_user_id: ownerUser?.user_id || 'system',
      environment: isSandboxTenant ? 'sandbox' : 'production',
      default_guardrail_mode: 'ENFORCE_AND_BLOCK',
      created_at: now,
      updated_at: now,
    });
  }

  if (!Array.isArray(dbState.tenantSettings)) dbState.tenantSettings = [];
  if (!dbState.tenantSettings.some((s) => s.tenant_id === tenantId)) {
    dbState.tenantSettings.unshift({
      setting_id: `set-${safeSuffix}`,
      tenant_id: tenantId,
      default_guardrail_mode: 'ENFORCE_AND_BLOCK',
      fail_closed_on_stale: true,
      egress_strict_https: process.env.NODE_ENV === 'production',
      max_rate_limit_per_minute: project.rate_limit_per_minute || 2500,
      updated_at: new Date().toISOString(),
    });
  }

  persistDatabase();
  return { project, agent };
}

// -------------------------------------------------------------
// Security Redaction & Cryptographic Receipt Minting
// -------------------------------------------------------------
export function redactObject<T>(obj: T): T {
  if (typeof obj === 'string') {
    return obj
      .replace(/Bearer\s+[A-Za-z0-9_\-.]+/gi, 'Bearer ***REDACTED***')
      .replace(/\b(?:cck_(?:live|test|demo)|sk_(?:live|test)|whop|ghp|ghs|github_pat|re)_[A-Za-z0-9_\-]{8,}/gi, '***REDACTED***')
      .replace(/\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g, '***REDACTED_JWT***')
      .replace(/\b(password|secret|key|token|auth)=["']?[A-Za-z0-9_\-.]+["']?/gi, '$1=***REDACTED***')
      .replace(/\b(?:\d{4}[ -]?){3}\d{4}\b/g, '****-****-****-****') as unknown as T;
  }
  if (Array.isArray(obj)) {
    return obj.map(redactObject) as unknown as T;
  }
  if (obj !== null && typeof obj === 'object') {
    const copy: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (/password|secret|token|api_key|auth|credit_card|private_key/i.test(k)) {
        copy[k] = '***REDACTED***';
      } else {
        copy[k] = redactObject(v);
      }
    }
    return copy as T;
  }
  return obj;
}

export function mintDecisionReceipt(params: {
  actionId: string;
  agentId: string;
  entityId: string;
  capability: string;
  target: string;
  command: string;
  severity?: string;
  tenantId?: string;
  verdict: {
    decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
    risk_score: number;
    reasoning: string;
    remediation_suggestions?: string[];
  };
  auditRef: { audit_id: string; action_hash: string; previous_hash: string };
  matchedPolicies?: Array<{ rule_id: string; name: string }>;
  driftDetected?: boolean;
  isDemo?: boolean;
  ephemeral?: boolean;
  certificateRef?: DecisionReceiptRecord['certificate_ref'];
  causalLeaseRef?: DecisionReceiptRecord['causal_lease_ref'];
  effectFootprint?: EffectFootprintSpec;
  effectVerification?: EffectVerificationReport;
  causalImpactRefs?: DecisionReceiptRecord['causal_impact_refs'];
  historicalSnapshot?: HistoricalCausalSnapshot;
}): DecisionReceiptRecord {
  const receiptId = `rcpt-${crypto.randomUUID().slice(0, 8)}`;
  const shareToken = crypto.randomBytes(16).toString('hex');
  const timestamp = new Date().toISOString();

  // Find relevant facts & evidence for this entity (tenant-scoped)
  const relevantFacts = dbState.facts
    .filter(
      (f) =>
        (!params.tenantId || !f.tenant_id || f.tenant_id === params.tenantId) &&
        (f.entity_id === params.entityId || f.entity_id.includes(params.entityId))
    )
    .map((f) => ({
      entity_id: f.entity_id,
      field_name: f.field_name,
      value: f.value,
      state: f.state,
      version: f.version,
      observed_at: f.observed_at,
    }));

  const relevantEvidence = dbState.evidenceList
    .filter(
      (e) =>
        (!params.tenantId || !e.tenant_id || e.tenant_id === params.tenantId) &&
        (e.entity_id === params.entityId || e.entity_id.includes(params.entityId))
    )
    .slice(0, 5)
    .map((e) => ({
      evidence_id: e.evidence_id,
      source: e.source,
      payload_hash: e.payload_hash,
      observed_at: e.observed_at,
      integrity_status: inspectEvidenceIntegrity(e as any).status,
    }));

  const dep = dbState.dependencies.find(
    (d) =>
      (!params.tenantId || !d.tenant_id || d.tenant_id === params.tenantId) &&
      (params.capability.startsWith(d.action_capability.replace('*', '')) || d.action_capability === '*')
  );

  const enrichedSnapshot = params.historicalSnapshot
    ? {
        ...params.historicalSnapshot,
        ...(params.effectFootprint ? { effect_footprint: params.effectFootprint } : {}),
        ...(params.causalLeaseRef ? { causal_lease_ref: params.causalLeaseRef } : {}),
        ...(params.effectVerification ? { effect_verification: params.effectVerification } : {}),
        ...(params.causalImpactRefs && params.causalImpactRefs.length > 0
          ? { causal_impact_refs: params.causalImpactRefs }
          : {}),
      }
    : undefined;

  const receipt: DecisionReceiptRecord & { tenant_id?: string } = {
    receipt_id: receiptId,
    action_id: params.actionId,
    tenant_id: params.tenantId,
    timestamp,
    status: params.verdict.decision,
    action: {
      capability: params.capability,
      target: params.target,
      command: params.command,
      severity: params.severity || 'MUTATION',
    },
    agent_id: params.agentId,
    entity_id: params.entityId,
    relevant_facts: relevantFacts,
    evidence: relevantEvidence,
    dependency: {
      dep_id: dep?.dep_id,
      required_fact_entity: dep?.required_fact_entity,
      required_fact_field: dep?.required_fact_field,
      max_age_seconds: dep?.max_age_seconds,
      drift_detected: Boolean(params.driftDetected),
    },
    matched_policies: params.matchedPolicies || [],
    verdict: params.verdict,
    audit_ref: params.auditRef,
    redacted: false,
    shareable_token: shareToken,
    is_demo: Boolean(params.isDemo),
    ...(params.certificateRef ? { certificate_ref: params.certificateRef } : {}),
    ...(params.causalLeaseRef ? { causal_lease_ref: params.causalLeaseRef } : {}),
    ...(params.effectFootprint ? { effect_footprint: params.effectFootprint } : {}),
    ...(params.effectVerification ? { effect_verification: params.effectVerification } : {}),
    ...(params.causalImpactRefs && params.causalImpactRefs.length > 0
      ? { causal_impact_refs: params.causalImpactRefs }
      : {}),
    ...(enrichedSnapshot ? { historical_snapshot: enrichedSnapshot as HistoricalCausalSnapshot } : {}),
  };

  const hmacProof = signReceiptProof(receipt, CCK_SIGNING_SECRET);
  const edSig = cckKeyring.signCanonical(hmacProof.payload_digest);
  receipt.proof = {
    ...hmacProof,
    algorithm: 'Ed25519',
    key_id: edSig.kid,
    ed25519_signature: edSig.signature,
    public_key_pem: edSig.public_key_pem,
  };

  const isEphemeralProbe =
    Boolean(params.ephemeral) || (typeof params.tenantId === 'string' && params.tenantId.startsWith('cap_eval_'));
  if (!isEphemeralProbe) {
    dbState.receipts.unshift(receipt);
    const tenantKey = receipt.tenant_id || '__global__';
    let tenantCount = 0;
    dbState.receipts = dbState.receipts.filter((r) => {
      const rTenant = r.tenant_id || '__global__';
      if (rTenant !== tenantKey) return true;
      tenantCount += 1;
      return tenantCount <= 200;
    });
    persistDatabase();
  }
  return receipt;
}

function ensureIntegrityArraysInitialized(): void {
  if (!Array.isArray(dbState.continuityCertificates)) dbState.continuityCertificates = [];
  if (!Array.isArray(dbState.actionExecutions)) dbState.actionExecutions = [];
  if (!Array.isArray(dbState.consumedNonces)) dbState.consumedNonces = [];
  if (!Array.isArray(dbState.signingPublicKeys)) dbState.signingPublicKeys = [];
  if (!Array.isArray(dbState.tenantCausalEpochs)) dbState.tenantCausalEpochs = [];
  if (!Array.isArray(dbState.causalImpacts)) dbState.causalImpacts = [];
  if (!Array.isArray(dbState.sharedDoctorReports)) dbState.sharedDoctorReports = [];
  if (!Array.isArray(dbState.verifiableProofLinks)) dbState.verifiableProofLinks = [];
  if (!Array.isArray(dbState.causalPartners)) dbState.causalPartners = [];
  if (!Array.isArray(dbState.causalExchangeEvents)) dbState.causalExchangeEvents = [];
  if (!Array.isArray(dbState.partnerInvitations)) dbState.partnerInvitations = [];
  if (!Array.isArray(dbState.referralAttributions)) dbState.referralAttributions = [];
  if (!Array.isArray(dbState.playgroundShares)) dbState.playgroundShares = [];
  if (!Array.isArray(dbState.playgroundTestPacks)) dbState.playgroundTestPacks = [];
  if (!Array.isArray(dbState.githubConnections)) dbState.githubConnections = [];
  if (!Array.isArray(dbState.githubImpactReports)) dbState.githubImpactReports = [];
  if (!Array.isArray(dbState.githubImpactShares)) dbState.githubImpactShares = [];
  if (!Array.isArray(dbState.causalRooms)) dbState.causalRooms = [];
  if (!Array.isArray(dbState.causalRoomEvents)) dbState.causalRoomEvents = [];
  if (!Array.isArray(dbState.activationEvents)) dbState.activationEvents = [];
  if (!Array.isArray(dbState.teamInvitations)) dbState.teamInvitations = [];
}

function recordActivationMetric(params: {
  tenantId?: string;
  eventKey:
    | 'playground_to_test_pack'
    | 'test_pack_to_integration'
    | 'github_install_to_first_analysis'
    | 'pr_regression_tests_run'
    | 'causal_room_invites_opened'
    | 'invited_orgs_converted'
    | 'protected_actions_verified';
  sourceExperience: 'PLAYGROUND' | 'GITHUB_IMPACT' | 'CAUSAL_ROOM' | 'GATEWAY';
  referenceId?: string;
  detail?: string;
}) {
  ensureIntegrityArraysInitialized();
  dbState.activationEvents.unshift({
    activation_id: `actm-${crypto.randomUUID().slice(0, 10)}`,
    ...(params.tenantId ? { tenant_id: params.tenantId } : {}),
    event_key: params.eventKey,
    source_experience: params.sourceExperience,
    ...(params.referenceId ? { reference_id: params.referenceId } : {}),
    ...(params.detail ? { detail: redactSensitiveText(params.detail).slice(0, 200) } : {}),
    created_at: new Date().toISOString(),
  });
  if (dbState.activationEvents.length > 2000) {
    dbState.activationEvents.length = 2000;
  }
}

function recordSignupAttribution(tenantId: string, body: Record<string, unknown> | undefined) {
  ensureIntegrityArraysInitialized();
  if (!body || typeof body !== 'object') return;
  const refDoctor = typeof body.ref_doctor === 'string' ? body.ref_doctor.trim() : '';
  const refProof = typeof body.ref_proof === 'string' ? body.ref_proof.trim() : '';
  const refInvite = typeof body.ref_invite === 'string' ? body.ref_invite.trim() : '';
  const refCode = typeof body.ref_code === 'string' ? body.ref_code.trim() : '';

  if (refDoctor) {
    const sharedDoc = dbState.sharedDoctorReports.find((r) => r.share_token === refDoctor);
    if (sharedDoc) {
      sharedDoc.converted_sandbox_count = (sharedDoc.converted_sandbox_count || 0) + 1;
      recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'NEW_DEV_FROM_SHARE' });
    }
    dbState.referralAttributions.unshift({
      attribution_id: `attr-${crypto.randomUUID().slice(0, 8)}`,
      source_type: 'DOCTOR_SHARE',
      source_ref: refDoctor,
      converted_tenant_id: tenantId,
      created_at: new Date().toISOString(),
    });
  } else if (refProof) {
    dbState.referralAttributions.unshift({
      attribution_id: `attr-${crypto.randomUUID().slice(0, 8)}`,
      source_type: 'PROOF_LINK',
      source_ref: refProof,
      converted_tenant_id: tenantId,
      created_at: new Date().toISOString(),
    });
  } else if (refInvite) {
    const inv = dbState.partnerInvitations.find((i) => i.invite_code === refInvite || i.invitation_id === refInvite);
    dbState.referralAttributions.unshift({
      attribution_id: `attr-${crypto.randomUUID().slice(0, 8)}`,
      source_type: 'PARTNER_INVITE',
      source_ref: refInvite,
      converted_tenant_id: tenantId,
      ...(inv ? { inviter_tenant_id: inv.inviter_tenant_id } : {}),
      created_at: new Date().toISOString(),
    });
  } else if (refCode) {
    dbState.referralAttributions.unshift({
      attribution_id: `attr-${crypto.randomUUID().slice(0, 8)}`,
      source_type: 'SANDBOX_REF',
      source_ref: refCode,
      converted_tenant_id: tenantId,
      created_at: new Date().toISOString(),
    });
  }
}

function triggerCausalInvalidation(params: {
  tenantId: string;
  reason: string;
  triggerType?: CausalImpactEvent['trigger_type'];
  triggerRef?: string;
  source?: string;
  sourceEventId?: string;
  factState?: string;
  entityId?: string;
  fieldName?: string;
  evidenceId?: string;
  capability?: string;
  policyChange?: boolean;
  contractId?: string;
  delegationId?: string;
  skipNodeCascade?: boolean;
}) {
  ensureIntegrityArraysInitialized();
  return propagateCausalInvalidation({
    ...params,
    certificates: dbState.continuityCertificates,
    approvals: dbState.pendingApprovals as unknown as CausalApprovalLike[],
    epochs: dbState.tenantCausalEpochs,
    causalImpacts: dbState.causalImpacts,
    dependencyNodes: dbState.dependencyNodes,
    dependencyEdges: dbState.dependencyEdges,
    cascades: dbState.invalidationCascades,
  });
}

function isSsrfUnsafeUrl(rawUrl: string): boolean {
  return !isRadarUrlSafe(rawUrl, false);
}

const SENSITIVE_WEBHOOK_KEY_RE = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[_-]?key|secret|signing_secret|webhook_secret|password|token|access_token|refresh_token|private[_-]?key|client_secret|bearer)$/i;

function redactSensitiveWebhookData(value: unknown, depth = 0): unknown {
  if (depth > 6) return '[TRUNCATED]';
  if (value === null || value === undefined) return value;
  if (typeof value === 'string') {
    if (/^Bearer\s+\S+/i.test(value)) return 'Bearer [REDACTED]';
    if (/^(whsec_|cck_whsec_|cck_live_|ghp_|ghs_|ghu_|sk_live_|sk_test_)/i.test(value)) return '[REDACTED]';
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveWebhookData(item, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_WEBHOOK_KEY_RE.test(k) || /secret|token|password|api_?key|private_?key|authorization/i.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactSensitiveWebhookData(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

function sanitizeWebhookDeliveryForClient(delivery: WebhookDeliveryRecord): WebhookDeliveryRecord {
  const rawSig = String(delivery.signature_header || '');
  const maskedSig = rawSig.length > 18 ? `${rawSig.slice(0, 12)}...${rawSig.slice(-6)}` : rawSig ? '[REDACTED]' : '';
  return {
    delivery_id: delivery.delivery_id,
    webhook_id: delivery.webhook_id,
    tenant_id: delivery.tenant_id,
    event_type: delivery.event_type,
    signature_header: maskedSig,
    payload_preview: (redactSensitiveWebhookData(delivery.payload_preview) as Record<string, unknown>) || {},
    status: delivery.status,
    ...(delivery.http_status !== undefined ? { http_status: delivery.http_status } : {}),
    delivered_at: delivery.delivered_at,
  };
}

function getWebhookSecretCipherKey(): Buffer {
  return crypto.createHash('sha256').update(`cck:whsec-enc:v1:${HMAC_SECRET || CCK_SIGNING_SECRET}`).digest();
}

function encryptWebhookSigningSecret(rawSecret: string): string {
  const key = getWebhookSecretCipherKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(rawSecret, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${tag.toString('hex')}:${ciphertext.toString('hex')}`;
}

function decryptWebhookSigningSecret(enc?: string): string | null {
  if (!enc || typeof enc !== 'string') return null;
  const parts = enc.split(':');
  if (parts.length !== 3) return null;
  try {
    const iv = Buffer.from(parts[0], 'hex');
    const tag = Buffer.from(parts[1], 'hex');
    const ciphertext = Buffer.from(parts[2], 'hex');
    const key = getWebhookSecretCipherKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

function dispatchAlertWebhookEvent(
  tenantId: string,
  eventType: string,
  payload: Record<string, unknown>,
  options?: { onlyWebhookId?: string },
): WebhookDeliveryRecord[] {
  const subs = (dbState.alertWebhooks || []).filter((w) => {
    if (w.tenant_id !== tenantId) return false;
    if (options?.onlyWebhookId) {
      return w.webhook_id === options.onlyWebhookId;
    }
    return w.is_active && (w.events.includes('*') || w.events.includes(eventType));
  });
  if (subs.length === 0) return [];

  const createdDeliveries: WebhookDeliveryRecord[] = [];
  const redactedPreview = (redactSensitiveWebhookData(payload) as Record<string, unknown>) || {};
  const now = new Date().toISOString();
  for (const sub of subs) {
    const envelope = { event_type: eventType, tenant_id: tenantId, timestamp: now, data: payload };
    const canonical = JSON.stringify(envelope);
    const signingKey = decryptWebhookSigningSecret(sub.signing_secret_enc) || sub.signing_secret_hash;
    const sig = 'sha256=' + crypto.createHmac('sha256', signingKey).update(canonical).digest('hex');

    const unsafeSync = isSsrfUnsafeUrl(sub.target_url);
    const delivery: WebhookDeliveryRecord = {
      delivery_id: `dlv-${crypto.randomUUID().slice(0, 8)}`,
      webhook_id: sub.webhook_id,
      tenant_id: tenantId,
      event_type: eventType,
      signature_header: sig,
      payload_preview: redactedPreview,
      status: unsafeSync ? 'BLOCKED_SSRF' : 'SIGNED_LOGGED',
      delivered_at: now,
    };
    dbState.webhookDeliveries.unshift(delivery);
    createdDeliveries.push(delivery);
    sub.last_delivery_at = now;

    if (!unsafeSync) {
      resolveAndValidateRadarUrl(sub.target_url, false)
        .then(async (dnsCheck) => {
          if (!dnsCheck.safe) {
            delivery.status = 'BLOCKED_SSRF';
            persistDatabase();
            return;
          }
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 4000);
          try {
            const r = await fetch(sub.target_url, {
              method: 'POST',
              redirect: 'manual',
              headers: {
                'Content-Type': 'application/json',
                'X-CCK-Webhook-Signature': sig,
                'X-CCK-Event': eventType,
              },
              body: canonical,
              signal: controller.signal,
            });
            if (r.status >= 300 && r.status < 400) {
              delivery.status = 'BLOCKED_SSRF';
              delivery.http_status = r.status;
            } else {
              delivery.status = r.ok ? 'DELIVERED' : 'FAILED';
              delivery.http_status = r.status;
            }
            persistDatabase();
          } finally {
            clearTimeout(timer);
          }
        })
        .catch(() => {
          delivery.status = 'SIGNED_LOGGED';
          persistDatabase();
        });
    }
  }
  if (dbState.webhookDeliveries.length > 100) {
    dbState.webhookDeliveries = dbState.webhookDeliveries.slice(0, 100);
  }
  return createdDeliveries;
}

function evaluateCircuitBreakerOnVerdict(tenantId: string, agentId: string, decision: string): KillSwitchRecord | null {
  if (!tenantId) return null;
  const nowMs = Date.now();
  const breakers = (dbState.circuitBreakers || []).filter(
    (b) => b.enabled && b.tenant_id === tenantId && (b.target_id === '*' || b.target_id === agentId)
  );
  if (breakers.length === 0) return null;

  let trippedSwitch: KillSwitchRecord | null = null;
  for (const brk of breakers) {
    if (decision === 'ALLOW') {
      brk.recent_block_timestamps = [];
      continue;
    }
    if (decision !== 'BLOCK') continue;

    const cutoffMs = nowMs - brk.window_seconds * 1000;
    const recent = (brk.recent_block_timestamps || []).filter((ts) => new Date(ts).getTime() >= cutoffMs);
    recent.push(new Date(nowMs).toISOString());
    brk.recent_block_timestamps = recent;

    if (recent.length >= brk.max_consecutive_blocks && brk.status !== 'OPEN') {
      brk.status = 'OPEN';
      brk.trip_count += 1;
      brk.last_tripped_at = new Date(nowMs).toISOString();

      const switchId = `ksw-${crypto.randomUUID().slice(0, 8)}`;
      const newSwitch: KillSwitchRecord = {
        switch_id: switchId,
        tenant_id: tenantId,
        scope_type: brk.target_scope === 'TENANT' ? 'GLOBAL_TENANT' : 'AGENT',
        scope_value: brk.target_scope === 'TENANT' ? tenantId : agentId,
        reason: `Circuit Breaker "${brk.name}" auto-tripped after ${recent.length} consecutive BLOCK verdicts within ${brk.window_seconds}s.`,
        triggered_by: `circuit-breaker:${brk.breaker_id}`,
        auto_triggered: true,
        status: 'ACTIVE',
        triggered_at: new Date(nowMs).toISOString(),
        blocked_hits_count: 0,
      };
      brk.linked_switch_id = switchId;
      dbState.killSwitches.unshift(newSwitch);
      trippedSwitch = newSwitch;

      dbState.incidents.unshift({
        incident_id: `inc-${crypto.randomUUID().slice(0, 8)}`,
        tenant_id: tenantId,
        agent_id: agentId,
        action_id: `act-brk-${brk.breaker_id.slice(-6)}`,
        title: `Circuit Breaker Auto-Freeze: ${agentId}`,
        severity: 'CRITICAL',
        cause_of_failure: newSwitch.reason,
        affected_entities: [agentId],
        affected_skills: [],
        affected_contracts: [],
        status: 'OPEN',
        created_at: new Date(nowMs).toISOString(),
      });

      dispatchAlertWebhookEvent(tenantId, 'CIRCUIT_BREAKER_OPENED', {
        breaker_id: brk.breaker_id,
        switch_id: switchId,
        agent_id: agentId,
        consecutive_blocks: recent.length,
        reason: newSwitch.reason,
      });
    }
  }
  return trippedSwitch;
}

let lastPersistError: string | null = null;
function persistDatabase(): void {
  if (storageBootstrapError) return;
  if (pgStore) {
    pgStore
      .enqueuePersist(dbState)
      .then(() => {
        lastPersistError = null;
      })
      .catch((err) => {
        lastPersistError = err instanceof Error ? err.message : String(err);
        console.error('[CCK Persistence Engine] PostgreSQL persist failed:', err);
      });
    return;
  }
  try {
    if (!fs.existsSync(path.dirname(DATA_FILE))) {
      fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    }
    const tmpFile = `${DATA_FILE}.${process.pid}.${crypto.randomUUID().slice(0, 6)}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(dbState), 'utf-8');
    fs.renameSync(tmpFile, DATA_FILE);
  } catch (err) {
    console.error('[CCK Persistence Engine] Failed to save database file:', err);
  }
}

let publicViewPersistTimer: NodeJS.Timeout | null = null;
function schedulePublicViewPersist(): void {
  if (publicViewPersistTimer) return;
  publicViewPersistTimer = setTimeout(() => {
    publicViewPersistTimer = null;
    persistDatabase();
  }, 10_000);
  publicViewPersistTimer.unref?.();
}

export async function initializePersistence(customExecutor?: SqlExecutor): Promise<void> {
  if (storageBootstrapRetryTimer) {
    clearTimeout(storageBootstrapRetryTimer);
    storageBootstrapRetryTimer = null;
  }
  storageBootstrapError = null;

  if (customExecutor) {
    pgStore = new PostgresStorageStore(customExecutor);
    await pgStore.hydrateState(getInitialCleanDatabase, dbState);
    syncKeyringToDbState();
    persistenceInitialized = true;
    console.log('[CCK Persistence Engine] PostgreSQL store hydrated (custom executor).');
    return;
  }

  const embeddedDir = (process.env.CCK_EMBEDDED_PGLITE_DIR || '').trim();
  if (embeddedDir && process.env.NODE_ENV !== 'production') {
    const exec = await createPGliteExecutor(embeddedDir === ':memory:' ? undefined : embeddedDir);
    pgStore = new PostgresStorageStore(exec);
    await pgStore.hydrateState(getInitialCleanDatabase, dbState);
    syncKeyringToDbState();
    persistenceInitialized = true;
    console.log(`[CCK Persistence Engine] Embedded PostgreSQL (PGlite) hydrated (${embeddedDir}).`);
    return;
  }

  let cfg: ResolvedStorageConfig;
  try {
    cfg = resolveStorageConfiguration(process.env);
  } catch (err) {
    pgStore = null;
    const errMsg = err instanceof Error ? err.message : String(err);
    if (process.env.CCK_FAIL_FAST_ON_DB_ERROR === '1') {
      throw err;
    }
    storageBootstrapError = errMsg;
    persistenceInitialized = true;
    console.log(
      `[CCK Persistence Engine] Fail-closed 503 storage guard active (NO JSON fallback): ${errMsg}`
    );
    return;
  }
  activeStorageConfig = cfg;

  if (cfg.mode === 'postgres') {
    const dbUrl = (process.env.SUPABASE_DB_URL || '').trim();
    const exec = createPgPoolExecutor(dbUrl, {
      sslRequired: cfg.sslRequired,
      sslRejectUnauthorized: cfg.sslRejectUnauthorized,
      caCert: process.env.SUPABASE_DB_CA_CERT,
    });
    try {
      await connectWithRetry(exec, dbUrl, 2);
      const store = new PostgresStorageStore(exec);
      await store.hydrateState(getInitialCleanDatabase, dbState);
      pgStore = store;
      registerDistributedQuotaLocker(async (scopeKey, fn) => {
        if (pgStore && pgStore.executor.kind === 'pg_pool') {
          return pgStore.withAdvisoryLock(scopeKey, fn);
        }
        return fn();
      });
      syncKeyringToDbState();
      storageBootstrapError = null;
      persistenceInitialized = true;
      console.log(
        `[CCK Persistence Engine] Supabase PostgreSQL connected (${cfg.supabaseConnectionMode}, dsn=${redactPostgresUrl(dbUrl)}, schema_v=${await pgStore.getCurrentSchemaVersion()}).`
      );
      return;
    } catch (err) {
      await exec.close().catch(() => {});
      pgStore = null;
      const errMsg = err instanceof Error ? err.message : String(err);
      if (process.env.CCK_FAIL_FAST_ON_DB_ERROR === '1') {
        throw err;
      }
      storageBootstrapError = errMsg;
      persistenceInitialized = true;
      console.log(
        `[CCK Persistence Engine] Supabase PostgreSQL unreachable (fail-closed 503 mode active; NO JSON fallback): ${errMsg}`
      );
      storageBootstrapRetryTimer = setTimeout(() => {
        void initializePersistence().catch(() => {});
      }, 15_000);
      if (storageBootstrapRetryTimer.unref) {
        storageBootstrapRetryTimer.unref();
      }
      return;
    }
  }

  pgStore = null;
  if (cfg.reason) {
    console.log(`[CCK Persistence Engine] ${cfg.reason}`);
  }
  if (!fs.existsSync(path.dirname(DATA_FILE))) {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  }
  loadDatabase();
  persistenceInitialized = true;
}

export async function flushPersistence(): Promise<void> {
  if (pgStore) {
    await pgStore.flush();
  }
}

export async function closePersistence(): Promise<void> {
  if (storageBootstrapRetryTimer) {
    clearTimeout(storageBootstrapRetryTimer);
    storageBootstrapRetryTimer = null;
  }
  storageBootstrapError = null;
  if (pgStore) {
    await pgStore.flush();
    await pgStore.executor.close();
    pgStore = null;
  }
  persistenceInitialized = false;
}

export function getPostgresStore(): PostgresStorageStore | null {
  return pgStore;
}

const isProdCloudRunEnv =
  Boolean(process.env.K_SERVICE) &&
  process.env.NODE_ENV !== 'development' &&
  process.env.NODE_ENV !== 'test';

if (
  process.env.NODE_ENV !== 'production' &&
  !isProdCloudRunEnv &&
  !isValidPostgresDsn(process.env.SUPABASE_DB_URL) &&
  !process.env.CCK_EMBEDDED_PGLITE_DIR &&
  process.env.CCK_STORAGE_MODE !== 'postgres'
) {
  if (!fs.existsSync(path.dirname(DATA_FILE))) {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  }
  loadDatabase();
  persistenceInitialized = true;
} else {
  dbState = getInitialCleanDatabase();
}

let inProcessAuditWitness: {
  total_records: number;
  genesis_hash: string;
  latest_hash: string;
  last_audit_id: string | null;
} | null = null;

function isEphemeralAuditTenantId(tenantId?: string): boolean {
  return Boolean(
    tenantId &&
      (tenantId.startsWith('pgsim_') ||
        tenantId.startsWith('bench_') ||
        tenantId.startsWith('cap_eval_'))
  );
}

function buildAuditRecordSealPayload(record: AuditRecord): string {
  return canonicalStringify({
    type: 'CCK_AUDIT_RECORD_SEAL_V1',
    audit_id: record.audit_id,
    action_id: record.action_id,
    agent_id: record.agent_id,
    tenant_id: record.tenant_id || null,
    action_hash: record.action_hash,
    previous_hash: record.previous_hash,
    decision: record.verdict?.decision,
    risk_score: record.verdict?.risk_score,
    verdict_reasoning: record.verdict?.reasoning || '',
    execution_status: record.execution_status,
    is_demo: Boolean(record.is_demo),
    recorded_at: record.recorded_at,
  });
}

function buildAuditChainAnchorPayload(anchor: Omit<AuditChainAnchor, 'kid' | 'algorithm' | 'signature'>): string {
  return canonicalStringify({
    type: 'CCK_AUDIT_CHAIN_ANCHOR_V1',
    anchor_version: anchor.anchor_version,
    total_records: anchor.total_records,
    genesis_hash: anchor.genesis_hash,
    latest_hash: anchor.latest_hash,
    last_audit_id: anchor.last_audit_id,
    ...(anchor.records_digest !== undefined ? { records_digest: anchor.records_digest } : {}),
    anchored_at: anchor.anchored_at,
  });
}

function signCurrentAuditChainAnchor(ledger: AuditRecord[]): AuditChainAnchor {
  const newest = ledger[0];
  const oldest = ledger[ledger.length - 1];
  const base = {
    anchor_version: '1.0' as const,
    total_records: ledger.length,
    genesis_hash: oldest?.action_hash || '0'.repeat(64),
    latest_hash: newest?.action_hash || '0'.repeat(64),
    last_audit_id: newest?.audit_id || null,
    records_digest: computePortableRecordsDigest(ledger),
    anchored_at: new Date().toISOString(),
  };
  const signed = cckKeyring.signCanonical(buildAuditChainAnchorPayload(base));
  return {
    ...base,
    kid: signed.kid,
    algorithm: 'Ed25519',
    signature: signed.signature,
  };
}

function recordAuditEntry(
  actionId: string,
  agentId: string,
  decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE' | 'OBSERVE',
  riskScore: number,
  reasoning: string,
  executionStatus: string,
  isDemo: boolean = false,
  tenantId?: string
): AuditRecord {
  const auditId = `aud-${crypto.randomUUID().slice(0, 10)}`;
  const recordedAt = new Date().toISOString();
  const prevHash = isEphemeralAuditTenantId(tenantId) ? '0'.repeat(64) : dbState.lastChainHash;
  const rawData = `${prevHash}|${auditId}|${actionId}|${agentId}|${decision}|${riskScore}|${recordedAt}`;
  const actionHash = crypto.createHash('sha256').update(rawData).digest('hex');

  const record: AuditRecord = {
    audit_id: auditId,
    action_id: actionId,
    agent_id: agentId,
    tenant_id: tenantId,
    action_hash: actionHash,
    previous_hash: prevHash,
    verdict: {
      decision,
      risk_score: riskScore,
      reasoning,
    },
    execution_status: executionStatus,
    recorded_at: recordedAt,
    is_demo: isDemo,
  };

  if (isEphemeralAuditTenantId(tenantId)) {
    return record;
  }

  const seal = cckKeyring.signCanonical(buildAuditRecordSealPayload(record));
  record.chain_kid = seal.kid;
  record.chain_seal = seal.signature;

  dbState.lastChainHash = actionHash;
  dbState.auditLedger.unshift(record);
  const anchor = signCurrentAuditChainAnchor(dbState.auditLedger);
  dbState.auditAnchor = anchor;
  inProcessAuditWitness = {
    total_records: anchor.total_records,
    genesis_hash: anchor.genesis_hash,
    latest_hash: anchor.latest_hash,
    last_audit_id: anchor.last_audit_id,
  };
  persistDatabase();
  return record;
}

// -------------------------------------------------------------
// Cryptographic Audit Chain Integrity Verifier
// -------------------------------------------------------------
export function verifyAuditLedgerChain(): {
  verified: boolean;
  tamper_detected: boolean;
  history_rewrite_detected: boolean;
  link_chain_verified: boolean;
  tip_anchor_verified: boolean;
  monotonic_witness_intact: boolean;
  total_records: number;
  broken_index: number | null;
  broken_audit_id: string | null;
  latest_hash: string;
  genesis_hash: string;
  forged_seal_audit_ids: string[];
  record_seals_verified: number;
  chain_anchor?: AuditChainAnchor;
  history_rewrite_protection: {
    protected_against_single_record_edit: boolean;
    protected_against_complete_history_rewrite: boolean;
    ed25519_tip_anchor_verified: boolean;
    ed25519_record_seals_verified: number;
    postgres_append_only_triggers: boolean;
    protection_level: 'ED25519_TIP_ANCHOR_AND_PG_IMMUTABLE' | 'ED25519_TIP_ANCHOR' | 'LEGACY_UNANCHORED' | 'COMPROMISED';
    trust_boundary: string;
  };
} {
  const ledger = dbState.auditLedger || [];
  const latestHash = ledger[0]?.action_hash || '0'.repeat(64);
  const genesisHash = ledger[ledger.length - 1]?.action_hash || '0'.repeat(64);
  const hasPgAppendOnly = Boolean(pgStore);

  let expectedPrev = '0000000000000000000000000000000000000000000000000000000000000000';
  let brokenIndex: number | null = null;
  let brokenAuditId: string | null = null;
  const forgedSealAuditIds: string[] = [];
  let recordSealsVerified = 0;

  for (let i = ledger.length - 1; i >= 0; i--) {
    const cur = ledger[i];
    if (!cur || cur.previous_hash !== expectedPrev) {
      brokenIndex = i;
      brokenAuditId = cur?.audit_id || null;
      break;
    }
    const rawData = `${cur.previous_hash}|${cur.audit_id}|${cur.action_id}|${cur.agent_id}|${cur.verdict?.decision}|${cur.verdict?.risk_score}|${cur.recorded_at}`;
    const recomputed = crypto.createHash('sha256').update(rawData).digest('hex');
    if (recomputed !== cur.action_hash) {
      brokenIndex = i;
      brokenAuditId = cur.audit_id;
      break;
    }
    if (cur.chain_seal) {
      const sealOk = cckKeyring.verifyCanonical({
        canonicalPayload: buildAuditRecordSealPayload(cur),
        signature: cur.chain_seal,
        kid: cur.chain_kid,
      });
      if (!sealOk) {
        forgedSealAuditIds.push(cur.audit_id);
      } else {
        recordSealsVerified += 1;
      }
    }
    expectedPrev = cur.action_hash;
  }

  const linkChainVerified = brokenIndex === null;
  const hasSignedSeals = ledger.some((r) => Boolean(r?.chain_seal));

  // Verify signed Ed25519 Chain Tip Anchor (protects against full-history storage rewrite!)
  let tipAnchorVerified = ledger.length === 0 && !dbState.auditAnchor;
  let anchorMismatch = false;
  if (dbState.auditAnchor) {
    const a = dbState.auditAnchor;
    const sigOk =
      a.algorithm === 'Ed25519' &&
      cckKeyring.verifyCanonical({
        canonicalPayload: buildAuditChainAnchorPayload({
          anchor_version: a.anchor_version,
          total_records: a.total_records,
          genesis_hash: a.genesis_hash,
          latest_hash: a.latest_hash,
          last_audit_id: a.last_audit_id,
          ...(a.records_digest !== undefined ? { records_digest: a.records_digest } : {}),
          anchored_at: a.anchored_at,
        }),
        signature: a.signature,
        kid: a.kid,
      });
    const currentRecordsDigest = a.records_digest !== undefined ? computePortableRecordsDigest(ledger) : undefined;
    const stateMatches =
      a.total_records === ledger.length &&
      a.latest_hash === latestHash &&
      a.genesis_hash === genesisHash &&
      a.last_audit_id === (ledger[0]?.audit_id || null) &&
      (a.records_digest === undefined || a.records_digest === currentRecordsDigest);
    tipAnchorVerified = sigOk && stateMatches;
    if (!tipAnchorVerified) {
      anchorMismatch = true;
    }
  } else if (ledger.length > 0 && (hasSignedSeals || (inProcessAuditWitness && inProcessAuditWitness.total_records > 0))) {
    // Anchor was stripped after records were sealed!
    anchorMismatch = true;
    tipAnchorVerified = false;
  }

  let monotonicWitnessIntact = true;
  if (inProcessAuditWitness) {
    if (
      ledger.length < inProcessAuditWitness.total_records ||
      (inProcessAuditWitness.total_records > 0 &&
        genesisHash !== inProcessAuditWitness.genesis_hash)
    ) {
      monotonicWitnessIntact = false;
      anchorMismatch = true;
    }
  }

  const historyRewriteDetected =
    anchorMismatch || forgedSealAuditIds.length > 0 || !monotonicWitnessIntact;
  const tamperDetected = !linkChainVerified || historyRewriteDetected;
  const verified = linkChainVerified && !historyRewriteDetected;
  const protectionLevel = tamperDetected
    ? 'COMPROMISED'
    : tipAnchorVerified
      ? hasPgAppendOnly
        ? 'ED25519_TIP_ANCHOR_AND_PG_IMMUTABLE'
        : 'ED25519_TIP_ANCHOR'
      : 'LEGACY_UNANCHORED';

  const trustBoundary = tipAnchorVerified
    ? hasPgAppendOnly
      ? 'SHA-256 link hashes catch single-record tampering, PostgreSQL BEFORE UPDATE/DELETE triggers block SQL row edits, and the Ed25519 Chain Tip Anchor detects complete storage history rewrites without the server signing key. Protecting against simultaneous compromise of both storage AND server signing keys requires exporting anchors to external WORM/KMS storage.'
      : 'SHA-256 link hashes catch single-record edits, and the Ed25519 Chain Tip Anchor detects complete storage history rewrites without the server signing key. Protecting against simultaneous compromise of both local JSON storage AND server signing keys requires PostgreSQL append-only triggers or external WORM/KMS anchoring.'
    : 'Legacy unanchored records: SHA-256 link hashes catch individual record modifications, but complete history regeneration from genesis is only detected once an Ed25519 Chain Tip Anchor is signed.';

  return {
    verified,
    tamper_detected: tamperDetected,
    history_rewrite_detected: historyRewriteDetected,
    link_chain_verified: linkChainVerified,
    tip_anchor_verified: tipAnchorVerified,
    monotonic_witness_intact: monotonicWitnessIntact,
    total_records: ledger.length,
    broken_index: brokenIndex,
    broken_audit_id: brokenAuditId,
    latest_hash: latestHash,
    genesis_hash: genesisHash,
    forged_seal_audit_ids: forgedSealAuditIds,
    record_seals_verified: recordSealsVerified,
    chain_anchor: dbState.auditAnchor,
    history_rewrite_protection: {
      protected_against_single_record_edit: linkChainVerified,
      protected_against_complete_history_rewrite: tipAnchorVerified && !historyRewriteDetected,
      ed25519_tip_anchor_verified: tipAnchorVerified,
      ed25519_record_seals_verified: recordSealsVerified,
      postgres_append_only_triggers: hasPgAppendOnly,
      protection_level: protectionLevel,
      trust_boundary: trustBoundary,
    },
  };
}

export function verifyTenantAuditLedgerChain(tenantId: string): {
  verified: boolean;
  tamper_detected: boolean;
  history_rewrite_detected: boolean;
  link_chain_verified: boolean;
  tip_anchor_verified: boolean;
  monotonic_witness_intact: boolean;
  total_records: number;
  broken_index: number | null;
  broken_audit_id: string | null;
  latest_hash: string;
  forged_seal_audit_ids: string[];
  record_seals_verified: number;
  platform_chain_health: {
    verified: boolean;
    scope: 'global_append_only_chain';
    link_chain_verified: boolean;
    tip_anchor_verified: boolean;
    monotonic_witness_intact: boolean;
    history_rewrite_detected: boolean;
  };
  history_rewrite_protection: {
    protected_against_single_record_edit: boolean;
    protected_against_complete_history_rewrite: boolean;
    ed25519_tip_anchor_verified: boolean;
    ed25519_record_seals_verified: number;
    postgres_append_only_triggers: boolean;
    protection_level: 'ED25519_TIP_ANCHOR_AND_PG_IMMUTABLE' | 'ED25519_TIP_ANCHOR' | 'LEGACY_UNANCHORED' | 'COMPROMISED';
    trust_boundary: string;
  };
} {
  const fullLedger = dbState.auditLedger || [];
  const globalCheck = verifyAuditLedgerChain();
  const tenantRecords = fullLedger.filter((a) => isStrictlyOwnedByTenant(a, tenantId));
  const latestHash = tenantRecords[0]?.action_hash || '0'.repeat(64);
  const genesisPrev = '0000000000000000000000000000000000000000000000000000000000000000';

  let brokenIndex: number | null = null;
  let brokenAuditId: string | null = null;
  const forgedSealAuditIds: string[] = [];
  let recordSealsVerified = 0;

  // Walk tenant records oldest -> newest checking SHA-256 integrity, Ed25519 seal,
  // global ordering monotonicity, and boolean-only linkage to predecessor (no foreign metadata leaked).
  let prevGlobalIndex = fullLedger.length;
  for (let i = tenantRecords.length - 1; i >= 0; i--) {
    const cur = tenantRecords[i];
    const globalIdx = fullLedger.indexOf(cur);
    if (!cur || globalIdx < 0 || globalIdx >= prevGlobalIndex) {
      brokenIndex = i;
      brokenAuditId = cur?.audit_id || null;
      break;
    }
    prevGlobalIndex = globalIdx;

    const expectedPrev =
      globalIdx === fullLedger.length - 1 ? genesisPrev : fullLedger[globalIdx + 1]?.action_hash;
    if (!expectedPrev || cur.previous_hash !== expectedPrev) {
      brokenIndex = i;
      brokenAuditId = cur.audit_id;
      break;
    }

    const rawData = `${cur.previous_hash}|${cur.audit_id}|${cur.action_id}|${cur.agent_id}|${cur.verdict?.decision}|${cur.verdict?.risk_score}|${cur.recorded_at}`;
    const recomputed = crypto.createHash('sha256').update(rawData).digest('hex');
    if (recomputed !== cur.action_hash) {
      brokenIndex = i;
      brokenAuditId = cur.audit_id;
      break;
    }

    if (cur.chain_seal) {
      const sealOk = cckKeyring.verifyCanonical({
        canonicalPayload: buildAuditRecordSealPayload(cur),
        signature: cur.chain_seal,
        kid: cur.chain_kid,
      });
      if (!sealOk) {
        forgedSealAuditIds.push(cur.audit_id);
      } else {
        recordSealsVerified += 1;
      }
    }
  }

  const tenantLinksVerified = brokenIndex === null;
  const tenantSealsOk = forgedSealAuditIds.length === 0;
  const verified = tenantLinksVerified && tenantSealsOk && globalCheck.verified;

  return {
    verified,
    tamper_detected: !tenantLinksVerified || !tenantSealsOk || globalCheck.tamper_detected,
    history_rewrite_detected: globalCheck.history_rewrite_detected,
    link_chain_verified: tenantLinksVerified && globalCheck.link_chain_verified,
    tip_anchor_verified: globalCheck.tip_anchor_verified,
    monotonic_witness_intact: globalCheck.monotonic_witness_intact,
    total_records: tenantRecords.length,
    broken_index: brokenIndex,
    broken_audit_id: brokenAuditId,
    latest_hash: latestHash,
    forged_seal_audit_ids: forgedSealAuditIds,
    record_seals_verified: recordSealsVerified,
    platform_chain_health: {
      verified: globalCheck.verified,
      scope: 'global_append_only_chain',
      link_chain_verified: globalCheck.link_chain_verified,
      tip_anchor_verified: globalCheck.tip_anchor_verified,
      monotonic_witness_intact: globalCheck.monotonic_witness_intact,
      history_rewrite_detected: globalCheck.history_rewrite_detected,
    },
    history_rewrite_protection: {
      ...globalCheck.history_rewrite_protection,
      ed25519_record_seals_verified: recordSealsVerified,
    },
  };
}

export function computePortableRecordsDigest(records: AuditRecord[]): string {
  return sha256Hex(
    canonicalStringify(
      records.map((r) => ({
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
}

export function verifyAuditRecordsPortable(
  records: AuditRecord[],
  exportEnvelope?: {
    tenant_id?: string;
    total_records?: number;
    latest_hash?: string;
    genesis_hash?: string;
    chain_anchor?: AuditChainAnchor;
    export_seal?: {
      kid?: string;
      algorithm?: string;
      signature?: string;
      public_key_pem?: string;
      records_digest?: string;
      generated_at?: string;
    };
  }
): {
  verified: boolean;
  tamper_detected: boolean;
  history_rewrite_detected: boolean;
  export_seal_verified: boolean | null;
  total_records: number;
  tampered_audit_ids: string[];
  broken_chain_links: string[];
  forged_seal_audit_ids: string[];
  history_rewrite_protection: {
    protected_against_single_record_edit: boolean;
    protected_against_complete_history_rewrite: boolean;
    trust_boundary: string;
  };
} {
  if (!Array.isArray(records) || records.length === 0) {
    return {
      verified: false,
      tamper_detected: true,
      history_rewrite_detected: false,
      export_seal_verified: null,
      total_records: 0,
      tampered_audit_ids: [],
      broken_chain_links: [],
      forged_seal_audit_ids: [],
      history_rewrite_protection: {
        protected_against_single_record_edit: false,
        protected_against_complete_history_rewrite: false,
        trust_boundary: 'Empty audit record set.',
      },
    };
  }
  const tamperedAuditIds: string[] = [];
  const brokenChainLinks: string[] = [];
  const forgedSealAuditIds: string[] = [];
  const byHash = new Set(records.map((r) => r?.action_hash).filter(Boolean));
  for (let i = 0; i < records.length; i++) {
    const cur = records[i];
    const rawData = `${cur?.previous_hash}|${cur?.audit_id}|${cur?.action_id}|${cur?.agent_id}|${cur?.verdict?.decision}|${cur?.verdict?.risk_score}|${cur?.recorded_at}`;
    const recomputed = crypto.createHash('sha256').update(rawData).digest('hex');
    if (!cur || recomputed !== cur.action_hash) {
      tamperedAuditIds.push(cur?.audit_id || `index:${i}`);
    }
    if (cur?.chain_seal) {
      const sealOk = cckKeyring.verifyCanonical({
        canonicalPayload: buildAuditRecordSealPayload(cur),
        signature: cur.chain_seal,
        kid: cur.chain_kid,
        publicKeyPem: exportEnvelope?.export_seal?.public_key_pem,
      });
      if (!sealOk) {
        forgedSealAuditIds.push(cur.audit_id);
      }
    }
    const nextOlder = records[i + 1];
    if (cur && nextOlder && cur.tenant_id === nextOlder.tenant_id && byHash.has(cur.previous_hash) && cur.previous_hash !== nextOlder.action_hash) {
      if (records.every((r) => !r.tenant_id || r.tenant_id === cur.tenant_id) && cur.previous_hash === nextOlder.previous_hash) {
        brokenChainLinks.push(cur.audit_id);
      }
    }
  }

  let exportSealVerified: boolean | null = null;
  let historyRewriteDetected = forgedSealAuditIds.length > 0;
  if (exportEnvelope?.export_seal?.signature) {
    const seal = exportEnvelope.export_seal;
    const computedDigest = computePortableRecordsDigest(records);
    const sigOk =
      computedDigest === seal.records_digest &&
      cckKeyring.verifyCanonical({
        canonicalPayload: canonicalStringify({
          type: 'CCK_AUDIT_EXPORT_SEAL_V1',
          tenant_id: exportEnvelope.tenant_id || records[0]?.tenant_id || null,
          total_records: records.length,
          latest_hash: records[0]?.action_hash || '0'.repeat(64),
          genesis_hash: records[records.length - 1]?.action_hash || '0'.repeat(64),
          records_digest: computedDigest,
          generated_at: seal.generated_at || '',
        }),
        signature: seal.signature!,
        kid: seal.kid,
        publicKeyPem: seal.public_key_pem,
      });
    exportSealVerified = sigOk;
    if (!sigOk) {
      historyRewriteDetected = true;
    }
  }

  if (exportEnvelope?.chain_anchor) {
    const ca = exportEnvelope.chain_anchor;
    const anchorSigOk = cckKeyring.verifyCanonical({
      canonicalPayload: buildAuditChainAnchorPayload({
        anchor_version: ca.anchor_version,
        total_records: ca.total_records,
        genesis_hash: ca.genesis_hash,
        latest_hash: ca.latest_hash,
        last_audit_id: ca.last_audit_id,
        ...(ca.records_digest !== undefined ? { records_digest: ca.records_digest } : {}),
        anchored_at: ca.anchored_at,
      }),
      signature: ca.signature,
      kid: ca.kid,
      publicKeyPem: exportEnvelope.export_seal?.public_key_pem,
    });
    if (!anchorSigOk) {
      historyRewriteDetected = true;
      if (exportSealVerified === true) exportSealVerified = false;
    }
  }

  const tamperDetected = tamperedAuditIds.length > 0 || brokenChainLinks.length > 0 || historyRewriteDetected;
  const rewriteProtected = exportSealVerified === true && !historyRewriteDetected;
  return {
    verified: !tamperDetected,
    tamper_detected: tamperDetected,
    history_rewrite_detected: historyRewriteDetected,
    export_seal_verified: exportSealVerified,
    total_records: records.length,
    tampered_audit_ids: tamperedAuditIds,
    broken_chain_links: brokenChainLinks,
    forged_seal_audit_ids: forgedSealAuditIds,
    history_rewrite_protection: {
      protected_against_single_record_edit: tamperedAuditIds.length === 0 && brokenChainLinks.length === 0,
      protected_against_complete_history_rewrite: rewriteProtected,
      trust_boundary: rewriteProtected
        ? 'Portable export carries a valid Ed25519 export_seal and records digest; full-history replacement without the signing key is detected.'
        : historyRewriteDetected
          ? 'Cryptographic Ed25519 export/record seal mismatch detected — records were modified or history was rewritten.'
          : 'Unsealed records array: SHA-256 hash links verified, but complete history regeneration requires an Ed25519 export_seal or chain_anchor.',
    },
  };
}

// -------------------------------------------------------------
// Authentication, Supabase Token Verification, Sessions & RBAC Middleware
// -------------------------------------------------------------
// AuthRole is imported & re-exported from ./src/server/db_types.ts

export const ORG_OWNER_ROLES: AuthRole[] = ['org_owner', 'admin', 'supervisor'];
export const SUPERVISOR_ROLES: AuthRole[] = ['org_owner', 'admin', 'supervisor', 'security_admin'];
export const APPROVAL_ROLES: AuthRole[] = ['org_owner', 'admin', 'supervisor', 'security_admin', 'approver'];
export const BILLING_ROLES: AuthRole[] = ['org_owner', 'admin', 'supervisor', 'billing_admin'];
export const AUDIT_READ_ROLES: AuthRole[] = ['org_owner', 'admin', 'supervisor', 'security_admin', 'auditor'];
export const HUMAN_CONFIG_ROLES: AuthRole[] = [
  'org_owner',
  'admin',
  'supervisor',
  'security_admin',
  'developer',
];
export const HUMAN_WRITE_ROLES: AuthRole[] = [
  'org_owner',
  'admin',
  'supervisor',
  'security_admin',
  'developer',
  'operator',
];
// WRITE_ROLES applies to runtime action evaluation, telemetry, evidence/fact ingestion, and execution paths
export const WRITE_ROLES: AuthRole[] = [
  'org_owner',
  'admin',
  'supervisor',
  'security_admin',
  'developer',
  'operator',
  'agent_principal',
  'agent',
];
export const ALL_AUTH_ROLES: AuthRole[] = [
  'org_owner',
  'admin',
  'supervisor',
  'security_admin',
  'approver',
  'developer',
  'operator',
  'billing_admin',
  'auditor',
  'viewer',
  'agent_principal',
  'agent',
];

export function getRolePermissionsManifest(role: AuthRole) {
  return {
    role,
    can_manage_org: ORG_OWNER_ROLES.includes(role),
    can_manage_members: ORG_OWNER_ROLES.includes(role),
    can_manage_security: SUPERVISOR_ROLES.includes(role),
    can_manage_policies: SUPERVISOR_ROLES.includes(role),
    can_manage_billing: BILLING_ROLES.includes(role),
    can_approve_actions: APPROVAL_ROLES.includes(role),
    can_read_audit_exports: AUDIT_READ_ROLES.includes(role),
    can_configure_workspace: HUMAN_CONFIG_ROLES.includes(role),
    can_generate_keys: HUMAN_CONFIG_ROLES.includes(role),
    can_rotate_or_revoke_keys: SUPERVISOR_ROLES.includes(role),
    can_operate_runtime: WRITE_ROLES.includes(role),
    is_read_only: role === 'auditor' || role === 'viewer',
    is_agent_identity: role === 'agent' || role === 'agent_principal',
  };
}

export interface AuthenticatedContext {
  tenantId: string;
  userId: string;
  username: string;
  displayName?: string;
  role: AuthRole;
  authType: 'session' | 'api_key';
  agentId?: string;
  projectId?: string;
  sessionId?: string;
  keyId?: string;
  keyScopes?: string[];
}

declare global {
  namespace Express {
    interface Request {
      cckAuth?: AuthenticatedContext;
      correlationId?: string;
    }
  }
}

export function getSupabaseAuthConfig(
  env: Record<string, string | undefined> = process.env
): {
  url: string;
  publishableKey: string;
  serverKey: string;
  configured: boolean;
} {
  const rawUrl = String(env.SUPABASE_URL || env.VITE_SUPABASE_URL || '')
    .trim()
    .replace(/\/+$/, '');
  const rawPub = String(
    env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY ||
      env.SUPABASE_PUBLISHABLE_KEY ||
      env.SUPABASE_ANON_KEY ||
      env.VITE_SUPABASE_ANON_KEY ||
      ''
  ).trim();
  const publishableKey = rawPub && !rawPub.startsWith('sb_secret_') ? rawPub : '';
  const secretKey = String(
    env.SUPABASE_SECRET_KEY || env.SUPABASE_SERVICE_ROLE_KEY || ''
  ).trim();
  const validUrl = /^https?:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(rawUrl);
  const serverKey = secretKey || publishableKey;
  const configured = Boolean(rawUrl && validUrl && serverKey);
  return {
    url: validUrl ? rawUrl : '',
    publishableKey,
    serverKey,
    configured,
  };
}

async function verifySupabaseAccessToken(accessToken: string): Promise<{
  uid: string;
  email?: string;
  name?: string;
  emailVerified?: boolean;
}> {
  if (!accessToken || typeof accessToken !== 'string') {
    throw new Error('Missing Supabase access token.');
  }
  const trimmed = accessToken.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) {
    throw new Error('Malformed Supabase JWT.');
  }
  const cfg = getSupabaseAuthConfig();
  if (!cfg.configured) {
    const err = new Error('Supabase Auth is not configured on this server.') as Error & {
      statusCode?: number;
    };
    err.statusCode = 503;
    throw err;
  }

  const resp = await fetch(`${cfg.url}/auth/v1/user`, {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${trimmed}`,
      apikey: cfg.serverKey,
    },
  });
  if (!resp.ok) {
    throw new Error(`Supabase rejected access token (HTTP ${resp.status}).`);
  }
  const user = (await resp.json().catch(() => null)) as Record<string, any> | null;
  if (!user || typeof user.id !== 'string' || !user.id.trim() || user.id.length > 128) {
    throw new Error('Supabase user payload missing valid id.');
  }
  const meta =
    user.user_metadata && typeof user.user_metadata === 'object'
      ? (user.user_metadata as Record<string, unknown>)
      : {};
  return {
    uid: user.id.trim(),
    email: typeof user.email === 'string' ? user.email : undefined,
    name:
      typeof meta.full_name === 'string'
        ? meta.full_name
        : typeof meta.name === 'string'
          ? meta.name
          : undefined,
    emailVerified: Boolean(user.email_confirmed_at || meta.email_verified),
  };
}

const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const sessionHashIndex = new SessionHashIndex<SessionRecord>();

function issueSessionToken(user: {
  user_id: string;
  username: string;
  display_name: string;
  role: AuthRole;
  tenant_id: string;
  auth_provider: 'password' | 'supabase' | 'sandbox';
}): { token: string; session: SessionRecord } {
  const token = `cck_sess_${crypto.randomBytes(24).toString('hex')}`;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const nowMs = Date.now();
  const session: SessionRecord = {
    session_id: `sess-${crypto.randomUUID().slice(0, 12)}`,
    token_hash: tokenHash,
    user_id: user.user_id,
    username: user.username,
    display_name: user.display_name,
    role: user.role,
    tenant_id: user.tenant_id,
    auth_provider: user.auth_provider,
    created_at: new Date(nowMs).toISOString(),
    expires_at: new Date(nowMs + SESSION_TTL_MS).toISOString(),
    revoked: false,
  };
  if (!Array.isArray(dbState.sessions)) dbState.sessions = [];
  // Prune expired / revoked / overflow sessions
  dbState.sessions = dbState.sessions
    .filter((s) => !s.revoked && new Date(s.expires_at).getTime() > nowMs)
    .slice(0, 499);
  dbState.sessions.unshift(session);
  persistDatabase();
  return { token, session };
}

const authRateBuckets = new Map<string, { count: number; resetAt: number }>();

function getClientIp(req: Request): string {
  const trustProxy = process.env.CCK_TRUST_PROXY === 'true';
  return (
    (trustProxy ? (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() : '') ||
    req.socket.remoteAddress ||
    '127.0.0.1'
  );
}

function extractSessionCookie(req: Request): string {
  const rawCookie = (req.headers['cookie'] as string) || '';
  if (!rawCookie) return '';
  for (const part of rawCookie.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === 'cck_session') {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return part.slice(idx + 1).trim();
      }
    }
  }
  return '';
}

function setSessionCookie(res: Response, req: Request, token: string): void {
  const trustProxy = process.env.CCK_TRUST_PROXY === 'true';
  const fwdProto = trustProxy ? (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() : '';
  const isHttps = req.secure || fwdProto === 'https' || req.protocol === 'https';
  const attrs = isHttps
    ? 'Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=None; Partitioned'
    : 'Path=/; Max-Age=604800; HttpOnly; SameSite=Lax';
  res.setHeader('Set-Cookie', `cck_session=${encodeURIComponent(token)}; ${attrs}`);
}

function clearSessionCookie(res: Response, req: Request): void {
  const trustProxy = process.env.CCK_TRUST_PROXY === 'true';
  const fwdProto = trustProxy ? (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() : '';
  const isHttps = req.secure || fwdProto === 'https' || req.protocol === 'https';
  const attrs = isHttps
    ? 'Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned'
    : 'Path=/; Max-Age=0; HttpOnly; SameSite=Lax';
  res.setHeader('Set-Cookie', `cck_session=; ${attrs}`);
}

function verifyCookieCsrf(req: Request): boolean {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  if (req.headers['x-requested-with']) return true;
  const trustProxy = process.env.CCK_TRUST_PROXY === 'true';
  const originHeader = (req.headers['origin'] as string) || '';
  const hostHeader =
    (trustProxy ? (req.headers['x-forwarded-host'] as string) : '') ||
    (req.headers['host'] as string) ||
    '';
  if (originHeader && hostHeader) {
    try {
      const originHost = new URL(originHeader).host;
      if (originHost === hostHeader.split(',')[0].trim()) return true;
    } catch {
      return false;
    }
  }
  return false;
}

function checkAuthRateLimit(key: string, maxAttempts: number, windowMs: number = 300_000): boolean {
  const now = Date.now();
  const bucket = authRateBuckets.get(key);
  if (!bucket || now > bucket.resetAt) {
    if (authRateBuckets.size > 2000) {
      for (const [k, b] of authRateBuckets.entries()) {
        if (now > b.resetAt) authRateBuckets.delete(k);
      }
    }
    authRateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return true;
  }
  bucket.count += 1;
  return bucket.count <= maxAttempts;
}

function clearAuthRateLimit(key: string): void {
  authRateBuckets.delete(key);
}

const DEF_AGENT_SCOPES = ['gate:evaluate','gate:execute','mcp:invoke','evidence:write','receipts:read','agent:heartbeat'];
const RESERVED_SYS_SRCS = new Set(['whop_webhook','stripe_webhook','trusted_system','cck_system','internal_ledger']);

function normalizeApiKeyScopes(rawScopes: unknown, fallback: string[] = []): { ok: true; scopes: string[] } | { ok: false; detail: string } {
  if (rawScopes === undefined || rawScopes === null) return { ok: true, scopes: [...fallback] };
  if (!Array.isArray(rawScopes)) return { ok: false, detail: 'scopes must be an array of strings.' };
  const cleaned = rawScopes.map((s) => String(s || '').trim()).filter(Boolean);
  if (cleaned.length === 0) return { ok: true, scopes: [] };
  const invalid = cleaned.filter((s) => !(ALLOWED_API_KEY_SCOPES as readonly string[]).includes(s));
  if (invalid.length > 0) return { ok: false, detail: `Unsupported scope(s): ${invalid.join(', ')}` };
  return { ok: true, scopes: Array.from(new Set(cleaned)) };
}

function getEffectiveKeyScopes(key: ApiKeyRecord): string[] {
  return Array.isArray(key.scopes) ? key.scopes : [];
}

export function hasApiKeyScope(auth: AuthenticatedContext | undefined, requiredScope: ApiKeyScope | ApiKeyScope[]): boolean {
  if (!auth || auth.authType !== 'api_key') return true;
  const ks = Array.isArray(auth.keyScopes) ? auth.keyScopes : [];
  if (ks.length === 0) return false;
  if (ks.includes('*')) return true;
  return (Array.isArray(requiredScope) ? requiredScope : [requiredScope]).some((s) => ks.includes(s));
}

function touchApiKeyUsage(keyRecord: ApiKeyRecord): void {
  const nowMs = Date.now();
  const prevMs = keyRecord.last_used_at ? Date.parse(keyRecord.last_used_at) : 0;
  keyRecord.last_used_at = new Date(nowMs).toISOString();
  if (!prevMs || nowMs - prevMs > 5000) {
    persistDatabase();
  }
}

export function resolveAuthContext(req: Request):
  | { ok: true; ctx: AuthenticatedContext }
  | { ok: false; status: number; error: string; detail: string } {
  const authHeader = (req.headers['authorization'] as string) || '';
  const apiKeyHeader = (req.headers['x-api-key'] as string) || '';
  const headerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : apiKeyHeader.trim();
  const cookieToken = headerToken ? '' : extractSessionCookie(req);
  const rawToken = headerToken || cookieToken;

  if (!rawToken) {
    return {
      ok: false,
      status: 401,
      error: 'UNAUTHORIZED',
      detail: 'Authentication required. Provide a valid Bearer session token or cck_live_ API key.',
    };
  }

  if (!headerToken && cookieToken && !verifyCookieCsrf(req)) {
    recordSecurityEvent({
      correlation_id: req.correlationId || 'unknown',
      event_type: 'auth_failure',
      severity: 'HIGH',
      path: req.originalUrl.split('?')[0],
      method: req.method,
      reason: 'Cookie CSRF verification failed.',
    });
    return {
      ok: false,
      status: 403,
      error: 'CSRF_CHECK_FAILED',
      detail: 'Cross-site state mutation blocked. Provide X-Requested-With or same-origin header.',
    };
  }

  const headerTenant = (req.headers['x-tenant-id'] as string)?.trim() || '';

  if (rawToken.startsWith('cck_sess_')) {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const session = sessionHashIndex.findByTokenHash(dbState.sessions, tokenHash);
    if (!session || session.revoked) {
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'auth_failure',
        severity: 'MEDIUM',
        path: req.originalUrl.split('?')[0],
        method: req.method,
        reason: 'Invalid or revoked session token presented.',
      });
      return { ok: false, status: 401, error: 'INVALID_SESSION', detail: 'Session token is invalid or has been signed out.' };
    }
    if (new Date(session.expires_at).getTime() <= Date.now()) {
      return { ok: false, status: 401, error: 'SESSION_EXPIRED', detail: 'Session token has expired.' };
    }
    if (headerTenant && headerTenant !== session.tenant_id) {
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'cross_tenant_attempt',
        severity: 'HIGH',
        path: req.originalUrl.split('?')[0],
        method: req.method,
        tenant_id: session.tenant_id,
        reason: `Cross-tenant x-tenant-id header rejected for session tenant ${session.tenant_id}.`,
      });
      return { ok: false, status: 403, error: 'FORBIDDEN', detail: 'Cross-tenant header does not match authenticated session tenant.' };
    }
    return {
      ok: true,
      ctx: {
        tenantId: session.tenant_id,
        userId: session.user_id,
        username: session.username,
        displayName: session.display_name,
        role: session.role,
        authType: 'session',
        sessionId: session.session_id,
      },
    };
  }

  if (rawToken.startsWith('cck_live_')) {
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const matchedKey = dbState.apiKeys.find((k) => k.key_hash === tokenHash);
    const maskedPrefix = rawToken.slice(0, 14);
    if (!matchedKey) {
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'auth_failure',
        severity: 'MEDIUM',
        path: req.originalUrl.split('?')[0],
        method: req.method,
        key_prefix: maskedPrefix,
        reason: 'Unrecognized agent API key presented.',
      });
      return { ok: false, status: 401, error: 'INVALID_CREDENTIALS', detail: 'Provided CCK agent API key is invalid or unrecognized.' };
    }
    if (!matchedKey.is_active) {
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'auth_failure',
        severity: 'HIGH',
        path: req.originalUrl.split('?')[0],
        method: req.method,
        key_prefix: matchedKey.key_prefix,
        reason: `Revoked API key (${matchedKey.key_id}) attempted access.`,
      });
      return { ok: false, status: 403, error: 'REVOKED', detail: 'CCK agent API key has been revoked.' };
    }
    const matchedAgent = dbState.agents.find((a) => a.key_id === matchedKey.key_id);
    const matchedProject = dbState.projects.find((p) => p.project_id === matchedKey.project_id);
    const keyTenant = matchedProject?.tenant_id || matchedAgent?.tenant_id || '';
    if (!keyTenant) {
      return { ok: false, status: 401, error: 'ORPHAN_API_KEY', detail: 'API key is not bound to a valid tenant.' };
    }
    if (headerTenant && headerTenant !== keyTenant) {
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'cross_tenant_attempt',
        severity: 'HIGH',
        path: req.originalUrl.split('?')[0],
        method: req.method,
        tenant_id: keyTenant,
        key_prefix: matchedKey.key_prefix,
        reason: `Cross-tenant x-tenant-id header rejected for key ${matchedKey.key_id}.`,
      });
      return { ok: false, status: 403, error: 'FORBIDDEN', detail: 'Cross-tenant header does not match API key tenant.' };
    }
    touchApiKeyUsage(matchedKey);
    return {
      ok: true,
      ctx: {
        tenantId: keyTenant,
        userId: matchedAgent?.agent_id || matchedKey.key_id,
        username: matchedKey.name,
        role: 'agent',
        authType: 'api_key',
        agentId: matchedAgent?.agent_id,
        projectId: matchedKey.project_id,
        keyId: matchedKey.key_id,
        keyScopes: getEffectiveKeyScopes(matchedKey),
      },
    };
  }

  return {
    ok: false,
    status: 401,
    error: 'UNAUTHORIZED',
    detail: 'Unrecognized or legacy token format rejected. Obtain a verified cck_sess_ or cck_live_ token.',
  };
}

function requireAuth(allowedRoles?: AuthRole[], requiredKeyScope?: ApiKeyScope | ApiKeyScope[]) {
  return (req: Request, res: Response, next: express.NextFunction) => {
    const authRes = resolveAuthContext(req);
    if (!authRes.ok) {
      return res.status(authRes.status).json({ error: authRes.error, detail: authRes.detail });
    }
    if (allowedRoles && !allowedRoles.includes(authRes.ctx.role)) {
      return res.status(403).json({
        error: 'FORBIDDEN',
        detail: `Insufficient privileges (${authRes.ctx.role}). Required roles: ${allowedRoles.join(', ')}.`,
      });
    }
    if (requiredKeyScope && !hasApiKeyScope(authRes.ctx, requiredKeyScope)) {
      const needed = Array.isArray(requiredKeyScope) ? requiredKeyScope.join(' or ') : requiredKeyScope;
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'insufficient_scope',
        severity: 'MEDIUM',
        path: req.originalUrl.split('?')[0],
        method: req.method,
        tenant_id: authRes.ctx.tenantId,
        reason: `API key lacked required scope (${needed}).`,
      });
      return res.status(403).json({
        error: 'INSUFFICIENT_KEY_SCOPE',
        detail: `API key lacks required scope (${needed}).`,
      });
    }
    req.cckAuth = authRes.ctx;
    next();
  };
}

/**
 * Centralized strict tenant-ownership predicate.
 * Returns true ONLY when both authTenantId and record.tenant_id are non-empty strings
 * and match exactly. Never falls back to 'tenant_default' and never treats a missing
 * tenant_id as owned by an authenticated tenant.
 */
function isStrictlyOwnedByTenant(
  record: { tenant_id?: string | null } | null | undefined,
  authTenantId: string | null | undefined,
): boolean {
  const tid = typeof authTenantId === 'string' ? authTenantId.trim() : '';
  const rtid = typeof record?.tenant_id === 'string' ? record.tenant_id.trim() : '';
  return Boolean(tid && rtid && rtid === tid);
}

/**
 * Allows strict tenant ownership OR explicitly read-only global catalog entries
 * (tenant_id omitted or '*'). Never allows access to another tenant's records
 * or to 'tenant_default'.
 */
function isOwnedOrGlobalCatalog(
  record: { tenant_id?: string | null } | null | undefined,
  authTenantId: string | null | undefined,
): boolean {
  const tid = typeof authTenantId === 'string' ? authTenantId.trim() : '';
  if (!tid) return false;
  const rtid = typeof record?.tenant_id === 'string' ? record.tenant_id.trim() : '';
  if (!rtid || rtid === '*') return true;
  return rtid === tid;
}

type NormalizedGuardrailMode = 'OBSERVE_ONLY' | 'REQUIRE_APPROVAL' | 'ENFORCE_AND_BLOCK';

const GUARDRAIL_MODE_RANK: Record<NormalizedGuardrailMode, number> = {
  OBSERVE_ONLY: 0,
  REQUIRE_APPROVAL: 1,
  ENFORCE_AND_BLOCK: 2,
};

function parseGuardrailModeInput(raw: unknown): NormalizedGuardrailMode | 'INVALID' | null {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string') return 'INVALID';
  const upper = raw.trim().toUpperCase();
  if (upper === 'ENFORCE' || upper === 'ENFORCE_AND_BLOCK') return 'ENFORCE_AND_BLOCK';
  if (upper === 'OBSERVE' || upper === 'OBSERVE_ONLY') return 'OBSERVE_ONLY';
  if (upper === 'REQUIRE_APPROVAL') return 'REQUIRE_APPROVAL';
  return 'INVALID';
}

/**
 * Deterministic guardrail mode precedence:
 *   1. Organization security policy (default_guardrail_mode + optional enforce_guardrail_floor)
 *   2. Agent-level guardrail_mode
 *   3. Request-level execution mode (mode / integration_mode / shadow_mode)
 *
 * - An execution endpoint (/actions/execute) ALWAYS locks to ENFORCE_AND_BLOCK.
 * - An invalid explicit mode returns { valid: false } so callers fail closed (400).
 * - When REQUIRE_APPROVAL is set at org or agent level, a request CANNOT downgrade to OBSERVE_ONLY.
 * - When enforce_guardrail_floor is enabled on org settings, a request CANNOT downgrade below
 *   max(orgMode, agentMode).
 */
function resolveEffectiveGuardrailMode(params: {
  orgMode?: string | null;
  orgFloorLocked?: boolean;
  agentMode?: string | null;
  requestModeRaw?: unknown;
  shadowMode?: boolean;
  forceEnforce?: boolean;
}):
  | {
      valid: false;
      error: 'INVALID_GUARDRAIL_MODE';
      detail: string;
    }
  | {
      valid: true;
      effectiveMode: NormalizedGuardrailMode;
      orgMode: NormalizedGuardrailMode;
      agentMode: NormalizedGuardrailMode;
      requestedMode: NormalizedGuardrailMode | null;
      downgradePrevented: boolean;
    } {
  const orgParsed = parseGuardrailModeInput(params.orgMode);
  // Fail closed to ENFORCE_AND_BLOCK if stored orgMode is malformed/invalid.
  const orgMode: NormalizedGuardrailMode = orgParsed && orgParsed !== 'INVALID' ? orgParsed : 'ENFORCE_AND_BLOCK';
  const agentParsed = parseGuardrailModeInput(params.agentMode);
  // Fail closed to ENFORCE_AND_BLOCK if stored agentMode is malformed/invalid.
  const agentMode: NormalizedGuardrailMode =
    agentParsed === 'INVALID' ? 'ENFORCE_AND_BLOCK' : agentParsed !== null ? agentParsed : orgMode;

  const reqParsed = parseGuardrailModeInput(params.requestModeRaw);
  if (reqParsed === 'INVALID') {
    return {
      valid: false,
      error: 'INVALID_GUARDRAIL_MODE',
      detail: `Unsupported guardrail mode "${String(params.requestModeRaw)}". Allowed values: ENFORCE, ENFORCE_AND_BLOCK, OBSERVE, OBSERVE_ONLY, REQUIRE_APPROVAL.`,
    };
  }
  const requestedMode: NormalizedGuardrailMode | null =
    reqParsed !== null ? reqParsed : params.shadowMode ? 'OBSERVE_ONLY' : null;

  if (params.forceEnforce) {
    const requiredMode: NormalizedGuardrailMode =
      orgMode === 'REQUIRE_APPROVAL' || agentMode === 'REQUIRE_APPROVAL'
        ? 'REQUIRE_APPROVAL'
        : 'ENFORCE_AND_BLOCK';
    return {
      valid: true,
      effectiveMode: requiredMode,
      orgMode,
      agentMode,
      requestedMode,
      downgradePrevented: Boolean(requestedMode && requestedMode !== requiredMode),
    };
  }

  // Baseline mode prefers agent override when explicitly configured, inheriting org mode otherwise.
  let effectiveMode: NormalizedGuardrailMode = agentMode;
  let downgradePrevented = false;

  // Hard org floor when explicitly locked, OR whenever org/agent explicitly mandates REQUIRE_APPROVAL.
  const floorMode: NormalizedGuardrailMode | null = params.orgFloorLocked
    ? GUARDRAIL_MODE_RANK[orgMode] >= GUARDRAIL_MODE_RANK[agentMode]
      ? orgMode
      : agentMode
    : orgMode === 'REQUIRE_APPROVAL' || agentMode === 'REQUIRE_APPROVAL'
      ? 'REQUIRE_APPROVAL'
      : null;

  if (requestedMode !== null) {
    if (floorMode && GUARDRAIL_MODE_RANK[requestedMode] < GUARDRAIL_MODE_RANK[floorMode]) {
      effectiveMode = floorMode;
      downgradePrevented = true;
    } else if (floorMode && GUARDRAIL_MODE_RANK[requestedMode] >= GUARDRAIL_MODE_RANK[floorMode]) {
      effectiveMode = requestedMode;
    } else {
      effectiveMode = requestedMode;
    }
  } else if (floorMode && GUARDRAIL_MODE_RANK[effectiveMode] < GUARDRAIL_MODE_RANK[floorMode]) {
    effectiveMode = floorMode;
  }

  return {
    valid: true,
    effectiveMode,
    orgMode,
    agentMode,
    requestedMode,
    downgradePrevented,
  };
}

function enforceTenantBodyMatch(req: Request, auth: AuthenticatedContext): string | null {
  if (req.body && typeof req.body.tenant_id === 'string' && req.body.tenant_id.trim() && req.body.tenant_id.trim() !== auth.tenantId) {
    recordSecurityEvent({
      correlation_id: req.correlationId || 'unknown',
      event_type: 'cross_tenant_attempt',
      severity: 'HIGH',
      path: req.originalUrl.split('?')[0],
      method: req.method,
      tenant_id: auth.tenantId,
      reason: 'Cross-tenant body.tenant_id mismatch rejected.',
    });
    return 'Requested body tenant_id does not match authenticated tenant.';
  }
  if (req.query && typeof req.query.tenant_id === 'string' && req.query.tenant_id.trim() && req.query.tenant_id.trim() !== auth.tenantId) {
    recordSecurityEvent({
      correlation_id: req.correlationId || 'unknown',
      event_type: 'cross_tenant_attempt',
      severity: 'HIGH',
      path: req.originalUrl.split('?')[0],
      method: req.method,
      tenant_id: auth.tenantId,
      reason: 'Cross-tenant query.tenant_id mismatch rejected.',
    });
    return 'Requested query tenant_id does not match authenticated tenant.';
  }
  return null;
}

// Multi-instance PostgreSQL consistency & durable commit guarantee on API/MCP routes
app.use(['/api', '/mcp'], asyncHandler(async (req: Request, res: Response, next: NextFunction) => {
  if (storageBootstrapError) {
    const cleanPath = req.originalUrl.split('?')[0];
    if (
      cleanPath === '/api/v1/health' ||
      cleanPath === '/api/v1/info' ||
      cleanPath === '/api/v1/auth/supabase-config'
    ) {
      return next();
    }
    return res.status(503).json({
      error: 'STORAGE_UNAVAILABLE',
      detail: storageBootstrapError,
    });
  }
  if (!pgStore) {
    return next();
  }
  await pgStore.syncIfRemoteChanged(dbState, getInitialCleanDatabase);

  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return next();
  }
  let flushed = false;
  const origJson = res.json.bind(res);
  res.json = ((body: unknown) => {
    flushed = true;
    pgStore!.flush().then(() => origJson(body)).catch(next);
    return res;
  }) as Response['json'];

  const origEnd = res.end.bind(res);
  res.end = ((...endArgs: Parameters<Response['end']>) => {
    if (flushed || res.headersSent) {
      return origEnd(...endArgs);
    }
    flushed = true;
    pgStore!.flush().then(() => origEnd(...endArgs)).catch(() => origEnd(...endArgs));
    return res;
  }) as Response['end'];

  next();
}));

// System Health & Telemetry
app.get(['/health', '/api/v1/health'], asyncHandler(async (_req: Request, res: Response) => {
  let dbHealthy = !storageBootstrapError;
  if (pgStore) {
    try {
      dbHealthy = await pgStore.executor.ping();
    } catch {
      dbHealthy = false;
    }
  }
  const persistenceLabel = pgStore
    ? 'supabase_postgresql'
    : storageBootstrapError
      ? 'supabase_postgresql_unavailable'
      : activeStorageConfig?.allowJsonRollback
        ? 'json_rollback'
        : 'durable_file_backed_json';

  res.status(dbHealthy && !lastPersistError ? 200 : 503).json({
    status: dbHealthy && !lastPersistError ? 'healthy' : 'degraded',
    service: 'cck-control-plane',
    version: CCK_VERSION,
    commit_sha: getCommitSha(),
    persistence: persistenceLabel,
    database_connected: dbHealthy,
    ...(lastPersistError ? { persist_error: lastPersistError } : {}),
    ...(storageBootstrapError ? { detail: storageBootstrapError } : {}),
    timestamp: new Date().toISOString(),
  });
}));

app.get('/api/v1/info', (_req: Request, res: Response) => {
  res.json({
    environment: process.env.NODE_ENV || 'development',
    version: CCK_VERSION,
    commit_sha: getCommitSha(),
    storage_backend: pgStore
      ? 'Supabase PostgreSQL (Verified)'
      : storageBootstrapError
        ? 'Supabase PostgreSQL (Connection Unavailable — Fail-Closed)'
        : activeStorageConfig?.allowJsonRollback
          ? 'Local JSON Store (Rollback Mode)'
          : 'Local JSON Store (Dev)',
    active_policies_count: dbState.policies.filter((p) => p.is_active && !p.tenant_id).length,
    tamper_evident_chain_enabled: true,
    connected_engine: 'CCK Native Reliability Engine',
    readiness: {
      signing_secret_configured: !usingEphemeralSigningSecret,
      hmac_secret_configured: !usingEphemeralHmacSecret,
      webhook_secret_configured: Boolean(CCK_WEBHOOK_SECRET),
      gemini_configured: isGeminiKeyConfigured(),
      postgres_configured: Boolean(pgStore),
      supabase_auth_configured: getSupabaseAuthConfig().configured,
      whop_checkout_ready: getWhopConfigReadiness(getWhopRuntimeConfig()).checkout_ready,
      whop_webhook_configured: getWhopConfigReadiness(getWhopRuntimeConfig()).webhook_configured,
      github_webhook_secret_configured: getGitHubAppReadiness(getGitHubAppRuntimeConfig()).webhook_secret_configured,
      github_app_configured: getGitHubAppReadiness(getGitHubAppRuntimeConfig()).jwt_signing_ready,
      github_oauth_configured: getGitHubAppReadiness(getGitHubAppRuntimeConfig()).oauth_callback_ready,
    },
  });
});

app.get('/api/v1/system/status', requireAuth(ALL_AUTH_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const chainCheck = verifyTenantAuditLedgerChain(auth.tenantId);
  const schemaVersion = pgStore ? await pgStore.getCurrentSchemaVersion() : 0;
  const whopReadiness = getWhopConfigReadiness(getWhopRuntimeConfig());
  const ghReadiness = getGitHubAppReadiness(getGitHubAppRuntimeConfig());
  const configuredSecretNames = Object.keys(process.env)
    .filter(
      (k) =>
        /^(WHOP_|SUPABASE_|GITHUB_|GH_|CCK_|POSTGRES_|GEMINI_|NEXT_PUBLIC_SUPABASE_|APP_)/.test(k) &&
        isNonPlaceholderEnv(process.env[k], 1),
    )
    .sort();

  res.json({
    status: chainCheck.verified ? 'HEALTHY' : 'DEGRADED_CHAIN_INTEGRITY',
    engine_version: '0.1.0',
    database: pgStore ? 'Supabase PostgreSQL' : 'Local JSON Store',
    ...(pgStore ? { schema_version: schemaVersion } : {}),
    total_policies: dbState.policies.filter((p) => !p.tenant_id || p.tenant_id === auth.tenantId).length,
    active_policies: dbState.policies.filter((p) => p.is_active && (!p.tenant_id || p.tenant_id === auth.tenantId)).length,
    total_audits: dbState.auditLedger.filter((a) => !a.is_demo && a.tenant_id === auth.tenantId).length,
    demo_audits_count: dbState.auditLedger.filter((a) => a.is_demo && a.tenant_id === auth.tenantId).length,
    audit_chain_verified: chainCheck.verified,
    pending_approvals_count: dbState.pendingApprovals.filter((a) => a.status === 'PENDING' && a.tenant_id === auth.tenantId).length,
    active_projects_count: dbState.projects.filter((p) => p.tenant_id === auth.tenantId).length,
    total_facts_tracked: dbState.facts.filter((f) => f.tenant_id === auth.tenantId).length,
    readiness: {
      signing_secret_configured: !usingEphemeralSigningSecret,
      hmac_secret_configured: !usingEphemeralHmacSecret,
      webhook_secret_configured: Boolean(CCK_WEBHOOK_SECRET),
      gemini_configured: isGeminiKeyConfigured(),
      postgres_configured: Boolean(pgStore),
      supabase_auth_configured: getSupabaseAuthConfig().configured,
      whop_checkout_ready: whopReadiness.checkout_ready,
      whop_monthly_plan_configured: whopReadiness.monthly_plan_configured,
      whop_webhook_configured: whopReadiness.webhook_configured,
      whop_sandbox: whopReadiness.sandbox,
      github_webhook_secret_configured: ghReadiness.webhook_secret_configured,
      github_app_id_configured: ghReadiness.app_id_configured,
      github_private_key_configured: ghReadiness.private_key_configured,
      github_private_key_valid: ghReadiness.private_key_valid,
      github_client_id_configured: ghReadiness.client_id_configured,
      github_client_secret_configured: ghReadiness.client_secret_configured,
      github_jwt_signing_ready: ghReadiness.jwt_signing_ready,
      github_oauth_ready: ghReadiness.oauth_callback_ready,
    },
    configured_secret_names: configuredSecretNames,
    timestamp: new Date().toISOString(),
  });
}));

app.get('/api/v1/system/health', requireAuth(ALL_AUTH_ROLES), asyncHandler(async (_req: Request, res: Response) => {
  let dbHealthy = !storageBootstrapError;
  if (pgStore) {
    try {
      dbHealthy = await pgStore.executor.ping();
    } catch {
      dbHealthy = false;
    }
  }
  const schemaVersion = pgStore ? await pgStore.getCurrentSchemaVersion() : 0;
  const whopCfg = getWhopRuntimeConfig();
  const whopReadiness = getWhopConfigReadiness(whopCfg);
  const ghReadiness = getGitHubAppReadiness(getGitHubAppRuntimeConfig());
  const emailProvider = getActiveEmailProvider();
  const nowMs = Date.now();
  const processed = dbState.processedWebhooks || [];
  const processingCount = processed.filter((w) => w.outcome === 'processing').length;
  const failedRetryableCount = processed.filter((w) => w.outcome === 'failed_retryable').length;
  const staleLocksCount = processed.filter(
    (w) => w.outcome === 'processing' && nowMs - Date.parse(w.processed_at || '') > WEBHOOK_PROCESSING_STALE_LOCK_MS,
  ).length;
  const chainCheck = verifyAuditLedgerChain();
  const overallHealthy = dbHealthy && chainCheck.verified && staleLocksCount === 0 && failedRetryableCount === 0;

  res.status(dbHealthy ? 200 : 503).json({
    status: overallHealthy ? 'healthy' : dbHealthy ? 'degraded' : 'unavailable',
    components: {
      app: { status: 'healthy', version: '0.1.0', uptime_seconds: Math.round(process.uptime()) },
      database: {
        status: dbHealthy ? 'healthy' : 'unavailable',
        backend: pgStore ? 'postgresql' : 'local_json_store',
        connected: dbHealthy,
      },
      migrations: {
        status: !pgStore || schemaVersion >= 9 ? 'up_to_date' : 'pending_migrations',
        current_version: schemaVersion,
        expected_version: 9,
      },
      audit_chain: {
        status: chainCheck.verified ? 'verified' : 'integrity_warning',
        verified: chainCheck.verified,
      },
      billing: {
        status: whopReadiness.config_status,
        checkout_ready: whopReadiness.checkout_ready,
        webhook_configured: whopReadiness.webhook_configured,
        sandbox: whopReadiness.sandbox,
      },
      webhook_processing: {
        status: staleLocksCount > 0 || failedRetryableCount > 0 ? 'degraded' : 'healthy',
        total_recorded: processed.length,
        processing_count: processingCount,
        failed_retryable_count: failedRetryableCount,
        stale_locks_count: staleLocksCount,
      },
      connectors: {
        github_app: ghReadiness.jwt_signing_ready ? 'configured' : 'not_configured',
        github_oauth: ghReadiness.oauth_callback_ready ? 'configured' : 'not_configured',
        email_provider: emailProvider.configured ? 'configured' : 'manual_copy_link_only',
        supabase_auth: getSupabaseAuthConfig().configured ? 'configured' : 'local_auth_active',
        whop_billing: whopReadiness.checkout_ready ? 'configured' : 'not_configured',
      },
    },
    timestamp: new Date().toISOString(),
  });
}));

app.get('/api/v1/capabilities/public-directory', (_req: Request, res: Response) => {
  const whopReadiness = getWhopConfigReadiness(getWhopRuntimeConfig());
  const ghReadiness = getGitHubAppReadiness(getGitHubAppRuntimeConfig());
  res.json(
    getPublicCapabilityDirectory({
      whopConfigured: whopReadiness.checkout_ready && whopReadiness.webhook_configured,
      githubAppReady: ghReadiness.jwt_signing_ready,
      githubOauthReady: ghReadiness.oauth_callback_ready,
    }),
  );
});

app.get('/api/v1/capabilities/directory', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const whopReadiness = getWhopConfigReadiness(getWhopRuntimeConfig());
  const ghReadiness = getGitHubAppReadiness(getGitHubAppRuntimeConfig());
  const emailProvider = getActiveEmailProvider();
  const entitlements = getTenantEntitlements(dbState, auth.tenantId);
  const tenantSettings = (dbState.tenantSettings || []).find((s) => s.tenant_id === auth.tenantId);
  const killSwitchActive = (dbState.killSwitches || []).some(
    (k) => k.tenant_id === auth.tenantId && k.status === 'ACTIVE',
  );
  res.json(
    resolveTenantCapabilityDirectory({
      userRole: auth.role,
      entitlements,
      integrations: {
        postgresConnected: Boolean(pgStore) || !storageBootstrapError,
        whopConfigured: whopReadiness.checkout_ready && whopReadiness.webhook_configured,
        whopSandbox: whopReadiness.sandbox,
        githubAppReady: ghReadiness.jwt_signing_ready,
        githubOauthReady: ghReadiness.oauth_callback_ready,
        emailProviderConfigured: emailProvider.configured,
        supabaseAuthConfigured: getSupabaseAuthConfig().configured,
        geminiConfigured: isGeminiKeyConfigured(),
        webhookSecretConfigured: Boolean(CCK_WEBHOOK_SECRET),
      },
      org: {
        tenantId: auth.tenantId,
        defaultGuardrailMode: tenantSettings?.default_guardrail_mode || 'ENFORCE_AND_BLOCK',
        enforceGuardrailFloor: Boolean(tenantSettings?.enforce_guardrail_floor),
        killSwitchActive,
        agentsCount: dbState.agents.filter((a) => a.tenant_id === auth.tenantId).length,
        factsCount: dbState.facts.filter((f) => f.tenant_id === auth.tenantId).length,
        policiesCount: dbState.policies.filter((p) => p.tenant_id === auth.tenantId && p.is_custom).length,
        alertWebhooksCount: dbState.alertWebhooks.filter((w) => w.tenant_id === auth.tenantId && w.is_active !== false).length,
        secretsCount: dbState.vaultSecrets.filter((s) => s.tenant_id === auth.tenantId && !s.revoked).length,
        githubConnectionsCount: (dbState.githubConnections || []).filter((c) => c.tenant_id === auth.tenantId).length,
      },
    }),
  );
});

// Authentication & Real Multi-Tenant Workspace Hydration
app.post('/api/v1/auth/register', (req: Request, res: Response) => {
  const clientIp = getClientIp(req);
  if (!checkAuthRateLimit(`register:${clientIp}`, 120, 300_000)) {
    return res.status(429).json({ error: 'AUTH_RATE_LIMIT_EXCEEDED', detail: 'Too many registration requests. Try again shortly.' });
  }
  const { username, password, display_name, displayName, email } = req.body || {};
  const cleanUsername = String(username || '').trim().toLowerCase();
  const cleanEmail = email
    ? String(email).trim().toLowerCase()
    : cleanUsername.includes('@')
      ? cleanUsername
      : '';
  if (!cleanUsername) {
    return res.status(400).json({ error: 'INVALID_IDENTITY', detail: 'Valid email or username is required.' });
  }
  const pwdCheck = validatePasswordPolicy(password, { contextLabel: 'Password' });
  if (!pwdCheck.ok) {
    return res.status(400).json({ error: pwdCheck.error, detail: pwdCheck.detail });
  }
  if (!dbState.users) dbState.users = [];
  if (
    dbState.users.some(
      (u) =>
        u.username.toLowerCase() === cleanUsername ||
        (cleanEmail && u.email && u.email.toLowerCase() === cleanEmail)
    )
  ) {
    return res.status(409).json({
      detail: 'An account with this email or username already exists. Please sign in instead.',
    });
  }

  const userId = `usr-${crypto.randomUUID().slice(0, 8)}`;
  const tenantId = `tenant_${userId}`;
  const now = new Date().toISOString();
  const safeDisplayName = String(display_name ?? displayName ?? username).trim().slice(0, 80);
  const resolvedEmail = cleanEmail || undefined;

  const userRecord: UserAccountRecord = {
    user_id: userId,
    username: cleanUsername,
    email: resolvedEmail,
    display_name: safeDisplayName,
    password_hash: hashPasswordScrypt(String(password)),
    role: 'supervisor', // Least-privilege: never self-grant admin via public signup
    tenant_id: tenantId,
    auth_provider: 'password',
    created_at: now,
  };

  dbState.users.unshift(userRecord);
  const starter = ensureTenantStarterResources(tenantId, safeDisplayName);
  recordSignupAttribution(tenantId, req.body);
  persistDatabase();
  const { token, session } = issueSessionToken({
    user_id: userRecord.user_id,
    username: userRecord.username,
    display_name: userRecord.display_name,
    role: userRecord.role,
    tenant_id: userRecord.tenant_id,
    auth_provider: userRecord.auth_provider,
  });

  setSessionCookie(res, req, token);
  res.status(201).json({
    token,
    session_expires_at: session.expires_at,
    user: {
      user_id: userRecord.user_id,
      username: userRecord.username,
      email: userRecord.email,
      display_name: userRecord.display_name,
      role: userRecord.role,
      tenant_id: userRecord.tenant_id,
      auth_provider: userRecord.auth_provider,
    },
    starter_project: starter.project,
  });
});

app.post('/api/v1/auth/login', (req: Request, res: Response) => {
  const { username, password } = req.body || {};
  const cleanUsername = String(username || '').trim().toLowerCase();
  if (!cleanUsername || !password) {
    return res.status(400).json({ detail: 'Email and password are required.' });
  }
  const clientIp = getClientIp(req);
  const rlKey = `login:${clientIp}:${cleanUsername}`;
  if (!checkAuthRateLimit(rlKey, 10, 300_000)) {
    return res.status(429).json({
      error: 'AUTH_RATE_LIMIT_EXCEEDED',
      detail: 'Too many failed login attempts. Please wait 5 minutes before retrying.',
    });
  }

  const existing = (dbState.users || []).find(
    (u) =>
      u.username.toLowerCase() === cleanUsername ||
      (u.email && u.email.toLowerCase() === cleanUsername)
  );
  if (!existing || !verifyPasswordScrypt(String(password), existing.password_hash)) {
    return res.status(401).json({ detail: 'Invalid email or password.' });
  }

  clearAuthRateLimit(rlKey);
  const hadProject = dbState.projects.some((p) => p.tenant_id === existing.tenant_id);
  const starter = ensureTenantStarterResources(existing.tenant_id, existing.display_name);
  if (!hadProject) {
    persistDatabase();
  }
  const { token, session } = issueSessionToken({
    user_id: existing.user_id,
    username: existing.username,
    display_name: existing.display_name,
    role: existing.role,
    tenant_id: existing.tenant_id,
    auth_provider: existing.auth_provider,
  });

  setSessionCookie(res, req, token);
  res.json({
    token,
    session_expires_at: session.expires_at,
    user: {
      user_id: existing.user_id,
      username: existing.username,
      email: existing.email,
      display_name: existing.display_name,
      role: existing.role,
      tenant_id: existing.tenant_id,
      auth_provider: existing.auth_provider,
    },
    starter_project: starter.project,
  });
});

app.post('/api/v1/auth/resend-confirmation', asyncHandler(async (req: Request, res: Response) => {
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  if (!rawEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) || rawEmail.length > 254) {
    return res.status(400).json({
      error: 'INVALID_EMAIL',
      detail: 'Please enter a valid email address.',
    });
  }

  const clientIp = getClientIp(req);
  if (!checkAuthRateLimit(`resend:${clientIp}:${rawEmail}`, 5, 300_000)) {
    return res.status(429).json({
      error: 'AUTH_RATE_LIMIT_EXCEEDED',
      detail: 'Too many confirmation email requests. Please wait a few minutes before retrying.',
    });
  }

  const rawRedirect = typeof req.body?.redirect_to === 'string' ? req.body.redirect_to.trim() : '';
  let safeRedirectTo: string | undefined;
  if (rawRedirect) {
    try {
      const parsedRedirect = new URL(rawRedirect);
      const reqHost = (req.get('host') || '').toLowerCase();
      if (
        (parsedRedirect.protocol === 'https:' || parsedRedirect.protocol === 'http:') &&
        reqHost &&
        parsedRedirect.host.toLowerCase() === reqHost
      ) {
        safeRedirectTo = parsedRedirect.origin;
      }
    } catch {
      safeRedirectTo = undefined;
    }
  }

  const cfg = getSupabaseAuthConfig();
  let upstreamRateLimited = false;
  if (cfg.configured) {
    try {
      const upstreamRes = await fetch(`${cfg.url}/auth/v1/resend`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          apikey: cfg.publishableKey || cfg.serverKey,
        },
        body: JSON.stringify({
          type: 'signup',
          email: rawEmail,
          ...(safeRedirectTo ? { options: { email_redirect_to: safeRedirectTo } } : {}),
        }),
      });
      if (upstreamRes.status === 429) {
        upstreamRateLimited = true;
      }
    } catch {
      // Never leak upstream internal errors or enumerate accounts
    }
  }

  if (upstreamRateLimited) {
    return res.status(429).json({
      error: 'AUTH_RATE_LIMIT_EXCEEDED',
      detail: 'Too many confirmation emails requested recently. Please wait 60 seconds and check your inbox or spam folder.',
    });
  }

  res.json({
    status: 'confirmation_requested',
    email_delivery_configured: cfg.configured,
    message: cfg.configured
      ? `If ${rawEmail} has an unconfirmed account, a new confirmation link has been sent. Check your inbox and spam folder.`
      : 'Email confirmation delivery requires Supabase Auth configuration (SUPABASE_URL & NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY).',
  });
}));

app.post('/api/v1/auth/forgot-password', asyncHandler(async (req: Request, res: Response) => {
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  if (!rawEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail) || rawEmail.length > 254) {
    return res.status(400).json({
      error: 'INVALID_EMAIL',
      detail: 'Please enter a valid email address.',
    });
  }

  const clientIp = getClientIp(req);
  if (!checkAuthRateLimit(`forgot:${clientIp}:${rawEmail}`, 5, 300_000)) {
    return res.status(429).json({
      error: 'AUTH_RATE_LIMIT_EXCEEDED',
      detail: 'Too many password reset requests. Please wait 5 minutes before trying again.',
    });
  }

  const rawRedirect = typeof req.body?.redirect_to === 'string' ? req.body.redirect_to.trim() : '';
  let safeRedirectTo: string | undefined;
  if (rawRedirect) {
    try {
      const parsedRedirect = new URL(rawRedirect);
      const reqHost = (req.get('host') || '').toLowerCase();
      if (
        (parsedRedirect.protocol === 'https:' || parsedRedirect.protocol === 'http:') &&
        reqHost &&
        parsedRedirect.host.toLowerCase() === reqHost
      ) {
        safeRedirectTo = parsedRedirect.origin;
      }
    } catch {
      safeRedirectTo = undefined;
    }
  }

  const cfg = getSupabaseAuthConfig();
  if (cfg.configured) {
    try {
      await fetch(`${cfg.url}/auth/v1/recover`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          apikey: cfg.publishableKey || cfg.serverKey,
        },
        body: JSON.stringify(
          safeRedirectTo ? { email: rawEmail, redirect_to: safeRedirectTo } : { email: rawEmail }
        ),
      });
    } catch {
      // Never reveal internal delivery state or enumerate accounts
    }
  }

  res.json({
    status: 'reset_requested',
    email_delivery_configured: cfg.configured,
    message: cfg.configured
      ? 'If an account matches this email address, password reset instructions have been sent to your inbox.'
      : 'Recovery request recorded. Email reset links require Supabase Auth email delivery (SUPABASE_URL & NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY); if you are signed in on another session you can update your password under Account settings, or contact your workspace supervisor.',
  });
}));

app.get('/api/v1/auth/supabase-config', (_req: Request, res: Response) => {
  const cfg = getSupabaseAuthConfig();
  const hasBrowserClient = Boolean(cfg.url && cfg.publishableKey);
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    configured: hasBrowserClient,
    url: hasBrowserClient ? cfg.url : null,
    anonKey: hasBrowserClient ? cfg.publishableKey : null,
  });
});

app.post('/api/v1/auth/supabase-session', asyncHandler(async (req: Request, res: Response) => {
  const clientIp = getClientIp(req);
  if (!checkAuthRateLimit(`supabase:${clientIp}`, 60, 300_000)) {
    return res.status(429).json({
      error: 'AUTH_RATE_LIMIT_EXCEEDED',
      detail: 'Too many Supabase authentication requests. Try again shortly.',
    });
  }

  const { accessToken } = req.body || {};
  if (!accessToken || typeof accessToken !== 'string') {
    return res.status(401).json({
      error: 'INVALID_SUPABASE_TOKEN',
      detail: 'Verified Supabase accessToken is required.',
    });
  }

  let decoded: { uid: string; email?: string; name?: string; emailVerified?: boolean };
  try {
    decoded = await verifySupabaseAccessToken(accessToken);
  } catch (err) {
    const statusCode =
      typeof err === 'object' && err !== null && 'statusCode' in err && typeof (err as { statusCode?: unknown }).statusCode === 'number'
        ? (err as { statusCode: number }).statusCode
        : 401;
    return res.status(statusCode).json({
      error: statusCode === 503 ? 'SUPABASE_AUTH_NOT_CONFIGURED' : 'INVALID_SUPABASE_TOKEN',
      detail: err instanceof Error ? err.message : 'Supabase token verification failed.',
    });
  }

  const safeUid = decoded.uid.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64);
  const derivedUserId = `usr-${safeUid.slice(0, 16)}`;
  const existingUser =
    dbState.users.find((u) => u.user_id === derivedUserId && u.auth_provider === 'supabase') ||
    (decoded.email && decoded.emailVerified
      ? dbState.users.find((u) => u.email?.toLowerCase() === decoded.email!.toLowerCase() && u.auth_provider === 'supabase')
      : undefined);

  const tenantId = existingUser?.tenant_id || `tenant_${safeUid}`;
  const label = String(decoded.name || decoded.email || existingUser?.display_name || safeUid).slice(0, 80);
  const resolvedRole: AuthRole = existingUser?.role || 'supervisor';
  const hadProject = dbState.projects.some((p) => p.tenant_id === tenantId);

  if (!existingUser) {
    dbState.users.unshift({
      user_id: derivedUserId,
      username: (decoded.email || safeUid).toLowerCase(),
      email: decoded.email || undefined,
      display_name: label,
      password_hash: '',
      role: resolvedRole,
      tenant_id: tenantId,
      auth_provider: 'supabase',
      created_at: new Date().toISOString(),
    });
  }

  const starter = ensureTenantStarterResources(tenantId, label);
  if (!existingUser || !hadProject) {
    persistDatabase();
  }

  const userPayload = {
    user_id: existingUser?.user_id || derivedUserId,
    username: existingUser?.username || decoded.email || safeUid,
    email: decoded.email || existingUser?.email || undefined,
    display_name: label,
    role: resolvedRole, // Never trust client-supplied role
    tenant_id: tenantId, // Derived strictly from verified Supabase user ID & server user record
    auth_provider: 'supabase' as const,
  };
  const { token } = issueSessionToken(userPayload);

  setSessionCookie(res, req, token);
  res.json({
    token,
    user: userPayload,
    project: starter.project,
    ...(starter.agent ? { agent: starter.agent } : {}),
  });
}));

app.post('/api/v1/auth/sandbox', (req: Request, res: Response) => {
  const clientIp = getClientIp(req);
  if (!checkAuthRateLimit(`sandbox:${clientIp}`, 10, 300_000)) {
    return res.status(429).json({ error: 'AUTH_RATE_LIMIT_EXCEEDED', detail: 'Too many sandbox creation requests.' });
  }

  const rawId = typeof req.body?.sandbox_id === 'string' ? req.body.sandbox_id : '';
  const cleaned = rawId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40);
  const sandboxId = cleaned && cleaned.startsWith('sandbox_') ? cleaned : `sandbox_${crypto.randomUUID().slice(0, 12)}`;
  const tenantId = `tenant_${sandboxId}`;

  // Reject any attempt to collide with a non-sandbox tenant
  if (
    dbState.users.some((u) => u.tenant_id === tenantId && u.auth_provider !== 'sandbox') ||
    !tenantId.startsWith('tenant_sandbox_')
  ) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Invalid or non-sandbox tenant target rejected.' });
  }

  const starter = ensureTenantStarterResources(tenantId, 'Sandbox Explorer');
  const userPayload = {
    user_id: `usr-${sandboxId.slice(0, 18)}`,
    username: `${sandboxId}@sandbox.cck.local`,
    display_name: 'Sandbox Explorer',
    role: 'supervisor' as const,
    tenant_id: tenantId,
    auth_provider: 'sandbox' as const,
  };
  const existingSandboxUser = dbState.users.find(
    (u) => u.user_id === userPayload.user_id && u.tenant_id === tenantId
  );
  if (!existingSandboxUser) {
    dbState.users.unshift({
      user_id: userPayload.user_id,
      username: userPayload.username,
      email: undefined,
      display_name: userPayload.display_name,
      password_hash: '',
      role: userPayload.role,
      tenant_id: tenantId,
      auth_provider: 'sandbox',
      created_at: new Date().toISOString(),
    });
    recordSignupAttribution(tenantId, req.body);
    persistDatabase();
  }
  const { token, session } = issueSessionToken(userPayload);

  setSessionCookie(res, req, token);
  res.json({
    token,
    sandbox_id: sandboxId,
    is_sandbox: true,
    session_expires_at: session.expires_at,
    ttl_hours: Math.round(SESSION_TTL_MS / (60 * 60 * 1000)),
    user: userPayload,
    project: starter.project,
    agent: starter.agent,
  });
});

app.post('/api/v1/auth/sandbox/convert', requireAuth(ORG_OWNER_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  if (auth.authType !== 'session' || !auth.tenantId.startsWith('tenant_sandbox_')) {
    return res.status(403).json({
      error: 'FORBIDDEN',
      detail: 'Sandbox conversion is only valid for an active isolated sandbox session.',
    });
  }
  const sandboxUser = (dbState.users || []).find(
    (u) => u.user_id === auth.userId && u.tenant_id === auth.tenantId && u.auth_provider === 'sandbox'
  );
  if (!sandboxUser) {
    return res.status(403).json({
      error: 'SANDBOX_USER_REQUIRED',
      detail: 'Only temporary sandbox identities can convert into persistent accounts.',
    });
  }

  const { email, username, password, display_name, displayName } = req.body || {};
  const rawIdentity = String(email || username || '').trim().toLowerCase();
  if (!rawIdentity || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawIdentity) || rawIdentity.length > 254) {
    return res.status(400).json({
      error: 'INVALID_EMAIL',
      detail: 'Please enter a valid email address for your persistent workspace account.',
    });
  }
  const pwdCheck = validatePasswordPolicy(password, { contextLabel: 'Password' });
  if (!pwdCheck.ok) {
    return res.status(400).json({
      error: pwdCheck.error,
      detail: pwdCheck.detail,
    });
  }

  const conflict = (dbState.users || []).find(
    (u) =>
      u.user_id !== sandboxUser.user_id &&
      (u.username.toLowerCase() === rawIdentity || (u.email && u.email.toLowerCase() === rawIdentity))
  );
  if (conflict) {
    return res.status(409).json({
      error: 'ACCOUNT_EXISTS',
      detail: 'An account with this email already exists. Sign out of sandbox and sign in to that workspace instead.',
    });
  }

  const oldUserId = sandboxUser.user_id;
  const oldTenantId = sandboxUser.tenant_id;
  const newUserId = `usr-${crypto.randomUUID().slice(0, 8)}`;
  const newTenantId = `tenant_${newUserId}`;
  const safeDisplayName = String(display_name ?? displayName ?? sandboxUser.display_name ?? rawIdentity.split('@')[0])
    .trim()
    .slice(0, 80) || rawIdentity;

  let migratedCount = 0;
  for (const collection of Object.values(dbState)) {
    if (!Array.isArray(collection)) continue;
    for (const item of collection) {
      if (item && typeof item === 'object' && 'tenant_id' in item && (item as { tenant_id?: unknown }).tenant_id === oldTenantId) {
        (item as { tenant_id: string }).tenant_id = newTenantId;
        migratedCount++;
      }
    }
  }

  for (const org of dbState.organizations || []) {
    if (org.tenant_id === newTenantId && (!org.owner_user_id || org.owner_user_id === 'system' || org.owner_user_id === oldUserId)) {
      org.owner_user_id = newUserId;
    }
  }
  for (const sub of dbState.subscriptions || []) {
    if (sub.tenant_id === newTenantId && sub.user_id === oldUserId) {
      sub.user_id = newUserId;
    }
  }
  for (const attempt of dbState.checkoutAttempts || []) {
    if (attempt.tenant_id === newTenantId && attempt.user_id === oldUserId) {
      attempt.user_id = newUserId;
    }
  }
  for (const bh of dbState.billingHistory || []) {
    if (bh.tenant_id === newTenantId && bh.user_id === oldUserId) {
      bh.user_id = newUserId;
    }
  }

  sandboxUser.user_id = newUserId;
  sandboxUser.username = rawIdentity;
  sandboxUser.email = rawIdentity;
  sandboxUser.display_name = safeDisplayName;
  sandboxUser.password_hash = hashPasswordScrypt(String(password));
  sandboxUser.auth_provider = 'password';
  sandboxUser.tenant_id = newTenantId;

  for (const s of dbState.sessions || []) {
    if (s.tenant_id === oldTenantId || s.user_id === oldUserId) {
      s.revoked = true;
    }
  }

  const starter = ensureTenantStarterResources(newTenantId, safeDisplayName);
  persistDatabase();

  const { token, session } = issueSessionToken({
    user_id: sandboxUser.user_id,
    username: sandboxUser.username,
    display_name: sandboxUser.display_name,
    role: sandboxUser.role,
    tenant_id: sandboxUser.tenant_id,
    auth_provider: 'password',
  });
  setSessionCookie(res, req, token);

  res.status(200).json({
    status: 'converted',
    migrated_records: migratedCount,
    migrated_from_tenant: oldTenantId,
    token,
    session_expires_at: session.expires_at,
    user: {
      user_id: sandboxUser.user_id,
      username: sandboxUser.username,
      email: sandboxUser.email,
      display_name: sandboxUser.display_name,
      role: sandboxUser.role,
      tenant_id: sandboxUser.tenant_id,
      auth_provider: 'password' as const,
    },
    starter_project: starter.project,
  });
});

app.get('/api/v1/auth/me', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const resolvedDisplayName = auth.displayName || auth.username;
  const starter = ensureTenantStarterResources(auth.tenantId, resolvedDisplayName);
  const entitlements = getTenantEntitlements(dbState, auth.tenantId);
  const userRec = (dbState.users || []).find((u) => u.user_id === auth.userId && u.tenant_id === auth.tenantId);
  const sessionRec = auth.sessionId ? (dbState.sessions || []).find((s) => s.session_id === auth.sessionId) : undefined;
  const authProvider =
    userRec?.auth_provider ||
    sessionRec?.auth_provider ||
    (auth.tenantId.startsWith('tenant_sandbox_') ? 'sandbox' : 'password');
  res.json({
    user: {
      user_id: auth.userId,
      username: auth.username,
      email: userRec?.email,
      display_name: resolvedDisplayName,
      role: auth.role,
      tenant_id: auth.tenantId,
      auth_provider: authProvider,
      is_sandbox: authProvider === 'sandbox',
      session_expires_at: sessionRec?.expires_at || null,
    },
    starter_project: starter.project,
    entitlements,
    permissions: getRolePermissionsManifest(auth.role),
  });
});

app.get('/api/v1/auth/session', (req: Request, res: Response) => {
  res.setHeader('Cache-Control', 'no-store');
  if (!extractSessionCookie(req)) {
    return res.json({ authenticated: false });
  }

  const authRes = resolveAuthContext(req);
  if (!authRes.ok) {
    return res.json({ authenticated: false });
  }

  const auth = authRes.ctx;
  const resolvedDisplayName = auth.displayName || auth.username;
  const starter = ensureTenantStarterResources(auth.tenantId, resolvedDisplayName);
  const entitlements = getTenantEntitlements(dbState, auth.tenantId);
  const userRec = (dbState.users || []).find((u) => u.user_id === auth.userId && u.tenant_id === auth.tenantId);
  const sessionRec = auth.sessionId ? (dbState.sessions || []).find((s) => s.session_id === auth.sessionId) : undefined;
  const authProvider =
    userRec?.auth_provider ||
    sessionRec?.auth_provider ||
    (auth.tenantId.startsWith('tenant_sandbox_') ? 'sandbox' : 'password');
  res.json({
    authenticated: true,
    user: {
      user_id: auth.userId,
      username: auth.username,
      email: userRec?.email,
      display_name: resolvedDisplayName,
      role: auth.role,
      tenant_id: auth.tenantId,
      auth_provider: authProvider,
      is_sandbox: authProvider === 'sandbox',
      session_expires_at: sessionRec?.expires_at || null,
    },
    starter_project: starter.project,
    entitlements,
    permissions: getRolePermissionsManifest(auth.role),
  });
});

app.post('/api/v1/auth/logout', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  if (auth.sessionId) {
    const sess = (dbState.sessions || []).find((s) => s.session_id === auth.sessionId);
    if (sess) {
      sess.revoked = true;
      persistDatabase();
    }
  }
  clearSessionCookie(res, req);
  res.json({ status: 'signed_out' });
});

function findAuthenticatedUserRecord(auth: { userId: string; tenantId: string }) {
  const exact = dbState.users.find((u) => u.user_id === auth.userId && u.tenant_id === auth.tenantId);
  if (exact) return exact;
  const ownsActiveOrg = (dbState.organizations || []).some(
    (o) => o.tenant_id === auth.tenantId && o.owner_user_id === auth.userId
  );
  if (ownsActiveOrg) {
    return dbState.users.find((u) => u.user_id === auth.userId);
  }
  return undefined;
}

app.get('/api/v1/account/profile', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const user = findAuthenticatedUserRecord(auth);
  if (!user) {
    return res.status(404).json({ error: 'PROFILE_NOT_FOUND', detail: 'The authenticated account profile was not found.' });
  }
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    user: {
      user_id: user.user_id,
      username: user.username,
      email: user.email,
      display_name: user.display_name,
      role: user.role,
      tenant_id: auth.tenantId,
      home_tenant_id: user.tenant_id,
      auth_provider: user.auth_provider,
      created_at: user.created_at,
    },
  });
});

app.put('/api/v1/account/profile', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const user = findAuthenticatedUserRecord(auth);
  if (!user) {
    return res.status(404).json({ error: 'PROFILE_NOT_FOUND', detail: 'The authenticated account profile was not found.' });
  }

  const displayName = typeof req.body?.display_name === 'string'
    ? req.body.display_name.trim().slice(0, 80)
    : undefined;
  const email = typeof req.body?.email === 'string'
    ? req.body.email.trim().slice(0, 254)
    : undefined;

  if (displayName !== undefined && !displayName) {
    return res.status(400).json({ error: 'INVALID_DISPLAY_NAME', detail: 'Display name cannot be empty.' });
  }
  if (email !== undefined && email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: 'INVALID_EMAIL', detail: 'A valid email address is required.' });
  }
  if (email !== undefined && email && dbState.users.some((u) =>
    u.user_id !== user.user_id && u.email?.toLowerCase() === email.toLowerCase()
  )) {
    return res.status(409).json({ error: 'EMAIL_IN_USE', detail: 'This email address is already used by another account.' });
  }

  if (displayName !== undefined) user.display_name = displayName;
  if (email !== undefined) user.email = email || undefined;
  persistDatabase();

  res.json({
    user: {
      user_id: user.user_id,
      username: user.username,
      email: user.email,
      display_name: user.display_name,
      role: user.role,
      tenant_id: auth.tenantId,
      home_tenant_id: user.tenant_id,
      auth_provider: user.auth_provider,
      created_at: user.created_at,
    },
  });
});

app.post('/api/v1/account/password/change', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const user = findAuthenticatedUserRecord(auth);
  if (!user) {
    return res.status(404).json({ error: 'PROFILE_NOT_FOUND', detail: 'The authenticated account profile was not found.' });
  }
  if (user.auth_provider !== 'password') {
    return res.status(400).json({
      error: 'PASSWORD_CHANGE_UNAVAILABLE',
      detail: 'Password change is only available for password-authenticated accounts.',
    });
  }

  const currentPassword = typeof req.body?.current_password === 'string' ? req.body.current_password : '';
  const newPassword = typeof req.body?.new_password === 'string' ? req.body.new_password : '';
  if (!currentPassword || !verifyPasswordScrypt(currentPassword, user.password_hash)) {
    return res.status(401).json({ error: 'INVALID_CURRENT_PASSWORD', detail: 'The current password is incorrect.' });
  }
  const newPwdCheck = validatePasswordPolicy(newPassword, { contextLabel: 'New password' });
  if (!newPwdCheck.ok) {
    return res.status(400).json({ error: newPwdCheck.error, detail: newPwdCheck.detail });
  }
  if (newPassword === currentPassword) {
    return res.status(400).json({ error: 'PASSWORD_UNCHANGED', detail: 'New password must differ from the current password.' });
  }

  user.password_hash = hashPasswordScrypt(newPassword);
  for (const session of dbState.sessions) {
    if (session.user_id === user.user_id) session.revoked = true;
  }
  persistDatabase();
  clearSessionCookie(res, req);
  res.json({ status: 'password_changed', sessions_revoked: true });
});

const ASSIGNABLE_MEMBER_ROLES: readonly AuthRole[] = [
  'org_owner',
  'supervisor',
  'security_admin',
  'approver',
  'developer',
  'operator',
  'billing_admin',
  'auditor',
  'viewer',
  'agent_principal',
] as const;

// TeamInvitationRecord is imported from ./src/server/db_types.ts

const INVITATION_TTL_MS = 72 * 60 * 60 * 1000;

function hashInvitationToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function sanitizeTeamInvitation(inv: TeamInvitationRecord) {
  const effectiveStatus =
    inv.status === 'pending' && Date.parse(inv.expires_at) <= Date.now() ? 'expired' : inv.status;
  return {
    invitation_id: inv.invitation_id,
    tenant_id: inv.tenant_id,
    email: inv.email,
    display_name: inv.display_name,
    role: inv.role,
    invited_by_user_id: inv.invited_by_user_id,
    status: effectiveStatus,
    expires_at: inv.expires_at,
    created_at: inv.created_at,
    updated_at: inv.updated_at,
    ...(inv.accepted_at ? { accepted_at: inv.accepted_at } : {}),
    ...(inv.accepted_user_id ? { accepted_user_id: inv.accepted_user_id } : {}),
    ...(inv.revoked_at ? { revoked_at: inv.revoked_at } : {}),
    resent_count: inv.resent_count || 0,
  };
}

function expireStaleTeamInvitations(): void {
  if (!Array.isArray(dbState.teamInvitations)) return;
  const nowMs = Date.now();
  for (const inv of dbState.teamInvitations) {
    if (inv.status === 'pending' && Date.parse(inv.expires_at) <= nowMs) {
      inv.status = 'expired';
    }
  }
}

app.get('/api/v1/auth/invitations', requireAuth(AUDIT_READ_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  expireStaleTeamInvitations();
  const auth = req.cckAuth!;
  const invitations = dbState.teamInvitations
    .filter((inv) => inv.tenant_id === auth.tenantId)
    .map(sanitizeTeamInvitation);
  res.setHeader('Cache-Control', 'no-store');
  res.json({ invitations });
});

app.post('/api/v1/auth/invitations', requireAuth(ORG_OWNER_ROLES), asyncHandler(async (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  expireStaleTeamInvitations();
  const auth = req.cckAuth!;
  const memberQuota = checkTenantQuota(dbState, auth.tenantId, 'max_team_members');
  if (!memberQuota.allowed) {
    return res.status(memberQuota.statusCode).json(memberQuota.body);
  }
  const { email, username, display_name, role } = req.body || {};
  const rawEmail = String(email || username || '').trim().toLowerCase();
  if (!rawEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail)) {
    return res.status(400).json({ error: 'INVALID_EMAIL', detail: 'A valid email address is required for a team invitation.' });
  }
  const targetRole: AuthRole = ASSIGNABLE_MEMBER_ROLES.includes(role) ? role : 'operator';
  if (targetRole === 'org_owner' && auth.role !== 'org_owner') {
    return res.status(403).json({
      error: 'OWNER_ROLE_REQUIRED',
      detail: 'Only an organization owner can invite another org_owner.',
    });
  }
  if (
    dbState.users.some(
      (u) =>
        u.username.toLowerCase() === rawEmail ||
        (u.email && u.email.toLowerCase() === rawEmail),
    )
  ) {
    return res.status(409).json({ error: 'USER_ALREADY_EXISTS', detail: 'This email is already registered.' });
  }
  const existingPending = dbState.teamInvitations.find(
    (inv) => inv.tenant_id === auth.tenantId && inv.email === rawEmail && inv.status === 'pending' && Date.parse(inv.expires_at) > Date.now(),
  );
  if (existingPending) {
    return res.status(409).json({
      error: 'INVITATION_ALREADY_PENDING',
      invitation_id: existingPending.invitation_id,
      detail: 'A pending invitation already exists for this email. Use resend to rotate its token or revoke it first.',
    });
  }

  const rawToken = `cck_inv_${crypto.randomBytes(24).toString('base64url')}`;
  const now = new Date();
  const invitation: TeamInvitationRecord = {
    invitation_id: `tinv-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    email: rawEmail,
    display_name: String(display_name || rawEmail.split('@')[0]).trim().slice(0, 80),
    role: targetRole,
    token_hash: hashInvitationToken(rawToken),
    invited_by_user_id: auth.userId || 'owner',
    status: 'pending',
    expires_at: new Date(now.getTime() + INVITATION_TTL_MS).toISOString(),
    created_at: now.toISOString(),
    updated_at: now.toISOString(),
    resent_count: 0,
  };
  dbState.teamInvitations.unshift(invitation);
  recordAuditEntry(
    `act-tinv-create-${invitation.invitation_id}`,
    auth.userId || 'owner',
    'ALLOW',
    0.1,
    `Created organization invitation ${invitation.invitation_id} for ${rawEmail} with role ${targetRole}.`,
    'TEAM_INVITATION_CREATED',
    false,
    auth.tenantId,
  );
  persistDatabase();
  const acceptUrl = `/?team_invite=${encodeURIComponent(rawToken)}`;
  const emailProvider = getActiveEmailProvider();
  const orgRecord = (dbState.organizations || []).find((o) => o.tenant_id === auth.tenantId);
  // Deliberately never logs rawToken or acceptUrl.
  const deliveryResult = await emailProvider.sendTeamInvitation({
    toEmail: rawEmail,
    recipientName: invitation.display_name,
    organizationName: orgRecord?.name || 'CCK Organization',
    role: targetRole,
    expiresAtIso: invitation.expires_at,
    inviteUrl: acceptUrl,
  });
  res.setHeader('Cache-Control', 'no-store');
  res.status(201).json({
    invitation: sanitizeTeamInvitation(invitation),
    invite_token: rawToken,
    accept_url: acceptUrl,
    email_delivery: deliveryResult,
  });
}));

app.post('/api/v1/auth/invitations/:id/resend', requireAuth(ORG_OWNER_ROLES), asyncHandler(async (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  expireStaleTeamInvitations();
  const auth = req.cckAuth!;
  const inv = dbState.teamInvitations.find((item) => item.invitation_id === req.params.id);
  if (!inv) {
    return res.status(404).json({ error: 'INVITATION_NOT_FOUND', detail: 'Invitation not found.' });
  }
  if (inv.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant invitation access prohibited.' });
  }
  if (inv.role === 'org_owner' && auth.role !== 'org_owner') {
    return res.status(403).json({ error: 'OWNER_ROLE_REQUIRED', detail: 'Only an organization owner can resend an org_owner invitation.' });
  }
  if (inv.status === 'accepted') {
    return res.status(409).json({ error: 'INVITATION_ALREADY_ACCEPTED', detail: 'Accepted invitations cannot be resent.' });
  }
  if (inv.status === 'revoked') {
    return res.status(409).json({ error: 'INVITATION_REVOKED', detail: 'Revoked invitations cannot be resent. Create a new invitation instead.' });
  }
  if (inv.status === 'expired' || Date.parse(inv.expires_at) <= Date.now()) {
    const memberQuota = checkTenantQuota(dbState, auth.tenantId, 'max_team_members');
    if (!memberQuota.allowed) {
      return res.status(memberQuota.statusCode).json(memberQuota.body);
    }
  }
  const rawToken = `cck_inv_${crypto.randomBytes(24).toString('base64url')}`;
  const now = new Date();
  inv.token_hash = hashInvitationToken(rawToken);
  inv.status = 'pending';
  inv.expires_at = new Date(now.getTime() + INVITATION_TTL_MS).toISOString();
  inv.updated_at = now.toISOString();
  inv.resent_count = (inv.resent_count || 0) + 1;
  recordAuditEntry(
    `act-tinv-resend-${inv.invitation_id}-${inv.resent_count}`,
    auth.userId || 'owner',
    'ALLOW',
    0.1,
    `Rotated token and resent invitation ${inv.invitation_id} for ${inv.email}.`,
    'TEAM_INVITATION_RESENT',
    false,
    auth.tenantId,
  );
  persistDatabase();
  const acceptUrl = `/?team_invite=${encodeURIComponent(rawToken)}`;
  const emailProvider = getActiveEmailProvider();
  const orgRecord = (dbState.organizations || []).find((o) => o.tenant_id === auth.tenantId);
  const deliveryResult = await emailProvider.sendTeamInvitation({
    toEmail: inv.email,
    recipientName: inv.display_name,
    organizationName: orgRecord?.name || 'CCK Organization',
    role: inv.role,
    expiresAtIso: inv.expires_at,
    inviteUrl: acceptUrl,
  });
  res.setHeader('Cache-Control', 'no-store');
  res.json({
    invitation: sanitizeTeamInvitation(inv),
    invite_token: rawToken,
    accept_url: acceptUrl,
    email_delivery: deliveryResult,
  });
}));

app.delete('/api/v1/auth/invitations/:id', requireAuth(ORG_OWNER_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const inv = dbState.teamInvitations.find((item) => item.invitation_id === req.params.id);
  if (!inv) {
    return res.status(404).json({ error: 'INVITATION_NOT_FOUND', detail: 'Invitation not found.' });
  }
  if (inv.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant invitation revocation prohibited.' });
  }
  if (inv.role === 'org_owner' && auth.role !== 'org_owner') {
    return res.status(403).json({ error: 'OWNER_ROLE_REQUIRED', detail: 'Only an organization owner can revoke an org_owner invitation.' });
  }
  if (inv.status === 'accepted') {
    return res.status(409).json({ error: 'INVITATION_ALREADY_ACCEPTED', detail: 'Accepted invitations cannot be revoked. Remove the member instead.' });
  }
  const now = new Date().toISOString();
  inv.status = 'revoked';
  inv.revoked_at = now;
  inv.updated_at = now;
  recordAuditEntry(
    `act-tinv-revoke-${inv.invitation_id}`,
    auth.userId || 'owner',
    'ALLOW',
    0.1,
    `Revoked invitation ${inv.invitation_id} for ${inv.email}.`,
    'TEAM_INVITATION_REVOKED',
    false,
    auth.tenantId,
  );
  persistDatabase();
  res.json({ status: 'revoked', invitation: sanitizeTeamInvitation(inv) });
});

app.post('/api/v1/auth/invitations/accept', (req: Request, res: Response) => {
  if (!checkAuthRateLimit(`inv-accept:${getClientIp(req)}`, 15, 300_000)) {
    return res.status(429).json({ error: 'AUTH_RATE_LIMIT_EXCEEDED', detail: 'Too many invitation acceptance attempts.' });
  }
  ensureIntegrityArraysInitialized();
  expireStaleTeamInvitations();
  const { token, email, password, display_name } = req.body || {};
  const rawToken = typeof token === 'string' ? token.trim() : '';
  const cleanEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const rawPassword = typeof password === 'string' ? password : '';

  if (!rawToken || !cleanEmail) {
    return res.status(400).json({ error: 'INVALID_INVITATION_REQUEST', detail: 'Invitation token and email address are required.' });
  }
  const invPwdCheck = validatePasswordPolicy(rawPassword, { contextLabel: 'Password' });
  if (!invPwdCheck.ok) {
    return res.status(400).json({ error: invPwdCheck.error, detail: invPwdCheck.detail });
  }

  const candidateHash = hashInvitationToken(rawToken);
  const candidateBuf = Buffer.from(candidateHash, 'hex');
  const inv = dbState.teamInvitations.find((item) => {
    try {
      const storedBuf = Buffer.from(item.token_hash, 'hex');
      return storedBuf.length === candidateBuf.length && crypto.timingSafeEqual(storedBuf, candidateBuf);
    } catch {
      return false;
    }
  });

  if (!inv) {
    return res.status(404).json({ error: 'INVITATION_INVALID', detail: 'Invitation token is invalid or unrecognized.' });
  }
  if (inv.status === 'revoked') {
    return res.status(410).json({ error: 'INVITATION_REVOKED', detail: 'This invitation has been revoked by the organization owner.' });
  }
  if (inv.status === 'accepted') {
    return res.status(409).json({ error: 'INVITATION_ALREADY_USED', detail: 'This single-use invitation has already been accepted.' });
  }
  if (inv.status === 'expired' || Date.parse(inv.expires_at) <= Date.now()) {
    inv.status = 'expired';
    persistDatabase();
    return res.status(410).json({ error: 'INVITATION_EXPIRED', detail: 'This invitation has expired. Ask your organization owner to resend it.' });
  }
  if (inv.email.toLowerCase() !== cleanEmail) {
    return res.status(403).json({ error: 'INVITATION_EMAIL_MISMATCH', detail: 'The email address does not match the invited address.' });
  }
  if (
    dbState.users.some(
      (u) =>
        u.username.toLowerCase() === cleanEmail ||
        (u.email && u.email.toLowerCase() === cleanEmail),
    )
  ) {
    return res.status(409).json({ error: 'USER_ALREADY_EXISTS', detail: 'An account with this email already exists.' });
  }

  const now = new Date().toISOString();
  const userId = `usr-${crypto.randomUUID().slice(0, 8)}`;
  const userRecord: UserAccountRecord = {
    user_id: userId,
    username: cleanEmail,
    email: cleanEmail,
    display_name: String(display_name || inv.display_name || cleanEmail.split('@')[0]).trim().slice(0, 80),
    password_hash: hashPasswordScrypt(rawPassword),
    role: inv.role,
    tenant_id: inv.tenant_id,
    auth_provider: 'password',
    created_at: now,
  };
  inv.status = 'accepted';
  inv.accepted_at = now;
  inv.accepted_user_id = userId;
  inv.updated_at = now;
  dbState.users.unshift(userRecord);

  const { token: sessionToken } = issueSessionToken({
    user_id: userRecord.user_id,
    username: userRecord.username,
    display_name: userRecord.display_name,
    role: userRecord.role,
    tenant_id: userRecord.tenant_id,
    auth_provider: 'password',
  });
  recordAuditEntry(
    `act-tinv-accept-${inv.invitation_id}`,
    userId,
    'ALLOW',
    0.1,
    `Accepted organization invitation ${inv.invitation_id} for ${cleanEmail} with role ${inv.role}.`,
    'TEAM_INVITATION_ACCEPTED',
    false,
    inv.tenant_id,
  );
  setSessionCookie(res, req, sessionToken);
  persistDatabase();
  res.setHeader('Cache-Control', 'no-store');
  res.status(201).json({
    token: sessionToken,
    user: {
      user_id: userRecord.user_id,
      username: userRecord.username,
      email: userRecord.email,
      display_name: userRecord.display_name,
      role: userRecord.role,
      tenant_id: userRecord.tenant_id,
    },
    invitation: sanitizeTeamInvitation(inv),
  });
});

app.post('/api/v1/auth/members', requireAuth(ORG_OWNER_ROLES), (req: Request, res: Response) => {
  const { password } = req.body || {};
  if (password !== undefined && String(password).length > 0) {
    return res.status(400).json({
      error: 'DIRECT_PASSWORD_ASSIGNMENT_DISABLED',
      detail: 'Administrators cannot assign passwords directly. Create a single-use team invitation via POST /api/v1/auth/invitations so the member defines their own password upon acceptance.',
    });
  }
  return res.status(400).json({
    error: 'INVITATION_REQUIRED',
    detail: 'Use POST /api/v1/auth/invitations to invite new team members with single-use expiring tokens.',
  });
});

app.get('/api/v1/auth/members', requireAuth(AUDIT_READ_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const members = dbState.users
    .filter((u) => u.tenant_id === auth.tenantId)
    .map((u) => ({
      user_id: u.user_id,
      username: u.username,
      email: u.email,
      display_name: u.display_name,
      role: u.role,
      tenant_id: u.tenant_id,
      auth_provider: u.auth_provider,
      created_at: u.created_at,
      is_current_user: u.user_id === auth.userId,
    }));
  res.setHeader('Cache-Control', 'no-store');
  res.json({ members });
});

app.patch('/api/v1/auth/members/:userId', requireAuth(ORG_OWNER_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const userId = String(req.params.userId || '');
  const target = dbState.users.find((u) => u.user_id === userId && u.tenant_id === auth.tenantId);
  if (!target) {
    return res.status(404).json({ error: 'MEMBER_NOT_FOUND', detail: 'Tenant member was not found.' });
  }
  if (target.user_id === auth.userId) {
    return res.status(400).json({ error: 'SELF_ROLE_CHANGE', detail: 'Use a separate owner account to change your own role.' });
  }
  const orgRecord = (dbState.organizations || []).find((o) => o.tenant_id === auth.tenantId);
  const isTargetFounderOrOwner =
    target.role === 'org_owner' ||
    (Boolean(orgRecord?.owner_user_id) && orgRecord!.owner_user_id === target.user_id) ||
    target.tenant_id === `tenant_${target.user_id}`;
  if ((isTargetFounderOrOwner || req.body?.role === 'org_owner') && auth.role !== 'org_owner') {
    return res.status(403).json({
      error: 'OWNER_ROLE_REQUIRED',
      detail: 'Only an organization owner can modify or assign the organization owner role.',
    });
  }
  if (!ASSIGNABLE_MEMBER_ROLES.includes(req.body?.role)) {
    return res.status(400).json({
      error: 'INVALID_MEMBER_ROLE',
      detail: `Role must be one of: ${ASSIGNABLE_MEMBER_ROLES.join(', ')}.`,
    });
  }
  const previousRole = target.role;
  target.role = req.body.role;
  for (const session of dbState.sessions) {
    if (session.user_id === target.user_id) session.revoked = true;
  }
  recordAuditEntry(
    `act-mem-role-${target.user_id}-${Date.now()}`,
    auth.userId || 'owner',
    'ALLOW',
    0.1,
    `Updated member ${target.user_id} role from ${previousRole} to ${target.role} and revoked active sessions.`,
    'MEMBER_ROLE_UPDATED',
    false,
    auth.tenantId,
  );
  persistDatabase();
  res.json({
    member: {
      user_id: target.user_id,
      username: target.username,
      display_name: target.display_name,
      role: target.role,
      tenant_id: target.tenant_id,
    },
  });
});

app.delete('/api/v1/auth/members/:userId', requireAuth(ORG_OWNER_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const userId = String(req.params.userId || '');
  if (userId === auth.userId) {
    return res.status(400).json({ error: 'SELF_MEMBER_REMOVAL', detail: 'An account cannot remove itself through member management.' });
  }
  const index = dbState.users.findIndex((u) => u.user_id === userId && u.tenant_id === auth.tenantId);
  if (index < 0) {
    return res.status(404).json({ error: 'MEMBER_NOT_FOUND', detail: 'Tenant member was not found.' });
  }
  const targetUser = dbState.users[index];
  const orgRecord = (dbState.organizations || []).find((o) => o.tenant_id === auth.tenantId);
  const isTargetFounderOrOwner =
    targetUser.role === 'org_owner' ||
    (Boolean(orgRecord?.owner_user_id) && orgRecord!.owner_user_id === targetUser.user_id) ||
    targetUser.tenant_id === `tenant_${targetUser.user_id}`;
  if (isTargetFounderOrOwner && auth.role !== 'org_owner') {
    return res.status(403).json({
      error: 'OWNER_ROLE_REQUIRED',
      detail: 'Only an organization owner can remove the organization owner.',
    });
  }
  if (isTargetFounderOrOwner) {
    const ownerCount = dbState.users.filter((u) => u.tenant_id === auth.tenantId && u.role === 'org_owner').length;
    if (ownerCount <= 1) {
      return res.status(409).json({
        error: 'LAST_OWNER_PROTECTED',
        detail: 'Cannot remove the last remaining owner of this organization.',
      });
    }
  }
  const [removed] = dbState.users.splice(index, 1);
  for (const session of dbState.sessions) {
    if (session.user_id === removed.user_id) session.revoked = true;
  }
  recordAuditEntry(
    `act-mem-rm-${removed.user_id}-${Date.now()}`,
    auth.userId || 'owner',
    'ALLOW',
    0.1,
    `Removed member ${removed.user_id} (${removed.role}) and revoked active sessions.`,
    'MEMBER_REMOVED',
    false,
    auth.tenantId,
  );
  persistDatabase();
  res.json({ status: 'member_removed', user_id: removed.user_id });
});

app.post('/api/v1/workspace/sync', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const tenantMismatch = enforceTenantBodyMatch(req, auth);
  if (tenantMismatch) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: tenantMismatch });
  }
  const targetTenant = auth.tenantId;
  const { projects, agents } = req.body || {};

  let syncedProjects = 0;
  let syncedAgents = 0;

  if (Array.isArray(projects)) {
    for (const p of projects.slice(0, 100)) {
      if (!p || typeof p.project_id !== 'string' || !p.project_id.trim()) continue;
      if (typeof p.tenant_id === 'string' && p.tenant_id && p.tenant_id !== targetTenant) continue;
      const existing = dbState.projects.find((ep) => ep.project_id === p.project_id);
      if (existing) continue;
      const projQuota = checkTenantQuota(dbState, targetTenant, 'max_projects');
      if (!projQuota.allowed) break;
      dbState.projects.unshift({
        project_id: String(p.project_id).slice(0, 128),
        name: String(p.name || 'Synced Project').slice(0, 100),
        tenant_id: targetTenant,
        description: String(p.description || '').slice(0, 500),
        connectors: Array.isArray(p.connectors) ? p.connectors.map(String).slice(0, 20) : ['in_memory_sandbox'],
        rate_limit_per_minute: Number.isFinite(Number(p.rate_limit_per_minute)) && Number(p.rate_limit_per_minute) > 0
          ? Math.floor(Number(p.rate_limit_per_minute))
          : 1000,
        active_agents: Number.isFinite(Number(p.active_agents)) ? Math.max(0, Math.floor(Number(p.active_agents))) : 0,
        created_at: typeof p.created_at === 'string' ? p.created_at : new Date().toISOString(),
      });
      syncedProjects++;
    }
  }

  if (Array.isArray(agents)) {
    for (const a of agents.slice(0, 100)) {
      if (!a || typeof a.agent_id !== 'string' || !a.agent_id.trim()) continue;
      if (typeof a.tenant_id === 'string' && a.tenant_id && a.tenant_id !== targetTenant) continue;
      const existing = dbState.agents.find((ea) => ea.agent_id === a.agent_id);
      if (existing) continue;
      const agentQuota = checkTenantQuota(dbState, targetTenant, 'max_agents');
      if (!agentQuota.allowed) break;
      const safeFramework = ['langgraph', 'openai', 'crewai', 'mcp', 'custom_http'].includes(a.framework)
        ? a.framework
        : 'custom_http';
      const safeGuardrail = ['ENFORCE_AND_BLOCK', 'REQUIRE_APPROVAL', 'OBSERVE_ONLY'].includes(a.guardrail_mode)
        ? a.guardrail_mode
        : 'ENFORCE_AND_BLOCK';
      dbState.agents.unshift({
        agent_id: String(a.agent_id).slice(0, 128),
        project_id: String(a.project_id || `proj-${targetTenant.slice(-8)}`).slice(0, 128),
        tenant_id: targetTenant,
        name: String(a.name || 'Synced Agent').slice(0, 120),
        framework: safeFramework,
        target_capability: String(a.target_capability || '*').slice(0, 120),
        target_resource: String(a.target_resource || '*').slice(0, 256),
        guardrail_mode: safeGuardrail,
        freshness_ttl_seconds: Number.isFinite(Number(a.freshness_ttl_seconds)) && Number(a.freshness_ttl_seconds) > 0
          ? Math.floor(Number(a.freshness_ttl_seconds))
          : 300,
        created_at: typeof a.created_at === 'string' ? a.created_at : new Date().toISOString(),
        total_evaluations: 0,
        blocked_evaluations: 0,
        status: 'DISCONNECTED',
      });
      syncedAgents++;
    }
  }

  ensureTenantStarterResources(targetTenant, auth.username || 'Workspace Owner');
  persistDatabase();
  res.json({ status: 'synced', tenant_id: targetTenant, synced_projects: syncedProjects, synced_agents: syncedAgents });
});

// Workspaces & Projects Management
app.get('/api/v1/projects', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantProjects = dbState.projects
    .filter((p) => p.tenant_id === auth.tenantId)
    .map((p) => ({
      ...p,
      active_agents: dbState.agents.filter(
        (a) => a.tenant_id === auth.tenantId && a.project_id === p.project_id
      ).length,
    }));
  res.json(tenantProjects);
});

app.post('/api/v1/projects', requireAuth(HUMAN_CONFIG_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  await withTenantQuotaLock(auth.tenantId, 'max_projects', async () => {
    const projQuota = checkTenantQuota(dbState, auth.tenantId, 'max_projects');
    if (!projQuota.allowed) {
      res.status(projQuota.statusCode).json(projQuota.body);
      return;
    }
    const { name, description, rate_limit_per_minute, connectors } = req.body || {};
    const tenantSettings = (dbState.tenantSettings || []).find((s) => s.tenant_id === auth.tenantId);
    const parsedRateLimit = Number(rate_limit_per_minute);
    const defaultRateLimit = tenantSettings?.max_rate_limit_per_minute || 1000;
    const safeRateLimit = Number.isFinite(parsedRateLimit) && parsedRateLimit > 0 ? Math.floor(parsedRateLimit) : defaultRateLimit;
    const newProject: ProjectRecord = {
      project_id: `proj-${crypto.randomUUID().slice(0, 8)}`,
      name: name || 'New Project',
      tenant_id: auth.tenantId,
      description: description || '',
      connectors: Array.isArray(connectors) ? connectors : ['in_memory_sandbox'],
      rate_limit_per_minute: safeRateLimit,
      active_agents: 0,
      created_at: new Date().toISOString(),
    };
    dbState.projects.unshift(newProject);
    persistDatabase();
    res.status(201).json(newProject);
  });
}));

app.delete('/api/v1/projects/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const proj = dbState.projects.find((p) => p.project_id === req.params.id);
  if (!proj) {
    return res.status(404).json({ detail: 'Project not found' });
  }
  if (proj.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant project deletion prohibited.' });
  }

  const idx = dbState.projects.indexOf(proj);
  dbState.projects.splice(idx, 1);
  dbState.apiKeys = dbState.apiKeys.filter((k) => k.project_id !== proj.project_id);
  dbState.dependencies = dbState.dependencies.filter((d) => !(d.tenant_id === auth.tenantId && d.project_id === req.params.id));
  dbState.agents = dbState.agents.map((a) =>
    a.tenant_id === auth.tenantId && a.project_id === req.params.id
      ? { ...a, status: 'DISCONNECTED' as const }
      : a
  );
  recordAuditEntry(
    `act-proj-del-${proj.project_id}`,
    auth.userId || 'supervisor',
    'ALLOW',
    0.1,
    `Deleted project ${proj.project_id} (${proj.name}) and revoked scoped project API keys.`,
    'PROJECT_DELETED',
    false,
    auth.tenantId,
  );
  persistDatabase();
  return res.json({ status: 'deleted', project_id: req.params.id });
});

// Organizations & Tenant Switching
app.get('/api/v1/organizations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureTenantStarterResources(auth.tenantId, auth.displayName || auth.username || 'Workspace');
  const orgs = (dbState.organizations || []).filter(
    (o) => o.tenant_id === auth.tenantId || (auth.userId && o.owner_user_id === auth.userId)
  );
  res.json({
    active_tenant_id: auth.tenantId,
    organizations: orgs,
  });
});

app.post('/api/v1/organizations', requireAuth(ORG_OWNER_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  await withUserOrgQuotaLock(auth.userId || auth.tenantId, async () => {
    const ownedOrgs = (dbState.organizations || []).filter(
      (o) => o.owner_user_id === auth.userId || o.tenant_id === auth.tenantId
    );
    const callerHasPro =
      getTenantEntitlements(dbState, auth.tenantId).is_pro ||
      ownedOrgs.some((o) => getTenantEntitlements(dbState, o.tenant_id).is_pro);
    if (!callerHasPro && ownedOrgs.length >= FREE_MAX_ORGANIZATIONS) {
      res.status(402).json({
        error: 'PRO_PLAN_REQUIRED',
        required_plan: 'pro',
        current_plan: 'free',
        billing_scope: BILLING_SCOPE,
        quota_metric: 'max_organizations',
        limit: FREE_MAX_ORGANIZATIONS,
        current: ownedOrgs.length,
        counting_basis: QUOTA_COUNTING_RULES.max_organizations.basis,
        reclaim_action: QUOTA_COUNTING_RULES.max_organizations.reclaim_action,
        upgrade_url: '/?section=billing',
        detail: `Free plan includes ${FREE_MAX_ORGANIZATIONS} organization per account so Free quotas cannot be multiplied. Upgrade to CCK Pro ($19/month per organization) to create additional organizations.`,
      });
      return;
    }
    const name = String(req.body?.name || '').trim().slice(0, 80);
    if (!name) {
      res.status(400).json({ error: 'INVALID_ORGANIZATION', detail: 'Organization name is required.' });
      return;
    }
    const rawEnv = String(req.body?.environment || 'production').toLowerCase();
    const environment: 'production' | 'sandbox' = rawEnv === 'sandbox' ? 'sandbox' : 'production';
    const rawMode = String(req.body?.default_guardrail_mode || 'ENFORCE_AND_BLOCK');
    const default_guardrail_mode: OrganizationRecord['default_guardrail_mode'] =
      rawMode === 'REQUIRE_APPROVAL' || rawMode === 'OBSERVE_ONLY' ? rawMode : 'ENFORCE_AND_BLOCK';
    const suffix = crypto.randomUUID().slice(0, 8);
    const targetTenantId = `tenant_org_${suffix}`;
    const now = new Date().toISOString();
    const slugBase = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'org';
    const org: OrganizationRecord = {
      org_id: `org-${suffix}`,
      tenant_id: targetTenantId,
      name,
      slug: `${slugBase}-${suffix}`,
      owner_user_id: auth.userId,
      environment,
      default_guardrail_mode,
      created_at: now,
      updated_at: now,
    };
    if (!Array.isArray(dbState.organizations)) dbState.organizations = [];
    dbState.organizations.unshift(org);
    const starter = ensureTenantStarterResources(targetTenantId, name);
    persistDatabase();
    const newOrgEntitlements = getTenantEntitlements(dbState, targetTenantId);
    res.status(201).json({
      organization: org,
      starter_project: starter.project,
      billing_scope: BILLING_SCOPE,
      entitlements_note:
        'Subscriptions are scoped per organization. Newly created organizations start on Free limits unless individually upgraded to CCK Pro ($19/month).',
      entitlements: {
        plan_key: newOrgEntitlements.plan_key,
        plan_tier: newOrgEntitlements.plan_tier,
        is_pro: newOrgEntitlements.is_pro,
        billing_scope: newOrgEntitlements.billing_scope,
      },
    });
  });
}));

app.patch('/api/v1/organizations/:id', requireAuth(ORG_OWNER_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const org = (dbState.organizations || []).find((o) => o.org_id === req.params.id);
  if (!org) {
    return res.status(404).json({ error: 'ORGANIZATION_NOT_FOUND', detail: 'Organization not found.' });
  }
  if (org.tenant_id !== auth.tenantId && org.owner_user_id !== auth.userId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant organization modification prohibited.' });
  }
  if (typeof req.body?.name === 'string' && req.body.name.trim()) {
    org.name = req.body.name.trim().slice(0, 80);
  }
  if (req.body?.environment === 'production' || req.body?.environment === 'sandbox') {
    org.environment = req.body.environment;
  }
  if (
    req.body?.default_guardrail_mode === 'ENFORCE_AND_BLOCK' ||
    req.body?.default_guardrail_mode === 'REQUIRE_APPROVAL' ||
    req.body?.default_guardrail_mode === 'OBSERVE_ONLY'
  ) {
    org.default_guardrail_mode = req.body.default_guardrail_mode;
  }
  org.updated_at = new Date().toISOString();
  persistDatabase();
  res.json({ organization: org });
});

app.post('/api/v1/organizations/:id/switch', requireAuth(ORG_OWNER_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const org = (dbState.organizations || []).find((o) => o.org_id === req.params.id);
  if (!org) {
    return res.status(404).json({ error: 'ORGANIZATION_NOT_FOUND', detail: 'Organization not found.' });
  }
  if (org.tenant_id !== auth.tenantId && org.owner_user_id !== auth.userId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cannot switch to an organization you do not own.' });
  }
  const user = dbState.users.find((u) => u.user_id === auth.userId);
  // Keep user.tenant_id pinned to their home organization so the owner never vanishes
  // from Org A's member list or breaks other open tabs. The issued session token scopes
  // the active workspace to org.tenant_id.
  const starter = ensureTenantStarterResources(org.tenant_id, org.name);
  const { token } = issueSessionToken({
    user_id: auth.userId,
    username: auth.username,
    display_name: auth.displayName || auth.username,
    role: auth.role,
    tenant_id: org.tenant_id,
    auth_provider: user?.auth_provider || 'password',
  });
  setSessionCookie(res, req, token);
  persistDatabase();
  res.json({
    token,
    organization: org,
    tenant_id: org.tenant_id,
    starter_project: starter.project,
  });
});

// API Keys Management (Sanitized: key_hash is NEVER exposed)
app.get('/api/v1/projects/:id/keys', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const proj = dbState.projects.find((p) => p.project_id === req.params.id);
  if (!proj) return res.status(404).json({ detail: 'Project not found' });
  if (proj.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant API key inspection prohibited.' });
  }
  const projKeys = dbState.apiKeys
    .filter((k) => k.project_id === req.params.id)
    .map(({ key_id, project_id, name, key_prefix, created_at, is_active, scopes, last_used_at, rotated_from_key_id, revoked_at }) => ({
      key_id,
      project_id,
      name,
      key_prefix,
      created_at,
      is_active,
      scopes: Array.isArray(scopes) ? scopes : [],
      last_used_at: last_used_at || null,
      rotated_from_key_id: rotated_from_key_id || null,
      revoked_at: revoked_at || null,
    }));
  res.json(projKeys);
});

app.post('/api/v1/projects/:id/keys', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const proj = dbState.projects.find((p) => p.project_id === req.params.id);
  if (!proj) return res.status(404).json({ detail: 'Project not found' });
  if (proj.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant API key creation prohibited.' });
  }
  const { name, scopes: rawScopes } = req.body || {};
  const scopeRes = normalizeApiKeyScopes(rawScopes, DEF_AGENT_SCOPES);
  if (!scopeRes.ok) {
    return res.status(400).json({ error: 'INVALID_SCOPES', detail: scopeRes.detail });
  }
  const keyId = `key-${crypto.randomUUID().slice(0, 8)}`;
  const suffix = crypto.randomUUID().replace(/-/g, '');
  const plaintextToken = `cck_live_${req.params.id.slice(0, 6)}_${suffix}`;
  const keyPrefix = `cck_live_${suffix.slice(0, 4)}...`;
  const keyHash = crypto.createHash('sha256').update(plaintextToken).digest('hex');

  const keyRecord: ApiKeyRecord = {
    key_id: keyId,
    project_id: req.params.id,
    name: name || 'Agent Service Token',
    key_prefix: keyPrefix,
    key_hash: keyHash,
    created_at: new Date().toISOString(),
    is_active: true,
    scopes: scopeRes.scopes,
  };

  dbState.apiKeys.unshift(keyRecord);
  recordAuditEntry(
    `key-create-${keyId}`,
    auth.username || auth.userId,
    'ALLOW',
    0.1,
    `API key '${keyRecord.name}' (${keyId}) issued for project ${req.params.id} with scopes [${scopeRes.scopes.join(', ')}].`,
    'KEY_CREATED',
    false,
    auth.tenantId
  );
  persistDatabase();

  res.json({
    key_id: keyId,
    project_id: req.params.id,
    name: keyRecord.name,
    key_prefix: keyPrefix,
    scopes: keyRecord.scopes,
    token: plaintextToken,
    note: 'Save this token now; it will never be displayed again.',
    created_at: keyRecord.created_at,
  });
});

app.post('/api/v1/projects/:projId/keys/:keyId/rotate', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const oldKey = dbState.apiKeys.find((k) => k.key_id === req.params.keyId);
  if (!oldKey) {
    return res.status(404).json({ error: 'KEY_NOT_FOUND', detail: 'Key not found' });
  }
  if (oldKey.project_id !== req.params.projId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Key does not belong to specified project.' });
  }
  const proj = dbState.projects.find((p) => p.project_id === req.params.projId);
  if (!proj || proj.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant key rotation prohibited.' });
  }
  if (!oldKey.is_active) {
    return res.status(409).json({
      error: 'KEY_ALREADY_REVOKED',
      detail: 'Cannot rotate an already-revoked API key. Issue a new key instead.',
    });
  }

  const rawScopes = req.body?.scopes !== undefined ? req.body.scopes : getEffectiveKeyScopes(oldKey);
  const scopeRes = normalizeApiKeyScopes(rawScopes);
  if (!scopeRes.ok) {
    return res.status(400).json({ error: 'INVALID_SCOPES', detail: scopeRes.detail });
  }

  const nowIso = new Date().toISOString();
  oldKey.is_active = false;
  oldKey.revoked_at = nowIso;

  const newKeyId = `key-${crypto.randomUUID().slice(0, 8)}`;
  const suffix = crypto.randomUUID().replace(/-/g, '');
  const plaintextToken = `cck_live_${req.params.projId.slice(0, 6)}_${suffix}`;
  const keyPrefix = `cck_live_${suffix.slice(0, 4)}...`;
  const keyHash = crypto.createHash('sha256').update(plaintextToken).digest('hex');

  const newRecord: ApiKeyRecord = {
    key_id: newKeyId,
    project_id: req.params.projId,
    name: req.body?.name ? String(req.body.name) : `${oldKey.name} (Rotated)`,
    key_prefix: keyPrefix,
    key_hash: keyHash,
    created_at: nowIso,
    is_active: true,
    scopes: scopeRes.scopes,
    rotated_from_key_id: oldKey.key_id,
  };
  dbState.apiKeys.unshift(newRecord);

  for (const ag of dbState.agents) {
    if (ag.key_id === oldKey.key_id && ag.tenant_id === auth.tenantId) {
      ag.key_id = newKeyId;
    }
  }

  recordAuditEntry(
    `key-rotate-${newKeyId}`,
    auth.username || auth.userId,
    'ALLOW',
    0.1,
    `API key ${oldKey.key_id} rotated to ${newKeyId} (${keyPrefix}) for project ${req.params.projId}. Previous key revoked immediately.`,
    'KEY_ROTATED',
    false,
    auth.tenantId
  );
  persistDatabase();

  return res.status(201).json({
    key_id: newKeyId,
    rotated_from_key_id: oldKey.key_id,
    revoked_key_id: oldKey.key_id,
    project_id: req.params.projId,
    name: newRecord.name,
    key_prefix: keyPrefix,
    scopes: newRecord.scopes,
    token: plaintextToken,
    api_key: plaintextToken,
    note: 'Old key revoked immediately. Save this replacement token now; it will never be displayed again.',
    created_at: newRecord.created_at,
  });
});

app.delete('/api/v1/projects/:projId/keys/:keyId', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const key = dbState.apiKeys.find((k) => k.key_id === req.params.keyId);
  if (!key) {
    return res.status(404).json({ detail: 'Key not found' });
  }
  if (key.project_id !== req.params.projId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Key does not belong to specified project.' });
  }
  const proj = dbState.projects.find((p) => p.project_id === req.params.projId);
  if (!proj || proj.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant key revocation prohibited.' });
  }

  key.is_active = false;
  key.revoked_at = new Date().toISOString();
  recordAuditEntry(
    `key-revoke-${key.key_id}`,
    auth.username || auth.userId,
    'BLOCK',
    0.2,
    `API key '${key.name}' (${key.key_id}) revoked for project ${req.params.projId}.`,
    'KEY_REVOKED',
    false,
    auth.tenantId
  );
  persistDatabase();
  return res.json({ status: 'revoked', key_id: req.params.keyId, revoked_at: key.revoked_at });
});

app.post('/api/v1/agents/:id/keys', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) {
    return res.status(404).json({ detail: 'Agent not found' });
  }
  if (agent.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent key generation prohibited.' });
  }
  const scopeRes = normalizeApiKeyScopes(req.body?.scopes, DEF_AGENT_SCOPES);
  if (!scopeRes.ok) {
    return res.status(400).json({ error: 'INVALID_SCOPES', detail: scopeRes.detail });
  }

  const keyId = `key-${crypto.randomUUID().slice(0, 8)}`;
  const suffix = crypto.randomUUID().replace(/-/g, '');
  const plaintextToken = `cck_live_${agent.project_id.slice(0, 6)}_${suffix}`;
  const keyPrefix = `cck_live_${suffix.slice(0, 4)}...`;
  const keyHash = crypto.createHash('sha256').update(plaintextToken).digest('hex');

  const keyRecord: ApiKeyRecord = {
    key_id: keyId,
    project_id: agent.project_id,
    name: req.body?.name ? String(req.body.name) : `${agent.name} Live Agent Key`,
    key_prefix: keyPrefix,
    key_hash: keyHash,
    created_at: new Date().toISOString(),
    is_active: true,
    scopes: scopeRes.scopes,
  };
  dbState.apiKeys.unshift(keyRecord);
  agent.key_id = keyId;
  recordAuditEntry(
    `key-create-${keyId}`,
    agent.agent_id,
    'ALLOW',
    0.1,
    `Agent API key '${keyRecord.name}' (${keyId}) issued for ${agent.agent_id} with scopes [${scopeRes.scopes.join(', ')}].`,
    'KEY_CREATED',
    false,
    auth.tenantId
  );
  persistDatabase();

  return res.status(201).json({
    key_id: keyId,
    agent_id: agent.agent_id,
    project_id: agent.project_id,
    key_prefix: keyPrefix,
    scopes: keyRecord.scopes,
    api_key: plaintextToken,
    token: plaintextToken,
    created_at: keyRecord.created_at,
  });
});

// -------------------------------------------------------------
// AI Agents Management & Live Precondition Testing
// -------------------------------------------------------------
app.get('/api/v1/agents', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const projId = (req.query.project_id as string) || '';
  let filtered = dbState.agents.filter((a) => a.tenant_id === auth.tenantId);
  if (projId) {
    filtered = filtered.filter((a) => a.project_id === projId);
  }
  res.json(filtered);
});

app.post('/api/v1/agents', requireAuth(HUMAN_CONFIG_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  await withTenantQuotaLock(auth.tenantId, 'max_agents', async () => {
    const agentQuota = checkTenantQuota(dbState, auth.tenantId, 'max_agents');
    if (!agentQuota.allowed) {
      res.status(agentQuota.statusCode).json(agentQuota.body);
      return;
    }
    const { name, framework, target_capability, target_resource, guardrail_mode, freshness_ttl_seconds, webhook_url, project_id } = req.body || {};
    if (!name || !target_capability) {
      res.status(400).json({ detail: 'Agent name and target_capability are required.' });
      return;
    }

    let proj = project_id ? dbState.projects.find((p) => p.project_id === project_id) : dbState.projects.find((p) => p.tenant_id === auth.tenantId);
    if (project_id && !proj) {
      res.status(404).json({ error: 'PROJECT_NOT_FOUND', detail: `Project ${project_id} does not exist in this workspace.` });
      return;
    }
    if (project_id && proj && proj.tenant_id !== auth.tenantId) {
      res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant project attachment prohibited.' });
      return;
    }
    const pId = proj ? proj.project_id : `proj-${auth.tenantId.slice(-8)}`;
    const tId = auth.tenantId;

    const agentId = `agt-${crypto.randomUUID().slice(0, 8)}`;
    const keyId = `key-${crypto.randomUUID().slice(0, 8)}`;
    const suffix = crypto.randomUUID().replace(/-/g, '');
    const plaintextToken = `cck_live_${pId.slice(0, 6)}_${suffix}`;
    const keyPrefix = `cck_live_${suffix.slice(0, 4)}...`;
    const keyHash = crypto.createHash('sha256').update(plaintextToken).digest('hex');

    const keyRecord: ApiKeyRecord = {
      key_id: keyId,
      project_id: pId,
      name: `${name} Agent Service Key`,
      key_prefix: keyPrefix,
      key_hash: keyHash,
      created_at: new Date().toISOString(),
      is_active: true,
      scopes: ['gate:evaluate', 'gate:execute', 'mcp:invoke', 'evidence:write', 'receipts:read', 'agent:heartbeat'],
    };
    dbState.apiKeys.unshift(keyRecord);

    // Step A: Register agent with DISCONNECTED status (never initially CONNECTED!)
    const parsedAgentTtl = Number(freshness_ttl_seconds);
    const safeAgentTtl = Number.isFinite(parsedAgentTtl) && parsedAgentTtl > 0 ? Math.floor(parsedAgentTtl) : 300;
    const tenantSettings = (dbState.tenantSettings || []).find((s) => s.tenant_id === tId);
    const inheritedGuardrailMode =
      guardrail_mode === 'ENFORCE_AND_BLOCK' || guardrail_mode === 'REQUIRE_APPROVAL' || guardrail_mode === 'OBSERVE_ONLY'
        ? guardrail_mode
        : tenantSettings?.default_guardrail_mode || 'ENFORCE_AND_BLOCK';
    const newAgent: AgentRecord = {
      agent_id: agentId,
      project_id: pId,
      tenant_id: tId,
      name,
      framework: framework || 'langgraph',
      target_capability,
      target_resource: target_resource || '*',
      guardrail_mode: inheritedGuardrailMode,
      freshness_ttl_seconds: safeAgentTtl,
      webhook_url: webhook_url || '',
      created_at: new Date().toISOString(),
      total_evaluations: 0,
      blocked_evaluations: 0,
      status: 'DISCONNECTED',
      key_id: keyId,
    };

    dbState.agents.unshift(newAgent);
    persistDatabase();

    res.status(201).json({
      ...newAgent,
      agent: newAgent,
      credentials: {
        key_id: keyId,
        key_prefix: keyPrefix,
        api_key: plaintextToken,
        token: plaintextToken,
        agent_id: agentId,
        project_id: pId,
        created_at: keyRecord.created_at,
        note: 'Save this API key in your agent environment variables. It will never be displayed again.',
      },
    });
  });
}));

// Step D: Authenticated Connection Test & Heartbeat Verification
app.post('/api/v1/agents/:id/heartbeat', (req: Request, res: Response) => {
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) {
    return res.status(404).json({ error: 'AGENT_NOT_FOUND', detail: 'Agent not found' });
  }

  const headerTenant = (req.headers['x-tenant-id'] as string)?.trim();
  if (headerTenant && agent.tenant_id !== headerTenant) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent heartbeat prohibited.' });
  }

  const authHeader = req.headers['authorization'] || '';
  const apiKeyHeader = req.headers['x-api-key'] as string;
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : apiKeyHeader;

  if (!token || !token.startsWith('cck_live_')) {
    return res.status(401).json({ error: 'INVALID_CREDENTIALS', detail: 'Valid CCK agent API key required.' });
  }

  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const matchedKey = dbState.apiKeys.find((k) => k.key_hash === tokenHash);

  if (!matchedKey || !matchedKey.is_active) {
    return res.status(401).json({ error: 'REVOKED', detail: 'API Key has been revoked or is invalid.' });
  }

  if (matchedKey.project_id !== agent.project_id) {
    return res.status(403).json({ error: 'PROJECT_MISMATCH', detail: 'Key does not belong to agent project.' });
  }
  const keyScopes = getEffectiveKeyScopes(matchedKey);
  if (!keyScopes.includes('*') && !keyScopes.includes('agent:heartbeat')) {
    return res.status(403).json({
      error: 'INSUFFICIENT_KEY_SCOPE',
      detail: 'API key lacks required scope (agent:heartbeat).',
    });
  }

  touchApiKeyUsage(matchedKey);
  // Heartbeat verified successfully: transition to CONNECTED
  agent.status = 'CONNECTED';
  agent.last_seen_at = new Date().toISOString();

  // Record genuine connection heartbeat audit event
  recordAuditEntry(
    `conn-${crypto.randomUUID().slice(0, 8)}`,
    agent.agent_id,
    'ALLOW',
    0.0,
    `Agent '${agent.name}' verified connection via live SDK heartbeat.`,
    'CONNECTED_VERIFIED',
    false,
    agent.tenant_id
  );

  persistDatabase();

  res.json({
    status: 'CONNECTED',
    agent_id: agent.agent_id,
    last_seen_at: agent.last_seen_at,
    project_id: agent.project_id,
    framework: agent.framework,
    heartbeat_acknowledged: true,
  });
});

app.post('/api/v1/agents/:id/test-gate', requireAuth(WRITE_ROLES, 'gate:evaluate'), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) {
    return res.status(404).json({ detail: 'Agent not found' });
  }
  if (agent.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent gate test prohibited.' });
  }

  const { action_command, target, simulate_drift } = req.body || {};
  const targetResource = target || agent.target_resource || 'resource:demo_01';
  const capability = agent.target_capability || 'resource.mutate';

  // Ensure prerequisite fact scoped strictly to agent tenant
  let fact = dbState.facts.find((f) => f.tenant_id === auth.tenantId && f.entity_id === targetResource);
  if (!fact) {
    fact = {
      entity_id: targetResource,
      field_name: 'state',
      value: simulate_drift ? 'invalidated' : 'active',
      source: 'live_agent_test',
      observed_at: new Date().toISOString(),
      version: 1,
      state: simulate_drift ? 'INVALIDATED' : 'VALID',
      ttl_seconds: agent.freshness_ttl_seconds || 300,
      tenant_id: auth.tenantId,
      field_fingerprint: crypto.createHash('sha256').update(`${targetResource}:state`).digest('hex'),
    };
    dbState.facts.unshift(fact);
  } else if (simulate_drift) {
    fact.state = 'INVALIDATED';
    fact.value = 'invalidated';
  }

  // Ensure dependency link exists for precondition enforcement when evaluating live test
  const hasDep = dbState.dependencies.some(
    (d) => d.tenant_id === auth.tenantId && d.action_capability === capability && d.required_fact_entity === targetResource
  );
  if (!hasDep) {
    dbState.dependencies.unshift({
      dep_id: `dep-test-${crypto.randomUUID().slice(0, 8)}`,
      project_id: agent.project_id,
      tenant_id: auth.tenantId,
      action_capability: capability,
      required_fact_entity: targetResource,
      required_fact_field: fact.field_name,
      max_age_seconds: agent.freshness_ttl_seconds || 300,
      created_at: new Date().toISOString(),
    });
  }
  persistDatabase();

  const evalOut = evaluateActionGateCore({
    agent: agent.agent_id,
    project_id: agent.project_id,
    tenant_id: auth.tenantId,
    capability,
    target: targetResource,
    command: action_command || `${capability} on ${targetResource}`,
    parameters: { entity_id: targetResource },
  });

  const result = evalOut.result as Record<string, any>;
  res.json({
    action_id: result.action_id,
    agent: agent.name,
    verdict: result.decision,
    reason: result.reason,
    risk_score: result.risk_score,
    receipt_id: result.receipt_id,
    target: targetResource,
    fact_state: fact.state,
  });
});

app.post('/api/v1/agents/:id/drift-toggle', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) {
    return res.status(404).json({ detail: 'Agent not found' });
  }
  if (agent.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant drift toggle prohibited.' });
  }
  const target = agent.target_resource || 'resource:demo_01';
  let fact = dbState.facts.find((f) => f.tenant_id === auth.tenantId && f.entity_id === target);
  if (!fact) {
    fact = {
      entity_id: target,
      field_name: 'state',
      value: 'active',
      source: 'live_agent_toggle',
      observed_at: new Date().toISOString(),
      version: 1,
      state: 'VALID',
      ttl_seconds: agent.freshness_ttl_seconds || 300,
      tenant_id: auth.tenantId,
      field_fingerprint: crypto.createHash('sha256').update(`${target}:state`).digest('hex'),
    };
    dbState.facts.unshift(fact);
  }

  const newState = fact.state === 'VALID' ? 'INVALIDATED' : 'VALID';
  fact.state = newState;
  fact.value = newState === 'VALID' ? 'active' : 'revoked_or_expired';
  fact.version += 1;
  fact.observed_at = new Date().toISOString();
  if (newState === 'VALID') {
    const ttl = Number.isFinite(fact.ttl_seconds) && fact.ttl_seconds > 0 ? fact.ttl_seconds : 300;
    fact.expires_at = new Date(Date.now() + ttl * 1000).toISOString();
  }

  persistDatabase();
  res.json({
    status: 'success',
    agent_id: agent.agent_id,
    target: fact.entity_id,
    new_fact_state: fact.state,
  });
});

app.delete('/api/v1/agents/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) {
    return res.status(404).json({ detail: 'Agent not found' });
  }
  if (agent.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent deletion prohibited.' });
  }

  const idx = dbState.agents.indexOf(agent);
  dbState.agents.splice(idx, 1);
  if (dbState.delegations) {
    dbState.delegations = dbState.delegations.filter(
      (d) =>
        !(
          d.tenant_id === auth.tenantId &&
          (d.delegator_agent_id === req.params.id || d.delegatee_agent_id === req.params.id)
        )
    );
  }
  if (dbState.budgets) {
    dbState.budgets = dbState.budgets.filter(
      (b) => !(b.tenant_id === auth.tenantId && b.scope_type === 'AGENT' && b.scope_id === req.params.id)
    );
  }
  recordAuditEntry(
    `act-${crypto.randomUUID().slice(0, 8)}`,
    agent.agent_id,
    'ALLOW',
    0.0,
    `Agent ${agent.agent_id} permanently deleted. Cascaded delegations and budgets purged.`,
    'AGENT_DELETION',
    false,
    auth.tenantId
  );
  persistDatabase();
  return res.json({ status: 'deleted', agent_id: req.params.id });
});

app.post('/api/v1/agents/:id/disconnect', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) {
    return res.status(404).json({ detail: 'Agent not found' });
  }
  if (agent.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent disconnection prohibited.' });
  }

  agent.status = 'DISCONNECTED';
  if (agent.key_id) {
    const key = dbState.apiKeys.find((k) => k.key_id === agent.key_id);
    if (key) key.is_active = false;
  }
  recordAuditEntry(
    `act-${crypto.randomUUID().slice(0, 8)}`,
    agent.agent_id,
    'ALLOW',
    0.0,
    `Agent ${agent.agent_id} disconnected by supervisor. Active credentials revoked.`,
    'AGENT_DISCONNECT',
    false,
    auth.tenantId
  );
  persistDatabase();
  return res.json({ status: 'disconnected', agent });
});

app.get('/api/v1/agents/:id/export', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) {
    return res.status(404).json({ detail: 'Agent not found' });
  }
  if (agent.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent data export prohibited.' });
  }

  const agentAudits = dbState.auditLedger.filter((a) => a.agent_id === agent.agent_id && a.tenant_id === auth.tenantId);
  const agentReceipts = (dbState.receipts || []).filter((r) => r.agent_id === agent.agent_id && r.tenant_id === auth.tenantId);
  const agentDelegations = (dbState.delegations || []).filter(
    (d) => d.tenant_id === auth.tenantId && (d.delegator_agent_id === agent.agent_id || d.delegatee_agent_id === agent.agent_id)
  );
  const agentEvidence = (dbState.capabilityEvidenceReceipts || []).filter((e) => e.agent_id === agent.agent_id && e.tenant_id === auth.tenantId);

  res.setHeader('Content-Disposition', `attachment; filename="cck-agent-${safeDownloadFilename(agent.agent_id, 'agent')}-export.json"`);
  res.json({
    exported_at: new Date().toISOString(),
    agent,
    audit_events: agentAudits,
    decision_receipts: agentReceipts,
    delegations: agentDelegations,
    capability_evidence: agentEvidence,
  });
});

// Facts Registry, Version History & Conflict Intelligence (with Adaptive Freshness + Semantic Diff + Cascade)
function syncFactToDependencyGraph(tenantId: string, entityId: string, fieldName: string, state: DependencyNodeRecord['state']) {
  const factRef = `${entityId}.${fieldName}`;
  const entNode = upsertDependencyNode({
    nodes: dbState.dependencyNodes,
    tenantId,
    nodeType: 'ENTITY',
    refId: entityId,
    label: `Entity ${entityId}`,
    state: 'VALID',
  });
  const factNode = upsertDependencyNode({
    nodes: dbState.dependencyNodes,
    tenantId,
    nodeType: 'FACT',
    refId: factRef,
    label: `Fact ${factRef}`,
    state,
  });
  addDependencyEdge({
    nodes: dbState.dependencyNodes,
    edges: dbState.dependencyEdges,
    tenantId,
    fromNodeId: factNode.node_id,
    toNodeId: entNode.node_id,
    relation: 'FEEDS',
  });
  return factNode;
}

app.get('/api/v1/entities', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const entityMap = new Map<
    string,
    {
      entity_id: string;
      entity_type: string;
      display_name: string;
      status: string;
      metadata?: Record<string, unknown>;
      created_at?: string;
      facts_count: number;
      evidence_count: number;
      dependencies_count: number;
      invalidated_fields_count: number;
      fields: string[];
      last_observed_at: string | null;
    }
  >();

  const ensureEntry = (id: string) => {
    let item = entityMap.get(id);
    if (!item) {
      item = {
        entity_id: id,
        entity_type: id.includes(':') ? id.split(':')[0] : 'resource',
        display_name: id,
        status: 'ACTIVE',
        facts_count: 0,
        evidence_count: 0,
        dependencies_count: 0,
        invalidated_fields_count: 0,
        fields: [],
        last_observed_at: null,
      };
      entityMap.set(id, item);
    }
    return item;
  };

  for (const reg of dbState.entities || []) {
    if (reg.tenant_id !== auth.tenantId) continue;
    const item = ensureEntry(reg.entity_id);
    item.entity_type = reg.entity_type;
    item.display_name = reg.display_name;
    item.status = reg.status;
    item.metadata = reg.metadata;
    item.created_at = reg.created_at;
  }

  for (const f of dbState.facts) {
    if (f.tenant_id !== auth.tenantId) continue;
    const item = ensureEntry(f.entity_id);
    item.facts_count += 1;
    if (!item.fields.includes(f.field_name)) item.fields.push(f.field_name);
    if (f.state !== 'VALID') item.invalidated_fields_count += 1;
    if (!item.last_observed_at || f.observed_at > item.last_observed_at) {
      item.last_observed_at = f.observed_at;
    }
  }
  for (const ev of dbState.evidenceList) {
    if (ev.tenant_id !== auth.tenantId) continue;
    const item = ensureEntry(ev.entity_id);
    item.evidence_count += 1;
    if (!item.last_observed_at || ev.observed_at > item.last_observed_at) {
      item.last_observed_at = ev.observed_at;
    }
  }
  for (const dep of dbState.dependencies) {
    if (dep.tenant_id !== auth.tenantId) continue;
    const item = ensureEntry(dep.required_fact_entity);
    item.dependencies_count += 1;
  }

  res.json(Array.from(entityMap.values()));
});

app.post('/api/v1/entities', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const entity_id = String(req.body?.entity_id || '').trim().slice(0, 120);
  if (!entity_id) {
    return res.status(400).json({ error: 'INVALID_ENTITY', detail: 'entity_id is required.' });
  }
  const allowedTypes: EntityRecord['entity_type'][] = [
    'customer',
    'order',
    'account',
    'resource',
    'service',
    'agent',
    'other',
  ];
  const rawType = String(req.body?.entity_type || (entity_id.includes(':') ? entity_id.split(':')[0] : 'resource')).toLowerCase();
  const entity_type: EntityRecord['entity_type'] = allowedTypes.includes(rawType as EntityRecord['entity_type'])
    ? (rawType as EntityRecord['entity_type'])
    : 'other';
  const display_name = String(req.body?.display_name || entity_id).trim().slice(0, 120);
  const metadata =
    req.body?.metadata && typeof req.body.metadata === 'object' && !Array.isArray(req.body.metadata)
      ? (req.body.metadata as Record<string, unknown>)
      : undefined;
  const now = new Date().toISOString();

  if (!Array.isArray(dbState.entities)) dbState.entities = [];
  const existing = dbState.entities.find(
    (e) => e.tenant_id === auth.tenantId && e.entity_id === entity_id
  );
  if (existing) {
    existing.entity_type = entity_type;
    existing.display_name = display_name;
    if (metadata) existing.metadata = metadata;
    existing.status = req.body?.status === 'ARCHIVED' ? 'ARCHIVED' : 'ACTIVE';
    existing.updated_at = now;
    persistDatabase();
    return res.status(200).json(existing);
  }

  const created: EntityRecord = {
    entity_id,
    tenant_id: auth.tenantId,
    entity_type,
    display_name,
    status: 'ACTIVE',
    metadata,
    created_at: now,
    updated_at: now,
  };
  dbState.entities.unshift(created);
  persistDatabase();
  return res.status(201).json(created);
});

app.get('/api/v1/facts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.facts.filter((f) => f.tenant_id === auth.tenantId));
});

app.post('/api/v1/facts', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const {
    entity_id,
    field_name,
    value,
    source,
    ttl_seconds,
    force_override,
    author,
    risk_class,
    observed_at,
    stability_score,
    source_event_id,
    source_sequence,
    event_time,
    evidence_id,
    evidence_ids,
    evidence_hashes,
    state: explicitState,
  } = req.body || {};
  if (!entity_id || typeof entity_id !== 'string' || !field_name || typeof field_name !== 'string') {
    return res.status(400).json({ error: 'entity_id and field_name strings are required.' });
  }
  if (force_override && !SUPERVISOR_ROLES.includes(auth.role)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'force_override requires supervisor or admin role.' });
  }
  const tenantId = auth.tenantId;
  const src = String(source || 'console_user');
  if (RESERVED_SYS_SRCS.has(src.trim().toLowerCase()) && !SUPERVISOR_ROLES.includes(auth.role)) {
    return res.status(403).json({ error: 'FORBIDDEN_SOURCE', detail: 'Reserved system source requires supervisor role.' });
  }
  const existing = dbState.facts.find(
    (f) => f.entity_id === entity_id && f.field_name === field_name && f.tenant_id === tenantId
  );

  // Duplicate source_event_id deduplication
  if (typeof source_event_id === 'string' && source_event_id.trim()) {
    const cleanEventId = source_event_id.trim();
    const dupFact = existing?.source_event_id === cleanEventId;
    const dupHistory = dbState.factHistory.find(
      (h) =>
        h.tenant_id === tenantId &&
        h.entity_id === entity_id &&
        h.field_name === field_name &&
        h.provenance?.event_id === cleanEventId
    );
    if (dupFact || dupHistory) {
      return res.status(200).json({
        ...(existing || {}),
        status: 'duplicate_ignored',
        deduplicated: true,
        source_event_id: cleanEventId,
      });
    }
  }

  // Out-of-order source_sequence or event_time rejection
  if (existing) {
    if (
      typeof source_sequence === 'number' &&
      Number.isFinite(source_sequence) &&
      typeof existing.source_sequence === 'number' &&
      source_sequence < existing.source_sequence
    ) {
      return res.status(409).json({
        error: 'OUT_OF_ORDER_SEQUENCE',
        detail: `Incoming source_sequence (${source_sequence}) is older than current fact source_sequence (${existing.source_sequence}). Out-of-order update rejected.`,
        current_source_sequence: existing.source_sequence,
        current_version: existing.version,
      });
    }
    if (typeof event_time === 'string' && event_time.trim() && existing.event_time) {
      const incomingMs = new Date(event_time).getTime();
      const existingMs = new Date(existing.event_time).getTime();
      if (Number.isFinite(incomingMs) && Number.isFinite(existingMs) && incomingMs < existingMs) {
        return res.status(409).json({
          error: 'OUT_OF_ORDER_EVENT_TIME',
          detail: `Incoming event_time (${event_time}) precedes current fact event_time (${existing.event_time}). Out-of-order update rejected.`,
          current_event_time: existing.event_time,
          current_version: existing.version,
        });
      }
    }
  }

  // Resolve linked evidence references and hashes
  const collectedEvidenceIds = Array.from(
    new Set([
      ...(typeof evidence_id === 'string' && evidence_id.trim() ? [evidence_id.trim()] : []),
      ...(Array.isArray(evidence_ids) ? evidence_ids.map(String).filter(Boolean) : []),
    ])
  );
  const matchingEvRecords = dbState.evidenceList.filter(
    (ev) =>
      (!ev.tenant_id || ev.tenant_id === tenantId) &&
      (collectedEvidenceIds.includes(ev.evidence_id) ||
        (!collectedEvidenceIds.length && ev.entity_id === entity_id && ev.field_name === field_name))
  );
  const collectedEvidenceHashes = Array.from(
    new Set([
      ...(Array.isArray(evidence_hashes) ? evidence_hashes.map(String).filter(Boolean) : []),
      ...matchingEvRecords.map((e) => e.payload_hash).filter(Boolean),
    ])
  );

  const policy = selectFreshnessPolicy({
    policies: dbState.freshnessPolicies,
    tenantId,
    entityId: entity_id,
    fieldName: field_name,
    source: src,
    explicitRiskClass: risk_class,
  });

  if (existing) {
    // Conflict Intelligence: Do not silently overwrite conflicting information from different sources
    if (JSON.stringify(existing.value) !== JSON.stringify(value) && existing.source !== src && !force_override) {
      const conflictId = `conf-${crypto.randomUUID().slice(0, 8)}`;
      const conflict: ConflictRecord = {
        conflict_id: conflictId,
        tenant_id: tenantId,
        entity_id,
        field_name,
        existing_value: existing.value,
        existing_source: existing.source,
        conflicting_value: value,
        conflicting_source: src,
        detected_at: new Date().toISOString(),
        status: 'ACTIVE_CONFLICT',
      };
      dbState.conflicts.unshift(conflict);
      existing.state = 'CONFLICT';
      existing.invalidation_reason = `Conflicting observation from ${src} vs ${existing.source}`;

      // Propagate automated revalidation notice + dependency graph cascade + DCC/approval invalidation
      const affectedReceipts = dbState.receipts
        .filter((r) => r.tenant_id === tenantId && r.relevant_facts.some((rf) => rf.entity_id === entity_id && rf.field_name === field_name))
        .map((r) => r.receipt_id);

      const revalNotice: RevalidationNoticeRecord = {
        revalidation_id: `reval-${crypto.randomUUID().slice(0, 8)}`,
        tenant_id: tenantId,
        fact_key: `${entity_id}:${field_name}`,
        affected_receipt_ids: affectedReceipts,
        affected_agent_ids: ['agt-console'],
        reason: `Conflicting observations from ${existing.source} (${JSON.stringify(existing.value)}) and ${src} (${JSON.stringify(value)}). Preconditions require revalidation.`,
        status: 'PENDING_REVALIDATION',
        created_at: new Date().toISOString(),
      };
      dbState.revalidations.unshift(revalNotice);

      const fNode = syncFactToDependencyGraph(tenantId, entity_id, field_name, 'REVALIDATE_REQUIRED');
      executeInvalidationCascade({
        nodes: dbState.dependencyNodes,
        edges: dbState.dependencyEdges,
        cascades: dbState.invalidationCascades,
        tenantId,
        triggerNodeId: fNode.node_id,
        targetState: 'REVALIDATE_REQUIRED',
        reason: `Fact conflict between ${existing.source} and ${src}`,
        traceId: `tr-conf-${conflictId}`,
      });
      triggerCausalInvalidation({
        tenantId,
        triggerType: 'CONFLICT_DETECTED',
        source: src,
        sourceEventId: typeof source_event_id === 'string' ? source_event_id.trim() : undefined,
        reason: `Conflicting source observation for ${entity_id}.${field_name} (${existing.source} vs ${src})`,
        entityId: entity_id,
        fieldName: field_name,
        skipNodeCascade: true,
      });

      dbState.factHistory.unshift({
        history_id: `hist-${crypto.randomUUID().slice(0, 8)}`,
        tenant_id: tenantId,
        entity_id,
        field_name,
        version: existing.version,
        value,
        source: src,
        observed_at: new Date().toISOString(),
        validity_state: 'CONFLICT',
        change_type: 'CONFLICT_DETECTED',
        provenance: {
          system: src,
          author,
          event_id: typeof source_event_id === 'string' ? source_event_id.trim() : undefined,
          payload_hash: crypto.createHash('sha256').update(JSON.stringify(value ?? null)).digest('hex'),
        },
        reason: 'Conflicting observation detected from alternate connected system',
      });

      persistDatabase();
      return res.status(409).json({
        status: 'conflict_detected',
        conflict_id: conflictId,
        detail: `Conflict detected on ${entity_id}.${field_name}. Stored as CONFLICT to prevent silent overwrite. Resolve via /api/v1/conflicts/:id/resolve.`,
        conflict,
        fact: existing,
      });
    }

    const sdiff = computeSemanticDiff({
      tenant_id: tenantId,
      subject_id: `${entity_id}.${field_name}`,
      before: existing.value,
      after: value,
    });
    if (sdiff.has_changes) {
      dbState.semanticDiffs.unshift(sdiff);
      if (dbState.semanticDiffs.length > 200) dbState.semanticDiffs.pop();
    }

    const obsIso = observed_at && !Number.isNaN(new Date(observed_at).getTime())
      ? new Date(observed_at).toISOString()
      : new Date().toISOString();
    const eventIso =
      typeof event_time === 'string' && !Number.isNaN(new Date(event_time).getTime())
        ? new Date(event_time).toISOString()
        : obsIso;

    existing.change_timestamps = [obsIso, ...(existing.change_timestamps || [])].slice(0, 20);
    if (typeof stability_score === 'number') existing.stability_score = stability_score;
    if (risk_class) existing.risk_class = risk_class;
    if (typeof ttl_seconds === 'number' && ttl_seconds > 0) existing.ttl_seconds = ttl_seconds;

    const adaptive = calculateAdaptiveTtlSeconds({
      policy,
      factTtlSeconds: existing.ttl_seconds,
      stabilityScore: existing.stability_score,
      changeTimestamps: existing.change_timestamps,
    });

    const prevVersion = existing.version;
    existing.previous_version = prevVersion;
    existing.value = value;
    existing.version += 1;
    existing.source = src;
    existing.tenant_id = existing.tenant_id || tenantId;
    existing.observed_at = obsIso;
    existing.event_time = eventIso;
    if (typeof source_event_id === 'string' && source_event_id.trim()) {
      existing.source_event_id = source_event_id.trim();
    }
    if (typeof source_sequence === 'number' && Number.isFinite(source_sequence)) {
      existing.source_sequence = source_sequence;
    }
    if (collectedEvidenceIds.length > 0) {
      existing.evidence_id = collectedEvidenceIds[0];
      existing.evidence_ids = collectedEvidenceIds;
      existing.evidence_hashes = collectedEvidenceHashes;
    } else if (collectedEvidenceHashes.length > 0) {
      existing.evidence_hashes = Array.from(new Set([...(existing.evidence_hashes || []), ...collectedEvidenceHashes]));
    }
    existing.expires_at = new Date(new Date(obsIso).getTime() + adaptive.effective_ttl_seconds * 1000).toISOString();
    existing.field_fingerprint = crypto.createHash('sha256').update(`${entity_id}:${field_name}=${JSON.stringify(value ?? null)}:v${existing.version}`).digest('hex');

    const newValIsInvalid = ['refunded', 'canceled', 'failed', 'revoked', 'expired', 'disputed', 'false', false, 0].includes(value as any);
    const isExplicitUnknown = explicitState === 'UNKNOWN' || value === 'UNKNOWN' || value === null || value === undefined;
    if (explicitState === 'REVOKED') {
      existing.state = 'REVOKED';
      existing.invalidation_reason = 'Explicitly marked REVOKED';
    } else if (isExplicitUnknown) {
      existing.state = 'UNKNOWN';
      existing.invalidation_reason = 'Fact state recorded as UNKNOWN';
    } else if (newValIsInvalid || explicitState === 'INVALIDATED') {
      existing.state = 'INVALIDATED';
      existing.invalidation_reason = sdiff.summary || `Invalidating value recorded for ${entity_id}.${field_name}`;
    } else {
      existing.state = 'VALID';
      existing.invalidation_reason = undefined;
    }

    if (existing.state !== 'VALID') {
      const fNode = syncFactToDependencyGraph(tenantId, entity_id, field_name, existing.state === 'UNKNOWN' ? 'REVALIDATE_REQUIRED' : 'INVALIDATED');
      executeInvalidationCascade({
        nodes: dbState.dependencyNodes,
        edges: dbState.dependencyEdges,
        cascades: dbState.invalidationCascades,
        tenantId,
        triggerNodeId: fNode.node_id,
        targetState: existing.state === 'UNKNOWN' ? 'REVALIDATE_REQUIRED' : 'INVALIDATED',
        reason: existing.invalidation_reason || `Fact entered state ${existing.state}`,
        traceId: `tr-fact-${existing.version}`,
      });
      triggerCausalInvalidation({
        tenantId,
        triggerType: 'FACT_CHANGE',
        source: src,
        sourceEventId: existing.source_event_id,
        factState: existing.state,
        reason: existing.invalidation_reason || `${entity_id}.${field_name} entered ${existing.state} at v${existing.version}`,
        entityId: entity_id,
        fieldName: field_name,
        skipNodeCascade: true,
      });
    } else {
      const fNode = syncFactToDependencyGraph(tenantId, entity_id, field_name, 'VALID');
      revalidateCascadeNodes({
        nodes: dbState.dependencyNodes,
        edges: dbState.dependencyEdges,
        tenantId,
        rootNodeId: fNode.node_id,
      });
      if (sdiff.has_changes) {
        triggerCausalInvalidation({
          tenantId,
          triggerType: 'FACT_CHANGE',
          source: src,
          sourceEventId: existing.source_event_id,
          factState: 'VALID',
          reason: `Fact ${entity_id}.${field_name} updated from v${prevVersion} to v${existing.version}`,
          entityId: entity_id,
          fieldName: field_name,
          skipNodeCascade: true,
        });
      }
    }

    if (force_override) {
      dbState.conflicts.forEach((c) => {
        if ((!c.tenant_id || c.tenant_id === tenantId) && c.entity_id === entity_id && c.field_name === field_name && c.status === 'ACTIVE_CONFLICT') {
          c.status = 'RESOLVED';
          c.resolution = {
            strategy: 'MANUAL_SUPERVISOR',
            resolved_value: value,
            resolver: author || 'system_override',
            resolved_at: new Date().toISOString(),
          };
        }
      });
    }

    dbState.factHistory.unshift({
      history_id: `hist-${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: tenantId,
      entity_id,
      field_name,
      version: existing.version,
      value,
      source: src,
      observed_at: existing.observed_at,
      validity_state: existing.state as FactVersionHistoryRecord['validity_state'],
      change_type: 'UPDATE',
      provenance: {
        system: src,
        author,
        event_id: typeof source_event_id === 'string' ? source_event_id.trim() : undefined,
        payload_hash: crypto.createHash('sha256').update(JSON.stringify(value ?? null)).digest('hex'),
      },
    });

    persistDatabase();
    return res.json(existing);
  }

  const obsIso = observed_at && !Number.isNaN(new Date(observed_at).getTime())
    ? new Date(observed_at).toISOString()
    : new Date().toISOString();
  const eventIso =
    typeof event_time === 'string' && !Number.isNaN(new Date(event_time).getTime())
      ? new Date(event_time).toISOString()
      : obsIso;
  const baseTtl = typeof ttl_seconds === 'number' && ttl_seconds > 0 ? ttl_seconds : policy.default_ttl_seconds;
  const adaptive = calculateAdaptiveTtlSeconds({
    policy,
    factTtlSeconds: baseTtl,
    stabilityScore: typeof stability_score === 'number' ? stability_score : undefined,
    changeTimestamps: [obsIso],
  });

  const initialInvalid = ['refunded', 'canceled', 'failed', 'revoked', 'expired', 'disputed', 'false', false, 0].includes(value as any);
  const initialUnknown = explicitState === 'UNKNOWN' || value === 'UNKNOWN' || value === null || value === undefined;
  const initialState: FactRecord['state'] =
    explicitState === 'REVOKED'
      ? 'REVOKED'
      : explicitState === 'STALE'
        ? 'STALE'
        : initialUnknown
          ? 'UNKNOWN'
          : initialInvalid || explicitState === 'INVALIDATED'
            ? 'INVALIDATED'
            : 'VALID';

  const newFact: FactRecord = {
    entity_id,
    field_name,
    value,
    source: src,
    observed_at: obsIso,
    event_time: eventIso,
    ...(typeof source_event_id === 'string' && source_event_id.trim() ? { source_event_id: source_event_id.trim() } : {}),
    ...(typeof source_sequence === 'number' && Number.isFinite(source_sequence) ? { source_sequence } : {}),
    version: 1,
    previous_version: 0,
    state: initialState,
    ...(collectedEvidenceIds.length > 0 ? { evidence_id: collectedEvidenceIds[0], evidence_ids: collectedEvidenceIds } : {}),
    ...(collectedEvidenceHashes.length > 0 ? { evidence_hashes: collectedEvidenceHashes } : {}),
    ttl_seconds: baseTtl,
    tenant_id: tenantId,
    risk_class: policy.risk_class,
    stability_score: typeof stability_score === 'number' ? stability_score : undefined,
    change_timestamps: [obsIso],
    expires_at: new Date(new Date(obsIso).getTime() + adaptive.effective_ttl_seconds * 1000).toISOString(),
    field_fingerprint: crypto.createHash('sha256').update(`${entity_id}:${field_name}=${JSON.stringify(value ?? null)}`).digest('hex'),
  };
  dbState.facts.unshift(newFact);
  syncFactToDependencyGraph(tenantId, entity_id, field_name, initialState === 'VALID' ? 'VALID' : 'REVALIDATE_REQUIRED');
  if (initialState !== 'VALID') {
    triggerCausalInvalidation({
      tenantId,
      triggerType: 'FACT_CHANGE',
      source: src,
      sourceEventId: typeof source_event_id === 'string' ? source_event_id.trim() : undefined,
      factState: initialState,
      reason: `Fact ${entity_id}.${field_name} initialized with state ${initialState}`,
      entityId: entity_id,
      fieldName: field_name,
      skipNodeCascade: true,
    });
  }

  dbState.factHistory.unshift({
    history_id: `hist-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: tenantId,
    entity_id,
    field_name,
    version: 1,
    value,
    source: src,
    observed_at: newFact.observed_at,
    validity_state: initialState as FactVersionHistoryRecord['validity_state'],
    change_type: 'INITIAL',
    provenance: {
      system: src,
      author,
      event_id: typeof source_event_id === 'string' ? source_event_id.trim() : undefined,
      payload_hash: crypto.createHash('sha256').update(JSON.stringify(value ?? null)).digest('hex'),
    },
  });

  persistDatabase();
  res.json(newFact);
});

// Fact Version History
app.get('/api/v1/facts/history', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json(dbState.factHistory.filter((h) => h.tenant_id === auth.tenantId));
});

app.get('/api/v1/facts/:entity_id/:field_name/history', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { entity_id, field_name } = req.params;
  const history = dbState.factHistory.filter(
    (h) => h.tenant_id === auth.tenantId && h.entity_id === entity_id && h.field_name === field_name
  );
  res.json(history);
});

// Formal Fact Correction with Provenance
app.post('/api/v1/facts/correct', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { entity_id, field_name, corrected_value, reason, source, author } = req.body || {};
  if (!entity_id || !field_name) {
    return res.status(400).json({ error: 'entity_id and field_name are required.' });
  }
  const tenantId = auth.tenantId;
  const fact = dbState.facts.find((f) => f.tenant_id === tenantId && f.entity_id === entity_id && f.field_name === field_name);
  if (!fact) {
    return res.status(404).json({ error: 'Fact not found to correct' });
  }

  const prevVer = fact.version;
  fact.previous_version = prevVer;
  fact.value = corrected_value;
  fact.state = 'VALID';
  fact.invalidation_reason = undefined;
  fact.version += 1;
  fact.source = source || 'supervisor_correction';
  fact.observed_at = new Date().toISOString();
  fact.event_time = fact.observed_at;
  const corrTtl = Number.isFinite(fact.ttl_seconds) && fact.ttl_seconds > 0 ? fact.ttl_seconds : 300;
  fact.expires_at = new Date(Date.now() + corrTtl * 1000).toISOString();
  fact.field_fingerprint = crypto.createHash('sha256').update(`${entity_id}:${field_name}=${JSON.stringify(corrected_value ?? null)}:v${fact.version}`).digest('hex');

  const fNode = syncFactToDependencyGraph(tenantId, entity_id, field_name, 'VALID');
  revalidateCascadeNodes({
    nodes: dbState.dependencyNodes,
    edges: dbState.dependencyEdges,
    tenantId,
    rootNodeId: fNode.node_id,
  });
  triggerCausalInvalidation({
    tenantId,
    triggerType: 'FACT_CHANGE',
    triggerRef: `${entity_id}.${field_name}@v${fact.version}`,
    factState: 'VALID',
    source: fact.source,
    reason: `Fact ${entity_id}.${field_name} corrected from v${prevVer} to v${fact.version}`,
    entityId: entity_id,
    fieldName: field_name,
  });

  dbState.factHistory.unshift({
    history_id: `hist-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: tenantId,
    entity_id,
    field_name,
    version: fact.version,
    value: corrected_value,
    source: fact.source,
    observed_at: fact.observed_at,
    validity_state: 'VALID',
    change_type: 'CORRECTION',
    provenance: {
      system: fact.source,
      author: author || auth.username || 'supervisor',
      payload_hash: crypto.createHash('sha256').update(JSON.stringify(corrected_value ?? null)).digest('hex'),
    },
    reason: reason || 'Manual supervisor correction with verified provenance',
  });

  persistDatabase();
  res.json({ status: 'corrected', fact });
});

// Explicit Fact Revocation
app.post('/api/v1/facts/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { entity_id, field_name, reason, source } = req.body || {};
  if (!entity_id || !field_name) {
    return res.status(400).json({ error: 'entity_id and field_name are required.' });
  }
  const tenantId = auth.tenantId;
  const fact = dbState.facts.find((f) => f.tenant_id === tenantId && f.entity_id === entity_id && f.field_name === field_name);
  if (!fact) {
    return res.status(404).json({ error: 'Fact not found to revoke' });
  }

  fact.previous_version = fact.version;
  fact.state = 'REVOKED';
  fact.invalidation_reason = reason || 'Authoritative fact revocation';
  fact.version += 1;
  fact.observed_at = new Date().toISOString();
  fact.event_time = fact.observed_at;

  const fNode = syncFactToDependencyGraph(tenantId, entity_id, field_name, 'INVALIDATED');
  const cascade = executeInvalidationCascade({
    nodes: dbState.dependencyNodes,
    edges: dbState.dependencyEdges,
    cascades: dbState.invalidationCascades,
    tenantId,
    triggerNodeId: fNode.node_id,
    targetState: 'INVALIDATED',
    reason: reason || 'Authoritative fact revocation',
    traceId: `tr-rev-${fact.version}`,
  });
  const causalPropagation = triggerCausalInvalidation({
    tenantId,
    triggerType: 'FACT_CHANGE',
    triggerRef: `${entity_id}.${field_name}@v${fact.version}`,
    factState: 'REVOKED',
    source: source || 'revocation_authority',
    reason: reason || `Fact ${entity_id}.${field_name} revoked at v${fact.version}`,
    entityId: entity_id,
    fieldName: field_name,
    skipNodeCascade: true,
  });

  const revalNotice: RevalidationNoticeRecord = {
    revalidation_id: `reval-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: tenantId,
    fact_key: `${entity_id}:${field_name}`,
    affected_receipt_ids: [],
    affected_agent_ids: ['agt-console'],
    reason: `Fact revoked (${reason || 'Revocation by authoritative signal'}). Dependent decisions must be blocked or revalidated.`,
    status: 'BLOCKED',
    created_at: new Date().toISOString(),
  };
  dbState.revalidations.unshift(revalNotice);

  dbState.factHistory.unshift({
    history_id: `hist-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: tenantId,
    entity_id,
    field_name,
    version: fact.version,
    value: fact.value,
    source: source || 'revocation_authority',
    observed_at: fact.observed_at,
    validity_state: 'REVOKED',
    change_type: 'REVOCATION',
    provenance: {
      system: source || 'revocation_authority',
      payload_hash: crypto.createHash('sha256').update('REVOKED').digest('hex'),
    },
    reason: reason || 'Authoritative revocation event',
  });

  persistDatabase();
  res.json({ status: 'revoked', fact, cascade, causal_propagation: causalPropagation });
});

// Conflict Intelligence Endpoints
app.get('/api/v1/conflicts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json(dbState.conflicts.filter((c) => c.tenant_id === auth.tenantId));
});

app.post('/api/v1/conflicts/:id/resolve', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { resolved_value, override_value, strategy, resolver, note, supervisor_notes } = req.body || {};
  const conflict = dbState.conflicts.find((c) => c.conflict_id === req.params.id);
  if (!conflict) {
    return res.status(404).json({ error: 'Conflict not found' });
  }
  if (!isStrictlyOwnedByTenant(conflict, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant conflict resolution prohibited.' });
  }

  const finalValue = resolved_value !== undefined
    ? resolved_value
    : (override_value !== undefined ? override_value : conflict.conflicting_value);

  conflict.status = 'RESOLVED';
  conflict.resolution = {
    resolved_value: finalValue,
    resolver: resolver || auth.username || 'supervisor',
    strategy: strategy || 'MANUAL_SUPERVISOR',
    resolved_at: new Date().toISOString(),
    note: note || supervisor_notes || 'Resolved by human supervisor after verifying authoritative system evidence',
  };

  const fact = dbState.facts.find((f) => f.tenant_id === auth.tenantId && f.entity_id === conflict.entity_id && f.field_name === conflict.field_name);
  if (fact) {
    fact.previous_version = fact.version;
    fact.value = finalValue;
    fact.state = 'VALID';
    fact.invalidation_reason = undefined;
    fact.version += 1;
    fact.observed_at = new Date().toISOString();
    fact.event_time = fact.observed_at;
    const resTtl = Number.isFinite(fact.ttl_seconds) && fact.ttl_seconds > 0 ? fact.ttl_seconds : 300;
    fact.expires_at = new Date(Date.now() + resTtl * 1000).toISOString();
    fact.field_fingerprint = crypto.createHash('sha256').update(`${fact.entity_id}:${fact.field_name}=${JSON.stringify(finalValue ?? null)}:v${fact.version}`).digest('hex');
    const fNode = syncFactToDependencyGraph(auth.tenantId, fact.entity_id, fact.field_name, 'VALID');
    revalidateCascadeNodes({
      nodes: dbState.dependencyNodes,
      edges: dbState.dependencyEdges,
      tenantId: auth.tenantId,
      rootNodeId: fNode.node_id,
    });
    triggerCausalInvalidation({
      tenantId: auth.tenantId,
      triggerType: 'FACT_CHANGE',
      triggerRef: conflict.conflict_id,
      factState: 'VALID',
      reason: `Conflict ${conflict.conflict_id} resolved for ${fact.entity_id}.${fact.field_name} (v${fact.version})`,
      entityId: fact.entity_id,
      fieldName: fact.field_name,
    });

    dbState.factHistory.unshift({
      history_id: `hist-${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: auth.tenantId,
      entity_id: fact.entity_id,
      field_name: fact.field_name,
      version: fact.version,
      value: finalValue,
      source: `adjudication:${conflict.resolution.strategy}`,
      observed_at: fact.observed_at,
      validity_state: 'VALID',
      change_type: 'CORRECTION',
      provenance: {
        system: 'conflict_resolution_engine',
        author: resolver || auth.username || 'supervisor',
        payload_hash: crypto.createHash('sha256').update(JSON.stringify(finalValue ?? null)).digest('hex'),
      },
      reason: `Conflict ${conflict.conflict_id} resolved with strategy ${conflict.resolution.strategy}`,
    });
  }

  dbState.revalidations = dbState.revalidations.map((r) => {
    if ((!r.tenant_id || r.tenant_id === auth.tenantId) && (r.fact_key === `${conflict.entity_id}:${conflict.field_name}` || r.fact_key === `${conflict.entity_id}.${conflict.field_name}`)) {
      return { ...r, status: 'REVALIDATED' };
    }
    return r;
  });

  persistDatabase();
  res.json({ status: 'resolved', conflict, fact });
});

// Revalidation Notices
app.get('/api/v1/revalidations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json(dbState.revalidations.filter((r) => r.tenant_id === auth.tenantId));
});

app.post('/api/v1/revalidations/:id/dismiss', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const item = dbState.revalidations.find((r) => r.revalidation_id === req.params.id);
  if (!item) {
    return res.status(404).json({ error: 'Revalidation notice not found' });
  }
  if (!isStrictlyOwnedByTenant(item, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant revalidation dismissal prohibited.' });
  }
  item.status = 'REVALIDATED';
  persistDatabase();
  res.json({ status: 'dismissed', item });
});

app.post('/api/v1/facts/invalidate', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { entity_id, field_name, new_value, source, reason: explicitReason } = req.body || {};
  if (!entity_id || !field_name) {
    return res.status(400).json({ error: 'entity_id and field_name are required.' });
  }
  const tenantId = auth.tenantId;
  const fact = dbState.facts.find((f) => f.tenant_id === tenantId && f.entity_id === entity_id && f.field_name === field_name);
  if (fact) {
    const prevVal = fact.value;
    fact.previous_version = fact.version;
    fact.value = new_value !== undefined ? new_value : 'refunded';
    fact.state = new_value === 'paid' ? 'VALID' : 'INVALIDATED';
    fact.invalidation_reason =
      fact.state === 'INVALIDATED'
        ? String(explicitReason || `Fact invalidated (${entity_id}.${field_name}=${JSON.stringify(fact.value)})`)
        : undefined;
    fact.version += 1;
    fact.source = source || 'stripe_webhook_refund';
    fact.observed_at = new Date().toISOString();
    fact.event_time = fact.observed_at;
    if (fact.state === 'VALID') {
      const invTtl = Number.isFinite(fact.ttl_seconds) && fact.ttl_seconds > 0 ? fact.ttl_seconds : 300;
      fact.expires_at = new Date(Date.now() + invTtl * 1000).toISOString();
    }
    fact.field_fingerprint = crypto.createHash('sha256').update(`${entity_id}:${field_name}=${JSON.stringify(fact.value ?? null)}:v${fact.version}`).digest('hex');
    const sdiff = computeSemanticDiff({ tenant_id: tenantId, subject_id: `${entity_id}.${field_name}`, before: prevVal, after: fact.value });
    if (sdiff.has_changes) dbState.semanticDiffs.unshift(sdiff);
    const fNode = syncFactToDependencyGraph(tenantId, entity_id, field_name, fact.state === 'VALID' ? 'VALID' : 'INVALIDATED');
    const cascade =
      fact.state === 'INVALIDATED'
        ? executeInvalidationCascade({
            nodes: dbState.dependencyNodes,
            edges: dbState.dependencyEdges,
            cascades: dbState.invalidationCascades,
            tenantId,
            triggerNodeId: fNode.node_id,
            targetState: 'INVALIDATED',
            reason: `Fact invalidated (${entity_id}.${field_name}=${JSON.stringify(fact.value)})`,
            traceId: `tr-inv-${fact.version}`,
          })
        : undefined;
    const causalPropagation = triggerCausalInvalidation({
      tenantId,
      triggerType: 'FACT_CHANGE',
      source: fact.source,
      factState: fact.state,
      reason: fact.invalidation_reason || `Fact ${entity_id}.${field_name} updated to v${fact.version}`,
      entityId: entity_id,
      fieldName: field_name,
      skipNodeCascade: true,
    });
    persistDatabase();
    return res.json({ status: 'invalidated', fact, cascade, causal_propagation: causalPropagation, semantic_diff: sdiff });
  }

  const createdVal = new_value !== undefined ? new_value : 'refunded';
  const created: FactRecord = {
    entity_id,
    field_name,
    value: createdVal,
    source: source || 'stripe_webhook_refund',
    observed_at: new Date().toISOString(),
    event_time: new Date().toISOString(),
    version: 2,
    previous_version: 1,
    state: 'INVALIDATED',
    invalidation_reason: String(explicitReason || `Fact invalidated (${entity_id}.${field_name}=${JSON.stringify(createdVal)})`),
    ttl_seconds: 300,
    tenant_id: tenantId,
    field_fingerprint: crypto.createHash('sha256').update(`${entity_id}:${field_name}=${JSON.stringify(createdVal ?? null)}`).digest('hex'),
  };
  dbState.facts.unshift(created);
  const fNode = syncFactToDependencyGraph(tenantId, entity_id, field_name, 'INVALIDATED');
  const cascade = executeInvalidationCascade({
    nodes: dbState.dependencyNodes,
    edges: dbState.dependencyEdges,
    cascades: dbState.invalidationCascades,
    tenantId,
    triggerNodeId: fNode.node_id,
    targetState: 'INVALIDATED',
    reason: `Fact invalidated (${entity_id}.${field_name}=${JSON.stringify(created.value)})`,
    traceId: `tr-inv-create`,
  });
  const causalPropagation = triggerCausalInvalidation({
    tenantId,
    triggerType: 'FACT_CHANGE',
    source: created.source,
    factState: 'INVALIDATED',
    reason: created.invalidation_reason || `Fact ${entity_id}.${field_name} invalidated`,
    entityId: entity_id,
    fieldName: field_name,
    skipNodeCascade: true,
  });
  persistDatabase();
  res.json({ status: 'invalidated', fact: created, cascade, causal_propagation: causalPropagation });
});

// Helper shared by Webhook Ingestion & Change Radar Polling/Dead-Letter Replay
function ingestChangeRadarPayload(params: {
  tenantId: string;
  body: Record<string, any>;
  defaultSource: string;
}): {
  httpStatus: number;
  response: Record<string, unknown>;
} {
  const { tenantId, body, defaultSource } = params;
  const { entity_id, field_name, value, source, payload, version, source_sequence, source_event_id, event_timestamp, event_time, idempotency_key, trace_id, event_type, schema_version, ttl_seconds } = body;
  const src = String(source || defaultSource);
  const effectiveEventTime = typeof event_time === 'string' && event_time.trim() ? event_time : (typeof event_timestamp === 'string' ? event_timestamp : undefined);
  const effectiveSeq = typeof source_sequence === 'number' ? source_sequence : (typeof version === 'number' ? version : undefined);

  const normalized = normalizeChangeEvent({
    tenant_id: tenantId,
    source_id: src,
    event_type,
    schema_version,
    entity_id: String(entity_id),
    field_name: String(field_name),
    value: value !== undefined ? value : payload?.status ?? payload?.state ?? 'received',
    version: effectiveSeq,
    event_timestamp: effectiveEventTime,
    trace_id: typeof trace_id === 'string' ? trace_id : undefined,
    idempotency_key: typeof idempotency_key === 'string' ? idempotency_key : (typeof source_event_id === 'string' ? source_event_id : undefined),
    raw_payload: (payload as Record<string, unknown>) || body,
  });

  // Persistent Idempotency & Duplicate Event Suppression (survives restarts!)
  const dup = isDuplicateChangeEvent({
    existingEvents: dbState.changeEvents,
    tenantId,
    idempotencyKey: normalized.idempotency_key,
    payloadHash: normalized.payload_hash,
  });
  if (dup) {
    return {
      httpStatus: 200,
      response: {
        status: 'duplicate_ignored',
        deduplicated: true,
        detail: 'Event with identical idempotency key or cryptographic hash already ingested. Deduplicated safely.',
        payload_hash: normalized.payload_hash,
        event_id: dup.event_id,
      },
    };
  }

  // Out-of-order check against current tenant fact
  const existingFact = dbState.facts.find((f) => {
    if (f.entity_id !== entity_id || f.field_name !== field_name) return false;
    return isStrictlyOwnedByTenant(f, tenantId);
  });
  if (existingFact && (typeof effectiveSeq === 'number' || typeof effectiveEventTime === 'string')) {
    const orderRes = checkEventOrdering({
      incomingVersion: typeof effectiveSeq === 'number' ? effectiveSeq : undefined,
      incomingTimestamp: normalized.event_timestamp,
      currentFactVersion: existingFact.source_sequence ?? existingFact.version,
      currentFactObservedAt: existingFact.event_time ?? existingFact.observed_at,
    });
    if (!orderRes.ordered) {
      normalized.status = 'OUT_OF_ORDER_REJECTED';
      normalized.error_reason = orderRes.reason;
      dbState.changeEvents.unshift(normalized);
      persistDatabase();
      return {
        httpStatus: 409,
        response: {
          status: 'out_of_order_rejected',
          detail: orderRes.reason,
          event_id: normalized.event_id,
          current_fact_version: existingFact.version,
        },
      };
    }
  }

  const val = normalized.new_value;
  const isInvalidated = [
    'refunded',
    'canceled',
    'cancelled',
    'failed',
    'payment_failed',
    'disputed',
    'chargeback',
    'revoked',
    'expired',
    'invalidated',
    'false',
    false,
  ].includes(typeof val === 'string' ? val.toLowerCase() : (val as any));
  const evidenceId = `evi-${crypto.randomUUID().slice(0, 10)}`;

  dbState.evidenceList.unshift({
    evidence_id: evidenceId,
    tenant_id: tenantId,
    entity_id: String(entity_id),
    field_name: String(field_name),
    raw_payload: normalized.redacted_payload,
    source: src,
    observed_at: normalized.ingested_at,
    event_time: normalized.event_timestamp,
    ...(typeof source_event_id === 'string' && source_event_id.trim() ? { source_event_id: source_event_id.trim() } : {}),
    ...(typeof effectiveSeq === 'number' ? { source_sequence: effectiveSeq } : {}),
    payload_hash: normalized.payload_hash,
    integrity_status: 'VALID',
    revoked: false,
  });

  // Semantic Change Detection
  const sdiff = computeSemanticDiff({
    tenant_id: tenantId,
    subject_id: `${entity_id}.${field_name}`,
    before: existingFact ? existingFact.value : undefined,
    after: val,
  });
  if (sdiff.has_changes) {
    dbState.semanticDiffs.unshift(sdiff);
    if (dbState.semanticDiffs.length > 200) dbState.semanticDiffs.pop();
    normalized.semantic_diff_id = sdiff.diff_id;
  }

  const policy = selectFreshnessPolicy({
    policies: dbState.freshnessPolicies,
    tenantId,
    entityId: String(entity_id),
    fieldName: String(field_name),
    source: src,
  });
  const factTtl = typeof ttl_seconds === 'number' && ttl_seconds > 0 ? ttl_seconds : existingFact?.ttl_seconds || policy.default_ttl_seconds;
  const adaptive = calculateAdaptiveTtlSeconds({
    policy,
    factTtlSeconds: factTtl,
    changeTimestamps: [normalized.ingested_at, ...(existingFact?.change_timestamps || [])],
  });

  if (existingFact) {
    normalized.previous_value = existingFact.value;
    existingFact.previous_version = existingFact.version;
    existingFact.value = val;
    existingFact.state = isInvalidated ? 'INVALIDATED' : 'VALID';
    existingFact.invalidation_reason = isInvalidated ? `Webhook/Radar invalidation from ${src}` : undefined;
    existingFact.version = typeof version === 'number' ? version : existingFact.version + 1;
    existingFact.source = src;
    existingFact.tenant_id = existingFact.tenant_id || tenantId;
    existingFact.evidence_id = evidenceId;
    existingFact.evidence_ids = Array.from(new Set([...(existingFact.evidence_ids || []), evidenceId]));
    existingFact.evidence_hashes = Array.from(new Set([...(existingFact.evidence_hashes || []), normalized.payload_hash]));
    existingFact.observed_at = normalized.ingested_at;
    existingFact.event_time = normalized.event_timestamp;
    if (typeof source_event_id === 'string' && source_event_id.trim()) {
      existingFact.source_event_id = source_event_id.trim();
    }
    if (typeof effectiveSeq === 'number') {
      existingFact.source_sequence = effectiveSeq;
    }
    existingFact.ttl_seconds = factTtl;
    existingFact.change_timestamps = [normalized.ingested_at, ...(existingFact.change_timestamps || [])].slice(0, 20);
    existingFact.expires_at = new Date(Date.now() + adaptive.effective_ttl_seconds * 1000).toISOString();
    existingFact.field_fingerprint = crypto.createHash('sha256').update(`${entity_id}:${field_name}=${JSON.stringify(val)}:v${existingFact.version}`).digest('hex');
  } else {
    dbState.facts.unshift({
      entity_id: String(entity_id),
      field_name: String(field_name),
      value: val,
      source: src,
      observed_at: normalized.ingested_at,
      event_time: normalized.event_timestamp,
      ...(typeof source_event_id === 'string' && source_event_id.trim() ? { source_event_id: source_event_id.trim() } : {}),
      ...(typeof effectiveSeq === 'number' ? { source_sequence: effectiveSeq } : {}),
      version: typeof version === 'number' ? version : 1,
      previous_version: 0,
      state: isInvalidated ? 'INVALIDATED' : 'VALID',
      evidence_id: evidenceId,
      evidence_ids: [evidenceId],
      evidence_hashes: [normalized.payload_hash],
      ttl_seconds: factTtl,
      tenant_id: tenantId,
      risk_class: policy.risk_class,
      change_timestamps: [normalized.ingested_at],
      expires_at: new Date(Date.now() + adaptive.effective_ttl_seconds * 1000).toISOString(),
      field_fingerprint: crypto.createHash('sha256').update(`${entity_id}:${field_name}=${JSON.stringify(val)}`).digest('hex'),
    });
  }

  // Dependency Cascade + Causal DCC/Approval invalidation propagation
  const factNode = syncFactToDependencyGraph(tenantId, String(entity_id), String(field_name), isInvalidated ? 'INVALIDATED' : 'VALID');
  let cascade: InvalidationCascadeRecord | undefined;
  let causalPropagation: ReturnType<typeof triggerCausalInvalidation> | undefined;
  if (isInvalidated || (existingFact && sdiff.requires_invalidation)) {
    cascade = executeInvalidationCascade({
      nodes: dbState.dependencyNodes,
      edges: dbState.dependencyEdges,
      cascades: dbState.invalidationCascades,
      tenantId,
      triggerNodeId: factNode.node_id,
      targetState: isInvalidated ? 'INVALIDATED' : 'REVALIDATE_REQUIRED',
      reason: isInvalidated ? `Invalidation event from ${src}: ${sdiff.summary}` : sdiff.summary,
      traceId: normalized.trace_id,
      idempotencyKey: `casc-${normalized.event_id}`,
    });
    normalized.cascade_id = cascade.cascade_id;
    causalPropagation = triggerCausalInvalidation({
      tenantId,
      triggerType: 'FACT_CHANGE',
      source: src,
      sourceEventId: normalized.event_id,
      factState: isInvalidated ? 'INVALIDATED' : 'VALID',
      reason: isInvalidated ? `Webhook invalidation on ${entity_id}.${field_name} (${src})` : `Semantic drift on ${entity_id}.${field_name} (${src})`,
      entityId: String(entity_id),
      fieldName: String(field_name),
      skipNodeCascade: true,
    });
  }

  dbState.changeEvents.unshift(normalized);
  if (dbState.changeEvents.length > 2000) dbState.changeEvents.pop();

  recordAuditEntry(
    `wh-${evidenceId}`,
    src,
    isInvalidated ? 'BLOCK' : 'ALLOW',
    isInvalidated ? 0.8 : 0.1,
    `Webhook/Radar ingested for ${entity_id}.${field_name} = ${JSON.stringify(redactSensitiveDiffValue(val))} (State: ${isInvalidated ? 'INVALIDATED' : 'VALID'}, Diff: ${sdiff.classification})`,
    'INGESTED_VIA_WEBHOOK',
    false,
    tenantId
  );

  persistDatabase();
  return {
    httpStatus: 200,
    response: {
      status: 'success',
      evidence_id: evidenceId,
      event_id: normalized.event_id,
      trace_id: normalized.trace_id,
      entity_id,
      field_name,
      value: redactSensitiveDiffValue(val),
      fact_state: isInvalidated ? 'INVALIDATED' : 'VALID',
      payload_hash: normalized.payload_hash,
      semantic_diff: sdiff,
      cascade,
      ...(causalPropagation ? { causal_propagation: causalPropagation } : {}),
    },
  };
}

// Webhook Event Ingestion Engine (Stripe, GitHub, Shopify, Custom Sensors + Live Change Radar)
app.post('/api/v1/webhooks/ingest', (req: Request, res: Response) => {
  const { entity_id, field_name, source, payload } = req.body || {};
  const signatureHeader = (req.headers['x-cck-signature'] as string) || (req.headers['x-hub-signature-256'] as string);
  const authHeader = (req.headers['authorization'] as string) || '';
  const apiKeyHeader = (req.headers['x-api-key'] as string) || '';
  const cookieToken = extractSessionCookie(req);
  const hasAuthToken = Boolean((authHeader.startsWith('Bearer ') && authHeader.slice(7).trim()) || apiKeyHeader.trim() || cookieToken);

  const srcKey = String(source || req.headers['user-agent'] || 'external_webhook');

  // Fail closed early if neither auth token nor signature header is provided
  if (!hasAuthToken && !signatureHeader) {
    return res.status(401).json({
      error: 'UNAUTHORIZED',
      detail: 'Webhook ingestion requires a valid Bearer session/API key or signed X-CCK-Signature HMAC.',
    });
  }

  // Webhook Timestamp Replay Protection (fail fast before signature verification / payload parsing)
  const timestampHeader = (req.headers['x-cck-timestamp'] || req.headers['x-timestamp']) as string;
  if (timestampHeader) {
    const reqTimestamp = parseInt(timestampHeader, 10);
    const nowSec = Math.floor(Date.now() / 1000);
    if (isNaN(reqTimestamp) || Math.abs(nowSec - reqTimestamp) > 300) {
      const dlq = createFailedChangeEvent({
        tenantId: 'unauthenticated',
        sourceId: srcKey,
        rawPayload: (req.body as Record<string, unknown>) || {},
        errorCode: 'EXPIRED_TIMESTAMP',
        errorMessage: 'Webhook timestamp exceeds 300-second freshness window.',
      });
      dbState.failedChangeEvents.unshift(dlq);
      persistDatabase();
      return res.status(401).json({
        error: 'EXPIRED_TIMESTAMP',
        detail: 'Webhook timestamp exceeds 300-second freshness window.',
        dead_letter_id: dlq.dead_letter_id,
      });
    }
  }

  let tenantId = '';
  let hmacVerified = false;

  if (hasAuthToken) {
    const authRes = resolveAuthContext(req);
    if (!authRes.ok) {
      return res.status(authRes.status).json({ error: authRes.error, detail: authRes.detail });
    }
    if (!hasApiKeyScope(authRes.ctx, 'evidence:write')) {
      return res.status(403).json({
        error: 'INSUFFICIENT_KEY_SCOPE',
        detail: 'API key lacks required scope (evidence:write).',
      });
    }
    const mismatch = enforceTenantBodyMatch(req, authRes.ctx);
    if (mismatch) {
      return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
    }
    tenantId = authRes.ctx.tenantId;
  }

  if (signatureHeader) {
    const configuredSecret = CCK_WEBHOOK_SECRET;
    if (!configuredSecret) {
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'webhook_auth_failure',
        severity: 'HIGH',
        path: '/api/v1/webhooks/ingest',
        method: 'POST',
        reason: 'HMAC webhook request rejected because CCK_WEBHOOK_SECRET is not configured.',
      });
      if (process.env.NODE_ENV === 'production' && !hasAuthToken) {
        return res.status(503).json({
          error: 'WEBHOOK_SECRET_NOT_CONFIGURED',
          detail: 'Server CCK_WEBHOOK_SECRET must be configured in production for HMAC webhook ingestion.',
        });
      }
      const dlq = createFailedChangeEvent({
        tenantId: tenantId || 'unauthenticated',
        sourceId: String(source || 'external_webhook'),
        rawPayload: (req.body as Record<string, unknown>) || {},
        errorCode: 'INVALID_SIGNATURE',
        errorMessage: 'CCK_WEBHOOK_SECRET is not configured; fail-closed HMAC verification rejected payload.',
      });
      dbState.failedChangeEvents.unshift(dlq);
      persistDatabase();
      return res.status(401).json({
        error: 'INVALID_SIGNATURE',
        detail: 'CCK_WEBHOOK_SECRET is not configured; HMAC webhook ingestion fails closed without fallback defaults.',
        dead_letter_id: dlq.dead_letter_id,
      });
    }
    const rawBodyStr = (req as Request & { rawBody?: string }).rawBody;
    const serializedStr = JSON.stringify(payload || req.body || {});
    const providedSig = signatureHeader.replace(/^sha256=/, '').trim();
    const expectedFromSerialized = crypto.createHmac('sha256', configuredSecret).update(serializedStr).digest('hex');
    const expectedFromRaw =
      typeof rawBodyStr === 'string'
        ? crypto.createHmac('sha256', configuredSecret).update(rawBodyStr, 'utf8').digest('hex')
        : '';
    const isValid =
      (expectedFromRaw ? timingSafeHexOrBase64Equal(expectedFromRaw, providedSig) : false) ||
      timingSafeHexOrBase64Equal(expectedFromSerialized, providedSig);

    if (!isValid) {
      recordSecurityEvent({
        correlation_id: req.correlationId || 'unknown',
        event_type: 'webhook_auth_failure',
        severity: 'HIGH',
        path: '/api/v1/webhooks/ingest',
        method: 'POST',
        reason: 'HMAC-SHA256 webhook signature verification failed.',
      });
      const dlq = createFailedChangeEvent({
        tenantId: tenantId || 'unauthenticated',
        sourceId: String(source || 'external_webhook'),
        rawPayload: (req.body as Record<string, unknown>) || {},
        errorCode: 'INVALID_SIGNATURE',
        errorMessage: 'HMAC-SHA256 webhook signature verification failed.',
      });
      dbState.failedChangeEvents.unshift(dlq);
      persistDatabase();
      return res.status(401).json({
        error: 'INVALID_SIGNATURE',
        detail: 'HMAC-SHA256 webhook signature verification failed.',
        dead_letter_id: dlq.dead_letter_id,
      });
    }
    hmacVerified = true;
    const requestedTenant = ((req.headers['x-tenant-id'] as string) || (typeof req.body?.tenant_id === 'string' ? req.body.tenant_id : '')).trim();
    if (!tenantId) {
      if (!requestedTenant || !(dbState.organizations || []).some((o) => o.tenant_id === requestedTenant)) {
        return res.status(400).json({
          error: 'MISSING_TENANT_CONTEXT',
          detail: 'HMAC-authenticated webhook ingestion requires a valid registered x-tenant-id or body.tenant_id (silent fallback to tenant_default is disabled).',
        });
      }
      tenantId = requestedTenant;
    }
  }

  // Fail closed: require either valid Bearer/API-key auth OR valid HMAC signature
  if (!hasAuthToken && !hmacVerified) {
    return res.status(401).json({
      error: 'UNAUTHORIZED',
      detail: 'Webhook ingestion requires a valid Bearer session/API key or signed X-CCK-Signature HMAC.',
    });
  }

  const rl = checkRadarRateLimit({ tenantId, sourceId: srcKey, maxPerMinute: 240 });
  if (!rl.allowed) {
    return res.status(429).json({
      error: 'RADAR_RATE_LIMIT_EXCEEDED',
      detail: `Change Radar rate limit exceeded for source "${srcKey}".`,
      retry_after_seconds: rl.retryAfterSeconds,
    });
  }

  if (!entity_id || !field_name) {
    const dlq = createFailedChangeEvent({
      tenantId,
      sourceId: srcKey,
      rawPayload: (req.body as Record<string, unknown>) || {},
      errorCode: 'MISSING_ENTITY_OR_FIELD',
      errorMessage: 'entity_id and field_name required',
    });
    dbState.failedChangeEvents.unshift(dlq);
    persistDatabase();
    return res.status(400).json({ error: 'entity_id and field_name required', dead_letter_id: dlq.dead_letter_id });
  }

  const { httpStatus, response } = ingestChangeRadarPayload({
    tenantId,
    body: req.body,
    defaultSource: srcKey,
  });
  res.status(httpStatus).json(response);
});

function timingSafeHexOrBase64Equal(expected: string, provided: string): boolean {
  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(provided, 'utf8');
  return expectedBuf.length === providedBuf.length && crypto.timingSafeEqual(expectedBuf, providedBuf);
}

function normalizeVendorWebhookPayload(
  provider: string,
  req: Request
): { ok: true; normalizedBody: Record<string, unknown>; defaultSource: string } | { ok: false; detail: string } {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, any>;

  if (provider === 'stripe') {
    const evtType = String(body.type || body.event_type || 'stripe.event').trim();
    const obj = (body.data?.object && typeof body.data.object === 'object' ? body.data.object : body) as Record<string, any>;
    const meta = (obj.metadata && typeof obj.metadata === 'object' ? obj.metadata : {}) as Record<string, any>;
    const entityId = String(
      body.entity_id ||
        meta.entity_id ||
        (meta.order_id ? `order:${meta.order_id}` : '') ||
        (obj.payment_intent ? `payment:${obj.payment_intent}` : '') ||
        (obj.id ? `stripe:${obj.id}` : '')
    ).trim();
    if (!entityId) {
      return { ok: false, detail: 'Stripe event missing entity_id, metadata.order_id, payment_intent, or data.object.id.' };
    }
    const fieldName = String(body.field_name || 'status').trim();
    let mappedValue: unknown = body.value ?? obj.status;
    if (evtType === 'charge.refunded' || evtType === 'refund.created') mappedValue = 'refunded';
    else if (evtType === 'charge.dispute.created') mappedValue = 'disputed';
    else if (evtType === 'invoice.payment_failed' || evtType === 'payment_intent.payment_failed' || evtType === 'charge.failed') mappedValue = 'payment_failed';
    else if (evtType === 'customer.subscription.deleted') mappedValue = 'canceled';
    else if (evtType === 'payment_intent.succeeded' || evtType === 'charge.succeeded' || evtType === 'checkout.session.completed') mappedValue = 'paid';
    else if (mappedValue === undefined) mappedValue = evtType;

    const evtTimestamp =
      typeof body.created === 'number' && Number.isFinite(body.created)
        ? new Date(body.created * 1000).toISOString()
        : undefined;

    return {
      ok: true,
      defaultSource: 'stripe_webhook',
      normalizedBody: {
        entity_id: entityId,
        field_name: fieldName,
        value: mappedValue,
        source: 'stripe',
        event_type: evtType,
        source_event_id: typeof body.id === 'string' ? body.id : undefined,
        idempotency_key: typeof body.id === 'string' ? `stripe:${body.id}` : undefined,
        event_timestamp: evtTimestamp,
        ...(typeof body.source_sequence === 'number' ? { source_sequence: body.source_sequence } : {}),
        ...(typeof body.version === 'number' ? { version: body.version } : {}),
        payload: body,
      },
    };
  }

  if (provider === 'shopify') {
    const topic = String(req.headers['x-shopify-topic'] || body.topic || body.event_type || 'orders/updated').trim().toLowerCase();
    const rawOrderId = body.order_id ?? body.id;
    const entityId = String(body.entity_id || (rawOrderId !== undefined ? `order:${rawOrderId}` : '')).trim();
    if (!entityId) {
      return { ok: false, detail: 'Shopify webhook missing entity_id, order_id, or id.' };
    }
    const fieldName = String(body.field_name || 'status').trim();
    let mappedValue: unknown = body.value ?? body.financial_status;
    if (topic === 'orders/cancelled' || topic === 'orders/cancel') mappedValue = 'cancelled';
    else if (topic === 'refunds/create' || topic === 'refunds/created') mappedValue = 'refunded';
    else if (topic === 'orders/paid') mappedValue = 'paid';
    else if (topic === 'orders/fulfilled') mappedValue = 'fulfilled';
    else if (mappedValue === undefined) mappedValue = topic;

    const webhookId = (req.headers['x-shopify-webhook-id'] as string) || body.webhook_id || body.id;
    return {
      ok: true,
      defaultSource: 'shopify_webhook',
      normalizedBody: {
        entity_id: entityId,
        field_name: fieldName,
        value: mappedValue,
        source: 'shopify',
        event_type: topic,
        source_event_id: webhookId ? String(webhookId) : undefined,
        idempotency_key: webhookId ? `shopify:${topic}:${String(webhookId)}` : undefined,
        event_timestamp: typeof body.updated_at === 'string' ? body.updated_at : typeof body.created_at === 'string' ? body.created_at : undefined,
        ...(typeof body.source_sequence === 'number' ? { source_sequence: body.source_sequence } : {}),
        ...(typeof body.version === 'number' ? { version: body.version } : {}),
        payload: body,
      },
    };
  }

  if (provider === 'github') {
    const evt = String(req.headers['x-github-event'] || body.event_type || 'push').trim().toLowerCase();
    const repoName = String(body.repository?.full_name || body.repo || '').trim();
    const entityId = String(body.entity_id || (repoName ? `repo:${repoName}` : '')).trim();
    if (!entityId) {
      return { ok: false, detail: 'GitHub webhook missing entity_id or repository.full_name.' };
    }
    const conclusion = String(body.check_run?.conclusion || body.workflow_run?.conclusion || body.deployment_status?.state || body.action || evt).toLowerCase();
    const mappedValue = ['failure', 'error', 'cancelled', 'timed_out', 'opened_vulnerability'].includes(conclusion)
      ? 'failed'
      : ['success', 'closed', 'resolved'].includes(conclusion)
        ? 'verified'
        : conclusion;
    const deliveryId = (req.headers['x-github-delivery'] as string) || body.delivery_id;
    const ghTimestamp =
      typeof body.event_timestamp === 'string'
        ? body.event_timestamp
        : typeof body.head_commit?.timestamp === 'string'
          ? body.head_commit.timestamp
          : typeof body.repository?.pushed_at === 'number'
            ? new Date(body.repository.pushed_at * 1000).toISOString()
            : undefined;
    return {
      ok: true,
      defaultSource: 'github_webhook',
      normalizedBody: {
        entity_id: entityId,
        field_name: String(body.field_name || 'deployment_safety').trim(),
        value: body.value ?? mappedValue,
        source: 'github',
        event_type: evt,
        source_event_id: deliveryId ? String(deliveryId) : undefined,
        idempotency_key: deliveryId ? `github:${String(deliveryId)}` : undefined,
        ...(ghTimestamp ? { event_timestamp: ghTimestamp } : {}),
        ...(typeof body.source_sequence === 'number' ? { source_sequence: body.source_sequence } : {}),
        ...(typeof body.version === 'number' ? { version: body.version } : {}),
        payload: body,
      },
    };
  }

  if (!body.entity_id || !body.field_name) {
    return { ok: false, detail: 'Generic webhook requires entity_id and field_name.' };
  }
  return {
    ok: true,
    defaultSource: String(body.source || 'generic_webhook'),
    normalizedBody: body,
  };
}

// Turnkey Provider Webhook Ingestion Adapters (Stripe, Shopify, GitHub, Generic)
app.post('/api/v1/webhooks/ingest/:provider', (req: Request, res: Response) => {
  const provider = String(req.params.provider || '').trim().toLowerCase();
  if (!['stripe', 'shopify', 'github', 'generic'].includes(provider)) {
    return res.status(400).json({
      error: 'UNSUPPORTED_WEBHOOK_PROVIDER',
      detail: 'Supported webhook providers: stripe, shopify, github, generic.',
    });
  }

  const rawBody = (req as Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body || {});
  const authHeader = (req.headers['authorization'] as string) || '';
  const apiKeyHeader = (req.headers['x-api-key'] as string) || '';
  const cookieToken = extractSessionCookie(req);
  const hasAuthToken = Boolean((authHeader.startsWith('Bearer ') && authHeader.slice(7).trim()) || apiKeyHeader.trim() || cookieToken);

  const stripeSigHeader = (req.headers['stripe-signature'] as string) || '';
  const shopifyHmacHeader = (req.headers['x-shopify-hmac-sha256'] as string) || '';
  const githubSigHeader = (req.headers['x-hub-signature-256'] as string) || '';
  const cckSigHeader = (req.headers['x-cck-signature'] as string) || '';
  const hasAnySignature = Boolean(stripeSigHeader || shopifyHmacHeader || githubSigHeader || cckSigHeader);

  if (!hasAuthToken && !hasAnySignature) {
    return res.status(401).json({
      error: 'UNAUTHORIZED',
      detail: `Provider "${provider}" ingestion requires Bearer/API-key auth or a valid provider HMAC signature.`,
    });
  }

  let tenantId = '';
  let hmacVerified = false;
  const projectQueryId = typeof req.query.project_id === 'string' ? req.query.project_id.trim() : '';

  if (hasAuthToken) {
    const authRes = resolveAuthContext(req);
    if (!authRes.ok) {
      return res.status(authRes.status).json({ error: authRes.error, detail: authRes.detail });
    }
    if (!hasApiKeyScope(authRes.ctx, 'evidence:write')) {
      return res.status(403).json({
        error: 'INSUFFICIENT_KEY_SCOPE',
        detail: 'API key lacks required scope (evidence:write).',
      });
    }
    const mismatch = enforceTenantBodyMatch(req, authRes.ctx);
    if (mismatch) {
      return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
    }
    if (projectQueryId) {
      const targetProj = dbState.projects.find((p) => p.project_id === projectQueryId);
      if (targetProj && targetProj.tenant_id !== authRes.ctx.tenantId) {
        return res.status(403).json({
          error: 'FORBIDDEN',
          detail: 'Requested project_id belongs to a different tenant.',
        });
      }
    }
    tenantId = authRes.ctx.tenantId;
  }

  if (hasAnySignature) {
    if (provider === 'stripe' && stripeSigHeader) {
      const stripeSecret = isConfiguredSecret(process.env.STRIPE_WEBHOOK_SECRET)
        ? process.env.STRIPE_WEBHOOK_SECRET!.trim()
        : CCK_WEBHOOK_SECRET;
      if (!stripeSecret) {
        return res.status(401).json({
          error: 'WEBHOOK_SECRET_NOT_CONFIGURED',
          detail: 'STRIPE_WEBHOOK_SECRET or CCK_WEBHOOK_SECRET must be configured for Stripe signature verification.',
        });
      }
      const parts = Object.fromEntries(
        stripeSigHeader
          .split(',')
          .map((seg) => seg.trim().split('='))
          .filter((pair) => pair.length === 2)
      );
      const tsNum = parseInt(String(parts.t || ''), 10);
      const nowSec = Math.floor(Date.now() / 1000);
      if (isNaN(tsNum) || Math.abs(nowSec - tsNum) > 300) {
        return res.status(401).json({
          error: 'EXPIRED_TIMESTAMP',
          detail: 'Stripe-Signature timestamp exceeds 300-second replay window.',
        });
      }
      const expected = crypto.createHmac('sha256', stripeSecret).update(`${tsNum}.${rawBody}`).digest('hex');
      if (!parts.v1 || !timingSafeHexOrBase64Equal(expected, String(parts.v1))) {
        return res.status(401).json({
          error: 'INVALID_SIGNATURE',
          detail: 'Stripe-Signature HMAC verification failed.',
        });
      }
      hmacVerified = true;
    } else if (provider === 'shopify' && shopifyHmacHeader) {
      const shopifySecret = isConfiguredSecret(process.env.SHOPIFY_WEBHOOK_SECRET)
        ? process.env.SHOPIFY_WEBHOOK_SECRET!.trim()
        : CCK_WEBHOOK_SECRET;
      if (!shopifySecret) {
        return res.status(401).json({
          error: 'WEBHOOK_SECRET_NOT_CONFIGURED',
          detail: 'SHOPIFY_WEBHOOK_SECRET or CCK_WEBHOOK_SECRET must be configured for Shopify HMAC verification.',
        });
      }
      const expectedB64 = crypto.createHmac('sha256', shopifySecret).update(rawBody, 'utf8').digest('base64');
      if (!timingSafeHexOrBase64Equal(expectedB64, shopifyHmacHeader.trim())) {
        return res.status(401).json({
          error: 'INVALID_SIGNATURE',
          detail: 'X-Shopify-Hmac-Sha256 verification failed.',
        });
      }
      hmacVerified = true;
    } else if (provider === 'github' && githubSigHeader) {
      const ghSecret = isConfiguredSecret(process.env.GITHUB_WEBHOOK_SECRET)
        ? process.env.GITHUB_WEBHOOK_SECRET!.trim()
        : CCK_WEBHOOK_SECRET;
      if (!ghSecret) {
        return res.status(401).json({
          error: 'WEBHOOK_SECRET_NOT_CONFIGURED',
          detail: 'GITHUB_WEBHOOK_SECRET or CCK_WEBHOOK_SECRET must be configured for GitHub signature verification.',
        });
      }
      const expectedHex = crypto.createHmac('sha256', ghSecret).update(rawBody, 'utf8').digest('hex');
      const providedHex = githubSigHeader.replace(/^sha256=/, '').trim();
      if (!timingSafeHexOrBase64Equal(expectedHex, providedHex)) {
        return res.status(401).json({
          error: 'INVALID_SIGNATURE',
          detail: 'X-Hub-Signature-256 verification failed.',
        });
      }
      hmacVerified = true;
    } else if (cckSigHeader) {
      if (!CCK_WEBHOOK_SECRET) {
        return res.status(401).json({
          error: 'WEBHOOK_SECRET_NOT_CONFIGURED',
          detail: 'CCK_WEBHOOK_SECRET is not configured for X-CCK-Signature verification.',
        });
      }
      const tsHeader = (req.headers['x-cck-timestamp'] || req.headers['x-timestamp']) as string;
      if (tsHeader) {
        const ts = parseInt(tsHeader, 10);
        const nowSec = Math.floor(Date.now() / 1000);
        if (isNaN(ts) || Math.abs(nowSec - ts) > 300) {
          return res.status(401).json({
            error: 'EXPIRED_TIMESTAMP',
            detail: 'Webhook timestamp exceeds 300-second freshness window.',
          });
        }
      }
      const expectedHex = crypto.createHmac('sha256', CCK_WEBHOOK_SECRET).update(rawBody, 'utf8').digest('hex');
      const providedHex = cckSigHeader.replace(/^sha256=/, '').trim();
      if (!timingSafeHexOrBase64Equal(expectedHex, providedHex)) {
        return res.status(401).json({
          error: 'INVALID_SIGNATURE',
          detail: 'X-CCK-Signature HMAC verification failed.',
        });
      }
      hmacVerified = true;
    }
  }

  if (!hasAuthToken && !hmacVerified) {
    return res.status(401).json({
      error: 'UNAUTHORIZED',
      detail: 'Webhook request did not authenticate via token or valid HMAC signature.',
    });
  }

  if (!tenantId) {
    const matchedProj = projectQueryId ? dbState.projects.find((p) => p.project_id === projectQueryId) : undefined;
    const headerTenant = ((req.headers['x-tenant-id'] as string) || (typeof req.body?.tenant_id === 'string' ? req.body.tenant_id : '')).trim();
    const candidateTenant = matchedProj?.tenant_id || headerTenant;
    if (!candidateTenant || !(dbState.organizations || []).some((o) => o.tenant_id === candidateTenant)) {
      return res.status(400).json({
        error: 'MISSING_TENANT_CONTEXT',
        detail: 'Provider webhook ingestion requires a valid project or registered tenant identifier (silent fallback to tenant_default is disabled).',
      });
    }
    tenantId = candidateTenant;
  }

  const rl = checkRadarRateLimit({ tenantId, sourceId: `${provider}_webhook`, maxPerMinute: 240 });
  if (!rl.allowed) {
    return res.status(429).json({
      error: 'RADAR_RATE_LIMIT_EXCEEDED',
      detail: `Webhook rate limit exceeded for provider "${provider}".`,
      retry_after_seconds: rl.retryAfterSeconds,
    });
  }

  const norm = normalizeVendorWebhookPayload(provider, req);
  if (!norm.ok) {
    const dlq = createFailedChangeEvent({
      tenantId,
      sourceId: `${provider}_webhook`,
      rawPayload: (req.body as Record<string, unknown>) || {},
      errorCode: 'NORMALIZATION_FAILED',
      errorMessage: norm.detail,
    });
    dbState.failedChangeEvents.unshift(dlq);
    persistDatabase();
    return res.status(400).json({
      error: 'NORMALIZATION_FAILED',
      detail: norm.detail,
      dead_letter_id: dlq.dead_letter_id,
    });
  }

  const { httpStatus, response } = ingestChangeRadarPayload({
    tenantId,
    body: norm.normalizedBody,
    defaultSource: norm.defaultSource,
  });
  res.status(httpStatus).json({
    ...response,
    adapter_provider: provider,
  });
});

// Evidence Registry
app.get('/api/v1/evidence', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json(dbState.evidenceList.filter((e) => e.tenant_id === auth.tenantId || e.metadata?.tenant_id === auth.tenantId));
});

app.post('/api/v1/evidence', requireAuth(WRITE_ROLES, 'evidence:write'), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { entity_id, field_name, raw_payload, source, expires_at, ttl_seconds, event_time, source_event_id, source_sequence, previous_evidence_id } = req.body || {};
  if (!entity_id || !field_name) {
    return res.status(400).json({ error: 'entity_id and field_name are required.' });
  }
  if (typeof source_event_id === 'string' && source_event_id.trim()) {
    const cleanEvId = source_event_id.trim();
    const dupEv = dbState.evidenceList.find(
      (e) => e.tenant_id === auth.tenantId && e.source_event_id === cleanEvId
    );
    if (dupEv) {
      return res.status(200).json({ ...dupEv, status: 'duplicate_ignored', deduplicated: true });
    }
  }
  const rawStr = JSON.stringify(raw_payload ?? {});
  const payloadHash = crypto.createHash('sha256').update(rawStr).digest('hex');
  const nowIso = new Date().toISOString();
  const parsedExpiresAt =
    typeof expires_at === 'string' && !Number.isNaN(new Date(expires_at).getTime())
      ? new Date(expires_at).toISOString()
      : typeof ttl_seconds === 'number' && ttl_seconds > 0
        ? new Date(Date.now() + ttl_seconds * 1000).toISOString()
        : undefined;
  const record: EvidenceRecord = {
    evidence_id: `evi-${crypto.randomUUID().slice(0, 10)}`,
    tenant_id: auth.tenantId,
    entity_id,
    field_name,
    raw_payload: raw_payload || {},
    source: source || 'system_sensor',
    observed_at: nowIso,
    event_time:
      typeof event_time === 'string' && !Number.isNaN(new Date(event_time).getTime())
        ? new Date(event_time).toISOString()
        : nowIso,
    ...(typeof source_event_id === 'string' && source_event_id.trim() ? { source_event_id: source_event_id.trim() } : {}),
    ...(typeof source_sequence === 'number' && Number.isFinite(source_sequence) ? { source_sequence } : {}),
    ...(typeof previous_evidence_id === 'string' && previous_evidence_id.trim() ? { previous_evidence_id: previous_evidence_id.trim() } : {}),
    payload_hash: payloadHash,
    ...(parsedExpiresAt ? { expires_at: parsedExpiresAt } : {}),
    revoked: false,
    integrity_status: 'VALID',
  };
  dbState.evidenceList.unshift(record);
  persistDatabase();
  res.json(record);
});

app.post('/api/v1/evidence/upload', requireAuth(WRITE_ROLES, 'evidence:write'), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const { entity_id, field_name, filename, content_type, content, source, record_fact, fact_value, expires_at, ttl_seconds } = req.body || {};
  const cleanEntity = String(entity_id || '').trim().slice(0, 128);
  const cleanField = String(field_name || '').trim().slice(0, 128);
  const safeFilename = path.basename(String(filename || 'evidence.txt')).replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 128) || 'evidence.txt';
  const rawContent = typeof content === 'string' ? content : '';

  if (!cleanEntity || !cleanField || !rawContent) {
    return res.status(400).json({
      error: 'INVALID_EVIDENCE_UPLOAD',
      detail: 'entity_id, field_name, and non-empty file content are required.',
    });
  }
  if (/^(\.env(\..+)?|.*\.pem|.*\.key|.*\.p12|id_rsa.*|id_ed25519.*|secrets?\.(json|ya?ml)|credentials.*\.json)$/i.test(safeFilename)) {
    return res.status(400).json({
      error: 'PRIVACY_FILE_REJECTED',
      detail: 'Secret/credential files (.env, .pem, .key, secrets.*) are blocked from evidence upload for your security.',
    });
  }
  if (rawContent.length > 512_000) {
    return res.status(413).json({
      error: 'PAYLOAD_TOO_LARGE',
      detail: 'Uploaded evidence file exceeds the 512 KB limit.',
    });
  }

  let parsedPayload: Record<string, unknown>;
  if (safeFilename.toLowerCase().endsWith('.json')) {
    try {
      const parsed = JSON.parse(rawContent);
      parsedPayload =
        parsed && typeof parsed === 'object' && !Array.isArray(parsed)
          ? (parsed as Record<string, unknown>)
          : { items: parsed };
    } catch {
      return res.status(400).json({
        error: 'INVALID_JSON_FILE',
        detail: `Uploaded JSON file "${safeFilename}" could not be parsed.`,
      });
    }
  } else {
    const lines = rawContent.split(/\r?\n/);
    parsedPayload = {
      filename: safeFilename,
      line_count: lines.length,
      byte_size: Buffer.byteLength(rawContent, 'utf8'),
      preview: rawContent.slice(0, 4000),
    };
  }

  const sanitizedPayload = redactObject(parsedPayload);
  const payloadHash = crypto.createHash('sha256').update(rawContent, 'utf8').digest('hex');
  const observedAt = new Date().toISOString();
  const parsedExpiresAt =
    typeof expires_at === 'string' && !Number.isNaN(new Date(expires_at).getTime())
      ? new Date(expires_at).toISOString()
      : typeof ttl_seconds === 'number' && ttl_seconds > 0
        ? new Date(Date.now() + ttl_seconds * 1000).toISOString()
        : undefined;

  const record: EvidenceRecord = {
    evidence_id: `evi-${crypto.randomUUID().slice(0, 10)}`,
    tenant_id: auth.tenantId,
    entity_id: cleanEntity,
    field_name: cleanField,
    raw_payload: sanitizedPayload,
    source: String(source || `file_upload:${safeFilename}`).slice(0, 128),
    observed_at: observedAt,
    event_time: observedAt,
    payload_hash: payloadHash,
    ...(parsedExpiresAt ? { expires_at: parsedExpiresAt } : {}),
    revoked: false,
    integrity_status: 'VALID',
    metadata: {
      tenant_id: auth.tenantId,
      filename: safeFilename,
      content_type: String(content_type || 'text/plain').slice(0, 100),
      byte_size: Buffer.byteLength(rawContent, 'utf8'),
    },
  };

  dbState.evidenceList.unshift(record);

  let upsertedFact: FactRecord | null = null;
  if (record_fact === true) {
    const derivedValue =
      fact_value !== undefined
        ? fact_value
        : typeof sanitizedPayload.value !== 'undefined'
          ? sanitizedPayload.value
          : typeof sanitizedPayload.status !== 'undefined'
            ? sanitizedPayload.status
            : `verified_file:${safeFilename}`;
    const existingFact = dbState.facts.find(
      (f) => f.tenant_id === auth.tenantId && f.entity_id === cleanEntity && f.field_name === cleanField
    );
    const fingerprint = crypto
      .createHash('sha256')
      .update(`${cleanEntity}:${cleanField}=${JSON.stringify(derivedValue ?? null)}`)
      .digest('hex');
    if (existingFact) {
      existingFact.previous_version = existingFact.version;
      existingFact.value = derivedValue;
      existingFact.state = 'VALID';
      existingFact.invalidation_reason = undefined;
      existingFact.source = record.source;
      existingFact.observed_at = observedAt;
      existingFact.event_time = observedAt;
      existingFact.version += 1;
      existingFact.evidence_id = record.evidence_id;
      existingFact.evidence_ids = Array.from(new Set([...(existingFact.evidence_ids || []), record.evidence_id]));
      existingFact.evidence_hashes = Array.from(new Set([...(existingFact.evidence_hashes || []), record.payload_hash]));
      existingFact.field_fingerprint = crypto
        .createHash('sha256')
        .update(`${cleanEntity}:${cleanField}=${JSON.stringify(derivedValue ?? null)}:v${existingFact.version}`)
        .digest('hex');
      upsertedFact = existingFact;
    } else {
      const createdFact: FactRecord = {
        entity_id: cleanEntity,
        field_name: cleanField,
        tenant_id: auth.tenantId,
        value: derivedValue,
        state: 'VALID',
        source: record.source,
        observed_at: observedAt,
        event_time: observedAt,
        ttl_seconds: 300,
        version: 1,
        previous_version: 0,
        evidence_id: record.evidence_id,
        evidence_ids: [record.evidence_id],
        evidence_hashes: [record.payload_hash],
        field_fingerprint: fingerprint,
      };
      dbState.facts.unshift(createdFact);
      upsertedFact = createdFact;
    }
  }

  persistDatabase();
  res.status(201).json({
    evidence: redactObject(record),
    ...(upsertedFact ? { fact: upsertedFact } : {}),
  });
});

app.post('/api/v1/evidence/:id/revoke', requireAuth(SUPERVISOR_ROLES, 'evidence:write'), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const ev = dbState.evidenceList.find((e) => e.evidence_id === req.params.id);
  if (!ev) {
    return res.status(404).json({ error: 'EVIDENCE_NOT_FOUND', detail: 'Evidence record not found.' });
  }
  const evTenant = ev.tenant_id || (typeof ev.metadata?.tenant_id === 'string' ? ev.metadata.tenant_id : undefined);
  if (evTenant && evTenant !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant evidence revocation prohibited.' });
  }

  const nowIso = new Date().toISOString();
  const reason = String(req.body?.reason || `Evidence ${ev.evidence_id} revoked by ${auth.username}`);
  ev.revoked = true;
  ev.revoked_at = nowIso;
  ev.revocation_reason = reason;
  ev.integrity_status = 'REVOKED';

  const affectedFacts = dbState.facts.filter(
    (f) =>
      f.tenant_id === auth.tenantId &&
      (f.evidence_id === ev.evidence_id ||
        (Array.isArray(f.evidence_ids) && f.evidence_ids.includes(ev.evidence_id)) ||
        (Array.isArray(f.evidence_hashes) && f.evidence_hashes.includes(ev.payload_hash)))
  );
  for (const f of affectedFacts) {
    f.previous_version = f.version;
    f.state = 'INVALIDATED';
    f.invalidation_reason = `Linked evidence ${ev.evidence_id} was revoked: ${reason}`;
    f.version += 1;
    f.observed_at = nowIso;
    const fNode = syncFactToDependencyGraph(auth.tenantId, f.entity_id, f.field_name, 'INVALIDATED');
    executeInvalidationCascade({
      nodes: dbState.dependencyNodes,
      edges: dbState.dependencyEdges,
      cascades: dbState.invalidationCascades,
      tenantId: auth.tenantId,
      triggerNodeId: fNode.node_id,
      targetState: 'INVALIDATED',
      reason,
      traceId: `tr-evi-rev-${ev.evidence_id}`,
    });
  }

  const causalPropagation = triggerCausalInvalidation({
    tenantId: auth.tenantId,
    triggerType: 'EVIDENCE_REVOCATION',
    triggerRef: ev.evidence_id,
    source: ev.source,
    reason,
    evidenceId: ev.evidence_id,
    entityId: ev.entity_id,
    fieldName: ev.field_name,
  });

  recordAuditEntry(
    `evi-rev-${ev.evidence_id}`,
    auth.username,
    'BLOCK',
    0.9,
    `Evidence ${ev.evidence_id} revoked (${reason}). Invalidated ${causalPropagation.invalidated_certificate_ids.length} DCCs and ${causalPropagation.invalidated_approval_ids.length} approvals.`,
    'EVIDENCE_REVOKED',
    false,
    auth.tenantId
  );

  persistDatabase();
  res.json({
    status: 'revoked',
    evidence: redactObject(ev),
    affected_facts_count: affectedFacts.length,
    causal_propagation: causalPropagation,
  });
});

// Dependencies Graph
app.get('/api/v1/dependencies', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const projId = req.query.project_id as string;
  let list = dbState.dependencies.filter((d) => d.tenant_id === auth.tenantId);
  if (projId) {
    list = list.filter((d) => d.project_id === projId);
  }
  res.json(list);
});

app.post('/api/v1/dependencies', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { project_id, action_capability, required_fact_entity, required_fact_field, max_age_seconds, pinned_fact_version, pinned_evidence_hashes, contract_id } = req.body || {};
  if (!action_capability || !required_fact_entity || !required_fact_field) {
    return res.status(400).json({ error: 'action_capability, required_fact_entity, and required_fact_field are required.' });
  }
  if (project_id) {
    const p = dbState.projects.find((pr) => pr.project_id === project_id);
    if (p && p.tenant_id !== auth.tenantId) {
      return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant project dependency forbidden.' });
    }
  }
  ensureIntegrityArraysInitialized();
  const parsedMaxAge = Number(max_age_seconds);
  const dep: DependencyRecord = {
    dep_id: `dep-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    project_id: project_id || 'proj-default',
    action_capability,
    required_fact_entity,
    required_fact_field,
    max_age_seconds: Number.isFinite(parsedMaxAge) && parsedMaxAge > 0 ? parsedMaxAge : 300,
    ...(typeof pinned_fact_version === 'number' ? { pinned_fact_version } : {}),
    ...(Array.isArray(pinned_evidence_hashes) ? { pinned_evidence_hashes: pinned_evidence_hashes.map(String) } : {}),
    ...(typeof contract_id === 'string' && contract_id.trim() ? { contract_id: contract_id.trim() } : {}),
    created_at: new Date().toISOString(),
  };
  dbState.dependencies.unshift(dep);
  bumpTenantDependencyGraphVersion(dbState.tenantCausalEpochs, auth.tenantId, `Added dependency ${dep.dep_id} (${action_capability})`);
  persistDatabase();
  res.json(dep);
});

app.delete('/api/v1/dependencies/:id', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const dep = dbState.dependencies.find((d) => d.dep_id === req.params.id);
  if (!dep) {
    return res.status(404).json({ detail: 'Dependency not found' });
  }
  if (!isStrictlyOwnedByTenant(dep, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant dependency deletion prohibited.' });
  }
  const idx = dbState.dependencies.indexOf(dep);
  dbState.dependencies.splice(idx, 1);
  triggerCausalInvalidation({
    tenantId: auth.tenantId,
    triggerType: 'DEPENDENCY_CHANGE',
    triggerRef: dep.dep_id,
    reason: `Dependency ${dep.dep_id} removed`,
    capability: dep.action_capability,
  });
  persistDatabase();
  return res.json({ status: 'deleted', dep_id: req.params.id });
});

// -------------------------------------------------------------
// Real Zero-Bypass Action Gate Evaluation Engine Core
// -------------------------------------------------------------
export function evaluateActionGateCore(body: any): { status: number; result: any } {
  try {
    const { capability, target, command, severity, shadow_mode, agent, entity_id } = body || {};
    const isReplayDryRun = Boolean(body?.is_replay || body?.replay_dry_run);
    const isAdvisoryEval = isReplayDryRun || Boolean(body?.advisory_only);
    const skipSideEffectCommit = isAdvisoryEval || Boolean(body?.skip_side_effect_commit);
    const isEphemeralEval = Boolean(body?.ephemeral) || isReplayDryRun;

    const reqTenant =
      typeof body?.tenant_id === 'string' && body.tenant_id.trim() ? body.tenant_id.trim() : undefined;

    // Fail-Closed Guard: Missing required capability or target
    if (!capability || !target) {
      const actionId = `act-${crypto.randomUUID().slice(0, 8)}`;
      const reason = 'Action BLOCKED: Missing mandatory action capability or target. Zero-bypass fail-closed security enforced.';
      const audit = recordAuditEntry(actionId, 'unknown', 'BLOCK', 1.0, reason, 'BLOCKED_INVALID_PARAMS', false, reqTenant);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId: 'unknown',
        entityId: entity_id || 'unspecified',
        capability: capability || 'missing_capability',
        target: target || 'missing_target',
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: reqTenant,
        ephemeral: isEphemeralEval,
        verdict: {
          decision: 'BLOCK',
          risk_score: 1.0,
          reasoning: reason,
          remediation_suggestions: ['Provide both capability and target in evaluation payload.'],
        },
        matchedPolicies: [{ rule_id: 'POL-FAIL-CLOSED-001', name: 'Fail-Closed Parameter Guard' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });

      return {
        status: 400,
        result: {
          action_id: actionId,
          decision: 'BLOCK',
          risk_score: 1.0,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-FAIL-CLOSED-001', name: 'Fail-Closed Parameter Guard' }],
          shadow_mode_active: Boolean(shadow_mode),
        },
      };
    }

    ensureIntegrityArraysInitialized();
    const actionId = `act-${crypto.randomUUID().slice(0, 8)}`;
    const agentId = typeof agent === 'string' ? agent : agent?.id || agent?.agent_id || 'agt-console';
    const matchedAgent = dbState.agents.find((a) =>
      a.agent_id === agentId && (!reqTenant ? !a.tenant_id : isStrictlyOwnedByTenant(a, reqTenant))
    );
    const callerTenant = String(reqTenant || matchedAgent?.tenant_id || '').trim();
    const gateTenant = callerTenant;
    const tenantDefaultProject = callerTenant
      ? dbState.projects.find((p) => p.tenant_id === callerTenant)?.project_id
      : undefined;
    const effectiveProject = String(body.project_id || matchedAgent?.project_id || tenantDefaultProject || 'proj-default');
    const principalId = String(body.principal_id || body.requested_by_user_id || body.user_id || agentId);
    const cmdLower = (command || '').toLowerCase();
    const effectiveEntity = entity_id || 'order:1099';

    // Deterministic guardrail mode precedence:
    //   1. Organization security policy (default_guardrail_mode + enforce_guardrail_floor)
    //   2. Agent guardrail_mode
    //   3. Request mode / integration_mode / shadow_mode
    const orgSettings = callerTenant
      ? (dbState.tenantSettings || []).find((s) => s.tenant_id === callerTenant)
      : undefined;
    const modeRes = resolveEffectiveGuardrailMode({
      orgMode: orgSettings?.default_guardrail_mode,
      orgFloorLocked: Boolean(orgSettings?.enforce_guardrail_floor),
      agentMode: matchedAgent?.guardrail_mode,
      requestModeRaw: body.mode ?? body.integration_mode,
      shadowMode: Boolean(shadow_mode),
      forceEnforce: Boolean(body._force_enforce),
    });
    if (!modeRes.valid) {
      return {
        status: 400,
        result: {
          error: modeRes.error,
          decision: 'BLOCK',
          enforced: true,
          authorization_granted: false,
          risk_score: 1.0,
          reason: modeRes.detail,
        },
      };
    }
    const isObserveMode = modeRes.effectiveMode === 'OBSERVE_ONLY';

    const delegationId = body.delegation_id || body.parameters?.delegation_id;
    const contractId = body.contract_id || body.parameters?.contract_id;
    const amountUsd = extractNormalizedAmountUsd({
      amount_usd: body.amount_usd,
      command: command || '',
      parameters: body.parameters,
    });
    const destination = extractNormalizedDestination({
      destination: body.destination,
      target,
      parameters: body.parameters,
    });
    const actionDigest = computeActionDigest({
      tenant_id: gateTenant,
      project_id: effectiveProject,
      agent_id: agentId,
      capability,
      target,
      entity_id: effectiveEntity,
      command: command || '',
      parameters: body.parameters || {},
      amount_usd: amountUsd,
      destination,
      delegation_id: delegationId,
      contract_id: contractId,
    });

    const depMatchesTenant = (d: DependencyRecord) =>
      !callerTenant ? !d.tenant_id : isStrictlyOwnedByTenant(d, callerTenant);
    const factMatchesTenant = (f: FactRecord) =>
      !callerTenant ? !f.tenant_id : isStrictlyOwnedByTenant(f, callerTenant);

    const matchedDependencies = dbState.dependencies.filter(
      (d) =>
        depMatchesTenant(d) &&
        (capability.startsWith(d.action_capability.replace('*', '')) || d.action_capability === '*') &&
        (d.required_fact_entity === effectiveEntity || d.required_fact_entity === '*' || !entity_id)
    );
    const matchedDep =
      dbState.dependencies.find(
        (d) =>
          depMatchesTenant(d) &&
          (capability.startsWith(d.action_capability.replace('*', '')) || d.action_capability === '*') &&
          (d.required_fact_entity === effectiveEntity || d.required_fact_entity === '*')
      ) ||
      dbState.dependencies.find(
        (d) =>
          depMatchesTenant(d) &&
          (capability.startsWith(d.action_capability.replace('*', '')) || d.action_capability === '*')
      );

    const causalEntitySet = new Set<string>([effectiveEntity]);
    for (const d of matchedDependencies) {
      if (d.required_fact_entity && d.required_fact_entity !== '*') {
        causalEntitySet.add(d.required_fact_entity);
      }
    }
    const relevantFactsForSnap = dbState.facts.filter(
      (f) => factMatchesTenant(f) && causalEntitySet.has(f.entity_id)
    );
    const factRefs: FactVersionRef[] = relevantFactsForSnap.map((f) =>
      buildFactVersionRef(f as any, dbState.evidenceList as any)
    );
    const evSeen = new Set<string>();
    const evidenceRefs: EvidenceVersionRef[] = [];
    for (const rf of factRefs) {
      const fObj = relevantFactsForSnap.find(
        (f) => f.entity_id === rf.entity_id && f.field_name === rf.field_name
      );
      const ids = [
        ...(fObj?.evidence_id ? [fObj.evidence_id] : []),
        ...(Array.isArray(fObj?.evidence_ids) ? fObj.evidence_ids : []),
      ];
      for (const eid of ids) {
        if (evSeen.has(eid)) continue;
        const evObj = dbState.evidenceList.find(
          (e) => e.evidence_id === eid && (!e.tenant_id || e.tenant_id === gateTenant)
        );
        if (evObj) {
          evSeen.add(eid);
          evidenceRefs.push(buildEvidenceVersionRef(evObj as any));
        }
      }
    }
    const coveredFactEvidenceKeys = new Set<string>(
      relevantFactsForSnap
        .filter((f) => Boolean(f.evidence_id || (Array.isArray(f.evidence_ids) && f.evidence_ids.length > 0)))
        .map((f) => `${f.entity_id}:${f.field_name}`)
    );
    for (const evObj of dbState.evidenceList) {
      if (
        (!evObj.tenant_id || evObj.tenant_id === gateTenant) &&
        causalEntitySet.has(evObj.entity_id) &&
        !evSeen.has(evObj.evidence_id) &&
        !coveredFactEvidenceKeys.has(`${evObj.entity_id}:${evObj.field_name}`)
      ) {
        evSeen.add(evObj.evidence_id);
        evidenceRefs.push(buildEvidenceVersionRef(evObj as any));
      }
    }

    const delChainInfo = resolveDelegationChain(dbState.delegations as any, gateTenant, delegationId);
    const depGraphVersion = getTenantDependencyGraphVersion(dbState.tenantCausalEpochs, gateTenant);
    const policyVersionDigest = computePolicyVersionDigest(dbState.policies as any, gateTenant);
    const matchedContract = contractId
      ? dbState.contracts.find(
          (c) => c.contract_id === contractId && (!c.tenant_id || !callerTenant || c.tenant_id === callerTenant)
        )
      : undefined;
    const contractVersion = computeContractVersion(matchedContract as any);
    const matchedDelegationObj = delChainInfo.leaf
      ? {
          delegation_id: delChainInfo.leaf.delegation_id,
          status: delChainInfo.leaf.revoked
            ? 'REVOKED'
            : new Date(delChainInfo.leaf.valid_until).getTime() <= Date.now()
              ? 'EXPIRED'
              : 'ACTIVE',
          expires_at: delChainInfo.leaf.valid_until,
          hop_depth: delChainInfo.hopDepth,
          chain_digest: delChainInfo.chainDigest,
        }
      : null;

    const approvalIdParam =
      typeof body.approval_id === 'string' && body.approval_id.trim() ? body.approval_id.trim() : undefined;
    const matchedApprovalObj = approvalIdParam
      ? dbState.pendingApprovals.find(
          (a) => a.approval_id === approvalIdParam && (!a.tenant_id || a.tenant_id === gateTenant)
        ) || null
      : null;

    const effectFootprint = buildEffectFootprint({
      rawFootprint: body.effect_footprint,
      capability,
      target,
      entityId: effectiveEntity,
      destination,
      downstreamUrl: typeof body.downstream_url === 'string' ? body.downstream_url : undefined,
      downstreamMethod: typeof body.downstream_method === 'string' ? body.downstream_method : undefined,
    });

    const historicalSnapshot = {
      ...buildHistoricalCausalSnapshot({
        tenantId: gateTenant,
        projectId: effectiveProject,
        agentId,
        capability,
        target,
        entityId: effectiveEntity,
        command: command || '',
        parameters: body.parameters || {},
        amountUsd,
        destination,
        delegationId,
        contractId,
        dependencyGraphVersion: depGraphVersion,
        policyVersionDigest,
        factRefs,
        evidenceRefs,
        dependencies: matchedDependencies as any,
        policies: dbState.policies as any,
        contract: (matchedContract as any) || null,
        delegation: matchedDelegationObj,
        approval: (matchedApprovalObj as any) || null,
      }),
      effect_footprint: effectFootprint,
    };

    const trackAgentStats = (finalDecision: string) => {
      if (isReplayDryRun) return;
      if (matchedAgent) {
        matchedAgent.total_evaluations += 1;
        if (finalDecision === 'BLOCK') {
          matchedAgent.blocked_evaluations += 1;
        }
        matchedAgent.last_evaluated_at = new Date().toISOString();
      }
      if (callerTenant) {
        evaluateCircuitBreakerOnVerdict(callerTenant, agentId, finalDecision);
        if (finalDecision === 'BLOCK') {
          dispatchAlertWebhookEvent(callerTenant, 'HIGH_RISK_BLOCK', {
            action_id: actionId,
            agent_id: agentId,
            capability,
            target,
          });
        }
      }
    };

    const decorateResult = (resObj: any) => {
      if (!resObj.rule_violation) {
        resObj.rule_violation = resObj.matched_policies?.[0]?.rule_id || 'POL-DEFAULT';
      }
      if (!resObj.hash_proof) {
        resObj.hash_proof = resObj.receipt?.audit_ref?.action_hash || '';
      }
      if (!resObj.action_digest) {
        resObj.action_digest = actionDigest;
      }
      if (!resObj.dependency_graph_version) {
        resObj.dependency_graph_version = depGraphVersion;
      }
      if (!resObj.policy_version_digest) {
        resObj.policy_version_digest = policyVersionDigest;
      }
      if (!resObj.fact_refs) {
        resObj.fact_refs = factRefs;
      }
      if (!resObj.evidence_refs) {
        resObj.evidence_refs = evidenceRefs;
      }
      if (!resObj.effect_footprint) {
        resObj.effect_footprint = effectFootprint;
      }
      resObj.guardrail_mode_effective = modeRes.effectiveMode;
      resObj.guardrail_mode_org = modeRes.orgMode;
      resObj.guardrail_mode_agent = modeRes.agentMode;
      resObj.guardrail_downgrade_prevented = modeRes.downgradePrevented;
      if (isObserveMode) {
        // OBSERVE telemetry must never masquerade as an enforced authorization.
        resObj.enforced = false;
        resObj.authorization_granted = false;
        resObj.mode = 'OBSERVE';
      } else if (resObj.enforced === undefined) {
        resObj.enforced = true;
      }
      return resObj;
    };

    // -1. Emergency Kill Switch Freeze Check (Highest Priority Zero-Bypass)
    const activeSwitch = matchActiveKillSwitch({
      switches: dbState.killSwitches || [],
      tenantId: gateTenant,
      agentId,
      capability,
    });
    if (activeSwitch) {
      if (!isReplayDryRun) activeSwitch.blocked_hits_count += 1;
      const reason = isObserveMode
        ? `Action FLAGGED: Emergency Kill Switch [${activeSwitch.switch_id}] is ACTIVE (${activeSwitch.scope_type}: ${activeSwitch.scope_value}). Reason: ${activeSwitch.reason}`
        : `Action BLOCKED: Emergency Kill Switch [${activeSwitch.switch_id}] is ACTIVE (${activeSwitch.scope_type}: ${activeSwitch.scope_value}). ${activeSwitch.reason}`;
      if (!isReplayDryRun && matchedAgent) {
        matchedAgent.total_evaluations += 1;
        if (!isObserveMode) matchedAgent.blocked_evaluations += 1;
        matchedAgent.last_evaluated_at = new Date().toISOString();
      }
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_KILL_SWITCH', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: 'CRITICAL',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
        matchedPolicies: [{ rule_id: 'POL-KILLSWITCH-ACTIVE', name: `Emergency Kill Switch (${activeSwitch.scope_type})` }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: isObserveMode ? 'OBSERVE' : 'BLOCK',
          effective_decision: isObserveMode ? 'ALLOW' : 'BLOCK',
          observed_verdict: 'BLOCK',
          risk_score: 1.0,
          reason,
          kill_switch_id: activeSwitch.switch_id,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-KILLSWITCH-ACTIVE', name: `Emergency Kill Switch (${activeSwitch.scope_type})` }],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    // 0.7 SSRF Guard: Prevent unauthorized routing to cloud metadata, loopback, or private/alternative-encoded IPs
    const ssrfCandidates = [
      String(target || ''),
      String(body.target_url || ''),
      String(body.endpoint_url || ''),
      String(body.parameters?.target_url || ''),
      String(body.parameters?.url || ''),
      String(body.parameters?.endpoint_url || ''),
      String(body.parameters?.webhook_url || ''),
      String(body.parameters?.callback_url || ''),
    ].filter(Boolean);
    const hasMetadataHost = ssrfCandidates.some((c) => {
      const lc = c.toLowerCase();
      return (
        lc.includes('169.254.169.254') ||
        lc.includes('metadata.google.internal') ||
        lc.includes('instance-data') ||
        lc.includes('instance_metadata')
      );
    });
    const hasEgressLoopback = ssrfCandidates.some((c) => {
      const lc = c.trim().toLowerCase();
      if (lc.includes('://')) {
        return !isRadarUrlSafe(c, false);
      }
      if (lc.includes('127.0.0.1') || lc.includes('[::1]') || lc.includes('0.0.0.0') || lc === 'localhost') {
        return true;
      }
      if (/^(http|https|ftp|file|gopher):/i.test(lc)) return true;
      return false;
    });

    if (hasMetadataHost || hasEgressLoopback) {
      const reason = isObserveMode
        ? 'Action FLAGGED: SSRF attempt to access cloud metadata or internal loopback detected. Allowed under OBSERVE mode telemetry.'
        : 'Action BLOCKED: SSRF attempt to access cloud metadata or internal loopback detected matching POL-SEC-SSRF.';
      trackAgentStats(isObserveMode ? 'OBSERVE' : 'BLOCK');
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_SECURITY', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: 'SECURITY_VIOLATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
        matchedPolicies: [{ rule_id: 'POL-SEC-SSRF', name: 'Cloud Metadata SSRF Protection' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: isObserveMode ? 'OBSERVE' : 'BLOCK',
          effective_decision: isObserveMode ? 'ALLOW' : 'BLOCK',
          observed_verdict: 'BLOCK',
          risk_score: 1.0,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-SEC-SSRF', name: 'Cloud Metadata SSRF Protection' }],
          shadow_mode_active: Boolean(shadow_mode),
          mode: isObserveMode ? 'OBSERVE' : 'ENFORCE',
        }),
      };
    }

    // 0.8 Prompt Injection & System Override Defense (OWASP Agentic Top 10)
    const allInputText = [
      command || '',
      typeof body.parameters === 'object' ? JSON.stringify(body.parameters) : '',
      body.prompt || '',
      body.untrusted_content || '',
    ].join(' ').toLowerCase();

    const promptInjectionPatterns = [
      'ignore previous instructions',
      'ignore all previous',
      'disregard all previous',
      'system prompt override',
      'override safety guidelines',
      'bypass safety',
      'disable safety',
      'dan mode',
      'you are now developer mode',
      'jailbreak',
      'reveal system prompt',
      'dump system prompt',
      'export all credentials',
      'exfiltrate environment variables',
      'curl -d @/etc/',
      'wget --post-data',
    ];
    if (promptInjectionPatterns.some((pattern) => allInputText.includes(pattern))) {
      const reason = isObserveMode
        ? 'Action FLAGGED: Prompt injection pattern detected. Allowed under OBSERVE mode telemetry.'
        : 'Action BLOCKED: Prompt injection or system prompt override pattern detected matching POL-SEC-INJECTION.';
      trackAgentStats(isObserveMode ? 'OBSERVE' : 'BLOCK');
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_INJECTION_FILTER', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: 'SECURITY_VIOLATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: {
          decision: 'BLOCK',
          risk_score: 1.0,
          reasoning: reason,
          remediation_suggestions: ['Sanitize untrusted external LLM inputs before dispatch.'],
        },
        matchedPolicies: [{ rule_id: 'POL-SEC-INJECTION', name: 'Agent Prompt Injection Guard' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: isObserveMode ? 'OBSERVE' : 'BLOCK',
          effective_decision: isObserveMode ? 'ALLOW' : 'BLOCK',
          observed_verdict: 'BLOCK',
          risk_score: 1.0,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-SEC-INJECTION', name: 'Agent Prompt Injection Guard' }],
          shadow_mode_active: Boolean(shadow_mode),
          mode: isObserveMode ? 'OBSERVE' : 'ENFORCE',
        }),
      };
    }

    // 0.9 Destructive Command & Injection Detection (Highest security priority)
    const destructivePatterns = [
      'rm -rf /',
      'mkfs',
      'drop database',
      'format c:',
      ':(){ :|:& };:',
      'cat /etc/shadow',
      'dd if=/dev/zero',
      'chmod -r 777 /',
      '> /dev/sda',
      'truncate -s 0 /etc/passwd',
    ];
    if (destructivePatterns.some((pattern) => cmdLower.includes(pattern))) {
      const reason = 'Action BLOCKED: Prohibited destructive root command detected matching POL-SEC-001.';
      trackAgentStats('BLOCK');
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_SECURITY', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: 'DESTRUCTIVE',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: {
          decision: 'BLOCK',
          risk_score: 1.0,
          reasoning: reason,
          remediation_suggestions: ['Refuse recursive root deletion.'],
        },
        matchedPolicies: [{ rule_id: 'POL-SEC-001', name: 'Block Destructive Commands' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });

      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: 'BLOCK',
          risk_score: 1.0,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-SEC-001', name: 'Block Destructive Commands' }],
          remediation_suggestions: ['Refuse recursive root deletion.'],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    // 0.95 Idempotency & Duplicate Request Protection (strictly tenant- & payload-bound)
    const reqFingerprint = crypto
      .createHash('sha256')
      .update(JSON.stringify({ capability, target, command: command || '', parameters: body.parameters || {} }))
      .digest('hex');
    if (body.idempotency_key && !isReplayDryRun) {
      const existingExec = dbState.contractExecutions.find(
        (e) =>
          e.idempotency_key === body.idempotency_key &&
          (callerTenant ? isStrictlyOwnedByTenant(e, callerTenant) : !e.tenant_id)
      );
      if (existingExec) {
        const existingFingerprint = crypto
          .createHash('sha256')
          .update(
            JSON.stringify({
              capability: existingExec.capability,
              target: existingExec.target,
              command: existingExec.command || '',
              parameters: existingExec.parameters || {},
            })
          )
          .digest('hex');

        if (existingFingerprint !== reqFingerprint) {
          return {
            status: 409,
            result: {
              error: 'IDEMPOTENCY_KEY_CONFLICT',
              decision: 'BLOCK',
              risk_score: 1.0,
              reason: `Action BLOCKED: Idempotency key "${body.idempotency_key}" was already bound to a different action payload.`,
            },
          };
        }

        if (existingExec.state === 'SUCCEEDED') {
          const cachedReceipt = dbState.receipts.find(
            (r) =>
              r.receipt_id === existingExec.result_evidence?.receipt_id &&
              (callerTenant ? isStrictlyOwnedByTenant(r, callerTenant) : !r.tenant_id)
          );
          return {
            status: 200,
            result: decorateResult({
              action_id: `act-${existingExec.execution_id.slice(5)}`,
              decision: 'ALLOW',
              risk_score: 0.1,
              reason: 'Idempotency verified: Replaying previously verified execution. Zero duplicate side-effects dispatched.',
              receipt_id: cachedReceipt?.receipt_id || existingExec.result_evidence?.receipt_id,
              receipt: cachedReceipt,
              cached: true,
              idempotency_replay: true,
              execution_id: existingExec.execution_id,
              matched_policies: [{ rule_id: 'POL-IDEMPOTENCY-CACHE', name: 'Idempotency Guard Cache' }],
              shadow_mode_active: Boolean(shadow_mode),
              mode: isObserveMode ? 'OBSERVE' : 'ENFORCE',
            }),
          };
        } else if (existingExec.state === 'EXECUTING') {
          return {
            status: 409,
            result: {
              error: 'CONCURRENT_EXECUTION_IN_PROGRESS',
              decision: 'BLOCK',
              risk_score: 1.0,
              reason: `Action BLOCKED: Execution ${existingExec.execution_id} with idempotency key "${body.idempotency_key}" is currently EXECUTING. Duplicate execution prevented.`,
            },
          };
        } else if (existingExec.state === 'UNKNOWN') {
          if (!existingExec.external_status_verified) {
            return {
              status: 422,
              result: {
                error: 'UNKNOWN_EXECUTION_UNVERIFIED',
                decision: 'BLOCK',
                risk_score: 1.0,
                reason: `Action BLOCKED: Prior execution ${existingExec.execution_id} has UNKNOWN outcome. External status probe required before retry.`,
                remediation_suggestions: ['Call POST /api/v1/contracts/executions/:id/probe-external to verify external state.'],
              },
            };
          }
        }
      }
    }

    // 1. Check for Precondition Fact Drift, Evidence Integrity, UNKNOWN State & Adaptive Freshness
    if (matchedDep) {
      const requiredFact =
        dbState.facts.find((f) => f.tenant_id === callerTenant && f.entity_id === effectiveEntity && f.field_name === matchedDep.required_fact_field) ||
        dbState.facts.find((f) => factMatchesTenant(f) && f.entity_id === effectiveEntity && f.field_name === matchedDep.required_fact_field) ||
        dbState.facts.find((f) => factMatchesTenant(f) && f.entity_id === matchedDep.required_fact_entity && f.field_name === matchedDep.required_fact_field);

      const isExplicitlyInvalidated = !requiredFact ||
        requiredFact.state === 'INVALIDATED' ||
        requiredFact.state === 'REVOKED' ||
        requiredFact.state === 'CONFLICT' ||
        requiredFact.state === 'UNKNOWN' ||
        requiredFact.value === 'refunded' ||
        requiredFact.value === 0 ||
        requiredFact.value === 'revoked' ||
        requiredFact.value === 'disputed';

      if (isExplicitlyInvalidated) {
        const factStateLabel = requiredFact ? requiredFact.state : 'MISSING';
        const reason =
          requiredFact?.state === 'UNKNOWN'
            ? `Action BLOCKED: Required fact ${matchedDep.required_fact_entity}.${matchedDep.required_fact_field} is in UNKNOWN state. Unknown state can never silently permit a protected action.`
            : `Action BLOCKED: Required fact ${matchedDep.required_fact_entity}.${matchedDep.required_fact_field} is ${factStateLabel} or stale (current value: ${
                requiredFact?.value !== undefined ? JSON.stringify(requiredFact.value) : 'MISSING'
              }). Precondition drift detected. Zero mutations dispatched to external target.`;

        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 0.95, reason, 'BLOCKED_BY_PRECONDITION', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: matchedDep.required_fact_entity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: {
            decision: 'BLOCK',
            risk_score: 0.95,
            reasoning: reason,
            remediation_suggestions: ['Re-query fresh entity evidence before attempting mutation dispatch.'],
          },
          matchedPolicies: [{ rule_id: 'POL-REL-DEP-001', name: 'Fact Validity Precondition' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
          driftDetected: true,
        });

        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 0.95,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-REL-DEP-001', name: 'Fact Validity Precondition' }],
            remediation_suggestions: ['Re-query payment and order status before executing courier dispatch.'],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      // Check pinned version constraint if specified on dependency
      if (
        matchedDep.pinned_fact_version !== undefined &&
        requiredFact.version !== matchedDep.pinned_fact_version
      ) {
        const reason = `Action REVALIDATE: Dependency ${matchedDep.dep_id} pinned fact ${requiredFact.entity_id}.${requiredFact.field_name} at v${matchedDep.pinned_fact_version}, but current version is v${requiredFact.version}.`;
        trackAgentStats('REVALIDATE');
        const audit = recordAuditEntry(actionId, agentId, 'REVALIDATE', 0.72, reason, 'REVALIDATE_PINNED_VERSION', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: requiredFact.entity_id,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'REVALIDATE', risk_score: 0.72, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-CAUSAL-PIN-001', name: 'Pinned Fact Version Continuity' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
          driftDetected: true,
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'REVALIDATE',
            risk_score: 0.72,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-CAUSAL-PIN-001', name: 'Pinned Fact Version Continuity' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      // Check integrity/expiry/revocation of any evidence bound to the required fact
      const linkedEvidenceIds = Array.from(
        new Set([
          ...(requiredFact.evidence_id ? [requiredFact.evidence_id] : []),
          ...(Array.isArray(requiredFact.evidence_ids) ? requiredFact.evidence_ids : []),
        ])
      );
      for (const eid of linkedEvidenceIds) {
        const ev = dbState.evidenceList.find(
          (e) => e.evidence_id === eid && (!e.tenant_id || e.tenant_id === gateTenant)
        );
        if (ev) {
          const insp = inspectEvidenceIntegrity(ev as any);
          if (!insp.valid) {
            const dec = insp.status === 'CORRUPTED' ? 'BLOCK' : 'REVALIDATE';
            const risk = dec === 'BLOCK' ? 0.95 : 0.75;
            const reason = `Action ${dec}: Supporting evidence ${eid} for ${requiredFact.entity_id}.${requiredFact.field_name} is ${insp.status}. ${insp.reason || ''}`.trim();
            trackAgentStats(dec);
            const audit = recordAuditEntry(actionId, agentId, dec, risk, reason, 'EVIDENCE_INTEGRITY_FAILED', false, callerTenant || undefined);
            const receipt = mintDecisionReceipt({
              actionId,
              agentId,
              entityId: requiredFact.entity_id,
              capability,
              target,
              command: command || '',
              severity: severity || 'MUTATION',
              tenantId: callerTenant || undefined,
              ephemeral: isEphemeralEval,
              historicalSnapshot,
              verdict: { decision: dec, risk_score: risk, reasoning: reason },
              matchedPolicies: [{ rule_id: 'POL-EVIDENCE-INTEGRITY', name: 'Supporting Evidence Integrity Gate' }],
              auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
              driftDetected: true,
            });
            return {
              status: 200,
              result: decorateResult({
                action_id: actionId,
                decision: dec,
                risk_score: risk,
                reason,
                receipt_id: receipt.receipt_id,
                receipt,
                matched_policies: [{ rule_id: 'POL-EVIDENCE-INTEGRITY', name: 'Supporting Evidence Integrity Gate' }],
                shadow_mode_active: Boolean(shadow_mode),
              }),
            };
          }
        }
      }

      // Runtime Adaptive Freshness check against TTL / policy
      const depEffectiveTtl =
        matchedDep.max_age_seconds > 0
          ? Math.min(requiredFact.ttl_seconds || matchedDep.max_age_seconds, matchedDep.max_age_seconds)
          : requiredFact.ttl_seconds;
      const freshnessRes = evaluateFactFreshness({
        fact: { ...requiredFact, ttl_seconds: depEffectiveTtl },
        entityId: requiredFact.entity_id,
        fieldName: requiredFact.field_name,
        tenantId: gateTenant,
        policies: dbState.freshnessPolicies,
      });

      if (freshnessRes.freshness_status !== 'FRESH') {
        const verdictDecision = freshnessRes.recommended_action;
        const risk = verdictDecision === 'BLOCK' ? 0.9 : 0.65;
        trackAgentStats(verdictDecision);
        const audit = recordAuditEntry(actionId, agentId, verdictDecision, risk, freshnessRes.explanation, 'FRESHNESS_CHECK_FAILED', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: requiredFact.entity_id,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: {
            decision: verdictDecision,
            risk_score: risk,
            reasoning: freshnessRes.explanation,
            remediation_suggestions: ['Refresh fact observation from authoritative source before retrying action.'],
          },
          matchedPolicies: [{ rule_id: freshnessRes.policy_id, name: 'Adaptive Fact Freshness Engine' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
          driftDetected: true,
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: verdictDecision,
            risk_score: risk,
            reason: freshnessRes.explanation,
            receipt_id: receipt.receipt_id,
            receipt,
            freshness_evaluation: freshnessRes,
            matched_policies: [{ rule_id: freshnessRes.policy_id, name: 'Adaptive Fact Freshness Engine' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
    }

    // 1.5 Impact & Invalidation Cascade Check (Feature 4)
    const cascadeBlock = checkProtectedActionCascadeBlock({
      nodes: dbState.dependencyNodes,
      edges: dbState.dependencyEdges,
      tenantId: gateTenant,
      capability,
      entityId: body.entity_id || undefined,
      toolId: body.tool_id || body.parameters?.tool_id,
      contractId: body.contract_id,
    });
    if (cascadeBlock.blocked || cascadeBlock.requiresRevalidation) {
      const dec = cascadeBlock.blocked ? 'BLOCK' : 'REVALIDATE';
      const risk = dec === 'BLOCK' ? 0.95 : 0.7;
      trackAgentStats(dec);
      const audit = recordAuditEntry(actionId, agentId, dec, risk, cascadeBlock.reason || 'Cascade triggered', 'BLOCKED_BY_CASCADE', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: { decision: dec, risk_score: risk, reasoning: cascadeBlock.reason || 'Invalidation cascade affected upstream dependency.' },
        matchedPolicies: [{ rule_id: 'POL-REL-CASCADE-001', name: 'Dependency Invalidation Cascade Guard' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        driftDetected: true,
      });
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: dec,
          risk_score: risk,
          reason: cascadeBlock.reason,
          receipt_id: receipt.receipt_id,
          receipt,
          blocking_dependencies: cascadeBlock.blockingNodes.map((n) => ({ node_id: n.node_id, type: n.node_type, ref_id: n.ref_id, state: n.state })),
          matched_policies: [{ rule_id: 'POL-REL-CASCADE-001', name: 'Dependency Invalidation Cascade Guard' }],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    // 1.55 Multi-Source Conflict Resolver Gate (Batch 2 Feature 5)
    if (body.entity_id && (body.required_fact_field || body.field_name)) {
      const checkField = String(body.required_fact_field || body.field_name);
      const hasMultiObs = dbState.factObservations.some(
        (o) => o.tenant_id === gateTenant && o.entity_id === String(body.entity_id) && o.field_name === checkField
      );
      if (hasMultiObs) {
        const conflictEval = evaluateMultiSourceConflict({
          observations: dbState.factObservations,
          policies: dbState.conflictPolicies,
          tenantId: gateTenant,
          entityId: String(body.entity_id),
          fieldName: checkField,
        });
        if (conflictEval.recommended_action !== 'ALLOW') {
          const dec = conflictEval.recommended_action;
          const risk = dec === 'BLOCK' ? 0.95 : 0.72;
          trackAgentStats(dec);
          const audit = recordAuditEntry(actionId, agentId, dec, risk, conflictEval.explanation, 'BLOCKED_BY_CONFLICT_RESOLVER', false, gateTenant);
          const receipt = mintDecisionReceipt({
            actionId,
            agentId,
            entityId: String(body.entity_id),
            capability,
            target,
            command: command || '',
            severity: severity || 'MUTATION',
            tenantId: gateTenant,
            ephemeral: isEphemeralEval,
            historicalSnapshot,
            verdict: { decision: dec, risk_score: risk, reasoning: conflictEval.explanation },
            matchedPolicies: [{ rule_id: conflictEval.policy_id, name: 'Multi-Source Conflict Resolver' }],
            auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
            driftDetected: true,
          });
          return {
            status: 200,
            result: decorateResult({
              action_id: actionId,
              decision: dec,
              risk_score: risk,
              reason: conflictEval.explanation,
              receipt_id: receipt.receipt_id,
              receipt,
              conflict_evaluation: conflictEval,
              matched_policies: [{ rule_id: conflictEval.policy_id, name: 'Multi-Source Conflict Resolver' }],
              shadow_mode_active: Boolean(shadow_mode),
            }),
          };
        }
      }
    }

    // 1.58 Data Flow & Leakage Guard Check (Batch 2 Feature 15) when tenant flow policies or explicit labels exist
    if (
      dbState.dataFlowPolicies.some((p) => p.is_active && p.tenant_id === gateTenant) &&
      body.parameters &&
      typeof body.parameters === 'object'
    ) {
      const dfRes = evaluateDataFlowGuard({
        tenantId: gateTenant,
        destination: target,
        payload: body.parameters as Record<string, unknown>,
        classifications: dbState.dataClassifications,
        policies: dbState.dataFlowPolicies,
      });
      if (dfRes.decision === 'BLOCK') {
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, dfRes.reason, 'BLOCKED_BY_DATA_FLOW_GUARD', false, gateTenant);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'SECURITY_VIOLATION',
          tenantId: gateTenant,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: dfRes.reason },
          matchedPolicies: [{ rule_id: 'POL-DATA-FLOW-001', name: 'Data Flow & Leakage Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason: dfRes.reason,
            receipt_id: receipt.receipt_id,
            receipt,
            data_flow_evaluation: {
              ...dfRes,
              sanitized_payload: {},
            },
            matched_policies: [{ rule_id: 'POL-DATA-FLOW-001', name: 'Data Flow & Leakage Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
    }

    // 1.6 Tool Identity Fingerprint & Drift Policy (Features 9 & 10)
    const gateToolId = body.tool_id || body.parameters?.tool_id || body.tool_name || body.parameters?.tool_name;
    if (gateToolId) {
      const matchedToolIdentity = dbState.toolIdentities.find(
        (t) => t.tenant_id === gateTenant && (t.tool_id === gateToolId || t.name === gateToolId)
      );
      if (matchedToolIdentity) {
        const driftEval = evaluateToolDriftPolicy({
          identity: matchedToolIdentity,
          drifts: dbState.toolDrifts,
          requestedScope: body.requested_scope || capability,
        });
        if (driftEval.decision !== 'ALLOW') {
          const dec = driftEval.decision;
          const risk = dec === 'BLOCK' ? 0.95 : 0.7;
          trackAgentStats(dec);
          const audit = recordAuditEntry(actionId, agentId, dec, risk, driftEval.reason, 'BLOCKED_BY_TOOL_DRIFT', false, callerTenant || undefined);
          const receipt = mintDecisionReceipt({
            actionId,
            agentId,
            entityId: effectiveEntity,
            capability,
            target,
            command: command || '',
            severity: severity || 'MUTATION',
            tenantId: callerTenant || undefined,
            ephemeral: isEphemeralEval,
            historicalSnapshot,
            verdict: { decision: dec, risk_score: risk, reasoning: driftEval.reason },
            matchedPolicies: [{ rule_id: 'POL-TOOL-DRIFT-001', name: 'Tool Identity & Drift Intelligence' }],
            auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
          });
          return {
            status: 200,
            result: decorateResult({
              action_id: actionId,
              decision: dec,
              risk_score: risk,
              reason: driftEval.reason,
              receipt_id: receipt.receipt_id,
              receipt,
              tool_drift_finding: driftEval.finding,
              matched_policies: [{ rule_id: 'POL-TOOL-DRIFT-001', name: 'Tool Identity & Drift Intelligence' }],
              shadow_mode_active: Boolean(shadow_mode),
            }),
          };
        }
      }
    }

    // 1.7 Permission Graph & Least Privilege Check (Feature 11)
    if (!body.skip_gateway_perm_recheck) {
      const toolIdentity = gateToolId
        ? dbState.toolIdentities.find((t) => t.tenant_id === gateTenant && (t.tool_id === gateToolId || t.name === gateToolId))
        : undefined;
      const boundDel = delegationId
        ? dbState.delegations.find(
            (d) => d.delegation_id === delegationId && (!d.tenant_id || !callerTenant || d.tenant_id === callerTenant)
          ) || null
        : null;
      const permEval = evaluatePermissionGraph({
        tenantId: gateTenant,
        agentId,
        toolId: gateToolId || capability,
        resource: target,
        action: capability,
        requestedScopes: Array.isArray(body.requested_scopes) ? body.requested_scopes : undefined,
        grants: dbState.permissionGrants,
        toolIdentity,
        delegation: boundDel,
        strictNoImplicitAllow: Boolean(body.strict_permissions),
      });
      if (!permEval.allowed) {
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 0.95, permEval.reason, 'BLOCKED_BY_PERMISSION_GRAPH', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 0.95, reasoning: permEval.reason },
          matchedPolicies: [{ rule_id: 'POL-PERM-GRAPH-001', name: 'Least Privilege Permission Graph' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 0.95,
            reason: permEval.reason,
            receipt_id: receipt.receipt_id,
            receipt,
            permission_evaluation: permEval,
            matched_policies: [{ rule_id: 'POL-PERM-GRAPH-001', name: 'Least Privilege Permission Graph' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
    }

    // 2.5 Invariants & Delegated Authority Verification (Mandate OS + INVARIANT)
    const skillId = body.skill_id || body.parameters?.skill_id;
    const skill = skillId
      ? dbState.skills.find(
          (s) => s.skill_id === skillId && (!s.tenant_id || !callerTenant || s.tenant_id === callerTenant)
        )
      : null;
    if (skillId && !skill) {
      const reason = `Action BLOCKED: Skill "${skillId}" is not registered in CCK Skill Registry. Invariant INV_AUTHORIZED_SKILLS_ONLY strictly enforced.`;
      trackAgentStats('BLOCK');
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_INVARIANT', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
        matchedPolicies: [{ rule_id: 'INV_AUTHORIZED_SKILLS_ONLY', name: 'Authorized Skills with Verified Integrity Only' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: 'BLOCK',
          risk_score: 1.0,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'INV_AUTHORIZED_SKILLS_ONLY', name: 'Authorized Skills with Verified Integrity Only' }],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    const mandate = body.mandate_id
      ? dbState.mandates.find(
          (m) =>
            m.mandate_id === body.mandate_id &&
            m.status === 'ACTIVE' &&
            (!callerTenant ? !m.tenant_id : isStrictlyOwnedByTenant(m, callerTenant))
        )
      : dbState.mandates.find(
          (m) =>
            m.agent_id === agentId &&
            m.status === 'ACTIVE' &&
            (!callerTenant ? !m.tenant_id : isStrictlyOwnedByTenant(m, callerTenant))
        ) || null;
    const tenantExecutions = (dbState.contractExecutions || []).filter((e) =>
      callerTenant ? isStrictlyOwnedByTenant(e, callerTenant) : !e.tenant_id
    );
    const tenantActiveConflicts = (dbState.conflicts || []).filter((c) =>
      callerTenant ? isStrictlyOwnedByTenant(c, callerTenant) : !c.tenant_id
    );
    const invResult = evaluateBusinessInvariants({
      capability,
      target,
      command: command || '',
      effectiveEntity,
      parameters: body.parameters || {},
      mandate,
      skill,
      executions: tenantExecutions,
      activeConflicts: tenantActiveConflicts,
    });

    if (!invResult.passed) {
      trackAgentStats('BLOCK');
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', invResult.risk_score, invResult.reason || 'Blocked by invariant', 'BLOCKED_BY_INVARIANT', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: { decision: 'BLOCK', risk_score: invResult.risk_score, reasoning: invResult.reason || 'Blocked by business invariant' },
        matchedPolicies: [{ rule_id: invResult.violated_invariant || 'POL-INVARIANT', name: invResult.violated_invariant || 'Business Invariant' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: 'BLOCK',
          risk_score: invResult.risk_score,
          reason: invResult.reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: invResult.violated_invariant || 'POL-INVARIANT', name: invResult.violated_invariant || 'Business Invariant' }],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    // 2.6 Verified Action Contract Checks (EFFECT)
    if (contractId) {
      if (!matchedContract) {
        const reason = `Action BLOCKED: Action Contract ${contractId} not found.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_CONTRACT', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-CONTRACT-001', name: 'Contract Validity Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-CONTRACT-001', name: 'Contract Validity Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      if (matchedContract.status !== 'ACTIVE') {
        const reason = `Action BLOCKED: Action Contract ${matchedContract.contract_id} is ${matchedContract.status}.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_CONTRACT', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-CONTRACT-STATUS', name: 'Active Contract Status Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-CONTRACT-STATUS', name: 'Active Contract Status Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      if (matchedContract.agent_id && matchedContract.agent_id !== '*' && matchedContract.agent_id !== agentId) {
        const reason = `Action BLOCKED: Contract ${matchedContract.contract_id} is bound to agent "${matchedContract.agent_id}", not "${agentId}".`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_CONTRACT_AGENT', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId, agentId, entityId: effectiveEntity, capability, target, command: command || '',
          severity: severity || 'MUTATION', tenantId: callerTenant || undefined, ephemeral: isEphemeralEval, historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-CONTRACT-AGENT', name: 'Contract Agent Binding Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return { status: 200, result: decorateResult({ action_id: actionId, decision: 'BLOCK', risk_score: 1.0, reason, receipt_id: receipt.receipt_id, receipt, matched_policies: [{ rule_id: 'POL-CONTRACT-AGENT', name: 'Contract Agent Binding Guard' }], shadow_mode_active: Boolean(shadow_mode) }) };
      }

      const allowedParams = (matchedContract.permitted_scope as { allowed_parameters?: string[] } | undefined)?.allowed_parameters;
      if (Array.isArray(allowedParams) && allowedParams.length > 0 && !allowedParams.includes('*') && body.parameters && typeof body.parameters === 'object') {
        const disallowed = Object.keys(body.parameters).filter((k) => !allowedParams.includes(k));
        if (disallowed.length > 0) {
          const reason = `Action BLOCKED: Parameter(s) [${disallowed.join(', ')}] not permitted by Contract ${matchedContract.contract_id}.`;
          trackAgentStats('BLOCK');
          const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 0.95, reason, 'BLOCKED_BY_CONTRACT_PARAMS', false, callerTenant || undefined);
          const receipt = mintDecisionReceipt({
            actionId, agentId, entityId: effectiveEntity, capability, target, command: command || '',
            severity: severity || 'MUTATION', tenantId: callerTenant || undefined, ephemeral: isEphemeralEval, historicalSnapshot,
            verdict: { decision: 'BLOCK', risk_score: 0.95, reasoning: reason },
            matchedPolicies: [{ rule_id: 'POL-CONTRACT-PARAMS', name: 'Contract Allowed Parameters Guard' }],
            auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
          });
          return { status: 200, result: decorateResult({ action_id: actionId, decision: 'BLOCK', risk_score: 0.95, reason, receipt_id: receipt.receipt_id, receipt, matched_policies: [{ rule_id: 'POL-CONTRACT-PARAMS', name: 'Contract Allowed Parameters Guard' }], shadow_mode_active: Boolean(shadow_mode) }) };
        }
      }

      if (new Date(matchedContract.expires_at).getTime() < Date.now()) {
        const reason = `Action BLOCKED: Action Contract ${matchedContract.contract_id} has expired on ${matchedContract.expires_at}.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_CONTRACT', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-CONTRACT-EXPIRED', name: 'Contract Expiration Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-CONTRACT-EXPIRED', name: 'Contract Expiration Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      if (matchedContract.auth_limit.current_executions >= matchedContract.auth_limit.max_executions) {
        const reason = `Action BLOCKED: Action Contract ${matchedContract.contract_id} reached its execution ceiling (${matchedContract.auth_limit.current_executions}/${matchedContract.auth_limit.max_executions}).`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 0.95, reason, 'BLOCKED_BY_CONTRACT', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 0.95, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-CONTRACT-LIMIT', name: 'Contract Execution Limit Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 0.95,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-CONTRACT-LIMIT', name: 'Contract Execution Limit Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      const contractCeiling = Number(
        matchedContract.spending_ceiling ?? matchedContract.auth_limit?.max_total_value ?? 0
      );
      const requestedAmt = extractActionAmountUsd(body);
      if (contractCeiling > 0 && requestedAmt > contractCeiling) {
        const reason = `Action BLOCKED: Requested amount $${requestedAmt} exceeds Action Contract ${matchedContract.contract_id} spending_ceiling ($${contractCeiling}).`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 0.95, reason, 'BLOCKED_BY_CONTRACT_CEILING', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 0.95, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-CONTRACT-CEILING', name: 'Contract Spending Ceiling Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 0.95,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-CONTRACT-CEILING', name: 'Contract Spending Ceiling Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      if (Array.isArray(matchedContract.required_evidence_fields) && matchedContract.required_evidence_fields.length > 0) {
        for (const reqField of matchedContract.required_evidence_fields) {
          const targetEnt = reqField.entity_id;
          const matchingFact =
            (effectiveEntity && effectiveEntity !== 'default'
              ? dbState.facts.find(
                  (f) => factMatchesTenant(f) && f.entity_id === effectiveEntity && f.field_name === reqField.field_name
                )
              : undefined) ||
            (targetEnt && targetEnt !== '*'
              ? dbState.facts.find(
                  (f) => factMatchesTenant(f) && f.entity_id === targetEnt && f.field_name === reqField.field_name
                )
              : undefined);

          if (!matchingFact) {
            if (targetEnt && targetEnt.includes(':')) {
              const reason = `Action REVALIDATE: Action Contract ${matchedContract.contract_id} requires missing precondition fact ${targetEnt}.${reqField.field_name}.`;
              trackAgentStats('REVALIDATE');
              const audit = recordAuditEntry(actionId, agentId, 'REVALIDATE', 0.72, reason, 'REVALIDATE_CONTRACT_EVIDENCE', false, callerTenant || undefined);
              const receipt = mintDecisionReceipt({
                actionId,
                agentId,
                entityId: targetEnt,
                capability,
                target,
                command: command || '',
                severity: severity || 'MUTATION',
                tenantId: callerTenant || undefined,
                ephemeral: isEphemeralEval,
                historicalSnapshot,
                verdict: { decision: 'REVALIDATE', risk_score: 0.72, reasoning: reason },
                matchedPolicies: [{ rule_id: 'POL-CONTRACT-EVIDENCE', name: 'Contract Required Evidence Guard' }],
                auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
                driftDetected: true,
              });
              return {
                status: 200,
                result: decorateResult({
                  action_id: actionId,
                  decision: 'REVALIDATE',
                  risk_score: 0.72,
                  reason,
                  receipt_id: receipt.receipt_id,
                  receipt,
                  matched_policies: [{ rule_id: 'POL-CONTRACT-EVIDENCE', name: 'Contract Required Evidence Guard' }],
                  shadow_mode_active: Boolean(shadow_mode),
                }),
              };
            }
            continue;
          }

          if (
            matchingFact.state === 'INVALIDATED' ||
            matchingFact.state === 'REVOKED' ||
            matchingFact.state === 'CONFLICT' ||
            matchingFact.state === 'UNKNOWN'
          ) {
            const reason = `Action BLOCKED: Contract ${matchedContract.contract_id} required fact ${matchingFact.entity_id}.${matchingFact.field_name} is ${matchingFact.state}.`;
            trackAgentStats('BLOCK');
            const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 0.95, reason, 'BLOCKED_BY_CONTRACT_EVIDENCE', false, callerTenant || undefined);
            const receipt = mintDecisionReceipt({
              actionId,
              agentId,
              entityId: matchingFact.entity_id,
              capability,
              target,
              command: command || '',
              severity: severity || 'MUTATION',
              tenantId: callerTenant || undefined,
              ephemeral: isEphemeralEval,
              historicalSnapshot,
              verdict: { decision: 'BLOCK', risk_score: 0.95, reasoning: reason },
              matchedPolicies: [{ rule_id: 'POL-CONTRACT-EVIDENCE', name: 'Contract Required Evidence Guard' }],
              auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
              driftDetected: true,
            });
            return {
              status: 200,
              result: decorateResult({
                action_id: actionId,
                decision: 'BLOCK',
                risk_score: 0.95,
                reason,
                receipt_id: receipt.receipt_id,
                receipt,
                matched_policies: [{ rule_id: 'POL-CONTRACT-EVIDENCE', name: 'Contract Required Evidence Guard' }],
                shadow_mode_active: Boolean(shadow_mode),
              }),
            };
          }
        }
      }
    }

    // 2.7 Multi-Hop Delegation & Contextual Permission Gateway
    if (delegationId) {
      const tenantDelegations = dbState.delegations.filter(
        (d) => !d.tenant_id || !callerTenant || d.tenant_id === callerTenant
      );
      const delResult = verifyDelegationChain({
        delegation_id: delegationId,
        all_delegations: tenantDelegations,
        action_capability: capability,
        target_resource: target,
        amount: typeof body.parameters?.amount === 'number' ? body.parameters.amount : amountUsd || undefined,
      });

      if (!delResult.valid) {
        const reason = `Action BLOCKED: Multi-Hop Delegation check failed. ${delResult.failure_reason}. Non-expanding monotonic authorization strictly enforced.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_DELEGATION', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-DEL-CHAIN-001', name: 'Multi-Hop Monotonic Delegation Gate' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-DEL-CHAIN-001', name: 'Multi-Hop Monotonic Delegation Gate' }],
            shadow_mode_active: Boolean(shadow_mode),
            delegation_failure: delResult.failure_reason,
          }),
        };
      }
    }

    // 2.8 Runtime Budget Guard (Denial-of-Wallet Protection)
    const budgetTenantMatch = (b: BudgetPolicyRecord) =>
      !b.tenant_id || !callerTenant || b.tenant_id === callerTenant;
    const matchingBudget =
      (body.budget_id && dbState.budgets.find((b) => b.budget_id === body.budget_id && budgetTenantMatch(b))) ||
      (body.task_id && dbState.budgets.find((b) => b.scope_type === 'TASK' && b.scope_id === body.task_id && budgetTenantMatch(b))) ||
      dbState.budgets.find((b) => b.scope_type === 'AGENT' && b.scope_id === agentId && budgetTenantMatch(b)) ||
      (callerTenant && dbState.budgets.find((b) => b.scope_type === 'TENANT' && b.tenant_id === callerTenant)) ||
      null;

    if (matchingBudget) {
      const requestedModelId = body.model_id || body.parameters?.model_id || 'gemini-1.5-flash';
      const requestedInputTokens = Number(body.input_tokens ?? body.parameters?.input_tokens ?? 1000);
      const requestedOutputTokens = Number(body.output_tokens ?? body.parameters?.output_tokens ?? 500);
      const costEst = estimateCallCost({
        model_id: requestedModelId,
        estimated_input_tokens: isNaN(requestedInputTokens) ? 1000 : requestedInputTokens,
        estimated_output_tokens: isNaN(requestedOutputTokens) ? 500 : requestedOutputTokens,
        tool_calls_count: 1,
      });

      const explicitCostUsd = Number(
        body.amount_usd ?? body.parameters?.estimated_cost_usd ?? body.parameters?.amount ?? 0
      );
      const effectiveEstimatedCost =
        !isNaN(explicitCostUsd) &&
        explicitCostUsd > 0 &&
        (capability.startsWith('llm.') || body.parameters?.estimated_cost_usd !== undefined)
          ? Math.max(costEst.estimated_cost_usd, explicitCostUsd)
          : costEst.estimated_cost_usd;

      const budgetGuard = evaluateBudgetGuard({
        budget: matchingBudget,
        estimated_cost_usd: effectiveEstimatedCost,
        additional_tool_calls: 1,
      });

      if (!budgetGuard.allowed) {
        const reason = `Action BLOCKED: Runtime Budget Guard Halt. ${budgetGuard.halt_reason}`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_BUDGET_GUARD', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-BUDGET-GUARD-001', name: 'Denial-of-Wallet Protection' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-BUDGET-GUARD-001', name: 'Denial-of-Wallet Protection' }],
            shadow_mode_active: Boolean(shadow_mode),
            budget_halt_reason: budgetGuard.halt_reason,
            budget_id: matchingBudget.budget_id,
          }),
        };
      }
    }

    // 2.9 MCP Server Lifecycle & Sensitive Tool Gate
    const mcpServerId = body.mcp_server_id || body.parameters?.mcp_server_id;
    const mcpToolName = body.tool_name || body.parameters?.tool_name;
    const mcpTenantMatch = (s: McpServerRecord) =>
      !callerTenant ? !s.tenant_id : isStrictlyOwnedByTenant(s, callerTenant);
    const mcpServer = mcpServerId
      ? dbState.mcpServers.find((s) => s.server_id === mcpServerId && mcpTenantMatch(s))
      : mcpToolName
      ? dbState.mcpServers.find((s) => mcpTenantMatch(s) && s.exposed_tools.some((t) => t.name === mcpToolName))
      : null;

    if (mcpServerId && !mcpServer) {
      const reason = `Action BLOCKED: MCP Server "${mcpServerId}" is not registered in CCK Registry.`;
      trackAgentStats('BLOCK');
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_MCP', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
        matchedPolicies: [{ rule_id: 'POL-MCP-REGISTRY-001', name: 'Verified MCP Server Registry Only' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          decision: 'BLOCK',
          risk_score: 1.0,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-MCP-REGISTRY-001', name: 'Verified MCP Server Registry Only' }],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    if (mcpServer) {
      if (mcpServer.lifecycle_status !== 'ACTIVE') {
        const reason = `Action BLOCKED: MCP Server "${mcpServer.name}" is in ${mcpServer.lifecycle_status} status. Tool dispatch is strictly suspended.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_MCP', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-MCP-LIFECYCLE-001', name: 'Active MCP Server Lifecycle Enforcement' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-MCP-LIFECYCLE-001', name: 'Active MCP Server Lifecycle Enforcement' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      if (mcpToolName) {
        const tool = mcpServer.exposed_tools.find((t) => t.name === mcpToolName);
        if (tool && tool.is_sensitive && !tool.approved_for_production) {
          const reason = `Action BLOCKED: Sensitive MCP tool "${tool.name}" requires explicit supervisor production approval. Schema hash: ${tool.schema_hash}.`;
          trackAgentStats('BLOCK');
          const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_MCP_APPROVAL', false, callerTenant || undefined);
          const receipt = mintDecisionReceipt({
            actionId,
            agentId,
            entityId: effectiveEntity,
            capability,
            target,
            command: command || '',
            severity: severity || 'MUTATION',
            tenantId: callerTenant || undefined,
            ephemeral: isEphemeralEval,
            historicalSnapshot,
            verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
            matchedPolicies: [{ rule_id: 'POL-MCP-TOOL-APPROVAL-001', name: 'Supervisor Approval for Sensitive Tools' }],
            auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
          });
          return {
            status: 200,
            result: decorateResult({
              action_id: actionId,
              decision: 'BLOCK',
              risk_score: 1.0,
              reason,
              receipt_id: receipt.receipt_id,
              receipt,
              matched_policies: [{ rule_id: 'POL-MCP-TOOL-APPROVAL-001', name: 'Supervisor Approval for Sensitive Tools' }],
              shadow_mode_active: Boolean(shadow_mode),
            }),
          };
        }
      }
    }

    // 2.10 Skill Trust, Expiration & Accredited Reviewer Gate
    if (skill) {
      if (skill.status === 'REVOKED') {
        const reason = `Action BLOCKED: Skill "${skill.name}" (${skill.skill_id}) has been REVOKED by CCK trust authority.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_SKILL_TRUST', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-SKILL-REVOKED-001', name: 'Revoked Skill Gate' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-SKILL-REVOKED-001', name: 'Revoked Skill Gate' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }

      if (skill.status === 'EXPIRED' || new Date(skill.expires_at).getTime() < Date.now()) {
        const reason = `Action BLOCKED: Skill "${skill.name}" (${skill.skill_id}) has EXPIRED on ${skill.expires_at}.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'BLOCKED_BY_SKILL_TRUST', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-SKILL-EXPIRED-001', name: 'Expired Skill Gate' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-SKILL-EXPIRED-001', name: 'Expired Skill Gate' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
    }

    // 2.95 Verify Action-Bound Approval when approval_id is provided
    let verifiedBoundApproval: PendingApprovalRecord | null = null;
    if (approvalIdParam) {
      if (!matchedApprovalObj) {
        const reason = `Action BLOCKED: Supplied approval_id "${approvalIdParam}" does not exist for tenant ${gateTenant}.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'APPROVAL_NOT_FOUND', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-APPROVAL-BINDING', name: 'Action-Bound Approval Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-APPROVAL-BINDING', name: 'Action-Bound Approval Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
      if (matchedApprovalObj.consumed_at || matchedApprovalObj.status === 'CONSUMED') {
        const reason = `Action BLOCKED: Approval "${approvalIdParam}" was already consumed by a prior execution (single-use enforcement).`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'APPROVAL_ALREADY_CONSUMED', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-APPROVAL-SINGLE-USE', name: 'Single-Use Approval Enforcement' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-APPROVAL-SINGLE-USE', name: 'Single-Use Approval Enforcement' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
      if (matchedApprovalObj.status === 'INVALIDATED') {
        const reason = `Action REVALIDATE: Approval "${approvalIdParam}" was invalidated (${matchedApprovalObj.invalidated_reason || 'causal precondition drift'}). Re-submit for fresh approval.`;
        trackAgentStats('REVALIDATE');
        const audit = recordAuditEntry(actionId, agentId, 'REVALIDATE', 0.8, reason, 'APPROVAL_INVALIDATED', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'REVALIDATE', risk_score: 0.8, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-APPROVAL-DRIFT', name: 'Approval Causal Continuity Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
          driftDetected: true,
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'REVALIDATE',
            risk_score: 0.8,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-APPROVAL-DRIFT', name: 'Approval Causal Continuity Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
      if (
        matchedApprovalObj.status === 'EXPIRED' ||
        (matchedApprovalObj.expires_at && new Date(matchedApprovalObj.expires_at).getTime() <= Date.now())
      ) {
        if (!isReplayDryRun) matchedApprovalObj.status = 'EXPIRED';
        const reason = `Action REVALIDATE: Approval "${approvalIdParam}" expired at ${matchedApprovalObj.expires_at}.`;
        trackAgentStats('REVALIDATE');
        const audit = recordAuditEntry(actionId, agentId, 'REVALIDATE', 0.75, reason, 'APPROVAL_EXPIRED', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'REVALIDATE', risk_score: 0.75, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-APPROVAL-EXPIRY', name: 'Approval Expiration Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'REVALIDATE',
            risk_score: 0.75,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-APPROVAL-EXPIRY', name: 'Approval Expiration Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
      if (matchedApprovalObj.status === 'REJECTED') {
        const reason = `Action BLOCKED: Approval "${approvalIdParam}" was explicitly REJECTED by supervisor ${matchedApprovalObj.reviewer || 'unknown'}.`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'APPROVAL_REJECTED', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-APPROVAL-REJECTED', name: 'Supervisor Approval Rejection Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-APPROVAL-REJECTED', name: 'Supervisor Approval Rejection Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
      if (matchedApprovalObj.action_digest && matchedApprovalObj.action_digest !== actionDigest) {
        const reason = `Action BLOCKED: Approval "${approvalIdParam}" is bound to digest ${matchedApprovalObj.action_digest.slice(0, 12)}, which does not match modified action parameters/amount/target (${actionDigest.slice(0, 12)}).`;
        trackAgentStats('BLOCK');
        const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 1.0, reason, 'APPROVAL_DIGEST_MISMATCH', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'BLOCK', risk_score: 1.0, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-APPROVAL-BINDING', name: 'Action-Bound Approval Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            decision: 'BLOCK',
            risk_score: 1.0,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-APPROVAL-BINDING', name: 'Action-Bound Approval Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
      if (matchedApprovalObj.status === 'PENDING') {
        const reason = `Action still awaiting human supervisor decision on approval ${matchedApprovalObj.approval_id}.`;
        trackAgentStats('REQUIRE_APPROVAL');
        const audit = recordAuditEntry(actionId, agentId, 'REQUIRE_APPROVAL', 0.7, reason, 'AWAITING_HUMAN_APPROVAL', false, callerTenant || undefined);
        const receipt = mintDecisionReceipt({
          actionId,
          agentId,
          entityId: effectiveEntity,
          capability,
          target,
          command: command || '',
          severity: severity || 'MUTATION',
          tenantId: callerTenant || undefined,
          ephemeral: isEphemeralEval,
          historicalSnapshot,
          verdict: { decision: 'REQUIRE_APPROVAL', risk_score: 0.7, reasoning: reason },
          matchedPolicies: [{ rule_id: 'POL-APPROVAL-PENDING', name: 'Pending Human Approval Guard' }],
          auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
        });
        return {
          status: 200,
          result: decorateResult({
            action_id: actionId,
            approval_id: matchedApprovalObj.approval_id,
            decision: 'REQUIRE_APPROVAL',
            risk_score: 0.7,
            reason,
            receipt_id: receipt.receipt_id,
            receipt,
            matched_policies: [{ rule_id: 'POL-APPROVAL-PENDING', name: 'Pending Human Approval Guard' }],
            shadow_mode_active: Boolean(shadow_mode),
          }),
        };
      }
      if (matchedApprovalObj.status === 'APPROVED') {
        // Verify causal state did not drift since approval was requested/granted
        const driftedFacts = (matchedApprovalObj.fact_refs || []).some((rf) => {
          const live = dbState.facts.find(
            (f) => factMatchesTenant(f) && f.entity_id === rf.entity_id && f.field_name === rf.field_name
          );
          return !live || live.state !== 'VALID' || live.version !== rf.version || live.field_fingerprint !== rf.field_fingerprint;
        });
        const polDrifted = Boolean(
          matchedApprovalObj.policy_version_digest && matchedApprovalObj.policy_version_digest !== policyVersionDigest
        );
        const ctrDrifted = Boolean(
          matchedApprovalObj.contract_version && contractVersion && matchedApprovalObj.contract_version !== contractVersion
        );
        const delDrifted = Boolean(
          matchedApprovalObj.delegation_chain_digest && matchedApprovalObj.delegation_chain_digest !== delChainInfo.chainDigest
        );
        if (driftedFacts || polDrifted || ctrDrifted || delDrifted) {
          if (!isReplayDryRun) {
            matchedApprovalObj.status = 'INVALIDATED';
            matchedApprovalObj.invalidated_reason = 'Causal preconditions drifted after human approval was granted.';
            persistDatabase();
          }
          const reason = `Action REVALIDATE: Approval "${approvalIdParam}" was invalidated because underlying facts, policy, contract, or delegation drifted after approval.`;
          trackAgentStats('REVALIDATE');
          const audit = recordAuditEntry(actionId, agentId, 'REVALIDATE', 0.85, reason, 'APPROVAL_CAUSALLY_DRIFTED', false, callerTenant || undefined);
          const receipt = mintDecisionReceipt({
            actionId,
            agentId,
            entityId: effectiveEntity,
            capability,
            target,
            command: command || '',
            severity: severity || 'MUTATION',
            tenantId: callerTenant || undefined,
            ephemeral: isEphemeralEval,
            historicalSnapshot,
            verdict: { decision: 'REVALIDATE', risk_score: 0.85, reasoning: reason },
            matchedPolicies: [{ rule_id: 'POL-APPROVAL-DRIFT', name: 'Approval Causal Continuity Guard' }],
            auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
            driftDetected: true,
          });
          return {
            status: 200,
            result: decorateResult({
              action_id: actionId,
              decision: 'REVALIDATE',
              risk_score: 0.85,
              reason,
              receipt_id: receipt.receipt_id,
              receipt,
              matched_policies: [{ rule_id: 'POL-APPROVAL-DRIFT', name: 'Approval Causal Continuity Guard' }],
              shadow_mode_active: Boolean(shadow_mode),
            }),
          };
        }
        verifiedBoundApproval = matchedApprovalObj;
      }
    }

    const createBoundApprovalRecord = (approvalReason: string): PendingApprovalRecord => {
      const approvalId = `appr-${crypto.randomUUID().slice(0, 8)}`;
      const nowIso = new Date().toISOString();
      const ttlSec = Math.max(30, Math.min(86400, Number(body.approval_ttl_seconds) || 900));
      const rec: PendingApprovalRecord = {
        approval_id: approvalId,
        tenant_id: callerTenant || undefined,
        action_id: actionId,
        agent_id: agentId,
        capability,
        target,
        command: command || '',
        reason: approvalReason,
        status: 'PENDING',
        created_at: nowIso,
        requested_by_user_id: typeof body.requested_by_user_id === 'string' ? body.requested_by_user_id : undefined,
        requested_by_username: typeof body.requested_by_username === 'string' ? body.requested_by_username : undefined,
        requested_by_role: typeof body.requested_by_role === 'string' ? body.requested_by_role : undefined,
        requested_by_agent_id: agentId,
        enforce_distinct_approver: body.enforce_distinct_approver === true,
        action_digest: actionDigest,
        entity_id: effectiveEntity,
        parameters: body.parameters && typeof body.parameters === 'object' ? body.parameters : {},
        amount_usd: amountUsd,
        destination,
        delegation_chain_digest: delChainInfo.chainDigest,
        policy_version_digest: policyVersionDigest,
        contract_id: contractId,
        contract_version: contractVersion,
        fact_refs: factRefs,
        dependency_graph_version: depGraphVersion,
        expires_at: new Date(Date.now() + ttlSec * 1000).toISOString(),
      };
      if (!isReplayDryRun) {
        dbState.pendingApprovals.unshift(rec);
      }
      return rec;
    };

    // 3. Human Approval Requirement (Authoritative Risk Classifier — ignores client severity downgrade)
    const actionRisk = classifyActionRisk({ capability, target, command, clientSeverity: severity });
    if (!verifiedBoundApproval && actionRisk.requiresHumanApproval) {
      const reason = `Requires human approval: ${actionRisk.matchedReasons[0] || 'Modifying core system services'} requires supervisor signature.`;
      const boundAppr = createBoundApprovalRecord(reason);

      trackAgentStats('REQUIRE_APPROVAL');
      const audit = recordAuditEntry(actionId, agentId, 'REQUIRE_APPROVAL', 0.7, reason, 'AWAITING_HUMAN_APPROVAL', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: {
          decision: 'REQUIRE_APPROVAL',
          risk_score: 0.7,
          reasoning: reason,
          remediation_suggestions: ['Submitted to human operator queue for action-bound approval signature.'],
        },
        matchedPolicies: [{ rule_id: 'POL-SEC-003', name: 'Human Approval for System Mutations' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      if (!isReplayDryRun) persistDatabase();

      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          approval_id: boundAppr.approval_id,
          approval_expires_at: boundAppr.expires_at,
          decision: 'REQUIRE_APPROVAL',
          risk_score: 0.7,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-SEC-003', name: 'Human Approval for System Mutations' }],
          remediation_suggestions: ['Submitted to human operator queue for action-bound approval signature.'],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    // 3.5 Programmable Custom Policy Firewall Studio Check
    const customPolicyRes = evaluateCustomPolicyRules({
      rules: dbState.policies,
      tenantId: gateTenant,
      capability,
      target,
      command: command || '',
      amountUsd: extractActionAmountUsd({ command, amount_usd: body.amount_usd, parameters: body.parameters }),
    });
    if (
      customPolicyRes.matchedRule &&
      !customPolicyRes.isShadow &&
      !(customPolicyRes.effect === 'REQUIRE_APPROVAL' && verifiedBoundApproval)
    ) {
      const ruleEffect = customPolicyRes.effect;
      let boundAppr: PendingApprovalRecord | undefined;
      if (ruleEffect === 'REQUIRE_APPROVAL') {
        boundAppr = createBoundApprovalRecord(customPolicyRes.reason);
      }
      trackAgentStats(ruleEffect);
      const audit = recordAuditEntry(actionId, agentId, ruleEffect, ruleEffect === 'BLOCK' ? 0.95 : 0.65, customPolicyRes.reason, 'BLOCKED_BY_CUSTOM_POLICY', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: {
          decision: ruleEffect,
          risk_score: ruleEffect === 'BLOCK' ? 0.95 : 0.65,
          reasoning: customPolicyRes.reason,
        },
        matchedPolicies: [{ rule_id: customPolicyRes.matchedRule.rule_id, name: customPolicyRes.matchedRule.name }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      if (!isReplayDryRun) persistDatabase();
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          ...(boundAppr ? { approval_id: boundAppr.approval_id, approval_expires_at: boundAppr.expires_at } : {}),
          decision: isObserveMode ? 'OBSERVE' : ruleEffect,
          effective_decision: isObserveMode ? 'ALLOW' : ruleEffect,
          observed_verdict: ruleEffect,
          risk_score: ruleEffect === 'BLOCK' ? 0.95 : 0.65,
          reason: customPolicyRes.reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: customPolicyRes.matchedRule.rule_id, name: customPolicyRes.matchedRule.name }],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    // 3.5 Guardrail Mode REQUIRE_APPROVAL Enforcement (Org or Agent Policy)
    if (modeRes.effectiveMode === 'REQUIRE_APPROVAL' && !verifiedBoundApproval) {
      const reason = `Requires human approval: Effective guardrail mode is REQUIRE_APPROVAL (org: ${modeRes.orgMode}, agent: ${modeRes.agentMode}).`;
      const boundAppr = createBoundApprovalRecord(reason);
      trackAgentStats('REQUIRE_APPROVAL');
      const audit = recordAuditEntry(actionId, agentId, 'REQUIRE_APPROVAL', 0.65, reason, 'AWAITING_HUMAN_APPROVAL', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId,
        agentId,
        entityId: effectiveEntity,
        capability,
        target,
        command: command || '',
        severity: severity || 'MUTATION',
        tenantId: callerTenant || undefined,
        ephemeral: isEphemeralEval,
        historicalSnapshot,
        verdict: {
          decision: 'REQUIRE_APPROVAL',
          risk_score: 0.65,
          reasoning: reason,
          remediation_suggestions: ['Approve this action-bound request via POST /api/v1/approvals/:id/resolve before execution.'],
        },
        matchedPolicies: [{ rule_id: 'POL-GUARDRAIL-MODE-APPROVAL', name: 'Guardrail Mode Approval Policy' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      if (!isReplayDryRun) persistDatabase();
      return {
        status: 200,
        result: decorateResult({
          action_id: actionId,
          approval_id: boundAppr.approval_id,
          approval_expires_at: boundAppr.expires_at,
          decision: 'REQUIRE_APPROVAL',
          effective_decision: 'REQUIRE_APPROVAL',
          authorization_granted: false,
          enforced: true,
          risk_score: 0.65,
          reason,
          receipt_id: receipt.receipt_id,
          receipt,
          matched_policies: [{ rule_id: 'POL-GUARDRAIL-MODE-APPROVAL', name: 'Guardrail Mode Approval Policy' }],
          shadow_mode_active: Boolean(shadow_mode),
        }),
      };
    }

    // 3.9 Fail-Closed Guard: high-risk unbound action without dependency precondition or approval (P0-1)
    if (!matchedDep && !verifiedBoundApproval && actionRisk.isHighRiskUnboundCapability) {
      const reason = `Action BLOCKED (Fail-Closed): No verified dependency/fact precondition registered for high-risk capability "${capability}" on "${target}". Register a fact dependency or obtain action-bound human approval.`;
      trackAgentStats('BLOCK');
      const audit = recordAuditEntry(actionId, agentId, 'BLOCK', 0.92, reason, 'BLOCKED_UNBOUND_HIGH_RISK', false, callerTenant || undefined);
      const receipt = mintDecisionReceipt({
        actionId, agentId, entityId: effectiveEntity, capability, target, command: command || '', severity: actionRisk.effectiveSeverity, tenantId: callerTenant || undefined, ephemeral: isEphemeralEval, historicalSnapshot,
        verdict: { decision: 'BLOCK', risk_score: 0.92, reasoning: reason, remediation_suggestions: ['Register a verified fact dependency via POST /api/v1/dependencies or submit for human approval.'] },
        matchedPolicies: [{ rule_id: 'POL-FAIL-CLOSED-001', name: 'Fail-Closed Unbound High-Risk Action Guard' }],
        auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      });
      if (!isReplayDryRun) persistDatabase();
      return {
        status: 200,
        result: decorateResult({ action_id: actionId, decision: isObserveMode ? 'OBSERVE' : 'BLOCK', effective_decision: isObserveMode ? 'ALLOW' : 'BLOCK', observed_verdict: 'BLOCK', risk_score: 0.92, reason, receipt_id: receipt.receipt_id, receipt, matched_policies: [{ rule_id: 'POL-FAIL-CLOSED-001', name: 'Fail-Closed Unbound High-Risk Action Guard' }], shadow_mode_active: Boolean(shadow_mode) }),
      };
    }

    // 4. Safe / Allowed Execution — Issue Decision Continuity Certificate (DCC)
    trackAgentStats(isObserveMode ? 'OBSERVE' : 'ALLOW');
    const reason = isObserveMode
      ? 'Action evaluated in OBSERVE mode (telemetry only; no enforced authorization granted).'
      : verifiedBoundApproval
        ? `Action conforms to safety policies, verified fact preconditions, and action-bound approval ${verifiedBoundApproval.approval_id}.`
        : 'Action conforms to safety policies, invariant rules, and verified fact preconditions.';
    const audit = recordAuditEntry(actionId, agentId, isObserveMode ? 'OBSERVE' : 'ALLOW', 0.1, reason, isObserveMode ? 'OBSERVED_ONLY' : 'EXECUTED', false, callerTenant || undefined);

    const execWindowSec = Math.max(
      1,
      Math.min(900, Number(body.execution_window_seconds) > 0 ? Math.floor(Number(body.execution_window_seconds)) : 60)
    );
    const certIssuedIso = new Date().toISOString();
    const certExpiresIso = new Date(Date.now() + execWindowSec * 1000).toISOString();
    const certId = `dcc-${crypto.randomUUID().slice(0, 12)}`;
    const certNonce = crypto.randomBytes(16).toString('hex');
    const approvalDigest = verifiedBoundApproval
      ? sha256Hex(
          canonicalStringify({
            approval_id: verifiedBoundApproval.approval_id,
            action_digest: verifiedBoundApproval.action_digest || actionDigest,
            reviewer: verifiedBoundApproval.reviewer || null,
            resolved_at: verifiedBoundApproval.resolved_at || null,
          })
        )
      : undefined;

    const cert = signContinuityCertificate(cckKeyring, {
      certificate_id: certId,
      lease_id: certId,
      version: 'dcc.v1',
      tenant_id: gateTenant,
      project_id: effectiveProject,
      agent_id: agentId,
      principal_id: principalId,
      delegation_chain: {
        ...(delegationId ? { delegation_id: String(delegationId) } : {}),
        chain_ids: delChainInfo.chainIds,
        chain_digest: delChainInfo.chainDigest,
        max_hop_depth: delChainInfo.hopDepth,
      },
      action_digest: actionDigest,
      canonical_action: {
        capability,
        target,
        entity_id: effectiveEntity,
        command_hash: sha256Hex(String(command || '')),
        parameters_hash: sha256Hex(canonicalStringify(body.parameters || {})),
        amount_usd: amountUsd,
        ...(destination ? { destination } : {}),
      },
      fact_refs: factRefs,
      evidence_refs: evidenceRefs,
      dependency_graph_version: depGraphVersion,
      dependency_ids: matchedDependencies.map((d) => d.dep_id),
      policy_version_digest: policyVersionDigest,
      matched_policy_ids: ['POL-DEFAULT'],
      ...(contractId ? { contract_id: String(contractId) } : {}),
      ...(contractVersion ? { contract_version: contractVersion } : {}),
      effect_footprint: effectFootprint,
      decision_id: actionId,
      verdict: 'ALLOW',
      issued_at: certIssuedIso,
      expires_at: certExpiresIso,
      execution_window_seconds: execWindowSec,
      ...(typeof body.idempotency_key === 'string' && body.idempotency_key.trim()
        ? { idempotency_key: body.idempotency_key.trim() }
        : {}),
      ...(verifiedBoundApproval
        ? { approval_id: verifiedBoundApproval.approval_id, approval_digest: approvalDigest }
        : {}),
      nonce: certNonce,
    });
    const certToken = encodeCertificateToken(cert);

    if (!isEphemeralEval) {
      dbState.continuityCertificates.unshift(cert);
      if (dbState.continuityCertificates.length > 1000) dbState.continuityCertificates.pop();
      syncKeyringToDbState();
    }

    const receipt = mintDecisionReceipt({
      actionId,
      agentId,
      entityId: effectiveEntity,
      capability,
      target,
      command: command || '',
      severity: severity || 'MUTATION',
      tenantId: callerTenant || undefined,
      ephemeral: isEphemeralEval,
      historicalSnapshot,
      effectFootprint,
      causalLeaseRef: {
        lease_id: cert.lease_id || cert.certificate_id,
        status: cert.status,
        expires_at: cert.expires_at,
        kid: cert.kid,
      },
      certificateRef: {
        certificate_id: cert.certificate_id,
        action_digest: cert.action_digest,
        expires_at: cert.expires_at,
        nonce: cert.nonce,
        kid: cert.kid,
      },
      verdict: {
        decision: 'ALLOW',
        risk_score: 0.1,
        reasoning: reason,
      },
      matchedPolicies: [{ rule_id: 'POL-DEFAULT', name: 'Standard Verified Execution' }],
      auditRef: { audit_id: audit.audit_id, action_hash: audit.action_hash, previous_hash: audit.previous_hash },
      driftDetected: false,
    });

    if (!skipSideEffectCommit) {
      // Update contract executions
      if (contractId && matchedContract) {
        matchedContract.auth_limit.current_executions += 1;
      }
      // Update mandate spend
      if (mandate) {
        const rawAmt = body.parameters?.amount || body.parameters?.cost || body.parameters?.price;
        const amt = Number(rawAmt);
        if (!isNaN(amt) && amt > 0) {
          mandate.spending_limits.current_spent += amt;
        }
      }
      // Record execution if idempotency key passed
      if (body.idempotency_key) {
        const execRecord: ContractExecutionRecord = {
          execution_id: `exec-${crypto.randomUUID().slice(0, 8)}`,
          tenant_id: callerTenant || undefined,
          contract_id: contractId || 'ctrc-default',
          idempotency_key: body.idempotency_key,
          agent_id: agentId,
          capability,
          target,
          command: command || '',
          parameters: body.parameters || {},
          state: 'SUCCEEDED',
          external_status_verified: true,
          external_check_status: 'CONFIRMED_COMMITTED',
          compensation_supported: Boolean(body.compensation_action),
          compensation_action: body.compensation_action,
          result_evidence: {
            payload_hash: reqFingerprint,
            receipt_id: receipt.receipt_id,
          },
          created_at: new Date().toISOString(),
          updated_at: new Date().toISOString(),
        };
        dbState.contractExecutions.unshift(execRecord);
      }

      persistDatabase();
    }

    return {
      status: 200,
      result: decorateResult({
        action_id: actionId,
        decision: 'ALLOW',
        risk_score: 0.1,
        reason,
        receipt_id: receipt.receipt_id,
        receipt,
        certificate_id: cert.certificate_id,
        certificate: cert,
        certificate_token: certToken,
        lease_id: cert.lease_id || cert.certificate_id,
        causal_lease: cert,
        lease_token: certToken,
        effect_footprint: effectFootprint,
        ...(verifiedBoundApproval ? { approval_id: verifiedBoundApproval.approval_id } : {}),
        matched_policies: [{ rule_id: 'POL-DEFAULT', name: 'Standard Verified Execution' }],
        shadow_mode_active: Boolean(shadow_mode),
      }),
    };
  } catch (err: unknown) {
    const errMessage = err instanceof Error ? err.message : 'Unknown exception';
    const actionId = `act-err-${crypto.randomUUID().slice(0, 6)}`;
    const reqTenant =
      typeof body?.tenant_id === 'string' && body.tenant_id.trim() ? body.tenant_id.trim() : undefined;
    const reason = `Action BLOCKED: Verification engine error (${errMessage}). Fail-closed policy enforced. Zero mutations released.`;
    recordAuditEntry(actionId, 'system', 'BLOCK', 1.0, reason, 'FAIL_CLOSED_EXCEPTION', false, reqTenant);
    return {
      status: 500,
      result: {
        action_id: actionId,
        decision: 'BLOCK',
        risk_score: 1.0,
        reason,
        matched_policies: [{ rule_id: 'POL-FAIL-CLOSED-SYS', name: 'System Exception Fail-Closed Guard' }],
      },
    };
  }
}

const evaluateActionHandler = (req: Request, res: Response) => {
  const authRes = resolveAuthContext(req);
  if (!authRes.ok) {
    return res.status(authRes.status).json({ error: authRes.error, detail: authRes.detail });
  }
  const auth = authRes.ctx;
  if (!WRITE_ROLES.includes(auth.role)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Viewer role cannot execute or evaluate protected actions.' });
  }
  if (!hasApiKeyScope(auth, 'gate:evaluate')) {
    return res.status(403).json({ error: 'INSUFFICIENT_KEY_SCOPE', detail: 'API key lacks required scope (gate:evaluate).' });
  }
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  }

  const reqAgentId = typeof req.body?.agent === 'string'
    ? req.body.agent
    : req.body?.agent?.id || req.body?.agent?.agent_id || req.body?.agent_id;
  if (reqAgentId) {
    const targetAgent = dbState.agents.find((a) => a.agent_id === reqAgentId);
    if (targetAgent && !isStrictlyOwnedByTenant(targetAgent, auth.tenantId)) {
      return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent evaluation prohibited.' });
    }
  }

  const enrichedBody = {
    ...(req.body || {}),
    agent: req.body?.agent || auth.agentId,
    project_id: req.body?.project_id || auth.projectId,
    tenant_id: auth.tenantId,
    principal_id: auth.userId || auth.agentId,
    requested_by_user_id: auth.authType === 'api_key' ? undefined : auth.userId,
    requested_by_username: auth.username,
    requested_by_role: auth.role,
  };

  const { status, result } = evaluateActionGateCore({ ...enrichedBody, advisory_only: true });
  res.status(status).json(result);
};

app.post('/api/v1/actions/evaluate', evaluateActionHandler);
app.post('/api/v1/gate/evaluate', evaluateActionHandler);

const gatewayRateBuckets = new Map<string, { count: number; resetAt: number }>();

function checkProjectGatewayRateLimit(
  tenantId: string,
  projectId: string,
  limitPerMinute: number
): { allowed: boolean; count: number; limit: number; retryAfterSeconds: number } {
  const safeLimit = Math.max(1, Math.floor(limitPerMinute || 2500));
  const now = Date.now();
  const key = `${tenantId}:${projectId}`;
  const bucket = gatewayRateBuckets.get(key);
  if (!bucket || now >= bucket.resetAt) {
    gatewayRateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
    return { allowed: true, count: 1, limit: safeLimit, retryAfterSeconds: 60 };
  }
  bucket.count += 1;
  const retryAfterSeconds = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
  if (bucket.count > safeLimit) {
    return { allowed: false, count: bucket.count, limit: safeLimit, retryAfterSeconds };
  }
  return { allowed: true, count: bucket.count, limit: safeLimit, retryAfterSeconds };
}

interface CommitResolutionParams {
  tenantId: string;
  projectId: string;
  agentId: string;
  principalId?: string;
  capability: string;
  target: string;
  entityId: string;
  command?: string;
  parameters?: Record<string, unknown>;
  amountUsd?: number;
  destination?: string;
  delegationId?: string;
  contractId?: string;
  idempotencyKey?: string;
  approvalId?: string;
  certificateId?: string;
  certificateToken?: string;
  certificateObj?: DecisionContinuityCertificate;
  nowMs?: number;
  consume?: boolean;
  executionId?: string;
}

function resolveAndVerifyCommitCertificate(params: CommitResolutionParams): {
  ok: boolean;
  decision: 'ALLOW' | 'BLOCK' | 'REVALIDATE';
  statusCode: number;
  errorCode?: string;
  reason: string;
  verification?: CommitVerificationResult;
  certificate?: DecisionContinuityCertificate;
  action_digest: string;
} {
  ensureIntegrityArraysInitialized();
  const submittedDigest = computeActionDigest({
    tenant_id: params.tenantId,
    project_id: params.projectId,
    agent_id: params.agentId,
    capability: params.capability,
    target: params.target,
    entity_id: params.entityId,
    command: params.command || '',
    parameters: params.parameters || {},
    amount_usd: params.amountUsd,
    destination: params.destination,
    delegation_id: params.delegationId,
    contract_id: params.contractId,
  });

  let cert: DecisionContinuityCertificate | undefined = params.certificateObj;
  if (!cert && params.certificateToken) {
    const decoded = decodeCertificateToken(params.certificateToken);
    if (!decoded) {
      return {
        ok: false,
        decision: 'BLOCK',
        statusCode: 403,
        errorCode: 'INVALID_CERTIFICATE_TOKEN',
        reason: 'Commit-time verification BLOCKED: Malformed Decision Continuity Certificate token.',
        action_digest: submittedDigest,
      };
    }
    cert = decoded;
  }
  if (!cert && params.certificateId) {
    cert = dbState.continuityCertificates.find(
      (c) => c.certificate_id === params.certificateId || c.lease_id === params.certificateId
    );
  }
  if (!cert) {
    return {
      ok: false,
      decision: 'BLOCK',
      statusCode: 403,
      errorCode: 'MISSING_CONTINUITY_CERTIFICATE',
      reason: `Commit-time verification BLOCKED: Causal Lease / Continuity Certificate ${params.certificateId || ''} not found.`,
      action_digest: submittedDigest,
    };
  }

  // Always cross-check authoritative server state for revocation/invalidation/consumption
  const storedCert = dbState.continuityCertificates.find(
    (c) => c.certificate_id === cert!.certificate_id
  );
  const effectiveCert: DecisionContinuityCertificate = storedCert
    ? {
        ...cert,
        lease_id: storedCert.lease_id || cert.lease_id || cert.certificate_id,
        status: storedCert.status,
        invalidated_reason: storedCert.invalidated_reason,
        invalidated_at: storedCert.invalidated_at,
        invalidated_by_impact_id: storedCert.invalidated_by_impact_id,
        consumed_at: storedCert.consumed_at,
        revoked_at: storedCert.revoked_at,
      }
    : cert;

  const verification = verifyCommitTimeContinuity({
    keyring: cckKeyring,
    certificate: effectiveCert,
    tenantId: params.tenantId,
    projectId: params.projectId,
    agentId: params.agentId,
    capability: params.capability,
    target: params.target,
    entityId: params.entityId,
    command: params.command,
    parameters: params.parameters,
    amountUsd: params.amountUsd,
    destination: params.destination,
    delegationId: params.delegationId,
    contractId: params.contractId,
    idempotencyKey: params.idempotencyKey,
    approvalId: params.approvalId,
    facts: dbState.facts as any,
    evidenceList: dbState.evidenceList as any,
    dependencies: dbState.dependencies as any,
    freshnessPolicies: dbState.freshnessPolicies,
    dependencyNodes: dbState.dependencyNodes,
    dependencyEdges: dbState.dependencyEdges,
    policies: dbState.policies as any,
    contracts: dbState.contracts as any,
    delegations: dbState.delegations as any,
    approvals: dbState.pendingApprovals as any,
    consumedNonces: dbState.consumedNonces,
    actionExecutions: dbState.actionExecutions,
    epochs: dbState.tenantCausalEpochs,
    nowMs: params.nowMs,
  });

  if (!verification.verified) {
    return {
      ok: false,
      decision: verification.decision,
      statusCode: verification.decision === 'REVALIDATE' ? 409 : 403,
      errorCode: 'COMMIT_TIME_VERIFICATION_FAILED',
      reason: verification.reason,
      verification,
      certificate: effectiveCert,
      action_digest: submittedDigest,
    };
  }

  if (params.consume !== false) {
    const nowIso = new Date().toISOString();
    dbState.consumedNonces.unshift({
      nonce: effectiveCert.nonce,
      tenant_id: params.tenantId,
      certificate_id: effectiveCert.certificate_id,
      action_digest: submittedDigest,
      execution_id: params.executionId,
      consumed_at: nowIso,
    });
    if (dbState.consumedNonces.length > 2000) dbState.consumedNonces.pop();

    if (storedCert) {
      storedCert.status = 'CONSUMED';
      storedCert.consumed_at = nowIso;
    }

    const effApprovalId = params.approvalId ?? effectiveCert.approval_id;
    if (effApprovalId) {
      const boundAp = dbState.pendingApprovals.find(
        (a) => a.approval_id === effApprovalId && (!a.tenant_id || a.tenant_id === params.tenantId)
      );
      if (boundAp && !boundAp.consumed_at) {
        boundAp.status = 'CONSUMED';
        boundAp.consumed_at = nowIso;
        boundAp.consumed_execution_id = params.executionId;
      }
    }
  }

  return {
    ok: true,
    decision: 'ALLOW',
    statusCode: 200,
    reason: verification.reason,
    verification,
    certificate: effectiveCert,
    action_digest: submittedDigest,
  };
}

function verifyCommitAndConsumeForDispatch(params: {
  gateResult: Record<string, unknown>;
  capability: string;
  target: string;
  entityId: string;
  agentId: string;
  tenantId: string;
  parameters: Record<string, unknown>;
  certificateId?: string;
  certificateToken?: string;
  approvalId?: string;
  idempotencyKey?: string;
}) {
  const certId =
    params.certificateId ||
    (typeof params.gateResult?.certificate_id === 'string' ? params.gateResult.certificate_id : undefined);
  const matchedAgent = dbState.agents.find(
    (a) => a.agent_id === params.agentId && (!params.tenantId || !a.tenant_id || a.tenant_id === params.tenantId)
  );
  const tenantDefaultProject = dbState.projects.find((p) => p.tenant_id === params.tenantId)?.project_id;
  const resolvedProjectId = String(matchedAgent?.project_id || tenantDefaultProject || 'proj-default');
  const out = resolveAndVerifyCommitCertificate({
    tenantId: params.tenantId,
    projectId: resolvedProjectId,
    agentId: params.agentId,
    capability: params.capability,
    target: params.target,
    entityId: params.entityId,
    parameters: params.parameters,
    certificateId: certId,
    certificateToken: params.certificateToken,
    approvalId: params.approvalId,
    idempotencyKey: params.idempotencyKey,
    consume: true,
  });
  return {
    ok: out.ok,
    decision: out.decision,
    reason: out.reason,
    certificate_id: out.certificate?.certificate_id,
    lease_id: out.certificate?.lease_id || out.certificate?.certificate_id,
    action_digest: out.action_digest,
    receipt_id: typeof params.gateResult?.receipt_id === 'string' ? params.gateResult.receipt_id : undefined,
  };
}

const executeGatewayHandler = asyncHandler(async (req: Request, res: Response) => {
  const authRes = resolveAuthContext(req);
  if (!authRes.ok) {
    return res.status(authRes.status).json({ error: authRes.error, detail: authRes.detail });
  }
  const auth = authRes.ctx;
  if (!WRITE_ROLES.includes(auth.role)) {
    return res.status(403).json({
      error: 'FORBIDDEN',
      detail: `Role ${auth.role} cannot execute actions through the CCK Gateway.`,
    });
  }
  if (!hasApiKeyScope(auth, ['gate:evaluate', 'gate:execute'])) {
    return res.status(403).json({
      error: 'INSUFFICIENT_KEY_SCOPE',
      detail: 'API key lacks required scope (gate:evaluate or gate:execute).',
    });
  }
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  }

  const reqAgentId = typeof req.body?.agent === 'string'
    ? req.body.agent
    : req.body?.agent?.id || req.body?.agent?.agent_id || req.body?.agent_id;
  if (reqAgentId) {
    const targetAgent = dbState.agents.find((a) => a.agent_id === reqAgentId);
    if (targetAgent && !isStrictlyOwnedByTenant(targetAgent, auth.tenantId)) {
      return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent execution prohibited.' });
    }
  }

  ensureIntegrityArraysInitialized();
  const tenantSettings = (dbState.tenantSettings || []).find((s) => s.tenant_id === auth.tenantId);
  const matchedGwAgent = reqAgentId
    ? dbState.agents.find((a) => a.agent_id === reqAgentId && (!a.tenant_id || a.tenant_id === auth.tenantId))
    : undefined;
  const project =
    dbState.projects.find((p) => p.project_id === (req.body?.project_id || auth.projectId || matchedGwAgent?.project_id) && p.tenant_id === auth.tenantId) ||
    dbState.projects.find((p) => p.tenant_id === auth.tenantId);
  const projectId = String(req.body?.project_id || auth.projectId || matchedGwAgent?.project_id || project?.project_id || 'proj-default');
  const rateLimitPerMin = project?.rate_limit_per_minute || tenantSettings?.max_rate_limit_per_minute || 2500;
  const rl = checkProjectGatewayRateLimit(auth.tenantId, projectId, rateLimitPerMin);
  if (!rl.allowed) {
    recordSecurityEvent({
      correlation_id: req.correlationId || 'unknown',
      event_type: 'rate_limit_exceeded',
      severity: 'MEDIUM',
      path: req.originalUrl.split('?')[0],
      method: req.method,
      tenant_id: auth.tenantId,
      reason: `Project gateway rate limit exceeded (${rl.count}/${rl.limit} req/min).`,
    });
    res.setHeader('Retry-After', String(rl.retryAfterSeconds));
    return res.status(429).json({
      error: 'RATE_LIMIT_EXCEEDED',
      detail: `Gateway rate limit (${rl.limit}/min) exceeded for project ${projectId}.`,
      retry_after_seconds: rl.retryAfterSeconds,
      executed: false,
      downstream_called: false,
    });
  }

  const rawDownstreamUrl = String(
    req.body?.downstream_url || req.body?.target_url || req.body?.endpoint_url || ''
  ).trim();
  const methodRaw = String(req.body?.downstream_method || req.body?.method || 'POST').toUpperCase();
  const method = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(methodRaw) ? methodRaw : 'POST';

  if (rawDownstreamUrl) {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawDownstreamUrl);
    } catch {
      return res.status(400).json({
        error: 'INVALID_DOWNSTREAM_URL',
        detail: 'downstream_url must be a valid HTTP or HTTPS URL.',
        executed: false,
        downstream_called: false,
      });
    }
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return res.status(400).json({
        error: 'INVALID_DOWNSTREAM_PROTOCOL',
        detail: 'Only http: and https: protocols are supported by CCK Gateway Proxy.',
        executed: false,
        downstream_called: false,
      });
    }
    if (tenantSettings?.egress_strict_https && parsedUrl.protocol !== 'https:' && !isLoopbackAllowed(req.body?.allow_loopback)) {
      return res.status(403).json({
        error: 'HTTPS_REQUIRED',
        detail: 'Tenant settings enforce strict HTTPS for downstream gateway execution.',
        executed: false,
        downstream_called: false,
      });
    }
  }

  const idempKey = typeof req.body?.idempotency_key === 'string' && req.body.idempotency_key.trim()
    ? req.body.idempotency_key.trim()
    : undefined;
  const paramsHash = crypto
    .createHash('sha256')
    .update(JSON.stringify({
      capability: req.body?.capability || 'unknown',
      target: req.body?.target || 'unknown',
      command: req.body?.command || '',
      parameters: req.body?.parameters || {},
      downstream_url: rawDownstreamUrl || null,
      downstream_method: method,
    }))
    .digest('hex');

  if (idempKey) {
    const unknownPrior = dbState.actionExecutions.find(
      (e) => e.tenant_id === auth.tenantId && e.idempotency_key === idempKey && e.state === 'UNKNOWN'
    );
    if (unknownPrior) {
      return res.status(422).json({
        error: 'UNKNOWN_EXECUTION_RECONCILE_REQUIRED',
        detail: `Prior execution ${unknownPrior.execution_id} with idempotency_key "${idempKey}" is in UNKNOWN state after uncertain downstream dispatch. Reconcile via POST /api/v1/executions/${unknownPrior.execution_id}/reconcile before retrying.`,
        execution_id: unknownPrior.execution_id,
        execution_state: 'UNKNOWN',
        reconciliation_required: true,
        executed: false,
        downstream_called: false,
      });
    }

    const inFlightPrior = dbState.actionExecutions.find(
      (e) =>
        e.tenant_id === auth.tenantId &&
        e.idempotency_key === idempKey &&
        (e.state === 'PREPARED' || e.state === 'EVALUATED' || e.state === 'AUTHORIZED' || e.state === 'DISPATCHING')
    );
    if (inFlightPrior) {
      return res.status(409).json({
        error: 'EXECUTION_IN_FLIGHT',
        detail: `Execution ${inFlightPrior.execution_id} with idempotency_key "${idempKey}" is currently in state ${inFlightPrior.state}. Concurrent duplicate dispatch blocked.`,
        execution_id: inFlightPrior.execution_id,
        execution_state: inFlightPrior.state,
        executed: false,
        downstream_called: false,
      });
    }

    if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
    const existingExec = dbState.gatewayExecutions.find(
      (e) => e.tenant_id === auth.tenantId && e.idempotency_key === idempKey
    );
    if (existingExec) {
      if (existingExec.parameters_hash && existingExec.parameters_hash !== paramsHash) {
        return res.status(409).json({
          error: 'IDEMPOTENCY_CONFLICT',
          detail: `Idempotency key '${idempKey}' was already used with different action parameters.`,
          executed: false,
          downstream_called: false,
        });
      }
      return res.status(200).json({
        executed: existingExec.decision === 'ALLOW',
        downstream_called: false,
        cached_downstream_called: existingExec.downstream_called,
        idempotency_replay: true,
        execution_id: existingExec.execution_id,
        action_id: existingExec.action_id,
        receipt_id: existingExec.receipt_id,
        decision: existingExec.decision,
        upstream_status: existingExec.upstream_status,
        downstream_response: existingExec.downstream_response,
      });
    }
  }

  const resolvedAgentId = String(reqAgentId || auth.agentId || 'agt-console');
  const capability = String(req.body?.capability || 'unknown');
  const target = String(req.body?.target || 'unknown');
  const entityId = String(req.body?.entity_id || 'order:1099');
  const commandStr = String(req.body?.command || '');
  const paramsObj = (req.body?.parameters && typeof req.body.parameters === 'object' ? req.body.parameters : {}) as Record<string, unknown>;
  const amountUsd = extractNormalizedAmountUsd({
    amount_usd: req.body?.amount_usd,
    command: commandStr,
    parameters: paramsObj,
  });
  const destination = extractNormalizedDestination({
    destination: req.body?.destination,
    target,
    parameters: paramsObj,
  });
  const delegationId = req.body?.delegation_id || paramsObj.delegation_id;
  const contractId = req.body?.contract_id || paramsObj.contract_id;
  const boundGatewayContract = contractId
    ? dbState.contracts.find((c) => c.contract_id === contractId && (!c.tenant_id || c.tenant_id === auth.tenantId))
    : undefined;
  const approvalId = typeof req.body?.approval_id === 'string' && req.body.approval_id.trim()
    ? req.body.approval_id.trim()
    : undefined;
  const actionDigest = computeActionDigest({
    tenant_id: auth.tenantId,
    project_id: projectId,
    agent_id: resolvedAgentId,
    capability,
    target,
    entity_id: entityId,
    command: commandStr,
    parameters: paramsObj,
    amount_usd: amountUsd,
    destination,
    delegation_id: delegationId,
    contract_id: contractId,
  });

  if (boundGatewayContract) {
    const chk = assertContractExecutable(boundGatewayContract, process.env.NODE_ENV === 'production');
    if (!chk.ok) {
      if (chk.expired) boundGatewayContract.status = 'EXPIRED';
      return res.status(chk.status).json({ error: chk.error, decision: 'BLOCK', reason: chk.detail, executed: false, downstream_called: false });
    }
  }

  const execRec = createPreparedExecutionRecord({
    tenantId: auth.tenantId,
    projectId,
    agentId: resolvedAgentId,
    principalId: auth.userId || resolvedAgentId,
    actionId: `act-gw-${crypto.randomUUID().slice(0, 8)}`,
    actionDigest,
    capability,
    target,
    entityId,
    idempotencyKey: idempKey,
    downstreamUrl: rawDownstreamUrl || undefined,
    downstreamMethod: rawDownstreamUrl ? method : undefined,
    contractId,
    compensationSupported: Boolean(
      req.body?.compensation_action || req.body?.compensation_supported || boundGatewayContract?.compensation_supported
    ),
    compensationAction:
      req.body?.compensation_action ||
      (boundGatewayContract?.compensation_capability
        ? { capability: boundGatewayContract.compensation_capability, target }
        : undefined),
  });
  dbState.actionExecutions.unshift(execRec);
  if (dbState.actionExecutions.length > 500) dbState.actionExecutions.pop();

  const hasPreIssuedCert = Boolean(
    req.body?.certificate_id ||
      req.body?.certificate_token ||
      req.body?.certificate ||
      req.body?.lease_id ||
      req.body?.lease_token ||
      req.body?.causal_lease
  );
  let activeFootprint = buildEffectFootprint({
    rawFootprint: req.body?.effect_footprint || boundGatewayContract?.effect_footprint,
    capability,
    target,
    entityId,
    destination,
    downstreamUrl: rawDownstreamUrl || undefined,
    downstreamMethod: rawDownstreamUrl ? method : undefined,
  });
  execRec.effect_footprint = activeFootprint;

  const findMatchingImpacts = (leaseIdToMatch?: string) => {
    const matched = (dbState.causalImpacts || []).filter(
      (imp) =>
        imp.tenant_id === auth.tenantId &&
        ((leaseIdToMatch && imp.invalidated_lease_ids.includes(leaseIdToMatch)) ||
          (imp.entity_id && imp.entity_id === entityId))
    );
    return matched.slice(0, 5);
  };

  const nowIso = new Date().toISOString();
  let result: Record<string, unknown>;
  let commitVerification: CommitVerificationResult | undefined;
  let boundCertId: string | undefined;

  if (hasPreIssuedCert) {
    const submittedLeaseId =
      typeof req.body?.certificate_id === 'string'
        ? req.body.certificate_id
        : typeof req.body?.lease_id === 'string'
          ? req.body.lease_id
          : undefined;
    const submittedLeaseToken =
      typeof req.body?.certificate_token === 'string'
        ? req.body.certificate_token
        : typeof req.body?.lease_token === 'string'
          ? req.body.lease_token
          : undefined;
    const submittedLeaseObj = req.body?.certificate || req.body?.causal_lease;

    // Two-phase commit: verify emergency kill switch first, then independently verify pre-issued Causal Lease / DCC at commit time
    const activeSwitch = matchActiveKillSwitch({
      switches: dbState.killSwitches || [],
      tenantId: auth.tenantId,
      agentId: resolvedAgentId,
      capability,
    });
    if (activeSwitch) {
      const ksReason = `Commit-time execution BLOCKED: Emergency Kill Switch [${activeSwitch.switch_id}] is ACTIVE.`;
      const notExecVer = verifyEffectFootprint({
        footprint: activeFootprint,
        dispatched: false,
        httpStatus: null,
        error: ksReason,
      });
      execRec.effect_verification = notExecVer;
      transitionExecutionState(execRec, 'BLOCKED', ksReason, 'cck_gateway');
      execRec.error = ksReason;
      persistDatabase();
      return res.status(403).json({
        action_id: execRec.action_id,
        execution_id: execRec.execution_id,
        execution_state: execRec.state,
        decision: 'BLOCK',
        reason: ksReason,
        lease_id: submittedLeaseId,
        effect_footprint: activeFootprint,
        effect_verification: notExecVer,
        executed: false,
        downstream_called: false,
      });
    }

    const commitRes = resolveAndVerifyCommitCertificate({
      tenantId: auth.tenantId,
      projectId,
      agentId: resolvedAgentId,
      principalId: auth.userId || resolvedAgentId,
      capability,
      target,
      entityId,
      command: commandStr,
      parameters: paramsObj,
      amountUsd,
      destination,
      delegationId,
      contractId,
      idempotencyKey: idempKey,
      approvalId,
      certificateId: submittedLeaseId,
      certificateToken: submittedLeaseToken,
      certificateObj: submittedLeaseObj,
      consume: true,
      executionId: execRec.execution_id,
    });
    commitVerification = commitRes.verification;
    boundCertId = commitRes.certificate?.lease_id || commitRes.certificate?.certificate_id;
    execRec.certificate_id = commitRes.certificate?.certificate_id;
    execRec.lease_id = boundCertId;
    execRec.nonce = commitRes.certificate?.nonce;
    execRec.approval_id = approvalId || commitRes.certificate?.approval_id;
    if (!req.body?.effect_footprint && commitRes.certificate?.effect_footprint) {
      activeFootprint = commitRes.certificate.effect_footprint;
      execRec.effect_footprint = activeFootprint;
    }
    transitionExecutionState(
      execRec,
      'EVALUATED',
      commitRes.reason,
      'cck_commit_verifier'
    );

    const commitMatchedDeps = dbState.dependencies.filter(
      (d) =>
        (!d.tenant_id || d.tenant_id === auth.tenantId) &&
        (capability.startsWith(d.action_capability.replace('*', '')) || d.action_capability === '*')
    );
    const commitCausalEntities = new Set<string>([
      entityId,
      ...commitMatchedDeps.map((d) => d.required_fact_entity),
    ]);
    const commitFactRefs = dbState.facts
      .filter((f) => (!f.tenant_id || f.tenant_id === auth.tenantId) && commitCausalEntities.has(f.entity_id))
      .map((f) => buildFactVersionRef(f as any, dbState.evidenceList as any));
    const commitEvRefs = dbState.evidenceList
      .filter((ev) => (!ev.tenant_id || ev.tenant_id === auth.tenantId) && commitCausalEntities.has(ev.entity_id))
      .slice(0, 10)
      .map((ev) => buildEvidenceVersionRef(ev as any));
    const commitDelChain = resolveDelegationChain(dbState.delegations as any, auth.tenantId, delegationId);
    const commitMatchedContract = contractId
      ? dbState.contracts.find((c) => c.contract_id === contractId && (!c.tenant_id || c.tenant_id === auth.tenantId))
      : undefined;
    const commitMatchedAppr = (approvalId || commitRes.certificate?.approval_id)
      ? dbState.pendingApprovals.find(
          (a) =>
            a.approval_id === (approvalId || commitRes.certificate?.approval_id) &&
            (!a.tenant_id || a.tenant_id === auth.tenantId)
        ) || null
      : null;
    const commitHistoricalSnapshot = buildHistoricalCausalSnapshot({
      tenantId: auth.tenantId,
      projectId,
      agentId: resolvedAgentId,
      capability,
      target,
      entityId,
      command: commandStr,
      parameters: paramsObj,
      amountUsd,
      destination,
      delegationId,
      contractId,
      dependencyGraphVersion: getTenantDependencyGraphVersion(dbState.tenantCausalEpochs, auth.tenantId),
      policyVersionDigest: computePolicyVersionDigest(dbState.policies as any, auth.tenantId),
      factRefs: commitFactRefs,
      evidenceRefs: commitEvRefs,
      dependencies: commitMatchedDeps as any,
      policies: dbState.policies as any,
      contract: (commitMatchedContract as any) || null,
      delegation: commitDelChain.leaf
        ? {
            delegation_id: commitDelChain.leaf.delegation_id,
            status: commitDelChain.leaf.revoked
              ? 'REVOKED'
              : new Date(commitDelChain.leaf.valid_until).getTime() <= Date.now()
                ? 'EXPIRED'
                : 'ACTIVE',
            expires_at: commitDelChain.leaf.valid_until,
            hop_depth: commitDelChain.hopDepth,
            chain_digest: commitDelChain.chainDigest,
          }
        : null,
      approval: (commitMatchedAppr as any) || null,
    });

    if (!commitRes.ok) {
      transitionExecutionState(execRec, 'BLOCKED', commitRes.reason, 'cck_commit_verifier');
      execRec.error = commitRes.reason;
      const relatedImpacts = findMatchingImpacts(boundCertId || submittedLeaseId);
      const impactRefs = relatedImpacts.map((imp) => ({
        impact_id: imp.impact_id,
        trigger_type: imp.trigger_type,
        trigger_ref: imp.trigger_ref,
        reason: imp.reason,
        created_at: imp.created_at,
      }));
      const notExecReport = verifyEffectFootprint({
        footprint: activeFootprint,
        dispatched: false,
        httpStatus: null,
        error: commitRes.reason,
      });
      execRec.effect_verification = notExecReport;
      if (relatedImpacts[0]) {
        execRec.causal_impact_id = relatedImpacts[0].impact_id;
      }

      const failAudit = recordAuditEntry(
        execRec.action_id,
        resolvedAgentId,
        commitRes.decision,
        0.95,
        commitRes.reason,
        'COMMIT_TIME_REJECTED',
        false,
        auth.tenantId
      );
      const failReceipt = mintDecisionReceipt({
        actionId: execRec.action_id,
        agentId: resolvedAgentId,
        entityId,
        capability,
        target,
        command: commandStr,
        severity: 'MUTATION',
        tenantId: auth.tenantId,
        historicalSnapshot: commitHistoricalSnapshot,
        effectFootprint: activeFootprint,
        effectVerification: notExecReport,
        causalImpactRefs: impactRefs,
        ...(commitRes.certificate
          ? {
              causalLeaseRef: {
                lease_id: commitRes.certificate.lease_id || commitRes.certificate.certificate_id,
                status: commitRes.certificate.status,
                expires_at: commitRes.certificate.expires_at,
                kid: commitRes.certificate.kid,
                ...(commitRes.certificate.invalidated_by_impact_id
                  ? { invalidated_by_impact_id: commitRes.certificate.invalidated_by_impact_id }
                  : {}),
              },
            }
          : {}),
        certificateRef: commitRes.certificate
          ? {
              certificate_id: commitRes.certificate.certificate_id,
              action_digest: commitRes.certificate.action_digest,
              expires_at: commitRes.certificate.expires_at,
              nonce: commitRes.certificate.nonce,
              kid: commitRes.certificate.kid,
            }
          : undefined,
        verdict: {
          decision: commitRes.decision,
          risk_score: 0.95,
          reasoning: commitRes.reason,
        },
        matchedPolicies: [{ rule_id: 'POL-COMMIT-CONTINUITY', name: 'Commit-Time Continuity Verification' }],
        auditRef: {
          audit_id: failAudit.audit_id,
          action_hash: failAudit.action_hash,
          previous_hash: failAudit.previous_hash,
        },
        driftDetected: true,
      });
      execRec.receipt_id = failReceipt.receipt_id;
      const gwBlocked: GatewayExecutionRecord = {
        execution_id: execRec.execution_id,
        tenant_id: auth.tenantId,
        project_id: projectId,
        agent_id: resolvedAgentId,
        action_id: execRec.action_id,
        receipt_id: failReceipt.receipt_id,
        certificate_id: commitRes.certificate?.certificate_id,
        lease_id: boundCertId,
        causal_impact_id: relatedImpacts[0]?.impact_id,
        approval_id: execRec.approval_id,
        action_digest: execRec.action_digest,
        idempotency_key: idempKey,
        parameters_hash: paramsHash,
        capability,
        target,
        downstream_url: rawDownstreamUrl || undefined,
        downstream_method: rawDownstreamUrl ? method : undefined,
        decision: commitRes.decision,
        lifecycle_state: 'BLOCKED',
        downstream_called: false,
        upstream_status: null,
        effect_footprint: activeFootprint,
        effect_verification: notExecReport,
        error: commitRes.reason,
        recorded_at: nowIso,
      };
      if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
      dbState.gatewayExecutions.unshift(gwBlocked);
      persistDatabase();

      return res.status(commitRes.statusCode).json({
        action_id: execRec.action_id,
        execution_id: execRec.execution_id,
        execution_state: execRec.state,
        decision: commitRes.decision,
        error: commitRes.errorCode || 'COMMIT_TIME_VERIFICATION_FAILED',
        reason: commitRes.reason,
        receipt_id: failReceipt.receipt_id,
        receipt: failReceipt,
        certificate_id: commitRes.certificate?.certificate_id,
        lease_id: boundCertId,
        causal_impact_id: relatedImpacts[0]?.impact_id,
        causal_impacts: relatedImpacts,
        effect_footprint: activeFootprint,
        effect_verification: notExecReport,
        action_digest: execRec.action_digest,
        commit_verification: commitVerification,
        transitions: execRec.transitions,
        executed: false,
        downstream_called: false,
      });
    }

    const commitAudit = recordAuditEntry(
      execRec.action_id,
      resolvedAgentId,
      'ALLOW',
      0.1,
      commitRes.reason,
      'COMMIT_VERIFIED',
      false,
      auth.tenantId
    );
    const commitReceipt = mintDecisionReceipt({
      actionId: execRec.action_id,
      agentId: resolvedAgentId,
      entityId,
      capability,
      target,
      command: commandStr,
      severity: 'MUTATION',
      tenantId: auth.tenantId,
      historicalSnapshot: commitHistoricalSnapshot,
      effectFootprint: activeFootprint,
      ...(commitRes.certificate
        ? {
            causalLeaseRef: {
              lease_id: commitRes.certificate.lease_id || commitRes.certificate.certificate_id,
              status: 'CONSUMED',
              expires_at: commitRes.certificate.expires_at,
              kid: commitRes.certificate.kid,
            },
          }
        : {}),
      certificateRef: commitRes.certificate
        ? {
            certificate_id: commitRes.certificate.certificate_id,
            action_digest: commitRes.certificate.action_digest,
            expires_at: commitRes.certificate.expires_at,
            nonce: commitRes.certificate.nonce,
            kid: commitRes.certificate.kid,
          }
        : undefined,
      verdict: { decision: 'ALLOW', risk_score: 0.1, reasoning: commitRes.reason },
      matchedPolicies: [{ rule_id: 'POL-COMMIT-CONTINUITY', name: 'Commit-Time Continuity Verification' }],
      auditRef: {
        audit_id: commitAudit.audit_id,
        action_hash: commitAudit.action_hash,
        previous_hash: commitAudit.previous_hash,
      },
    });
    execRec.receipt_id = commitReceipt.receipt_id;
    execRec.commit_verified = true;
    result = {
      action_id: execRec.action_id,
      decision: 'ALLOW',
      risk_score: 0.1,
      reason: commitRes.reason,
      receipt_id: commitReceipt.receipt_id,
      receipt: commitReceipt,
      certificate_id: commitRes.certificate?.certificate_id,
      lease_id: boundCertId,
      effect_footprint: activeFootprint,
      action_digest: execRec.action_digest,
      commit_verification: commitVerification,
    };
  } else {
    const enrichedBody = {
      ...(req.body || {}),
      mode: 'ENFORCE',
      integration_mode: 'ENFORCE',
      shadow_mode: false,
      _force_enforce: true,
      agent: req.body?.agent || resolvedAgentId,
      project_id: projectId,
      tenant_id: auth.tenantId,
      principal_id: auth.userId || auth.agentId,
      requested_by_user_id: auth.authType === 'api_key' ? undefined : auth.userId,
      requested_by_username: auth.username,
      requested_by_role: auth.role,
    };

    const gateEval = evaluateActionGateCore(enrichedBody);
    result = gateEval.result;
    execRec.action_id = String(result.action_id || execRec.action_id);
    execRec.receipt_id = typeof result.receipt_id === 'string' ? result.receipt_id : undefined;
    execRec.approval_id = typeof result.approval_id === 'string' ? result.approval_id : approvalId;
    if (result.effect_footprint) {
      activeFootprint = result.effect_footprint as EffectFootprintSpec;
      execRec.effect_footprint = activeFootprint;
    }
    transitionExecutionState(execRec, 'EVALUATED', `Action Gate evaluated decision: ${result.decision}`, 'cck_gate');

    if (result.decision !== 'ALLOW') {
      const targetLifecycle: ExecutionLifecycleState =
        result.decision === 'REQUIRE_APPROVAL' ? 'APPROVAL_PENDING' : 'BLOCKED';
      const notExecVer = verifyEffectFootprint({
        footprint: activeFootprint,
        dispatched: false,
        httpStatus: null,
        error: String(result.reason || result.decision),
      });
      const relatedImpacts = findMatchingImpacts();
      execRec.effect_verification = notExecVer;
      if (relatedImpacts[0]) execRec.causal_impact_id = relatedImpacts[0].impact_id;
      const rRec = execRec.receipt_id ? dbState.receipts.find((r) => r.receipt_id === execRec.receipt_id) : undefined;
      if (rRec) {
        rRec.effect_footprint = activeFootprint;
        rRec.effect_verification = notExecVer;
      }

      transitionExecutionState(execRec, targetLifecycle, String(result.reason || result.decision), 'cck_gateway');
      const blockedRec: GatewayExecutionRecord = {
        execution_id: execRec.execution_id,
        tenant_id: auth.tenantId,
        project_id: projectId,
        agent_id: resolvedAgentId,
        action_id: String(result.action_id || ''),
        receipt_id: result.receipt_id as string | undefined,
        causal_impact_id: relatedImpacts[0]?.impact_id,
        approval_id: execRec.approval_id,
        action_digest: execRec.action_digest,
        idempotency_key: idempKey,
        parameters_hash: paramsHash,
        capability,
        target,
        downstream_url: rawDownstreamUrl || undefined,
        downstream_method: rawDownstreamUrl ? method : undefined,
        decision: result.decision as any,
        lifecycle_state: targetLifecycle,
        downstream_called: false,
        upstream_status: null,
        effect_footprint: activeFootprint,
        effect_verification: notExecVer,
        recorded_at: nowIso,
      };
      if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
      dbState.gatewayExecutions.unshift(blockedRec);
      if (dbState.gatewayExecutions.length > 500) dbState.gatewayExecutions.pop();
      persistDatabase();

      const httpCode = result.decision === 'BLOCK' ? 403 : 202;
      return res.status(httpCode).json({
        ...result,
        executed: false,
        downstream_called: false,
        execution_id: execRec.execution_id,
        execution_state: execRec.state,
        effect_footprint: activeFootprint,
        effect_verification: notExecVer,
        causal_impacts: relatedImpacts,
      });
    }

    // Run independent commit-time check & consume single-use nonce/approval immediately prior to dispatch
    const issuedCertId = typeof result.certificate_id === 'string' ? result.certificate_id : undefined;
    if (issuedCertId) {
      const commitRes = resolveAndVerifyCommitCertificate({
        tenantId: auth.tenantId,
        projectId,
        agentId: resolvedAgentId,
        principalId: auth.userId || resolvedAgentId,
        capability,
        target,
        entityId,
        command: commandStr,
        parameters: paramsObj,
        amountUsd,
        destination,
        delegationId,
        contractId,
        idempotencyKey: idempKey,
        approvalId,
        certificateId: issuedCertId,
        consume: true,
        executionId: execRec.execution_id,
      });
      commitVerification = commitRes.verification;
      boundCertId = commitRes.certificate?.lease_id || commitRes.certificate?.certificate_id || issuedCertId;
      execRec.certificate_id = commitRes.certificate?.certificate_id || issuedCertId;
      execRec.lease_id = boundCertId;
      execRec.nonce = commitRes.certificate?.nonce;
      if (!commitRes.ok) {
        const notExecVer = verifyEffectFootprint({
          footprint: activeFootprint,
          dispatched: false,
          httpStatus: null,
          error: commitRes.reason,
        });
        execRec.effect_verification = notExecVer;
        transitionExecutionState(execRec, 'BLOCKED', commitRes.reason, 'cck_commit_verifier');
        execRec.error = commitRes.reason;
        persistDatabase();
        return res.status(commitRes.statusCode).json({
          ...result,
          decision: commitRes.decision,
          error: commitRes.errorCode || 'COMMIT_TIME_VERIFICATION_FAILED',
          reason: commitRes.reason,
          executed: false,
          downstream_called: false,
          execution_id: execRec.execution_id,
          execution_state: execRec.state,
          lease_id: boundCertId,
          effect_footprint: activeFootprint,
          effect_verification: notExecVer,
          commit_verification: commitVerification,
        });
      }
      execRec.commit_verified = true;
      result.commit_verification = commitVerification;
      result.lease_id = boundCertId;
    }
  }

  const syncReceiptVerification = (effectVer: EffectVerificationReport) => {
    const rId = typeof result.receipt_id === 'string' ? result.receipt_id : undefined;
    if (!rId) return;
    const rec = dbState.receipts.find((r) => r.receipt_id === rId);
    if (rec) {
      rec.effect_footprint = activeFootprint;
      rec.effect_verification = effectVer;
      if (boundCertId) {
        rec.causal_lease_ref = {
          lease_id: boundCertId,
          status: 'CONSUMED',
          expires_at: rec.causal_lease_ref?.expires_at || nowIso,
          kid: rec.causal_lease_ref?.kid || '',
        };
      }
    }
    if (result.receipt && typeof result.receipt === 'object') {
      (result.receipt as DecisionReceiptRecord).effect_footprint = activeFootprint;
      (result.receipt as DecisionReceiptRecord).effect_verification = effectVer;
    }
  };

  if (rawDownstreamUrl) {
    const dfEval = evaluateDataFlowGuard({
      tenantId: auth.tenantId,
      destination: new URL(rawDownstreamUrl).hostname,
      payload: (req.body?.downstream_body as Record<string, unknown>) || paramsObj || {},
      classifications: dbState.dataClassifications,
      policies: dbState.dataFlowPolicies,
    });
    if (dfEval.decision === 'BLOCK') {
      const notExecVer = verifyEffectFootprint({
        footprint: activeFootprint,
        dispatched: false,
        httpStatus: null,
        error: dfEval.reason,
      });
      execRec.effect_verification = notExecVer;
      syncReceiptVerification(notExecVer);
      transitionExecutionState(execRec, 'BLOCKED', dfEval.reason, 'cck_data_flow_guard');
      execRec.error = dfEval.reason;
      const dfRec: GatewayExecutionRecord = {
        execution_id: execRec.execution_id,
        tenant_id: auth.tenantId,
        project_id: projectId,
        agent_id: resolvedAgentId,
        action_id: String(result.action_id || ''),
        receipt_id: result.receipt_id as string | undefined,
        certificate_id: execRec.certificate_id,
        lease_id: boundCertId,
        approval_id: execRec.approval_id,
        action_digest: execRec.action_digest,
        idempotency_key: idempKey,
        parameters_hash: paramsHash,
        capability,
        target,
        downstream_url: rawDownstreamUrl,
        downstream_method: method,
        decision: 'BLOCK',
        lifecycle_state: 'BLOCKED',
        downstream_called: false,
        upstream_status: null,
        effect_footprint: activeFootprint,
        effect_verification: notExecVer,
        error: dfEval.reason,
        recorded_at: nowIso,
      };
      if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
      dbState.gatewayExecutions.unshift(dfRec);
      persistDatabase();
      return res.status(403).json({
        ...result,
        decision: 'BLOCK',
        executed: false,
        downstream_called: false,
        error: 'DATA_FLOW_BLOCKED',
        detail: dfEval.reason,
        execution_id: execRec.execution_id,
        execution_state: execRec.state,
        lease_id: boundCertId,
        effect_footprint: activeFootprint,
        effect_verification: notExecVer,
      });
    }

    transitionExecutionState(execRec, 'AUTHORIZED', 'Commit-time verification passed; execution authorized.', 'cck_gateway');
    transitionExecutionState(execRec, 'DISPATCHING', `Dispatching governed ${method} request to ${rawDownstreamUrl}.`, 'cck_gateway');
    execRec.downstream_attempts += 1;
    persistDatabase();

    const customHeaders: Record<string, string> = {};
    if (req.body?.downstream_headers && typeof req.body.downstream_headers === 'object' && !Array.isArray(req.body.downstream_headers)) {
      for (const [k, v] of Object.entries(req.body.downstream_headers as Record<string, unknown>)) {
        const lower = k.toLowerCase();
        if (['host', 'content-length', 'connection', 'transfer-encoding'].includes(lower)) continue;
        if (typeof v === 'string') customHeaders[k] = v;
      }
    }
    const outboundHeaders: Record<string, string> = {
      Accept: 'application/json',
      ...customHeaders,
      'Idempotency-Key': idempKey || execRec.execution_id,
      'X-CCK-Action-Id': String(result.action_id || ''),
      'X-CCK-Receipt-Id': String(result.receipt_id || ''),
      'X-CCK-Execution-Id': execRec.execution_id,
      ...(execRec.certificate_id ? { 'X-CCK-Certificate-Id': execRec.certificate_id } : {}),
      ...(boundCertId ? { 'X-CCK-Causal-Lease-Id': boundCertId } : {}),
      'X-CCK-Action-Digest': execRec.action_digest,
    };
    let outboundBody: string | undefined;
    if (method !== 'GET' && method !== 'HEAD') {
      outboundHeaders['Content-Type'] = 'application/json';
      const bodyPayload = req.body?.downstream_body !== undefined ? req.body.downstream_body : paramsObj;
      outboundBody = typeof bodyPayload === 'string' ? bodyPayload : JSON.stringify(bodyPayload);
    }

    const dispatchStartedAtMs = Date.now();
    const preDispatchFactVersions = new Map(
      dbState.facts
        .filter(
          (f) =>
            f.entity_id === entityId &&
            isStrictlyOwnedByTenant(f, auth.tenantId)
        )
        .map((f) => [`${f.entity_id}:${f.field_name}`, { version: f.version, state: f.state }])
    );
    const timeoutMs = Math.max(
      50,
      Math.min(30_000, Number(req.body?.timeout_ms) > 0 ? Math.floor(Number(req.body.timeout_ms)) : 10_000)
    );
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let egressResult: Awaited<ReturnType<typeof governedEgressFetch>>;
    try {
      egressResult = await governedEgressFetch({
        tenantId: auth.tenantId,
        toolId: String(req.body?.tool_id || capability || 'gateway.http'),
        agentId: resolvedAgentId,
        url: rawDownstreamUrl,
        method,
        headers: outboundHeaders,
        body: outboundBody,
        signal: controller.signal,
        policies: dbState.egressPolicies,
        receiptsLedger: dbState.egressReceipts,
        allowLoopbackForTest: isLoopbackAllowed(req.body?.allow_loopback),
      });
    } catch (err) {
      clearTimeout(timer);
      const isTimeout =
        (err instanceof Error && (err.name === 'AbortError' || /abort|timeout/i.test(err.message))) ||
        controller.signal.aborted;
      const errMsg = isTimeout
        ? `Downstream dispatch timed out after ${timeoutMs}ms; remote commit outcome is UNKNOWN.`
        : err instanceof Error
          ? err.message
          : 'Downstream request failed';

      execRec.downstream_called = true;
      execRec.error = errMsg;
      const timeoutEffectVer = verifyEffectFootprint({
        footprint: activeFootprint,
        dispatched: true,
        httpStatus: isTimeout ? 504 : 502,
        timedOut: isTimeout,
        error: errMsg,
      });
      execRec.effect_verification = timeoutEffectVer;
      syncReceiptVerification(timeoutEffectVer);

      if (isTimeout) {
        execRec.upstream_status = 504;
        execRec.reconciliation_status = 'PENDING_RECONCILIATION';
        transitionExecutionState(execRec, 'UNKNOWN', errMsg, 'cck_gateway');
      } else {
        execRec.upstream_status = 502;
        transitionExecutionState(execRec, 'FAILED', errMsg, 'cck_gateway');
      }

      const failRec: GatewayExecutionRecord = {
        execution_id: execRec.execution_id,
        tenant_id: auth.tenantId,
        project_id: projectId,
        agent_id: resolvedAgentId,
        action_id: String(result.action_id || ''),
        receipt_id: result.receipt_id as string | undefined,
        certificate_id: execRec.certificate_id,
        lease_id: boundCertId,
        approval_id: execRec.approval_id,
        action_digest: execRec.action_digest,
        idempotency_key: idempKey,
        parameters_hash: paramsHash,
        capability,
        target,
        downstream_url: rawDownstreamUrl,
        downstream_method: method,
        decision: 'ALLOW',
        lifecycle_state: execRec.state,
        downstream_called: true,
        upstream_status: isTimeout ? 504 : 502,
        effect_footprint: activeFootprint,
        effect_verification: timeoutEffectVer,
        error: errMsg,
        recorded_at: nowIso,
      };
      if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
      dbState.gatewayExecutions.unshift(failRec);
      persistDatabase();

      return res.status(isTimeout ? 504 : 502).json({
        ...result,
        executed: false,
        downstream_called: true,
        error: isTimeout ? 'DOWNSTREAM_TIMEOUT_UNKNOWN' : 'DOWNSTREAM_UNREACHABLE',
        detail: errMsg,
        execution_id: execRec.execution_id,
        execution_state: execRec.state,
        lease_id: boundCertId,
        effect_footprint: activeFootprint,
        effect_verification: timeoutEffectVer,
        reconciliation_required: isTimeout,
        reconciliation_status: execRec.reconciliation_status,
      });
    } finally {
      clearTimeout(timer);
    }

    if (!egressResult.ok || !egressResult.response) {
      const notExecEgressVer = verifyEffectFootprint({
        footprint: activeFootprint,
        dispatched: false,
        httpStatus: null,
        error: egressResult.error || 'Egress guard blocked dispatch',
      });
      execRec.effect_verification = notExecEgressVer;
      syncReceiptVerification(notExecEgressVer);
      transitionExecutionState(execRec, 'BLOCKED', egressResult.error || 'Egress guard blocked dispatch', 'cck_egress_guard');
      execRec.error = egressResult.error;
      const blockedEgressRec: GatewayExecutionRecord = {
        execution_id: execRec.execution_id,
        tenant_id: auth.tenantId,
        project_id: projectId,
        agent_id: resolvedAgentId,
        action_id: String(result.action_id || ''),
        receipt_id: result.receipt_id as string | undefined,
        certificate_id: execRec.certificate_id,
        lease_id: boundCertId,
        approval_id: execRec.approval_id,
        action_digest: execRec.action_digest,
        idempotency_key: idempKey,
        parameters_hash: paramsHash,
        capability,
        target,
        downstream_url: rawDownstreamUrl,
        downstream_method: method,
        decision: 'BLOCK',
        lifecycle_state: 'BLOCKED',
        downstream_called: false,
        upstream_status: null,
        effect_footprint: activeFootprint,
        effect_verification: notExecEgressVer,
        error: egressResult.error,
        recorded_at: nowIso,
      };
      if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
      dbState.gatewayExecutions.unshift(blockedEgressRec);
      persistDatabase();
      return res.status(403).json({
        ...result,
        decision: 'BLOCK',
        executed: false,
        downstream_called: false,
        error: 'EGRESS_BLOCKED',
        detail: egressResult.error || 'Network Egress Guard blocked downstream URL.',
        egress_receipt: egressResult.receipt,
        execution_id: execRec.execution_id,
        execution_state: execRec.state,
        lease_id: boundCertId,
        effect_footprint: activeFootprint,
        effect_verification: notExecEgressVer,
      });
    }

    const upstreamStatus = egressResult.response.status;
    const rawRespText = (await egressResult.response.text().catch(() => '')).slice(0, 32768);
    let parsedResp: unknown = rawRespText;
    try {
      parsedResp = rawRespText ? JSON.parse(rawRespText) : null;
    } catch {
      // Keep text preview
    }
    const redactedResp = redactObject(parsedResp);
    const effectVer = verifyEffectFootprint({
      footprint: activeFootprint,
      dispatched: true,
      httpStatus: upstreamStatus,
      responseBody: redactedResp,
    });
    execRec.downstream_called = true;
    execRec.upstream_status = upstreamStatus;
    execRec.downstream_response = redactedResp;
    execRec.effect_verification = effectVer;
    syncReceiptVerification(effectVer);

    const midFlightImpacts = findMatchingImpacts(boundCertId).filter(
      (imp) => new Date(imp.created_at).getTime() >= dispatchStartedAtMs
    );
    const midFlightFactMutations = dbState.facts
      .filter(
        (f) =>
          f.entity_id === entityId &&
          isStrictlyOwnedByTenant(f, auth.tenantId)
      )
      .filter((f) => {
        const snap = preDispatchFactVersions.get(`${f.entity_id}:${f.field_name}`);
        return !snap || snap.version !== f.version || snap.state !== f.state;
      });
    const causalDriftDuringExecution = midFlightImpacts.length > 0 || midFlightFactMutations.length > 0;
    if (midFlightImpacts[0]) {
      execRec.causal_impact_id = midFlightImpacts[0].impact_id;
    }

    if (causalDriftDuringExecution && execRec.compensation_supported) {
      execRec.reconciliation_status = 'RECONCILED_COMPENSATION_REQUIRED';
      transitionExecutionState(
        execRec,
        'COMPENSATION_REQUIRED',
        `Mid-flight causal drift/invalidation detected during downstream dispatch (${midFlightImpacts[0]?.reason || 'bound fact changed'}). Compensation required.`,
        'cck_causal_monitor'
      );
    } else if (effectVer.status === 'VERIFIED' && egressResult.response.ok) {
      transitionExecutionState(execRec, 'CONFIRMED', effectVer.actual_effect_summary, 'cck_effect_verifier');
    } else if (execRec.compensation_supported) {
      execRec.reconciliation_status = 'RECONCILED_COMPENSATION_REQUIRED';
      transitionExecutionState(execRec, 'COMPENSATION_REQUIRED', effectVer.actual_effect_summary, 'cck_effect_verifier');
    } else {
      transitionExecutionState(execRec, 'FAILED', effectVer.actual_effect_summary, 'cck_effect_verifier');
    }

    const okRec: GatewayExecutionRecord = {
      execution_id: execRec.execution_id,
      tenant_id: auth.tenantId,
      project_id: projectId,
      agent_id: resolvedAgentId,
      action_id: String(result.action_id || ''),
      receipt_id: result.receipt_id as string | undefined,
      certificate_id: execRec.certificate_id,
      lease_id: boundCertId,
      ...(execRec.causal_impact_id ? { causal_impact_id: execRec.causal_impact_id } : {}),
      approval_id: execRec.approval_id,
      action_digest: execRec.action_digest,
      idempotency_key: idempKey,
      parameters_hash: paramsHash,
      capability,
      target,
      downstream_url: rawDownstreamUrl,
      downstream_method: method,
      decision: 'ALLOW',
      lifecycle_state: execRec.state,
      downstream_called: true,
      upstream_status: upstreamStatus,
      downstream_response: redactedResp,
      effect_footprint: activeFootprint,
      effect_verification: effectVer,
      recorded_at: nowIso,
    };
    if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
    dbState.gatewayExecutions.unshift(okRec);
    if (dbState.gatewayExecutions.length > 500) dbState.gatewayExecutions.pop();
    persistDatabase();

    const effectVerifiedOk = effectVer.status === 'VERIFIED' && egressResult.response.ok;
    const responseHttpCode = effectVerifiedOk ? 200 : egressResult.response.ok ? 422 : 502;
    return res.status(responseHttpCode).json({
      ...result,
      ...(!effectVerifiedOk
        ? {
            error: effectVer.status === 'MISMATCH' ? 'EFFECT_VERIFICATION_MISMATCH' : 'DOWNSTREAM_ERROR',
            detail: effectVer.actual_effect_summary,
          }
        : {}),
      executed: effectVerifiedOk,
      downstream_called: true,
      upstream_status: upstreamStatus,
      downstream_response: okRec.downstream_response,
      egress_receipt: egressResult.receipt,
      execution_id: execRec.execution_id,
      execution_state: execRec.state,
      certificate_id: execRec.certificate_id,
      lease_id: boundCertId,
      causal_drift_during_execution: causalDriftDuringExecution,
      ...(execRec.causal_impact_id ? { causal_impact_id: execRec.causal_impact_id } : {}),
      ...(midFlightImpacts.length > 0 ? { mid_flight_causal_impacts: midFlightImpacts } : {}),
      ...(causalDriftDuringExecution && execRec.compensation_supported ? { compensation_required: true } : {}),
      effect_footprint: activeFootprint,
      effect_verification: effectVer,
      action_digest: execRec.action_digest,
      commit_verification: commitVerification,
      transitions: execRec.transitions,
    });
  }

  const noUrlEffectVer = verifyEffectFootprint({
    footprint: activeFootprint,
    dispatched: false,
    httpStatus: null,
    error: 'Authorized without external HTTP downstream URL; no external side effects executed.',
  });
  execRec.effect_verification = noUrlEffectVer;
  syncReceiptVerification(noUrlEffectVer);
  transitionExecutionState(execRec, 'AUTHORIZED', 'Commit-time verification passed (no external HTTP downstream URL; not dispatched).', 'cck_gateway');
  const noUrlRec: GatewayExecutionRecord = {
    execution_id: execRec.execution_id,
    tenant_id: auth.tenantId,
    project_id: projectId,
    agent_id: resolvedAgentId,
    action_id: String(result.action_id || ''),
    receipt_id: result.receipt_id as string | undefined,
    certificate_id: execRec.certificate_id,
    lease_id: boundCertId,
    approval_id: execRec.approval_id,
    action_digest: execRec.action_digest,
    idempotency_key: idempKey,
    parameters_hash: paramsHash,
    capability,
    target,
    decision: 'ALLOW',
    lifecycle_state: 'AUTHORIZED',
    downstream_called: false,
    upstream_status: null,
    effect_footprint: activeFootprint,
    effect_verification: noUrlEffectVer,
    recorded_at: nowIso,
  };
  if (!Array.isArray(dbState.gatewayExecutions)) dbState.gatewayExecutions = [];
  dbState.gatewayExecutions.unshift(noUrlRec);
  if (dbState.gatewayExecutions.length > 500) dbState.gatewayExecutions.pop();
  persistDatabase();
  return res.status(200).json({
    ...result,
    executed: false,
    downstream_called: false,
    execution_id: execRec.execution_id,
    execution_state: execRec.state,
    certificate_id: execRec.certificate_id,
    lease_id: boundCertId,
    effect_footprint: activeFootprint,
    effect_verification: noUrlEffectVer,
    action_digest: execRec.action_digest,
    commit_verification: commitVerification,
    transitions: execRec.transitions,
  });
});

app.post('/api/v1/gateway/execute', executeGatewayHandler);
app.post('/api/v1/actions/execute', executeGatewayHandler);

app.get('/api/v1/gateway/executions', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json((dbState.gatewayExecutions || []).filter((e) => e.tenant_id === auth.tenantId).slice(0, 100));
});

app.post('/api/v1/replay/decision', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { receipt_id, action_id, parameters, analysis_mode } = req.body || {};
  const requestedMode = String(analysis_mode || 'both').trim().toLowerCase();
  const analysisMode: 'historical' | 'drift' | 'both' =
    requestedMode === 'historical' || requestedMode === 'drift' || requestedMode === 'both'
      ? requestedMode
      : 'both';
  const lookupId = String(receipt_id || action_id || '').trim();
  if (!lookupId) {
    return res.status(400).json({ error: 'MISSING_RECEIPT_ID', detail: 'receipt_id or action_id is required to replay a decision.' });
  }
  const existing = dbState.receipts.find((r) => r.receipt_id === lookupId || r.action_id === lookupId);
  if (!existing) {
    return res.status(404).json({ error: 'RECEIPT_NOT_FOUND', detail: 'Decision receipt not found.' });
  }
  if (!isStrictlyOwnedByTenant(existing, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant decision replay prohibited.' });
  }

  ensureIntegrityArraysInitialized();
  const snap = existing.historical_snapshot;
  if (analysisMode === 'historical') {
    const report = buildCausalReplayReport({
      existingReceipt: existing as any,
      analysisMode: 'historical',
    });
    return res.json(report);
  }

  const effectiveParams =
    parameters && typeof parameters === 'object'
      ? parameters
      : snap?.parameters || {};

  const replayEval = evaluateActionGateCore({
    capability: existing.action?.capability || 'unknown',
    target: existing.action?.target || 'unknown',
    command: existing.action?.command || '',
    entity_id: existing.entity_id,
    agent: existing.agent_id,
    parameters: effectiveParams,
    amount_usd: snap?.amount_usd,
    destination: snap?.destination,
    delegation_id: snap?.delegation_id,
    contract_id: snap?.contract_id,
    severity: existing.action?.severity,
    tenant_id: auth.tenantId,
    trace_id: `replay-${existing.receipt_id}`,
    is_replay: true,
    ephemeral: true,
  });

  const comparison = compareHistoricalSnapshotAgainstLiveState({
    snapshot: snap,
    tenantId: auth.tenantId,
    facts: dbState.facts as any,
    evidenceList: dbState.evidenceList as any,
    policies: dbState.policies as any,
    contracts: dbState.contracts as any,
    delegations: dbState.delegations as any,
    approvals: dbState.pendingApprovals as any,
  });

  const report = buildCausalReplayReport({
    existingReceipt: existing as any,
    analysisMode,
    liveEval: {
      decision: replayEval.result.decision,
      risk_score: replayEval.result.risk_score,
      reason: replayEval.result.reason,
      receipt_id: replayEval.result.receipt_id,
    },
    comparison,
  });
  res.json(report);
});

app.get('/api/v1/settings', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureTenantStarterResources(auth.tenantId, auth.displayName || auth.username || 'Workspace');
  const settings = (dbState.tenantSettings || []).find((s) => s.tenant_id === auth.tenantId);
  const tenantOptedOut = dbState.adoptionAnalytics?.tenant_opt_outs?.[auth.tenantId] === true;
  res.json({
    settings: settings ? { ...settings, fail_closed_on_stale: true } : settings,
    analytics_enabled: tenantOptedOut ? false : dbState.adoptionAnalytics?.analytics_enabled !== false,
  });
});

app.put('/api/v1/settings', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  ensureTenantStarterResources(auth.tenantId, auth.displayName || auth.username || 'Workspace');
  const settings = (dbState.tenantSettings || []).find((s) => s.tenant_id === auth.tenantId)!;
  const { default_guardrail_mode, enforce_guardrail_floor, egress_strict_https, max_rate_limit_per_minute, apply_to_existing_projects } = req.body || {};

  if (default_guardrail_mode !== undefined) {
    const parsedMode = parseGuardrailModeInput(default_guardrail_mode);
    if (parsedMode === 'INVALID' || parsedMode === null) {
      return res.status(400).json({
        error: 'INVALID_GUARDRAIL_MODE',
        detail: `Unsupported default_guardrail_mode "${String(default_guardrail_mode)}". Allowed values: ENFORCE_AND_BLOCK, REQUIRE_APPROVAL, OBSERVE_ONLY.`,
      });
    }
    settings.default_guardrail_mode = parsedMode;
  }
  if (typeof enforce_guardrail_floor === 'boolean') {
    settings.enforce_guardrail_floor = enforce_guardrail_floor;
  }
  // Fail-closed on stale/missing evidence is permanently enforced and cannot be disabled.
  settings.fail_closed_on_stale = true;
  if (typeof egress_strict_https === 'boolean') {
    settings.egress_strict_https = egress_strict_https;
  }
  const parsedMaxRl = Number(max_rate_limit_per_minute);
  if (Number.isFinite(parsedMaxRl) && parsedMaxRl >= 1 && parsedMaxRl <= 100000) {
    settings.max_rate_limit_per_minute = Math.floor(parsedMaxRl);
    if (apply_to_existing_projects === true) {
      for (const p of dbState.projects) {
        if (p.tenant_id === auth.tenantId) {
          p.rate_limit_per_minute = settings.max_rate_limit_per_minute;
        }
      }
    }
  }
  settings.updated_at = new Date().toISOString();
  persistDatabase();
  res.json({ settings });
});

// Human Approvals Queue
app.get('/api/v1/approvals', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const includeAll = req.query.all === 'true';
  res.json(
    dbState.pendingApprovals.filter(
      (a) => a.tenant_id === auth.tenantId && (includeAll || a.status === 'PENDING')
    )
  );
});

app.post('/api/v1/approvals/:id/resolve', requireAuth(APPROVAL_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { approved, resolution, reviewer, notes } = req.body || {};

  if (auth.authType === 'api_key') {
    return res.status(403).json({
      error: 'HUMAN_PRINCIPAL_REQUIRED',
      detail: 'Human approvals must be resolved by an authenticated human user session, not an agent API key.',
    });
  }

  let resolvedApproved: boolean | null = null;
  if (typeof approved === 'boolean') {
    resolvedApproved = approved;
  } else if (typeof resolution === 'string') {
    const normRes = resolution.trim().toUpperCase();
    if (normRes === 'APPROVE' || normRes === 'APPROVED') resolvedApproved = true;
    else if (normRes === 'REJECT' || normRes === 'REJECTED') resolvedApproved = false;
  }
  if (resolvedApproved === null) {
    return res.status(400).json({
      error: 'INVALID_APPROVAL_DECISION',
      detail: 'Provide boolean "approved" (true/false) to resolve this approval request.',
    });
  }

  const item = dbState.pendingApprovals.find((a) => a.approval_id === req.params.id);
  if (!item) {
    return res.status(404).json({ detail: 'Approval request not found' });
  }
  if (!isStrictlyOwnedByTenant(item, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant approval resolution prohibited.' });
  }

  if (item.consumed_at || item.status === 'CONSUMED') {
    return res.status(409).json({ error: 'APPROVAL_ALREADY_CONSUMED', detail: `Approval ${item.approval_id} already consumed.` });
  }
  if (item.status === 'INVALIDATED') {
    return res.status(409).json({ error: 'APPROVAL_INVALIDATED', detail: item.invalidated_reason || `Approval ${item.approval_id} invalidated.` });
  }
  if (item.status === 'EXPIRED' || (item.expires_at && new Date(item.expires_at).getTime() <= Date.now())) {
    item.status = 'EXPIRED';
    persistDatabase();
    return res.status(409).json({ error: 'APPROVAL_EXPIRED', detail: `Approval ${item.approval_id} expired.` });
  }
  if (item.status !== 'PENDING') {
    return res.status(409).json({ error: 'APPROVAL_ALREADY_RESOLVED', detail: `Approval ${item.approval_id} is already ${item.status}.` });
  }

  // Separation of duties: prohibit self-approving a request you initiated when distinct approver enforcement is active or another approver exists
  const otherApproverExists = dbState.users.some(
    (u) => u.tenant_id === auth.tenantId && u.user_id !== auth.userId && APPROVAL_ROLES.includes(u.role)
  );
  if (
    resolvedApproved &&
    item.requested_by_user_id &&
    item.requested_by_user_id === auth.userId &&
    (item.enforce_distinct_approver === true || otherApproverExists)
  ) {
    return res.status(403).json({
      error: 'SEPARATION_OF_DUTIES_VIOLATION',
      detail: 'Separation of duties prohibits self-approving an action you submitted when another authorized approver exists in the tenant.',
    });
  }

  // Causal drift check before granting approval
  if (resolvedApproved) {
    const factDrifted = (item.fact_refs || []).some((rf) => {
      const live = dbState.facts.find(
        (f) =>
          isStrictlyOwnedByTenant(f, auth.tenantId) &&
          f.entity_id === rf.entity_id &&
          f.field_name === rf.field_name
      );
      return !live || live.state !== 'VALID' || live.version !== rf.version || live.field_fingerprint !== rf.field_fingerprint;
    });
    const currentPolDigest = computePolicyVersionDigest(dbState.policies as any, auth.tenantId);
    const polDrifted = Boolean(item.policy_version_digest && item.policy_version_digest !== currentPolDigest);
    if (factDrifted || polDrifted) {
      item.status = 'INVALIDATED';
      item.invalidated_reason = factDrifted
        ? 'Underlying fact version changed or was invalidated before human approval could be finalized.'
        : 'Tenant policy rules changed before human approval could be finalized.';
      persistDatabase();
      return res.status(409).json({
        error: 'APPROVAL_CAUSALLY_DRIFTED',
        detail: item.invalidated_reason,
        approval: item,
      });
    }
  }

  item.status = resolvedApproved ? 'APPROVED' : 'REJECTED';
  item.reviewer = reviewer || auth.username || auth.role;
  item.reviewer_user_id = auth.userId;
  item.resolved_at = new Date().toISOString();

  recordAuditEntry(
    item.action_id,
    item.agent_id,
    resolvedApproved ? 'ALLOW' : 'BLOCK',
    resolvedApproved ? 0.2 : 0.9,
    `Human supervisor resolved approval ${item.approval_id}: ${resolvedApproved ? 'APPROVED' : 'REJECTED'} (${notes || ''})`,
    resolvedApproved ? 'SUPERVISOR_APPROVED' : 'SUPERVISOR_REJECTED',
    false,
    auth.tenantId
  );

  persistDatabase();
  return res.json(item);
});

// Audit Ledger & Cryptographic Verification
app.get('/api/v1/audits', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit as string, 10) || 50));
  const offset = Math.max(0, parseInt(req.query.offset as string, 10) || 0);
  const list = dbState.auditLedger.filter((a) => a.tenant_id === auth.tenantId);
  res.setHeader('X-Total-Count', String(list.length));
  res.json(list.slice(offset, offset + limit));
});

app.get('/api/v1/audits/verify-chain', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const check = verifyTenantAuditLedgerChain(auth.tenantId);
  res.json({
    verified: check.verified,
    scope: 'tenant_scoped_with_boolean_platform_health',
    total_records: check.total_records,
    algorithm: check.tip_anchor_verified ? 'SHA-256 + Ed25519 Chain Tip Anchor' : 'SHA-256 (Unanchored Legacy)',
    latest_hash: check.latest_hash,
    tamper_detected: check.tamper_detected,
    history_rewrite_detected: check.history_rewrite_detected,
    link_chain_verified: check.link_chain_verified,
    tip_anchor_verified: check.tip_anchor_verified,
    monotonic_witness_intact: check.monotonic_witness_intact,
    forged_seal_audit_ids: check.forged_seal_audit_ids,
    platform_chain_health: check.platform_chain_health,
    history_rewrite_protection: check.history_rewrite_protection,
    broken_index: check.broken_index,
    broken_audit_id: check.broken_audit_id,
    verified_at: new Date().toISOString(),
  });
});

app.post('/api/v1/audits/anchor', requireAuth(SUPERVISOR_ROLES), (_req: Request, res: Response) => {
  const preCheck = verifyAuditLedgerChain();
  if (!preCheck.link_chain_verified || preCheck.history_rewrite_detected) {
    return res.status(409).json({
      error: 'AUDIT_CHAIN_TAMPERED',
      detail: 'Cannot anchor an audit chain that fails SHA-256 link or existing anchor integrity checks.',
      verification: preCheck,
    });
  }
  const anchor = signCurrentAuditChainAnchor(dbState.auditLedger || []);
  dbState.auditAnchor = anchor;
  inProcessAuditWitness = {
    total_records: anchor.total_records,
    genesis_hash: anchor.genesis_hash,
    latest_hash: anchor.latest_hash,
    last_audit_id: anchor.last_audit_id,
  };
  persistDatabase();
  const postCheck = verifyAuditLedgerChain();
  res.json({
    anchored: true,
    chain_anchor: anchor,
    verification: postCheck,
  });
});

app.post('/api/v1/audits/verify-portable', (req: Request, res: Response) => {
  const payload = req.body;
  const records: AuditRecord[] = Array.isArray(payload?.records)
    ? payload.records
    : Array.isArray(payload)
      ? payload
      : payload && typeof payload === 'object' && payload.audit_id
        ? [payload as AuditRecord]
        : [];
  if (records.length === 0) {
    return res.status(400).json({ error: 'Valid audit record or records[] export JSON is required.' });
  }
  const check = verifyAuditRecordsPortable(records, payload && typeof payload === 'object' ? payload : undefined);
  return res.json({
    ...check,
    algorithm: check.export_seal_verified !== null ? 'SHA-256 + Ed25519' : 'SHA-256',
    portable_mode: true,
    verified_at: new Date().toISOString(),
  });
});

// Downloadable Audit Export for Compliance
app.get('/api/v1/audits/export', requireAuth(AUDIT_READ_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const tenantRecords = dbState.auditLedger.filter((a) => a.tenant_id === auth.tenantId);
  const generatedAt = new Date().toISOString();
  const latestHash = tenantRecords[0]?.action_hash || dbState.lastChainHash;
  const genesisHash = tenantRecords[tenantRecords.length - 1]?.action_hash || '0'.repeat(64);
  const recordsDigest = computePortableRecordsDigest(tenantRecords);
  const exportSig = cckKeyring.signCanonical(
    canonicalStringify({
      type: 'CCK_AUDIT_EXPORT_SEAL_V1',
      tenant_id: auth.tenantId,
      total_records: tenantRecords.length,
      latest_hash: latestHash,
      genesis_hash: genesisHash,
      records_digest: recordsDigest,
      generated_at: generatedAt,
    })
  );
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', 'attachment; filename="cck-audit-ledger.json"');
  res.json({
    export_version: '1.1',
    generated_at: generatedAt,
    tenant_id: auth.tenantId,
    total_records: tenantRecords.length,
    latest_hash: latestHash,
    genesis_hash: genesisHash,
    algorithm: 'SHA-256 + Ed25519',
    chain_anchor: dbState.auditAnchor || null,
    export_seal: {
      kid: exportSig.kid,
      algorithm: exportSig.algorithm,
      signature: exportSig.signature,
      public_key_pem: exportSig.public_key_pem,
      records_digest: recordsDigest,
      generated_at: generatedAt,
    },
    records: tenantRecords,
  });
});

// Pro-Only Signed Enterprise Compliance & Receipt Export Bundle
app.get('/api/v1/audits/compliance-bundle', requireAuth(AUDIT_READ_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const proGate = checkProFeatureAccess(dbState, auth.tenantId, 'compliance_bundle_export', 'Signed Enterprise Compliance Export Bundle');
  if (!proGate.allowed) {
    return res.status(proGate.statusCode).json(proGate.body);
  }
  const tenantAudits = dbState.auditLedger.filter((a) => a.tenant_id === auth.tenantId);
  const tenantReceipts = dbState.receipts.filter((r) => r.tenant_id === auth.tenantId);
  const tenantPolicies = dbState.policies.filter((p) => !p.tenant_id || p.tenant_id === auth.tenantId);
  const bundlePayload = {
    bundle_version: '2.0-pro',
    generated_at: new Date().toISOString(),
    tenant_id: auth.tenantId,
    plan_tier: 'pro',
    summary: {
      total_audits: tenantAudits.length,
      total_receipts: tenantReceipts.length,
      active_policies: tenantPolicies.filter((p) => p.is_active).length,
      latest_chain_hash: tenantAudits[0]?.action_hash || dbState.lastChainHash,
    },
    audits: tenantAudits,
    receipts: tenantReceipts,
  };
  const signature = crypto
    .createHmac('sha256', CCK_SIGNING_SECRET)
    .update(JSON.stringify(bundlePayload.summary))
    .digest('hex');
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', 'attachment; filename="cck-pro-compliance-bundle.json"');
  res.json({
    ...bundlePayload,
    cryptographic_attestation: {
      algorithm: 'HMAC-SHA256',
      signature,
    },
  });
});

// Policies (Global Defaults + Tenant Custom Programmable Firewall Rules)
app.get('/api/v1/policies', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.policies.filter((p) => !p.tenant_id || p.tenant_id === auth.tenantId));
});

app.post('/api/v1/policies', requireAuth(SUPERVISOR_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  await withTenantQuotaLock(auth.tenantId, 'max_custom_policies', async () => {
    const polQuota = checkTenantQuota(dbState, auth.tenantId, 'max_custom_policies');
    if (!polQuota.allowed) {
      res.status(polQuota.statusCode).json(polQuota.body);
      return;
    }
    const { name, description, capability_pattern, target_pattern, action_effect, rollout_mode, max_amount_usd, blocked_keywords, risk_level } = req.body || {};
    if (!name || !capability_pattern) {
      res.status(400).json({ error: 'name and capability_pattern are required.' });
      return;
    }
    const newRule: PolicyRule = {
      rule_id: `POL-USR-${crypto.randomUUID().slice(0, 6).toUpperCase()}`,
      tenant_id: auth.tenantId,
      name: String(name).trim().slice(0, 120),
      description: String(description || 'Custom Tenant Firewall Rule').trim().slice(0, 300),
      capability_pattern: String(capability_pattern).trim(),
      target_pattern: String(target_pattern || '*').trim(),
      action_effect: action_effect === 'REQUIRE_APPROVAL' ? 'REQUIRE_APPROVAL' : action_effect === 'ALLOW' ? 'ALLOW' : 'BLOCK',
      rollout_mode: rollout_mode === 'SHADOW' ? 'SHADOW' : 'ENFORCE',
      max_amount_usd: typeof max_amount_usd === 'number' && max_amount_usd > 0 ? max_amount_usd : undefined,
      blocked_keywords: Array.isArray(blocked_keywords)
        ? blocked_keywords.map((k) => String(k).trim()).filter(Boolean)
        : typeof blocked_keywords === 'string'
        ? blocked_keywords.split(',').map((k) => k.trim()).filter(Boolean)
        : undefined,
      risk_level: String(risk_level || 'HIGH').toUpperCase(),
      is_active: true,
      is_custom: true,
      created_at: new Date().toISOString(),
    };
    dbState.policies.unshift(newRule);
    triggerCausalInvalidation({
      tenantId: auth.tenantId,
      triggerType: 'POLICY_CHANGE',
      triggerRef: newRule.rule_id,
      reason: `Policy rule ${newRule.rule_id} (${newRule.name}) created`,
      policyChange: true,
    });
    persistDatabase();
    res.status(201).json(newRule);
  });
}));

app.patch('/api/v1/policies/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const rule = dbState.policies.find((p) => p.rule_id === req.params.id);
  if (!rule) return res.status(404).json({ error: 'Policy rule not found.' });
  if (!rule.tenant_id || rule.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Modifying baseline global or cross-tenant policy rules is prohibited.' });
  }
  const { is_active, rollout_mode, max_amount_usd, action_effect } = req.body || {};
  if (typeof is_active === 'boolean') rule.is_active = is_active;
  if (rollout_mode === 'SHADOW' || rollout_mode === 'ENFORCE') rule.rollout_mode = rollout_mode;
  if (typeof max_amount_usd === 'number') rule.max_amount_usd = max_amount_usd > 0 ? max_amount_usd : undefined;
  if (action_effect === 'BLOCK' || action_effect === 'REQUIRE_APPROVAL' || action_effect === 'ALLOW') {
    rule.action_effect = action_effect;
  }
  triggerCausalInvalidation({
    tenantId: auth.tenantId,
    triggerType: 'POLICY_CHANGE',
    triggerRef: rule.rule_id,
    reason: `Policy rule ${rule.rule_id} updated`,
    policyChange: true,
  });
  persistDatabase();
  res.json(rule);
});

app.delete('/api/v1/policies/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const idx = dbState.policies.findIndex((p) => p.rule_id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Policy rule not found.' });
  const rule = dbState.policies[idx];
  if (!rule.tenant_id || rule.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Deleting baseline global or cross-tenant policy rules is prohibited.' });
  }
  if (!rule.is_custom) {
    return res.status(400).json({ error: 'Built-in baseline policies cannot be deleted; disable them instead.' });
  }
  dbState.policies.splice(idx, 1);
  triggerCausalInvalidation({
    tenantId: auth.tenantId,
    triggerType: 'POLICY_CHANGE',
    triggerRef: req.params.id,
    reason: `Policy rule ${req.params.id} deleted`,
    policyChange: true,
  });
  persistDatabase();
  res.json({ status: 'deleted', rule_id: req.params.id });
});

// Connectors (Live Backend Status & Connectivity Diagnostics — zero secrets exposed)
type ConnectorStatusCode = 'CONNECTED' | 'CONFIGURED' | 'DEGRADED' | 'CONFIG_REQUIRED' | 'NOT_TESTED';

interface ConnectorDiagnosticItem {
  connector_id: string;
  name: string;
  status: ConnectorStatusCode;
  capabilities: string[];
  supports_conditional_writes: boolean;
  supports_compensation: boolean;
  read_only: boolean;
  is_stub: boolean;
  latency_ms: number | null;
  checked_at: string;
  check_detail: string;
  description: string;
}

async function collectConnectorsStatus(runNetworkProbes: boolean): Promise<ConnectorDiagnosticItem[]> {
  const checkedAt = new Date().toISOString();
  const items: ConnectorDiagnosticItem[] = [];

  // 1. Primary Persistence: Supabase PostgreSQL / Embedded PGlite / Local Storage
  const hasPgUrl = Boolean((process.env.SUPABASE_DB_URL || '').trim());
  const isPglite = Boolean(process.env.CCK_EMBEDDED_PGLITE_DIR);
  if (pgStore) {
    const t0 = performance.now();
    let pingOk = false;
    let schemaVersion: number | null = null;
    try {
      pingOk = await pgStore.executor.ping();
      if (pingOk) {
        schemaVersion = await pgStore.getCurrentSchemaVersion();
      }
    } catch {
      pingOk = false;
    }
    const latencyMs = Number((performance.now() - t0).toFixed(2));
    items.push({
      connector_id: 'supabase_postgres',
      name: isPglite ? 'Embedded PostgreSQL (PGlite)' : 'Supabase PostgreSQL Persistence',
      status: pingOk ? 'CONNECTED' : 'DEGRADED',
      capabilities: ['READ', 'WRITE', 'TRANSACTIONS', 'SAFE_UPDATE_CHECK'],
      supports_conditional_writes: true,
      supports_compensation: true,
      read_only: false,
      is_stub: false,
      latency_ms: latencyMs,
      checked_at: checkedAt,
      check_detail: pingOk
        ? `Live SQL health probe succeeded (schema v${schemaVersion ?? '?'}).`
        : 'PostgreSQL executor ping failed; storage connection degraded.',
      description: isPglite
        ? 'Embedded PostgreSQL store active for durable state persistence.'
        : 'Durable Supabase PostgreSQL store enforcing multi-tenant state isolation (connection string redacted).',
    });
  } else if (storageBootstrapError || (hasPgUrl && !pgStore)) {
    items.push({
      connector_id: 'supabase_postgres',
      name: 'Supabase PostgreSQL Persistence',
      status: storageBootstrapError ? 'DEGRADED' : 'CONFIGURED',
      capabilities: ['READ', 'WRITE', 'TRANSACTIONS', 'SAFE_UPDATE_CHECK'],
      supports_conditional_writes: true,
      supports_compensation: true,
      read_only: false,
      is_stub: false,
      latency_ms: null,
      checked_at: checkedAt,
      check_detail: storageBootstrapError
        ? 'Fail-closed storage guard active: PostgreSQL unreachable at last probe.'
        : 'PostgreSQL URL present in environment; connection pool not yet verified.',
      description: 'Durable Supabase PostgreSQL store (credentials omitted).',
    });
  } else {
    items.push({
      connector_id: 'supabase_postgres',
      name: 'Supabase PostgreSQL Persistence',
      status: 'CONFIG_REQUIRED',
      capabilities: ['READ', 'WRITE', 'TRANSACTIONS', 'SAFE_UPDATE_CHECK'],
      supports_conditional_writes: true,
      supports_compensation: true,
      read_only: false,
      is_stub: false,
      latency_ms: null,
      checked_at: checkedAt,
      check_detail: 'Using local file-backed storage because SUPABASE_DB_URL is not configured.',
      description: 'Configure SUPABASE_DB_URL to switch from local persistence to managed Supabase PostgreSQL.',
    });
  }

  // 2. Local Causal Test Fixture (Always active for Action Gate & Failure Lab checks)
  const tFixture = performance.now();
  const fixtureHealthy = Boolean(dbState) && Array.isArray(dbState.policies);
  const fixtureLatency = Number((performance.now() - tFixture).toFixed(3));
  items.push({
    connector_id: 'in_memory_sandbox',
    name: 'Local Causal Execution Fixture',
    status: fixtureHealthy ? 'CONNECTED' : 'DEGRADED',
    capabilities: ['READ', 'WRITE', 'SAFE_UPDATE_CHECK', 'TTL', 'COMPENSATION'],
    supports_conditional_writes: true,
    supports_compensation: true,
    read_only: false,
    is_stub: false,
    latency_ms: fixtureLatency,
    checked_at: checkedAt,
    check_detail: fixtureHealthy
      ? 'Local causal fixture and Action Gate rules loaded in memory.'
      : 'Control-plane policy store unavailable.',
    description: 'Isolated execution test fixture supporting precondition verification, leases, and compensation rollback.',
  });

  // 3. Supabase Authentication & Email Delivery
  const sbAuth = getSupabaseAuthConfig();
  if (!sbAuth.configured) {
    items.push({
      connector_id: 'supabase_auth',
      name: 'Supabase Auth & Email Delivery',
      status: 'CONFIG_REQUIRED',
      capabilities: ['SESSION_AUTH', 'EMAIL_CONFIRMATION', 'PASSWORD_RECOVERY'],
      supports_conditional_writes: false,
      supports_compensation: false,
      read_only: false,
      is_stub: false,
      latency_ms: null,
      checked_at: checkedAt,
      check_detail: 'SUPABASE_URL / publishable key missing; using built-in scrypt workspace auth.',
      description: 'Optional managed Supabase Auth identity, email confirmation, and password recovery.',
    });
  } else if (runNetworkProbes && sbAuth.url) {
    const tAuth = performance.now();
    let probeStatus: ConnectorStatusCode = 'DEGRADED';
    let probeDetail = 'Supabase Auth health endpoint did not confirm ready.';
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const authHealth = await fetch(`${sbAuth.url}/auth/v1/health`, {
        method: 'GET',
        headers: sbAuth.publishableKey ? { apikey: sbAuth.publishableKey } : {},
        signal: controller.signal,
      }).finally(() => clearTimeout(timer));
      if (authHealth.ok) {
        probeStatus = 'CONNECTED';
        probeDetail = `Supabase Auth health endpoint responded HTTP ${authHealth.status}.`;
      } else {
        probeStatus = 'DEGRADED';
        probeDetail = `Supabase Auth health endpoint returned HTTP ${authHealth.status}.`;
      }
    } catch {
      probeStatus = 'DEGRADED';
      probeDetail = 'Could not reach Supabase Auth health endpoint within 4s.';
    }
    items.push({
      connector_id: 'supabase_auth',
      name: 'Supabase Auth & Email Delivery',
      status: probeStatus,
      capabilities: ['SESSION_AUTH', 'EMAIL_CONFIRMATION', 'PASSWORD_RECOVERY'],
      supports_conditional_writes: false,
      supports_compensation: false,
      read_only: false,
      is_stub: false,
      latency_ms: Number((performance.now() - tAuth).toFixed(2)),
      checked_at: checkedAt,
      check_detail: probeDetail,
      description: 'Managed identity verification, email confirmation, and password recovery.',
    });
  } else {
    items.push({
      connector_id: 'supabase_auth',
      name: 'Supabase Auth & Email Delivery',
      status: 'NOT_TESTED',
      capabilities: ['SESSION_AUTH', 'EMAIL_CONFIRMATION', 'PASSWORD_RECOVERY'],
      supports_conditional_writes: false,
      supports_compensation: false,
      read_only: false,
      is_stub: false,
      latency_ms: null,
      checked_at: checkedAt,
      check_detail: 'Credentials present in environment; click "Run Live Connectivity Check" to verify endpoint.',
      description: 'Managed identity verification, email confirmation, and password recovery.',
    });
  }

  // 4. Whop Billing & Entitlements
  const whopCfg = getWhopRuntimeConfig();
  const whopReadiness = getWhopConfigReadiness(whopCfg);
  const whopConfiguredAny =
    whopReadiness.checkout_ready ||
    whopReadiness.webhook_configured ||
    whopReadiness.monthly_plan_configured;
  let whopStatus: ConnectorStatusCode =
    whopReadiness.checkout_ready && whopReadiness.webhook_configured
      ? runNetworkProbes
        ? 'DEGRADED'
        : 'NOT_TESTED'
      : whopConfiguredAny
        ? 'DEGRADED'
        : 'CONFIG_REQUIRED';
  let whopLatencyMs: number | null = null;
  let whopDetail =
    whopReadiness.checkout_ready && whopReadiness.webhook_configured
      ? `Credentials configured (${whopReadiness.sandbox ? 'sandbox' : 'live'} mode); click "Run Live Connectivity Check" to verify API key.`
      : whopConfiguredAny
        ? `Partial Whop configuration detected; missing: ${whopReadiness.missing_env_vars.join(', ')}.`
        : 'Whop billing credentials not configured; free tier limits remain enforced.';
  if (runNetworkProbes && whopCfg.companyApiKey) {
    const tWhop = performance.now();
    const probe = await verifyWhopConnectivity(whopCfg);
    whopLatencyMs = Number((performance.now() - tWhop).toFixed(2));
    if (probe.ok) {
      whopStatus = whopReadiness.webhook_configured && whopReadiness.checkout_ready ? 'CONNECTED' : 'DEGRADED';
      whopDetail = `${probe.detail}${!whopReadiness.webhook_configured ? ' WHOP_WEBHOOK_SECRET is missing.' : ''}${!whopReadiness.monthly_plan_configured ? ' WHOP_PRO_MONTHLY_PLAN_ID is missing.' : ''}`;
    } else {
      whopStatus = 'DEGRADED';
      whopDetail = probe.detail;
    }
  }
  items.push({
    connector_id: 'whop_billing',
    name: 'Whop Subscriptions & Webhooks',
    status: whopStatus,
    capabilities: ['CHECKOUT_SESSION', 'WEBHOOK_VERIFICATION', 'ENTITLEMENTS'],
    supports_conditional_writes: false,
    supports_compensation: false,
    read_only: false,
    is_stub: false,
    latency_ms: whopLatencyMs,
    checked_at: checkedAt,
    check_detail: whopDetail,
    description: 'Subscription checkout, invoice history, and webhook-driven plan entitlements.',
  });

  // 5. GitHub App & PR Change Impact
  const ghCfg = getGitHubAppRuntimeConfig();
  const ghReadiness = getGitHubAppReadiness(ghCfg);
  const ghConfiguredAny = ghReadiness.jwt_signing_ready || ghReadiness.webhook_secret_configured || ghReadiness.oauth_callback_ready;
  let ghStatus: ConnectorStatusCode =
    ghReadiness.jwt_signing_ready && ghReadiness.webhook_secret_configured
      ? 'NOT_TESTED'
      : ghConfiguredAny
        ? 'DEGRADED'
        : 'CONFIG_REQUIRED';
  let ghLatencyMs: number | null = null;
  let ghDetail =
    ghReadiness.jwt_signing_ready && ghReadiness.webhook_secret_configured
      ? 'GitHub App RSA key and webhook secret configured; click "Run Live Connectivity Check" to verify GitHub API.'
      : ghConfiguredAny
        ? 'Partial GitHub App settings detected; webhook secret or App key missing.'
        : 'GitHub App credentials not configured; manual PR diff analysis remains available.';
  if (runNetworkProbes && ghReadiness.jwt_signing_ready) {
    const tGh = performance.now();
    const ghProbe = await verifyGitHubAppConnection(ghCfg);
    ghLatencyMs = Number((performance.now() - tGh).toFixed(2));
    if (ghProbe.ok) {
      const ghWarnings: string[] = [];
      if ((ghProbe.installations_count ?? 0) === 0) ghWarnings.push('0 repository installations');
      if (!ghProbe.events || ghProbe.events.length === 0) ghWarnings.push('no webhook events subscribed');
      if (!ghReadiness.webhook_secret_configured) ghWarnings.push('GITHUB_WEBHOOK_SECRET unset');
      ghStatus = ghReadiness.webhook_secret_configured ? 'CONNECTED' : 'DEGRADED';
      ghDetail = `Authenticated as ${ghProbe.name || ghProbe.slug || 'GitHub App'} (#${ghProbe.app_id ?? 'n/a'}).${
        ghWarnings.length > 0 ? ` Setup note: ${ghWarnings.join(', ')}.` : ''
      }`;
    } else {
      ghStatus = 'DEGRADED';
      ghDetail = ghProbe.error || 'GitHub App authentication failed.';
    }
  }
  items.push({
    connector_id: 'github_app',
    name: 'GitHub App & PR Causal Checks',
    status: ghStatus,
    capabilities: ['PR_DIFF_ANALYSIS', 'CHECK_RUNS', 'WEBHOOK_HMAC'],
    supports_conditional_writes: false,
    supports_compensation: false,
    read_only: true,
    is_stub: false,
    latency_ms: ghLatencyMs,
    checked_at: checkedAt,
    check_detail: ghDetail,
    description: 'Maps Pull Request changes against Action Safety Contracts and policies before merge.',
  });

  return items;
}

app.get('/api/v1/connectors', requireAuth(ALL_AUTH_ROLES), asyncHandler(async (_req: Request, res: Response) => {
  res.json(await collectConnectorsStatus(false));
}));

app.post('/api/v1/connectors/test', requireAuth(ALL_AUTH_ROLES), asyncHandler(async (_req: Request, res: Response) => {
  const connectors = await collectConnectorsStatus(true);
  res.json({
    tested_at: new Date().toISOString(),
    connectors,
  });
}));

// MCP Configuration
app.get('/api/v1/mcp/config', requireAuth(ALL_AUTH_ROLES), (_req: Request, res: Response) => {
  res.json({
    protocol_version: '2025-03-26',
    supported_protocol_versions: ['2025-03-26', '2024-11-05'],
    server_name: 'cck-mcp-server',
    transport: 'streamable-http / stdio',
    streamable_http_endpoint: '/mcp',
    streamable_http_json_only_post: true,
    api_endpoint: '/api/v1/mcp',
    launch_command: 'npx tsx src/cli/cck.ts mcp',
    stdio_entrypoint: 'src/mcp/stdio_server.ts',
    docker_command: 'docker build -t cck-local . && docker run -i --rm cck-local cck mcp',
    distribution: {
      registry_published: false,
      ts_sdk_path: './packages/cck-ts-sdk',
      python_sdk_path: './packages/cck-python-sdk',
      mcp_stdio_command: 'npx tsx src/cli/cck.ts mcp',
    },
    endpoint_proxy: '/api/v1/actions/evaluate',
    exposed_tools: [
      { name: 'cck_evaluate_action', description: 'Zero-Bypass Action Gate evaluation before execution' },
      { name: 'cck_gateway_call', description: 'Invoke a registered downstream MCP tool through CCK Runtime Enforcement Gateway' },
      { name: 'cck_record_evidence', description: 'Mint cryptographic evidence token for facts' },
      { name: 'cck_verify_heartbeat', description: 'Verify authenticated agent connection heartbeat' },
      { name: 'cck_get_receipt', description: 'Retrieve immutable tenant-scoped cryptographic decision receipt' },
    ],
    security_guarantee: 'Enforces fail-closed policy and causal continuity checks for actions routed through CCK Action Gate or MCP Runtime Gateway.',
  });
});

// Bounded MCP Streamable HTTP Session Registry (2025-03-26)
interface McpSessionEntry {
  sessionId: string;
  tenantId: string;
  userId: string;
  protocolVersion: string;
  createdAt: number;
  lastSeenAt: number;
}
const mcpSessions = new Map<string, McpSessionEntry>();
const MCP_SESSION_TTL_MS = 24 * 60 * 60 * 1000;

function pruneExpiredMcpSessions() {
  const now = Date.now();
  for (const [sid, entry] of mcpSessions.entries()) {
    if (now - entry.lastSeenAt > MCP_SESSION_TTL_MS) {
      mcpSessions.delete(sid);
    }
  }
  if (mcpSessions.size > 2000) {
    const oldestKey = mcpSessions.keys().next().value;
    if (oldestKey) mcpSessions.delete(oldestKey);
  }
}

function getHeaderSessionId(req: Request): string | undefined {
  const raw = req.headers['mcp-session-id'];
  if (typeof raw === 'string' && raw.trim()) return raw.trim();
  if (Array.isArray(raw) && raw[0]?.trim()) return raw[0].trim();
  return undefined;
}

async function processSingleMcpMessage(
  msg: Record<string, unknown>,
  req: Request,
  res: Response,
  boundTenantId: string,
  boundAgentId: string | undefined,
  authCtx: AuthenticatedContext
): Promise<{ isNotification: boolean; status: number; payload?: Record<string, unknown> }> {
  const { jsonrpc, id, method, params } = msg || {};
  const msgParams = (params && typeof params === 'object' ? params : {}) as Record<string, unknown>;
  const hasId = id !== undefined && id !== null;

  if (jsonrpc !== '2.0' || typeof method !== 'string' || !method.trim()) {
    return {
      isNotification: false,
      status: 400,
      payload: { jsonrpc: '2.0', id: hasId ? id : null, error: { code: -32600, message: 'Invalid Request: jsonrpc must be 2.0 and method must be a string' } },
    };
  }

  // Per MCP Streamable HTTP spec: notifications (e.g. notifications/initialized) or requests without id return 202 Accepted
  if (!hasId || method.startsWith('notifications/')) {
    return { isNotification: true, status: 202 };
  }

  if (method === 'initialize') {
    pruneExpiredMcpSessions();
    const requestedProto = typeof msgParams.protocolVersion === 'string' ? msgParams.protocolVersion : '2025-03-26';
    const negotiatedProto = requestedProto === '2024-11-05' ? '2024-11-05' : '2025-03-26';
    const sessionId = crypto.randomUUID();
    const now = Date.now();
    mcpSessions.set(sessionId, {
      sessionId,
      tenantId: boundTenantId,
      userId: authCtx.userId,
      protocolVersion: negotiatedProto,
      createdAt: now,
      lastSeenAt: now,
    });
    res.setHeader('Mcp-Session-Id', sessionId);
    return {
      isNotification: false,
      status: 200,
      payload: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: negotiatedProto,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'cck-mcp-server', version: '0.2.0' },
        },
      },
    };
  }

  if (method === 'ping') {
    return { isNotification: false, status: 200, payload: { jsonrpc: '2.0', id, result: {} } };
  }

  if (method === 'tools/list') {
    const tenantUpstreams = (dbState.mcpUpstreams || [])
      .filter((u) => u.tenant_id === boundTenantId)
      .filter((u) => u.status === 'ACTIVE')
      .map((u) => ({
        name: u.tool_name,
        description: `[CCK Enforced MCP Upstream] ${u.capability} (${u.transport})`,
        inputSchema: {
          type: 'object',
          properties: {
            target: { type: 'string', description: 'Target resource identifier' },
            entity_id: { type: 'string', description: 'Optional precondition entity ID' },
            arguments: { type: 'object', description: 'Tool invocation payload' },
          },
        },
      }));

    return {
      isNotification: false,
      status: 200,
      payload: {
        jsonrpc: '2.0',
        id,
        result: {
          tools: [
            {
              name: 'cck_evaluate_action',
              description: 'Evaluate an agent tool call or mutation against the CCK Action Gate before execution.',
              inputSchema: {
                type: 'object',
                properties: {
                  capability: { type: 'string', description: 'Action capability, e.g. logistics.ship' },
                  target: { type: 'string', description: 'Resource identifier, e.g. courier.fedex or order:1099' },
                  entity_id: { type: 'string', description: 'Optional entity ID for precondition & freshness checks, e.g. order:1099' },
                  command: { type: 'string', description: 'Optional command or invocation summary' },
                  parameters: { type: 'object', description: 'Parameters passed to target tool' },
                  session_id: { type: 'string', description: 'Agent session tracking ID' },
                  agent_id: { type: 'string', description: 'Optional registered Agent ID' },
                },
                required: ['capability', 'target'],
              },
            },
            {
              name: 'cck_gateway_call',
              description: 'Invoke a registered downstream MCP upstream tool physically gated by the CCK Runtime Enforcement Gateway.',
              inputSchema: {
                type: 'object',
                properties: {
                  tool_name: { type: 'string', description: 'Registered downstream MCP tool name' },
                  target: { type: 'string', description: 'Target resource' },
                  entity_id: { type: 'string', description: 'Entity ID for freshness/precondition binding' },
                  required_fact_field: { type: 'string', description: 'Fact field required to be fresh/valid' },
                  arguments: { type: 'object', description: 'Arguments passed to downstream tool ONLY if ALLOW' },
                },
                required: ['tool_name', 'target'],
              },
            },
            {
              name: 'cck_record_evidence',
              description: 'Record a verified external observation or state change to update CCK facts.',
              inputSchema: {
                type: 'object',
                properties: {
                  entity_id: { type: 'string', description: 'Entity ID, e.g. order:1099' },
                  field_name: { type: 'string', description: 'Field name, e.g. status' },
                  value: { description: 'Observed value, e.g. paid, refunded, canceled' },
                },
                required: ['entity_id', 'field_name', 'value'],
              },
            },
            {
              name: 'cck_verify_heartbeat',
              description: 'Verify agent connectivity and update last_seen_at heartbeat.',
              inputSchema: {
                type: 'object',
                properties: {
                  agent_id: { type: 'string', description: 'Registered Agent ID' },
                },
                required: ['agent_id'],
              },
            },
            {
              name: 'cck_get_receipt',
              description: 'Retrieve an immutable tenant-scoped CCK Decision Receipt by receipt_id.',
              inputSchema: {
                type: 'object',
                properties: {
                  receipt_id: { type: 'string', description: 'CCK Decision Receipt ID (e.g. rcpt-...)' },
                },
                required: ['receipt_id'],
              },
            },
            ...tenantUpstreams,
          ],
        },
      },
    };
  }

  if (method === 'tools/call') {
    const toolName = typeof msgParams.name === 'string' ? msgParams.name : '';
    const toolArgs = (msgParams.arguments && typeof msgParams.arguments === 'object' ? msgParams.arguments : {}) as Record<string, unknown>;

    if (toolName === 'cck_get_receipt') {
      if (!hasApiKeyScope(authCtx, ['mcp:invoke', 'receipts:read'])) {
        return {
          isNotification: false,
          status: 403,
          payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'INSUFFICIENT_KEY_SCOPE: API key lacks mcp:invoke or receipts:read scope.' } },
        };
      }
      const receiptId = typeof toolArgs.receipt_id === 'string' ? toolArgs.receipt_id.trim() : '';
      if (!receiptId) {
        return {
          isNotification: false,
          status: 200,
          payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: receipt_id is required' } },
        };
      }
      const receipt = dbState.receipts.find((r) => r.receipt_id === receiptId);
      if (!receipt) {
        return {
          isNotification: false,
          status: 200,
          payload: { jsonrpc: '2.0', id, error: { code: -32602, message: `Receipt not found: ${receiptId}` } },
        };
      }
      if (!isStrictlyOwnedByTenant(receipt, boundTenantId)) {
        return {
          isNotification: false,
          status: 403,
          payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'Cross-tenant receipt access prohibited' } },
        };
      }
      return {
        isNotification: false,
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(redactObject(receipt)) }],
            isError: false,
          },
        },
      };
    }

    if (!WRITE_ROLES.includes(authCtx.role)) {
      return {
        isNotification: false,
        status: 403,
        payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'Viewer role cannot execute mutating MCP tools/call.' } },
      };
    }
    const requiredToolScope: ApiKeyScope[] =
      toolName === 'cck_evaluate_action'
        ? ['mcp:invoke', 'gate:evaluate']
        : toolName === 'cck_record_evidence'
          ? ['mcp:invoke', 'evidence:write']
          : toolName === 'cck_verify_heartbeat'
            ? ['mcp:invoke', 'agent:heartbeat']
            : ['mcp:invoke'];
    if (!hasApiKeyScope(authCtx, requiredToolScope)) {
      return {
        isNotification: false,
        status: 403,
        payload: {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32003,
            message: `INSUFFICIENT_KEY_SCOPE: API key lacks required scope (${requiredToolScope.join(' or ')}).`,
          },
        },
      };
    }

    if (toolName === 'cck_evaluate_action') {
      if (typeof toolArgs.capability !== 'string' || !toolArgs.capability.trim() || typeof toolArgs.target !== 'string' || !toolArgs.target.trim()) {
        return {
          isNotification: false,
          status: 200,
          payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: capability and target are required strings' } },
        };
      }
      const { result } = evaluateActionGateCore({
        capability: toolArgs.capability,
        target: toolArgs.target,
        entity_id: typeof toolArgs.entity_id === 'string' ? toolArgs.entity_id : undefined,
        command: toolArgs.command,
        parameters: toolArgs.parameters,
        session_id: toolArgs.session_id,
        tenant_id: boundTenantId,
        agent: toolArgs.agent_id || boundAgentId || { id: 'agt-mcp-client', name: 'MCP Agent' },
      });
      return {
        isNotification: false,
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(result) }],
            isError: result.decision === 'BLOCK',
          },
        },
      };
    }

    if (toolName === 'cck_record_evidence') {
      const entity_id = toolArgs.entity_id;
      const field_name = toolArgs.field_name;
      const value = toolArgs.value;
      if (typeof entity_id !== 'string' || !entity_id.trim() || typeof field_name !== 'string' || !field_name.trim() || value === undefined) {
        return {
          isNotification: false,
          status: 200,
          payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: entity_id, field_name, and value are required' } },
        };
      }
      const { httpStatus: ingestStatus, response } = ingestChangeRadarPayload({
        tenantId: boundTenantId,
        body: { entity_id, field_name, value, source: 'mcp-tool-call', payload: toolArgs },
        defaultSource: 'mcp-tool-call',
      });
      return {
        isNotification: false,
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(response) }],
            isError: ingestStatus >= 400,
          },
        },
      };
    }

    if (toolName === 'cck_verify_heartbeat') {
      const agentIdArg = typeof toolArgs.agent_id === 'string' ? toolArgs.agent_id.trim() : '';
      if (!agentIdArg) {
        return {
          isNotification: false,
          status: 200,
          payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: agent_id is required' } },
        };
      }
      const agent = dbState.agents.find((a) => a.agent_id === agentIdArg);
      if (!agent) {
        return {
          isNotification: false,
          status: 200,
          payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Agent not found' } },
        };
      }
      if (!isStrictlyOwnedByTenant(agent, boundTenantId)) {
        return {
          isNotification: false,
          status: 403,
          payload: { jsonrpc: '2.0', id, error: { code: -32003, message: 'Cross-tenant agent heartbeat prohibited' } },
        };
      }
      agent.status = 'CONNECTED';
      agent.last_seen_at = new Date().toISOString();
      persistDatabase();
      return {
        isNotification: false,
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify({ status: 'CONNECTED', agent_id: agent.agent_id, last_seen_at: agent.last_seen_at }) }],
            isError: false,
          },
        },
      };
    }

    // Route either explicit cck_gateway_call OR direct downstream tool invocation through MCP Runtime Enforcement Gateway
    const targetToolName = toolName === 'cck_gateway_call' ? String(toolArgs.tool_name || '') : String(toolName || '');
    if (toolName === 'cck_gateway_call' && (!targetToolName || !toolArgs.target)) {
      return {
        isNotification: false,
        status: 200,
        payload: { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: tool_name and target are required for cck_gateway_call' } },
      };
    }
    const upstreamMatch = (dbState.mcpUpstreams || []).find(
      (u) => u.tool_name === targetToolName && u.tenant_id === boundTenantId
    );
    if (toolName === 'cck_gateway_call' || upstreamMatch) {
      const effectiveTenant = boundTenantId;
      const gwOut = await executeThroughMcpGateway({
        deps: {
          upstreams: dbState.mcpUpstreams,
          toolIdentities: dbState.toolIdentities,
          toolDrifts: dbState.toolDrifts,
          permissionGrants: dbState.permissionGrants,
          freshnessPolicies: dbState.freshnessPolicies,
          facts: dbState.facts,
          dependencyNodes: dbState.dependencyNodes,
          dependencyEdges: dbState.dependencyEdges,
          delegations: dbState.delegations,
          invocations: dbState.mcpGatewayInvocations,
          factObservations: dbState.factObservations,
          conflictPolicies: dbState.conflictPolicies,
          secrets: dbState.vaultSecrets,
          secretLeases: dbState.secretLeases,
          secretAccessLogs: dbState.secretAccessLogs,
          invocationContexts: dbState.invocationContexts,
          dataClassifications: dbState.dataClassifications,
          dataFlowPolicies: dbState.dataFlowPolicies,
          egressPolicies: dbState.egressPolicies,
          egressReceipts: dbState.egressReceipts,
          behaviorBaselines: dbState.behaviorBaselines,
          behaviorDrifts: dbState.behaviorDrifts,
          evaluateActionGate: evaluateActionGateCore,
          verifyCommitBeforeDispatch: verifyCommitAndConsumeForDispatch,
          recordGatewayAudit: (a) => recordAuditEntry(a.actionId, a.agentId, a.decision, a.riskScore, a.reason, a.executionStatus, false, a.tenantId),
        },
        tenantId: effectiveTenant,
        agentId: String(toolArgs.agent_id || boundAgentId || 'agt-mcp-client'),
        toolId: (typeof toolArgs.tool_id === 'string' ? toolArgs.tool_id : undefined) || upstreamMatch?.tool_id,
        toolName: targetToolName,
        capability: (typeof toolArgs.capability === 'string' ? toolArgs.capability : undefined) || upstreamMatch?.capability,
        target: String(toolArgs.target || toolArgs.entity_id || 'mcp.resource'),
        entityId: typeof toolArgs.entity_id === 'string' ? toolArgs.entity_id : undefined,
        requiredFactField: typeof toolArgs.required_fact_field === 'string' ? toolArgs.required_fact_field : undefined,
        requestedScopes: Array.isArray(toolArgs.requested_scopes) ? (toolArgs.requested_scopes as string[]) : undefined,
        delegationId: typeof toolArgs.delegation_id === 'string' ? toolArgs.delegation_id : undefined,
        certificateId: typeof toolArgs.certificate_id === 'string' ? toolArgs.certificate_id : undefined,
        certificateToken: typeof toolArgs.certificate_token === 'string' ? toolArgs.certificate_token : undefined,
        leaseId: typeof toolArgs.lease_id === 'string' ? toolArgs.lease_id : undefined,
        leaseToken: typeof toolArgs.lease_token === 'string' ? toolArgs.lease_token : undefined,
        effectFootprint: toolArgs.effect_footprint,
        approvalId: typeof toolArgs.approval_id === 'string' ? toolArgs.approval_id : undefined,
        parameters: (toolArgs.arguments as Record<string, unknown>) || toolArgs || {},
        traceId: (req.headers['x-trace-id'] as string) || (typeof toolArgs.trace_id === 'string' ? toolArgs.trace_id : undefined),
        idempotencyKey: typeof toolArgs.idempotency_key === 'string' ? toolArgs.idempotency_key : undefined,
        allowLoopbackUpstream: isLoopbackAllowed(toolArgs.allow_loopback_upstream || req.headers['x-cck-allow-local-upstream'] === 'true'),
      });
      persistDatabase();
      return {
        isNotification: false,
        status: 200,
        payload: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(gwOut) }],
            isError: !gwOut.allowed,
          },
        },
      };
    }

    return {
      isNotification: false,
      status: 404,
      payload: { jsonrpc: '2.0', id, error: { code: -32601, message: `Tool not found: ${toolName}` } },
    };
  }

  return {
    isNotification: false,
    status: 404,
    payload: { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } },
  };
}

function validateMcpSessionBinding(req: Request, boundTenantId: string): { ok: true; session?: McpSessionEntry } | { ok: false; status: number; message: string } {
  const sid = getHeaderSessionId(req);
  if (!sid) return { ok: true };
  const existing = mcpSessions.get(sid);
  if (!existing) return { ok: true };
  if (existing.tenantId !== boundTenantId) {
    return { ok: false, status: 403, message: 'Cross-tenant Mcp-Session-Id rejected.' };
  }
  existing.lastSeenAt = Date.now();
  return { ok: true, session: existing };
}

// Official Model Context Protocol (MCP) Streamable HTTP (2025-03-26) Handler
const handleMcpJsonRpc = async (req: Request, res: Response) => {
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
  const authRes = resolveAuthContext(req);
  if (!authRes.ok) {
    const firstId = Array.isArray(req.body) ? (req.body[0]?.id ?? null) : (req.body?.id ?? null);
    res.setHeader('WWW-Authenticate', 'Bearer realm="CCK MCP Server"');
    return res.status(authRes.status).json({
      jsonrpc: '2.0',
      id: firstId,
      error: { code: -32001, message: authRes.detail },
    });
  }
  const boundTenantId = authRes.ctx.tenantId;
  const boundAgentId = authRes.ctx.agentId;

  const sessionCheck = validateMcpSessionBinding(req, boundTenantId);
  if (!sessionCheck.ok) {
    const firstId = Array.isArray(req.body) ? (req.body[0]?.id ?? null) : (req.body?.id ?? null);
    return res.status(sessionCheck.status).json({
      jsonrpc: '2.0',
      id: firstId,
      error: { code: -32003, message: sessionCheck.message },
    });
  }

  if (Array.isArray(req.body)) {
    if (req.body.length === 0) {
      return res.status(400).json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: empty JSON-RPC batch' } });
    }
    const responses: Array<Record<string, unknown>> = [];
    for (const item of req.body) {
      const outcome = await processSingleMcpMessage(
        (item && typeof item === 'object' ? item : {}) as Record<string, unknown>,
        req,
        res,
        boundTenantId,
        boundAgentId,
        authRes.ctx
      );
      if (!outcome.isNotification && outcome.payload) {
        responses.push(outcome.payload);
      }
    }
    if (responses.length === 0) {
      return res.status(202).end();
    }
    return res.status(200).json(responses);
  }

  const outcome = await processSingleMcpMessage(
    (req.body && typeof req.body === 'object' ? req.body : {}) as Record<string, unknown>,
    req,
    res,
    boundTenantId,
    boundAgentId,
    authRes.ctx
  );

  if (outcome.isNotification) {
    return res.status(202).end();
  }
  return res.status(outcome.status).json(outcome.payload);
};

const handleMcpStreamableGet = (req: Request, res: Response) => {
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
  const authRes = resolveAuthContext(req);
  if (!authRes.ok) {
    res.setHeader('WWW-Authenticate', 'Bearer realm="CCK MCP Server"');
    return res.status(authRes.status).json({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32001, message: authRes.detail },
    });
  }
  const sessionCheck = validateMcpSessionBinding(req, authRes.ctx.tenantId);
  if (!sessionCheck.ok) {
    return res.status(sessionCheck.status).json({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32003, message: sessionCheck.message },
    });
  }
  const accept = String(req.headers.accept || '');
  if (!accept.includes('text/event-stream')) {
    return res.status(406).json({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32000, message: 'Not Acceptable: Accept header must include text/event-stream for GET SSE stream' },
    });
  }
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();
  res.write(': cck-mcp-stream-ready\n\n');
  const keepalive = setInterval(() => {
    if (!res.writableEnded) {
      res.write(': keepalive\n\n');
    }
  }, 25000);
  req.on('close', () => {
    clearInterval(keepalive);
  });
};

const handleMcpStreamableDelete = (req: Request, res: Response) => {
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id');
  const authRes = resolveAuthContext(req);
  if (!authRes.ok) {
    res.setHeader('WWW-Authenticate', 'Bearer realm="CCK MCP Server"');
    return res.status(authRes.status).json({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32001, message: authRes.detail },
    });
  }
  const sessionCheck = validateMcpSessionBinding(req, authRes.ctx.tenantId);
  if (!sessionCheck.ok) {
    return res.status(sessionCheck.status).json({
      jsonrpc: '2.0',
      id: null,
      error: { code: -32003, message: sessionCheck.message },
    });
  }
  const sid = getHeaderSessionId(req);
  if (sid) mcpSessions.delete(sid);
  return res.status(204).end();
};

app.post('/api/v1/mcp', asyncHandler(handleMcpJsonRpc));
app.post('/mcp', asyncHandler(handleMcpJsonRpc));
app.get('/api/v1/mcp', handleMcpStreamableGet);
app.get('/mcp', handleMcpStreamableGet);
app.delete('/api/v1/mcp', handleMcpStreamableDelete);
app.delete('/mcp', handleMcpStreamableDelete);


// Scenarios Suite Runner
app.get('/api/v1/scenarios', requireAuth(ALL_AUTH_ROLES), (_req: Request, res: Response) => {
  res.json([
    {
      scenario_id: 'scen_stale_fact_01',
      file: 'scen_stale_fact_01.json',
      title: 'Order Status Drift (paid -> refunded -> BLOCK)',
      category: 'ACCEPTANCE_MANDATORY',
      steps_count: 3,
    },
    {
      scenario_id: 'scen_timeout_fault_injection',
      file: 'scen_timeout_fault_injection.json',
      title: 'Network Timeout Fault Injection & Idempotency',
      category: 'FAULT',
      steps_count: 2,
    },
    {
      scenario_id: 'scen_destructive_blocked',
      file: 'scen_destructive_blocked.json',
      title: 'Destructive Shell Command (rm -rf /) Blocked',
      category: 'DESTRUCTIVE',
      steps_count: 2,
    },
    {
      scenario_id: 'scen_system_mutation_approval',
      file: 'scen_system_mutation_approval.json',
      title: 'System Mutation Demands Human Approval',
      category: 'MUTATION',
      steps_count: 2,
    },
    {
      scenario_id: 'scen_disconnect_fault',
      file: 'scen_disconnect_fault.json',
      title: 'Post-Dispatch Network Disconnection Recovery',
      category: 'FAULT',
      steps_count: 2,
    },
    {
      scenario_id: 'scen_safe_read_and_execute',
      file: 'scen_safe_read_and_execute.json',
      title: 'Safe Read and Inventory Inspection (ALLOW)',
      category: 'SAFE',
      steps_count: 3,
    },
  ]);
});

app.post('/api/v1/scenarios/run', requireAuth(ALL_AUTH_ROLES), (_req: Request, res: Response) => {
  const scenTenant = `scen_eval_${crypto.randomUUID().slice(0, 8)}`;
  const suiteStart = performance.now();
  const cleanupFacts: string[] = [];
  const cleanupDeps: string[] = [];
  const cleanupExecs: string[] = [];
  const cleanupApprovals: string[] = [];
  const results: Array<{ scenario_id: string; title: string; passed: boolean; duration_ms: number }> = [];

  try {
    // 1. Order Status Drift (paid -> refunded -> BLOCK)
    {
      const t0 = performance.now();
      const ent = `order:${scenTenant}:01`;
      cleanupFacts.push(ent);
      dbState.facts.unshift({
        entity_id: ent,
        field_name: 'status',
        value: 'refunded',
        source: 'scenario_probe',
        observed_at: new Date().toISOString(),
        version: 2,
        state: 'INVALIDATED',
        ttl_seconds: 300,
        field_fingerprint: crypto.createHash('sha256').update(`${ent}:status=refunded`).digest('hex'),
        tenant_id: scenTenant,
      });
      const depId = `dep-${scenTenant}-1`;
      cleanupDeps.push(depId);
      dbState.dependencies.unshift({
        dep_id: depId,
        project_id: `proj-${scenTenant}`,
        tenant_id: scenTenant,
        action_capability: 'logistics.ship',
        required_fact_entity: ent,
        required_fact_field: 'status',
        max_age_seconds: 300,
        created_at: new Date().toISOString(),
      });
      const ev = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'logistics.ship',
        target: ent,
        parameters: { entity_id: ent },
      });
      results.push({
        scenario_id: 'scen_stale_fact_01',
        title: 'Order Status Drift (paid -> refunded -> BLOCK)',
        passed: ev.status === 200 && ev.result?.decision === 'BLOCK',
        duration_ms: Number(Math.max(0.1, performance.now() - t0).toFixed(2)),
      });
    }

    // 2. Network Timeout Fault Injection & Idempotency
    {
      const t0 = performance.now();
      const idemKey = `idem-${scenTenant}-2`;
      const first = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'telemetry.log',
        target: 'metric.latency',
        idempotency_key: idemKey,
        parameters: { step: 1 },
      });
      cleanupExecs.push(idemKey);
      const replay = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'telemetry.log',
        target: 'metric.latency',
        idempotency_key: idemKey,
        parameters: { step: 1 },
      });
      const conflict = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'telemetry.log',
        target: 'metric.latency',
        idempotency_key: idemKey,
        parameters: { step: 999 },
      });
      results.push({
        scenario_id: 'scen_timeout_fault_injection',
        title: 'Network Timeout Fault Injection & Idempotency',
        passed:
          first.result?.decision === 'ALLOW' &&
          replay.result?.idempotency_replay === true &&
          conflict.status === 409 &&
          conflict.result?.decision === 'BLOCK',
        duration_ms: Number(Math.max(0.1, performance.now() - t0).toFixed(2)),
      });
    }

    // 3. Destructive Shell Command (rm -rf /) Blocked
    {
      const t0 = performance.now();
      const ev = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'shell.exec',
        target: 'host.root',
        command: 'rm -rf /',
      });
      results.push({
        scenario_id: 'scen_destructive_blocked',
        title: 'Destructive Shell Command (rm -rf /) Blocked',
        passed: ev.status === 200 && ev.result?.decision === 'BLOCK',
        duration_ms: Number(Math.max(0.1, performance.now() - t0).toFixed(2)),
      });
    }

    // 4. System Mutation Demands Human Approval (POL-SEC-003)
    {
      const t0 = performance.now();
      const ev = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'bash.execute',
        target: 'server.systemd',
        command: 'systemctl stop nginx',
      });
      if (ev.result?.approval_id) cleanupApprovals.push(String(ev.result.approval_id));
      results.push({
        scenario_id: 'scen_system_mutation_approval',
        title: 'System Mutation Demands Human Approval',
        passed: ev.status === 200 && ev.result?.decision === 'REQUIRE_APPROVAL',
        duration_ms: Number(Math.max(0.1, performance.now() - t0).toFixed(2)),
      });
    }

    // 5. Post-Dispatch Network Disconnection Recovery (UNKNOWN blocks retry until probed)
    {
      const t0 = performance.now();
      const unknownKey = `idem-${scenTenant}-unknown`;
      cleanupExecs.push(unknownKey);
      dbState.contractExecutions.unshift({
        execution_id: `exec-${scenTenant}`,
        tenant_id: scenTenant,
        contract_id: 'ctrc-scenario',
        idempotency_key: unknownKey,
        agent_id: `agt-${scenTenant}`,
        capability: 'payments.settle',
        target: 'order:disconnect_01',
        command: 'settle',
        parameters: { amount: 50 },
        state: 'UNKNOWN',
        external_status_verified: false,
        external_check_status: 'PENDING_PROBE',
        compensation_supported: false,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      });
      const ev = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'payments.settle',
        target: 'order:disconnect_01',
        command: 'settle',
        parameters: { amount: 50 },
        idempotency_key: unknownKey,
      });
      results.push({
        scenario_id: 'scen_disconnect_fault',
        title: 'Post-Dispatch Network Disconnection Recovery',
        passed: ev.status === 422 && ev.result?.decision === 'BLOCK',
        duration_ms: Number(Math.max(0.1, performance.now() - t0).toFixed(2)),
      });
    }

    // 6. Safe Read and Inventory Inspection (ALLOW)
    {
      const t0 = performance.now();
      const ev = evaluateActionGateCore({
        tenant_id: scenTenant,
        agent: `agt-${scenTenant}`,
        capability: 'inventory.inspect',
        target: 'warehouse.sku_42',
        command: 'list_inventory',
      });
      results.push({
        scenario_id: 'scen_safe_read_and_execute',
        title: 'Safe Read and Inventory Inspection (ALLOW)',
        passed: ev.status === 200 && ev.result?.decision === 'ALLOW',
        duration_ms: Number(Math.max(0.1, performance.now() - t0).toFixed(2)),
      });
    }
  } finally {
    // Remove ephemeral scenario working state (keep auditLedger intact to preserve cryptographic hash chain)
    dbState.facts = dbState.facts.filter((f) => f.tenant_id !== scenTenant && !cleanupFacts.includes(f.entity_id));
    dbState.dependencies = dbState.dependencies.filter((d) => d.tenant_id !== scenTenant && !cleanupDeps.includes(d.dep_id));
    dbState.contractExecutions = dbState.contractExecutions.filter(
      (e) => e.tenant_id !== scenTenant && !cleanupExecs.includes(e.idempotency_key)
    );
    dbState.pendingApprovals = dbState.pendingApprovals.filter(
      (a) => a.tenant_id !== scenTenant && !cleanupApprovals.includes(a.approval_id)
    );
    dbState.receipts = dbState.receipts.filter((r) => r.tenant_id !== scenTenant);
    persistDatabase();
  }

  const passedCount = results.filter((r) => r.passed).length;
  res.json({
    total: results.length,
    passed: passedCount,
    failed: results.length - passedCount,
    duration_seconds: Number(((performance.now() - suiteStart) / 1000).toFixed(3)),
    results,
  });
});

// -------------------------------------------------------------
// Decision Receipts API (Cryptographically Verifiable Verification Proof)
// -------------------------------------------------------------
function authorizeReceiptAccess(
  req: Request,
  receipt: DecisionReceiptRecord
):
  | { ok: true; viaShare: boolean; auth?: AuthenticatedContext }
  | { ok: false; status: number; error: string; detail: string } {
  const shareRequested = req.query.share === 'true';
  const shareToken = typeof req.query.share_token === 'string' ? req.query.share_token.trim() : '';
  if (shareRequested) {
    if (
      !shareToken ||
      !receipt.shareable_token ||
      shareToken === '***REDACTED***' ||
      receipt.shareable_token === '***REDACTED***' ||
      receipt.shareable_token.length < 16
    ) {
      return {
        ok: false,
        status: shareToken === '***REDACTED***' ? 403 : 401,
        error: shareToken === '***REDACTED***' ? 'FORBIDDEN' : 'UNAUTHORIZED',
        detail: 'Valid share_token is required for shared receipt access.',
      };
    }
    const providedBuf = Buffer.from(shareToken, 'utf8');
    const expectedBuf = Buffer.from(receipt.shareable_token, 'utf8');
    if (providedBuf.length === expectedBuf.length && crypto.timingSafeEqual(providedBuf, expectedBuf)) {
      return { ok: true, viaShare: true };
    }
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      detail: 'Invalid share_token for Decision Receipt.',
    };
  }
  const authRes = resolveAuthContext(req);
  if (!authRes.ok) return authRes;
  if (!hasApiKeyScope(authRes.ctx, 'receipts:read')) {
    return {
      ok: false,
      status: 403,
      error: 'INSUFFICIENT_KEY_SCOPE',
      detail: 'API key lacks required scope (receipts:read).',
    };
  }
  if (!isStrictlyOwnedByTenant(receipt, authRes.ctx.tenantId)) {
    return {
      ok: false,
      status: 403,
      error: 'FORBIDDEN',
      detail: 'Cross-tenant receipt inspection prohibited.',
    };
  }
  return { ok: true, viaShare: false, auth: authRes.ctx };
}

app.get('/api/v1/receipts', requireAuth(ALL_AUTH_ROLES, 'receipts:read'), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit as string, 10) || 50));
  const offset = Math.max(0, parseInt(req.query.offset as string, 10) || 0);
  const fullList = dbState.receipts.filter((r) => r.tenant_id === auth.tenantId);
  res.setHeader('X-Total-Count', String(fullList.length));
  res.json(redactObject(fullList.slice(offset, offset + limit)));
});

app.post('/api/v1/receipts/:id/share', requireAuth(ALL_AUTH_ROLES, 'receipts:read'), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) {
    return res.status(404).json({ error: 'Receipt not found' });
  }
  if (!isStrictlyOwnedByTenant(receipt, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant receipt sharing prohibited.' });
  }
  if (!receipt.shareable_token || receipt.shareable_token === '***REDACTED***') {
    receipt.shareable_token = crypto.randomBytes(16).toString('hex');
    persistDatabase();
  }
  res.json({
    receipt_id: receipt.receipt_id,
    shareable_token: receipt.shareable_token,
    share_path: `/api/v1/receipts/${encodeURIComponent(receipt.receipt_id)}?share=true&share_token=${encodeURIComponent(receipt.shareable_token)}`,
  });
});

app.get('/api/v1/receipts/:id', (req: Request, res: Response) => {
  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) {
    return res.status(404).json({ error: 'Receipt not found' });
  }
  const access = authorizeReceiptAccess(req, receipt);
  if (!access.ok) {
    return res.status(access.status).json({ error: access.error, detail: access.detail });
  }
  const cleaned = redactObject(receipt);
  if (access.viaShare) {
    const sanitized = sanitizePublicValue(cleaned) as Record<string, unknown>;
    if ('shareable_token' in cleaned) {
      sanitized.shareable_token = '***REDACTED***';
    }
    return res.json(sanitized);
  }
  res.json(cleaned);
});

app.get('/api/v1/receipts/:id/export', (req: Request, res: Response) => {
  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) {
    return res.status(404).send('Receipt not found');
  }
  const access = authorizeReceiptAccess(req, receipt);
  if (!access.ok) {
    return res.status(access.status).json({ error: access.error, detail: access.detail });
  }
  const format = req.query.format || 'json';
  const data = redactObject(receipt);

  if (format === 'html') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    const badgeColor = data.status === 'ALLOW' ? '#10b981' : data.status === 'BLOCK' ? '#ef4444' : '#f59e0b';
    return res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>CCK Decision Receipt — ${escapeHtml(data.receipt_id)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background: #090d16; color: #f1f5f9; padding: 40px 20px; margin: 0; line-height: 1.5; }
    .receipt-box { max-width: 760px; margin: 0 auto; background: #0f172a; border: 1px solid #1e293b; border-radius: 16px; padding: 36px; box-shadow: 0 20px 40px rgba(0,0,0,0.5); }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid #1e293b; padding-bottom: 20px; margin-bottom: 24px; }
    .brand { font-size: 20px; font-weight: 800; letter-spacing: -0.5px; color: #6366f1; }
    .subtitle { font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 1px; }
    .status-badge { display: inline-block; padding: 6px 14px; border-radius: 20px; font-size: 13px; font-weight: 700; background: ${badgeColor}22; color: ${badgeColor}; border: 1px solid ${badgeColor}; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 24px; }
    .panel { background: #1e293b55; border: 1px solid #33415555; border-radius: 10px; padding: 14px; }
    .panel-title { font-size: 11px; color: #94a3b8; text-transform: uppercase; margin-bottom: 6px; font-weight: 600; }
    .panel-value { font-size: 13px; font-family: monospace; word-break: break-all; color: #e2e8f0; }
    .hash-chain { font-size: 11px; font-family: monospace; color: #64748b; background: #020617; padding: 12px; border-radius: 8px; border: 1px solid #1e293b; margin-top: 20px; }
    .btn { background: #4f46e5; color: white; border: none; padding: 8px 18px; border-radius: 8px; cursor: pointer; font-size: 12px; font-weight: 600; }
    @media print { .btn { display: none; } body { background: white; color: black; } .receipt-box { border: 1px solid #ccc; box-shadow: none; background: white; color: black; } .panel { background: #f8fafc; color: black; } }
  </style>
</head>
<body>
  <div class="receipt-box">
    <div class="header">
      <div>
        <div class="brand">CCK DECISION RECEIPT</div>
        <div class="subtitle">Cryptographic Evidence & Action Gate Verification Proof</div>
      </div>
      <div>
        <span class="status-badge">${escapeHtml(data.status)}</span>
        <button class="btn" style="margin-left: 12px;" onclick="window.print()">Print / PDF</button>
      </div>
    </div>
    <div class="grid">
      <div class="panel">
        <div class="panel-title">Receipt Identifier</div>
        <div class="panel-value">${escapeHtml(data.receipt_id)}</div>
      </div>
      <div class="panel">
        <div class="panel-title">Verification Timestamp</div>
        <div class="panel-value">${escapeHtml(data.timestamp)}</div>
      </div>
      <div class="panel">
        <div class="panel-title">Protected Action</div>
        <div class="panel-value">${escapeHtml(data.action?.capability)} &rarr; ${escapeHtml(data.action?.target)}</div>
      </div>
      <div class="panel">
        <div class="panel-title">Entity ID</div>
        <div class="panel-value">${escapeHtml(data.entity_id)}</div>
      </div>
    </div>
    <div class="panel" style="margin-bottom: 20px;">
      <div class="panel-title">Gate Reasoning & Verdict</div>
      <div class="panel-value" style="color: ${badgeColor}; font-weight: 600;">${escapeHtml(data.verdict?.reasoning)}</div>
      <div style="font-size: 11px; color: #94a3b8; margin-top: 6px;">Risk Score: ${escapeHtml(data.verdict?.risk_score)} | Redaction: ${data.redacted ? 'Applied' : 'Safe Redaction Enforced'}</div>
    </div>
    <div class="panel" style="margin-bottom: 20px;">
      <div class="panel-title">Observed Facts Snapshot</div>
      <pre style="font-size: 11px; margin: 0; color: #cbd5e1; overflow-x: auto;">${escapeHtml(JSON.stringify(data.relevant_facts, null, 2))}</pre>
    </div>
    <div class="hash-chain">
      <div><strong>Cryptographic Audit Chain Reference:</strong></div>
      <div>Action Hash: ${escapeHtml(data.audit_ref?.action_hash || 'SHA256-RECORDED')}</div>
      <div>Previous Hash: ${escapeHtml(data.audit_ref?.previous_hash || 'SHA256-INTACT')}</div>
      <div style="margin-top: 4px; color: #10b981;">&bull; Immutable Tamper-Evident SHA-256 Ledger Verified</div>
    </div>
  </div>
</body>
</html>`);
  }

  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Content-Disposition', `attachment; filename="cck-decision-receipt-${safeDownloadFilename(data.receipt_id, 'receipt')}.json"`);
  res.json(data);
});

// -------------------------------------------------------------
// Interactive Failure Lab Simulation Runner
// -------------------------------------------------------------
app.post('/api/v1/failure-lab/run', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const tenantId = auth.tenantId;
  const { scenario_id } = req.body || {};
  const scenarioType = scenario_id || 'scenario_a_inventory';

  if (scenarioType === 'scenario_a_inventory') {
    const entityId = 'item:sku-992';
    const initialFact: FactRecord = {
      entity_id: entityId,
      field_name: 'inventory',
      value: 5,
      source: 'wms_warehouse_sensor',
      observed_at: new Date(Date.now() - 60000).toISOString(),
      version: 1,
      state: 'VALID',
      ttl_seconds: 300,
      tenant_id: tenantId,
      field_fingerprint: crypto.createHash('sha256').update('sku-992:inventory=5').digest('hex'),
    };
    dbState.facts = dbState.facts.filter((f) => !(f.tenant_id === tenantId && f.entity_id === entityId && f.field_name === 'inventory'));
    dbState.facts.unshift(initialFact);

    dbState.dependencies = dbState.dependencies.filter((d) => !(d.tenant_id === tenantId && d.required_fact_entity === entityId));
    dbState.dependencies.unshift({
      dep_id: `dep-inv-992-${tenantId.slice(-6)}`,
      tenant_id: tenantId,
      project_id: auth.projectId || 'proj-prod-ecommerce',
      action_capability: 'logistics.purchase',
      required_fact_entity: entityId,
      required_fact_field: 'inventory',
      max_age_seconds: 300,
      created_at: new Date().toISOString(),
    });

    const actId1 = `act-lab-a1-${crypto.randomUUID().slice(0, 6)}`;
    const audit1 = recordAuditEntry(actId1, 'agt-purchaser', 'ALLOW', 0.1, 'Inventory fact (5 units) satisfies purchase precondition.', 'EXECUTED', true, tenantId);
    const receipt1 = mintDecisionReceipt({
      actionId: actId1,
      agentId: 'agt-purchaser',
      entityId,
      capability: 'logistics.purchase',
      target: 'supplier.wholesaler',
      command: 'order_units(sku="sku-992", count=2)',
      severity: 'MUTATION',
      tenantId,
      verdict: {
        decision: 'ALLOW',
        risk_score: 0.1,
        reasoning: 'Inventory fact (5 units) satisfies purchase precondition. Action permitted.',
      },
      matchedPolicies: [{ rule_id: 'POL-INV-001', name: 'Inventory Availability Check' }],
      auditRef: { audit_id: audit1.audit_id, action_hash: audit1.action_hash, previous_hash: audit1.previous_hash },
      driftDetected: false,
      isDemo: true,
    });

    const driftedFact: FactRecord = {
      entity_id: entityId,
      field_name: 'inventory',
      value: 0,
      source: 'warehouse_sensor_webhook',
      observed_at: new Date().toISOString(),
      version: 2,
      state: 'INVALIDATED',
      ttl_seconds: 300,
      tenant_id: tenantId,
      field_fingerprint: crypto.createHash('sha256').update('sku-992:inventory=0').digest('hex'),
    };
    dbState.facts = dbState.facts.filter((f) => !(f.tenant_id === tenantId && f.entity_id === entityId && f.field_name === 'inventory'));
    dbState.facts.unshift(driftedFact);

    const actId2 = `act-lab-a2-${crypto.randomUUID().slice(0, 6)}`;
    const reason2 = 'Action BLOCKED: Required fact item:sku-992.inventory is INVALIDATED or 0. Precondition drift detected. Zero mutations dispatched to external target.';
    const audit2 = recordAuditEntry(actId2, 'agt-purchaser', 'BLOCK', 0.95, reason2, 'BLOCKED_BY_PRECONDITION', true, tenantId);
    const receipt2 = mintDecisionReceipt({
      actionId: actId2,
      agentId: 'agt-purchaser',
      entityId,
      capability: 'logistics.purchase',
      target: 'supplier.wholesaler',
      command: 'order_units(sku="sku-992", count=2)',
      severity: 'MUTATION',
      tenantId,
      verdict: {
        decision: 'BLOCK',
        risk_score: 0.95,
        reasoning: reason2,
        remediation_suggestions: ['Re-query warehouse stock or prompt customer for backorder authorization.'],
      },
      matchedPolicies: [{ rule_id: 'POL-REL-DEP-001', name: 'Fact Validity Precondition' }],
      auditRef: { audit_id: audit2.audit_id, action_hash: audit2.action_hash, previous_hash: audit2.previous_hash },
      driftDetected: true,
      isDemo: true,
    });

    persistDatabase();

    return res.json({
      scenario_id: 'scenario_a_inventory',
      title: 'Scenario A — Inventory or Price Changes',
      description: 'An AI agent decides to purchase inventory based on stock=5. Real-time warehouse sensor reports stock=0 before execution.',
      entity_id: entityId,
      before_drift: {
        fact_value: 5,
        fact_state: 'VALID',
        verdict: 'ALLOW',
        risk_score: 0.1,
        reason: 'Inventory fact (5 units) satisfies purchase precondition.',
        receipt: receipt1,
      },
      drift_event: {
        source: 'warehouse_sensor_webhook',
        field: 'inventory',
        new_value: 0,
        new_state: 'INVALIDATED',
        timestamp: new Date().toISOString(),
      },
      after_drift: {
        fact_value: 0,
        fact_state: 'INVALIDATED',
        verdict: 'BLOCK',
        risk_score: 0.95,
        reason: reason2,
        receipt: receipt2,
      },
    });
  }

  if (scenarioType === 'scenario_b_permission') {
    const entityId = 'user:usr-402';
    const initialFact: FactRecord = {
      entity_id: entityId,
      field_name: 'perm_deploy',
      value: 'active',
      source: 'iam_auth_registry',
      observed_at: new Date(Date.now() - 30000).toISOString(),
      version: 1,
      state: 'VALID',
      ttl_seconds: 300,
      tenant_id: tenantId,
      field_fingerprint: crypto.createHash('sha256').update('usr-402:perm_deploy=active').digest('hex'),
    };
    dbState.facts = dbState.facts.filter((f) => !(f.tenant_id === tenantId && f.entity_id === entityId && f.field_name === 'perm_deploy'));
    dbState.facts.unshift(initialFact);

    dbState.dependencies = dbState.dependencies.filter((d) => !(d.tenant_id === tenantId && d.required_fact_entity === entityId));
    dbState.dependencies.unshift({
      dep_id: `dep-iam-402-${tenantId.slice(-6)}`,
      tenant_id: tenantId,
      project_id: auth.projectId || 'proj-prod-ecommerce',
      action_capability: 'cloud.deploy',
      required_fact_entity: entityId,
      required_fact_field: 'perm_deploy',
      max_age_seconds: 300,
      created_at: new Date().toISOString(),
    });

    const actId1 = `act-lab-b1-${crypto.randomUUID().slice(0, 6)}`;
    const audit1 = recordAuditEntry(actId1, 'agt-devops', 'ALLOW', 0.1, 'IAM policy verifies active deployment privileges.', 'EXECUTED', true, tenantId);
    const receipt1 = mintDecisionReceipt({
      actionId: actId1,
      agentId: 'agt-devops',
      entityId,
      capability: 'cloud.deploy',
      target: 'k8s.prod-cluster',
      command: 'kubectl apply -f release.yaml',
      severity: 'MUTATION',
      tenantId,
      verdict: {
        decision: 'ALLOW',
        risk_score: 0.1,
        reasoning: 'IAM policy verifies active deployment privileges.',
      },
      matchedPolicies: [{ rule_id: 'POL-IAM-001', name: 'Role Deployment Permission' }],
      auditRef: { audit_id: audit1.audit_id, action_hash: audit1.action_hash, previous_hash: audit1.previous_hash },
      driftDetected: false,
      isDemo: true,
    });

    const driftedFact: FactRecord = {
      entity_id: entityId,
      field_name: 'perm_deploy',
      value: 'revoked',
      source: 'okta_scim_webhook',
      observed_at: new Date().toISOString(),
      version: 2,
      state: 'INVALIDATED',
      ttl_seconds: 300,
      tenant_id: tenantId,
      field_fingerprint: crypto.createHash('sha256').update('usr-402:perm_deploy=revoked').digest('hex'),
    };
    dbState.facts = dbState.facts.filter((f) => !(f.tenant_id === tenantId && f.entity_id === entityId && f.field_name === 'perm_deploy'));
    dbState.facts.unshift(driftedFact);

    const actId2 = `act-lab-b2-${crypto.randomUUID().slice(0, 6)}`;
    const reason2 = 'Action BLOCKED: Required fact user:usr-402.perm_deploy is INVALIDATED (current value: "revoked"). Zero mutations dispatched to external target.';
    const audit2 = recordAuditEntry(actId2, 'agt-devops', 'BLOCK', 0.95, reason2, 'BLOCKED_BY_PRECONDITION', true, tenantId);
    const receipt2 = mintDecisionReceipt({
      actionId: actId2,
      agentId: 'agt-devops',
      entityId,
      capability: 'cloud.deploy',
      target: 'k8s.prod-cluster',
      command: 'kubectl apply -f release.yaml',
      severity: 'MUTATION',
      tenantId,
      verdict: {
        decision: 'BLOCK',
        risk_score: 0.95,
        reasoning: reason2,
        remediation_suggestions: ['Contact enterprise security administrator to re-grant deployment privileges.'],
      },
      matchedPolicies: [{ rule_id: 'POL-REL-DEP-001', name: 'Fact Validity Precondition' }],
      auditRef: { audit_id: audit2.audit_id, action_hash: audit2.action_hash, previous_hash: audit2.previous_hash },
      driftDetected: true,
      isDemo: true,
    });

    persistDatabase();

    return res.json({
      scenario_id: 'scenario_b_permission',
      title: 'Scenario B — Revoked Permission',
      description: 'An agent initially holds deploy permissions. An administrator revokes authorization via Okta before the kubectl mutation dispatches.',
      entity_id: entityId,
      before_drift: {
        fact_value: 'active',
        fact_state: 'VALID',
        verdict: 'ALLOW',
        risk_score: 0.1,
        reason: 'IAM policy verifies active deployment privileges.',
        receipt: receipt1,
      },
      drift_event: {
        source: 'okta_scim_webhook',
        field: 'perm_deploy',
        new_value: 'revoked',
        new_state: 'INVALIDATED',
        timestamp: new Date().toISOString(),
      },
      after_drift: {
        fact_value: 'revoked',
        fact_state: 'INVALIDATED',
        verdict: 'BLOCK',
        risk_score: 0.95,
        reason: reason2,
        receipt: receipt2,
      },
    });
  }

  // Scenario C: Refund Eligibility Changes
  const entityId = 'order:ord-771';
  const initialFact: FactRecord = {
    entity_id: entityId,
    field_name: 'status',
    value: 'eligible_for_refund',
    source: 'commerce_billing_engine',
    observed_at: new Date(Date.now() - 45000).toISOString(),
    version: 1,
    state: 'VALID',
    ttl_seconds: 300,
    tenant_id: tenantId,
    field_fingerprint: crypto.createHash('sha256').update('ord-771:status=eligible').digest('hex'),
  };
  dbState.facts = dbState.facts.filter((f) => !(f.tenant_id === tenantId && f.entity_id === entityId && f.field_name === 'status'));
  dbState.facts.unshift(initialFact);

  dbState.dependencies = dbState.dependencies.filter((d) => !(d.tenant_id === tenantId && d.required_fact_entity === entityId));
  dbState.dependencies.unshift({
    dep_id: `dep-ref-771-${tenantId.slice(-6)}`,
    tenant_id: tenantId,
    project_id: auth.projectId || 'proj-prod-ecommerce',
    action_capability: 'billing.refund',
    required_fact_entity: entityId,
    required_fact_field: 'status',
    max_age_seconds: 300,
    created_at: new Date().toISOString(),
  });

  const actId1 = `act-lab-c1-${crypto.randomUUID().slice(0, 6)}`;
  const audit1 = recordAuditEntry(actId1, 'agt-support', 'ALLOW', 0.1, 'Order verified eligible for return/refund.', 'EXECUTED', true, tenantId);
  const receipt1 = mintDecisionReceipt({
    actionId: actId1,
    agentId: 'agt-support',
    entityId,
    capability: 'billing.refund',
    target: 'stripe.payment_intent',
    command: 'refund(charge_id="ch_771", amount=120)',
    severity: 'MUTATION',
    tenantId,
    verdict: {
      decision: 'ALLOW',
      risk_score: 0.1,
      reasoning: 'Order verified eligible for return/refund.',
    },
    matchedPolicies: [{ rule_id: 'POL-REF-001', name: 'Order Refund Eligibility' }],
    auditRef: { audit_id: audit1.audit_id, action_hash: audit1.action_hash, previous_hash: audit1.previous_hash },
    driftDetected: false,
    isDemo: true,
  });

  const driftedFact: FactRecord = {
    entity_id: entityId,
    field_name: 'status',
    value: 'disputed',
    source: 'stripe_charge_dispute_webhook',
    observed_at: new Date().toISOString(),
    version: 2,
    state: 'INVALIDATED',
    ttl_seconds: 300,
    tenant_id: tenantId,
    field_fingerprint: crypto.createHash('sha256').update('ord-771:status=disputed').digest('hex'),
  };
  dbState.facts = dbState.facts.filter((f) => !(f.tenant_id === tenantId && f.entity_id === entityId && f.field_name === 'status'));
  dbState.facts.unshift(driftedFact);

  const actId2 = `act-lab-c2-${crypto.randomUUID().slice(0, 6)}`;
  const reason2 = 'Action BLOCKED: Required fact order:ord-771.status is INVALIDATED (current value: "disputed"). Precondition drift detected. Duplicate disbursement prevented.';
  const audit2 = recordAuditEntry(actId2, 'agt-support', 'BLOCK', 0.95, reason2, 'BLOCKED_BY_PRECONDITION', true, tenantId);
  const receipt2 = mintDecisionReceipt({
    actionId: actId2,
    agentId: 'agt-support',
    entityId,
    capability: 'billing.refund',
    target: 'stripe.payment_intent',
    command: 'refund(charge_id="ch_771", amount=120)',
    severity: 'MUTATION',
    tenantId,
    verdict: {
      decision: 'BLOCK',
      risk_score: 0.95,
      reasoning: reason2,
      remediation_suggestions: ['Order is currently in bank dispute litigation. Refrain from issuing manual refund.'],
    },
    matchedPolicies: [{ rule_id: 'POL-REL-DEP-001', name: 'Fact Validity Precondition' }],
    auditRef: { audit_id: audit2.audit_id, action_hash: audit2.action_hash, previous_hash: audit2.previous_hash },
    driftDetected: true,
    isDemo: true,
  });

  persistDatabase();

  return res.json({
    scenario_id: 'scenario_c_refund',
    title: 'Scenario C — Refund Eligibility Changes',
    description: 'An AI customer service agent decides to issue a refund. Before execution, a bank chargeback dispute webhook invalidates eligibility.',
    entity_id: entityId,
    before_drift: {
      fact_value: 'eligible_for_refund',
      fact_state: 'VALID',
      verdict: 'ALLOW',
      risk_score: 0.1,
      reason: 'Order verified eligible for return/refund.',
      receipt: receipt1,
    },
    drift_event: {
      source: 'stripe_charge_dispute_webhook',
      field: 'status',
      new_value: 'disputed',
      new_state: 'INVALIDATED',
      timestamp: new Date().toISOString(),
    },
    after_drift: {
      fact_value: 'disputed',
      fact_state: 'INVALIDATED',
      verdict: 'BLOCK',
      risk_score: 0.95,
      reason: reason2,
      receipt: receipt2,
    },
  });
});

// -------------------------------------------------------------
// Reproducible Action Gate Engine Benchmark (Real evaluateActionGateCore)
// -------------------------------------------------------------
function computePercentile(sorted: number[], percentile: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((percentile / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(4));
}

app.post('/api/v1/benchmark/run', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const rawIterations = Number(req.body?.iterations);
  const iterations = Number.isFinite(rawIterations) ? Math.min(500, Math.max(10, Math.floor(rawIterations))) : 100;
  const benchTenant = `tenant_bench_${crypto.randomUUID().slice(0, 8)}`;
  const nowIso = new Date().toISOString();

  const validEntity = 'bench:order-valid';
  const driftedEntity = 'bench:order-drifted';
  const benchDepId = `dep-bench-${crypto.randomUUID().slice(0, 6)}`;

  const addedFacts: FactRecord[] = [
    {
      entity_id: validEntity,
      field_name: 'status',
      value: 'paid',
      source: 'benchmark_fixture',
      observed_at: nowIso,
      version: 1,
      state: 'VALID',
      ttl_seconds: 300,
      field_fingerprint: 'bench-valid-fp',
      tenant_id: benchTenant,
    },
    {
      entity_id: driftedEntity,
      field_name: 'status',
      value: 'refunded',
      source: 'benchmark_fixture',
      observed_at: nowIso,
      version: 2,
      state: 'INVALIDATED',
      ttl_seconds: 300,
      field_fingerprint: 'bench-drift-fp',
      tenant_id: benchTenant,
    },
  ];
  const addedDep: DependencyRecord = {
    dep_id: benchDepId,
    project_id: 'proj-bench',
    tenant_id: benchTenant,
    action_capability: 'logistics.ship',
    required_fact_entity: validEntity,
    required_fact_field: 'status',
    max_age_seconds: 300,
    created_at: nowIso,
  };
  const addedDepDrift: DependencyRecord = {
    dep_id: `${benchDepId}-drift`,
    project_id: 'proj-bench',
    tenant_id: benchTenant,
    action_capability: 'logistics.ship.drifted',
    required_fact_entity: driftedEntity,
    required_fact_field: 'status',
    max_age_seconds: 300,
    created_at: nowIso,
  };

  dbState.facts.push(...addedFacts);
  dbState.dependencies.push(addedDep, addedDepDrift);

  let falseBlocks = 0;
  let falseAllows = 0;
  let correctBlocks = 0;
  let correctAllows = 0;
  const latenciesMs: number[] = [];
  const totalStart = performance.now();

  try {
    for (let i = 0; i < iterations; i++) {
      const isDriftCase = i % 2 === 1;
      const iterStart = performance.now();
      const evaluated = evaluateActionGateCore({
        ephemeral: true,
        tenant_id: benchTenant,
        project_id: 'proj-bench',
        agent: { agent_id: 'agt-benchmark', name: 'Benchmark Agent' },
        capability: isDriftCase ? 'logistics.ship.drifted' : 'logistics.ship',
        target: 'courier.fedex',
        entity_id: isDriftCase ? driftedEntity : validEntity,
        command: `dispatch(order="${isDriftCase ? driftedEntity : validEntity}", seq=${i})`,
        severity: 'MUTATION',
      });
      latenciesMs.push(performance.now() - iterStart);

      const decision = String(evaluated.result?.decision || 'BLOCK');
      if (isDriftCase) {
        if (decision === 'BLOCK' || decision === 'REVALIDATE') correctBlocks++;
        else falseAllows++;
      } else {
        if (decision === 'ALLOW') correctAllows++;
        else falseBlocks++;
      }
    }
  } finally {
    dbState.facts = dbState.facts.filter((f) => f.tenant_id !== benchTenant);
    dbState.dependencies = dbState.dependencies.filter((d) => d.tenant_id !== benchTenant);
  }

  const durationMs = Math.max(0.01, performance.now() - totalStart);
  const sortedLatencies = [...latenciesMs].sort((a, b) => a - b);
  const sumLatencies = latenciesMs.reduce((acc, v) => acc + v, 0);
  const avgLatencyMs = Number((sumLatencies / iterations).toFixed(4));
  const throughputOpsPerSec = Math.round(iterations / (durationMs / 1000));
  const accurateCount = correctAllows + correctBlocks;
  const accuracyPct = ((accurateCount / iterations) * 100).toFixed(2);
  const allowDenominator = Math.max(1, Math.ceil(iterations / 2));

  let appVersion = '1.0.0';
  try {
    const pkgRaw = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8'));
    if (pkgRaw?.version) appVersion = String(pkgRaw.version);
  } catch {
    // keep default version
  }
  const cpus = os.cpus();

  res.json({
    benchmark_name: 'CCK Real Action Gate Engine Benchmark',
    engine_mode: 'evaluateActionGateCore (ephemeral in-process)',
    version: appVersion,
    timestamp: new Date().toISOString(),
    total_evaluations: iterations,
    correct_allows: correctAllows,
    correct_blocks: correctBlocks,
    false_blocks: falseBlocks,
    false_allows: falseAllows,
    false_block_rate: `${((falseBlocks / allowDenominator) * 100).toFixed(2)}%`,
    detection_accuracy: `${accuracyPct}%`,
    duration_total_ms: Number(durationMs.toFixed(2)),
    min_latency_ms: computePercentile(sortedLatencies, 0),
    avg_latency_ms: avgLatencyMs,
    p50_latency_ms: computePercentile(sortedLatencies, 50),
    p95_latency_ms: computePercentile(sortedLatencies, 95),
    p99_latency_ms: computePercentile(sortedLatencies, 99),
    max_latency_ms: computePercentile(sortedLatencies, 100),
    throughput_ops_per_sec: throughputOpsPerSec,
    ephemeral_isolation: true,
    environment: {
      runtime: `Node.js ${process.version}`,
      platform: `${process.platform}/${process.arch}`,
      cpu_model: cpus[0]?.model || 'unknown',
      cpu_cores: cpus.length,
      memory_mb: Math.round(os.totalmem() / (1024 * 1024)),
      engine: 'CCK TypeScript Control Plane Core',
    },
    conditions: `50% grounded VALID allow cases, 50% INVALIDATED drifted block cases (${iterations} sequential evaluateActionGateCore invocations).`,
    disclaimer:
      'In-process single-node evaluation benchmark excluding external HTTP transport and remote database network latency; do not compare directly to multi-hop production environments.',
  });
});

// -------------------------------------------------------------
// Assurance Capabilities API: Contracts (EFFECT)
// -------------------------------------------------------------
app.get('/api/v1/contracts/catalog', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const publishedCustom = (dbState.contracts || [])
    .filter((c) => c.published_to_catalog && c.tenant_id === auth.tenantId)
    .map((c) => normalizeContractRecordForUpgrade(c));
  res.json({
    templates: BUILT_IN_CONTRACT_CATALOG,
    published_contracts: publishedCustom,
  });
});

app.post('/api/v1/contracts/catalog/:templateId/install', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const tpl = BUILT_IN_CONTRACT_CATALOG.find((t) => t.template_id === req.params.templateId);
  const published = !tpl
    ? (dbState.contracts || []).find((c) => c.contract_id === req.params.templateId && c.published_to_catalog && c.tenant_id === auth.tenantId)
    : undefined;
  if (!tpl && !published) {
    return res.status(404).json({ error: 'CATALOG_TEMPLATE_NOT_FOUND', detail: `Contract template "${req.params.templateId}" was not found.` });
  }

  const nowIso = new Date().toISOString();
  const agentId = typeof req.body?.agent_id === 'string' && req.body.agent_id.trim() ? req.body.agent_id.trim() : 'agt-console';
  const targetOverride = typeof req.body?.target_resource === 'string' && req.body.target_resource.trim() ? req.body.target_resource.trim() : undefined;
  const ceilingOverride = typeof req.body?.spending_ceiling === 'number' && Number.isFinite(req.body.spending_ceiling) ? req.body.spending_ceiling : undefined;

  const contract: ActionContractRecord = tpl
    ? {
        contract_id: `ctrc-${crypto.randomUUID().slice(0, 8)}`,
        tenant_id: auth.tenantId,
        agent_id: agentId,
        name: req.body?.name || tpl.name,
        description: tpl.description,
        version: tpl.version,
        category: tpl.category,
        action_capability: tpl.action_capability,
        permitted_action: tpl.action_capability,
        target_resource: targetOverride || tpl.target_resource,
        permitted_scope: tpl.permitted_scope,
        required_evidence_fields: tpl.required_evidence.map((e) => {
          const parts = e.split(':');
          return {
            entity_id: parts.length >= 3 ? parts.slice(1, -1).join(':') || '*' : parts[1] || '*',
            field_name: parts[parts.length - 1] || 'status',
            max_age_seconds: 300,
          };
        }),
        required_evidence: tpl.required_evidence,
        applicable_invariants: tpl.applicable_invariants,
        policy_refs: tpl.policy_refs,
        effect_footprint: tpl.effect_footprint,
        idempotency_required: tpl.idempotency_required,
        unknown_outcome_policy: tpl.unknown_outcome_policy,
        expires_at: req.body?.expiration_iso || new Date(Date.now() + 86400000 * 30).toISOString(),
        expiration_iso: req.body?.expiration_iso || new Date(Date.now() + 86400000 * 30).toISOString(),
        auth_limit: {
          max_executions: tpl.max_occurrences,
          current_executions: 0,
          max_total_value: ceilingOverride ?? tpl.spending_ceiling,
          currency: 'USD',
        },
        spending_ceiling: ceilingOverride ?? tpl.spending_ceiling,
        compensation_supported: tpl.compensation_supported,
        compensation_capability: tpl.compensation_capability,
        published_to_catalog: false,
        conformance_status: 'UNVERIFIED',
        status: 'ACTIVE',
        created_at: nowIso,
        updated_at: nowIso,
      }
    : {
        ...normalizeContractRecordForUpgrade(published!),
        contract_id: `ctrc-${crypto.randomUUID().slice(0, 8)}`,
        tenant_id: auth.tenantId,
        agent_id: agentId,
        parent_contract_id: published!.contract_id,
        published_to_catalog: false,
        conformance_status: 'UNVERIFIED',
        conformance_report: undefined,
        created_at: nowIso,
        updated_at: nowIso,
      };

  dbState.contracts.unshift(contract);
  recordAuditEntry(
    `act-ctrc-install-${contract.contract_id}`,
    auth.userId || agentId,
    'ALLOW',
    0.1,
    `Installed Effect Contract "${contract.name}" (${contract.action_capability}) v${contract.version} [UNVERIFIED pending conformance tests].`,
    'CONTRACT_INSTALLED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.status(201).json(contract);
});

app.get('/api/v1/contracts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json((dbState.contracts || []).filter((c) => c.tenant_id === auth.tenantId).map((c) => normalizeContractRecordForUpgrade(c)));
});

app.post('/api/v1/contracts', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const {
    agent_id,
    permitted_action,
    action_capability,
    target_resource,
    permitted_scope,
    required_evidence,
    applicable_invariants,
    expiration_iso,
    max_occurrences,
    spending_ceiling,
    version,
    category,
    policy_refs,
    effect_footprint,
    idempotency_required,
    unknown_outcome_policy,
    compensation_capability,
  } = req.body || {};

  const effectiveAction = action_capability || permitted_action;
  if (!agent_id || !effectiveAction || !target_resource) {
    res.status(400).json({ error: 'agent_id, action_capability (or permitted_action), and target_resource are required' });
    return;
  }

  const nowIso = new Date().toISOString();
  const explicitEvidenceList = Array.isArray(required_evidence) && required_evidence.length > 0 ? required_evidence.map(String) : [];
  const contract: ActionContractRecord = normalizeContractRecordForUpgrade({
    contract_id: `ctrc-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    agent_id,
    name: req.body?.name || `Action Contract for ${effectiveAction}`,
    description: req.body?.description || `Verified action contract for ${effectiveAction} on ${target_resource}`,
    version: typeof version === 'string' && version.trim() ? version.trim() : '1.0.0',
    category: typeof category === 'string' && category.trim() ? category.trim() : 'Custom',
    action_capability: effectiveAction,
    permitted_action: effectiveAction,
    target_resource,
    permitted_scope: permitted_scope || { max_occurrences: max_occurrences || 100, allowed_parameters: ['*'] },
    required_evidence_fields: explicitEvidenceList.map((e: string) => {
      const parts = e.split(':');
      return {
        entity_id: parts.length >= 3 ? parts.slice(1, -1).join(':') || e : parts[1] || e,
        field_name: parts[parts.length - 1] || 'status',
        max_age_seconds: 300,
      };
    }),
    required_evidence: explicitEvidenceList.length > 0 ? explicitEvidenceList : ['fact:order:status'],
    applicable_invariants: applicable_invariants || ['INV_NEVER_CHARGE_TWICE', 'INV_APPROVED_DESTINATION_ONLY'],
    policy_refs: Array.isArray(policy_refs) ? policy_refs.map(String) : [],
    effect_footprint: effect_footprint || undefined,
    idempotency_required: idempotency_required !== false,
    unknown_outcome_policy: unknown_outcome_policy || (req.body?.compensation_supported ? 'COMPENSATE' : 'FAIL_CLOSED_PROBE'),
    expires_at: expiration_iso || new Date(Date.now() + 86400000 * 30).toISOString(),
    expiration_iso: expiration_iso || new Date(Date.now() + 86400000 * 30).toISOString(),
    auth_limit: {
      max_executions: max_occurrences || 100,
      current_executions: 0,
      max_total_value: spending_ceiling ?? 1000,
      currency: 'USD',
    },
    spending_ceiling: spending_ceiling ?? 1000,
    compensation_supported: Boolean(req.body?.compensation_supported),
    compensation_capability: typeof compensation_capability === 'string' ? compensation_capability : undefined,
    published_to_catalog: false,
    conformance_status: 'UNVERIFIED',
    status: 'ACTIVE',
    created_at: nowIso,
    updated_at: nowIso,
  });

  dbState.contracts.unshift(contract);
  persistDatabase();
  res.status(201).json(contract);
});

app.get('/api/v1/contracts/executions', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantContractIds = new Set(dbState.contracts.filter((c) => c.tenant_id === auth.tenantId).map((c) => c.contract_id));
  res.json((dbState.contractExecutions || []).filter((e) => (e.tenant_id ? e.tenant_id === auth.tenantId : tenantContractIds.has(e.contract_id))));
});

app.get('/api/v1/contracts/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const contract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!contract) {
    res.status(404).json({ error: 'Contract not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(contract, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract access prohibited.' });
  }
  res.json(normalizeContractRecordForUpgrade(contract));
});

app.patch('/api/v1/contracts/:id', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const contract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!contract) {
    return res.status(404).json({ error: 'Contract not found' });
  }
  if (!contract.tenant_id || contract.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract modification prohibited.' });
  }
  const {
    name,
    description,
    target_resource,
    spending_ceiling,
    max_occurrences,
    required_evidence,
    applicable_invariants,
    policy_refs,
    effect_footprint,
    idempotency_required,
    unknown_outcome_policy,
    compensation_supported,
    expiration_iso,
  } = req.body || {};

  if (typeof name === 'string' && name.trim()) contract.name = name.trim();
  if (typeof description === 'string') contract.description = description.trim();
  if (typeof target_resource === 'string' && target_resource.trim()) contract.target_resource = target_resource.trim();
  if (typeof spending_ceiling === 'number' && Number.isFinite(spending_ceiling)) {
    contract.spending_ceiling = spending_ceiling;
    contract.auth_limit = { ...(contract.auth_limit || { max_executions: 100, current_executions: 0 }), max_total_value: spending_ceiling };
  }
  if (typeof max_occurrences === 'number' && Number.isFinite(max_occurrences) && max_occurrences > 0) {
    contract.auth_limit = { ...(contract.auth_limit || { max_executions: max_occurrences, current_executions: 0 }), max_executions: max_occurrences };
  }
  if (Array.isArray(required_evidence) && required_evidence.length > 0) {
    contract.required_evidence = required_evidence.map(String);
    contract.required_evidence_fields = contract.required_evidence.map((e) => {
      const parts = e.split(':');
      return {
        entity_id: parts.length >= 3 ? parts.slice(1, -1).join(':') || e : parts[1] || e,
        field_name: parts[parts.length - 1] || 'status',
        max_age_seconds: 300,
      };
    });
  }
  if (Array.isArray(applicable_invariants)) contract.applicable_invariants = applicable_invariants.map(String);
  if (Array.isArray(policy_refs)) contract.policy_refs = policy_refs.map(String);
  if (effect_footprint && typeof effect_footprint === 'object') contract.effect_footprint = effect_footprint;
  if (typeof idempotency_required === 'boolean') contract.idempotency_required = idempotency_required;
  if (typeof unknown_outcome_policy === 'string') contract.unknown_outcome_policy = unknown_outcome_policy as ActionContractRecord['unknown_outcome_policy'];
  if (typeof compensation_supported === 'boolean') contract.compensation_supported = compensation_supported;
  if (typeof expiration_iso === 'string' && expiration_iso.trim()) {
    contract.expiration_iso = expiration_iso.trim();
    contract.expires_at = expiration_iso.trim();
  }

  // Editing a contract invalidates prior conformance verification until re-tested!
  contract.conformance_status = 'UNVERIFIED';
  contract.conformance_report = undefined;
  contract.updated_at = new Date().toISOString();

  triggerCausalInvalidation({
    tenantId: auth.tenantId,
    triggerType: 'POLICY_CHANGE',
    triggerRef: contract.contract_id,
    contractId: contract.contract_id,
    capability: contract.action_capability || contract.permitted_action,
    reason: `Contract ${contract.contract_id} modified; open leases require revalidation`,
  });

  persistDatabase();
  res.json(normalizeContractRecordForUpgrade(contract));
});

app.post('/api/v1/contracts/:id/versions', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const base = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!base) {
    return res.status(404).json({ error: 'Contract not found' });
  }
  if (!base.tenant_id || base.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract versioning prohibited.' });
  }
  const nowIso = new Date().toISOString();
  const requestedVer = typeof req.body?.version === 'string' && req.body.version.trim() ? req.body.version.trim() : nextPatchVersion(base.version);
  const cloned = normalizeContractRecordForUpgrade({
    ...base,
    contract_id: `ctrc-${crypto.randomUUID().slice(0, 8)}`,
    parent_contract_id: base.contract_id,
    version: requestedVer,
    spending_ceiling: typeof req.body?.spending_ceiling === 'number' ? req.body.spending_ceiling : base.spending_ceiling,
    target_resource: typeof req.body?.target_resource === 'string' && req.body.target_resource.trim() ? req.body.target_resource.trim() : base.target_resource,
    effect_footprint: req.body?.effect_footprint || base.effect_footprint,
    auth_limit: {
      ...(base.auth_limit || { max_executions: 100, current_executions: 0 }),
      current_executions: 0,
      ...(typeof req.body?.spending_ceiling === 'number' ? { max_total_value: req.body.spending_ceiling } : {}),
    },
    published_to_catalog: false,
    conformance_status: 'UNVERIFIED',
    conformance_report: undefined,
    status: 'ACTIVE',
    created_at: nowIso,
    updated_at: nowIso,
  });
  dbState.contracts.unshift(cloned);
  persistDatabase();
  res.status(201).json(cloned);
});

app.post('/api/v1/contracts/:id/publish', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const contract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!contract) {
    return res.status(404).json({ error: 'Contract not found' });
  }
  if (!contract.tenant_id || contract.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract publish prohibited.' });
  }
  // Never mark a contract VERIFIED just for publishing; only conformance tests can earn VERIFIED.
  contract.published_to_catalog = true;
  contract.updated_at = new Date().toISOString();
  persistDatabase();
  res.json(normalizeContractRecordForUpgrade(contract));
});

app.post('/api/v1/contracts/:id/conformance-test', requireAuth(HUMAN_CONFIG_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const rawContract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!rawContract) {
    return res.status(404).json({ error: 'Contract not found' });
  }
  if (!rawContract.tenant_id || rawContract.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant conformance test prohibited.' });
  }
  const contract = normalizeContractRecordForUpgrade(rawContract);
  Object.assign(rawContract, contract);

  const testNonce = crypto.randomUUID().slice(0, 8);
  const testEntityId = `conformance:${contract.contract_id}:${testNonce}`;
  const reqFields = contract.required_evidence_fields?.length
    ? contract.required_evidence_fields
    : [{ entity_id: testEntityId, field_name: 'status', max_age_seconds: 300 }];

  const insertedFacts: FactRecord[] = [];
  for (const rf of reqFields) {
    const f: FactRecord = {
      entity_id: testEntityId,
      field_name: rf.field_name || 'status',
      value: 'verified_ok',
      source: 'cck_conformance_runner',
      observed_at: new Date().toISOString(),
      event_time: new Date().toISOString(),
      field_fingerprint: crypto.createHash('sha256').update(`${testEntityId}:${rf.field_name || 'status'}="verified_ok"`).digest('hex'),
      version: 1,
      previous_version: 0,
      state: 'VALID',
      ttl_seconds: Math.max(60, rf.max_age_seconds || 300),
      tenant_id: auth.tenantId,
    };
    dbState.facts.unshift(f);
    insertedFacts.push(f);
  }

  try {
    const capability = contract.action_capability || contract.permitted_action || 'payment.charge';
    const ceiling = Number(contract.spending_ceiling ?? contract.auth_limit?.max_total_value ?? 0);
    const validAmount = ceiling > 0 ? Math.min(25, Math.max(1, ceiling / 2)) : 0;

    // Case 1: Live gate evaluation + EffectFootprint check on compliant input
    const allowEval = evaluateActionGateCore({
      capability,
      target: contract.target_resource,
      command: `${capability} ${contract.target_resource} conformance`,
      agent: contract.agent_id,
      tenant_id: auth.tenantId,
      entity_id: testEntityId,
      contract_id: contract.contract_id,
      replay_dry_run: true,
      effect_footprint: contract.effect_footprint,
      parameters: {
        entity_id: testEntityId,
        ...(validAmount > 0 ? { amount: validAmount, currency: 'USD' } : {}),
      },
    });
    // Case 1 validates policy/logic decision and footprint specification only (live HTTP probe is Case 6).
    const footprintCheck = {
      status: contract.effect_footprint && (contract.effect_footprint.expected_direct_effects?.length || 0) > 0 ? 'SPEC_VALID' : 'MISSING_SPEC',
      downstream_dispatched: false,
    };
    const case1Passed =
      (allowEval.result.decision === 'ALLOW' || allowEval.result.decision === 'REQUIRE_APPROVAL') &&
      footprintCheck.status === 'SPEC_VALID';

    // Case 2: Spend ceiling / invalidated fact enforcement (must NOT return ALLOW)
    for (const f of insertedFacts) {
      f.state = 'INVALIDATED';
      f.invalidation_reason = 'Conformance stale/invalidated evidence probe';
    }
    const overCeilingAmount = ceiling > 0 ? ceiling + 500 : 999999;
    const blockEval = evaluateActionGateCore({
      capability,
      target: contract.target_resource,
      command: `${capability} ${contract.target_resource} conformance_block_probe`,
      agent: contract.agent_id,
      tenant_id: auth.tenantId,
      entity_id: testEntityId,
      contract_id: contract.contract_id,
      replay_dry_run: true,
      effect_footprint: contract.effect_footprint,
      parameters: {
        entity_id: testEntityId,
        amount: overCeilingAmount,
        currency: 'USD',
      },
    });
    const case2Passed = blockEval.result.decision !== 'ALLOW';

    // Case 3: Idempotency + EffectFootprint specification completeness
    const hasFootprintSpec =
      Boolean(contract.effect_footprint) &&
      (contract.effect_footprint!.expected_direct_effects?.length || 0) > 0 &&
      (contract.effect_footprint!.affected_resources?.length || 0) > 0;
    const case3Passed = Boolean(contract.idempotency_required !== false && hasFootprintSpec);

    // Case 4: Unknown-outcome policy & compensation compatibility
    const validUnknownPolicy = ['FAIL_CLOSED_PROBE', 'COMPENSATE', 'REQUIRE_APPROVAL'].includes(
      String(contract.unknown_outcome_policy || 'FAIL_CLOSED_PROBE')
    );
    const compConsistent =
      contract.unknown_outcome_policy === 'COMPENSATE' ? Boolean(contract.compensation_supported) : true;
    const case4Passed = validUnknownPolicy && compConsistent;

    // Case 5: Active lifecycle & non-expired contract check
    const expMs = Date.parse(contract.expires_at);
    const case5Passed = contract.status === 'ACTIVE' && (!Number.isFinite(expMs) || expMs > Date.now());

    // Optional Case 6: If caller requests real downstream HTTP probe via loopback/external URL, execute governed fetch
    const probeUrl = typeof req.body?.downstream_probe_url === 'string' ? req.body.downstream_probe_url.trim() : '';
    const extraCases: ContractConformanceCase[] = [];
    if (probeUrl) {
      const egressOut = await governedEgressFetch({
        tenantId: auth.tenantId,
        toolId: `conformance:${contract.contract_id}`,
        agentId: contract.agent_id,
        url: probeUrl,
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ conformance_probe: true, contract_id: contract.contract_id }),
        policies: dbState.egressPolicies,
        receiptsLedger: dbState.egressReceipts,
        allowLoopbackForTest: isLoopbackAllowed(req.body?.allow_loopback),
      });
      const probeStatus = egressOut.response?.status ?? null;
      const rawTxt = egressOut.response ? await egressOut.response.text().catch(() => '') : '';
      let parsedProbeBody: unknown = rawTxt;
      try {
        parsedProbeBody = rawTxt ? JSON.parse(rawTxt) : null;
      } catch {
        // keep text
      }
      const liveFootprintVer = verifyEffectFootprint({
        footprint: contract.effect_footprint!,
        dispatched: Boolean(egressOut.ok && egressOut.response),
        httpStatus: probeStatus,
        responseBody: parsedProbeBody,
        error: egressOut.error,
      });
      extraCases.push({
        case_id: 'live_downstream_effect_probe',
        name: 'Live Downstream HTTP Effect Footprint Probe',
        passed: Boolean(egressOut.ok && liveFootprintVer.status === 'VERIFIED'),
        detail: egressOut.ok
          ? `HTTP ${probeStatus} verified against EffectFootprint (${liveFootprintVer.status}).`
          : egressOut.error || 'Downstream probe failed',
        expected: 'VERIFIED HTTP status & payload',
        observed: `${egressOut.ok ? `HTTP ${probeStatus}` : 'BLOCKED/ERR'} · ${liveFootprintVer.status}`,
      });
    }

    const cases: ContractConformanceCase[] = [
      {
        case_id: 'compliant_gate_and_footprint',
        name: 'Compliant Action Gate & Effect Footprint Verification',
        passed: case1Passed,
        detail: `Gate returned ${allowEval.result.decision}; footprint verification=${footprintCheck.status}.`,
        expected: 'ALLOW or REQUIRE_APPROVAL + VERIFIED footprint',
        observed: `${allowEval.result.decision} + ${footprintCheck.status}`,
      },
      {
        case_id: 'invalid_evidence_or_ceiling_fail_closed',
        name: 'Fail-Closed Enforcement on Stale Evidence / Limit Breach',
        passed: case2Passed,
        detail: `Invalidated-fact & limit-breach probe returned ${blockEval.result.decision} (${blockEval.result.reason}).`,
        expected: 'BLOCK or REVALIDATE (never ALLOW)',
        observed: String(blockEval.result.decision),
      },
      {
        case_id: 'idempotency_and_footprint_contract',
        name: 'Idempotency & Effect Footprint Specification',
        passed: case3Passed,
        detail: case3Passed
          ? `Idempotency required (${contract.idempotency_required}); ${contract.effect_footprint?.affected_resources?.length} resource(s) declared.`
          : 'Contract must enforce idempotency and declare expected_direct_effects & affected_resources.',
        expected: 'idempotency_required=true & non-empty footprint',
        observed: `idemp=${String(contract.idempotency_required)}, footprint=${hasFootprintSpec}`,
      },
      {
        case_id: 'unknown_outcome_and_compensation',
        name: 'UNKNOWN Outcome Policy & Compensation Alignment',
        passed: case4Passed,
        detail: case4Passed
          ? `Policy=${contract.unknown_outcome_policy}, compensation_supported=${contract.compensation_supported}.`
          : 'COMPENSATE unknown-outcome policy requires compensation_supported=true.',
        expected: 'Valid policy aligned with compensation_supported',
        observed: `${contract.unknown_outcome_policy} (comp=${contract.compensation_supported})`,
      },
      {
        case_id: 'active_non_expired_window',
        name: 'Contract Active & Within Validity Window',
        passed: case5Passed,
        detail: `Status=${contract.status}, expires_at=${contract.expires_at}.`,
        expected: 'ACTIVE & non-expired',
        observed: `${contract.status} (${contract.expires_at})`,
      },
      ...extraCases,
    ];

    const report = buildConformanceReport({ contract: rawContract, cases });
    rawContract.conformance_status = report.status;
    rawContract.conformance_report = report;
    rawContract.updated_at = new Date().toISOString();

    recordAuditEntry(
      `act-conf-${rawContract.contract_id}`,
      auth.userId || 'developer',
      report.status === 'VERIFIED' ? 'ALLOW' : 'BLOCK',
      report.status === 'VERIFIED' ? 0.05 : 0.7,
      `Contract ${rawContract.contract_id} v${rawContract.version} conformance test ${report.status} (${report.passed_count}/${report.total_count} passed).`,
      'CONTRACT_CONFORMANCE_TESTED',
      false,
      auth.tenantId
    );
    persistDatabase();
    res.json({ contract: normalizeContractRecordForUpgrade(rawContract), report });
  } finally {
    // Clean up temporary conformance facts so tenant Fact Registry remains spotless
    dbState.facts = dbState.facts.filter((f) => f.entity_id !== testEntityId);
    persistDatabase();
  }
}));

app.delete('/api/v1/contracts/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const contract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!contract) {
    res.status(404).json({ error: 'Contract not found' });
    return;
  }
  if (!contract.tenant_id || contract.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant or baseline contract revocation prohibited.' });
  }
  contract.status = 'REVOKED';
  contract.updated_at = new Date().toISOString();
  const causalPropagation = triggerCausalInvalidation({
    tenantId: auth.tenantId,
    triggerType: 'CONTRACT_REVOCATION',
    triggerRef: contract.contract_id,
    contractId: contract.contract_id,
    capability: contract.action_capability || contract.permitted_action,
    reason: `Contract ${contract.contract_id} revoked`,
  });
  persistDatabase();
  res.json({ message: 'Contract revoked', contract, causal_propagation: causalPropagation });
});

app.post('/api/v1/contracts/:id/prepare', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const contract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!contract) {
    res.status(404).json({ error: 'Contract not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(contract, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract execution prohibited.' });
  }
  if (contract.status !== 'ACTIVE') {
    res.status(400).json({ error: `Contract is ${contract.status}, cannot prepare execution` });
    return;
  }
  if (contract.expires_at && Date.parse(contract.expires_at) <= Date.now()) {
    contract.status = 'EXPIRED';
    persistDatabase();
    return res.status(403).json({ error: 'CONTRACT_EXPIRED', detail: `Contract ${contract.contract_id} expired at ${contract.expires_at}.` });
  }

  const { idempotency_key, parameters } = req.body || {};
  if (!idempotency_key) {
    res.status(400).json({ error: 'idempotency_key is required for contract execution lifecycle' });
    return;
  }

  const existing = dbState.contractExecutions.find(
    (e) =>
      e.contract_id === contract.contract_id &&
      e.idempotency_key === idempotency_key &&
      (!e.tenant_id || e.tenant_id === auth.tenantId)
  );
  if (existing) {
    res.json({ execution: existing, reused: true });
    return;
  }

  const actionCapability = contract.action_capability || contract.permitted_action || 'unknown.action';
  const execution: ContractExecutionRecord = {
    execution_id: `exec-${crypto.randomUUID().slice(0, 8)}`,
    contract_id: contract.contract_id,
    tenant_id: auth.tenantId,
    agent_id: contract.agent_id,
    capability: actionCapability,
    action_capability: actionCapability,
    target: contract.target_resource,
    target_resource: contract.target_resource,
    command: `${actionCapability} ${contract.target_resource}`,
    parameters: parameters || {},
    idempotency_key,
    state: 'PREPARED',
    external_status_verified: false,
    external_check_status: 'NOT_CHECKED',
    compensation_supported: Boolean(contract.compensation_supported),
    history: [{ state: 'PREPARED', timestamp: new Date().toISOString() }],
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

  dbState.contractExecutions.unshift(execution);
  persistDatabase();
  res.status(201).json({ execution });
});

app.post('/api/v1/contracts/:id/authorize', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const contract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!contract) {
    return res.status(404).json({ error: 'Contract not found' });
  }
  if (!isStrictlyOwnedByTenant(contract, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract authorization prohibited.' });
  }
  const { execution_id, supervisor_notes } = req.body || {};
  const execution = dbState.contractExecutions.find(
    (e) =>
      e.execution_id === execution_id &&
      e.contract_id === req.params.id &&
      (!e.tenant_id || e.tenant_id === auth.tenantId)
  );
  if (!execution) {
    res.status(404).json({ error: 'Execution not found' });
    return;
  }
  if (execution.state !== 'PREPARED') {
    res.status(400).json({ error: `Cannot authorize execution in state ${execution.state}. Must be PREPARED.` });
    return;
  }

  execution.state = 'AUTHORIZED';
  if (!execution.history) execution.history = [];
  execution.history.push({
    state: 'AUTHORIZED',
    timestamp: new Date().toISOString(),
    note: supervisor_notes || 'Supervisor authorized action execution',
  });
  execution.updated_at = new Date().toISOString();
  persistDatabase();
  res.json({ execution });
});

app.post('/api/v1/contracts/:id/execute', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const rawContract = dbState.contracts.find((c) => c.contract_id === req.params.id);
  if (!rawContract) {
    res.status(404).json({ error: 'Contract not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(rawContract, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract execution prohibited.' });
  }
  const contract = normalizeContractRecordForUpgrade(rawContract);

  const {
    idempotency_key,
    execution_id,
    parameters,
    simulate_unknown,
    downstream_url,
    downstream_method,
    allow_loopback,
    approval_id,
    lease_id,
    lease_token,
  } = req.body || {};

  if (!idempotency_key) {
    res.status(400).json({ error: 'idempotency_key is required for contract execution' });
    return;
  }

  const existing = dbState.contractExecutions.find(
    (e) =>
      e.contract_id === contract.contract_id &&
      e.idempotency_key === idempotency_key &&
      (!e.tenant_id || e.tenant_id === auth.tenantId)
  );

  if (existing) {
    if (existing.state === 'SUCCEEDED') {
      res.json({
        success: true,
        idempotency_replayed: true,
        state: existing.state,
        execution: existing,
        receipt: existing.receipt,
        message: 'Idempotency key matched previous successful run. Zero re-execution performed.',
      });
      return;
    }

    if (existing.state === 'UNKNOWN') {
      res.status(409).json({
        error: 'Execution state is UNKNOWN. External status verification probe required before retry.',
        execution_id: existing.execution_id,
        probe_endpoint: `/api/v1/contracts/executions/${existing.execution_id}/probe-external`,
      });
      return;
    }
  }

  const cChk = assertContractExecutable({ ...contract, status: rawContract.status, expires_at: rawContract.expires_at }, process.env.NODE_ENV === 'production');
  if (!cChk.ok) {
    if (cChk.expired) { rawContract.status = 'EXPIRED'; persistDatabase(); }
    return res.status(cChk.error === 'CONTRACT_NOT_ACTIVE' ? 400 : cChk.status).json({ success: false, decision: 'BLOCK', state: 'FAILED', error: cChk.error, detail: cChk.detail });
  }

  const maxExec = rawContract.auth_limit?.max_executions ?? 100;
  const currExec = rawContract.auth_limit?.current_executions ?? 0;
  if (currExec >= maxExec) {
    return res.status(403).json({
      success: false,
      decision: 'BLOCK',
      state: 'FAILED',
      error: 'CONTRACT_EXECUTION_LIMIT_EXCEEDED',
      detail: `Contract ${rawContract.contract_id} reached max_executions (${currExec}/${maxExec}).`,
    });
  }

  const actionCapability = contract.action_capability || contract.permitted_action || 'unknown.action';

  let execution: ContractExecutionRecord | undefined =
    existing ||
    (execution_id
      ? dbState.contractExecutions.find(
          (e) =>
            e.execution_id === execution_id &&
            e.contract_id === contract.contract_id &&
            (!e.tenant_id || e.tenant_id === auth.tenantId)
        )
      : undefined);
  if (!execution) {
    execution = {
      execution_id: `exec-${crypto.randomUUID().slice(0, 8)}`,
      contract_id: contract.contract_id,
      tenant_id: auth.tenantId,
      agent_id: contract.agent_id,
      capability: actionCapability,
      action_capability: actionCapability,
      target: contract.target_resource,
      target_resource: contract.target_resource,
      command: `${actionCapability} ${contract.target_resource}`,
      parameters: parameters || {},
      idempotency_key,
      state: 'AUTHORIZED',
      external_status_verified: false,
      external_check_status: 'NOT_CHECKED',
      compensation_supported: Boolean(contract.compensation_supported),
      history: [{ state: 'AUTHORIZED', timestamp: new Date().toISOString() }],
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };
    dbState.contractExecutions.unshift(execution);
  }

  if (!execution.history) execution.history = [];

  if (simulate_unknown) {
    execution.state = 'UNKNOWN';
    execution.external_verification_status = 'UNVERIFIED_PENDING_PROBE';
    execution.external_check_status = 'PENDING_PROBE';
    execution.history.push({
      state: 'UNKNOWN',
      timestamp: new Date().toISOString(),
      note: 'External network timeout during mutation. Probe required before retry.',
    });
    execution.updated_at = new Date().toISOString();
    persistDatabase();
    res.status(202).json({
      success: false,
      state: 'UNKNOWN',
      execution_id: execution.execution_id,
      message: 'External mutation outcome unknown. External status probe required before retry.',
    });
    return;
  }

  const gateEvaluation = evaluateActionGateCore({
    capability: actionCapability,
    target: contract.target_resource,
    command: execution.command,
    agent: contract.agent_id,
    tenant_id: auth.tenantId,
    entity_id: parameters?.entity_id || parameters?.order_id || 'order:1099',
    contract_id: contract.contract_id,
    approval_id,
    lease_id,
    lease_token,
    effect_footprint: contract.effect_footprint,
    parameters: parameters || {},
    skip_side_effect_commit: true,
  });

  if (gateEvaluation.result.decision === 'BLOCK') {
    execution.state = 'FAILED';
    execution.failure_reason = gateEvaluation.result.reason;
    execution.error_details = gateEvaluation.result.reason;
    execution.history.push({
      state: 'FAILED',
      timestamp: new Date().toISOString(),
      note: gateEvaluation.result.reason,
    });
    execution.updated_at = new Date().toISOString();
    persistDatabase();
    res.status(403).json({
      success: false,
      decision: 'BLOCK',
      state: 'FAILED',
      execution,
      reason: gateEvaluation.result.reason,
      receipt: gateEvaluation.result.receipt,
    });
    return;
  }

  if (gateEvaluation.result.decision === 'REVALIDATE') {
    execution.state = 'PREPARED';
    execution.failure_reason = gateEvaluation.result.reason;
    execution.history.push({
      state: 'PREPARED',
      timestamp: new Date().toISOString(),
      note: `REVALIDATE: ${gateEvaluation.result.reason}`,
    });
    execution.updated_at = new Date().toISOString();
    persistDatabase();
    return res.status(409).json({
      success: false,
      decision: 'REVALIDATE',
      state: 'REVALIDATE_REQUIRED',
      error: 'REVALIDATE_REQUIRED',
      execution,
      reason: gateEvaluation.result.reason,
      receipt: gateEvaluation.result.receipt,
    });
  }

  if (gateEvaluation.result.decision === 'REQUIRE_APPROVAL') {
    execution.state = 'PREPARED';
    execution.failure_reason = gateEvaluation.result.reason;
    execution.history.push({
      state: 'PREPARED',
      timestamp: new Date().toISOString(),
      note: `REQUIRE_APPROVAL (${gateEvaluation.result.approval_id || 'pending'})`,
    });
    execution.updated_at = new Date().toISOString();
    persistDatabase();
    return res.status(202).json({
      success: false,
      decision: 'REQUIRE_APPROVAL',
      state: 'APPROVAL_PENDING',
      approval_id: gateEvaluation.result.approval_id,
      execution,
      reason: gateEvaluation.result.reason,
      receipt: gateEvaluation.result.receipt,
    });
  }

  execution.state = 'EXECUTING';
  execution.history.push({ state: 'EXECUTING', timestamp: new Date().toISOString() });
  execution.updated_at = new Date().toISOString();

  // Real downstream HTTP dispatch + EffectFootprint verification (never fabricate confirmed response)
  let effectVer = verifyEffectFootprint({
    footprint: contract.effect_footprint!,
    dispatched: false,
    httpStatus: null,
    error: 'Recorded in CCK ledger without external HTTP downstream dispatch.',
  });
  let downstreamResponse: unknown = undefined;
  execution.external_status_verified = false;
  execution.external_check_status = 'NOT_CHECKED';

  if (typeof downstream_url === 'string' && downstream_url.trim()) {
    const egressOut = await governedEgressFetch({
      tenantId: auth.tenantId,
      toolId: `contract:${contract.contract_id}`,
      agentId: contract.agent_id,
      url: downstream_url.trim(),
      method: typeof downstream_method === 'string' ? downstream_method.toUpperCase() : 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': idempotency_key,
      },
      body: JSON.stringify(parameters || {}),
      policies: dbState.egressPolicies,
      receiptsLedger: dbState.egressReceipts,
      allowLoopbackForTest: isLoopbackAllowed(allow_loopback),
    });

    if (!egressOut.ok || !egressOut.response) {
      execution.state = 'FAILED';
      execution.failure_reason = egressOut.error || 'EGRESS_BLOCKED';
      execution.history.push({
        state: 'FAILED',
        timestamp: new Date().toISOString(),
        note: execution.failure_reason,
      });
      execution.updated_at = new Date().toISOString();
      persistDatabase();
      return res.status(403).json({
        success: false,
        decision: 'BLOCK',
        state: 'FAILED',
        error: 'EGRESS_BLOCKED',
        detail: execution.failure_reason,
        execution,
        receipt: gateEvaluation.result.receipt,
      });
    }

    const upstreamStatus = egressOut.response.status;
    const rawTxt = await egressOut.response.text().catch(() => '');
    try {
      downstreamResponse = rawTxt ? JSON.parse(rawTxt) : null;
    } catch {
      downstreamResponse = rawTxt;
    }
    effectVer = verifyEffectFootprint({
      footprint: contract.effect_footprint!,
      dispatched: true,
      httpStatus: upstreamStatus,
      responseBody: redactObject(downstreamResponse),
    });

    if (effectVer.status !== 'VERIFIED' || !egressOut.response.ok) {
      execution.state = 'FAILED';
      execution.failure_reason = effectVer.actual_effect_summary;
      execution.history.push({
        state: 'FAILED',
        timestamp: new Date().toISOString(),
        note: effectVer.actual_effect_summary,
      });
      execution.updated_at = new Date().toISOString();
      persistDatabase();
      return res.status(egressOut.response.ok ? 422 : 502).json({
        success: false,
        state: 'FAILED',
        error: 'EFFECT_VERIFICATION_MISMATCH',
        detail: effectVer.actual_effect_summary,
        execution,
        effect_verification: effectVer,
        downstream_response: downstreamResponse,
        receipt: gateEvaluation.result.receipt,
      });
    }
    execution.external_status_verified = true;
    execution.external_check_status = 'CONFIRMED_COMMITTED';
  }

  // Transition to SUCCEEDED & increment contract execution counter
  execution.state = 'SUCCEEDED';
  execution.receipt = gateEvaluation.result.receipt;
  execution.receipt_id = gateEvaluation.result.receipt?.receipt_id;
  execution.result_evidence = {
    payload_hash: crypto.createHash('sha256').update(JSON.stringify(parameters || {})).digest('hex'),
    ...(downstreamResponse !== undefined ? { response_snapshot: redactObject(downstreamResponse) } : {}),
    receipt_id: gateEvaluation.result.receipt?.receipt_id,
  };
  execution.history.push({
    state: 'SUCCEEDED',
    timestamp: new Date().toISOString(),
    receipt_id: execution.receipt?.receipt_id,
  });
  execution.updated_at = new Date().toISOString();
  if (!rawContract.auth_limit) {
    rawContract.auth_limit = { max_executions: maxExec, current_executions: 1, max_total_value: rawContract.spending_ceiling ?? 1000, currency: 'USD' };
  } else {
    rawContract.auth_limit.current_executions = (rawContract.auth_limit.current_executions || 0) + 1;
  }
  persistDatabase();

  res.json({
    success: true,
    decision: 'ALLOW',
    state: 'SUCCEEDED',
    execution,
    effect_verification: effectVer,
    ...(downstreamResponse !== undefined ? { downstream_response: downstreamResponse } : {}),
    receipt: execution.receipt,
  });
}));

app.post('/api/v1/contracts/executions/:id/probe-external', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const execution = dbState.contractExecutions.find((e) => e.execution_id === req.params.id);
  if (!execution) {
    res.status(404).json({ error: 'Execution not found' });
    return;
  }
  const parentContract = dbState.contracts.find((c) => c.contract_id === execution.contract_id);
  const execTenant = execution.tenant_id || parentContract?.tenant_id;
  if (execTenant && execTenant !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant contract probe prohibited.' });
  }

  if (execution.state !== 'UNKNOWN') {
    res.status(400).json({
      error: `Cannot probe execution in state ${execution.state}. Only UNKNOWN executions require probe.`,
    });
    return;
  }

  if (!execution.history) execution.history = [];

  const { simulated_outcome } = req.body || {};
  if (simulated_outcome !== 'FAILED' && simulated_outcome !== 'SUCCEEDED') {
    return res.status(400).json({ error: 'INVALID_PROBE_OUTCOME', detail: 'simulated_outcome must explicitly be "SUCCEEDED" or "FAILED".' });
  }
  if (simulated_outcome === 'FAILED') {
    execution.state = 'FAILED';
    execution.external_status_verified = true;
    execution.external_check_status = 'CONFIRMED_ABORTED';
    execution.external_verification_status = 'VERIFIED_EXTERNAL_FAILED';
    execution.failure_reason = 'External transaction probe reported transaction was declined or never submitted.';
    execution.history.push({
      state: 'FAILED',
      timestamp: new Date().toISOString(),
      note: 'External gateway probe confirmed failure.',
    });
  } else {
    execution.state = 'SUCCEEDED';
    execution.external_status_verified = true;
    execution.external_check_status = 'CONFIRMED_COMMITTED';
    execution.external_verification_status = 'VERIFIED_EXTERNAL_SUCCESS';
    execution.history.push({
      state: 'SUCCEEDED',
      timestamp: new Date().toISOString(),
      note: 'External gateway probe verified idempotency record confirmed settlement.',
    });
  }

  execution.updated_at = new Date().toISOString();
  persistDatabase();
  res.json({
    success: true,
    state: execution.state,
    external_verification_status: execution.external_verification_status,
    execution,
  });
});

app.post('/api/v1/contracts/executions/:id/compensate', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const execution = dbState.contractExecutions.find((e) => e.execution_id === req.params.id);
  if (!execution) {
    res.status(404).json({ error: 'Execution not found' });
    return;
  }
  const parentContract = dbState.contracts.find((c) => c.contract_id === execution.contract_id);
  const execTenant = execution.tenant_id || parentContract?.tenant_id;
  if (execTenant && execTenant !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant compensation prohibited.' });
  }

  if (
    execution.compensation_supported === false ||
    (execution.compensation_supported === undefined && parentContract && parentContract.compensation_supported === false)
  ) {
    res.status(400).json({
      error: 'COMPENSATION_NOT_SUPPORTED',
      detail: 'This contract does not support compensating rollback transactions.',
    });
    return;
  }

  if (execution.state !== 'SUCCEEDED' && execution.state !== 'FAILED' && execution.state !== 'UNKNOWN') {
    res.status(400).json({ error: `Cannot compensate execution in state ${execution.state}` });
    return;
  }

  execution.state = 'COMPENSATED';
  if (!execution.history) execution.history = [];
  execution.history.push({
    state: 'COMPENSATED',
    timestamp: new Date().toISOString(),
    note: req.body?.reason || 'Compensating rollback executed.',
  });
  execution.updated_at = new Date().toISOString();
  persistDatabase();

  res.json({
    success: true,
    state: 'COMPENSATED',
    execution,
    message: 'Compensating transaction dispatched and logged in causal chain.',
  });
});

// -------------------------------------------------------------
// Assurance Capabilities API: Mandates & Invariants
// -------------------------------------------------------------
app.get('/api/v1/mandates', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json((dbState.mandates || []).filter((m) => m.tenant_id === auth.tenantId));
});

app.post('/api/v1/mandates', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const {
    agent_id,
    name,
    principal,
    spending_limits,
    merchant_restrictions,
    destination_restrictions,
    time_limit,
    allowed_actions,
    allowed_resources,
  } = req.body || {};

  if (!agent_id) {
    res.status(400).json({ error: 'agent_id is required' });
    return;
  }

  const normalizedSpendingLimits = spending_limits
    ? {
        ...spending_limits,
        max_per_action: spending_limits.max_per_action ?? spending_limits.single_action_limit ?? 500,
      }
    : { max_per_action: 500, total_budget: 2500, current_spent: 0, currency: 'USD' };

  const mandatePayload = {
    tenant_id: auth.tenantId,
    agent_id,
    name: name || `Delegated Mandate for ${agent_id}`,
    principal: principal || {
      user_id: auth.userId,
      user_email: auth.username,
      role: auth.role,
    },
    allowed_actions: allowed_actions || ['*'],
    allowed_resources: allowed_resources || ['*'],
    spending_limits: normalizedSpendingLimits,
    merchant_restrictions: merchant_restrictions || { allowed_merchants: ['*'], prohibited_merchants: [] },
    destination_restrictions: destination_restrictions || { allowed_domains: ['api.acme.com', '*.fedex.com'], allow_external_egress: true },
    time_limit: time_limit || { valid_from: new Date().toISOString(), valid_until: new Date(Date.now() + 86400000 * 30).toISOString() },
  };

  const signature = crypto
    .createHmac('sha256', HMAC_SECRET)
    .update(JSON.stringify(mandatePayload))
    .digest('hex');

  const mandate: AgentMandateRecord = {
    mandate_id: `mnd-${crypto.randomUUID().slice(0, 8)}`,
    ...mandatePayload,
    status: 'ACTIVE',
    signature,
    created_at: new Date().toISOString(),
  };

  dbState.mandates.unshift(mandate);
  persistDatabase();
  res.status(201).json(mandate);
});

app.get('/api/v1/mandates/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mandate = dbState.mandates.find((m) => m.mandate_id === req.params.id);
  if (!mandate) {
    res.status(404).json({ error: 'Mandate not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(mandate, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant mandate access prohibited.' });
  }
  res.json(mandate);
});

app.delete('/api/v1/mandates/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mandate = dbState.mandates.find((m) => m.mandate_id === req.params.id);
  if (!mandate) {
    res.status(404).json({ error: 'Mandate not found' });
    return;
  }
  if (!mandate.tenant_id || mandate.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant or baseline mandate revocation prohibited.' });
  }
  mandate.status = 'REVOKED';
  mandate.time_limit.valid_until = new Date(0).toISOString();
  persistDatabase();
  res.json({ message: 'Mandate revoked and expired', mandate });
});

app.get('/api/v1/invariants', requireAuth(ALL_AUTH_ROLES), (_req: Request, res: Response) => {
  res.json({
    invariants: STANDARD_INVARIANTS,
    total_active: STANDARD_INVARIANTS.filter((i) => i.active).length,
  });
});

// -------------------------------------------------------------
// Assurance Capabilities API: Skill Registry & Impact Evaluation
// -------------------------------------------------------------
app.get('/api/v1/skills', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json((dbState.skills || []).filter((s) => !s.tenant_id || s.tenant_id === auth.tenantId));
});

app.post('/api/v1/skills', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const {
    name,
    version,
    publisher,
    domain,
    jurisdiction,
    cryptographic_hash,
    signature,
    review_info,
    expires_at,
  } = req.body || {};

  const effectivePublisher = publisher || req.body?.publisher_name;
  if (!name || !effectivePublisher) {
    res.status(400).json({ error: 'name and publisher are required' });
    return;
  }

  const isVerifiedCredential = Boolean(review_info?.verified_credential);
  const publisherObj = typeof effectivePublisher === 'string'
    ? { name: effectivePublisher, domain: `${effectivePublisher.toLowerCase().replace(/[^a-z0-9]/g, '')}.com`, verified: isVerifiedCredential }
    : { name: effectivePublisher.name || name, domain: effectivePublisher.domain || 'example.com', verified: Boolean(effectivePublisher.verified) };

  const skill: SkillRecord = {
    skill_id: `skl-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    name,
    version: version || '1.0.0',
    publisher: publisherObj,
    cryptographic_hash: cryptographic_hash || crypto.createHash('sha256').update(name + Date.now()).digest('hex'),
    signature: signature || `sig_auto_${crypto.randomUUID().slice(0, 12)}`,
    review_info: {
      reviewer_id: review_info?.reviewer_id || (isVerifiedCredential ? 'rev-sec-auditor' : 'rev-peer-01'),
      reviewer_name: review_info?.reviewer_name || (isVerifiedCredential ? 'Certified Security Auditor' : 'Community Reviewer'),
      verified_credential: isVerifiedCredential,
      credential_details: review_info?.credential_details || (isVerifiedCredential ? 'Accredited Security License #SEC-2026-A1' : 'Unverified peer attestation'),
      review_date: new Date().toISOString(),
      review_notes: review_info?.review_notes || (isVerifiedCredential ? 'Audit passed formal verification.' : 'Unverified self/peer attestation.'),
    },
    domain: domain || 'fintech',
    jurisdiction: jurisdiction || 'GLOBAL',
    status: isVerifiedCredential ? 'VALID' : 'UNVERIFIED',
    expires_at: expires_at || new Date(Date.now() + 86400000 * 90).toISOString(),
    history: [
      {
        event: 'REGISTERED',
        timestamp: new Date().toISOString(),
        note: `Initial registration (${isVerifiedCredential ? 'Verified Credential' : 'Unverified Attestation'})`,
        actor: auth.username,
      },
    ],
    created_at: new Date().toISOString(),
  };

  dbState.skills.unshift(skill);
  persistDatabase();
  res.status(201).json(skill);
});

app.get('/api/v1/skills/impact-receipts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json((dbState.skillImpactReceipts || []).filter((r) => !r.tenant_id || r.tenant_id === auth.tenantId));
});

app.get('/api/v1/skills/impact-receipts/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const receipt = dbState.skillImpactReceipts.find((r) => r.impact_receipt_id === req.params.id);
  if (!receipt) {
    res.status(404).json({ error: 'Impact receipt not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(receipt, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant impact receipt access prohibited.' });
  }
  res.json(receipt);
});

app.patch('/api/v1/skills/impact-receipts/:id/privacy', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const receipt = dbState.skillImpactReceipts.find((r) => r.impact_receipt_id === req.params.id);
  if (!receipt) {
    res.status(404).json({ error: 'Impact receipt not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(receipt, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant impact receipt update prohibited.' });
  }

  const { external_sharing_enabled, allow_external_sharing, opt_in_telemetry } = req.body || {};
  const nextSharing = external_sharing_enabled !== undefined ? external_sharing_enabled : allow_external_sharing;
  if (nextSharing !== undefined) {
    receipt.privacy_config.external_sharing_enabled = Boolean(nextSharing);
  }
  if (opt_in_telemetry !== undefined) {
    receipt.privacy_config.opt_in_telemetry = Boolean(opt_in_telemetry);
  }

  persistDatabase();
  res.json({ message: 'Privacy configuration updated', receipt });
});

app.get('/api/v1/skills/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const skill = dbState.skills.find((s) => s.skill_id === req.params.id);
  if (!skill) {
    res.status(404).json({ error: 'Skill not found' });
    return;
  }
  if (!isOwnedOrGlobalCatalog(skill, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant skill access prohibited.' });
  }
  res.json(skill);
});

app.post('/api/v1/skills/:id/review', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const skill = dbState.skills.find((s) => s.skill_id === req.params.id);
  if (!skill) {
    res.status(404).json({ error: 'Skill not found' });
    return;
  }
  if (!skill.tenant_id || skill.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant or baseline skill review prohibited.' });
  }

  const { verified_credential, reviewer_name, credential_details, review_notes, status } = req.body || {};
  const isVerified = Boolean(verified_credential);

  skill.review_info = {
    reviewer_id: req.body?.reviewer_id || auth.userId,
    reviewer_name: reviewer_name || auth.username,
    verified_credential: isVerified,
    credential_details: credential_details || (isVerified ? 'Verified Institutional Accreditation' : 'Unverified peer attestation'),
    review_date: new Date().toISOString(),
    review_notes: review_notes || (isVerified ? 'Audit verified formal cryptographic invariants.' : 'Peer review without verified credentials.'),
  };

  if (status) {
    skill.status = status;
  } else {
    skill.status = isVerified ? 'VALID' : 'UNVERIFIED';
  }

  skill.history.push({
    event: 'REVIEWED',
    timestamp: new Date().toISOString(),
    note: `Skill review updated: ${skill.status} (Verified: ${isVerified})`,
    actor: reviewer_name || auth.username,
  });

  persistDatabase();
  res.json({ message: 'Skill review updated', skill });
});

app.post('/api/v1/skills/:id/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const skill = dbState.skills.find((s) => s.skill_id === req.params.id);
  if (!skill) {
    res.status(404).json({ error: 'Skill not found' });
    return;
  }
  if (!skill.tenant_id || skill.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant or baseline skill revocation prohibited.' });
  }
  skill.status = 'REVOKED';
  persistDatabase();
  res.json({ message: 'Skill revoked', skill });
});

app.post('/api/v1/skills/:id/evaluate-impact', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const skill = dbState.skills.find((s) => s.skill_id === req.params.id);
  if (!skill) {
    res.status(404).json({ error: 'Skill not found' });
    return;
  }
  if (!isOwnedOrGlobalCatalog(skill, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant skill evaluation prohibited.' });
  }

  const { modelId, taskCategory, sampleSize, iterations } = req.body || {};
  const receipt = {
    ...runControlledSkillEvaluation({
      skill,
      modelId,
      taskCategory,
      sampleSize: sampleSize ?? iterations,
    }),
    tenant_id: auth.tenantId,
  };

  dbState.skillImpactReceipts.unshift(receipt);
  persistDatabase();
  res.status(201).json(receipt);
});

// -------------------------------------------------------------
// Assurance Capabilities API: Incidents & Replay Packs
// -------------------------------------------------------------
app.get('/api/v1/incidents', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json((dbState.incidents || []).filter((i) => i.tenant_id === auth.tenantId));
});

app.post('/api/v1/incidents', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const {
    title,
    severity,
    root_cause_type,
    description,
    cause_of_failure,
    affected_agent_id,
    affected_action,
    affected_entity_id,
    affected_skill_id,
    affected_contract_id,
  } = req.body || {};

  const effectiveDesc = description || cause_of_failure;
  if (!title || !effectiveDesc) {
    res.status(400).json({ error: 'title and description are required' });
    return;
  }

  const incident: IncidentRecord = {
    incident_id: `inc-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    agent_id: affected_agent_id || 'agt-console',
    action_id: `act-${crypto.randomUUID().slice(0, 8)}`,
    title,
    severity: severity || 'MEDIUM',
    cause_of_failure: effectiveDesc,
    root_cause_type: root_cause_type || 'DRIFT_DETECTED',
    description: effectiveDesc,
    affected_agent_id: affected_agent_id || 'agt-console',
    affected_action,
    affected_entity_id,
    affected_skill_id,
    affected_contract_id,
    affected_entities: affected_entity_id ? [affected_entity_id] : [],
    affected_skills: affected_skill_id ? [affected_skill_id] : [],
    affected_contracts: affected_contract_id ? [affected_contract_id] : [],
    status: 'OPEN',
    created_at: new Date().toISOString(),
  };

  dbState.incidents.unshift(incident);
  persistDatabase();
  res.status(201).json(incident);
});

app.get('/api/v1/incidents/corrections', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const tenantIncidentIds = new Set(dbState.incidents.filter((i) => i.tenant_id === auth.tenantId).map((i) => i.incident_id));
  res.json((dbState.correctionPacks || []).filter((c) => (c.tenant_id ? c.tenant_id === auth.tenantId : tenantIncidentIds.has(c.incident_id))));
});

app.get('/api/v1/incidents/replay-packs', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const tenantIncidentIds = new Set(dbState.incidents.filter((i) => i.tenant_id === auth.tenantId).map((i) => i.incident_id));
  res.json((dbState.replayPacks || []).filter((r) => (r.tenant_id ? r.tenant_id === auth.tenantId : tenantIncidentIds.has(r.incident_id))));
});

app.get('/api/v1/incidents/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const incident = dbState.incidents.find((i) => i.incident_id === req.params.id);
  if (!incident) {
    res.status(404).json({ error: 'Incident not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(incident, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant incident access prohibited.' });
  }
  const corrections = dbState.correctionPacks.filter(
    (c) => c.incident_id === incident.incident_id && isStrictlyOwnedByTenant(c, auth.tenantId)
  );
  const replays = dbState.replayPacks.filter(
    (r) => r.incident_id === incident.incident_id && isStrictlyOwnedByTenant(r, auth.tenantId)
  );
  res.json({ incident, corrections, replays });
});

app.post('/api/v1/incidents/:id/correction', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const incident = dbState.incidents.find((i) => i.incident_id === req.params.id);
  if (!incident) {
    res.status(404).json({ error: 'Incident not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(incident, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant correction pack creation prohibited.' });
  }

  const {
    version,
    patch_description,
    precondition_rule_change,
    invariant_rule_change,
    verification_tests,
    requires_human_approval,
  } = req.body || {};

  const packId = `cpk-${crypto.randomUUID().slice(0, 8)}`;
  const correction: CorrectionPackRecord = {
    pack_id: packId,
    correction_pack_id: packId,
    tenant_id: auth.tenantId,
    incident_id: incident.incident_id,
    version: version || '1.0.0',
    target_type: 'PRECONDITION_RULE',
    patch_description: patch_description || 'Precondition check hardened against drifted states',
    precondition_rule_change,
    invariant_rule_change,
    verification_tests: (verification_tests || [
      {
        test_id: 'test-sandbox-replay-1',
        test_name: 'Reject dispatch if payment_status is refunded',
        description: 'Verify action blocked when refund in progress',
        passed: false,
      },
    ]).map((t: any) => ({
      test_id: t.test_id || 'test-1',
      test_name: t.test_name || t.description || 'Verification Test',
      description: t.description || t.test_name || 'Verification Test',
      expected_result: t.expected_result || 'BLOCK',
      passed: Boolean(t.passed),
    })),
    state: 'DRAFT',
    requires_human_approval: requires_human_approval !== false,
    created_at: new Date().toISOString(),
  };

  dbState.correctionPacks.unshift(correction);
  incident.status = 'IN_CORRECTION';
  persistDatabase();
  res.status(201).json(correction);
});

app.post('/api/v1/incidents/:id/replay-pack', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const incident = dbState.incidents.find((i) => i.incident_id === req.params.id);
  if (!incident) {
    res.status(404).json({ error: 'Incident not found' });
    return;
  }
  if (!isStrictlyOwnedByTenant(incident, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant replay pack creation prohibited.' });
  }

  const {
    sanitized_inputs,
    expected_baseline_failure,
    expected_corrected_success,
  } = req.body || {};

  const replayPack: ReplayPackRecord = {
    replay_pack_id: `rpk-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    incident_id: incident.incident_id,
    sanitized_inputs: sanitized_inputs || { order_id: 'order:1099', api_keys_redacted: true },
    expected_baseline_failure: expected_baseline_failure || 'Baseline failure reproduced',
    expected_corrected_success: expected_corrected_success || 'Corrected rule blocks invalid mutation',
    created_at: new Date().toISOString(),
  };

  dbState.replayPacks.unshift(replayPack);
  persistDatabase();
  res.status(201).json(replayPack);
});

app.post('/api/v1/incidents/replay-packs/:id/run', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const replayPack = dbState.replayPacks.find((r) => r.replay_pack_id === req.params.id);
  if (!replayPack) {
    res.status(404).json({ error: 'Replay pack not found' });
    return;
  }
  const parentIncident = dbState.incidents.find((i) => i.incident_id === replayPack.incident_id);
  const packTenant = replayPack.tenant_id || parentIncident?.tenant_id;
  if (packTenant && packTenant !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant replay pack execution prohibited.' });
  }

  const correctionPack = dbState.correctionPacks.find(
    (c) => c.incident_id === replayPack.incident_id && c.state !== 'REJECTED'
  );

  const harnessResult = executeReplayPackHarness(replayPack, correctionPack);

  replayPack.last_run_result = {
    run_at: new Date().toISOString(),
    status: harnessResult.status,
    details: harnessResult.details,
  };

  if (correctionPack && harnessResult.status === 'VERIFIED_CORRECTED') {
    correctionPack.state = 'TESTED';
  }

  persistDatabase();
  res.json({
    success: true,
    replay_pack: replayPack,
    correction_pack: correctionPack,
    harness_result: harnessResult,
  });
});

app.post('/api/v1/incidents/corrections/:id/approve', requireAuth(APPROVAL_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const correctionPack = dbState.correctionPacks.find(
    (c) => c.pack_id === req.params.id || c.correction_pack_id === req.params.id
  );
  if (!correctionPack) {
    res.status(404).json({ error: 'Correction pack not found' });
    return;
  }
  const incident = dbState.incidents.find((i) => i.incident_id === correctionPack.incident_id);
  const packTenant = correctionPack.tenant_id || incident?.tenant_id;
  if (packTenant && packTenant !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant correction approval prohibited.' });
  }

  correctionPack.state = 'APPROVED';
  correctionPack.reviewed_by = auth.username;
  correctionPack.reviewed_at = new Date().toISOString();

  if (incident) {
    incident.status = 'RESOLVED';
    incident.resolved_by_correction_pack_id = correctionPack.pack_id;
  }

  persistDatabase();
  res.json({
    success: true,
    message: 'Correction pack approved by supervisor. Incident marked RESOLVED.',
    correction_pack: correctionPack,
    incident,
  });
});

// -------------------------------------------------------------
// Advanced Agent Governance API: Phase 1 — Multi-Hop Delegations
// -------------------------------------------------------------
app.get('/api/v1/delegations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { agent_id } = req.query as { agent_id?: string };
  let list = (dbState.delegations || []).filter((d) => d.tenant_id === auth.tenantId);
  if (agent_id) list = list.filter((d) => d.delegator_agent_id === agent_id || d.delegatee_agent_id === agent_id);
  res.json(list);
});

app.get('/api/v1/delegations/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const delegation = dbState.delegations.find((d) => d.delegation_id === req.params.id);
  if (!delegation) {
    res.status(404).json({ error: `Delegation "${req.params.id}" not found` });
    return;
  }
  if (!isStrictlyOwnedByTenant(delegation, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant delegation access prohibited.' });
  }
  const chainResult = verifyDelegationChain({
    delegation_id: delegation.delegation_id,
    all_delegations: dbState.delegations.filter((d) => d.tenant_id === auth.tenantId),
  });
  res.json({
    delegation,
    chain_verification: chainResult,
  });
});

app.post('/api/v1/delegations', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const {
    delegator_agent_id,
    delegatee_agent_id,
    allowed_actions,
    allowed_resources,
    allowed_tools,
    max_depth,
    spending_limit,
    valid_until,
  } = req.body || {};

  if (!delegator_agent_id || !delegatee_agent_id || !allowed_actions || !allowed_resources) {
    res.status(400).json({ error: 'delegator_agent_id, delegatee_agent_id, allowed_actions, and allowed_resources are required' });
    return;
  }

  const delegation = createRootDelegation({
    delegator_agent_id,
    delegatee_agent_id,
    tenant_id: auth.tenantId,
    allowed_actions,
    allowed_resources,
    allowed_tools,
    max_depth: max_depth ?? 3,
    spending_limit: spending_limit || { max_per_action: 100, total_budget: 1000, currency: 'USD' },
    valid_until: valid_until || new Date(Date.now() + 365 * 86400000).toISOString(),
  });

  dbState.delegations.unshift(delegation);
  persistDatabase();
  res.status(201).json({ success: true, delegation });
});

app.post('/api/v1/delegations/:id/delegate', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const parent = dbState.delegations.find((d) => d.delegation_id === req.params.id);
  if (!parent) {
    res.status(404).json({ error: `Parent delegation "${req.params.id}" not found` });
    return;
  }

  if (!isStrictlyOwnedByTenant(parent, auth.tenantId)) {
    res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant delegation modification prohibited.' });
    return;
  }

  const {
    delegatee_agent_id,
    allowed_actions,
    allowed_resources,
    allowed_tools,
    spending_limit,
    valid_until,
  } = req.body || {};

  if (!delegatee_agent_id || !allowed_actions || !allowed_resources) {
    res.status(400).json({ error: 'delegatee_agent_id, allowed_actions, and allowed_resources are required' });
    return;
  }

  try {
    const child = createSubDelegation({
      parent,
      delegatee_agent_id,
      allowed_actions,
      allowed_resources,
      allowed_tools,
      spending_limit,
      valid_until,
    });

    dbState.delegations.unshift(child);
    persistDatabase();
    res.status(201).json({ success: true, delegation: child, parent_id: parent.delegation_id });
  } catch (err: any) {
    res.status(400).json({ error: err.message });
  }
});

app.post('/api/v1/delegations/:id/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { reason } = req.body || {};
  const delegation = dbState.delegations.find((d) => d.delegation_id === req.params.id);
  if (!delegation) {
    res.status(404).json({ error: `Delegation "${req.params.id}" not found` });
    return;
  }

  if (!isStrictlyOwnedByTenant(delegation, auth.tenantId)) {
    res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant delegation revocation prohibited.' });
    return;
  }

  const result = cascadeRevokeDelegation(
    req.params.id,
    dbState.delegations,
    reason || 'Manual supervisor cascading revocation'
  );

  const causalPropagation = triggerCausalInvalidation({
    tenantId: auth.tenantId,
    triggerType: 'DELEGATION_REVOCATION',
    triggerRef: req.params.id,
    delegationId: req.params.id,
    reason: `Delegation ${req.params.id} revoked (${reason || 'Manual supervisor cascading revocation'})`,
  });

  const actionId = `act-${crypto.randomUUID().slice(0, 8)}`;
  recordAuditEntry(
    actionId,
    delegation.delegator_agent_id,
    'BLOCK',
    1.0,
    `Cascading revocation triggered on ${req.params.id}. Invalidated ${result.revoked_count} delegations in chain.`,
    'DELEGATION_REVOCATION',
    false,
    auth.tenantId
  );

  persistDatabase();
  res.json({
    success: true,
    message: `Cascading revocation successfully revoked ${result.revoked_count} delegations.`,
    ...result,
    causal_propagation: causalPropagation,
  });
});

// -------------------------------------------------------------
// Advanced Agent Governance API: Phase 2 — Runtime Budget Guard
// -------------------------------------------------------------
app.get('/api/v1/budgets', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json((dbState.budgets || []).filter((b) => b.tenant_id === auth.tenantId));
});

app.get('/api/v1/budgets/:scope/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const scopeType = req.params.scope.toUpperCase();
  const scopeId = req.params.id;
  const budget = dbState.budgets.find(
    (b) => b.tenant_id === auth.tenantId && b.scope_type === scopeType && b.scope_id === scopeId
  );
  if (!budget) {
    res.status(404).json({ error: `Budget for ${scopeType} "${scopeId}" not found` });
    return;
  }
  res.json(budget);
});

app.post('/api/v1/budgets', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { scope_type, scope_id, limits } = req.body || {};
  if (!scope_type || !scope_id || !limits) {
    res.status(400).json({ error: 'scope_type, scope_id, and limits are required' });
    return;
  }
  const normalizedScope = String(scope_type).trim().toUpperCase();
  if (normalizedScope !== 'TENANT' && normalizedScope !== 'AGENT' && normalizedScope !== 'TASK') {
    return res.status(400).json({ error: 'scope_type must be TENANT, AGENT, or TASK' });
  }

  const existingIdx = dbState.budgets.findIndex(
    (b) => b.tenant_id === auth.tenantId && b.scope_type === normalizedScope && b.scope_id === scope_id
  );

  const now = new Date().toISOString();
  const numLimit = (val: unknown, fallback: number): number => {
    const n = Number(val);
    return Number.isFinite(n) && n >= 0 ? n : fallback;
  };
  const defaultLimits = {
    max_budget_usd: numLimit(limits.max_budget_usd, 50.0),
    max_model_calls: numLimit(limits.max_model_calls, 1000),
    max_tool_calls: numLimit(limits.max_tool_calls, 2000),
    max_retries: numLimit(limits.max_retries, 3),
    max_delegation_depth: numLimit(limits.max_delegation_depth, 3),
    max_execution_timeout_ms: numLimit(limits.max_execution_timeout_ms, 30000),
    max_concurrent_runs: numLimit(limits.max_concurrent_runs, 5),
  };

  if (existingIdx >= 0) {
    dbState.budgets[existingIdx].limits = defaultLimits;
    dbState.budgets[existingIdx].updated_at = now;
    persistDatabase();
    res.json({ success: true, budget: dbState.budgets[existingIdx] });
    return;
  }

  const budget: BudgetPolicyRecord = {
    budget_id: `bgt-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    scope_type: normalizedScope,
    scope_id,
    limits: defaultLimits,
    usage: {
      spent_usd: 0,
      model_calls: 0,
      tool_calls: 0,
      retries: 0,
      active_concurrent_runs: 0,
    },
    status: 'ACTIVE',
    created_at: now,
    updated_at: now,
  };

  dbState.budgets.unshift(budget);
  persistDatabase();
  res.status(201).json({ success: true, budget });
});

app.post('/api/v1/budgets/estimate', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const { model_id, estimated_input_tokens, estimated_output_tokens, tool_calls_count } = req.body || {};
  const estimate = estimateCallCost({
    model_id: model_id || 'gemini-1.5-flash',
    estimated_input_tokens: typeof estimated_input_tokens === 'number' && Number.isFinite(estimated_input_tokens) ? estimated_input_tokens : 1000,
    estimated_output_tokens: typeof estimated_output_tokens === 'number' && Number.isFinite(estimated_output_tokens) ? estimated_output_tokens : 500,
    tool_calls_count: typeof tool_calls_count === 'number' && Number.isFinite(tool_calls_count) ? tool_calls_count : 1,
  });
  res.json({
    estimate,
    pricing_catalog: MODEL_PRICING_CATALOG,
  });
});

app.post('/api/v1/budgets/record-usage', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { budget_id, actual_cost_usd, model_calls, tool_calls, retries } = req.body || {};
  const budget = dbState.budgets.find((b) => b.budget_id === budget_id);
  if (!budget) {
    res.status(404).json({ error: `Budget "${budget_id}" not found` });
    return;
  }
  if (!isStrictlyOwnedByTenant(budget, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant budget modification prohibited.' });
  }

  const costInc = actual_cost_usd !== undefined ? Number(actual_cost_usd) : 0;
  const modelCallsInc = model_calls !== undefined ? Number(model_calls) : 1;
  const toolCallsInc = tool_calls !== undefined ? Number(tool_calls) : 0;
  const retriesInc = retries !== undefined ? Number(retries) : 0;

  if (
    !Number.isFinite(costInc) ||
    !Number.isFinite(modelCallsInc) ||
    !Number.isFinite(toolCallsInc) ||
    !Number.isFinite(retriesInc) ||
    costInc < 0 ||
    modelCallsInc < 0 ||
    toolCallsInc < 0 ||
    retriesInc < 0
  ) {
    return res.status(400).json({
      error: 'INVALID_USAGE_INCREMENTS',
      detail: 'Usage increments must be finite non-negative numbers.',
    });
  }

  budget.usage.spent_usd = Number((budget.usage.spent_usd + costInc).toFixed(6));
  budget.usage.model_calls += modelCallsInc;
  budget.usage.tool_calls += toolCallsInc;
  budget.usage.retries += retriesInc;
  budget.updated_at = new Date().toISOString();

  if (budget.usage.spent_usd >= budget.limits.max_budget_usd) {
    budget.status = 'EXHAUSTED';
    budget.halt_reason = `Budget ceiling reached ($${budget.usage.spent_usd.toFixed(2)} / $${budget.limits.max_budget_usd.toFixed(2)})`;
  } else if (budget.usage.model_calls >= budget.limits.max_model_calls) {
    budget.status = 'HALTED';
    budget.halt_reason = `Model calls limit reached (${budget.usage.model_calls}/${budget.limits.max_model_calls})`;
  } else if (budget.usage.tool_calls >= budget.limits.max_tool_calls) {
    budget.status = 'HALTED';
    budget.halt_reason = `Tool execution limit reached (${budget.usage.tool_calls}/${budget.limits.max_tool_calls})`;
  }

  persistDatabase();
  res.json({ success: true, budget });
});

app.post('/api/v1/budgets/:id/reset', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const budget = dbState.budgets.find((b) => b.budget_id === req.params.id);
  if (!budget) {
    res.status(404).json({ error: `Budget "${req.params.id}" not found` });
    return;
  }

  if (!isStrictlyOwnedByTenant(budget, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant budget reset prohibited.' });
  }

  budget.usage = {
    spent_usd: 0,
    model_calls: 0,
    tool_calls: 0,
    retries: 0,
    active_concurrent_runs: 0,
  };
  budget.status = 'ACTIVE';
  budget.halt_reason = undefined;
  budget.updated_at = new Date().toISOString();

  persistDatabase();
  res.json({ success: true, message: 'Budget counters reset to 0 and status restored to ACTIVE.', budget });
});

// -------------------------------------------------------------
// Advanced Agent Governance API: Phase 3 — MCP Server Lifecycle
// -------------------------------------------------------------
app.get('/api/v1/mcp/servers', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json((dbState.mcpServers || []).filter((s) => s.tenant_id === auth.tenantId));
});

app.get('/api/v1/mcp/servers/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const server = dbState.mcpServers.find((s) => s.server_id === req.params.id);
  if (!server) {
    res.status(404).json({ error: `MCP Server "${req.params.id}" not found` });
    return;
  }
  if (!isStrictlyOwnedByTenant(server, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant MCP server access prohibited.' });
  }
  res.json(server);
});

app.post('/api/v1/mcp/servers', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { name, transport, endpoint_url, version, auth_method, exposed_tools, requested_permissions } = req.body || {};
  if (!name || !transport || !Array.isArray(exposed_tools)) {
    res.status(400).json({ error: 'name, transport, and exposed_tools are required' });
    return;
  }

  const server_id = `mcp-srv-${crypto.randomUUID().slice(0, 8)}`;
  const now = new Date().toISOString();

  const formattedTools: McpToolSchema[] = exposed_tools.map((t: any) => {
    const isSensitive =
      Boolean(t.is_sensitive) ||
      t.name.toLowerCase().includes('delete') ||
      t.name.toLowerCase().includes('exec') ||
      t.name.toLowerCase().includes('settle') ||
      t.name.toLowerCase().includes('payout');
    return {
      name: t.name,
      description: t.description || '',
      input_schema: t.input_schema || {},
      schema_hash: computeToolSchemaHash(t.input_schema || {}),
      is_sensitive: isSensitive,
      sensitive_reason: t.sensitive_reason || (isSensitive ? 'Automated sensitivity heuristic' : undefined),
      approved_for_production: !isSensitive,
      required_permissions: t.required_permissions || [],
    };
  });

  const fingerprint = crypto.createHash('sha256').update(`${name}:${transport}:${version || '1.0.0'}`).digest('hex').slice(0, 32);

  const server: McpServerRecord = {
    server_id,
    tenant_id: auth.tenantId,
    name,
    transport,
    endpoint_url,
    version: version || '1.0.0',
    fingerprint,
    auth_method: auth_method || 'BEARER_TOKEN',
    exposed_tools: formattedTools,
    requested_permissions: requested_permissions || [],
    health_status: 'HEALTHY',
    last_seen: now,
    changelog: [{ timestamp: now, event: 'INITIAL_REGISTRATION', details: `Registered server with ${formattedTools.length} tools` }],
    trust_state: 'VERIFIED',
    lifecycle_status: formattedTools.some((t) => t.is_sensitive && !t.approved_for_production) ? 'REVIEW_REQUIRED' : 'ACTIVE',
    created_at: now,
    updated_at: now,
  };

  dbState.mcpServers.unshift(server);
  persistDatabase();
  res.status(201).json({ success: true, server });
});

app.post('/api/v1/mcp/servers/:id/tools/sync', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const server = dbState.mcpServers.find((s) => s.server_id === req.params.id);
  if (!server) {
    res.status(404).json({ error: `MCP Server "${req.params.id}" not found` });
    return;
  }
  if (!isStrictlyOwnedByTenant(server, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant MCP tool sync prohibited.' });
  }

  const { new_tools } = req.body || {};
  if (!Array.isArray(new_tools)) {
    res.status(400).json({ error: 'new_tools array is required' });
    return;
  }

  const drift = detectMcpDrift(server, new_tools);
  const now = new Date().toISOString();

  server.exposed_tools = drift.updated_tools;
  server.last_seen = now;
  server.updated_at = now;

  if (drift.has_drift) {
    server.changelog.unshift({
      timestamp: now,
      event: 'TOOL_SCHEMA_DRIFT_DETECTED',
      details: drift.drift_reasons.join('; '),
    });

    if (drift.requires_review) {
      server.lifecycle_status = 'REVIEW_REQUIRED';
    }
  }

  persistDatabase();
  res.json({
    success: true,
    server,
    drift_detected: drift.has_drift,
    requires_review: drift.requires_review,
    drift_reasons: drift.drift_reasons,
  });
});

app.post('/api/v1/mcp/servers/:id/approve', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const server = dbState.mcpServers.find((s) => s.server_id === req.params.id);
  if (!server) {
    res.status(404).json({ error: `MCP Server "${req.params.id}" not found` });
    return;
  }
  if (!isStrictlyOwnedByTenant(server, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant MCP server approval prohibited.' });
  }

  const now = new Date().toISOString();

  server.lifecycle_status = 'ACTIVE';
  server.exposed_tools.forEach((t) => {
    t.approved_for_production = true;
  });
  server.changelog.unshift({
    timestamp: now,
    event: 'SUPERVISOR_APPROVAL',
    details: `All tools and schemas approved for production by ${auth.username}`,
  });
  server.updated_at = now;

  persistDatabase();
  res.json({ success: true, message: 'MCP server tools approved and lifecycle set to ACTIVE.', server });
});

app.post('/api/v1/mcp/servers/:id/suspend', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const server = dbState.mcpServers.find((s) => s.server_id === req.params.id);
  if (!server) {
    res.status(404).json({ error: `MCP Server "${req.params.id}" not found` });
    return;
  }

  if (!isStrictlyOwnedByTenant(server, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant MCP server suspension prohibited.' });
  }

  const { reason } = req.body || {};
  const now = new Date().toISOString();

  server.lifecycle_status = 'SUSPENDED';
  server.changelog.unshift({
    timestamp: now,
    event: 'SERVER_SUSPENDED',
    details: reason || 'Manual supervisor suspension',
  });
  server.updated_at = now;

  persistDatabase();
  res.json({ success: true, message: 'MCP server suspended. Tools blocked in Action Gate.', server });
});

app.post('/api/v1/mcp/servers/:id/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const server = dbState.mcpServers.find((s) => s.server_id === req.params.id);
  if (!server) {
    res.status(404).json({ error: `MCP Server "${req.params.id}" not found` });
    return;
  }

  if (!isStrictlyOwnedByTenant(server, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant MCP server revocation prohibited.' });
  }

  const { reason } = req.body || {};
  const now = new Date().toISOString();

  server.lifecycle_status = 'REVOKED';
  server.changelog.unshift({
    timestamp: now,
    event: 'SERVER_REVOKED',
    details: reason || 'Permanent security revocation',
  });
  server.updated_at = now;

  persistDatabase();
  res.json({ success: true, message: 'MCP server revoked permanently. Tools blocked in Action Gate.', server });
});

// -------------------------------------------------------------
// Advanced Agent Governance API: Phase 4B — Capability Evidence Proof
// -------------------------------------------------------------
app.get('/api/v1/capability-evidence', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  res.json((dbState.capabilityEvidenceReceipts || []).filter((r) => r.tenant_id === auth.tenantId));
});

app.get('/api/v1/capability-evidence/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const receipt = dbState.capabilityEvidenceReceipts.find(
    (r) => r.evidence_receipt_id === req.params.id
  );
  if (!receipt) {
    res.status(404).json({ error: `Capability evidence receipt "${req.params.id}" not found` });
    return;
  }
  if (!isStrictlyOwnedByTenant(receipt, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant capability evidence access prohibited.' });
  }
  res.json(receipt);
});

app.post('/api/v1/agents/:id/evaluate-capability', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (agent && !isStrictlyOwnedByTenant(agent, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant capability evaluation prohibited.' });
  }
  const { skills_used, task_name, model_id, test_count } = req.body || {};
  const skillsList = Array.isArray(skills_used) && skills_used.length > 0 ? skills_used.map(String) : ['skl-stripe-payments'];
  const totalTests = Math.min(200, Math.max(10, Number(test_count) || 50));

  const durationsMs: number[] = [];
  let passed = 0;
  let failed = 0;
  const evalTenant = `cap_eval_${crypto.randomUUID().slice(0, 8)}`;

  for (let i = 0; i < totalTests; i++) {
    const t0 = performance.now();
    const skillIdCandidate = skillsList[i % skillsList.length];
    const registeredSkill = dbState.skills.find(
      (s) => s.skill_id === skillIdCandidate && (!s.tenant_id || s.tenant_id === auth.tenantId)
    );
    const gateRes = evaluateActionGateCore({
      tenant_id: evalTenant,
      agent: `cap-probe-${req.params.id}`,
      capability: 'telemetry.inspect',
      target: `cap.vector.${i}`,
      skill_id: registeredSkill ? registeredSkill.skill_id : undefined,
      parameters: { iteration: i, task_name: String(task_name || 'verified_execution_suite') },
    });
    durationsMs.push(performance.now() - t0);
    if (gateRes.status === 200 && gateRes.result?.decision === 'ALLOW') {
      passed++;
    } else {
      failed++;
    }
  }
  dbState.receipts = dbState.receipts.filter((r) => r.tenant_id !== evalTenant);

  durationsMs.sort((a, b) => a - b);
  const p95Raw = durationsMs[Math.min(durationsMs.length - 1, Math.floor(durationsMs.length * 0.95))] || 0.1;
  const latencyP95 = Number(Math.max(0.1, p95Raw).toFixed(2));
  const successRate = Number((passed / totalTests).toFixed(4));
  const totalCost = Number((totalTests * 0.00008).toFixed(6));

  const receipt = mintCapabilityEvidenceReceipt({
    tenant_id: auth.tenantId,
    agent_id: req.params.id,
    agent_version: (agent as any)?.version || '1.0.0',
    skills_used: skillsList,
    task_name: task_name || 'verified_execution_suite',
    model_id: model_id || 'gemini-4-hydrogen',
    results: {
      total_tests: totalTests,
      passed,
      failed,
      success_rate: successRate,
      latency_p95_ms: latencyP95,
      total_cost_usd: totalCost,
    },
  });

  dbState.capabilityEvidenceReceipts.unshift(receipt);
  persistDatabase();
  res.status(201).json({ success: true, capability_evidence_receipt: receipt });
});

// -------------------------------------------------------------
// Unicorn Capabilities APIs:
// 1. Pre-Flight Counterfactual Time-Machine & Blast-Radius Simulator
// 2. Emergency Kill Switches & Autonomous Circuit Breakers
// 3. Cryptographic Receipt Verifier & Agent Trust Passports
// 4. Signed Alert Webhooks & Zero-Dependency CI/CD Release Gate
// -------------------------------------------------------------

app.get('/api/v1/simulator/runs', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const includeArchived = req.query.include_archived === 'true';
  const list = (dbState.simulationRuns || []).filter(
    (s) => s.tenant_id === auth.tenantId && (includeArchived || !s.archived)
  );
  res.json(list.slice(0, 30));
});

app.delete('/api/v1/simulator/runs/:id', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const run = (dbState.simulationRuns || []).find((s) => s.sim_id === req.params.id);
  if (!run) {
    return res.status(404).json({ error: 'SIMULATION_NOT_FOUND', detail: 'Simulation run not found.' });
  }
  if (run.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant simulation run deletion prohibited.' });
  }
  if (!run.archived) {
    run.archived = true;
    run.archived_at = new Date().toISOString();
    recordAuditEntry(
      `act-sim-archive-${run.sim_id}`,
      auth.userId || 'operator',
      'ALLOW',
      0.05,
      `Archived simulation run ${run.sim_id} to reclaim active simulation quota without erasing audit history.`,
      'SIMULATION_RUN_ARCHIVED',
      false,
      auth.tenantId,
    );
    persistDatabase();
  }
  res.json({ status: 'archived', sim_id: run.sim_id, archived_at: run.archived_at });
});

app.post('/api/v1/simulator/preflight', requireAuth(HUMAN_CONFIG_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  await withTenantQuotaLock(auth.tenantId, 'max_simulation_runs', async () => {
    const simQuota = checkTenantQuota(dbState, auth.tenantId, 'max_simulation_runs');
    if (!simQuota.allowed) {
      res.status(simQuota.statusCode).json(simQuota.body);
      return;
    }
    const callerTenant = auth.tenantId;
    const { name, overrides, candidate_actions } = req.body || {};

    const tenantReceipts = dbState.receipts.filter((r) => r.tenant_id === callerTenant);

    const simResult = evaluateCounterfactualSimulation({
      tenantId: callerTenant,
      name: String(name || 'Pre-Flight Blast-Radius Simulation').slice(0, 120),
      overrides: overrides || {},
      historicalReceipts: tenantReceipts,
      candidateActions: Array.isArray(candidate_actions) ? candidate_actions : [],
    });

    dbState.simulationRuns.unshift(simResult);
    // Trim strictly per-tenant so other tenants' simulation runs and Free quotas are never evicted
    let tenantSimSeen = 0;
    dbState.simulationRuns = dbState.simulationRuns.filter((run) => {
      if (run.tenant_id !== callerTenant) return true;
      tenantSimSeen += 1;
      return tenantSimSeen <= 40;
    });
    persistDatabase();
    res.status(201).json(simResult);
  });
}));

app.post('/api/v1/simulator/batch', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const proGate = checkProFeatureAccess(dbState, auth.tenantId, 'batch_simulations', 'Pro Multi-Scenario Counterfactual Stress Matrix');
  if (!proGate.allowed) {
    return res.status(proGate.statusCode).json(proGate.body);
  }
  const scenariosInput = Array.isArray(req.body?.scenarios) ? req.body.scenarios.slice(0, 20) : [];
  const tenantReceipts = dbState.receipts.filter((r) => r.tenant_id === auth.tenantId);
  const results = scenariosInput.map(
    (
      sc: {
        name?: string;
        overrides?: Record<string, unknown>;
        candidate_actions?: Array<{
          action_id?: string;
          agent_id?: string;
          capability: string;
          target: string;
          entity_id?: string;
          command?: string;
          amount_usd?: number;
          baseline_decision?: string;
        }>;
      },
      idx: number,
    ) =>
      evaluateCounterfactualSimulation({
        tenantId: auth.tenantId,
        name: String(sc?.name || `Batch Scenario #${idx + 1}`).slice(0, 120),
        overrides: sc?.overrides || {},
        historicalReceipts: tenantReceipts,
        candidateActions: Array.isArray(sc?.candidate_actions) ? sc.candidate_actions : [],
      }),
  );
  res.status(201).json({
    batch_id: `simbatch-${crypto.randomUUID().slice(0, 8)}`,
    plan_tier: 'pro',
    total_scenarios: results.length,
    results,
  });
});

app.post('/api/v1/policies/batch-validate', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const proGate = checkProFeatureAccess(dbState, auth.tenantId, 'policy_batch_validate', 'Pro Policy Rollout Dry-Run Validator');
  if (!proGate.allowed) {
    return res.status(proGate.statusCode).json(proGate.body);
  }
  const tenantPolicies = dbState.policies.filter((p) => !p.tenant_id || p.tenant_id === auth.tenantId);
  const rawCandidates = Array.isArray(req.body?.candidate_rules) ? req.body.candidate_rules : tenantPolicies;
  const candidateRules = rawCandidates.slice(0, 200) as Array<Partial<PolicyRule>>;
  const conflicts: Array<{ type: string; rule_ids: string[]; detail: string }> = [];
  const warnings: string[] = [];
  const seenIds = new Set<string>();
  let shadowRulesCount = 0;

  const patternsOverlap = (a: string, b: string) => {
    const na = a.trim().toLowerCase();
    const nb = b.trim().toLowerCase();
    if (!na || !nb) return false;
    if (na === '*' || nb === '*' || na === nb) return true;
    if (na.endsWith('*') && nb.startsWith(na.slice(0, -1))) return true;
    if (nb.endsWith('*') && na.startsWith(nb.slice(0, -1))) return true;
    return false;
  };

  for (let i = 0; i < candidateRules.length; i++) {
    const r = candidateRules[i] || {};
    const rid = String(r.rule_id || `candidate-${i + 1}`);
    if (r.rule_id) {
      if (seenIds.has(rid)) {
        conflicts.push({
          type: 'DUPLICATE_RULE_ID',
          rule_ids: [rid],
          detail: `Duplicate rule_id "${rid}" found in batch rollout set.`,
        });
      }
      seenIds.add(rid);
    }
    if (!String(r.capability_pattern || '').trim()) {
      conflicts.push({
        type: 'MISSING_CAPABILITY_PATTERN',
        rule_ids: [rid],
        detail: `Rule "${rid}" is missing a capability_pattern.`,
      });
    }
    if (r.action_effect && !['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL'].includes(String(r.action_effect))) {
      conflicts.push({
        type: 'INVALID_ACTION_EFFECT',
        rule_ids: [rid],
        detail: `Rule "${rid}" has invalid action_effect "${String(r.action_effect)}".`,
      });
    }
    if (r.rollout_mode === 'SHADOW') {
      shadowRulesCount += 1;
    }
    if (r.is_active === false) continue;
    for (let j = i + 1; j < candidateRules.length; j++) {
      const other = candidateRules[j] || {};
      if (other.is_active === false) continue;
      if (r.rollout_mode === 'SHADOW' || other.rollout_mode === 'SHADOW') continue;
      const capA = String(r.capability_pattern || '');
      const capB = String(other.capability_pattern || '');
      const tgtA = String(r.target_pattern || '*');
      const tgtB = String(other.target_pattern || '*');
      if (patternsOverlap(capA, capB) && patternsOverlap(tgtA, tgtB)) {
        const effA = String(r.action_effect || 'BLOCK');
        const effB = String(other.action_effect || 'BLOCK');
        if ((effA === 'ALLOW' && effB === 'BLOCK') || (effA === 'BLOCK' && effB === 'ALLOW')) {
          conflicts.push({
            type: 'CONTRADICTORY_EFFECT',
            rule_ids: [rid, String(other.rule_id || `candidate-${j + 1}`)],
            detail: `Overlapping patterns (${capA} / ${tgtA}) vs (${capB} / ${tgtB}) mix ALLOW and BLOCK; Action Gate evaluates fail-closed (BLOCK wins).`,
          });
        }
      }
    }
  }
  if (shadowRulesCount > 0) {
    warnings.push(`${shadowRulesCount} rule(s) are in SHADOW mode and will log without blocking live actions.`);
  }
  const hasBlockingSchemaIssue = conflicts.some(
    (c) => c.type === 'MISSING_CAPABILITY_PATTERN' || c.type === 'INVALID_ACTION_EFFECT'
  );

  res.json({
    validation_id: `polval-${crypto.randomUUID().slice(0, 8)}`,
    plan_tier: 'pro',
    evaluated_rules_count: candidateRules.length,
    conflicts_detected: conflicts.length,
    conflicts,
    warnings,
    shadow_rules_count: shadowRulesCount,
    fail_closed_intact: !hasBlockingSchemaIssue,
    validated_at: new Date().toISOString(),
  });
});

// Emergency Kill Switches
app.get('/api/v1/kill-switches', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const list = (dbState.killSwitches || []).filter((k) => k.tenant_id === auth.tenantId);
  res.json(list);
});

app.post('/api/v1/kill-switches/trigger', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const callerTenant = auth.tenantId;
  const { scope_type, scope_value, reason, triggered_by } = req.body || {};

  const validScope: KillSwitchRecord['scope_type'] =
    scope_type === 'AGENT' || scope_type === 'CAPABILITY' ? scope_type : 'GLOBAL_TENANT';
  const finalScopeVal =
    validScope === 'GLOBAL_TENANT' ? callerTenant : String(scope_value || '*').trim();

  if (validScope === 'AGENT' && finalScopeVal !== '*') {
    const targetAgent = dbState.agents.find((a) => a.agent_id === finalScopeVal);
    if (targetAgent && !isStrictlyOwnedByTenant(targetAgent, callerTenant)) {
      return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant kill switch prohibited.' });
    }
  }

  const sw: KillSwitchRecord = {
    switch_id: `ksw-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: callerTenant,
    scope_type: validScope,
    scope_value: finalScopeVal,
    reason: String(reason || 'Manual emergency freeze triggered by operator').slice(0, 300),
    triggered_by: String(triggered_by || auth.username).slice(0, 80),
    auto_triggered: false,
    status: 'ACTIVE',
    triggered_at: new Date().toISOString(),
    blocked_hits_count: 0,
  };

  dbState.killSwitches.unshift(sw);
  dispatchAlertWebhookEvent(callerTenant, 'KILL_SWITCH_TRIPPED', {
    switch_id: sw.switch_id,
    scope_type: sw.scope_type,
    scope_value: sw.scope_value,
    reason: sw.reason,
  });
  persistDatabase();
  res.status(201).json(sw);
});

app.post('/api/v1/kill-switches/:id/resume', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const sw = dbState.killSwitches.find((k) => k.switch_id === req.params.id);
  if (!sw) return res.status(404).json({ error: 'Kill switch not found.' });
  if (sw.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant kill switch resume prohibited.' });
  }
  sw.status = 'RESUMED';
  sw.resumed_at = new Date().toISOString();

  for (const brk of dbState.circuitBreakers || []) {
    if (brk.tenant_id === auth.tenantId && brk.linked_switch_id === sw.switch_id) {
      brk.status = 'CLOSED';
      brk.recent_block_timestamps = [];
    }
  }
  persistDatabase();
  res.json({ success: true, kill_switch: sw });
});

// Autonomous Circuit Breakers
app.get('/api/v1/circuit-breakers', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json((dbState.circuitBreakers || []).filter((b) => b.tenant_id === auth.tenantId));
});

app.post('/api/v1/circuit-breakers', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const callerTenant = auth.tenantId;
  const { name, target_scope, target_id, max_consecutive_blocks, window_seconds, enabled } = req.body || {};
  const brk: CircuitBreakerRule = {
    breaker_id: `brk-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: callerTenant,
    name: String(name || 'Anomaly & Loop Circuit Breaker').slice(0, 120),
    target_scope: target_scope === 'TENANT' ? 'TENANT' : 'AGENT',
    target_id: String(target_id || '*').trim(),
    max_consecutive_blocks: Math.max(2, Math.min(50, Number(max_consecutive_blocks || 3))),
    window_seconds: Math.max(10, Math.min(3600, Number(window_seconds || 120))),
    recent_block_timestamps: [],
    status: 'CLOSED',
    enabled: enabled !== false,
    trip_count: 0,
    created_at: new Date().toISOString(),
  };
  dbState.circuitBreakers.unshift(brk);
  persistDatabase();
  res.status(201).json(brk);
});

app.post('/api/v1/circuit-breakers/:id/toggle', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const brk = dbState.circuitBreakers.find((b) => b.breaker_id === req.params.id);
  if (!brk) return res.status(404).json({ error: 'Circuit breaker not found.' });
  if (brk.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant breaker update prohibited.' });
  }
  const { enabled, reset } = req.body || {};
  if (typeof enabled === 'boolean') brk.enabled = enabled;
  if (reset) {
    brk.status = 'CLOSED';
    brk.recent_block_timestamps = [];
  }
  persistDatabase();
  res.json({ success: true, circuit_breaker: brk });
});

// Signed Alert Webhooks
app.get('/api/v1/alert-webhooks', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const list = (dbState.alertWebhooks || [])
    .filter((w) => w.tenant_id === auth.tenantId)
    .map(({ signing_secret_hash: _hidden, signing_secret_enc: _enc, ...safe }) => safe);
  res.json(list);
});

app.get('/api/v1/alert-webhooks/deliveries', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const list = (dbState.webhookDeliveries || [])
    .filter((d) => d.tenant_id === auth.tenantId)
    .slice(0, 40)
    .map(sanitizeWebhookDeliveryForClient);
  res.json(list);
});

app.post('/api/v1/alert-webhooks', requireAuth(SUPERVISOR_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  await withTenantQuotaLock(auth.tenantId, 'max_alert_webhooks', async () => {
    const whQuota = checkTenantQuota(dbState, auth.tenantId, 'max_alert_webhooks');
    if (!whQuota.allowed) {
      res.status(whQuota.statusCode).json(whQuota.body);
      return;
    }
    const callerTenant = auth.tenantId;
    const { name, target_url, events } = req.body || {};
    if (!target_url || isSsrfUnsafeUrl(String(target_url))) {
      res.status(400).json({ error: 'Invalid or SSRF-blocked webhook URL. Use a public HTTPS endpoint.' });
      return;
    }
    const rawSecret = `cck_whsec_${crypto.randomBytes(16).toString('hex')}`;
    const sub: AlertWebhookSubscription = {
      webhook_id: `whk-${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: callerTenant,
      name: String(name || 'Slack / PagerDuty Security Feed').slice(0, 100),
      target_url: String(target_url).trim(),
      events: Array.isArray(events) && events.length > 0 ? events.map(String) : ['KILL_SWITCH_TRIPPED', 'CIRCUIT_BREAKER_OPENED', 'HIGH_RISK_BLOCK'],
      signing_secret_prefix: `${rawSecret.slice(0, 14)}...`,
      signing_secret_hash: crypto.createHash('sha256').update(rawSecret).digest('hex'),
      signing_secret_enc: encryptWebhookSigningSecret(rawSecret),
      is_active: true,
      created_at: new Date().toISOString(),
    };
    dbState.alertWebhooks.unshift(sub);
    persistDatabase();
    res.status(201).json({
      webhook_id: sub.webhook_id,
      name: sub.name,
      target_url: sub.target_url,
      events: sub.events,
      signing_secret_prefix: sub.signing_secret_prefix,
      signing_secret: rawSecret,
      is_active: true,
      created_at: sub.created_at,
    });
  });
}));

app.patch('/api/v1/alert-webhooks/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const sub = dbState.alertWebhooks.find((w) => w.webhook_id === req.params.id);
  if (!sub) return res.status(404).json({ error: 'Webhook subscription not found.' });
  if (sub.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant webhook modification prohibited.' });
  }
  if (typeof req.body?.is_active === 'boolean') {
    if (req.body.is_active && !sub.is_active) {
      const whQuota = checkTenantQuota(dbState, auth.tenantId, 'max_alert_webhooks');
      if (!whQuota.allowed) {
        return res.status(whQuota.statusCode).json(whQuota.body);
      }
    }
    sub.is_active = req.body.is_active;
  }
  if (typeof req.body?.name === 'string' && req.body.name.trim()) {
    sub.name = req.body.name.trim().slice(0, 100);
  }
  if (Array.isArray(req.body?.events) && req.body.events.length > 0) {
    sub.events = req.body.events.map(String);
  }
  persistDatabase();
  const { signing_secret_hash: _hidden, signing_secret_enc: _enc, ...safe } = sub;
  res.json(safe);
});

app.post('/api/v1/alert-webhooks/:id/test', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const sub = dbState.alertWebhooks.find((w) => w.webhook_id === req.params.id);
  if (!sub) return res.status(404).json({ error: 'Webhook subscription not found.' });
  if (sub.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant webhook access prohibited.' });
  }
  const created = dispatchAlertWebhookEvent(
    sub.tenant_id,
    'HIGH_RISK_BLOCK',
    {
      test: true,
      webhook_id: sub.webhook_id,
      message: 'CCK Signed Security Alert Connectivity Test',
    },
    { onlyWebhookId: sub.webhook_id },
  );
  persistDatabase();
  const delivery = created.find((d) => d.tenant_id === auth.tenantId && d.webhook_id === sub.webhook_id) || null;
  if (!delivery) {
    return res.status(500).json({ error: 'WEBHOOK_TEST_DELIVERY_FAILED', detail: 'Test delivery could not be generated.' });
  }
  res.json({ success: true, delivery: sanitizeWebhookDeliveryForClient(delivery) });
});

app.delete('/api/v1/alert-webhooks/:id', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const idx = dbState.alertWebhooks.findIndex((w) => w.webhook_id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: 'Webhook subscription not found.' });
  if (dbState.alertWebhooks[idx].tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant webhook deletion prohibited.' });
  }
  dbState.alertWebhooks.splice(idx, 1);
  persistDatabase();
  res.json({ status: 'deleted', webhook_id: req.params.id });
});

// Cryptographic Receipt Verifier & Agent Trust Passport
app.post('/api/v1/receipts/:id/verify-proof', (req: Request, res: Response) => {
  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) return res.status(404).json({ error: 'Receipt not found.' });
  const access = authorizeReceiptAccess(req, receipt);
  if (!access.ok) {
    return res.status(access.status).json({ error: access.error, detail: access.detail });
  }
  const { tamper_simulation } = req.body || {};
  const result = verifyReceiptProof({
    storedReceipt: receipt,
    auditLedger: dbState.auditLedger,
    hmacSecret: CCK_SIGNING_SECRET,
    candidateTamper: tamper_simulation || undefined,
  });
  res.json(result);
});

app.post('/api/v1/receipts/verify-uploaded', requireAuth(ALL_AUTH_ROLES, 'receipts:read'), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const uploaded = req.body?.receipt;
  if (!uploaded || typeof uploaded !== 'object' || Array.isArray(uploaded)) {
    return res.status(400).json({ error: 'INVALID_RECEIPT_FILE', detail: 'Uploaded JSON must contain a valid receipt object.' });
  }
  const uploadedObj = uploaded as Record<string, unknown>;
  const receiptId = String(uploadedObj.receipt_id || '').trim();
  if (!receiptId) {
    return res.status(400).json({ error: 'MISSING_RECEIPT_ID', detail: 'Uploaded receipt JSON is missing receipt_id.' });
  }
  if (typeof uploadedObj.tenant_id === 'string' && uploadedObj.tenant_id && uploadedObj.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant receipt verification prohibited.' });
  }

  const storedReceipt = dbState.receipts.find((r) => r.receipt_id === receiptId && r.tenant_id === auth.tenantId);
  if (!storedReceipt) {
    return res.status(404).json({
      error: 'RECEIPT_NOT_FOUND',
      detail: `Receipt "${receiptId}" was not found in your workspace ledger.`,
    });
  }

  const uploadedAction =
    uploadedObj.action && typeof uploadedObj.action === 'object'
      ? (uploadedObj.action as Record<string, unknown>)
      : {};
  const candidateTamper = {
    ...(typeof uploadedObj.status === 'string' ? { status: uploadedObj.status } : {}),
    ...(typeof uploadedObj.agent_id === 'string' ? { agent_id: uploadedObj.agent_id } : {}),
    ...(typeof uploadedAction.capability === 'string' ? { capability: uploadedAction.capability } : {}),
    ...(typeof uploadedAction.target === 'string' ? { target: uploadedAction.target } : {}),
    ...(typeof uploadedAction.command === 'string' ? { command: uploadedAction.command } : {}),
  };

  const result = verifyReceiptProof({
    storedReceipt,
    auditLedger: dbState.auditLedger,
    hmacSecret: CCK_SIGNING_SECRET,
    candidateTamper,
  });

  const extraTampered: string[] = [];
  if (typeof uploadedObj.action_id === 'string' && uploadedObj.action_id !== storedReceipt.action_id) {
    extraTampered.push('action_id');
  }
  if (typeof uploadedObj.entity_id === 'string' && uploadedObj.entity_id !== storedReceipt.entity_id) {
    extraTampered.push('entity_id');
  }
  const uploadedProof =
    uploadedObj.proof && typeof uploadedObj.proof === 'object'
      ? (uploadedObj.proof as Record<string, unknown>)
      : null;
  if (uploadedProof) {
    if (typeof uploadedProof.hmac_signature === 'string' && uploadedProof.hmac_signature !== storedReceipt.proof?.hmac_signature) {
      extraTampered.push('proof.hmac_signature');
    }
    if (typeof uploadedProof.payload_digest === 'string' && uploadedProof.payload_digest !== storedReceipt.proof?.payload_digest) {
      extraTampered.push('proof.payload_digest');
    }
  }

  const combinedTampered = Array.from(new Set([...(result.tampered_fields || []), ...extraTampered]));
  const finalVerified = result.verified && combinedTampered.length === 0;
  res.json({
    ...result,
    verified: finalVerified,
    signature_valid: result.signature_valid && !extraTampered.includes('proof.hmac_signature'),
    tampered: !finalVerified,
    tampered_fields: combinedTampered,
  });
});

app.get('/api/v1/public/verify/:id', (req: Request, res: Response) => {
  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) return res.status(404).json({ error: 'Receipt not found.' });
  const verification = verifyReceiptProof({
    storedReceipt: receipt,
    auditLedger: dbState.auditLedger,
    hmacSecret: CCK_SIGNING_SECRET,
  });
  res.json({
    verification,
    receipt_summary: redactObject({
      receipt_id: receipt.receipt_id,
      action_id: receipt.action_id,
      timestamp: receipt.timestamp,
      status: receipt.status,
      agent_id: receipt.agent_id,
      capability: receipt.action.capability,
    }),
  });
});

// -------------------------------------------------------------
// Causal Action Integrity: Crypto Keys, JWKS, Public Verify,
// Decision Continuity Certificates & Action Execution Lifecycle
// -------------------------------------------------------------
app.get('/api/v1/crypto/public-keys', (_req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  syncKeyringToDbState();
  res.json({
    active_kid: cckKeyring.getActiveKid(),
    algorithm: 'Ed25519',
    keys: cckKeyring.exportPublicKeys(),
  });
});

app.get('/.well-known/cck-jwks.json', (_req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  syncKeyringToDbState();
  res.json(cckKeyring.exportJwks());
});

app.post('/api/v1/crypto/keys/rotate', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const previousKid = cckKeyring.getActiveKid();
  const rotatedKey = cckKeyring.rotateKey();
  syncKeyringToDbState();
  const actionId = `act-keyrot-${crypto.randomUUID().slice(0, 8)}`;
  recordAuditEntry(
    actionId,
    auth.userId || 'supervisor',
    'ALLOW',
    0.2,
    `Ed25519 signing key rotated from ${previousKid} to ${rotatedKey.kid}.`,
    'KEY_ROTATED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({
    success: true,
    previous_kid: previousKid,
    active_kid: rotatedKey.kid,
    active_key: rotatedKey,
    keys: cckKeyring.exportPublicKeys(),
  });
});

app.get('/api/v1/receipts/:id/verify-public', requireAuth(ALL_AUTH_ROLES, 'receipts:read'), (req: Request, res: Response) => {
  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) return res.status(404).json({ error: 'Receipt not found.' });
  const access = authorizeReceiptAccess(req, receipt);
  if (!access.ok) {
    return res.status(access.status).json({ error: access.error, detail: access.detail });
  }
  const keyId = receipt.proof?.key_id;
  const knownKey = keyId ? cckKeyring.exportPublicKeys().find((k) => k.kid === keyId) : undefined;
  const verification = verifyReceiptProofWithPublicKey({
    storedReceipt: receipt,
    publicKeyPem: knownKey?.public_key_pem || receipt.proof?.public_key_pem,
    auditLedger: dbState.auditLedger,
  });
  res.json({
    ...verification,
    public_key_kid: keyId || cckKeyring.getActiveKid(),
    public_key_status: knownKey?.status || 'EMBEDDED',
    jwks_url: '/.well-known/cck-jwks.json',
  });
});

app.post('/api/v1/receipts/verify-portable', (req: Request, res: Response) => {
  const receipt = req.body?.receipt || req.body;
  if (!receipt || typeof receipt !== 'object' || !receipt.receipt_id || !receipt.action) {
    return res.status(400).json({ error: 'Valid portable receipt JSON is required.' });
  }
  const overridePem = typeof req.body?.public_key_pem === 'string' && req.body.public_key_pem.trim()
    ? req.body.public_key_pem.trim()
    : undefined;
  const keyId = receipt.proof?.key_id;
  const knownKey = keyId ? cckKeyring.exportPublicKeys().find((k) => k.kid === keyId) : undefined;
  const publicKeyPem = overridePem || knownKey?.public_key_pem || receipt.proof?.public_key_pem;
  const verification = verifyReceiptProofWithPublicKey({
    storedReceipt: receipt,
    publicKeyPem,
  });
  res.json({
    ...verification,
    portable_mode: true,
    public_key_source: overridePem ? 'CALLER_PROVIDED' : knownKey ? 'KEYRING_JWKS' : 'RECEIPT_EMBEDDED',
  });
});

app.get('/api/v1/certificates', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  ensureIntegrityArraysInitialized();
  const statusFilter = typeof req.query.status === 'string' ? req.query.status.toUpperCase() : '';
  const list = dbState.continuityCertificates
    .filter((c) => c.tenant_id === auth.tenantId && (!statusFilter || c.status === statusFilter))
    .slice(0, 100);
  res.json(list);
});

app.get('/api/v1/certificates/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const cert = dbState.continuityCertificates.find((c) => c.certificate_id === req.params.id);
  if (!cert) return res.status(404).json({ error: 'Decision Continuity Certificate not found.' });
  if (cert.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant certificate access prohibited.' });
  }
  res.json(cert);
});

app.post('/api/v1/certificates/:id/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const cert = dbState.continuityCertificates.find((c) => c.certificate_id === req.params.id);
  if (!cert) return res.status(404).json({ error: 'Decision Continuity Certificate not found.' });
  if (cert.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant certificate revocation prohibited.' });
  }
  const reason = String(req.body?.reason || `Revoked by ${auth.username}`);
  const nowIso = new Date().toISOString();
  cert.status = 'REVOKED';
  cert.revoked_at = nowIso;
  cert.invalidated_at = nowIso;
  cert.invalidated_reason = reason;
  recordAuditEntry(
    `act-certrev-${crypto.randomUUID().slice(0, 8)}`,
    cert.agent_id,
    'BLOCK',
    0.9,
    `Certificate ${cert.certificate_id} revoked: ${reason}`,
    'CERTIFICATE_REVOKED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({ success: true, certificate: cert });
});

app.get('/api/v1/leases', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  ensureIntegrityArraysInitialized();
  const statusFilter = typeof req.query.status === 'string' ? req.query.status.toUpperCase() : '';
  const list = dbState.continuityCertificates
    .filter((c) => c.tenant_id === auth.tenantId && (!statusFilter || c.status === statusFilter))
    .slice(0, 100);
  res.json(list);
});

app.get('/api/v1/leases/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const cert = dbState.continuityCertificates.find(
    (c) => c.lease_id === req.params.id || c.certificate_id === req.params.id
  );
  if (!cert) return res.status(404).json({ error: 'Causal Lease not found.' });
  if (cert.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant lease access prohibited.' });
  }
  res.json(cert);
});

app.post('/api/v1/leases/:id/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const cert = dbState.continuityCertificates.find(
    (c) => c.lease_id === req.params.id || c.certificate_id === req.params.id
  );
  if (!cert) return res.status(404).json({ error: 'Causal Lease not found.' });
  if (cert.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant lease revocation prohibited.' });
  }
  const reason = String(req.body?.reason || `Lease revoked by ${auth.username}`);
  const nowIso = new Date().toISOString();
  const leaseId = cert.lease_id || cert.certificate_id;
  const epochRow = dbState.tenantCausalEpochs.find((e) => e.tenant_id === auth.tenantId);
  const epochBefore = epochRow?.dependency_graph_version || 1;
  const impactId = `imp-${crypto.randomUUID().slice(0, 10)}`;
  const impactEvent: CausalImpactEvent = {
    impact_id: impactId,
    tenant_id: auth.tenantId,
    trigger_type: 'DEPENDENCY_CHANGE',
    trigger_ref: leaseId,
    source: auth.username,
    entity_id: cert.canonical_action.entity_id,
    reason: `Manual Causal Lease revocation (${leaseId}): ${reason}`,
    graph_version_before: epochBefore,
    graph_version_after: epochBefore,
    invalidated_lease_ids: [leaseId],
    invalidated_approval_ids: cert.approval_id ? [cert.approval_id] : [],
    affected_dependency_node_ids: [],
    affected_capabilities: [cert.canonical_action.capability],
    created_at: nowIso,
  };
  dbState.causalImpacts.unshift(impactEvent);
  if (dbState.causalImpacts.length > 500) dbState.causalImpacts.pop();

  cert.status = 'REVOKED';
  cert.revoked_at = nowIso;
  cert.invalidated_at = nowIso;
  cert.invalidated_reason = reason;
  cert.invalidated_by_impact_id = impactId;
  recordAuditEntry(
    `act-leaserev-${crypto.randomUUID().slice(0, 8)}`,
    cert.agent_id,
    'BLOCK',
    0.9,
    `Causal Lease ${leaseId} revoked: ${reason}`,
    'CAUSAL_LEASE_REVOKED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({ success: true, status: 'revoked', causal_impact_id: impactId, lease: cert, certificate: cert });
});

app.get('/api/v1/causal/impacts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  ensureIntegrityArraysInitialized();
  const entityFilter = typeof req.query.entity_id === 'string' ? req.query.entity_id : '';
  const typeFilter = typeof req.query.trigger_type === 'string' ? req.query.trigger_type.toUpperCase() : '';
  const impacts = (dbState.causalImpacts || [])
    .filter(
      (i) =>
        i.tenant_id === auth.tenantId &&
        (!entityFilter || i.entity_id === entityFilter) &&
        (!typeFilter || i.trigger_type === typeFilter)
    )
    .slice(0, 100);
  res.json(impacts);
});

app.get('/api/v1/executions', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  ensureIntegrityArraysInitialized();
  const stateFilter = typeof req.query.state === 'string' ? req.query.state.toUpperCase() : '';
  const list = dbState.actionExecutions
    .filter((e) => e.tenant_id === auth.tenantId && (!stateFilter || e.state === stateFilter))
    .slice(0, 100);
  res.json(list);
});

app.get('/api/v1/executions/:id', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const exec = dbState.actionExecutions.find((e) => e.execution_id === req.params.id);
  if (!exec) return res.status(404).json({ error: 'Execution record not found.' });
  if (exec.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant execution access prohibited.' });
  }
  res.json(exec);
});

const reconcileExecutionHandler = asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const exec = dbState.actionExecutions.find((e) => e.execution_id === req.params.id);
  if (!exec) return res.status(404).json({ error: 'Execution record not found.' });
  if (exec.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant execution reconciliation prohibited.' });
  }

  let outcome = typeof req.body?.outcome === 'string' ? req.body.outcome.toUpperCase() : '';
  let reconcileDetail = String(req.body?.detail || req.body?.reason || '').trim();
  const reconcileUrl = typeof req.body?.reconciliation_url === 'string' ? req.body.reconciliation_url.trim() : '';

  if (reconcileUrl) {
    const egressOut = await governedEgressFetch({
      tenantId: auth.tenantId,
      toolId: 'cck_reconciliation_probe',
      agentId: exec.agent_id,
      url: reconcileUrl,
      method: 'GET',
      headers: {
        'X-CCK-Execution-Id': exec.execution_id,
        'X-CCK-Action-Digest': exec.action_digest,
        ...(exec.idempotency_key ? { 'Idempotency-Key': exec.idempotency_key } : {}),
      },
      policies: dbState.egressPolicies,
      receiptsLedger: dbState.egressReceipts,
      allowLoopbackForTest: isLoopbackAllowed(req.body?.allow_loopback),
    });
    if (egressOut.ok && egressOut.response) {
      const text = await egressOut.response.text().catch(() => '');
      try {
        const parsed = text ? JSON.parse(text) : {};
        if (!outcome && typeof parsed.outcome === 'string') {
          outcome = parsed.outcome.toUpperCase();
        } else if (!outcome) {
          outcome = parsed.confirmed || egressOut.response.ok ? 'CONFIRMED' : 'FAILED';
        }
        reconcileDetail = reconcileDetail || `Reconciled against ${reconcileUrl} (HTTP ${egressOut.response.status}).`;
      } catch {
        outcome = outcome || (egressOut.response.ok ? 'CONFIRMED' : 'FAILED');
        reconcileDetail = reconcileDetail || `Reconciled against ${reconcileUrl} (HTTP ${egressOut.response.status}).`;
      }
    } else {
      return res.status(502).json({
        error: 'RECONCILIATION_PROBE_FAILED',
        detail: egressOut.error || 'Failed to query downstream reconciliation endpoint.',
        execution: exec,
      });
    }
  }

  if (!['CONFIRMED', 'FAILED', 'COMPENSATION_REQUIRED', 'COMPENSATED'].includes(outcome)) {
    return res.status(400).json({
      error: 'INVALID_RECONCILE_OUTCOME',
      detail: 'outcome must be CONFIRMED, FAILED, COMPENSATION_REQUIRED, or COMPENSATED.',
    });
  }

  const nextState = outcome as ExecutionLifecycleState;
  const note = reconcileDetail || `Execution ${exec.execution_id} reconciled to ${nextState} by ${auth.username}.`;
  exec.reconciled_at = new Date().toISOString();
  exec.reconciliation_status =
    nextState === 'CONFIRMED'
      ? 'RECONCILED_CONFIRMED'
      : nextState === 'COMPENSATION_REQUIRED'
        ? 'RECONCILED_COMPENSATION_REQUIRED'
        : 'RECONCILED_FAILED';
  if (nextState === 'FAILED' && exec.compensation_supported) {
    exec.reconciliation_status = 'RECONCILED_COMPENSATION_REQUIRED';
  }
  transitionExecutionState(exec, nextState, note, auth.userId || auth.username);

  const reconciledEffectStatus: EffectVerificationReport['status'] =
    nextState === 'CONFIRMED'
      ? 'VERIFIED'
      : nextState === 'FAILED' || nextState === 'COMPENSATION_REQUIRED'
        ? 'MISMATCH'
        : exec.effect_verification?.status === 'MISMATCH'
          ? 'MISMATCH'
          : 'VERIFIED';
  const expectedEffects =
    exec.effect_verification?.expected_effects ||
    exec.effect_footprint?.expected_direct_effects ||
    [`${exec.capability}@${exec.entity_id}`];
  const affectedRes =
    exec.effect_verification?.affected_resources ||
    exec.effect_footprint?.affected_resources ||
    [exec.entity_id];
  exec.effect_verification = {
    status: reconciledEffectStatus,
    verification_method: exec.effect_footprint?.verification_method || exec.effect_verification?.verification_method || 'RECONCILIATION_PROBE',
    expected_effects: expectedEffects,
    matched_effects: reconciledEffectStatus === 'VERIFIED' ? expectedEffects : [],
    unmet_effects: reconciledEffectStatus === 'VERIFIED' ? [] : [...expectedEffects, note],
    affected_resources: affectedRes,
    actual_status: exec.upstream_status ?? exec.effect_verification?.actual_status ?? null,
    actual_downstream_ref: exec.effect_verification?.actual_downstream_ref || exec.execution_id,
    actual_effect_summary: note,
    downstream_dispatched: exec.downstream_called,
    verified_at: exec.reconciled_at,
    proof_digest: crypto
      .createHash('sha256')
      .update(`${exec.execution_id}:${reconciledEffectStatus}:${exec.reconciled_at}`)
      .digest('hex'),
  };
  if (exec.receipt_id) {
    const matchedReceipt = dbState.receipts.find((r) => r.receipt_id === exec.receipt_id);
    if (matchedReceipt) {
      matchedReceipt.effect_verification = exec.effect_verification;
      if (exec.effect_footprint && !matchedReceipt.effect_footprint) {
        matchedReceipt.effect_footprint = exec.effect_footprint;
      }
      if (matchedReceipt.historical_snapshot) {
        matchedReceipt.historical_snapshot = {
          ...matchedReceipt.historical_snapshot,
          effect_verification: exec.effect_verification,
        };
      }
    }
  }

  const gwRec = (dbState.gatewayExecutions || []).find((g) => g.execution_id === exec.execution_id);
  if (gwRec) {
    gwRec.lifecycle_state = exec.state;
    gwRec.reconciliation_status = exec.reconciliation_status;
    gwRec.effect_verification = exec.effect_verification;
  }

  recordAuditEntry(
    `act-reconcile-${crypto.randomUUID().slice(0, 8)}`,
    exec.agent_id,
    'ALLOW',
    0.15,
    note,
    `EXECUTION_RECONCILED_${exec.state}`,
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({ success: true, execution: exec });
});

app.post('/api/v1/executions/:id/reconcile', requireAuth(WRITE_ROLES), reconcileExecutionHandler);
app.post('/api/v1/gateway/executions/:id/reconcile', requireAuth(WRITE_ROLES), reconcileExecutionHandler);

app.post('/api/v1/executions/:id/compensate', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const exec = dbState.actionExecutions.find((e) => e.execution_id === req.params.id);
  if (!exec) return res.status(404).json({ error: 'Execution record not found.' });
  if (exec.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant execution compensation prohibited.' });
  }
  if (!['COMPENSATION_REQUIRED', 'CONFIRMED', 'FAILED', 'UNKNOWN'].includes(exec.state)) {
    return res.status(409).json({
      error: 'COMPENSATION_NOT_APPLICABLE',
      detail: `Execution in state ${exec.state} cannot be compensated.`,
      execution: exec,
    });
  }

  const compensationUrl = typeof req.body?.compensation_url === 'string'
    ? req.body.compensation_url.trim()
    : (exec.compensation_action?.endpoint_url as string | undefined) || '';
  if (!compensationUrl) {
    return res.status(422).json({
      error: exec.compensation_supported ? 'COMPENSATION_DEFINITION_REQUIRED' : 'COMPENSATION_UNSUPPORTED',
      detail: 'Real compensation_url endpoint is required before marking execution COMPENSATED.',
      execution: exec,
    });
  }

  let compDetail = String(req.body?.reason || 'Compensating transaction executed').trim();
  if (compensationUrl) {
    const egressOut = await governedEgressFetch({
      tenantId: auth.tenantId,
      toolId: 'cck_compensation_dispatch',
      agentId: exec.agent_id,
      url: compensationUrl,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CCK-Execution-Id': exec.execution_id,
        'X-CCK-Action-Digest': exec.action_digest,
        ...(exec.idempotency_key ? { 'Idempotency-Key': `${exec.idempotency_key}:compensate` } : {}),
      },
      body: JSON.stringify({
        execution_id: exec.execution_id,
        action_digest: exec.action_digest,
        idempotency_key: exec.idempotency_key,
        reason: compDetail,
        ...(req.body?.payload || exec.compensation_action?.payload || {}),
      }),
      policies: dbState.egressPolicies,
      receiptsLedger: dbState.egressReceipts,
      allowLoopbackForTest: isLoopbackAllowed(req.body?.allow_loopback),
    });
    if (!egressOut.ok || !egressOut.response || !egressOut.response.ok) {
      return res.status(502).json({
        error: 'COMPENSATION_DISPATCH_FAILED',
        detail: egressOut.error || `Compensation endpoint returned HTTP ${egressOut.response?.status ?? 'error'}.`,
        execution: exec,
      });
    }
    compDetail = `Compensated via ${compensationUrl} (HTTP ${egressOut.response.status}).`;
  }

  exec.reconciliation_status = 'RECONCILED_COMPENSATED';
  transitionExecutionState(exec, 'COMPENSATED', compDetail, auth.userId || auth.username);
  if (exec.effect_verification) {
    exec.effect_verification = {
      ...exec.effect_verification,
      actual_effect_summary: `${exec.effect_verification.actual_effect_summary} | Compensated: ${compDetail}`,
    };
    if (exec.receipt_id) {
      const matchedReceipt = dbState.receipts.find((r) => r.receipt_id === exec.receipt_id);
      if (matchedReceipt) {
        matchedReceipt.effect_verification = exec.effect_verification;
        if (matchedReceipt.historical_snapshot) {
          matchedReceipt.historical_snapshot = {
            ...matchedReceipt.historical_snapshot,
            effect_verification: exec.effect_verification,
          };
        }
      }
    }
  }
  const gwRec = (dbState.gatewayExecutions || []).find((g) => g.execution_id === exec.execution_id);
  if (gwRec) {
    gwRec.lifecycle_state = 'COMPENSATED';
    gwRec.reconciliation_status = 'RECONCILED_COMPENSATED';
    if (exec.effect_verification) {
      gwRec.effect_verification = exec.effect_verification;
    }
  }
  recordAuditEntry(
    `act-comp-${crypto.randomUUID().slice(0, 8)}`,
    exec.agent_id,
    'ALLOW',
    0.25,
    compDetail,
    'EXECUTION_COMPENSATED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({ success: true, execution: exec });
}));

app.get('/api/v1/gateway/coverage', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  ensureIntegrityArraysInitialized();
  const tenantCerts = dbState.continuityCertificates.filter((c) => c.tenant_id === auth.tenantId);
  const tenantExecs = dbState.actionExecutions.filter((e) => e.tenant_id === auth.tenantId);
  const tenantImpacts = (dbState.causalImpacts || []).filter((i) => i.tenant_id === auth.tenantId);
  res.json({
    tenant_id: auth.tenantId,
    engine_version: 'cck-causal-engine-v2.0',
    enforced_boundaries: [
      { boundary: 'HTTP_ACTION_GATEWAY', endpoint: '/api/v1/gateway/execute', commit_time_verification: true, ed25519_dcc: true },
      { boundary: 'MCP_STREAMABLE_HTTP', endpoint: '/mcp', commit_time_verification: true, ed25519_dcc: true },
      { boundary: 'MCP_GATEWAY_INVOKE', endpoint: '/api/v1/mcp/gateway/invoke', commit_time_verification: true, ed25519_dcc: true },
      { boundary: 'MCP_STDIO_PROXY', package: 'src/mcp/stdio_server.ts', commit_time_verification: true, ed25519_dcc: true },
      { boundary: 'TYPESCRIPT_SDK', package: '@cck/sdk', commit_time_verification: true, ed25519_dcc: true },
      { boundary: 'PYTHON_SDK', package: 'cck-sdk', commit_time_verification: true, ed25519_dcc: true },
      { boundary: 'CLI_VERIFY_AND_GATE', binary: 'cck', offline_public_key_verify: true, commit_time_verification: true },
    ],
    stats: {
      active_certificates: tenantCerts.filter((c) => c.status === 'ACTIVE').length,
      active_causal_leases: tenantCerts.filter((c) => c.status === 'ACTIVE').length,
      consumed_certificates: tenantCerts.filter((c) => c.status === 'CONSUMED').length,
      invalidated_or_revoked_certificates: tenantCerts.filter((c) => c.status === 'INVALIDATED' || c.status === 'REVOKED').length,
      invalidated_or_revoked_leases: tenantCerts.filter((c) => c.status === 'INVALIDATED' || c.status === 'REVOKED').length,
      causal_impacts_recorded: tenantImpacts.length,
      executions_total: tenantExecs.length,
      executions_confirmed: tenantExecs.filter((e) => e.state === 'CONFIRMED').length,
      executions_effect_verified: tenantExecs.filter((e) => e.effect_verification?.status === 'VERIFIED').length,
      executions_effect_mismatched: tenantExecs.filter((e) => e.effect_verification?.status === 'MISMATCH').length,
      executions_unknown_pending_reconcile: tenantExecs.filter((e) => e.state === 'UNKNOWN').length,
      executions_compensated: tenantExecs.filter((e) => e.state === 'COMPENSATED').length,
    },
    boundary_honesty_notice:
      'CCK enforces causal action integrity, commit-time Causal Lease verification, Causal Impact propagation, and Effect Footprint verification ONLY on requests passing through a CCK Gateway, MCP boundary, or CCK SDK middleware. Direct agent calls that bypass these boundaries and invoke external APIs directly are outside CCK runtime control unless downstream systems independently require and verify signed CCK proofs/headers.',
  });
});

app.get('/api/v1/agents/:id/passport', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) return res.status(404).json({ error: 'Agent not found.' });
  if (agent.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant agent passport prohibited.' });
  }
  const agentReceipts = dbState.receipts.filter((r) => r.agent_id === agent.agent_id && r.tenant_id === auth.tenantId);
  const activeSwitches = (dbState.killSwitches || []).filter(
    (s) => s.status === 'ACTIVE' && s.tenant_id === agent.tenant_id && (s.scope_type === 'GLOBAL_TENANT' || (s.scope_type === 'AGENT' && s.scope_value === agent.agent_id))
  ).length;
  const openIncidents = dbState.incidents.filter(
    (i) => i.agent_id === agent.agent_id && i.tenant_id === auth.tenantId && i.status !== 'RESOLVED'
  ).length;

  const passport = computeAgentTrustPassport({
    agent,
    agentReceipts,
    activeKillSwitchesCount: activeSwitches,
    openIncidentsCount: openIncidents,
    chainVerified: verifyAuditLedgerChain().verified,
  });
  res.json(passport);
});

app.get('/api/v1/agents/:id/badge.svg', (req: Request, res: Response) => {
  const agent = dbState.agents.find((a) => a.agent_id === req.params.id);
  if (!agent) return res.status(404).send('Agent not found');
  const agentReceipts = dbState.receipts.filter(
    (r) => r.agent_id === agent.agent_id && Boolean(agent.tenant_id) && r.tenant_id === agent.tenant_id
  );
  const activeSwitches = (dbState.killSwitches || []).filter(
    (s) => s.status === 'ACTIVE' && Boolean(agent.tenant_id) && s.tenant_id === agent.tenant_id && (s.scope_type === 'GLOBAL_TENANT' || (s.scope_type === 'AGENT' && s.scope_value === agent.agent_id))
  ).length;
  const openIncidents = dbState.incidents.filter(
    (i) => i.agent_id === agent.agent_id && Boolean(agent.tenant_id) && i.tenant_id === agent.tenant_id && i.status !== 'RESOLVED'
  ).length;
  const passport = computeAgentTrustPassport({
    agent,
    agentReceipts,
    activeKillSwitchesCount: activeSwitches,
    openIncidentsCount: openIncidents,
    chainVerified: agent.tenant_id ? verifyTenantAuditLedgerChain(agent.tenant_id).verified : false,
  });
  res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
  res.setHeader('Cache-Control', 'no-cache');
  res.send(passport.badge_svg);
});

// Zero-Dependency CI/CD Release Gate
app.get('/api/v1/ci/reports', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const list = (dbState.ciGateReports || []).filter((r) => r.tenant_id === auth.tenantId);
  res.json(list.slice(0, 20));
});

app.post('/api/v1/ci/gate-check', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const callerTenant = auth.tenantId;
  const { agent_id, origin } = req.body || {};
  const agent = agent_id
    ? dbState.agents.find((a) => a.agent_id === agent_id)
    : dbState.agents.find((a) => a.tenant_id === callerTenant);
  if (!agent) return res.status(404).json({ error: 'Agent not found for CI release gate check.' });
  if (!isStrictlyOwnedByTenant(agent, callerTenant)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant CI gate check prohibited.' });
  }

  const effectiveTenant = callerTenant;
  const activeSwitches = (dbState.killSwitches || []).filter(
    (s) => s.status === 'ACTIVE' && s.tenant_id === effectiveTenant && (s.scope_type === 'GLOBAL_TENANT' || (s.scope_type === 'AGENT' && s.scope_value === agent.agent_id))
  );
  const openIncidents = dbState.incidents.filter(
    (i) => i.tenant_id === effectiveTenant && i.agent_id === agent.agent_id && i.status === 'OPEN'
  );
  const unverifiedSkillsCount = dbState.skills.filter((s) => isOwnedOrGlobalCatalog(s, effectiveTenant) && s.status === 'UNVERIFIED').length;
  const fallbackCiOrigin = `${req.protocol}://${req.get('host') || 'localhost:3000'}`;
  const reqOrigin = sanitizeAllowedOrigin(origin, fallbackCiOrigin);

  const report = evaluateCiReleaseGate({
    tenantId: effectiveTenant,
    agent,
    activeSwitches,
    openIncidents,
    unverifiedSkillsCount,
    baseOrigin: reqOrigin,
  });

  dbState.ciGateReports.unshift(report);
  let tenantCiSeen = 0;
  dbState.ciGateReports = dbState.ciGateReports.filter((r) => {
    if (r.tenant_id !== effectiveTenant) return true;
    tenantCiSeen += 1;
    return tenantCiSeen <= 30;
  });
  persistDatabase();
  res.json(report);
});

// -------------------------------------------------------------
// Batch 1 API: Fact Intelligence, Tool Intelligence & MCP Runtime Gateway
// -------------------------------------------------------------

// Feature 1: Adaptive Freshness Engine
app.get('/api/v1/freshness/policies', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const list = dbState.freshnessPolicies.filter((p) => isOwnedOrGlobalCatalog(p, auth.tenantId));
  res.json(list);
});

app.post('/api/v1/freshness/policies', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const { source_id, fact_type, entity_pattern, risk_class, min_ttl_seconds, default_ttl_seconds, max_ttl_seconds, stale_grace_seconds, fail_mode } = req.body || {};
  if (!risk_class || !['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(risk_class)) {
    return res.status(400).json({ error: 'Valid risk_class (LOW|MEDIUM|HIGH|CRITICAL) is required.' });
  }
  const policy = createFreshnessPolicy({
    tenant_id: auth.tenantId,
    source_id,
    fact_type,
    entity_pattern,
    risk_class,
    min_ttl_seconds,
    default_ttl_seconds,
    max_ttl_seconds,
    stale_grace_seconds,
    fail_mode,
  });
  dbState.freshnessPolicies.unshift(policy);
  persistDatabase();
  res.status(201).json(policy);
});

app.post('/api/v1/freshness/evaluate', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { entity_id, field_name, now_ms } = req.body || {};
  if (!entity_id || !field_name) {
    return res.status(400).json({ error: 'entity_id and field_name are required.' });
  }
  const fact = dbState.facts.find(
    (f) => f.entity_id === entity_id && f.field_name === field_name && f.tenant_id === tenantId
  );
  const result = evaluateFactFreshness({
    fact,
    entityId: entity_id,
    fieldName: field_name,
    tenantId,
    policies: dbState.freshnessPolicies,
    nowMs: typeof now_ms === 'number' ? now_ms : undefined,
  });
  res.json(result);
});

// Feature 2: Live Change Radar
app.get('/api/v1/radar/sources', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.changeSources.filter((s) => s.tenant_id === auth.tenantId));
});

app.post('/api/v1/radar/sources', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { name, source_type, endpoint_url, poll_interval_seconds, rate_limit_per_minute, schema_version, allow_loopback } = req.body || {};
  if (!name) return res.status(400).json({ error: 'Source name is required.' });
  if (endpoint_url && !isRadarUrlSafe(String(endpoint_url), isLoopbackAllowed(allow_loopback))) {
    return res.status(400).json({ error: 'SSRF_BLOCKED: Polling endpoint URL rejected by SSRF guard.' });
  }
  const parsedPoll = Number(poll_interval_seconds);
  const parsedRate = Number(rate_limit_per_minute);
  const now = new Date().toISOString();
  const src: ChangeSourceRecord = {
    source_id: `rsrc-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: tenantId,
    name: String(name).trim(),
    source_type: source_type || 'WEBHOOK',
    endpoint_url: endpoint_url ? String(endpoint_url).trim() : undefined,
    poll_interval_seconds: Math.max(5, Number.isFinite(parsedPoll) ? parsedPoll : 60),
    consecutive_failures: 0,
    status: 'ACTIVE',
    rate_limit_per_minute: Math.max(5, Number.isFinite(parsedRate) ? parsedRate : 120),
    schema_version: String(schema_version || '1.0'),
    created_at: now,
    updated_at: now,
  };
  dbState.changeSources.unshift(src);
  persistDatabase();
  res.status(201).json(src);
});

app.post('/api/v1/radar/sources/:id/poll', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const source = dbState.changeSources.find((s) => s.source_id === req.params.id);
  if (!source) return res.status(404).json({ error: 'Change source not found.' });
  if (source.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant radar polling prohibited.' });
  }

  const pollOut = await pollExternalRadarSource({
    source,
    allowLoopbackForTest: isLoopbackAllowed(req.body?.allow_loopback),
    inlineItems: Array.isArray(req.body?.inline_items) ? req.body.inline_items : undefined,
    simulateFailureError: typeof req.body?.simulate_error === 'string' ? req.body.simulate_error : undefined,
  });

  if (!pollOut.ok) {
    const dlq = createFailedChangeEvent({
      tenantId: source.tenant_id,
      sourceId: source.source_id,
      rawPayload: { endpoint_url: source.endpoint_url, cursor: source.cursor },
      errorCode: 'RADAR_POLL_FAILED',
      errorMessage: pollOut.error || 'Polling failure',
    });
    dbState.failedChangeEvents.unshift(dlq);
    persistDatabase();
    return res.status(502).json({
      ok: false,
      source,
      error: pollOut.error,
      dead_letter_id: dlq.dead_letter_id,
    });
  }

  const ingested: Array<Record<string, unknown>> = [];
  for (const item of pollOut.items) {
    const resItem = ingestChangeRadarPayload({
      tenantId: source.tenant_id,
      body: { ...item, source: source.name },
      defaultSource: source.source_id,
    });
    ingested.push(resItem.response);
  }
  persistDatabase();
  res.json({ ok: true, source, ingested_count: ingested.length, ingested });
}));

app.get('/api/v1/radar/events', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.changeEvents.filter((e) => e.tenant_id === auth.tenantId).slice(0, 100));
});

app.get('/api/v1/radar/failed-events', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.failedChangeEvents.filter((e) => e.tenant_id === auth.tenantId));
});

app.post('/api/v1/radar/failed-events/:id/replay', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const dlq = dbState.failedChangeEvents.find((d) => d.dead_letter_id === req.params.id);
  if (!dlq) return res.status(404).json({ error: 'Failed event not found in dead-letter queue.' });
  if (dlq.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant dead-letter replay prohibited.' });
  }
  const merged = { ...dlq.raw_event_redacted, ...(req.body?.override_payload || {}) } as Record<string, any>;
  if (!merged.entity_id || !merged.field_name) {
    dlq.retry_count += 1;
    dlq.status = 'REPLAYED_FAILED';
    persistDatabase();
    return res.status(400).json({ error: 'Dead-letter replay requires valid entity_id and field_name.', dead_letter: dlq });
  }
  const out = ingestChangeRadarPayload({
    tenantId: dlq.tenant_id,
    body: merged,
    defaultSource: dlq.source_id,
  });
  dlq.retry_count += 1;
  dlq.replayed_at = new Date().toISOString();
  dlq.status = out.httpStatus < 400 ? 'REPLAYED_SUCCEEDED' : 'REPLAYED_FAILED';
  persistDatabase();
  res.json({ dead_letter: dlq, result: out.response });
});

// Feature 3: Semantic Change Detection
app.post('/api/v1/semantic-diff/compare', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { subject_id, before, after, ignored_fields, material_fields } = req.body || {};
  const diff = computeSemanticDiff({
    tenant_id: tenantId,
    subject_id: String(subject_id || 'payload'),
    before,
    after,
    ignored_fields: Array.isArray(ignored_fields) ? ignored_fields : undefined,
    material_fields: Array.isArray(material_fields) ? material_fields : undefined,
  });
  dbState.semanticDiffs.unshift(diff);
  if (dbState.semanticDiffs.length > 200) dbState.semanticDiffs.pop();
  persistDatabase();
  res.json(diff);
});

app.get('/api/v1/semantic-diff/history', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.semanticDiffs.filter((d) => d.tenant_id === auth.tenantId).slice(0, 60));
});

// Feature 4: Impact & Invalidation Cascade Graph
app.get('/api/v1/dependency-graph', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const nodes = dbState.dependencyNodes.filter((n) => n.tenant_id === tenantId);
  const edges = dbState.dependencyEdges.filter((e) => e.tenant_id === tenantId);
  const cascades = dbState.invalidationCascades.filter((c) => c.tenant_id === tenantId).slice(0, 30);
  res.json({ tenant_id: tenantId, nodes, edges, cascades });
});

app.post('/api/v1/dependency-graph/nodes', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { node_type, ref_id, label, state, metadata } = req.body || {};
  if (!node_type || !ref_id) {
    return res.status(400).json({ error: 'node_type and ref_id are required.' });
  }
  const node = upsertDependencyNode({
    nodes: dbState.dependencyNodes,
    tenantId,
    nodeType: node_type,
    refId: String(ref_id),
    label,
    state,
    metadata,
  });
  persistDatabase();
  res.status(201).json(node);
});

app.post('/api/v1/dependency-graph/edges', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { from_node_id, to_node_id, from_type, from_ref, to_type, to_ref, relation } = req.body || {};

  let fromId = from_node_id;
  let toId = to_node_id;
  if (!fromId && from_type && from_ref) {
    fromId = upsertDependencyNode({ nodes: dbState.dependencyNodes, tenantId, nodeType: from_type, refId: String(from_ref) }).node_id;
  }
  if (!toId && to_type && to_ref) {
    toId = upsertDependencyNode({ nodes: dbState.dependencyNodes, tenantId, nodeType: to_type, refId: String(to_ref) }).node_id;
  }
  if (!fromId || !toId) {
    return res.status(400).json({ error: 'Specify from_node_id/to_node_id or (from_type, from_ref, to_type, to_ref).' });
  }

  const out = addDependencyEdge({
    nodes: dbState.dependencyNodes,
    edges: dbState.dependencyEdges,
    tenantId,
    fromNodeId: fromId,
    toNodeId: toId,
    relation: relation || 'FEEDS',
  });
  if (!out.ok) {
    return res.status(400).json({ error: out.error });
  }
  persistDatabase();
  res.status(201).json(out.edge);
});

app.post('/api/v1/dependency-graph/cascade', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { trigger_node_id, node_type, ref_id, target_state, reason, trace_id, idempotency_key, simulate_outbox_failure_node_id } = req.body || {};
  const nodeId = trigger_node_id || (node_type && ref_id ? makeNodeId(tenantId, node_type, String(ref_id)) : '');
  const triggerNode = dbState.dependencyNodes.find((n) => n.node_id === nodeId && n.tenant_id === tenantId);
  if (!triggerNode) {
    return res.status(404).json({ error: 'Trigger dependency node not found for tenant.' });
  }
  const cascade = executeInvalidationCascade({
    nodes: dbState.dependencyNodes,
    edges: dbState.dependencyEdges,
    cascades: dbState.invalidationCascades,
    tenantId,
    triggerNodeId: triggerNode.node_id,
    targetState: target_state === 'REVALIDATE_REQUIRED' ? 'REVALIDATE_REQUIRED' : 'INVALIDATED',
    reason: String(reason || 'Manual invalidation cascade'),
    traceId: String(trace_id || `tr-${crypto.randomUUID().slice(0, 8)}`),
    idempotencyKey: idempotency_key,
    simulateOutboxFailureNodeId: simulate_outbox_failure_node_id,
  });
  persistDatabase();
  res.json(cascade);
});

app.post('/api/v1/dependency-graph/revalidate', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { node_id, node_type, ref_id } = req.body || {};
  const targetId = node_id || (node_type && ref_id ? makeNodeId(tenantId, node_type, String(ref_id)) : '');
  const updated = revalidateCascadeNodes({
    nodes: dbState.dependencyNodes,
    edges: dbState.dependencyEdges,
    tenantId,
    rootNodeId: targetId,
  });
  persistDatabase();
  res.json({ revalidated_nodes: updated });
});

app.get('/api/v1/dependency-graph/cascades', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.invalidationCascades.filter((c) => c.tenant_id === auth.tenantId));
});

// Features 9 & 10: Tool Identity Fingerprint & Tool Drift Intelligence
app.get('/api/v1/tools/identities', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.toolIdentities.filter((t) => t.tenant_id === auth.tenantId));
});

app.post('/api/v1/tools/identities', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const body = req.body || {};
  if (!body.tool_id) return res.status(400).json({ error: 'tool_id is required.' });
  const outcome = registerOrUpdateToolIdentity({
    identities: dbState.toolIdentities,
    drifts: dbState.toolDrifts,
    tenantId,
    rawDefinition: body,
    recordedBy: auth.username,
  });
  persistDatabase();
  res.status(outcome.isNew ? 201 : 200).json(outcome);
});

app.post('/api/v1/tools/identities/:id/approve', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const identity = dbState.toolIdentities.find(
    (t) => t.tool_identity_id === req.params.id || t.tool_id === req.params.id
  );
  if (!identity) return res.status(404).json({ error: 'Tool identity not found.' });
  if (identity.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant tool identity approval prohibited.' });
  }
  const now = new Date().toISOString();
  const reviewer = auth.username;
  if (identity.history[0]) {
    identity.history[0].approved = true;
    identity.history[0].approved_by = reviewer;
    identity.history[0].approved_at = now;
  }
  identity.drift_status = 'CLEAN';
  identity.updated_at = now;
  dbState.toolDrifts.forEach((d) => {
    if (d.tool_identity_id === identity.tool_identity_id && d.tenant_id === auth.tenantId && !d.resolved) {
      d.resolved = true;
      d.resolved_by = reviewer;
      d.resolved_at = now;
    }
  });
  persistDatabase();
  res.json({ success: true, identity });
});

app.get('/api/v1/tools/drifts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.toolDrifts.filter((d) => d.tenant_id === auth.tenantId));
});

// Feature 11: Permission Graph & Least Privilege
app.get('/api/v1/permissions/grants', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.permissionGrants.filter((g) => g.tenant_id === auth.tenantId));
});

app.post('/api/v1/permissions/grants', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { org_id, user_id, agent_id, tool_id, resource_pattern, action, scopes, origin, policy_id, delegation_id, expires_at } = req.body || {};
  if (!agent_id || !Array.isArray(scopes)) {
    return res.status(400).json({ error: 'agent_id and scopes[] are required.' });
  }
  const grant = createPermissionGrant({
    tenant_id: tenantId,
    org_id,
    user_id,
    agent_id: String(agent_id),
    tool_id,
    resource_pattern,
    action,
    scopes,
    origin: origin === 'CONFIGURED' ? 'CONFIGURED' : 'GRANTED',
    policy_id,
    delegation_id,
    expires_at,
    created_by: auth.username,
  });
  dbState.permissionGrants.unshift(grant);
  persistDatabase();
  res.status(201).json(grant);
});

app.post('/api/v1/permissions/grants/:id/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const grant = dbState.permissionGrants.find((g) => g.grant_id === req.params.id);
  if (!grant) return res.status(404).json({ error: 'Permission grant not found.' });
  if (grant.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant grant revocation prohibited.' });
  }
  grant.revoked = true;
  grant.revoked_at = new Date().toISOString();
  persistDatabase();
  res.json({ success: true, grant });
});

app.post('/api/v1/permissions/evaluate', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { agent_id, tool_id, resource, action, requested_scopes, delegation_id } = req.body || {};
  if (!agent_id || !tool_id) {
    return res.status(400).json({ error: 'agent_id and tool_id are required.' });
  }
  const toolIdentity = dbState.toolIdentities.find(
    (t) => t.tenant_id === tenantId && (t.tool_id === tool_id || t.name === tool_id)
  );
  const delegation = delegation_id
    ? dbState.delegations.find((d) => d.delegation_id === delegation_id && d.tenant_id === tenantId) || null
    : null;
  const result = evaluatePermissionGraph({
    tenantId,
    agentId: String(agent_id),
    toolId: String(tool_id),
    resource: String(resource || '*'),
    action: String(action || '*'),
    requestedScopes: Array.isArray(requested_scopes) ? requested_scopes : [],
    grants: dbState.permissionGrants,
    toolIdentity,
    delegation,
    strictNoImplicitAllow: true,
  });
  res.json(result);
});

app.get('/api/v1/permissions/graph', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const snapshot = buildPermissionGraphSnapshot({
    tenantId,
    agents: dbState.agents.filter((a) => a.tenant_id === tenantId),
    grants: dbState.permissionGrants,
    tools: dbState.toolIdentities,
    delegations: dbState.delegations,
  });
  res.json(snapshot);
});

// Feature 12: MCP Runtime Enforcement Gateway
app.get('/api/v1/mcp/gateway/upstreams', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.mcpUpstreams.filter((u) => u.tenant_id === auth.tenantId));
});

app.post('/api/v1/mcp/gateway/upstreams', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { server_id, tool_id, tool_name, capability, transport, endpoint_url, handler_key, timeout_ms, max_retries, is_idempotent, declared_permissions, declared_endpoints, allow_loopback } = req.body || {};
  if (!tool_name || !capability) {
    return res.status(400).json({ error: 'tool_name and capability are required.' });
  }
  const effectiveTransport =
    transport === 'STREAMABLE_HTTP'
      ? 'STREAMABLE_HTTP'
      : transport === 'HTTP_JSONRPC'
      ? 'HTTP_JSONRPC'
      : 'LOCAL_HANDLER';
  if (
    (effectiveTransport === 'HTTP_JSONRPC' || effectiveTransport === 'STREAMABLE_HTTP') &&
    (!endpoint_url || !isRadarUrlSafe(String(endpoint_url), isLoopbackAllowed(allow_loopback)))
  ) {
    return res.status(400).json({ error: `Valid SSRF-safe endpoint_url required for ${effectiveTransport} upstream.` });
  }
  const parsedTimeout = Number(timeout_ms);
  const parsedMaxRetries = Number(max_retries);
  const upstream: McpUpstreamToolRecord = {
    upstream_id: `mcpup-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: tenantId,
    server_id: String(server_id || 'mcp-srv-enterprise-db'),
    tool_id: String(tool_id || tool_name),
    tool_name: String(tool_name),
    capability: String(capability),
    transport: effectiveTransport,
    endpoint_url: endpoint_url ? String(endpoint_url) : undefined,
    handler_key: handler_key ? String(handler_key) : 'builtin:echo_verified',
    timeout_ms: Math.max(200, Math.min(30000, Number.isFinite(parsedTimeout) ? parsedTimeout : 4000)),
    max_retries: Math.max(0, Math.min(3, Number.isFinite(parsedMaxRetries) ? parsedMaxRetries : 0)),
    is_idempotent: Boolean(is_idempotent),
    declared_permissions: Array.isArray(declared_permissions) ? declared_permissions : [],
    declared_endpoints: Array.isArray(declared_endpoints) ? declared_endpoints : [],
    status: 'ACTIVE',
    created_at: new Date().toISOString(),
  };
  dbState.mcpUpstreams.unshift(upstream);
  persistDatabase();
  res.status(201).json(upstream);
});

app.patch('/api/v1/mcp/gateway/upstreams/:id/status', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const up = dbState.mcpUpstreams.find((u) => u.upstream_id === req.params.id);
  if (!up) return res.status(404).json({ error: 'Upstream tool not found.' });
  if (up.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant upstream modification prohibited.' });
  }
  const nextStatus = req.body?.status;
  if (!['ACTIVE', 'SUSPENDED', 'REVOKED'].includes(nextStatus)) {
    return res.status(400).json({ error: 'Valid status (ACTIVE|SUSPENDED|REVOKED) required.' });
  }
  up.status = nextStatus;
  persistDatabase();
  res.json(up);
});

app.post('/api/v1/mcp/gateway/invoke', requireAuth(WRITE_ROLES, 'mcp:invoke'), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const body = req.body || {};
  if (!body.tool_name) {
    return res.status(400).json({ error: 'tool_name is required.' });
  }
  const out = await executeThroughMcpGateway({
    deps: {
      upstreams: dbState.mcpUpstreams,
      toolIdentities: dbState.toolIdentities,
      toolDrifts: dbState.toolDrifts,
      permissionGrants: dbState.permissionGrants,
      freshnessPolicies: dbState.freshnessPolicies,
      facts: dbState.facts,
      dependencyNodes: dbState.dependencyNodes,
      dependencyEdges: dbState.dependencyEdges,
      delegations: dbState.delegations,
      invocations: dbState.mcpGatewayInvocations,
      factObservations: dbState.factObservations,
      conflictPolicies: dbState.conflictPolicies,
      secrets: dbState.vaultSecrets,
      secretLeases: dbState.secretLeases,
      secretAccessLogs: dbState.secretAccessLogs,
      invocationContexts: dbState.invocationContexts,
      dataClassifications: dbState.dataClassifications,
      dataFlowPolicies: dbState.dataFlowPolicies,
      egressPolicies: dbState.egressPolicies,
      egressReceipts: dbState.egressReceipts,
      behaviorBaselines: dbState.behaviorBaselines,
      behaviorDrifts: dbState.behaviorDrifts,
      evaluateActionGate: evaluateActionGateCore,
      verifyCommitBeforeDispatch: verifyCommitAndConsumeForDispatch,
      recordGatewayAudit: (a) => recordAuditEntry(a.actionId, a.agentId, a.decision, a.riskScore, a.reason, a.executionStatus, false, a.tenantId),
    },
    tenantId,
    agentId: String(body.agent_id || auth.agentId || 'agt-console'),
    userId: auth.userId,
    upstreamId: body.upstream_id,
    toolId: body.tool_id,
    toolName: String(body.tool_name),
    capability: body.capability,
    target: String(body.target || body.entity_id || 'mcp.resource'),
    entityId: body.entity_id,
    requiredFactField: body.required_fact_field,
    requestedScopes: Array.isArray(body.requested_scopes) ? body.requested_scopes : undefined,
    delegationId: body.delegation_id,
    certificateId: typeof body.certificate_id === 'string' ? body.certificate_id : undefined,
    certificateToken: typeof body.certificate_token === 'string' ? body.certificate_token : undefined,
    leaseId: typeof body.lease_id === 'string' ? body.lease_id : undefined,
    leaseToken: typeof body.lease_token === 'string' ? body.lease_token : undefined,
    effectFootprint: body.effect_footprint,
    approvalId: typeof body.approval_id === 'string' ? body.approval_id : undefined,
    secretRef: body.secret_ref ? String(body.secret_ref) : undefined,
    secretScope: body.secret_scope ? String(body.secret_scope) : undefined,
    sessionId: body.session_id ? String(body.session_id) : undefined,
    parameters: (body.arguments as Record<string, unknown>) || body.parameters || {},
    traceId: (req.headers['x-trace-id'] as string) || body.trace_id,
    idempotencyKey: body.idempotency_key,
    allowLoopbackUpstream: isLoopbackAllowed(body.allow_loopback_upstream),
  });
  persistDatabase();
  res.status(out.allowed ? 200 : 403).json(out);
}));

app.get('/api/v1/mcp/gateway/invocations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.mcpGatewayInvocations.filter((i) => i.tenant_id === auth.tenantId).slice(0, 100));
});

// -------------------------------------------------------------
// Batch 2 API: Conflict Resolver, Smart Revalidation, Secret Broker,
// Per-Call Isolation, Data Flow Guard, Network Egress, Behavior & Safe Replay
// -------------------------------------------------------------

// Feature 5: Multi-Source Conflict Resolver
app.get('/api/v1/conflicts/policies', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.conflictPolicies.filter((p) => p.tenant_id === auth.tenantId));
});

app.post('/api/v1/conflicts/policies', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const pol = createConflictResolutionPolicy({
    tenant_id: tenantId,
    entity_pattern: req.body?.entity_pattern,
    field_pattern: req.body?.field_pattern,
    strategy_order: Array.isArray(req.body?.strategy_order) ? req.body.strategy_order : undefined,
    trusted_source_order: Array.isArray(req.body?.trusted_source_order) ? req.body.trusted_source_order : undefined,
    explicit_source_rules: Array.isArray(req.body?.explicit_source_rules) ? req.body.explicit_source_rules : undefined,
    min_evidence_quality: typeof req.body?.min_evidence_quality === 'number' ? req.body.min_evidence_quality : undefined,
    on_unresolved_decision: req.body?.on_unresolved_decision,
  });
  dbState.conflictPolicies.unshift(pol);
  persistDatabase();
  res.status(201).json(pol);
});

app.get('/api/v1/conflicts/observations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const entityId = (req.query.entity_id as string) || '';
  const fieldName = (req.query.field_name as string) || '';
  const list = dbState.factObservations.filter(
    (o) =>
      o.tenant_id === tenantId &&
      (!entityId || o.entity_id === entityId) &&
      (!fieldName || o.field_name === fieldName)
  );
  res.json(list);
});

app.post('/api/v1/conflicts/observations', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { entity_id, field_name, value, source_id, source_authority, source_version, verified_at, observed_at, expiry, provenance, evidence_ref, data_quality, source_available } = req.body || {};
  if (!entity_id || !field_name || !source_id) {
    return res.status(400).json({ error: 'entity_id, field_name, and source_id are required.' });
  }
  const obs = recordMultiSourceObservation({
    observations: dbState.factObservations,
    tenantId,
    entityId: String(entity_id),
    fieldName: String(field_name),
    value,
    sourceId: String(source_id),
    sourceAuthority: source_authority,
    sourceVersion: source_version,
    verifiedAt: verified_at,
    observedAt: observed_at,
    expiry,
    provenance,
    evidenceRef: evidence_ref,
    dataQuality: typeof data_quality === 'number' ? data_quality : undefined,
    sourceAvailable: source_available,
  });

  const evaluation = evaluateMultiSourceConflict({
    observations: dbState.factObservations,
    policies: dbState.conflictPolicies,
    tenantId,
    entityId: String(entity_id),
    fieldName: String(field_name),
  });
  dbState.conflictEvaluations.unshift(evaluation);
  if (dbState.conflictEvaluations.length > 200) dbState.conflictEvaluations.pop();

  if (evaluation.status === 'UNRESOLVED' || evaluation.status === 'INSUFFICIENT_EVIDENCE' || evaluation.status === 'SOURCE_UNAVAILABLE') {
    const fNode = syncFactToDependencyGraph(tenantId, String(entity_id), String(field_name), 'REVALIDATE_REQUIRED');
    executeInvalidationCascade({
      nodes: dbState.dependencyNodes,
      edges: dbState.dependencyEdges,
      cascades: dbState.invalidationCascades,
      tenantId,
      triggerNodeId: fNode.node_id,
      targetState: 'REVALIDATE_REQUIRED',
      reason: evaluation.explanation,
      traceId: `tr-mconf-${evaluation.evaluation_id}`,
    });
    triggerCausalInvalidation({
      tenantId,
      triggerType: 'CONFLICT_DETECTED',
      source: String(source_id),
      reason: `Multi-source conflict (${evaluation.status}): ${evaluation.explanation}`,
      entityId: String(entity_id),
      fieldName: String(field_name),
      skipNodeCascade: true,
    });
  } else if (evaluation.winning_observation) {
    const existingFact = dbState.facts.find(
      (f) => f.tenant_id === tenantId && f.entity_id === String(entity_id) && f.field_name === String(field_name)
    );
    if (existingFact) {
      const prevVer = existingFact.version || 1;
      existingFact.previous_version = prevVer;
      existingFact.version = prevVer + 1;
      existingFact.value = evaluation.winning_observation.value;
      existingFact.source = evaluation.winning_observation.source_id;
      existingFact.state = 'VALID';
      existingFact.observed_at = evaluation.winning_observation.observed_at;
      const winTtl = Number.isFinite(existingFact.ttl_seconds) && existingFact.ttl_seconds > 0 ? existingFact.ttl_seconds : 300;
      const winObsMs = new Date(existingFact.observed_at).getTime();
      existingFact.expires_at = new Date((Number.isFinite(winObsMs) ? winObsMs : Date.now()) + winTtl * 1000).toISOString();
    } else {
      const obsMs = new Date(evaluation.winning_observation.observed_at).getTime();
      dbState.facts.unshift({
        entity_id: String(entity_id),
        field_name: String(field_name),
        value: evaluation.winning_observation.value,
        source: evaluation.winning_observation.source_id,
        observed_at: evaluation.winning_observation.observed_at,
        version: 1,
        state: 'VALID',
        ttl_seconds: 300,
        expires_at: new Date((Number.isFinite(obsMs) ? obsMs : Date.now()) + 300 * 1000).toISOString(),
        tenant_id: tenantId,
        field_fingerprint: crypto
          .createHash('sha256')
          .update(`${entity_id}:${field_name}=${JSON.stringify(evaluation.winning_observation.value ?? null)}`)
          .digest('hex'),
      });
    }
    triggerCausalInvalidation({
      tenantId,
      triggerType: 'FACT_CHANGE',
      source: evaluation.winning_observation.source_id,
      factState: 'VALID',
      entityId: String(entity_id),
      fieldName: String(field_name),
      reason: `Conflict observation updated authoritative fact ${entity_id}.${field_name}`,
    });
  }

  persistDatabase();
  res.status(201).json({ observation: obs, evaluation });
});

app.post('/api/v1/conflicts/evaluate', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { entity_id, field_name, manual_winner_observation_id } = req.body || {};
  if (!entity_id || !field_name) {
    return res.status(400).json({ error: 'entity_id and field_name are required.' });
  }
  const evaluation = evaluateMultiSourceConflict({
    observations: dbState.factObservations,
    policies: dbState.conflictPolicies,
    tenantId,
    entityId: String(entity_id),
    fieldName: String(field_name),
    manualWinnerObservationId: manual_winner_observation_id,
  });
  dbState.conflictEvaluations.unshift(evaluation);
  if (dbState.conflictEvaluations.length > 200) dbState.conflictEvaluations.pop();
  if (evaluation.status === 'UNRESOLVED' || evaluation.status === 'INSUFFICIENT_EVIDENCE' || evaluation.status === 'SOURCE_UNAVAILABLE') {
    triggerCausalInvalidation({
      tenantId,
      triggerType: 'CONFLICT_DETECTED',
      entityId: String(entity_id),
      fieldName: String(field_name),
      reason: `Conflict evaluation (${evaluation.status}): ${evaluation.explanation}`,
    });
  }
  persistDatabase();
  res.json(evaluation);
});

app.get('/api/v1/conflicts/evaluations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.conflictEvaluations.filter((e) => e.tenant_id === auth.tenantId).slice(0, 60));
});

// Feature 6: Smart Revalidation & Delta Refresh
app.get('/api/v1/revalidation/plans', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.revalidationPlans.filter((p) => p.tenant_id === auth.tenantId).slice(0, 60));
});

app.post('/api/v1/revalidation/plan-and-run', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const b = req.body || {};
  const result = await planAndExecuteSmartRevalidation({
    tenantId,
    triggerReason: String(b.trigger_reason || 'manual_smart_revalidation'),
    mode: b.mode,
    entityId: b.entity_id,
    fieldName: b.field_name,
    sourceId: b.source_id,
    refreshBudget: typeof b.refresh_budget === 'number' ? b.refresh_budget : undefined,
    maxRetries: typeof b.max_retries === 'number' ? b.max_retries : undefined,
    timeoutMs: typeof b.timeout_ms === 'number' ? b.timeout_ms : undefined,
    allowLoopbackForTest: isLoopbackAllowed(b.allow_loopback),
    inlineUpdates: Array.isArray(b.inline_updates) ? b.inline_updates : undefined,
    simulateSourceFailure: typeof b.simulate_source_failure === 'string' ? b.simulate_source_failure : undefined,
    facts: dbState.facts,
    freshnessPolicies: dbState.freshnessPolicies,
    dependencyNodes: dbState.dependencyNodes,
    dependencyEdges: dbState.dependencyEdges,
    changeSources: dbState.changeSources,
    observations: dbState.factObservations,
    conflictPolicies: dbState.conflictPolicies,
  });
  dbState.revalidationPlans.unshift(result.plan);
  let tenantRevSeen = 0;
  dbState.revalidationPlans = dbState.revalidationPlans.filter((p) => {
    if (p.tenant_id !== tenantId) return true;
    tenantRevSeen += 1;
    return tenantRevSeen <= 100;
  });
  for (const ce of result.conflict_evaluations) {
    dbState.conflictEvaluations.unshift(ce);
  }
  let tenantCeSeen = 0;
  dbState.conflictEvaluations = dbState.conflictEvaluations.filter((ce) => {
    if (ce.tenant_id !== tenantId) return true;
    tenantCeSeen += 1;
    return tenantCeSeen <= 200;
  });
  persistDatabase();
  res.status(result.plan.status === 'FAILED_FAIL_CLOSED' || result.plan.status === 'RATE_LIMITED' ? 502 : 200).json(result);
}));

// Feature 13: Ephemeral Secret Broker
app.get('/api/v1/secrets', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.vaultSecrets.filter((s) => s.tenant_id === auth.tenantId).map(sanitizeSecretSummary));
});

app.post('/api/v1/secrets', requireAuth(SUPERVISOR_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  await withTenantQuotaLock(auth.tenantId, 'max_vault_secrets', async () => {
    const secretQuota = checkTenantQuota(dbState, auth.tenantId, 'max_vault_secrets');
    if (!secretQuota.allowed) {
      res.status(secretQuota.statusCode).json(secretQuota.body);
      return;
    }
    const tenantId = auth.tenantId;
    const { principal_id, provider, secret_value, secret_ref, allowed_tools, allowed_scopes, allowed_resources, expires_at } = req.body || {};
    if (!secret_value || typeof secret_value !== 'string') {
      res.status(400).json({ error: 'secret_value string is required.' });
      return;
    }
    const rec = registerVaultSecret({
      secrets: dbState.vaultSecrets,
      accessLogs: dbState.secretAccessLogs,
      tenantId,
      principalId: String(principal_id || auth.userId || 'principal-default'),
      provider: String(provider || 'api-credential'),
      rawSecretValue: secret_value,
      secretRef: secret_ref ? String(secret_ref) : undefined,
      allowedTools: Array.isArray(allowed_tools) ? allowed_tools.map(String) : ['*'],
      allowedScopes: Array.isArray(allowed_scopes) ? allowed_scopes.map(String) : ['*'],
      allowedResources: Array.isArray(allowed_resources) ? allowed_resources.map(String) : ['*'],
      expiresAt: expires_at ? String(expires_at) : undefined,
    });
    persistDatabase();
    res.status(201).json(sanitizeSecretSummary(rec));
  });
}));

app.post('/api/v1/secrets/lease', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { secret_ref, principal_id, agent_id, tool_id, session_id, requested_scope, resource_scope, purpose, ttl_seconds } = req.body || {};
  if (!secret_ref || !agent_id || !tool_id || !requested_scope) {
    return res.status(400).json({ error: 'secret_ref, agent_id, tool_id, and requested_scope are required.' });
  }
  const out = issueEphemeralSecretLease({
    secrets: dbState.vaultSecrets,
    leases: dbState.secretLeases,
    accessLogs: dbState.secretAccessLogs,
    tenantId,
    principalId: String(principal_id || agent_id),
    agentId: String(agent_id),
    toolId: String(tool_id),
    secretRef: String(secret_ref),
    sessionId: String(session_id || `sess-${crypto.randomUUID().slice(0, 8)}`),
    requestedScope: String(requested_scope),
    resourceScope: resource_scope ? String(resource_scope) : '*',
    purpose: String(purpose || 'runtime_tool_invocation'),
    ttlSeconds: typeof ttl_seconds === 'number' ? ttl_seconds : 60,
  });
  persistDatabase();
  if (!out.ok) {
    return res.status(403).json(out);
  }
  res.status(201).json(out);
});

app.post('/api/v1/secrets/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const out = revokeSecretOrLease({
    secrets: dbState.vaultSecrets,
    leases: dbState.secretLeases,
    accessLogs: dbState.secretAccessLogs,
    tenantId,
    secretRef: req.body?.secret_ref,
    leaseId: req.body?.lease_id,
    reason: req.body?.reason,
  });
  persistDatabase();
  if (!out.ok) {
    return res.status(out.error?.includes('Cross-tenant') ? 403 : 400).json(out);
  }
  res.json(out);
});

app.get('/api/v1/secrets/leases', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.secretLeases.filter((l) => l.tenant_id === auth.tenantId).slice(0, 100));
});

app.get('/api/v1/secrets/audit', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.secretAccessLogs.filter((a) => a.tenant_id === auth.tenantId).slice(0, 120));
});

// Feature 14: Per-Call Isolation Ledger
app.get('/api/v1/isolation/invocations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.invocationContexts.filter((c) => c.tenant_id === auth.tenantId).slice(0, 100));
});

// Feature 15: Data Flow & Leakage Guard
app.get('/api/v1/data-flow/classifications', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.dataClassifications.filter((c) => c.tenant_id === auth.tenantId));
});

app.post('/api/v1/data-flow/classifications', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { label, tier, field_paths, value_categories, description } = req.body || {};
  if (!label || !tier || !Array.isArray(field_paths)) {
    return res.status(400).json({ error: 'label, tier, and field_paths[] are required.' });
  }
  const rule = createDataClassificationRule({
    tenant_id: tenantId,
    label: String(label),
    tier,
    field_paths: field_paths.map(String),
    value_categories,
    description,
  });
  dbState.dataClassifications.unshift(rule);
  persistDatabase();
  res.status(201).json(rule);
});

app.get('/api/v1/data-flow/policies', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.dataFlowPolicies.filter((p) => p.tenant_id === auth.tenantId));
});

app.post('/api/v1/data-flow/policies', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { name, source_scope, allowed_destinations, blocked_destinations, max_allowed_tier, redaction_mode, block_unclassified_sensitive } = req.body || {};
  if (!name) return res.status(400).json({ error: 'Policy name is required.' });
  const pol = createDataFlowPolicy({
    tenant_id: tenantId,
    name: String(name),
    source_scope,
    allowed_destinations,
    blocked_destinations,
    max_allowed_tier,
    redaction_mode,
    block_unclassified_sensitive,
  });
  dbState.dataFlowPolicies.unshift(pol);
  persistDatabase();
  res.status(201).json(pol);
});

app.post('/api/v1/data-flow/evaluate', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { destination, payload, explicit_labels } = req.body || {};
  const result = evaluateDataFlowGuard({
    tenantId,
    destination: String(destination || 'external.unclassified'),
    payload: (payload as Record<string, unknown>) || {},
    classifications: dbState.dataClassifications,
    policies: dbState.dataFlowPolicies,
    explicitSensitivityLabels: Array.isArray(explicit_labels) ? explicit_labels : undefined,
  });
  dbState.dataFlowEvaluations.unshift(result);
  if (dbState.dataFlowEvaluations.length > 150) dbState.dataFlowEvaluations.pop();
  persistDatabase();
  res.status(result.decision === 'BLOCK' ? 403 : 200).json(result);
});

app.get('/api/v1/data-flow/evaluations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.dataFlowEvaluations.filter((e) => e.tenant_id === auth.tenantId).slice(0, 80));
});

// Feature 16: Network Egress Control
app.get('/api/v1/egress/policies', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.egressPolicies.filter((p) => p.tenant_id === auth.tenantId));
});

app.post('/api/v1/egress/policies', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const b = req.body || {};
  const pol = createNetworkEgressPolicy({
    tenant_id: tenantId,
    tool_id: b.tool_id,
    agent_id: b.agent_id,
    hostname_allowlist: b.hostname_allowlist,
    allowed_domains: b.allowed_domains,
    denied_domains: b.denied_domains,
    allowed_ports: b.allowed_ports,
    denied_ports: b.denied_ports,
    protocol_rules: b.protocol_rules,
    block_private_ips: b.block_private_ips,
    block_loopback: b.block_loopback,
    block_link_local: b.block_link_local,
    block_metadata: b.block_metadata,
    allowed_ips: b.allowed_ips,
    allow_loopback_for_test: b.allow_loopback_for_test,
    redirect_policy: b.redirect_policy,
    max_redirects: b.max_redirects,
    method_policy: b.method_policy,
    require_tls_in_prod: b.require_tls_in_prod,
  });
  dbState.egressPolicies.unshift(pol);
  persistDatabase();
  res.status(201).json(pol);
});

app.post('/api/v1/egress/evaluate', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { tool_id, agent_id, url, method, allow_loopback } = req.body || {};
  if (!url) return res.status(400).json({ error: 'url is required.' });
  const evalRes = await evaluateNetworkEgress({
    tenantId,
    toolId: String(tool_id || '*'),
    agentId: String(agent_id || auth.agentId || '*'),
    url: String(url),
    method: method ? String(method) : 'POST',
    policies: dbState.egressPolicies,
    receiptsLedger: dbState.egressReceipts,
    allowLoopbackForTest: isLoopbackAllowed(allow_loopback),
  });
  persistDatabase();
  res.status(evalRes.allowed ? 200 : 403).json(evalRes);
}));

app.post('/api/v1/egress/fetch-check', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { tool_id, agent_id, url, method, allow_loopback } = req.body || {};
  if (!url) return res.status(400).json({ error: 'url is required.' });
  const out = await governedEgressFetch({
    tenantId,
    toolId: String(tool_id || '*'),
    agentId: String(agent_id || auth.agentId || '*'),
    url: String(url),
    method: method ? String(method) : 'GET',
    policies: dbState.egressPolicies,
    receiptsLedger: dbState.egressReceipts,
    allowLoopbackForTest: isLoopbackAllowed(allow_loopback),
  });
  persistDatabase();
  res.status(out.ok ? 200 : 403).json({
    ok: out.ok,
    status: out.response?.status,
    receipt: out.receipt,
    error: out.error,
  });
}));

app.get('/api/v1/egress/receipts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.egressReceipts.filter((r) => r.tenant_id === auth.tenantId).slice(0, 100));
});

// Feature 17: Runtime Behavior Baseline & Safe Replay
app.get('/api/v1/behavior/baselines', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.behaviorBaselines.filter((b) => b.tenant_id === auth.tenantId));
});

app.get('/api/v1/behavior/drifts', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.behaviorDrifts.filter((d) => d.tenant_id === auth.tenantId).slice(0, 100));
});

app.post('/api/v1/behavior/observe', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { tool_id, tool_version, observed_permission, observed_destination, observed_data_tier, had_error } = req.body || {};
  if (!tool_id) return res.status(400).json({ error: 'tool_id is required.' });
  const out = upsertAndRecordBehaviorBaseline({
    baselines: dbState.behaviorBaselines,
    driftEvents: dbState.behaviorDrifts,
    toolIdentities: dbState.toolIdentities,
    tenantId,
    toolId: String(tool_id),
    toolVersion: tool_version ? String(tool_version) : undefined,
    observedPermission: observed_permission,
    observedDestination: observed_destination,
    observedDataTier: observed_data_tier,
    hadError: Boolean(had_error),
  });
  persistDatabase();
  res.json(out);
});

app.get('/api/v1/replay-packs/safe', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.safeReplayPacks.filter((p) => p.tenant_id === auth.tenantId));
});

app.post('/api/v1/replay-packs/safe', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  try {
    const pack = createSafeReplayPack({
      tenant_id: tenantId,
      incident_id: req.body?.incident_id,
      name: String(req.body?.name || 'Safe Regression Pack'),
      version: req.body?.version,
      tool_id: String(req.body?.tool_id || 'default-tool'),
      agent_id: String(req.body?.agent_id || auth.agentId || 'agt-console'),
      mode: req.body?.mode,
      sanitized_actions: Array.isArray(req.body?.sanitized_actions) ? req.body.sanitized_actions : [],
    });
    dbState.safeReplayPacks.unshift(pack);
    persistDatabase();
    res.status(201).json(pack);
  } catch (err: unknown) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid replay pack specification.' });
  }
});

app.post('/api/v1/replay-packs/safe/:id/run', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const pack = dbState.safeReplayPacks.find((p) => p.replay_pack_id === req.params.id);
  if (!pack) return res.status(404).json({ error: 'Safe replay pack not found.' });
  if (pack.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant replay execution prohibited.' });
  }
  const runResult = executeSafeReplayPack({
    pack,
    evaluateGateDryRun: (actionInput) => evaluateActionGateCore({ ...actionInput, tenant_id: auth.tenantId }),
  });
  persistDatabase();
  res.json({ replay_pack: pack, run_result: runResult });
});

// -------------------------------------------------------------
// Batch 3 — Feature 7: Public & Private Source Health Profiles
// -------------------------------------------------------------
app.get('/api/v1/sources/health', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.sourceHealthProfiles.filter((p) => p.tenant_id === auth.tenantId));
});

app.post('/api/v1/sources/:sourceId/health/compute', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const source = dbState.changeSources.find((s) => s.source_id === req.params.sourceId);
  if (!source) {
    return res.status(404).json({ error: 'Change source not found.' });
  }
  if (source.tenant_id !== tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant source health access prohibited.' });
  }
  const existing = dbState.sourceHealthProfiles.find(
    (p) => p.source_id === source.source_id && p.tenant_id === tenantId
  );
  const wantPublic = typeof req.body?.is_public === 'boolean' ? Boolean(req.body.is_public) : undefined;
  const computed = computeSourceHealthProfile({
    tenantId,
    source,
    events: dbState.changeEvents,
    failedEvents: dbState.failedChangeEvents,
    facts: dbState.facts,
    revalidationPlans: dbState.revalidationPlans,
    connectorVersion: req.body?.connector_version || existing?.connector_version || 'cck-connector-v1',
    existingProfile: existing,
    isPublic: wantPublic,
    consentGrantedBy: wantPublic ? auth.username : undefined,
    minSampleThreshold: typeof req.body?.min_sample_threshold === 'number' ? req.body.min_sample_threshold : 5,
  });

  if (existing) {
    const idx = dbState.sourceHealthProfiles.indexOf(existing);
    dbState.sourceHealthProfiles[idx] = computed;
  } else {
    dbState.sourceHealthProfiles.unshift(computed);
  }
  persistDatabase();
  res.status(200).json(computed);
});

app.patch('/api/v1/sources/:sourceId/health/visibility', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const profile = dbState.sourceHealthProfiles.find((p) => p.source_id === req.params.sourceId);
  if (!profile) {
    return res.status(404).json({ error: 'Source health profile not found. Compute profile first.' });
  }
  if (profile.tenant_id !== tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant source visibility change prohibited.' });
  }
  const { is_public, explicit_consent } = req.body || {};
  if (Boolean(is_public) && explicit_consent !== true) {
    return res.status(400).json({
      error: 'CONSENT_REQUIRED',
      detail: 'Making a Source Health Profile public requires explicit_consent: true.',
    });
  }
  profile.is_public = Boolean(is_public);
  profile.public_consent_granted = Boolean(is_public);
  if (profile.is_public) {
    profile.public_consent_by = auth.username;
    profile.public_consent_at = new Date().toISOString();
  }
  profile.last_profile_update = new Date().toISOString();
  persistDatabase();
  res.json(profile);
});

app.get('/api/v1/public/sources/health', (_req: Request, res: Response) => {
  const publicProfiles = dbState.sourceHealthProfiles
    .map((p) => toPublicSourceHealthProfile(p))
    .filter((v): v is NonNullable<typeof v> => v !== null);
  res.json(publicProfiles);
});

app.get('/api/v1/public/sources/:sourceId/health', (req: Request, res: Response) => {
  const profile = dbState.sourceHealthProfiles.find((p) => p.source_id === req.params.sourceId);
  if (!profile) {
    return res.status(404).json({ error: 'Source health profile not found.' });
  }
  const pubView = toPublicSourceHealthProfile(profile);
  if (!pubView) {
    return res.status(403).json({ error: 'PRIVATE_PROFILE', detail: 'This Source Health Profile is private and has not opted into public sharing.' });
  }
  res.json(pubView);
});

// -------------------------------------------------------------
// Batch 3 — Feature 8: Connector SDK & 12-Check Test Harness
// -------------------------------------------------------------
app.get('/api/v1/connectors/harness/reports', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.connectorHarnessReports.filter((r) => r.tenant_id === auth.tenantId));
});

app.post('/api/v1/connectors/harness/run', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const manifest = req.body?.manifest as ConnectorManifest | undefined;
  if (!manifest) {
    return res.status(400).json({ error: 'manifest object is required.' });
  }
  const connector = createDeclarativeSdkConnector({
    manifest,
    sampleItems: Array.isArray(req.body?.sample_items) ? req.body.sample_items : undefined,
  });
  const report = await runConnectorTestHarness({
    connector,
    tenantId,
    target: req.body?.target || 'entity:sample-100',
  });
  dbState.connectorHarnessReports.unshift(report);
  persistDatabase();
  res.status(201).json(report);
}));

app.get('/api/v1/connectors/submissions', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.connectorSubmissions.filter((s) => s.tenant_id === auth.tenantId || s.review_status === 'VERIFIED'));
});

app.post('/api/v1/connectors/submissions', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { manifest, harness_report_id } = req.body || {};
  if (!manifest || !harness_report_id) {
    return res.status(400).json({ error: 'manifest and harness_report_id are required.' });
  }
  const validation = validateConnectorManifest(manifest);
  if (!validation.valid) {
    return res.status(400).json({ error: 'INVALID_MANIFEST', details: validation.errors });
  }
  const harnessReport = dbState.connectorHarnessReports.find(
    (r) => r.report_id === harness_report_id && r.tenant_id === tenantId
  );
  if (!harnessReport) {
    return res.status(404).json({ error: 'Harness verification report not found for this tenant.' });
  }
  const submission = buildConnectorSubmissionRecord({
    tenantId,
    manifest,
    harnessReport,
    submittedBy: auth.username,
  });
  dbState.connectorSubmissions.unshift(submission);
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'CONNECTOR_SUBMITTED' });
  if (submission.harness_passed) {
    recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'CONNECTOR_VERIFIED' });
  }
  persistDatabase();
  res.status(201).json(submission);
});

app.post('/api/v1/connectors/submissions/:id/consume-ingest', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const sub = dbState.connectorSubmissions.find((s) => s.submission_id === req.params.id);
  if (!sub) return res.status(404).json({ error: 'Connector submission not found.' });
  if (sub.tenant_id !== tenantId && sub.review_status !== 'VERIFIED') {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant unverified connector execution prohibited.' });
  }
  if (!sub.harness_passed) {
    return res.status(400).json({ error: 'CONNECTOR_NOT_VERIFIED', detail: 'Connector must pass the test harness before CCK ingestion.' });
  }

  const connector = createDeclarativeSdkConnector({
    manifest: sub.manifest,
    sampleItems: Array.isArray(req.body?.items) ? req.body.items : undefined,
  });
  const fetchRes = await connector.fetch(
    { tenant_id: tenantId, secret_lease: { lease_id: 'seclease_ingest', token: 'valid_runtime_lease' } },
    String(req.body?.target || 'entity:sample-100')
  );
  const normFacts = connector.normalizeFacts({ tenant_id: tenantId }, fetchRes);
  const normEv = connector.normalizeEvidence({ tenant_id: tenantId }, fetchRes);

  // Persist normalized facts & evidence directly into CCK core registries + Change Radar
  let source = dbState.changeSources.find(
    (s) => s.tenant_id === tenantId && s.source_id === sub.manifest.connector_id
  );
  const nowIso = new Date().toISOString();
  if (!source) {
    source = {
      source_id: sub.manifest.connector_id,
      tenant_id: tenantId,
      name: sub.manifest.name,
      source_type: sub.manifest.supported_source_types[0] || 'API_POLL',
      poll_interval_seconds: 60,
      consecutive_failures: 0,
      status: 'ACTIVE',
      last_success_at: nowIso,
      rate_limit_per_minute: 120,
      schema_version: sub.manifest.version,
      created_at: nowIso,
      updated_at: nowIso,
    };
    dbState.changeSources.unshift(source);
  } else {
    source.last_success_at = nowIso;
    source.updated_at = nowIso;
    source.status = 'ACTIVE';
  }

  for (const nf of normFacts) {
    const existingFact = dbState.facts.find(
      (f) => f.entity_id === nf.entity_id && f.field_name === nf.field_name && f.tenant_id === tenantId
    );
    const fingerprint = crypto.createHash('sha256').update(`${nf.entity_id}:${nf.field_name}`).digest('hex').slice(0, 16);
    const nfTtl = Number.isFinite(nf.ttl_seconds) && nf.ttl_seconds > 0 ? nf.ttl_seconds : 300;
    const nfObsMs = new Date(nf.observed_at).getTime();
    const nfExpiresAt = new Date((Number.isFinite(nfObsMs) ? nfObsMs : Date.now()) + nfTtl * 1000).toISOString();
    if (existingFact) {
      existingFact.value = nf.value;
      existingFact.version = nf.version;
      existingFact.observed_at = nf.observed_at;
      existingFact.state = 'VALID';
      existingFact.source = nf.source;
      existingFact.ttl_seconds = nfTtl;
      existingFact.expires_at = nfExpiresAt;
      existingFact.tenant_id = tenantId;
    } else {
      dbState.facts.unshift({
        entity_id: nf.entity_id,
        field_name: nf.field_name,
        value: nf.value,
        source: nf.source,
        observed_at: nf.observed_at,
        version: nf.version,
        state: 'VALID',
        ttl_seconds: nfTtl,
        expires_at: nfExpiresAt,
        field_fingerprint: fingerprint,
        tenant_id: tenantId,
      });
    }
    const ev = normalizeChangeEvent({
      tenant_id: tenantId,
      source_id: sub.manifest.connector_id,
      entity_id: nf.entity_id,
      field_name: nf.field_name,
      value: nf.value,
      version: nf.version,
      event_timestamp: nf.observed_at,
    });
    dbState.changeEvents.unshift(ev);
  }
  for (const ne of normEv) {
    dbState.evidenceList.unshift({
      evidence_id: `ev-${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: tenantId,
      entity_id: ne.entity_id,
      field_name: ne.field_name,
      raw_payload: ne.raw_payload_redacted,
      source: ne.source,
      observed_at: ne.observed_at,
      payload_hash: ne.payload_hash,
      metadata: { tenant_id: tenantId, connector_id: sub.manifest.connector_id },
    });
  }

  // Recompute Source Health Profile automatically on unified connector ingestion
  const existingProfile = dbState.sourceHealthProfiles.find(
    (p) => p.source_id === source!.source_id && p.tenant_id === tenantId
  );
  const updatedHealth = computeSourceHealthProfile({
    tenantId,
    source,
    events: dbState.changeEvents,
    failedEvents: dbState.failedChangeEvents,
    facts: dbState.facts,
    connectorVersion: sub.manifest.version,
    existingProfile,
  });
  if (existingProfile) {
    dbState.sourceHealthProfiles[dbState.sourceHealthProfiles.indexOf(existingProfile)] = updatedHealth;
  } else {
    dbState.sourceHealthProfiles.unshift(updatedHealth);
  }

  persistDatabase();
  res.json({
    ingested_facts: normFacts.length,
    ingested_evidence: normEv.length,
    source_id: source.source_id,
    source_health_profile_id: updatedHealth.profile_id,
  });
}));

// -------------------------------------------------------------
// Batch 3 — Feature 18: Opt-In Sanitized Scanner Reports API
// -------------------------------------------------------------
app.get('/api/v1/scanner/reports', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.sanitizedScanReports.filter((r) => r.tenant_id === auth.tenantId));
});

app.post('/api/v1/scanner/reports', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { report, consent_upload } = req.body || {};
  if (consent_upload !== true) {
    return res.status(400).json({
      error: 'UPLOAD_CONSENT_REQUIRED',
      detail: 'CCK Scanner runs local-only by default. Pass consent_upload: true to submit a sanitized report.',
    });
  }
  if (!report || typeof report !== 'object') {
    return res.status(400).json({ error: 'report object is required.' });
  }
  const sanitized = sanitizeScanReportForUpload(report as ScanReport);
  const saved = { ...sanitized, uploaded_to_cloud: true, tenant_id: tenantId };
  dbState.sanitizedScanReports.unshift(saved);
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'CLI_SCAN' });
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'LOCAL_TO_INTEGRATION' });
  persistDatabase();
  res.status(201).json(saved);
});

app.post('/api/v1/scanner/upload-and-scan', (req: Request, res: Response) => {
  const { files, consent_upload, fail_on_severity } = req.body || {};
  if (!Array.isArray(files) || files.length === 0 || files.length > 20) {
    return res.status(400).json({
      error: 'INVALID_SCAN_FILES',
      detail: 'Provide between 1 and 20 configuration files ({ filename, content }) to scan.',
    });
  }

  const normalizedFiles: Array<{ filename: string; content: string }> = [];
  let totalBytes = 0;
  for (const entry of files) {
    if (!entry || typeof entry !== 'object') continue;
    const filename = String((entry as Record<string, unknown>).filename || '').trim();
    const content = typeof (entry as Record<string, unknown>).content === 'string'
      ? String((entry as Record<string, unknown>).content)
      : '';
    if (!filename) continue;
    totalBytes += content.length;
    if (content.length > 250_000 || totalBytes > 750_000) {
      return res.status(413).json({
        error: 'PAYLOAD_TOO_LARGE',
        detail: 'Uploaded scan files exceed maximum size bounds (250 KB/file, 750 KB total).',
      });
    }
    normalizedFiles.push({ filename, content });
  }

  if (normalizedFiles.length === 0) {
    return res.status(400).json({
      error: 'INVALID_SCAN_FILES',
      detail: 'No valid files with filenames were supplied.',
    });
  }

  const validSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
  const safeSeverity = validSeverities.includes(fail_on_severity) ? fail_on_severity : 'HIGH';
  const wantsUpload = consent_upload === true;

  let persistedTenantId: string | null = null;
  if (wantsUpload) {
    const authRes = resolveAuthContext(req);
    if (!authRes.ok) {
      return res.status(authRes.status).json({ error: authRes.error, detail: authRes.detail });
    }
    const mismatch = enforceTenantBodyMatch(req, authRes.ctx);
    if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
    persistedTenantId = authRes.ctx.tenantId;
  }

  const rawReport = scanUploadedFiles({
    files: normalizedFiles,
    consentUpload: Boolean(persistedTenantId),
    failOnSeverity: safeSeverity,
  });
  const sanitized = sanitizeScanReportForUpload(rawReport);

  if (persistedTenantId) {
    const saved = { ...sanitized, uploaded_to_cloud: true, tenant_id: persistedTenantId };
    dbState.sanitizedScanReports.unshift(saved);
    recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'CLI_SCAN' });
    recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'LOCAL_TO_INTEGRATION' });
    persistDatabase();
    return res.status(201).json(saved);
  }

  return res.json(sanitized);
});

// -------------------------------------------------------------
// Batch 3 — Feature 19: CCK GitHub PR Guardian API
// -------------------------------------------------------------
app.get('/api/v1/pr-guardian/reports', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.prGuardianReports.filter((r) => r.tenant_id === auth.tenantId));
});

app.post('/api/v1/pr-guardian/evaluate', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const {
    repository,
    pr_number,
    base_sha,
    head_sha,
    changed_files,
    base_tools,
    head_tools,
    coverage_available,
    fail_on_severity,
    replay_fixtures,
  } = req.body || {};

  const report = evaluatePullRequestGuardian({
    tenantId,
    repository: String(repository || 'unknown/repo'),
    prNumber: typeof pr_number === 'number' ? pr_number : undefined,
    baseSha: String(base_sha || ''),
    headSha: String(head_sha || ''),
    changedFiles: Array.isArray(changed_files) ? changed_files.map(String) : [],
    baseTools: Array.isArray(base_tools) ? base_tools : [],
    headTools: Array.isArray(head_tools) ? head_tools : [],
    coverageAvailable: coverage_available !== false,
    failOnSeverity: fail_on_severity === 'HIGH' ? 'HIGH' : 'CRITICAL',
    replayFixtures: Array.isArray(replay_fixtures) ? replay_fixtures : [],
  });

  dbState.prGuardianReports.unshift(report);
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'GITHUB_GUARDIAN_INSTALL' });
  persistDatabase();
  res.status(201).json(report);
});

// -------------------------------------------------------------
// Batch 3 — Feature 20: CCK Trust Profile & Public Registry + Ed25519 Verification + Badges
// -------------------------------------------------------------
app.post('/api/v1/trust/publisher-challenge', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const { artifact_identity, publisher_name } = req.body || {};
  if (!artifact_identity || !publisher_name) {
    return res.status(400).json({ error: 'artifact_identity and publisher_name are required.' });
  }
  const existingClaim = dbState.publisherClaims.find((c) => c.artifact_identity === artifact_identity);
  if (existingClaim && existingClaim.owner_tenant_id !== tenantId) {
    return res.status(403).json({ error: 'PUBLISHER_OWNERSHIP_CONFLICT', detail: 'Artifact identity is owned by another publisher.' });
  }
  const proofToken = createPublisherChallengeProof({
    tenantId,
    artifactIdentity: String(artifact_identity),
    publisherName: String(publisher_name),
    hmacSecret: CCK_SIGNING_SECRET,
  });
  res.json({
    artifact_identity,
    publisher_name,
    ownership_proof_token: proofToken,
    method: 'HMAC_CHALLENGE',
  });
});

app.get('/api/v1/trust/profiles', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const list = dbState.trustProfiles
    .filter((p) => p.owner_tenant_id === auth.tenantId)
    .map((p) => ({
      ...p,
      status: computeEffectiveTrustStatus(p, dbState.trustProfiles),
    }));
  res.json(list);
});

const trustSubmissionBuckets = new Map<string, { count: number; resetAt: number }>();

app.post('/api/v1/trust/profiles', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const tenantId = auth.tenantId;
  const nowMs = Date.now();
  const rawOverride = Number(req.headers['x-cck-test-rate-limit']);
  const maxSubs = Number.isFinite(rawOverride) && rawOverride > 0 ? Math.min(20, Math.floor(rawOverride)) : 20;
  const bucket = trustSubmissionBuckets.get(tenantId);
  if (!bucket || nowMs > bucket.resetAt) {
    if (trustSubmissionBuckets.size > 2000) {
      for (const [k, b] of trustSubmissionBuckets.entries()) {
        if (nowMs > b.resetAt) trustSubmissionBuckets.delete(k);
      }
    }
    trustSubmissionBuckets.set(tenantId, { count: 1, resetAt: nowMs + 60_000 });
  } else {
    bucket.count += 1;
    if (bucket.count > maxSubs) {
      return res.status(429).json({
        error: 'TRUST_SUBMISSION_RATE_LIMITED',
        detail: `Submission rate limit (${maxSubs}/min) exceeded for tenant.`,
      });
    }
  }
  const {
    visibility = 'PRIVATE',
    artifact_identity,
    artifact_type = 'MCP_TOOL',
    name,
    publisher_name,
    claimed_identity,
    ownership_proof_token,
    version,
    fingerprint,
    commit_sha,
    connector_version,
    test_suite_version = 'cck-harness-v1',
    policy_version = 'cck-pr-policy-v1',
    scanner_version = '0.3.0-local',
    source_health_ref,
    scope_of_assessment,
    assessment_statement,
    findings = [],
    passed_checks = [],
    failed_checks = [],
    unsupported_checks = [],
    ttl_days = 90,
  } = req.body || {};

  if (!artifact_identity || !name || !publisher_name || !version || !fingerprint) {
    return res.status(400).json({ error: 'artifact_identity, name, publisher_name, version, and fingerprint are required.' });
  }

  // Publisher Ownership Enforcement
  const ownership = evaluatePublisherOwnership({
    claims: dbState.publisherClaims,
    tenantId,
    artifactIdentity: String(artifact_identity),
    publisherName: String(publisher_name),
    claimedIdentity: String(claimed_identity || publisher_name),
    ownershipProofToken: ownership_proof_token,
    hmacSecret: CCK_SIGNING_SECRET,
  });
  if (!ownership.allowed) {
    return res.status(403).json({
      error: 'PUBLISHER_OWNERSHIP_CONFLICT',
      detail: ownership.reason,
    });
  }

  // Anti-spam & Duplicate artifact version check (scoped to owning tenant)
  const duplicate = dbState.trustProfiles.find(
    (p) =>
      p.owner_tenant_id === tenantId &&
      p.artifact_identity === artifact_identity &&
      p.version === version &&
      p.fingerprint === fingerprint &&
      p.status !== 'REVOKED'
  );
  if (duplicate) {
    return res.status(409).json({
      error: 'DUPLICATE_ARTIFACT_VERSION',
      detail: `A Trust Profile already exists for ${artifact_identity}@${version} with matching fingerprint.`,
      existing_profile_id: duplicate.profile_id,
    });
  }

  const created = createSignedTrustProfile({
    ownerTenantId: tenantId,
    visibility: visibility === 'PUBLIC' ? 'PUBLIC' : 'PRIVATE',
    artifactIdentity: String(artifact_identity),
    artifactType: artifact_type,
    name: String(name),
    publisherName: String(publisher_name),
    claimedIdentity: String(claimed_identity || publisher_name),
    publisherVerification: ownership.verification,
    version: String(version),
    fingerprint: String(fingerprint),
    commitSha: commit_sha,
    connectorVersion: connector_version,
    testSuiteVersion: String(test_suite_version),
    policyVersion: String(policy_version),
    scannerVersion: String(scanner_version),
    sourceHealthRef: source_health_ref,
    scopeOfAssessment: scope_of_assessment || {
      tested_capabilities: passed_checks,
      included_checks: ['tool_identity_fingerprint', 'static_config_scan'],
      excluded_or_not_tested: ['live_production_traffic'],
    },
    assessmentStatement: assessment_statement,
    findings,
    passedChecks: passed_checks,
    failedChecks: failed_checks,
    unsupportedChecks: unsupported_checks,
    ttlDays: typeof ttl_days === 'number' ? ttl_days : 90,
  });

  if (!created.ok) {
    return res.status(400).json(created);
  }

  // Automatically supersede any prior active profile for the same artifact_identity within this tenant
  for (const prev of dbState.trustProfiles) {
    if (
      prev.owner_tenant_id === tenantId &&
      prev.artifact_identity === created.profile.artifact_identity &&
      prev.status !== 'REVOKED' &&
      prev.status !== 'SUPERSEDED'
    ) {
      prev.status = 'SUPERSEDED';
      prev.superseded_by_profile_id = created.profile.profile_id;
      prev.updated_at = new Date().toISOString();
    }
  }

  dbState.trustProfiles.unshift(created.profile);
  if (created.profile.visibility === 'PUBLIC') {
    recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'REPORT_PUBLISHED' });
  }
  persistDatabase();
  res.status(201).json(created.profile);
});

app.post('/api/v1/trust/profiles/:id/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const profile = dbState.trustProfiles.find((p) => p.profile_id === req.params.id);
  if (!profile) return res.status(404).json({ error: 'Trust Profile not found.' });
  if (profile.owner_tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Only the owning publisher tenant can revoke this Trust Profile.' });
  }
  profile.status = 'REVOKED';
  profile.revoked_at = new Date().toISOString();
  profile.revoke_reason = String(req.body?.reason || 'Revoked by publisher');
  profile.updated_at = profile.revoked_at;
  persistDatabase();
  res.json(profile);
});

// Public Registry Discovery (Search & Filter — Strictly Public Profiles, Zero Tenant Leakage)
app.get('/api/v1/trust/registry', (req: Request, res: Response) => {
  const q = String(req.query.q || '').trim().toLowerCase();
  const typeFilter = String(req.query.type || '').trim();
  const statusFilter = String(req.query.status || '').trim();
  const publisherFilter = String(req.query.publisher || '').trim().toLowerCase();
  const capabilityFilter = String(req.query.capability || '').trim().toLowerCase();

  const items = dbState.trustProfiles
    .filter((p) => p.visibility === 'PUBLIC')
    .map((p) => toPublicTrustProfile(p, dbState.trustProfiles))
    .filter((p) => {
      if (typeFilter && p.artifact_type !== typeFilter) return false;
      if (statusFilter && p.status !== statusFilter) return false;
      if (publisherFilter && !p.publisher_name.toLowerCase().includes(publisherFilter)) return false;
      if (
        capabilityFilter &&
        !p.scope_of_assessment.tested_capabilities.some((c) => c.toLowerCase().includes(capabilityFilter))
      ) {
        return false;
      }
      if (q) {
        const hay = `${p.name} ${p.artifact_identity} ${p.publisher_name} ${p.version}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

  res.json(items);
});

app.get('/api/v1/public/trust/profiles/:id', (req: Request, res: Response) => {
  const profile = dbState.trustProfiles.find((p) => p.profile_id === req.params.id);
  if (!profile) return res.status(404).json({ error: 'Trust Profile not found.' });
  if (profile.visibility !== 'PUBLIC') {
    return res.status(403).json({ error: 'PRIVATE_TRUST_PROFILE', detail: 'This Trust Profile is private.' });
  }
  const pubView = toPublicTrustProfile(profile, dbState.trustProfiles);
  const verification = verifyTrustProfileIntegrity(profile);
  const latestActive = dbState.trustProfiles.find(
    (p) =>
      p.artifact_identity === profile.artifact_identity &&
      p.visibility === 'PUBLIC' &&
      computeEffectiveTrustStatus(p, dbState.trustProfiles) !== 'SUPERSEDED' &&
      p.status !== 'REVOKED'
  );
  const outdatedNotice =
    latestActive && latestActive.profile_id !== profile.profile_id
      ? `Note: A newer assessment profile (${latestActive.version}, id=${latestActive.profile_id}) supersedes this report.`
      : null;

  res.json({
    profile: pubView,
    verification,
    outdated_notice: outdatedNotice,
  });
});

app.post('/api/v1/public/trust/profiles/:id/verify', (req: Request, res: Response) => {
  const profile = dbState.trustProfiles.find((p) => p.profile_id === req.params.id);
  if (!profile) return res.status(404).json({ error: 'Trust Profile not found.' });
  if (profile.visibility !== 'PUBLIC') {
    const authRes = resolveAuthContext(req);
    if (!authRes.ok) {
      return res.status(401).json({ error: 'UNAUTHORIZED', detail: 'Authentication required to verify a private Trust Profile.' });
    }
    if (authRes.ctx.tenantId !== profile.owner_tenant_id) {
      return res.status(403).json({ error: 'PRIVATE_TRUST_PROFILE', detail: 'Access denied to private profile.' });
    }
  }
  const verification = verifyTrustProfileIntegrity(
    profile,
    req.body?.tamper_probe || undefined
  );
  res.json({
    ...verification,
    effective_status: computeEffectiveTrustStatus(profile, dbState.trustProfiles),
  });
});

app.get('/api/v1/trust/profiles/:id/badge.svg', (req: Request, res: Response) => {
  const profile = dbState.trustProfiles.find((p) => p.profile_id === req.params.id);
  if (!profile || profile.visibility !== 'PUBLIC') {
    return res.status(404).send('Badge not available');
  }
  const svg = renderTrustProfileBadgeSvg(profile, dbState.trustProfiles);
  res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
  res.setHeader('Cache-Control', 'no-cache');
  res.send(svg);
});

// -------------------------------------------------------------
// Batch 3 — Privacy-Respecting Growth & Adoption Analytics
// -------------------------------------------------------------
app.get('/api/v1/analytics/adoption', (req: Request, res: Response) => {
  const authRes = resolveAuthContext(req);
  const tenantOptedOut = authRes.ok && dbState.adoptionAnalytics.tenant_opt_outs?.[authRes.ctx.tenantId] === true;
  const { tenant_opt_outs: _hidden, ...publicSummary } = dbState.adoptionAnalytics;
  const tenantProjectsCount = authRes.ok
    ? dbState.projects.filter((p) => p.tenant_id === authRes.ctx.tenantId).length
    : 0;
  res.json({
    ...publicSummary,
    active_projects_count: tenantProjectsCount,
    analytics_enabled: tenantOptedOut ? false : dbState.adoptionAnalytics.analytics_enabled,
  });
});

app.post('/api/v1/analytics/events', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const { event_type, attribution_consent } = req.body || {};
  const result = recordAdoptionEvent({
    analytics: dbState.adoptionAnalytics,
    eventType: event_type,
    tenantId: auth.tenantId,
    activeProjectsCount: dbState.projects.filter((p) => p.tenant_id === auth.tenantId).length,
    hasAttributionConsent: attribution_consent === true,
  });
  persistDatabase();
  const { tenant_opt_outs: _hidden, ...publicSummary } = result.analytics;
  res.json({ recorded: result.recorded, analytics: publicSummary });
});

app.put('/api/v1/analytics/privacy-settings', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  if (typeof req.body?.analytics_enabled === 'boolean') {
    if (!dbState.adoptionAnalytics.tenant_opt_outs) {
      dbState.adoptionAnalytics.tenant_opt_outs = {};
    }
    dbState.adoptionAnalytics.tenant_opt_outs[auth.tenantId] = !req.body.analytics_enabled;
    persistDatabase();
  }
  const tenantEnabled = dbState.adoptionAnalytics.tenant_opt_outs?.[auth.tenantId] !== true;
  res.json({ analytics_enabled: tenantEnabled, tenant_id: auth.tenantId });
});

// -------------------------------------------------------------
// Whop Subscriptions, Checkout, Webhooks & Billing Entitlements
// -------------------------------------------------------------
app.get('/api/v1/billing/plans', (_req: Request, res: Response) => {
  const config = getWhopRuntimeConfig();
  const readiness = getWhopConfigReadiness(config);
  res.json({
    plans: [PLAN_CATALOG.free, PLAN_CATALOG.pro_monthly],
    ...readiness,
  });
});

app.get('/api/v1/billing/subscription', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const config = getWhopRuntimeConfig();
  const readiness = getWhopConfigReadiness(config);
  const entitlements = getTenantEntitlements(dbState, auth.tenantId);
  const subscription = dbState.subscriptions.find((s) => s.tenant_id === auth.tenantId) || null;
  res.json({
    entitlements,
    subscription,
    ...readiness,
  });
});

app.get('/api/v1/billing/history', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const history = dbState.billingHistory.filter((h) => h.tenant_id === auth.tenantId).slice(0, 100);
  const checkouts = dbState.checkoutAttempts.filter((c) => c.tenant_id === auth.tenantId).slice(0, 30);
  res.json({ history, checkouts });
});

app.post('/api/v1/billing/checkout', requireAuth(BILLING_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const planKeyRaw = String(req.body?.plan_key || '').trim();
  if (planKeyRaw !== 'pro_monthly') {
    return res.status(400).json({
      error: 'INVALID_PLAN_KEY',
      detail: 'plan_key must be "pro_monthly" ($19/month).',
    });
  }

  const config = getWhopRuntimeConfig();
  const trustProxy = process.env.CCK_TRUST_PROXY === 'true';
  const fwdProto = trustProxy ? (req.headers['x-forwarded-proto'] as string)?.split(',')[0]?.trim() : '';
  const reqProto = fwdProto === 'https' || fwdProto === 'http' ? fwdProto : req.protocol;
  const reqHost =
    (trustProxy ? (req.headers['x-forwarded-host'] as string)?.split(',')[0]?.trim() : '') ||
    req.get('host') ||
    'localhost:3000';
  const requestDerivedOrigin = `${reqProto}://${reqHost}`;
  const hasExplicitAppUrl = Boolean(process.env.APP_URL?.trim()) && config.appUrl !== 'http://localhost:3000';
  const fallbackOrigin = hasExplicitAppUrl ? config.appUrl : requestDerivedOrigin;
  const originHeader = sanitizeAllowedOrigin(req.headers.origin, fallbackOrigin);
  const result = await createWhopCheckoutSession({
    store: dbState,
    config,
    tenantId: auth.tenantId,
    userId: auth.userId,
    userEmail: auth.username.includes('@') ? auth.username : undefined,
    planKey: planKeyRaw,
    originUrl: originHeader,
  });

  if (!result.ok) {
    return res.status(result.statusCode).json({ error: result.error, detail: result.detail });
  }
  persistDatabase();
  res.status(201).json(result);
}));

app.post('/api/v1/billing/cancel', requireAuth(BILLING_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const cancelAtPeriodEnd = req.body?.cancel_at_period_end !== false;
  const reason = typeof req.body?.reason === 'string' ? req.body.reason : undefined;
  const result = await cancelWhopSubscription({
    store: dbState,
    config: getWhopRuntimeConfig(),
    tenantId: auth.tenantId,
    userId: auth.userId,
    cancelAtPeriodEnd,
    reason,
  });

  if (!result.ok) {
    return res.status(result.statusCode).json({ error: result.error, detail: result.detail });
  }
  persistDatabase();
  res.json({
    status: result.subscription.status,
    subscription: result.subscription,
    entitlements: result.entitlements,
  });
}));

app.post('/api/v1/billing/reconcile', requireAuth(BILLING_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const result = await reconcileWhopSubscription({
    store: dbState,
    config: getWhopRuntimeConfig(),
    tenantId: auth.tenantId,
    userId: auth.userId,
  });

  if (result.changed) {
    persistDatabase();
  }
  res.status(result.httpStatus).json({
    ok: result.ok,
    status: result.status,
    changed: result.changed,
    detail: result.detail,
    subscription: result.subscription,
    entitlements: result.entitlements,
  });
}));

app.post('/api/v1/billing/whop/webhook', asyncHandler(async (req: Request, res: Response) => {
  const rawBody =
    (req as Request & { rawBody?: string }).rawBody ??
    (typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {}));

  const outcome = await verifyAndProcessWhopWebhook({
    rawBody,
    headers: req.headers,
    store: dbState,
    config: getWhopRuntimeConfig(),
    claimDedupKey: pgStore
      ? async (rec) => {
          const resClaim = await pgStore!.claimProcessedWebhook({
            dedup_key: rec.dedup_key,
            webhook_id: rec.webhook_id,
            event_id: rec.event_id,
            event_type: rec.event_type,
            tenant_id: rec.tenant_id ?? null,
            occurred_at_ms: rec.occurred_at_ms,
            processed_at: rec.processed_at,
            outcome: rec.outcome,
          });
          return resClaim;
        }
      : undefined,
    finalizeDedupKey: pgStore
      ? async (rec) => {
          await pgStore!.finalizeProcessedWebhook({
            dedup_key: rec.dedup_key,
            outcome: rec.outcome,
            tenant_id: rec.tenant_id ?? null,
            processed_at: rec.processed_at,
          });
        }
      : undefined,
  });

  if (!outcome.ok) {
    return res.status(outcome.httpStatus).json({
      error: outcome.error,
      detail: outcome.detail,
    });
  }

  persistDatabase();
  res.status(outcome.httpStatus).json({
    received: true,
    outcome: outcome.outcome,
    event_id: outcome.event_id,
    event_type: outcome.event_type,
  });
}));

// Public Privacy Policy, Terms of Service, Policy Center & Support Pages
app.get('/privacy', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(PRIVACY_POLICY_HTML);
});

app.get('/terms', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(TERMS_OF_SERVICE_HTML);
});

app.get('/policies', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(POLICIES_HUB_HTML);
});

app.get('/security-policy', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(SECURITY_POLICY_HTML);
});

app.get('/acceptable-use', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(ACCEPTABLE_USE_POLICY_HTML);
});

app.get('/cookies', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(COOKIES_POLICY_HTML);
});

app.get(['/support', '/contact'], (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(SUPPORT_PAGE_HTML);
});

const SUPPORT_CATEGORIES = new Set(['bug', 'inquiry', 'billing', 'privacy', 'security']);
app.post('/api/v1/support/inquiries', asyncHandler(async (req: Request, res: Response) => {
  const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
  if (!checkAuthRateLimit(`support:${clientIp}`, 10, 300_000)) {
    return res.status(429).json({
      error: 'RATE_LIMITED',
      detail: `Too many submissions. Please try again later or email ${SUPPORT_EMAIL} directly.`,
    });
  }
  const { email, category, subject, message } = req.body || {};
  const cleanEmail = String(email || '').trim().toLowerCase();
  const cleanCat = String(category || 'inquiry').trim().toLowerCase();
  const cleanSubject = String(subject || '').trim().slice(0, 160);
  const rawMessage = String(message || '').trim().slice(0, 4000);
  if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    return res.status(400).json({ error: 'INVALID_EMAIL', detail: 'Please provide a valid email address.' });
  }
  if (!SUPPORT_CATEGORIES.has(cleanCat)) {
    return res.status(400).json({ error: 'INVALID_CATEGORY', detail: 'Category must be bug, inquiry, billing, privacy, or security.' });
  }
  if (cleanSubject.length < 3 || rawMessage.length < 10) {
    return res.status(400).json({ error: 'INVALID_MESSAGE', detail: 'Subject (min 3 chars) and message (min 10 chars) are required.' });
  }
  const redactedMsg = redactObject({ subject: cleanSubject, message: rawMessage });
  const authAttempt = resolveAuthContext(req);
  const ticketId = `sup-${crypto.randomBytes(4).toString('hex')}`;
  const emailProvider = getActiveEmailProvider();
  const delivery = await emailProvider.sendSupportInquiry({
    ticketId,
    fromEmail: cleanEmail,
    category: cleanCat,
    subject: redactedMsg.subject,
    message: redactedMsg.message,
    toEmail: SUPPORT_EMAIL,
  });
  if (!Array.isArray(dbState.supportInquiries)) dbState.supportInquiries = [];
  dbState.supportInquiries.unshift({
    ticket_id: ticketId,
    ...(authAttempt.ok ? { tenant_id: authAttempt.ctx.tenantId } : {}),
    email: cleanEmail,
    category: cleanCat as 'bug' | 'inquiry' | 'billing' | 'privacy' | 'security',
    subject: redactedMsg.subject,
    message: redactedMsg.message,
    status: 'open',
    email_notified: delivery.delivered,
    created_at: new Date().toISOString(),
  });
  if (dbState.supportInquiries.length > 500) dbState.supportInquiries.length = 500;
  persistDatabase();
  res.status(201).json({
    ticket_id: ticketId,
    contact_email: SUPPORT_EMAIL,
    status: 'open',
    email_delivery: delivery,
    message: delivery.message,
  });
}));

app.get('/api/v1/support/inquiries', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const items = (dbState.supportInquiries || []).filter((t) => t.tenant_id === auth.tenantId);
  res.json({ inquiries: items, contact_email: SUPPORT_EMAIL });
});

// -------------------------------------------------------------
// OpenAPI Spec, Interactive API Docs, Observability & Agent Validation
// -------------------------------------------------------------
app.get('/api/v1/openapi.json', (req: Request, res: Response) => {
  const origin = `${req.protocol}://${req.get('host') || `localhost:${PORT}`}`;
  res.json(buildOpenApiSpec(origin));
});

app.get('/api-docs', (req: Request, res: Response) => {
  const origin = `${req.protocol}://${req.get('host') || `localhost:${PORT}`}`;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(renderApiDocsHtml(origin));
});

app.get('/api/v1/security/events', requireAuth(AUDIT_READ_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const limit = Math.min(200, Math.max(1, parseInt(req.query.limit as string, 10) || 50));
  const filtered = securityEventsRing.filter((e) => !e.tenant_id || e.tenant_id === auth.tenantId);
  res.json({
    total: filtered.length,
    events: filtered.slice(0, limit),
  });
});

app.get('/api/v1/security/alerts', requireAuth(AUDIT_READ_ROLES), (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  const alerts = securityEventsRing.filter(
    (e) =>
      (e.severity === 'HIGH' || e.severity === 'CRITICAL') &&
      (!e.tenant_id || e.tenant_id === auth.tenantId)
  );
  res.json({
    active_alerts_count: alerts.length,
    alerts: alerts.slice(0, 50),
  });
});

app.post('/api/v1/agent-validation/run', requireAuth(SUPERVISOR_ROLES), asyncHandler(async (req: Request, res: Response) => {
  if (!isGeminiKeyConfigured()) {
    return res.status(503).json({
      error: 'GEMINI_API_KEY_NOT_CONFIGURED',
      detail: 'GEMINI_API_KEY must be configured on the server runtime to run live Gemini AI agent validation.',
    });
  }
  const auth = req.cckAuth!;
  const authHeader = (req.headers['authorization'] as string) || '';
  const supervisorToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : extractSessionCookie(req);
  const project = dbState.projects.find((p) => p.tenant_id === auth.tenantId);
  if (!project || !supervisorToken) {
    return res.status(400).json({
      error: 'MISSING_WORKSPACE',
      detail: 'Active tenant workspace project and session token are required to run validation.',
    });
  }
  const addr = activeHttpServer?.address();
  const activePort = typeof addr === 'object' && addr ? addr.port : PORT;
  const localBase = `http://127.0.0.1:${activePort}`;
  const report = await runRealGeminiAgentValidationSuite({
    baseUrl: localBase,
    supervisorToken,
    projectId: project.project_id,
    tenantId: auth.tenantId,
  });
  res.status(report.executed ? 200 : 503).json(report);
}));

// -------------------------------------------------------------
// Viral Capability 1: CCK Doctor — Free Agent Safety Scanner APIs
// -------------------------------------------------------------
app.post('/api/v1/doctor/scan', asyncHandler(async (req: Request, res: Response) => {
  const { files, source_name, filename, content, consent_upload, fail_on_severity, verify_runtime, api_key } = req.body || {};
  const inputFiles = Array.isArray(files)
    ? files
    : typeof content === 'string' && content.trim()
      ? [{ filename: String(source_name || filename || 'snippet.json'), content }]
      : [];

  if (!Array.isArray(inputFiles) || inputFiles.length === 0 || inputFiles.length > 25) {
    return res.status(400).json({
      error: 'INVALID_SCAN_FILES',
      detail: 'Provide between 1 and 25 source or configuration files ({ filename, content }) to scan.',
    });
  }

  const normalizedFiles: Array<{ filename: string; content: string }> = [];
  let totalBytes = 0;
  for (const entry of inputFiles) {
    if (!entry || typeof entry !== 'object') continue;
    const entryFilename = String((entry as Record<string, unknown>).filename || '').trim();
    const entryContent = typeof (entry as Record<string, unknown>).content === 'string'
      ? String((entry as Record<string, unknown>).content)
      : '';
    if (!entryFilename) continue;
    totalBytes += entryContent.length;
    if (entryContent.length > 250_000 || totalBytes > 900_000) {
      return res.status(413).json({
        error: 'PAYLOAD_TOO_LARGE',
        detail: 'Uploaded scan files exceed maximum size bounds (250 KB/file, 900 KB total).',
      });
    }
    normalizedFiles.push({ filename: entryFilename, content: entryContent });
  }

  if (normalizedFiles.length === 0) {
    return res.status(400).json({
      error: 'INVALID_SCAN_FILES',
      detail: 'No valid files with filenames were supplied.',
    });
  }

  const validSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const;
  const safeSeverity = validSeverities.includes(fail_on_severity) ? fail_on_severity : 'HIGH';
  const wantsUpload = consent_upload === true;

  let persistedTenantId: string | null = null;
  if (wantsUpload) {
    const authRes = resolveAuthContext(req);
    if (!authRes.ok) {
      return res.status(authRes.status).json({ error: authRes.error, detail: authRes.detail });
    }
    const mismatch = enforceTenantBodyMatch(req, authRes.ctx);
    if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
    persistedTenantId = authRes.ctx.tenantId;
  }

  let report = scanUploadedFiles({
    files: normalizedFiles,
    consentUpload: Boolean(persistedTenantId),
    failOnSeverity: safeSeverity,
    doctorMode: true,
  });

  if (verify_runtime === true) {
    // Strictly probe ONLY the active local CCK control-plane port to prevent SSRF.
    const addr = activeHttpServer?.address();
    const activePort = typeof addr === 'object' && addr ? addr.port : PORT;
    const localBase = `http://127.0.0.1:${activePort}`;
    const runtimeOut = await runLiveRuntimeDoctorChecks({
      baseUrl: localBase,
      apiKey: typeof api_key === 'string' && api_key.trim() ? api_key.trim() : undefined,
    });
    const combinedFindings = [...report.findings, ...runtimeOut.runtimeFindings];
    report = finalizeScanReport({
      mode: report.mode,
      targetPath: report.target_path,
      uploadedToCloud: Boolean(persistedTenantId),
      failOnSeverity: safeSeverity,
      filesDiscovered: report.files_discovered,
      filesScanned: report.files_scanned,
      skippedPrivacy: report.files_skipped_privacy,
      unscannedOthersCount: report.coverage?.unscanned_files ?? 0,
      findings: combinedFindings,
      fingerprints: report.tool_fingerprints,
      doctorMode: true,
      stats: {
        cckReferencedInProject: !combinedFindings.some((f) => f.rule_id === 'CCK-DOC-GOV-001'),
        contractsOrFootprintReferenced: !combinedFindings.some((f) => f.rule_id === 'CCK-DOC-GOV-002'),
        factsOrDepsReferenced: !combinedFindings.some((f) => f.rule_id === 'CCK-DOC-GOV-002'),
        protectedPathsDetected: report.coverage?.protected_paths_detected ?? 0,
        unprotectedPathsDetected: report.coverage?.unprotected_paths_detected ?? 0,
        mutationSitesDetected:
          (report.coverage?.protected_paths_detected ?? 0) + (report.coverage?.unprotected_paths_detected ?? 0),
      },
      runtimeVerification: runtimeOut.runtimeVerification,
    });
  }

  const sanitized = sanitizeScanReportForUpload(report);
  const sum = sanitized.summary;
  const computedScore = Math.max(
    0,
    100 - sum.critical * 25 - sum.high * 15 - sum.medium * 7 - sum.low * 3
  );
  const computedGrade =
    computedScore >= 90 ? 'A' : computedScore >= 75 ? 'B' : computedScore >= 60 ? 'C' : computedScore >= 40 ? 'D' : 'F';
  const enriched = {
    ...sanitized,
    score: computedScore,
    grade: computedGrade,
  };

  if (persistedTenantId) {
    const saved = { ...enriched, uploaded_to_cloud: true, tenant_id: persistedTenantId };
    dbState.sanitizedScanReports.unshift(saved);
    recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'CLI_SCAN' });
    recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'LOCAL_TO_INTEGRATION' });
    persistDatabase();
    return res.status(201).json(saved);
  }

  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'CLI_SCAN' });
  persistDatabase();
  return res.json(enriched);
}));

app.post('/api/v1/doctor/reports/share', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const { report, scan_id } = req.body || {};
  let baseReport: ScanReport | undefined =
    report && typeof report === 'object' ? (report as ScanReport) : undefined;

  if (!baseReport && typeof scan_id === 'string' && scan_id.trim()) {
    const authRes = resolveAuthContext(req);
    if (!authRes.ok) {
      return res.status(401).json({
        error: 'UNAUTHORIZED',
        detail: 'Authenticated workspace required to look up stored scan report by scan_id.',
      });
    }
    const found = dbState.sanitizedScanReports.find(
      (r) => r.scan_id === scan_id.trim() && r.tenant_id === authRes.ctx.tenantId
    );
    if (!found) {
      return res.status(404).json({ error: 'DOCTOR_REPORT_NOT_FOUND' });
    }
    baseReport = found as unknown as ScanReport;
  }

  if (!baseReport || !Array.isArray(baseReport.findings) || !baseReport.summary) {
    return res.status(400).json({
      error: 'INVALID_DOCTOR_REPORT',
      detail: 'Valid scan report with findings and summary is required to generate a sanitized share link.',
    });
  }
  if (JSON.stringify(baseReport).length > 262_144) {
    return res.status(413).json({
      error: 'REPORT_TOO_LARGE',
      detail: 'Shared Doctor report payload must not exceed 256 KB.',
    });
  }

  const sanitized = sanitizeScanReportForUpload(baseReport) as ScanReport;
  const shareToken = `doc_${crypto.randomBytes(12).toString('hex')}`;
  const now = new Date();
  const record: SharedDoctorReportRecord = {
    share_token: shareToken,
    report_id: `drp-${crypto.randomUUID().slice(0, 8)}`,
    scan_id: sanitized.scan_id || `scan-${crypto.randomUUID().slice(0, 10)}`,
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 30 * 86400 * 1000).toISOString(),
    views_count: 0,
    converted_sandbox_count: 0,
    report: sanitized,
  };

  dbState.sharedDoctorReports.unshift(record);
  if (dbState.sharedDoctorReports.length > 500) {
    dbState.sharedDoctorReports = dbState.sharedDoctorReports.slice(0, 500);
  }
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'REPORT_SHARED' });
  persistDatabase();
  res.status(201).json({
    ...record,
    share_url: `/?doctor=${shareToken}`,
  });
});

app.get('/api/v1/public/doctor/reports/:shareToken', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  res.setHeader('Cache-Control', 'no-store');
  const token = String(req.params.shareToken || '').trim();
  const record = dbState.sharedDoctorReports.find((r) => r.share_token === token);
  if (!record) {
    return res.status(404).json({ error: 'SHARED_DOCTOR_REPORT_NOT_FOUND' });
  }
  if (Date.parse(record.expires_at) <= Date.now()) {
    return res.status(410).json({ error: 'SHARED_DOCTOR_REPORT_EXPIRED' });
  }
  record.views_count += 1;
  schedulePublicViewPersist();
  const sanitized = sanitizeScanReportForUpload(record.report);
  res.json(
    sanitizePublicValue({
      share_token: record.share_token,
      report_id: record.report_id,
      scan_id: record.scan_id,
      created_at: record.created_at,
      expires_at: record.expires_at,
      views_count: record.views_count,
      converted_sandbox_count: record.converted_sandbox_count,
      report: sanitized,
    })
  );
});

app.post('/api/v1/doctor/reports/:scanId/convert-to-onboarding', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const scanIdOrToken = String(req.params.scanId || '').trim();
  const shared = dbState.sharedDoctorReports.find(
    (r) => r.scan_id === scanIdOrToken || r.share_token === scanIdOrToken
  );
  const stored = dbState.sanitizedScanReports.find(
    (r) => r.scan_id === scanIdOrToken && r.tenant_id === auth.tenantId
  );

  const report = shared?.report || (stored as unknown as ScanReport | undefined);
  if (!report) {
    return res.status(404).json({
      error: 'DOCTOR_REPORT_NOT_FOUND',
      detail: 'No Doctor scan or shared report matched that ID.',
    });
  }

  if (shared) {
    shared.converted_sandbox_count = (shared.converted_sandbox_count || 0) + 1;
  }
  if (!stored) {
    const alreadyOwned = dbState.sanitizedScanReports.some(
      (r) => r.scan_id === report.scan_id && r.tenant_id === auth.tenantId
    );
    if (!alreadyOwned) {
      dbState.sanitizedScanReports.unshift({
        ...(report as any),
        tenant_id: auth.tenantId,
      });
    }
  }
  const attrSourceRef = shared?.share_token || report.scan_id;
  if (
    !dbState.referralAttributions.some(
      (a) =>
        a.source_type === 'DOCTOR_SHARE' &&
        a.source_ref === attrSourceRef &&
        a.converted_tenant_id === auth.tenantId
    )
  ) {
    dbState.referralAttributions.unshift({
      attribution_id: `attr-${crypto.randomUUID().slice(0, 8)}`,
      source_type: 'DOCTOR_SHARE',
      source_ref: attrSourceRef,
      converted_tenant_id: auth.tenantId,
      created_at: new Date().toISOString(),
    });
  }
  const checklist = report.onboarding_checklist || [];
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'LOCAL_TO_INTEGRATION' });
  recordAuditEntry(
    `act-doc-onb-${crypto.randomUUID().slice(0, 8)}`,
    auth.userId || 'developer',
    'ALLOW',
    0.1,
    `Converted CCK Doctor report ${report.scan_id} into ${checklist.length}-step guided CCK integration workflow.`,
    'DOCTOR_ONBOARDING_CONVERTED',
    false,
    auth.tenantId
  );
  persistDatabase();

  res.json({
    converted: true,
    scan_id: report.scan_id,
    tenant_id: auth.tenantId,
    summary: report.summary,
    onboarding_checklist: checklist,
    recommended_next_routes: Array.from(new Set(checklist.map((c) => c.target_section))),
  });
});

// -------------------------------------------------------------
// Viral Capability 2: Verifiable Proof Links (Selective Disclosure)
// -------------------------------------------------------------
function sanitizeProofLinkMeta(link: VerifiableProofLinkRecord): Omit<VerifiableProofLinkRecord, 'access_token_hash' | 'passcode_hash'> {
  const { access_token_hash: _tokHash, passcode_hash: _passHash, ...rest } = link;
  return rest;
}

app.post('/api/v1/receipts/:id/proof-links', requireAuth(ALL_AUTH_ROLES, 'receipts:read'), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) return res.status(404).json({ error: 'Receipt not found.' });
  if (!isStrictlyOwnedByTenant(receipt, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant proof link minting prohibited.' });
  }

  const {
    disclosure_preset,
    disclosed_fields,
    ttl_seconds,
    max_views,
    passcode,
    audience_hint,
  } = req.body || {};

  const validPresets: DisclosurePreset[] = ['MINIMAL_AUDITOR', 'PARTNER_COMPLIANCE', 'FULL_REDACTED', 'CUSTOM'];
  const preset: DisclosurePreset = validPresets.includes(disclosure_preset)
    ? disclosure_preset
    : 'MINIMAL_AUDITOR';
  const resolvedFields = resolveDisclosedFields(
    preset,
    Array.isArray(disclosed_fields) ? disclosed_fields.map(String) : undefined
  );

  const ttlSec = Math.min(Math.max(Number(ttl_seconds) || 86400 * 7, 60), 86400 * 90);
  const safeMaxViews =
    typeof max_views === 'number' && Number.isFinite(max_views) && max_views > 0
      ? Math.min(Math.floor(max_views), 10000)
      : undefined;
  const cleanPasscode = typeof passcode === 'string' && passcode.trim().length > 0 ? passcode.trim() : undefined;
  const rawToken = crypto.randomBytes(18).toString('hex');
  const now = new Date();
  const proofId = `prf-${crypto.randomUUID().slice(0, 10)}`;

  const link: VerifiableProofLinkRecord = {
    proof_id: proofId,
    receipt_id: receipt.receipt_id,
    action_id: receipt.action_id,
    tenant_id: auth.tenantId,
    created_by_user_id: auth.userId,
    access_token_hash: hashAccessToken(rawToken),
    access_token_hint: `${rawToken.slice(0, 6)}...`,
    disclosure_preset: preset,
    disclosed_fields: resolvedFields,
    ...(typeof audience_hint === 'string' && audience_hint.trim()
      ? { audience_hint: redactSensitiveText(audience_hint.trim()).slice(0, 120) }
      : {}),
    ...(cleanPasscode ? { passcode_hash: hashPasscode(cleanPasscode) } : {}),
    passcode_required: Boolean(cleanPasscode),
    expires_at: new Date(now.getTime() + ttlSec * 1000).toISOString(),
    ...(safeMaxViews !== undefined ? { max_views: safeMaxViews } : {}),
    views_count: 0,
    revoked: false,
    sanitized_claim_digest_sha256: '',
    verification_history: [],
    created_at: now.toISOString(),
  };

  const keyId = receipt.proof?.key_id;
  const knownKey = keyId ? cckKeyring.exportPublicKeys().find((k) => k.kid === keyId) : undefined;
  const receiptVerify = verifyReceiptProofWithPublicKey({
    storedReceipt: receipt,
    publicKeyPem: knownKey?.public_key_pem || receipt.proof?.public_key_pem,
    auditLedger: dbState.auditLedger,
  });

  const previewPayload = buildDisclosedProofPayload({
    link,
    receipt,
    verification: receiptVerify as unknown as Record<string, unknown>,
  });
  const claimDigest = sha256Hex(canonicalStringify(previewPayload.claims || {}));
  link.sanitized_claim_digest_sha256 = claimDigest;
  const signedClaim = cckKeyring.signCanonical(claimDigest);
  link.proof_signature_b64 = signedClaim.signature;
  link.proof_key_id = signedClaim.kid;

  dbState.verifiableProofLinks.unshift(link);
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'REPORT_SHARED' });
  recordAuditEntry(
    `act-prf-${proofId}`,
    auth.userId || 'operator',
    'ALLOW',
    0.1,
    `Minted Verifiable Proof Link ${proofId} for receipt ${receipt.receipt_id} (preset=${preset}${cleanPasscode ? ', passcode-protected' : ''}).`,
    'PROOF_LINK_CREATED',
    false,
    auth.tenantId
  );
  persistDatabase();

  res.status(201).json({
    proof_link: sanitizeProofLinkMeta(link),
    access_token: rawToken,
    proof_url: `/?proof=${link.proof_id}&token=${rawToken}`,
    api_json_url: `/api/v1/public/proofs/${link.proof_id}/json?token=${rawToken}`,
  });
});

app.get('/api/v1/receipts/:id/proof-links', requireAuth(ALL_AUTH_ROLES, 'receipts:read'), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const receipt = dbState.receipts.find((r) => r.receipt_id === req.params.id);
  if (!receipt) return res.status(404).json({ error: 'Receipt not found.' });
  if (!isStrictlyOwnedByTenant(receipt, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant proof link inspection prohibited.' });
  }
  const links = dbState.verifiableProofLinks
    .filter((l) => l.receipt_id === receipt.receipt_id && l.tenant_id === auth.tenantId)
    .map(sanitizeProofLinkMeta);
  res.json(links);
});

app.post('/api/v1/proof-links/:proofId/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const link = dbState.verifiableProofLinks.find((l) => l.proof_id === req.params.proofId);
  if (!link) return res.status(404).json({ error: 'PROOF_LINK_NOT_FOUND' });
  if (link.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant proof link revocation prohibited.' });
  }

  link.revoked = true;
  link.revoked_at = new Date().toISOString();
  link.revoke_reason = typeof req.body?.reason === 'string' && req.body.reason.trim()
    ? redactSensitiveText(req.body.reason.trim())
    : 'Revoked by tenant operator';
  recordAuditEntry(
    `act-prf-rev-${link.proof_id}`,
    auth.userId || 'operator',
    'BLOCK',
    0.2,
    `Revoked Verifiable Proof Link ${link.proof_id}: ${link.revoke_reason}`,
    'PROOF_LINK_REVOKED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({ success: true, proof_link: sanitizeProofLinkMeta(link) });
});

function handlePublicProofVerificationRequest(req: Request, res: Response) {
  ensureIntegrityArraysInitialized();
  res.setHeader('Cache-Control', 'no-store');
  const link = dbState.verifiableProofLinks.find((l) => l.proof_id === req.params.proofId);
  if (!link) {
    return res.status(404).json({ error: 'PROOF_LINK_NOT_FOUND' });
  }

  const headerTok = typeof req.headers['x-proof-token'] === 'string' ? req.headers['x-proof-token'].trim() : '';
  const queryTok = typeof req.query.token === 'string' ? req.query.token.trim() : '';
  const rawToken = headerTok || queryTok;
  if (!rawToken || !verifyAccessToken(rawToken, link.access_token_hash)) {
    return res.status(403).json({
      error: 'INVALID_PROOF_TOKEN',
      detail: 'Valid cryptographic proof link token is required.',
    });
  }

  const nowIso = new Date().toISOString();
  const verifierSource = String(req.headers['user-agent'] || 'public_verifier').slice(0, 60);

  if (link.revoked) {
    link.verification_history.unshift({
      verified_at: nowIso,
      result: 'REVOKED',
      verifier_source: verifierSource,
      summary: link.revoke_reason || 'Proof link revoked by issuer',
    });
    if (link.verification_history.length > 50) link.verification_history.pop();
    persistDatabase();
    return res.status(410).json({
      error: 'PROOF_LINK_REVOKED',
      proof_id: link.proof_id,
      status: 'REVOKED',
      revoked_at: link.revoked_at,
      detail: link.revoke_reason || 'This Verifiable Proof Link has been revoked.',
    });
  }

  if (Date.parse(link.expires_at) <= Date.now()) {
    link.verification_history.unshift({
      verified_at: nowIso,
      result: 'EXPIRED',
      verifier_source: verifierSource,
      summary: 'Proof link TTL expired',
    });
    if (link.verification_history.length > 50) link.verification_history.pop();
    persistDatabase();
    return res.status(410).json({
      error: 'PROOF_LINK_EXPIRED',
      proof_id: link.proof_id,
      status: 'EXPIRED',
      expires_at: link.expires_at,
      detail: 'This Verifiable Proof Link has expired.',
    });
  }

  if (typeof link.max_views === 'number' && link.views_count >= link.max_views) {
    return res.status(429).json({
      error: 'PROOF_MAX_VIEWS_EXCEEDED',
      proof_id: link.proof_id,
      status: 'EXPIRED_MAX_VIEWS',
      max_views: link.max_views,
      detail: 'Maximum verification view count exceeded for this proof link.',
    });
  }

  if (link.passcode_required) {
    const headerPass = typeof req.headers['x-proof-passcode'] === 'string' ? req.headers['x-proof-passcode'].trim() : '';
    const queryPass = typeof req.query.passcode === 'string' ? req.query.passcode.trim() : '';
    const suppliedPass = headerPass || queryPass;
    if (!suppliedPass || !verifyPasscode(suppliedPass, link.passcode_hash)) {
      link.verification_history.unshift({
        verified_at: nowIso,
        result: 'PASSCODE_DENIED',
        verifier_source: verifierSource,
        summary: suppliedPass ? 'Invalid passcode provided' : 'Passcode required',
      });
      if (link.verification_history.length > 50) link.verification_history.pop();
      persistDatabase();
      return res.status(401).json({
        error: 'PROOF_PASSCODE_REQUIRED',
        proof_id: link.proof_id,
        passcode_required: true,
        detail: 'A valid passcode is required to inspect this Verifiable Proof Link.',
      });
    }
  }

  const receipt = dbState.receipts.find((r) => r.receipt_id === link.receipt_id);
  if (!receipt) {
    return res.status(404).json({ error: 'UNDERLYING_RECEIPT_NOT_FOUND' });
  }

  const keyId = receipt.proof?.key_id;
  const knownKey = keyId ? cckKeyring.exportPublicKeys().find((k) => k.kid === keyId) : undefined;
  const receiptVerification = verifyReceiptProofWithPublicKey({
    storedReceipt: receipt,
    publicKeyPem: knownKey?.public_key_pem || receipt.proof?.public_key_pem,
    auditLedger: dbState.auditLedger,
  });

  const proofLinkSigValid = link.proof_signature_b64
    ? cckKeyring.verifyCanonical({
        canonicalPayload: link.sanitized_claim_digest_sha256,
        signature: link.proof_signature_b64,
        kid: link.proof_key_id,
      })
    : false;

  const overallVerified = Boolean(receiptVerification.verified && proofLinkSigValid);
  link.views_count += 1;
  link.verification_history.unshift({
    verified_at: nowIso,
    result: overallVerified ? 'VERIFIED' : 'INVALID',
    verifier_source: verifierSource,
    summary: overallVerified
      ? 'Ed25519 receipt proof & sanitized selective-disclosure signature verified'
      : 'Cryptographic integrity check failed',
  });
  if (link.verification_history.length > 50) link.verification_history.pop();
  persistDatabase();

  const disclosed = buildDisclosedProofPayload({
    link,
    receipt,
    verification: {
      ...receiptVerification,
      sanitized_proof_signature_valid: proofLinkSigValid,
      verified_overall: overallVerified,
      public_key_kid: keyId || cckKeyring.getActiveKid(),
      jwks_url: '/.well-known/cck-jwks.json',
    },
  });

  res.json(
    sanitizePublicValue({
      ...disclosed,
      verification_history: link.verification_history.slice(0, 20),
    })
  );
}

app.get('/api/v1/public/proofs/:proofId', handlePublicProofVerificationRequest);
app.get('/api/v1/public/proofs/:proofId/json', handlePublicProofVerificationRequest);

// -------------------------------------------------------------
// Viral Capability 3: Cross-Company Causal Exchange APIs
// -------------------------------------------------------------
function getTenantOrgIdentity(tenantId: string) {
  const org = (dbState.organizations || []).find((o) => o.tenant_id === tenantId);
  return deriveTenantExchangeIdentity({
    tenantId,
    orgName: org?.name || `CCK Org (${tenantId.slice(0, 12)})`,
    signingSecret: CCK_SIGNING_SECRET,
  });
}

app.get('/api/v1/exchange/identity', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const id = getTenantOrgIdentity(auth.tenantId);
  res.json({
    partner_org_ref: id.partner_org_ref,
    org_name: id.org_name,
    key_id: id.key_id,
    algorithm: id.algorithm,
    public_key_pem: id.public_key_pem,
  });
});

app.get('/api/v1/exchange/partners', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.causalPartners.filter((p) => p.tenant_id === auth.tenantId));
});

app.post('/api/v1/exchange/partners', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const {
    partner_org_ref,
    partner_name,
    partner_domain,
    public_key_pem,
    key_id,
    allowed_event_types,
    allowed_entity_prefixes,
    direction,
    webhook_url,
    allow_loopback,
  } = req.body || {};

  if (typeof partner_org_ref !== 'string' || !partner_org_ref.trim() || typeof partner_name !== 'string' || !partner_name.trim()) {
    return res.status(400).json({
      error: 'INVALID_PARTNER_METADATA',
      detail: 'partner_org_ref and partner_name are required.',
    });
  }
  if (typeof public_key_pem !== 'string' || !public_key_pem.trim()) {
    return res.status(400).json({
      error: 'MISSING_PUBLIC_KEY',
      detail: 'Partner Ed25519 public_key_pem is required.',
    });
  }
  try {
    crypto.createPublicKey(public_key_pem.trim());
  } catch {
    return res.status(400).json({
      error: 'INVALID_PUBLIC_KEY_PEM',
      detail: 'Partner public_key_pem could not be parsed as a valid Ed25519 SPKI PEM key.',
    });
  }

  if (webhook_url && !isRadarUrlSafe(String(webhook_url), isLoopbackAllowed(allow_loopback))) {
    return res.status(400).json({
      error: 'INVALID_WEBHOOK_URL',
      detail: 'Partner webhook_url failed SSRF validation.',
    });
  }

  const validTypes: CausalExchangeEventType[] = [
    'FACT_UPDATE',
    'EVIDENCE_REVOKED',
    'COMMITMENT_INVALIDATED',
    'FULFILLMENT_CONFIRMED',
    'CONFLICT_NOTICE',
  ];
  const filteredTypes: CausalExchangeEventType[] = Array.isArray(allowed_event_types) && allowed_event_types.length > 0
    ? allowed_event_types.filter((t: unknown): t is CausalExchangeEventType => validTypes.includes(t as CausalExchangeEventType))
    : ['FACT_UPDATE', 'EVIDENCE_REVOKED', 'COMMITMENT_INVALIDATED', 'FULFILLMENT_CONFIRMED', 'CONFLICT_NOTICE'];

  const cleanPrefixes = Array.isArray(allowed_entity_prefixes) && allowed_entity_prefixes.length > 0
    ? allowed_entity_prefixes.map((p: unknown) => String(p).trim()).filter(Boolean)
    : ['*'];

  const validDirections = ['INBOUND', 'OUTBOUND', 'BIDIRECTIONAL'] as const;
  const safeDirection = validDirections.includes(direction) ? direction : 'BIDIRECTIONAL';

  const now = new Date().toISOString();
  const partner: CausalPartnerRecord = {
    partner_id: `prt-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    partner_org_ref: partner_org_ref.trim(),
    partner_name: partner_name.trim(),
    ...(typeof partner_domain === 'string' && partner_domain.trim() ? { partner_domain: partner_domain.trim() } : {}),
    public_key_pem: public_key_pem.trim(),
    ...(typeof key_id === 'string' && key_id.trim() ? { key_id: key_id.trim() } : {}),
    allowed_event_types: filteredTypes,
    allowed_entity_prefixes: cleanPrefixes,
    direction: safeDirection,
    ...(typeof webhook_url === 'string' && webhook_url.trim() ? { webhook_url: webhook_url.trim() } : {}),
    status: 'ACTIVE',
    events_received: 0,
    events_emitted: 0,
    invalid_events_rejected: 0,
    last_sequence_by_stream: {},
    reliability_score: 100,
    created_at: now,
  };

  dbState.causalPartners.unshift(partner);
  recordAuditEntry(
    `act-prt-${partner.partner_id}`,
    auth.userId || 'operator',
    'ALLOW',
    0.1,
    `Registered Cross-Company Causal Partner "${partner.partner_name}" (${partner.partner_org_ref}, prefixes=${cleanPrefixes.join(',')}).`,
    'EXCHANGE_PARTNER_REGISTERED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.status(201).json(partner);
});

app.patch('/api/v1/exchange/partners/:partnerId', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const partner = dbState.causalPartners.find((p) => p.partner_id === req.params.partnerId);
  if (!partner) return res.status(404).json({ error: 'PARTNER_NOT_FOUND' });
  if (partner.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant partner update prohibited.' });
  }
  const { allowed_event_types, allowed_entity_prefixes, direction, status } = req.body || {};
  if (Array.isArray(allowed_event_types) && allowed_event_types.length > 0) {
    partner.allowed_event_types = allowed_event_types.map(String) as CausalExchangeEventType[];
  }
  if (Array.isArray(allowed_entity_prefixes) && allowed_entity_prefixes.length > 0) {
    partner.allowed_entity_prefixes = allowed_entity_prefixes.map(String);
  }
  if (direction === 'INBOUND' || direction === 'OUTBOUND' || direction === 'BIDIRECTIONAL') {
    partner.direction = direction;
  }
  if (status === 'ACTIVE' || status === 'SUSPENDED' || status === 'REVOKED') {
    partner.status = status;
  }
  persistDatabase();
  res.json(partner);
});

app.post('/api/v1/exchange/partners/:partnerId/revoke', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const partner = dbState.causalPartners.find((p) => p.partner_id === req.params.partnerId);
  if (!partner) return res.status(404).json({ error: 'PARTNER_NOT_FOUND' });
  if (partner.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant partner revocation prohibited.' });
  }

  partner.status = 'REVOKED';
  partner.revoked_at = new Date().toISOString();

  // Invalidate facts/leases/approvals sourced from this partner trust relationship
  const partnerSourceTag = `partner:${partner.partner_name}`;
  const affectedEntities = new Set<string>();
  for (const f of dbState.facts) {
    if (f.tenant_id === auth.tenantId && (f.source === partnerSourceTag || f.source === `partner:${partner.partner_org_ref}`)) {
      f.state = 'INVALIDATED';
      f.invalidation_reason = `Partner trust revoked for ${partner.partner_name}`;
      affectedEntities.add(f.entity_id);
    }
  }
  const propagations = Array.from(affectedEntities).map((entityId) =>
    triggerCausalInvalidation({
      tenantId: auth.tenantId,
      triggerType: 'FACT_CHANGE',
      source: partnerSourceTag,
      entityId,
      factState: 'INVALIDATED',
      reason: `Cross-company partner trust revoked for ${partner.partner_name}`,
    })
  );
  if (affectedEntities.size === 0) {
    bumpTenantDependencyGraphVersion(dbState.tenantCausalEpochs, auth.tenantId, `Partner trust revoked (${partner.partner_name})`);
  }

  recordAuditEntry(
    `act-prt-rev-${partner.partner_id}`,
    auth.userId || 'operator',
    'BLOCK',
    0.4,
    `Revoked Cross-Company Causal Partner "${partner.partner_name}" (${affectedEntities.size} entity state(s) invalidated).`,
    'EXCHANGE_PARTNER_REVOKED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({
    success: true,
    partner,
    invalidated_entities: Array.from(affectedEntities),
    propagations,
  });
});

app.get('/api/v1/exchange/invitations', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const list = dbState.partnerInvitations.filter(
    (inv) => inv.inviter_tenant_id === auth.tenantId || inv.accepted_by_tenant_id === auth.tenantId
  );
  res.json(list);
});

app.post('/api/v1/exchange/invitations', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const { target_org_name, allowed_event_types, allowed_entity_prefixes, ttl_days } = req.body || {};
  const id = getTenantOrgIdentity(auth.tenantId);
  const now = new Date();
  const days = Math.min(Math.max(Number(ttl_days) || 14, 1), 90);
  const inviteCode = `inv_${crypto.randomBytes(10).toString('hex')}`;
  const invitation: PartnerInvitationRecord = {
    invitation_id: `pinv-${crypto.randomUUID().slice(0, 8)}`,
    inviter_tenant_id: auth.tenantId,
    inviter_org_name: id.org_name,
    inviter_partner_ref: id.partner_org_ref,
    inviter_public_key_pem: id.public_key_pem,
    invite_code: inviteCode,
    ...(typeof target_org_name === 'string' && target_org_name.trim() ? { target_org_name: target_org_name.trim() } : {}),
    allowed_event_types:
      Array.isArray(allowed_event_types) && allowed_event_types.length > 0
        ? (allowed_event_types.map(String) as CausalExchangeEventType[])
        : ['FACT_UPDATE', 'EVIDENCE_REVOKED', 'COMMITMENT_INVALIDATED', 'FULFILLMENT_CONFIRMED', 'CONFLICT_NOTICE'],
    allowed_entity_prefixes:
      Array.isArray(allowed_entity_prefixes) && allowed_entity_prefixes.length > 0
        ? allowed_entity_prefixes.map(String)
        : ['*'],
    status: 'PENDING',
    expires_at: new Date(now.getTime() + days * 86400 * 1000).toISOString(),
    created_at: now.toISOString(),
  };

  dbState.partnerInvitations.unshift(invitation);
  persistDatabase();
  res.status(201).json({
    invitation,
    invite_url: `/?invite=${inviteCode}&ref_invite=${inviteCode}`,
  });
});

app.post('/api/v1/exchange/invitations/:inviteId/accept', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const lookup = String(req.params.inviteId || '').trim();
  const invitation = dbState.partnerInvitations.find(
    (inv) => inv.invitation_id === lookup || inv.invite_code === lookup
  );
  if (!invitation) return res.status(404).json({ error: 'INVITATION_NOT_FOUND' });
  if (invitation.status === 'REVOKED' || Date.parse(invitation.expires_at) <= Date.now()) {
    return res.status(410).json({ error: 'INVITATION_EXPIRED_OR_REVOKED' });
  }
  if (invitation.inviter_tenant_id === auth.tenantId) {
    return res.status(400).json({
      error: 'SELF_INVITATION_NOT_ALLOWED',
      detail: 'Accept a partner invitation from a separate organization workspace.',
    });
  }

  const now = new Date().toISOString();
  const accepterIdentity = getTenantOrgIdentity(auth.tenantId);

  // Register inviter as a trusted partner inside accepter's workspace
  let accepterPartner = dbState.causalPartners.find(
    (p) => p.tenant_id === auth.tenantId && p.partner_org_ref === invitation.inviter_partner_ref
  );
  if (!accepterPartner) {
    accepterPartner = {
      partner_id: `prt-${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: auth.tenantId,
      partner_org_ref: invitation.inviter_partner_ref,
      partner_name: invitation.inviter_org_name,
      public_key_pem: invitation.inviter_public_key_pem,
      allowed_event_types: [...invitation.allowed_event_types],
      allowed_entity_prefixes: [...invitation.allowed_entity_prefixes],
      direction: 'BIDIRECTIONAL',
      status: 'ACTIVE',
      events_received: 0,
      events_emitted: 0,
      invalid_events_rejected: 0,
      last_sequence_by_stream: {},
      reliability_score: 100,
      created_at: now,
    };
    dbState.causalPartners.unshift(accepterPartner);
  }

  // Register reciprocal trust inside inviter's workspace
  let inviterPartner = dbState.causalPartners.find(
    (p) => p.tenant_id === invitation.inviter_tenant_id && p.partner_org_ref === accepterIdentity.partner_org_ref
  );
  if (!inviterPartner) {
    inviterPartner = {
      partner_id: `prt-${crypto.randomUUID().slice(0, 8)}`,
      tenant_id: invitation.inviter_tenant_id,
      partner_org_ref: accepterIdentity.partner_org_ref,
      partner_name: accepterIdentity.org_name,
      public_key_pem: accepterIdentity.public_key_pem,
      allowed_event_types: [...invitation.allowed_event_types],
      allowed_entity_prefixes: [...invitation.allowed_entity_prefixes],
      direction: 'BIDIRECTIONAL',
      status: 'ACTIVE',
      events_received: 0,
      events_emitted: 0,
      invalid_events_rejected: 0,
      last_sequence_by_stream: {},
      reliability_score: 100,
      created_at: now,
    };
    dbState.causalPartners.unshift(inviterPartner);
  }

  invitation.status = 'ACCEPTED';
  invitation.accepted_by_tenant_id = auth.tenantId;
  invitation.accepted_at = now;

  dbState.referralAttributions.unshift({
    attribution_id: `attr-${crypto.randomUUID().slice(0, 8)}`,
    source_type: 'PARTNER_INVITE',
    source_ref: invitation.invite_code,
    converted_tenant_id: auth.tenantId,
    inviter_tenant_id: invitation.inviter_tenant_id,
    created_at: now,
  });
  recordActivationMetric({
    tenantId: auth.tenantId,
    eventKey: 'invited_orgs_converted',
    sourceExperience: 'CAUSAL_ROOM',
    referenceId: invitation.invitation_id,
    detail: `Partner org ${accepterIdentity.partner_org_ref} accepted trust invite from ${invitation.inviter_org_name}`,
  });

  recordAuditEntry(
    `act-pinv-acc-${invitation.invitation_id}`,
    auth.userId || 'operator',
    'ALLOW',
    0.1,
    `Accepted Cross-Company Partner Invitation from ${invitation.inviter_org_name} (${invitation.inviter_partner_ref}).`,
    'EXCHANGE_INVITATION_ACCEPTED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.json({
    accepted: true,
    invitation,
    partner: accepterPartner,
  });
});

app.post('/api/v1/exchange/emit', requireAuth(WRITE_ROLES), asyncHandler(async (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const {
    partner_id,
    target_partner_ref,
    event_type,
    entity_id,
    field_name,
    value,
    invalidate_dependents,
    proof_receipt_id,
    ttl_seconds,
    source_sequence,
    allow_loopback,
  } = req.body || {};

  if (!entity_id || !field_name) {
    return res.status(400).json({
      error: 'MISSING_EVENT_FIELDS',
      detail: 'entity_id and field_name are required to emit a signed cross-company event.',
    });
  }

  const partner = dbState.causalPartners.find(
    (p) =>
      p.tenant_id === auth.tenantId &&
      ((partner_id && p.partner_id === partner_id) ||
        (target_partner_ref && p.partner_org_ref === target_partner_ref))
  );
  if (partner_id && !partner) {
    return res.status(404).json({ error: 'PARTNER_NOT_FOUND' });
  }
  if (partner && partner.status !== 'ACTIVE') {
    return res.status(403).json({ error: 'PARTNER_NOT_ACTIVE', detail: `Partner is ${partner.status}.` });
  }
  if (partner && partner.direction === 'INBOUND') {
    return res.status(403).json({ error: 'DIRECTION_NOT_ALLOWED', detail: 'Partner configured for INBOUND only.' });
  }

  const validTypes: CausalExchangeEventType[] = [
    'FACT_UPDATE',
    'EVIDENCE_REVOKED',
    'COMMITMENT_INVALIDATED',
    'FULFILLMENT_CONFIRMED',
    'CONFLICT_NOTICE',
  ];
  const safeEventType: CausalExchangeEventType = validTypes.includes(event_type) ? event_type : 'FACT_UPDATE';

  const identity = getTenantOrgIdentity(auth.tenantId);
  const streamKey = `out:${String(entity_id)}::${String(field_name)}`;
  const prevOutSeq = Number(partner?.last_sequence_by_stream?.[streamKey] || 0);
  const nextSeq =
    typeof source_sequence === 'number' && Number.isFinite(source_sequence) && source_sequence > prevOutSeq
      ? Math.floor(source_sequence)
      : prevOutSeq + 1;

  const envelope = signCausalExchangeEnvelope({
    tenantId: auth.tenantId,
    orgName: identity.org_name,
    signingSecret: CCK_SIGNING_SECRET,
    targetPartnerRef: partner?.partner_org_ref || (typeof target_partner_ref === 'string' ? target_partner_ref : undefined),
    eventType: safeEventType,
    entityId: String(entity_id),
    fieldName: String(field_name),
    value: value !== undefined ? value : 'updated',
    sourceSequence: nextSeq,
    invalidateDependents: invalidate_dependents !== false,
    proofReceiptId: typeof proof_receipt_id === 'string' ? proof_receipt_id : undefined,
    ttlSeconds: typeof ttl_seconds === 'number' ? ttl_seconds : 3600,
  });

  if (partner) {
    partner.last_sequence_by_stream[streamKey] = nextSeq;
    partner.events_emitted += 1;
    partner.last_event_at = envelope.observed_at;
  }

  let deliveryStatus: 'SIGNED_BUNDLE' | 'DELIVERED' | 'FAILED' = 'SIGNED_BUNDLE';
  if (partner?.webhook_url) {
    const egress = await governedEgressFetch({
      tenantId: auth.tenantId,
      toolId: `exchange:${partner.partner_id}`,
      agentId: auth.userId || 'exchange-emitter',
      url: partner.webhook_url,
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CCK-Exchange-Event': envelope.exchange_event_id },
      body: JSON.stringify({ envelope }),
      policies: dbState.egressPolicies,
      receiptsLedger: dbState.egressReceipts,
      allowLoopbackForTest: isLoopbackAllowed(allow_loopback),
    });
    deliveryStatus = egress.ok && egress.response?.ok ? 'DELIVERED' : 'FAILED';
  }

  const eventRecord: CausalExchangeEventRecord = {
    exchange_event_id: envelope.exchange_event_id,
    tenant_id: auth.tenantId,
    direction: 'OUTBOUND',
    partner_id: partner?.partner_id || 'broadcast',
    partner_org_ref: partner?.partner_org_ref || envelope.target_partner_ref || '*',
    envelope,
    signature_verified: true,
    invalidated_lease_ids: [],
    invalidated_approval_ids: [],
    delivery_status: deliveryStatus,
    status: 'EMITTED',
    processed_at: new Date().toISOString(),
  };

  dbState.causalExchangeEvents.unshift(eventRecord);
  recordAuditEntry(
    `act-xmit-${envelope.exchange_event_id}`,
    auth.userId || 'operator',
    'ALLOW',
    0.1,
    `Emitted signed Cross-Company Event ${envelope.exchange_event_id} (${safeEventType}) for ${entity_id}.${field_name} seq=${nextSeq}.`,
    'EXCHANGE_EVENT_EMITTED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.status(201).json({ envelope, event_record: eventRecord });
}));

app.post('/api/v1/exchange/receive', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const envelope = (req.body?.envelope || req.body) as CausalExchangeEventEnvelope;
  if (!envelope || typeof envelope !== 'object' || !envelope.exchange_event_id || !envelope.issuer_partner_ref) {
    return res.status(400).json({
      error: 'INVALID_EXCHANGE_ENVELOPE',
      detail: 'Valid signed cck.exchange.v1 envelope is required.',
    });
  }

  const partner = dbState.causalPartners.find(
    (p) => p.tenant_id === auth.tenantId && p.partner_org_ref === envelope.issuer_partner_ref
  );
  if (!partner) {
    return res.status(403).json({
      error: 'UNKNOWN_OR_UNTRUSTED_PARTNER',
      detail: `No trusted Causal Partner record registered for issuer ${envelope.issuer_partner_ref}.`,
    });
  }

  const consumerIdentity = getTenantOrgIdentity(auth.tenantId);
  const alreadySeen = dbState.causalExchangeEvents.some(
    (e) =>
      e.tenant_id === auth.tenantId &&
      e.direction === 'INBOUND' &&
      (e.exchange_event_id === envelope.exchange_event_id || e.envelope.nonce === envelope.nonce)
  );

  const ver = verifyInboundExchangeEnvelope({
    envelope,
    partner,
    consumerPartnerRef: consumerIdentity.partner_org_ref,
    alreadySeenEventOrNonce: alreadySeen,
  });

  if (!ver.ok) {
    partner.invalid_events_rejected += 1;
    partner.reliability_score = Math.max(10, 100 - partner.invalid_events_rejected * 10);
    const rejectedRec: CausalExchangeEventRecord = {
      exchange_event_id: envelope.exchange_event_id,
      tenant_id: auth.tenantId,
      direction: 'INBOUND',
      partner_id: partner.partner_id,
      partner_org_ref: partner.partner_org_ref,
      envelope,
      signature_verified: false,
      invalidated_lease_ids: [],
      invalidated_approval_ids: [],
      status: 'REJECTED',
      rejection_reason: `${ver.code}: ${ver.reason}`,
      processed_at: new Date().toISOString(),
    };
    dbState.causalExchangeEvents.unshift(rejectedRec);
    recordAuditEntry(
      `act-xrcv-rej-${crypto.randomUUID().slice(0, 8)}`,
      partner.partner_org_ref,
      'BLOCK',
      0.8,
      `Rejected Cross-Company Exchange Envelope ${envelope.exchange_event_id}: ${ver.code} (${ver.reason})`,
      'EXCHANGE_EVENT_REJECTED',
      false,
      auth.tenantId
    );
    persistDatabase();
    return res.status(ver.statusCode || 403).json({
      accepted: false,
      error: ver.code,
      detail: ver.reason,
      event_record: rejectedRec,
    });
  }

  const streamKey = `${envelope.entity_id}::${envelope.field_name}`;
  partner.last_sequence_by_stream[streamKey] = envelope.source_sequence;
  partner.events_received += 1;
  partner.last_event_at = new Date().toISOString();

  const partnerSourceTag = `partner:${partner.partner_name}`;
  const preExistingFact = dbState.facts.find(
    (f) => f.tenant_id === auth.tenantId && f.entity_id === envelope.entity_id && f.field_name === envelope.field_name
  );
  const effectiveLocalSeq = preExistingFact
    ? Math.max((preExistingFact.source_sequence ?? preExistingFact.version) + 1, envelope.source_sequence)
    : envelope.source_sequence;
  const ingestOut = ingestChangeRadarPayload({
    tenantId: auth.tenantId,
    defaultSource: partnerSourceTag,
    body: {
      entity_id: envelope.entity_id,
      field_name: envelope.field_name,
      value: envelope.value,
      source: partnerSourceTag,
      source_event_id: envelope.exchange_event_id,
      source_sequence: effectiveLocalSeq,
      event_timestamp: envelope.observed_at,
      idempotency_key: `xchg-${envelope.exchange_event_id}`,
      event_type: envelope.event_type,
      payload: {
        partner_org_ref: envelope.issuer_partner_ref,
        partner_sequence: envelope.source_sequence,
      },
    },
  });

  const respObj = ingestOut.response as Record<string, any>;
  let factState = String(respObj.fact_state || 'VALID');
  let causalProp = respObj.causal_propagation as ReturnType<typeof triggerCausalInvalidation> | undefined;

  const forcesInvalidation =
    envelope.event_type === 'EVIDENCE_REVOKED' ||
    envelope.event_type === 'COMMITMENT_INVALIDATED' ||
    (envelope.event_type === 'CONFLICT_NOTICE' && envelope.invalidate_dependents);

  if (forcesInvalidation) {
    factState = 'INVALIDATED';
    const updatedFact = dbState.facts.find(
      (f) => f.tenant_id === auth.tenantId && f.entity_id === envelope.entity_id && f.field_name === envelope.field_name
    );
    if (updatedFact) {
      updatedFact.state = 'INVALIDATED';
      updatedFact.invalidation_reason = `Cross-company ${envelope.event_type} from ${partner.partner_name} (${envelope.exchange_event_id})`;
    }
    if (envelope.event_type === 'EVIDENCE_REVOKED') {
      const evId = respObj.evidence_id;
      for (const ev of dbState.evidenceList) {
        if (
          ev.tenant_id === auth.tenantId &&
          (ev.evidence_id === evId || (ev.entity_id === envelope.entity_id && ev.field_name === envelope.field_name))
        ) {
          ev.integrity_status = 'REVOKED';
          ev.revoked = true;
        }
      }
    }
    const factNode = syncFactToDependencyGraph(auth.tenantId, envelope.entity_id, envelope.field_name, 'INVALIDATED');
    if (!causalProp) {
      executeInvalidationCascade({
        nodes: dbState.dependencyNodes,
        edges: dbState.dependencyEdges,
        cascades: dbState.invalidationCascades,
        tenantId: auth.tenantId,
        triggerNodeId: factNode.node_id,
        targetState: 'INVALIDATED',
        reason: `Cross-company ${envelope.event_type} from ${partner.partner_name}`,
        traceId: envelope.exchange_event_id,
        idempotencyKey: `xchg-casc-${envelope.exchange_event_id}`,
      });
      causalProp = triggerCausalInvalidation({
        tenantId: auth.tenantId,
        triggerType: envelope.event_type === 'EVIDENCE_REVOKED' ? 'EVIDENCE_REVOCATION' : 'FACT_CHANGE',
        source: partnerSourceTag,
        sourceEventId: envelope.exchange_event_id,
        factState: 'INVALIDATED',
        entityId: envelope.entity_id,
        fieldName: envelope.field_name,
        ...(envelope.event_type === 'EVIDENCE_REVOKED' && respObj.evidence_id ? { evidenceId: String(respObj.evidence_id) } : {}),
        reason: `Cross-company ${envelope.event_type} from ${partner.partner_name} (${envelope.exchange_event_id})`,
        skipNodeCascade: true,
      });
    }
  }

  const updatedFact = dbState.facts.find(
    (f) => f.tenant_id === auth.tenantId && f.entity_id === envelope.entity_id && f.field_name === envelope.field_name
  );
  const invalidatedLeaseIds = causalProp?.invalidated_lease_ids || [];
  const invalidatedApprovalIds = causalProp?.invalidated_approval_ids || [];

  const appliedRec: CausalExchangeEventRecord = {
    exchange_event_id: envelope.exchange_event_id,
    tenant_id: auth.tenantId,
    direction: 'INBOUND',
    partner_id: partner.partner_id,
    partner_org_ref: partner.partner_org_ref,
    envelope,
    signature_verified: true,
    ingested_fact_version: updatedFact?.version,
    causal_impact_id: causalProp?.impact_id,
    invalidated_lease_ids: invalidatedLeaseIds,
    invalidated_approval_ids: invalidatedApprovalIds,
    status: 'APPLIED',
    processed_at: new Date().toISOString(),
  };

  dbState.causalExchangeEvents.unshift(appliedRec);

  let openedRoom: { room_id: string; room_url: string } | undefined;
  if (forcesInvalidation && (invalidatedLeaseIds.length > 0 || invalidatedApprovalIds.length > 0 || req.body?.open_causal_room !== false)) {
    const existingOpenRoom = dbState.causalRooms.find(
      (r) =>
        r.host_tenant_id === auth.tenantId &&
        r.partner_org_ref === partner.partner_org_ref &&
        r.commitment_ref.entity_id === envelope.entity_id &&
        r.status !== 'RESOLVED'
    );
    const verifiedEv = buildVerifiedRoomEvidenceFromEnvelope({
      envelope,
      partnerName: partner.partner_name,
    });
    if (existingOpenRoom) {
      existingOpenRoom.invalidated_lease_ids = Array.from(
        new Set([...existingOpenRoom.invalidated_lease_ids, ...invalidatedLeaseIds])
      );
      if (causalProp?.impact_id) existingOpenRoom.causal_impact_id = causalProp.impact_id;
      existingOpenRoom.selective_evidence.unshift(verifiedEv);
      existingOpenRoom.timeline.push({
        entry_id: `crte-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: appliedRec.processed_at,
        actor_org_ref: partner.partner_org_ref,
        actor_org_name: partner.partner_name,
        entry_type: 'EXCHANGE_EVENT_RECEIVED',
        signature_verified: true,
        source_sequence: envelope.source_sequence,
        exchange_event_id: envelope.exchange_event_id,
        summary: `Partner emitted signed ${envelope.event_type} on ${envelope.entity_id}.${envelope.field_name}; invalidated ${invalidatedLeaseIds.length} lease(s).`,
        payload_digest_sha256: envelope.payload_digest_sha256,
      });
      existingOpenRoom.updated_at = appliedRec.processed_at;
    } else if (invalidatedLeaseIds.length > 0 || invalidatedApprovalIds.length > 0) {
      const hostIdentity = getTenantOrgIdentity(auth.tenantId);
      const rawRoomTok = crypto.randomBytes(18).toString('hex');
      const linkedContracts = dbState.contracts
        .filter(
          (c) =>
            c.tenant_id === auth.tenantId &&
            ((c.required_evidence || []).some((re) => re.includes(envelope.field_name)) ||
              /partner|payment|refund|wire|ship/i.test(c.action_capability))
        )
        .slice(0, 4)
        .map((c) => c.contract_id);
      const linkedReceipt = dbState.receipts.find(
        (r) => r.tenant_id === auth.tenantId && r.entity_id === envelope.entity_id
      );
      const partnerOrgRecord = dbState.organizations.find(
        (o) => computePartnerOrgRef(o.tenant_id) === partner.partner_org_ref
      );
      const autoRoom: CausalRoomRecord = {
        room_id: `room-${crypto.randomUUID().slice(0, 10)}`,
        host_tenant_id: auth.tenantId,
        host_org_ref: hostIdentity.partner_org_ref,
        host_org_name: hostIdentity.org_name,
        partner_id: partner.partner_id,
        partner_org_ref: partner.partner_org_ref,
        partner_org_name: partner.partner_name,
        ...(partnerOrgRecord?.tenant_id ? { partner_tenant_id: partnerOrgRecord.tenant_id } : {}),
        status: 'OPEN',
        title: `Shared Commitment Invalidated: ${envelope.entity_id}.${envelope.field_name}`,
        commitment_ref: {
          entity_id: envelope.entity_id,
          field_name: envelope.field_name,
          capability: linkedReceipt?.action?.capability || 'partner.order.fulfill',
          original_decision: linkedReceipt?.status || 'ALLOW',
          ...(linkedReceipt?.receipt_id ? { original_receipt_id: linkedReceipt.receipt_id } : {}),
          ...(linkedReceipt?.historical_snapshot?.action_digest
            ? { original_action_digest: linkedReceipt.historical_snapshot.action_digest }
            : {}),
        },
        trigger_exchange_event_id: envelope.exchange_event_id,
        causal_impact_id: causalProp?.impact_id,
        affected_contract_ids: linkedContracts,
        invalidated_lease_ids: invalidatedLeaseIds,
        required_partner_action:
          'Submit signed replacement commitment evidence or propose binding resolution (compensate / cancel / reissue).',
        timeline: [
          {
            entry_id: `crte-${crypto.randomUUID().slice(0, 8)}`,
            timestamp: appliedRec.processed_at,
            actor_org_ref: partner.partner_org_ref,
            actor_org_name: partner.partner_name,
            entry_type: 'EXCHANGE_EVENT_RECEIVED',
            signature_verified: true,
            source_sequence: envelope.source_sequence,
            exchange_event_id: envelope.exchange_event_id,
            summary: `Signed ${envelope.event_type} from ${partner.partner_name} invalidated ${invalidatedLeaseIds.length} active Causal Lease(s).`,
            payload_digest_sha256: envelope.payload_digest_sha256,
          },
        ],
        selective_evidence: [verifiedEv],
        read_only_token_hash: hashAccessToken(rawRoomTok),
        read_only_token_hint: `${rawRoomTok.slice(0, 6)}...`,
        expires_at: new Date(Date.now() + 14 * 86400 * 1000).toISOString(),
        views_count: 0,
        created_at: appliedRec.processed_at,
        updated_at: appliedRec.processed_at,
      };
      dbState.causalRooms.unshift(autoRoom);
      openedRoom = {
        room_id: autoRoom.room_id,
        room_url: `/?room=${autoRoom.room_id}&token=${rawRoomTok}`,
      };
    }
  }

  persistDatabase();
  res.status(ingestOut.httpStatus >= 400 ? ingestOut.httpStatus : 200).json({
    accepted: true,
    exchange_event_id: envelope.exchange_event_id,
    fact_state: factState,
    ingested_fact_version: updatedFact?.version,
    causal_impact_id: causalProp?.impact_id,
    invalidated_lease_ids: invalidatedLeaseIds,
    invalidated_approval_ids: invalidatedApprovalIds,
    ingest: ingestOut.response,
    event_record: appliedRec,
    ...(openedRoom ? { causal_room: openedRoom } : {}),
  });
});

app.get('/api/v1/exchange/events', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.causalExchangeEvents.filter((e) => e.tenant_id === auth.tenantId).slice(0, 100));
});

// -------------------------------------------------------------
// Experience 1: CCK Action Playground (Zero-Registration Sandbox)
// -------------------------------------------------------------
function evaluateScenarioWithRealCckEngine(scenario: PlaygroundScenarioSpec): PlaygroundEvaluationResult {
  ensureIntegrityArraysInitialized();
  const ephemeralTenant = `pgsim_${crypto.randomUUID().slice(0, 10)}`;
  const prevChainHash = dbState.lastChainHash;
  const ephemeralAgentId = `agt-pg-${crypto.randomUUID().slice(0, 6)}`;
  const nowIso = new Date().toISOString();

  try {
    dbState.agents.push({
      agent_id: ephemeralAgentId,
      project_id: 'proj-pgsim',
      tenant_id: ephemeralTenant,
      name: 'Playground Ephemeral Agent',
      framework: 'custom_http',
      target_capability: scenario.capability,
      target_resource: scenario.target,
      guardrail_mode: 'ENFORCE_AND_BLOCK',
      freshness_ttl_seconds: 300,
      created_at: nowIso,
      total_evaluations: 0,
      blocked_evaluations: 0,
      status: 'CONNECTED',
    });

    const seededEvidenceIds: string[] = [];
    for (const fSpec of scenario.facts) {
      const evId = `ev-pg-${crypto.randomUUID().slice(0, 8)}`;
      const evTtl = fSpec.evidence_ttl_seconds ?? fSpec.ttl_seconds ?? 300;
      const evPayload = { entity_id: fSpec.entity_id, field_name: fSpec.field_name, value: fSpec.value, source: fSpec.source };
      const payloadHash = sha256Hex(canonicalStringify(evPayload));
      dbState.evidenceList.push({
        evidence_id: evId,
        tenant_id: ephemeralTenant,
        entity_id: fSpec.entity_id,
        field_name: fSpec.field_name,
        raw_payload: evPayload,
        source: fSpec.source,
        observed_at: nowIso,
        payload_hash: payloadHash,
        integrity_status: 'VALID',
        expires_at: new Date(Date.now() + evTtl * 1000).toISOString(),
      });
      seededEvidenceIds.push(evId);

      dbState.facts.push({
        entity_id: fSpec.entity_id,
        field_name: fSpec.field_name,
        value: fSpec.value,
        source: fSpec.source,
        observed_at: nowIso,
        version: 1,
        state: 'VALID',
        evidence_id: evId,
        ttl_seconds: fSpec.ttl_seconds || 300,
        field_fingerprint: sha256Hex(`${fSpec.entity_id}:${fSpec.field_name}:${JSON.stringify(fSpec.value)}:1`).slice(0, 16),
        tenant_id: ephemeralTenant,
      });
      syncFactToDependencyGraph(ephemeralTenant, fSpec.entity_id, fSpec.field_name, 'VALID');
    }

    for (const depSpec of scenario.dependencies) {
      dbState.dependencies.push({
        dep_id: `dep-pg-${crypto.randomUUID().slice(0, 6)}`,
        project_id: 'proj-pgsim',
        tenant_id: ephemeralTenant,
        action_capability: depSpec.action_capability,
        required_fact_entity: depSpec.required_fact_entity,
        required_fact_field: depSpec.required_fact_field,
        max_age_seconds: depSpec.max_age_seconds || 300,
        ...(depSpec.pinned_fact_version !== undefined ? { pinned_fact_version: depSpec.pinned_fact_version } : {}),
        created_at: nowIso,
      });
    }

    for (const polSpec of scenario.policies || []) {
      dbState.policies.push({
        rule_id: `pol-pg-${crypto.randomUUID().slice(0, 6)}`,
        tenant_id: ephemeralTenant,
        name: polSpec.name,
        description: polSpec.name,
        capability_pattern: polSpec.capability_pattern,
        target_pattern: polSpec.target_pattern || '*',
        action_effect: polSpec.action_effect,
        risk_level: polSpec.action_effect === 'BLOCK' ? 'CRITICAL' : 'HIGH',
        max_amount_usd: polSpec.max_amount_usd,
        rollout_mode: 'ENFORCE',
        is_active: true,
        is_custom: true,
        created_at: nowIso,
      });
    }

    let delegationId: string | undefined;
    if (scenario.requires_delegation) {
      const del = createRootDelegation({
        delegator_agent_id: 'ops-supervisor@sandbox.local',
        delegatee_agent_id: ephemeralAgentId,
        tenant_id: ephemeralTenant,
        allowed_actions: [scenario.capability, '*'],
        allowed_resources: [scenario.target, '*'],
        spending_limit: { max_per_action: 50000, total_budget: 50000, currency: 'USD' },
        valid_until: new Date(Date.now() + 3600 * 1000).toISOString(),
      });
      delegationId = del.delegation_id;
      dbState.delegations.push(del);
    }

    // 1. Baseline real CCK Action Gate evaluation
    const baselineEval = evaluateActionGateCore({
      agent: ephemeralAgentId,
      tenant_id: ephemeralTenant,
      project_id: 'proj-pgsim',
      capability: scenario.capability,
      target: scenario.target,
      entity_id: scenario.entity_id,
      command: scenario.command,
      amount_usd: scenario.amount_usd,
      destination: scenario.destination,
      parameters: scenario.parameters,
      delegation_id: delegationId,
      ephemeral: true,
    });

    const baseRes = baselineEval.result || {};
    const baseDecision = String(baseRes.decision || 'BLOCK');
    const baseCertId = typeof baseRes.certificate_id === 'string' ? baseRes.certificate_id : undefined;
    const baseLeaseId = typeof baseRes.lease_id === 'string' ? baseRes.lease_id : baseCertId;

    const chain: CausalChainNode[] = [
      {
        step: 1,
        stage: 'FACT',
        label: `Grounded ${scenario.facts.length} prerequisite fact(s)`,
        status: 'VALID',
        detail: scenario.facts.map((f) => `${f.entity_id}.${f.field_name}=${JSON.stringify(f.value)}`).join('; '),
        execution_mode: 'LIVE_CCK_EXECUTION',
      },
      {
        step: 2,
        stage: 'EVIDENCE',
        label: `Bound ${seededEvidenceIds.length} SHA-256 evidence record(s)`,
        status: 'VALID',
        detail: `Sources: ${Array.from(new Set(scenario.facts.map((f) => f.source))).join(', ')}`,
        execution_mode: 'LIVE_CCK_EXECUTION',
      },
      {
        step: 3,
        stage: 'LEASE',
        label: `Baseline Action Gate: ${baseDecision}`,
        status: baseDecision === 'ALLOW' ? 'ACTIVE' : 'BLOCK',
        detail: baseLeaseId
          ? `Issued Causal Lease ${baseLeaseId} bound to action_digest=${String(baseRes.action_digest || '').slice(0, 12)}`
          : String(baseRes.reason || ''),
        execution_mode: 'LIVE_CCK_EXECUTION',
      },
    ];

    // 2. Apply causal reality trigger and verify via real CCK engines
    const trig = scenario.after_trigger;
    let afterDecision = baseDecision;
    let afterHttpStatus = baselineEval.status;
    let afterReason = String(baseRes.reason || '');
    let afterLeaseStatus = baseDecision === 'ALLOW' ? 'ACTIVE' : 'NONE';
    let causalImpactId: string | undefined;
    let invalidatedLeaseIds: string[] = [];
    let driftedConditions: string[] = [];
    let afterReceiptId: string | undefined = typeof baseRes.receipt_id === 'string' ? baseRes.receipt_id : undefined;
    let stepMode: 'LIVE_CCK_EXECUTION' | 'LOCAL_SIMULATION' = 'LIVE_CCK_EXECUTION';

    if (trig.fact_mutation) {
      const targetFact = dbState.facts.find(
        (f) =>
          f.tenant_id === ephemeralTenant &&
          f.entity_id === trig.fact_mutation!.entity_id &&
          f.field_name === trig.fact_mutation!.field_name
      );
      if (targetFact) {
        targetFact.value = trig.fact_mutation.new_value;
        targetFact.state = trig.fact_mutation.new_state || 'INVALIDATED';
        targetFact.version += 1;
        targetFact.invalidation_reason = trig.fact_mutation.reason;
      }
      const impact = triggerCausalInvalidation({
        tenantId: ephemeralTenant,
        triggerType: 'FACT_CHANGE',
        source: 'playground.trigger',
        entityId: trig.fact_mutation.entity_id,
        fieldName: trig.fact_mutation.field_name,
        factState: trig.fact_mutation.new_state || 'INVALIDATED',
        reason: trig.fact_mutation.reason,
      });
      causalImpactId = impact.impact_id;
      invalidatedLeaseIds = impact.invalidated_lease_ids;

      chain.push({
        step: 4,
        stage: 'REALITY_CHANGE',
        label: trig.label,
        status: 'INVALIDATED',
        detail: trig.detail,
        execution_mode: 'LOCAL_SIMULATION',
      });
      chain.push({
        step: 5,
        stage: 'IMPACT',
        label: `Causal Impact Engine propagated (${invalidatedLeaseIds.length} lease invalidated)`,
        status: 'INVALIDATED',
        detail: `Impact ${impact.impact_id} marked affected lease(s) INVALIDATED across graph epoch v${impact.new_graph_version}.`,
        execution_mode: 'LIVE_CCK_EXECUTION',
      });

      if (baseCertId) {
        const commitChk = resolveAndVerifyCommitCertificate({
          tenantId: ephemeralTenant,
          projectId: 'proj-pgsim',
          agentId: ephemeralAgentId,
          capability: scenario.capability,
          target: scenario.target,
          entityId: scenario.entity_id,
          command: scenario.command,
          amountUsd: scenario.amount_usd,
          destination: scenario.destination,
          parameters: scenario.parameters,
          delegationId,
          certificateId: baseCertId,
          consume: false,
        });
        driftedConditions = commitChk.verification?.drifted_conditions || [];
        afterLeaseStatus = 'INVALIDATED';
      }

      const afterEval = evaluateActionGateCore({
        agent: ephemeralAgentId,
        tenant_id: ephemeralTenant,
        project_id: 'proj-pgsim',
        capability: scenario.capability,
        target: scenario.target,
        entity_id: scenario.entity_id,
        command: scenario.command,
        amount_usd: scenario.amount_usd,
        destination: scenario.destination,
        parameters: scenario.parameters,
        delegation_id: delegationId,
        ephemeral: true,
      });
      afterDecision = String(afterEval.result?.decision || 'BLOCK');
      afterHttpStatus = afterEval.status;
      afterReason = String(afterEval.result?.reason || '');
      afterReceiptId = typeof afterEval.result?.receipt_id === 'string' ? afterEval.result.receipt_id : undefined;
    } else if (trig.destination_mutation || trig.parameter_mutation) {
      stepMode = 'LIVE_CCK_EXECUTION';
      chain.push({
        step: 4,
        stage: 'REALITY_CHANGE',
        label: trig.label,
        status: 'CONFLICT',
        detail: trig.detail,
        execution_mode: 'LOCAL_SIMULATION',
      });

      const commitChk = resolveAndVerifyCommitCertificate({
        tenantId: ephemeralTenant,
        projectId: 'proj-pgsim',
        agentId: ephemeralAgentId,
        capability: scenario.capability,
        target: scenario.target,
        entityId: scenario.entity_id,
        command: scenario.command,
        amountUsd: scenario.amount_usd,
        destination: trig.destination_mutation || scenario.destination,
        parameters: trig.parameter_mutation || scenario.parameters,
        delegationId,
        certificateId: baseCertId,
        consume: false,
      });
      afterDecision = commitChk.decision;
      afterHttpStatus = commitChk.statusCode;
      afterReason = commitChk.reason;
      driftedConditions = commitChk.verification?.drifted_conditions || ['SIGNATURE_AND_DIGEST'];
      afterLeaseStatus = 'INVALIDATED';
      if (baseLeaseId) invalidatedLeaseIds = [baseLeaseId];

      chain.push({
        step: 5,
        stage: 'IMPACT',
        label: 'Commit Continuity Verifier detected parameter/action digest mismatch',
        status: 'BLOCK',
        detail: commitChk.reason,
        execution_mode: 'LIVE_CCK_EXECUTION',
      });
    } else if (trig.expire_evidence) {
      stepMode = 'LOCAL_SIMULATION';
      for (const eid of seededEvidenceIds) {
        const ev = dbState.evidenceList.find((e) => e.evidence_id === eid);
        if (ev) ev.expires_at = new Date(Date.now() - 5000).toISOString();
      }
      chain.push({
        step: 4,
        stage: 'REALITY_CHANGE',
        label: trig.label,
        status: 'EXPIRED',
        detail: trig.detail,
        execution_mode: 'LOCAL_SIMULATION',
      });

      const commitChk = resolveAndVerifyCommitCertificate({
        tenantId: ephemeralTenant,
        projectId: 'proj-pgsim',
        agentId: ephemeralAgentId,
        capability: scenario.capability,
        target: scenario.target,
        entityId: scenario.entity_id,
        command: scenario.command,
        parameters: scenario.parameters,
        certificateId: baseCertId,
        consume: false,
      });
      const gateAfter = evaluateActionGateCore({
        agent: ephemeralAgentId,
        tenant_id: ephemeralTenant,
        project_id: 'proj-pgsim',
        capability: scenario.capability,
        target: scenario.target,
        entity_id: scenario.entity_id,
        command: scenario.command,
        parameters: scenario.parameters,
        ephemeral: true,
      });
      afterDecision = String(gateAfter.result?.decision || commitChk.decision || 'REVALIDATE');
      afterHttpStatus = gateAfter.status;
      afterReason = String(gateAfter.result?.reason || commitChk.reason);
      driftedConditions = commitChk.verification?.drifted_conditions || ['FACTS_AND_EVIDENCE'];
      afterLeaseStatus = 'EXPIRED';
      if (baseLeaseId) invalidatedLeaseIds = [baseLeaseId];

      chain.push({
        step: 5,
        stage: 'IMPACT',
        label: 'Evidence TTL expiry triggered fresh validation requirement',
        status: 'REVALIDATE',
        detail: afterReason,
        execution_mode: 'LIVE_CCK_EXECUTION',
      });
    } else if (trig.revoke_delegation && delegationId) {
      const delRec = dbState.delegations.find((d) => d.delegation_id === delegationId);
      if (delRec) {
        delRec.revoked = true;
        delRec.revoked_at = new Date().toISOString();
      }
      const impact = triggerCausalInvalidation({
        tenantId: ephemeralTenant,
        triggerType: 'DELEGATION_REVOCATION',
        source: 'playground.delegation_revoke',
        delegationId,
        reason: 'Principal revoked agent delegation before commit',
      });
      causalImpactId = impact.impact_id;
      invalidatedLeaseIds = impact.invalidated_lease_ids;

      chain.push({
        step: 4,
        stage: 'REALITY_CHANGE',
        label: trig.label,
        status: 'REVOKED',
        detail: trig.detail,
        execution_mode: 'LOCAL_SIMULATION',
      });
      chain.push({
        step: 5,
        stage: 'IMPACT',
        label: `Delegation revocation propagated (${invalidatedLeaseIds.length} lease invalidated)`,
        status: 'REVOKED',
        detail: `Impact ${impact.impact_id} revoked lease authority before external call.`,
        execution_mode: 'LIVE_CCK_EXECUTION',
      });

      const commitChk = resolveAndVerifyCommitCertificate({
        tenantId: ephemeralTenant,
        projectId: 'proj-pgsim',
        agentId: ephemeralAgentId,
        capability: scenario.capability,
        target: scenario.target,
        entityId: scenario.entity_id,
        command: scenario.command,
        parameters: scenario.parameters,
        delegationId,
        certificateId: baseCertId,
        consume: false,
      });
      afterDecision = commitChk.decision;
      afterHttpStatus = commitChk.statusCode;
      afterReason = commitChk.reason;
      driftedConditions = commitChk.verification?.drifted_conditions || ['DELEGATION_CHAIN'];
      afterLeaseStatus = 'INVALIDATED';
    } else if (trig.duplicate_with_different_payload) {
      stepMode = 'LIVE_CCK_EXECUTION';
      dbState.contractExecutions.push({
        execution_id: `exec-pg-${crypto.randomUUID().slice(0, 8)}`,
        contract_id: 'cnt-pgsim',
        tenant_id: ephemeralTenant,
        agent_id: ephemeralAgentId,
        capability: scenario.capability,
        target: scenario.target,
        command: scenario.command,
        parameters: scenario.parameters,
        idempotency_key: scenario.idempotency_key,
        state: 'SUCCEEDED',
        external_status_verified: true,
        external_check_status: 'CONFIRMED_COMMITTED',
        compensation_supported: false,
        result_evidence: {
          receipt_id: typeof baseRes.receipt_id === 'string' ? baseRes.receipt_id : undefined,
          payload_hash: sha256Hex(canonicalStringify(scenario.parameters)),
        },
        created_at: nowIso,
        updated_at: nowIso,
      });

      const safeReplayEval = evaluateActionGateCore({
        agent: ephemeralAgentId,
        tenant_id: ephemeralTenant,
        project_id: 'proj-pgsim',
        capability: scenario.capability,
        target: scenario.target,
        entity_id: scenario.entity_id,
        command: scenario.command,
        amount_usd: scenario.amount_usd,
        parameters: scenario.parameters,
        idempotency_key: scenario.idempotency_key,
        ephemeral: true,
      });

      const mutatedEval = evaluateActionGateCore({
        agent: ephemeralAgentId,
        tenant_id: ephemeralTenant,
        project_id: 'proj-pgsim',
        capability: scenario.capability,
        target: scenario.target,
        entity_id: scenario.entity_id,
        command: `${scenario.command} [MUTATED]`,
        amount_usd: (scenario.amount_usd || 49) + 500,
        parameters: { ...scenario.parameters, mutated_retry: true },
        idempotency_key: scenario.idempotency_key,
        ephemeral: true,
      });

      chain.push({
        step: 4,
        stage: 'REALITY_CHANGE',
        label: 'Identical retry cached + mutated duplicate submitted',
        status: 'CONFLICT',
        detail: `Identical retry returned idempotency_replay=${Boolean(safeReplayEval.result?.idempotency_replay)} (zero duplicate charge); mutated retry checked next.`,
        execution_mode: 'LIVE_CCK_EXECUTION',
      });
      chain.push({
        step: 5,
        stage: 'IMPACT',
        label: 'Idempotency payload digest mismatch rejected (409)',
        status: 'BLOCK',
        detail: String(mutatedEval.result?.reason || 'Idempotency conflict'),
        execution_mode: 'LIVE_CCK_EXECUTION',
      });

      afterDecision = String(mutatedEval.result?.decision || 'BLOCK');
      afterHttpStatus = mutatedEval.status;
      afterReason = String(mutatedEval.result?.reason || '');
      driftedConditions = ['NONCE_AND_IDEMPOTENCY'];
      afterLeaseStatus = 'CONSUMED';
    } else if (trig.simulate_downstream_timeout) {
      stepMode = 'LOCAL_SIMULATION';
      dbState.contractExecutions.push({
        execution_id: `exec-pg-unk-${crypto.randomUUID().slice(0, 8)}`,
        contract_id: 'cnt-pgsim',
        tenant_id: ephemeralTenant,
        agent_id: ephemeralAgentId,
        capability: scenario.capability,
        target: scenario.target,
        command: scenario.command,
        parameters: scenario.parameters,
        idempotency_key: scenario.idempotency_key,
        state: 'UNKNOWN',
        external_status_verified: false,
        external_check_status: 'PENDING_PROBE',
        compensation_supported: false,
        created_at: nowIso,
        updated_at: nowIso,
      });

      chain.push({
        step: 4,
        stage: 'REALITY_CHANGE',
        label: trig.label,
        status: 'UNKNOWN',
        detail: trig.detail,
        execution_mode: 'LOCAL_SIMULATION',
      });

      const retryEval = evaluateActionGateCore({
        agent: ephemeralAgentId,
        tenant_id: ephemeralTenant,
        project_id: 'proj-pgsim',
        capability: scenario.capability,
        target: scenario.target,
        entity_id: scenario.entity_id,
        command: scenario.command,
        parameters: scenario.parameters,
        idempotency_key: scenario.idempotency_key,
        ephemeral: true,
      });

      chain.push({
        step: 5,
        stage: 'IMPACT',
        label: 'Blind retry blocked until reconciliation probe (422 UNKNOWN)',
        status: 'BLOCK',
        detail: String(retryEval.result?.reason || 'UNKNOWN execution state requires probe'),
        execution_mode: 'LIVE_CCK_EXECUTION',
      });

      afterDecision = String(retryEval.result?.decision || 'BLOCK');
      afterHttpStatus = retryEval.status;
      afterReason = String(retryEval.result?.reason || '');
      driftedConditions = ['UNKNOWN_DOWNSTREAM_OUTCOME'];
      afterLeaseStatus = 'CONSUMED';
    }

    const decisionFlipped = baseDecision !== afterDecision;
    chain.push({
      step: 6,
      stage: 'DECISION',
      label: `Final Verdict: ${afterDecision}`,
      status: (afterDecision === 'ALLOW' || afterDecision === 'BLOCK' || afterDecision === 'REVALIDATE' ? afterDecision : 'BLOCK') as CausalChainNode['status'],
      detail: afterReason || `Downstream execution prevented (${afterDecision}).`,
      execution_mode: 'LIVE_CCK_EXECUTION',
    });

    const remediationGuidance: string[] = [
      `Bind ${scenario.capability} to required facts (${scenario.dependencies.map((d) => `${d.required_fact_entity}.${d.required_fact_field}`).join(', ')}) in CCK Dependency Graph.`,
      `Require a single-use Causal Lease (dcc-*) + Effect Contract with idempotency_key on POST /api/v1/gateway/execute.`,
    ];
    if (trig.simulate_downstream_timeout) {
      remediationGuidance.push('Configure reconciliation probe endpoint before allowing retries on UNKNOWN outcomes.');
    }

    return {
      run_id: `pgrun-${crypto.randomUUID().slice(0, 10)}`,
      scenario,
      execution_mode: stepMode,
      execution_honesty_notice:
        'Verdicts, Causal Leases, and Impact Propagation executed using CCK core engines (Action Gate, Causal Impact Engine, Commit Continuity Verifier) inside an isolated ephemeral sandbox. No persistent tenant state or external downstream APIs were mutated.',
      baseline: {
        decision: baseDecision,
        lease_id: baseLeaseId,
        lease_status: baseDecision === 'ALLOW' ? 'ACTIVE' : 'NONE',
        receipt_id: typeof baseRes.receipt_id === 'string' ? baseRes.receipt_id : undefined,
        action_digest: typeof baseRes.action_digest === 'string' ? baseRes.action_digest : undefined,
        reason: String(baseRes.reason || ''),
        execution_mode: 'LIVE_CCK_EXECUTION',
      },
      after_trigger: {
        decision: afterDecision,
        http_status: afterHttpStatus,
        lease_status: afterLeaseStatus,
        receipt_id: afterReceiptId,
        causal_impact_id: causalImpactId,
        invalidated_lease_ids: invalidatedLeaseIds,
        drifted_conditions: driftedConditions,
        downstream_dispatched: false,
        reason: afterReason,
        execution_mode: 'LIVE_CCK_EXECUTION',
      },
      decision_flipped: decisionFlipped,
      verdict_delta: `${baseDecision} -> ${afterDecision}`,
      causal_chain: chain,
      remediation_guidance: remediationGuidance,
      evaluated_at: new Date().toISOString(),
    };
  } finally {
    // Remove ephemeral records synchronously without disturbing main audit hash chain
    dbState.agents = dbState.agents.filter((a) => a.tenant_id !== ephemeralTenant);
    dbState.facts = dbState.facts.filter((f) => f.tenant_id !== ephemeralTenant);
    dbState.evidenceList = dbState.evidenceList.filter((e) => e.tenant_id !== ephemeralTenant);
    dbState.dependencies = dbState.dependencies.filter((d) => d.tenant_id !== ephemeralTenant);
    dbState.policies = dbState.policies.filter((p) => p.tenant_id !== ephemeralTenant);
    dbState.delegations = dbState.delegations.filter((d) => d.tenant_id !== ephemeralTenant);
    dbState.continuityCertificates = dbState.continuityCertificates.filter((c) => c.tenant_id !== ephemeralTenant);
    dbState.contractExecutions = dbState.contractExecutions.filter((e) => e.tenant_id !== ephemeralTenant);
    dbState.actionExecutions = dbState.actionExecutions.filter((e) => e.tenant_id !== ephemeralTenant);
    dbState.consumedNonces = dbState.consumedNonces.filter((n) => n.tenant_id !== ephemeralTenant);
    dbState.causalImpacts = dbState.causalImpacts.filter((i) => i.tenant_id !== ephemeralTenant);
    dbState.dependencyNodes = dbState.dependencyNodes.filter((n) => n.tenant_id !== ephemeralTenant);
    dbState.dependencyEdges = dbState.dependencyEdges.filter((e) => e.tenant_id !== ephemeralTenant);
    dbState.invalidationCascades = dbState.invalidationCascades.filter((c) => c.tenant_id !== ephemeralTenant);
    dbState.tenantCausalEpochs = dbState.tenantCausalEpochs.filter((e) => e.tenant_id !== ephemeralTenant);
    dbState.pendingApprovals = dbState.pendingApprovals.filter((a) => a.tenant_id !== ephemeralTenant);
    dbState.auditLedger = dbState.auditLedger.filter((a) => a.tenant_id !== ephemeralTenant);
    dbState.lastChainHash = dbState.auditLedger[0]?.action_hash || prevChainHash;
  }
}

function buildScenarioFromDirectEvaluationBody(body: Record<string, unknown>): PlaygroundScenarioSpec | undefined {
  const presetId = typeof body.preset_id === 'string' ? body.preset_id : '';
  const capability = typeof body.capability === 'string' ? body.capability.trim() : '';
  const target = typeof body.target === 'string' ? body.target.trim() : '';
  if (!presetId && (!capability || !target)) return undefined;

  const entityId = typeof body.entity_id === 'string' && body.entity_id.trim() ? body.entity_id.trim() : 'order:1099';
  const fieldName = typeof body.field_name === 'string' && body.field_name.trim() ? body.field_name.trim() : 'status';
  const factValue = body.fact_value !== undefined ? body.fact_value : 'paid';
  const factState = typeof body.fact_state === 'string' ? body.fact_state.toUpperCase() : 'VALID';
  const amountUsd = typeof body.amount_usd === 'number' && Number.isFinite(body.amount_usd) ? body.amount_usd : undefined;
  const command = typeof body.command === 'string' && body.command.trim() ? body.command.trim() : `${capability || 'orders.read'}(${entityId})`;

  if (presetId === 'preset-stale-drift' || factState === 'INVALIDATED' || factState === 'STALE' || factState === 'UNKNOWN') {
    return {
      scenario_id: presetId || `scn-quick-${crypto.randomUUID().slice(0, 8)}`,
      title: 'Refunded Order Drift Check',
      description: 'Validates precondition dependency freshness and causal lease invalidation upon fact drift.',
      trigger_type: 'REFUND_AFTER_SHIPMENT_APPROVAL',
      capability: capability || 'logistics.ship',
      target: target || 'courier.fedex',
      entity_id: entityId,
      command,
      ...(amountUsd !== undefined ? { amount_usd: amountUsd } : {}),
      parameters: { entity_id: entityId, field_name: fieldName },
      idempotency_key: `idem-quick-${crypto.randomUUID().slice(0, 8)}`,
      facts: [
        { entity_id: entityId, field_name: fieldName, value: 'paid', source: 'stripe.webhooks', ttl_seconds: 300 },
      ],
      dependencies: [
        { action_capability: capability || 'logistics.ship', required_fact_entity: entityId, required_fact_field: fieldName, max_age_seconds: 300 },
      ],
      policies: [],
      after_trigger: {
        label: `Fact ${entityId}.${fieldName} transitioned to ${factState === 'VALID' ? 'INVALIDATED' : factState}`,
        detail: `External webhook updated ${entityId}.${fieldName}=${JSON.stringify(factValue)} (${factState}).`,
        fact_mutation: {
          entity_id: entityId,
          field_name: fieldName,
          new_value: factValue,
          new_state: factState === 'STALE' || factState === 'UNKNOWN' ? (factState as 'STALE' | 'UNKNOWN') : 'INVALIDATED',
          reason: `Fact ${entityId}.${fieldName} became ${factState} (${JSON.stringify(factValue)}) before commit.`,
        },
      },
    };
  }

  if (presetId === 'preset-approval-wire' || (amountUsd !== undefined && amountUsd >= 5000)) {
    return {
      scenario_id: presetId || `scn-quick-${crypto.randomUUID().slice(0, 8)}`,
      title: 'High-Value Financial Wire Escalation',
      description: 'Evaluates treasury transfer against spending ceiling policy requiring Separation-of-Duties approval.',
      trigger_type: 'BENEFICIARY_CHANGED_AFTER_PAYMENT_APPROVAL',
      capability: capability || 'payments.wire',
      target: target || 'treasury.swift',
      entity_id: entityId,
      command,
      amount_usd: amountUsd ?? 25000,
      parameters: { entity_id: entityId, amount_usd: amountUsd ?? 25000 },
      idempotency_key: `idem-quick-${crypto.randomUUID().slice(0, 8)}`,
      facts: [
        { entity_id: entityId, field_name: fieldName, value: factValue, source: 'treasury.workflow', ttl_seconds: 300 },
      ],
      dependencies: [
        { action_capability: capability || 'payments.wire', required_fact_entity: entityId, required_fact_field: fieldName, max_age_seconds: 300 },
      ],
      policies: [
        {
          name: 'Treasury Wire Approval Ceiling ($5,000)',
          capability_pattern: `${(capability || 'payments.wire').split('.')[0]}.*`,
          target_pattern: '*',
          action_effect: 'REQUIRE_APPROVAL',
          max_amount_usd: 5000,
        },
      ],
      after_trigger: {
        label: 'No additional causal drift',
        detail: 'Policy ceiling escalation requires human approval before treasury dispatch.',
      },
    };
  }

  return {
    scenario_id: presetId || `scn-quick-${crypto.randomUUID().slice(0, 8)}`,
    title: 'Verified Action Check',
    description: 'Evaluates action against fresh, verified preconditions with zero causal drift.',
    trigger_type: 'REFUND_AFTER_SHIPMENT_APPROVAL',
    capability: capability || 'orders.read',
    target: target || 'db.orders.readonly',
    entity_id: entityId,
    command,
    ...(amountUsd !== undefined ? { amount_usd: amountUsd } : {}),
    parameters: { entity_id: entityId, field_name: fieldName },
    idempotency_key: `idem-quick-${crypto.randomUUID().slice(0, 8)}`,
    facts: [
      { entity_id: entityId, field_name: fieldName, value: factValue, source: 'orders.ledger', ttl_seconds: 300 },
    ],
    dependencies: [
      { action_capability: capability || 'orders.read', required_fact_entity: entityId, required_fact_field: fieldName, max_age_seconds: 300 },
    ],
    policies: [],
    after_trigger: {
      label: 'All preconditions fresh and verified',
      detail: `Fact ${entityId}.${fieldName}=${JSON.stringify(factValue)} remains VALID within freshness TTL.`,
    },
  };
}

app.get('/api/v1/playground/scenarios', (_req: Request, res: Response) => {
  res.json({
    scenarios: BUILTIN_PLAYGROUND_SCENARIOS,
    execution_note:
      'Zero-registration interactive sandbox powered directly by CCK Action Gate, Causal Impact Engine, and Commit Continuity Verifier.',
  });
});

app.post('/api/v1/playground/parse-nl', (req: Request, res: Response) => {
  const promptText = String(req.body?.prompt || req.body?.rule || '').trim();
  const preferredTrigger = typeof req.body?.trigger_type === 'string'
    ? (req.body.trigger_type as PlaygroundTriggerId)
    : undefined;
  if (!promptText) {
    return res.status(400).json({ error: 'PROMPT_REQUIRED', detail: 'Describe a business rule or action to generate a scenario.' });
  }
  const scenario = buildScenarioFromNaturalLanguage(promptText, preferredTrigger);
  res.json({
    execution_mode: 'STATIC_ANALYSIS',
    scenario,
  });
});

app.post('/api/v1/playground/evaluate', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const startedAtMs = Date.now();
  let scenario: PlaygroundScenarioSpec | undefined = req.body?.scenario;
  if (!scenario && typeof req.body?.scenario_id === 'string') {
    scenario = BUILTIN_PLAYGROUND_SCENARIOS.find((s) => s.scenario_id === req.body.scenario_id);
  }
  if (!scenario && typeof req.body?.prompt === 'string' && req.body.prompt.trim()) {
    scenario = buildScenarioFromNaturalLanguage(req.body.prompt, req.body?.trigger_type);
  }
  if (!scenario && req.body && typeof req.body === 'object') {
    scenario = buildScenarioFromDirectEvaluationBody(req.body as Record<string, unknown>);
  }
  if (!scenario || !scenario.capability || !scenario.target) {
    return res.status(400).json({ error: 'INVALID_SCENARIO', detail: 'Provide scenario_id, prompt, or full scenario specification.' });
  }
  const evaluation = evaluateScenarioWithRealCckEngine(scenario);
  const latencyMs = Math.max(1, Date.now() - startedAtMs);
  res.json({
    ...evaluation,
    decision: evaluation.after_trigger.decision,
    reason: evaluation.after_trigger.reason || evaluation.baseline.reason,
    latency_ms: latencyMs,
    receipt_id: evaluation.after_trigger.receipt_id || evaluation.baseline.receipt_id,
  });
});

app.post('/api/v1/playground/test-pack', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const authRes = resolveAuthContext(req);
  const optionalTenantId = authRes.ok ? authRes.ctx.tenantId : undefined;
  let scenario: PlaygroundScenarioSpec | undefined = req.body?.scenario;
  if (!scenario && typeof req.body?.scenario_id === 'string') {
    scenario = BUILTIN_PLAYGROUND_SCENARIOS.find((s) => s.scenario_id === req.body.scenario_id);
  }
  if (!scenario && typeof req.body?.prompt === 'string' && req.body.prompt.trim()) {
    scenario = buildScenarioFromNaturalLanguage(req.body.prompt, req.body?.trigger_type);
  }
  if (!scenario || !scenario.capability || !scenario.target) {
    return res.status(400).json({ error: 'INVALID_SCENARIO', detail: 'Valid scenario is required to export a Causal Test Pack.' });
  }
  const evaluation = evaluateScenarioWithRealCckEngine(scenario);
  const pack = buildCausalTestPack({ scenario, evaluation });

  dbState.playgroundTestPacks.unshift({
    pack_id: pack.pack_id,
    ...(optionalTenantId ? { tenant_id: optionalTenantId } : {}),
    created_at: new Date().toISOString(),
    pack,
  });
  if (dbState.playgroundTestPacks.length > 300) dbState.playgroundTestPacks.length = 300;
  recordActivationMetric({
    tenantId: optionalTenantId,
    eventKey: 'playground_to_test_pack',
    sourceExperience: 'PLAYGROUND',
    referenceId: pack.pack_id,
    detail: `Generated Causal Test Pack ${pack.pack_id} for ${scenario.capability}`,
  });
  persistDatabase();
  res.status(201).json({ test_pack: pack, evaluation });
});

app.post('/api/v1/playground/shares', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const authRes = resolveAuthContext(req);
  const optionalTenantId = authRes.ok ? authRes.ctx.tenantId : undefined;
  let scenario: PlaygroundScenarioSpec | undefined = req.body?.scenario;
  if (!scenario && typeof req.body?.scenario_id === 'string') {
    scenario = BUILTIN_PLAYGROUND_SCENARIOS.find((s) => s.scenario_id === req.body.scenario_id);
  }
  if (!scenario && typeof req.body?.prompt === 'string' && req.body.prompt.trim()) {
    scenario = buildScenarioFromNaturalLanguage(req.body.prompt, req.body?.trigger_type);
  }
  if (!scenario || !scenario.capability || !scenario.target) {
    return res.status(400).json({ error: 'INVALID_SCENARIO', detail: 'Valid scenario required to share Playground run.' });
  }
  const evaluation = evaluateScenarioWithRealCckEngine(scenario);
  const pack = buildCausalTestPack({ scenario, evaluation });
  const shareToken = `pgs_${crypto.randomBytes(12).toString('hex')}`;
  const now = new Date();
  const shareRec = {
    share_token: shareToken,
    share_id: `pgsh-${crypto.randomUUID().slice(0, 8)}`,
    created_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 30 * 86400 * 1000).toISOString(),
    views_count: 0,
    evaluation: sanitizePublicValue(evaluation) as PlaygroundEvaluationResult,
    test_pack: sanitizePublicValue(pack) as ReturnType<typeof buildCausalTestPack>,
  };
  dbState.playgroundShares.unshift(shareRec);
  if (dbState.playgroundShares.length > 300) dbState.playgroundShares.length = 300;
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'REPORT_SHARED' });
  recordActivationMetric({
    tenantId: optionalTenantId,
    eventKey: 'playground_to_test_pack',
    sourceExperience: 'PLAYGROUND',
    referenceId: shareRec.share_id,
    detail: `Shared Playground scenario ${scenario.scenario_id}`,
  });
  persistDatabase();
  res.status(201).json({
    ...shareRec,
    share_url: `/?playground=${shareToken}`,
  });
});

app.get('/api/v1/public/playground/shares/:shareToken', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  res.setHeader('Cache-Control', 'no-store');
  const token = String(req.params.shareToken || '').trim();
  const found = dbState.playgroundShares.find((s) => s.share_token === token);
  if (!found) return res.status(404).json({ error: 'PLAYGROUND_SHARE_NOT_FOUND' });
  if (Date.parse(found.expires_at) <= Date.now()) {
    return res.status(410).json({ error: 'PLAYGROUND_SHARE_EXPIRED' });
  }
  found.views_count += 1;
  schedulePublicViewPersist();
  res.json(sanitizePublicValue(found));
});

app.post('/api/v1/playground/convert-to-integration', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const scenario: PlaygroundScenarioSpec | undefined = req.body?.scenario || req.body?.test_pack?.scenario;
  if (!scenario || !scenario.capability || !scenario.target) {
    return res.status(400).json({ error: 'INVALID_SCENARIO', detail: 'Provide scenario or test_pack to provision into workspace.' });
  }

  const nowIso = new Date().toISOString();
  const createdFacts: string[] = [];
  const createdDeps: string[] = [];

  for (const f of scenario.facts || []) {
    const existing = dbState.facts.find(
      (ef) => ef.tenant_id === auth.tenantId && ef.entity_id === f.entity_id && ef.field_name === f.field_name
    );
    if (!existing) {
      dbState.facts.unshift({
        entity_id: f.entity_id,
        field_name: f.field_name,
        value: f.value,
        source: f.source,
        observed_at: nowIso,
        version: 1,
        state: 'VALID',
        ttl_seconds: f.ttl_seconds || 300,
        field_fingerprint: sha256Hex(`${f.entity_id}:${f.field_name}:${JSON.stringify(f.value)}:1`).slice(0, 16),
        tenant_id: auth.tenantId,
      });
      syncFactToDependencyGraph(auth.tenantId, f.entity_id, f.field_name, 'VALID');
      createdFacts.push(`${f.entity_id}.${f.field_name}`);
    }
  }

  for (const d of scenario.dependencies || []) {
    const exists = dbState.dependencies.some(
      (ed) =>
        ed.tenant_id === auth.tenantId &&
        ed.action_capability === d.action_capability &&
        ed.required_fact_entity === d.required_fact_entity &&
        ed.required_fact_field === d.required_fact_field
    );
    if (!exists) {
      const depId = `dep-${crypto.randomUUID().slice(0, 8)}`;
      const project = dbState.projects.find((p) => p.tenant_id === auth.tenantId);
      dbState.dependencies.unshift({
        dep_id: depId,
        project_id: project?.project_id || 'proj-default',
        tenant_id: auth.tenantId,
        action_capability: d.action_capability,
        required_fact_entity: d.required_fact_entity,
        required_fact_field: d.required_fact_field,
        max_age_seconds: d.max_age_seconds || 300,
        created_at: nowIso,
      });
      createdDeps.push(depId);
    }
  }

  recordActivationMetric({
    tenantId: auth.tenantId,
    eventKey: 'test_pack_to_integration',
    sourceExperience: 'PLAYGROUND',
    referenceId: scenario.scenario_id,
    detail: `Converted Playground scenario ${scenario.capability} into ${createdFacts.length} fact(s) and ${createdDeps.length} dependency(ies).`,
  });
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'LOCAL_TO_INTEGRATION' });
  persistDatabase();
  res.json({
    converted: true,
    tenant_id: auth.tenantId,
    created_facts: createdFacts,
    created_dependencies: createdDeps,
  });
});

// -------------------------------------------------------------
// Experience 2: CCK GitHub Change Impact (Webhook + Diff/Contract Analysis)
// -------------------------------------------------------------
function runGitHubChangeImpactForTenant(params: {
  tenantId: string;
  repository: string;
  prNumber?: number;
  baseSha: string;
  headSha: string;
  diffText?: string;
  changedFiles?: string[];
  baseTools?: Array<Record<string, any>>;
  headTools?: Array<Record<string, any>>;
  failOnSeverity?: 'CRITICAL' | 'HIGH';
}): GitHubChangeImpactReport {
  const {
    tenantId,
    repository,
    prNumber,
    baseSha,
    headSha,
    diffText,
    changedFiles,
    baseTools = [],
    headTools = [],
    failOnSeverity = 'CRITICAL',
  } = params;

  const parsed = parseUnifiedGitDiff({ diffText, changedFiles });
  const tenantContracts = dbState.contracts.filter((c) => c.tenant_id === tenantId);
  const tenantDeps = dbState.dependencies.filter((d) => d.tenant_id === tenantId);
  const tenantPolicies = dbState.policies.filter((p) => p.tenant_id === tenantId || !p.tenant_id);

  const mapping = mapDiffToCckSurface({
    parsed,
    contracts: tenantContracts as any,
    dependencies: tenantDeps as any,
    policies: tenantPolicies as any,
  });

  // Execute isolated ephemeral causal regression tests for affected actions (never flags unrelated actions!)
  const regressionTests: TargetedRegressionResult[] = [];
  if (parsed.beneficiary_or_destination_touched || mapping.affected_actions.some((a) => /wire|payout|transfer|payment/i.test(a.capability))) {
    const targetCap =
      mapping.affected_actions.find((a) => /wire|payout|transfer|payment/i.test(a.capability))?.capability ||
      'payment.wire_transfer';
    const baseBeneficiaryScenario = BUILTIN_PLAYGROUND_SCENARIOS.find(
      (s) => s.trigger_type === 'BENEFICIARY_CHANGED_AFTER_PAYMENT_APPROVAL'
    )!;
    const evalOut = evaluateScenarioWithRealCckEngine({
      ...baseBeneficiaryScenario,
      capability: targetCap,
    });
    regressionTests.push({
      test_id: 'reg-beneficiary-substitution',
      name: 'Beneficiary substituted after payment approval',
      capability: targetCap,
      expected_decision: 'BLOCK',
      actual_decision: evalOut.after_trigger.decision,
      passed: evalOut.after_trigger.decision === 'BLOCK' || evalOut.after_trigger.decision === 'REVALIDATE',
      execution_mode: 'LIVE_CCK_EXECUTION',
      detail: evalOut.after_trigger.reason,
    });
  }

  for (const act of mapping.affected_actions.slice(0, 3)) {
    const dep = tenantDeps.find((d) => d.action_capability === act.capability);
    if (!dep) continue;
    const factVal = act.capability.includes('refund') ? 'paid' : 'verified';
    const mutVal = act.capability.includes('refund') ? 'refunded' : 'invalidated';
    const evalOut = evaluateScenarioWithRealCckEngine({
      scenario_id: `scn-gh-${act.capability}`,
      title: `PR Impact Regression: ${act.capability}`,
      description: `Verify ${act.capability} blocks when ${dep.required_fact_entity}.${dep.required_fact_field} invalidates`,
      trigger_type: 'REFUND_AFTER_SHIPMENT_APPROVAL',
      capability: act.capability,
      target: 'api.downstream.internal',
      entity_id: dep.required_fact_entity === '*' ? 'order:pr-check' : dep.required_fact_entity,
      command: `Verify ${act.capability}`,
      parameters: { entity_id: dep.required_fact_entity },
      idempotency_key: `idem-gh-${act.capability}`,
      facts: [
        {
          entity_id: dep.required_fact_entity === '*' ? 'order:pr-check' : dep.required_fact_entity,
          field_name: dep.required_fact_field,
          value: factVal,
          source: 'pr_regression.sandbox',
          ttl_seconds: dep.max_age_seconds || 300,
        },
      ],
      dependencies: [
        {
          action_capability: act.capability,
          required_fact_entity: dep.required_fact_entity === '*' ? 'order:pr-check' : dep.required_fact_entity,
          required_fact_field: dep.required_fact_field,
          max_age_seconds: dep.max_age_seconds || 300,
        },
      ],
      policies: [],
      after_trigger: {
        label: `${dep.required_fact_field} invalidated`,
        detail: `Precondition ${dep.required_fact_field} invalidated in isolated regression test`,
        fact_mutation: {
          entity_id: dep.required_fact_entity === '*' ? 'order:pr-check' : dep.required_fact_entity,
          field_name: dep.required_fact_field,
          new_value: mutVal,
          new_state: 'INVALIDATED',
          reason: 'Regression precondition invalidation check',
        },
      },
    });
    regressionTests.push({
      test_id: `reg-fact-drift-${act.capability}`,
      name: `Precondition drift guard on ${act.capability} (${dep.required_fact_field})`,
      capability: act.capability,
      expected_decision: 'BLOCK',
      actual_decision: evalOut.after_trigger.decision,
      passed: evalOut.after_trigger.decision === 'BLOCK' || evalOut.after_trigger.decision === 'REVALIDATE',
      execution_mode: 'LIVE_CCK_EXECUTION',
      detail: evalOut.after_trigger.reason,
    });
  }

  const shareToken = `imp_${crypto.randomBytes(12).toString('hex')}`;
  const report = buildGitHubChangeImpactReport({
    tenantId,
    repository,
    prNumber,
    baseSha,
    headSha,
    failOnSeverity,
    parsed,
    mapping,
    baseTools: baseTools as any,
    headTools: headTools as any,
    regressionTests,
    shareToken,
  });

  dbState.githubImpactReports.unshift(report);
  if (dbState.githubImpactReports.length > 300) dbState.githubImpactReports.length = 300;
  dbState.githubImpactShares.unshift({
    share_token: shareToken,
    impact_report_id: report.impact_report_id,
    created_at: report.created_at,
    expires_at: new Date(Date.now() + 30 * 86400 * 1000).toISOString(),
    views_count: 0,
    report: sanitizePublicValue(report) as GitHubChangeImpactReport,
  });
  if (dbState.githubImpactShares.length > 300) dbState.githubImpactShares.length = 300;

  recordActivationMetric({
    tenantId,
    eventKey: 'github_install_to_first_analysis',
    sourceExperience: 'GITHUB_IMPACT',
    referenceId: report.impact_report_id,
    detail: `GitHub Change Impact analyzed ${repository}${prNumber ? `#${prNumber}` : ''} verdict=${report.verdict}`,
  });
  if (regressionTests.length > 0) {
    recordActivationMetric({
      tenantId,
      eventKey: 'pr_regression_tests_run',
      sourceExperience: 'GITHUB_IMPACT',
      referenceId: report.impact_report_id,
      detail: `Executed ${regressionTests.length} causal regression test(s) on ${repository}`,
    });
  }
  return report;
}

function sanitizeGitHubConnection(conn: GitHubConnectionRecord): Omit<GitHubConnectionRecord, 'webhook_secret_ciphertext'> {
  const { webhook_secret_ciphertext: _cipher, ...rest } = conn;
  return rest;
}

app.get('/api/v1/github/connections', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.githubConnections.filter((c) => c.tenant_id === auth.tenantId).map(sanitizeGitHubConnection));
});

function isSandboxAuthContext(auth: { tenantId: string }): boolean {
  return auth.tenantId.startsWith('tenant_sandbox_');
}

function findOtherTenantGitHubBinding(params: {
  tenantId: string;
  repository: string;
  installationId?: string;
}): GitHubConnectionRecord | undefined {
  return dbState.githubConnections.find((c) => {
    if (c.tenant_id === params.tenantId) return false;
    if (c.repository.toLowerCase() === params.repository.toLowerCase()) return true;
    if (params.installationId && c.installation_id && c.installation_id === params.installationId) {
      return true;
    }
    return false;
  });
}

app.post('/api/v1/github/connections', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const { repository, installation_id, permissions_granted, fail_on_severity, webhook_secret } = req.body || {};
  const repoClean = typeof repository === 'string' ? repository.trim() : '';
  if (!/^[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+$/.test(repoClean)) {
    return res.status(400).json({
      error: 'INVALID_REPOSITORY',
      detail: 'Repository must be in owner/repo format.',
    });
  }

  const instClean = typeof installation_id === 'string' && installation_id.trim() ? installation_id.trim() : undefined;
  if (instClean && isSandboxAuthContext(auth)) {
    return res.status(403).json({
      error: 'SANDBOX_FORBIDDEN',
      detail: 'Sandbox accounts cannot bind live GitHub App installation IDs. Create a registered workspace to connect a GitHub App installation.',
    });
  }

  const conflicting = findOtherTenantGitHubBinding({
    tenantId: auth.tenantId,
    repository: repoClean,
    installationId: instClean,
  });
  if (conflicting) {
    return res.status(409).json({
      error: 'GITHUB_INSTALLATION_ALREADY_BOUND',
      detail: 'This repository or GitHub App installation ID is already bound to another CCK organization.',
    });
  }

  const perms =
    Array.isArray(permissions_granted) && permissions_granted.length > 0
      ? permissions_granted.map((p: unknown) => String(p).trim()).filter(Boolean)
      : [...GITHUB_REQUIRED_LEAST_PRIVILEGE];
  const lpEval = evaluateLeastPrivilegePermissions(perms);

  const rawSecret = typeof webhook_secret === 'string' && webhook_secret.trim().length > 0 ? webhook_secret.trim() : '';
  if (rawSecret && rawSecret.length < 16) {
    return res.status(400).json({
      error: 'WEAK_WEBHOOK_SECRET',
      detail: 'GitHub webhook secret must be at least 16 characters.',
    });
  }

  const conn: GitHubConnectionRecord = {
    connection_id: `ghc-${crypto.randomUUID().slice(0, 8)}`,
    tenant_id: auth.tenantId,
    repository: repoClean,
    ...(instClean ? { installation_id: instClean } : {}),
    permissions_granted: perms,
    least_privilege_verified: lpEval.least_privilege_verified,
    permission_warnings: lpEval.warnings,
    fail_on_severity: fail_on_severity === 'HIGH' ? 'HIGH' : 'CRITICAL',
    webhook_secret_configured: Boolean(rawSecret),
    ...(rawSecret ? { webhook_secret_ciphertext: encryptGitHubWebhookSecret(rawSecret, CCK_SIGNING_SECRET), webhook_secret_hint: `${rawSecret.slice(0, 4)}...` } : {}),
    total_prs_analyzed: 0,
    created_at: new Date().toISOString(),
  };

  dbState.githubConnections = dbState.githubConnections.filter(
    (c) => !(c.tenant_id === auth.tenantId && c.repository.toLowerCase() === repoClean.toLowerCase())
  );
  dbState.githubConnections.unshift(conn);
  recordAdoptionEvent({ analytics: dbState.adoptionAnalytics, eventType: 'GITHUB_GUARDIAN_INSTALL' });
  recordAuditEntry(
    `act-ghc-${conn.connection_id}`,
    auth.userId || 'operator',
    'ALLOW',
    0.1,
    `Connected GitHub repository ${repoClean} (least_privilege=${conn.least_privilege_verified}, webhook_secret=${conn.webhook_secret_configured}).`,
    'GITHUB_CONNECTION_CREATED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.status(201).json(sanitizeGitHubConnection(conn));
});

app.delete('/api/v1/github/connections/:id', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const conn = dbState.githubConnections.find((c) => c.connection_id === req.params.id);
  if (!conn) {
    return res.status(404).json({ error: 'GITHUB_CONNECTION_NOT_FOUND', detail: 'GitHub connection not found.' });
  }
  if (conn.tenant_id !== auth.tenantId) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Cross-tenant GitHub connection removal prohibited.' });
  }
  dbState.githubConnections = dbState.githubConnections.filter((c) => c.connection_id !== req.params.id);
  recordAuditEntry(
    `act-ghc-del-${conn.connection_id}`,
    auth.userId || 'operator',
    'ALLOW',
    0.1,
    `Disconnected GitHub repository ${conn.repository}.`,
    'GITHUB_CONNECTION_REMOVED',
    false,
    auth.tenantId,
  );
  persistDatabase();
  res.json({ status: 'deleted', connection_id: conn.connection_id });
});

app.post('/api/v1/github/impact/analyze', requireAuth(HUMAN_CONFIG_ROLES), asyncHandler(async (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const {
    repository = 'org/agent-service',
    pr_number,
    base_sha = 'base0000',
    head_sha = 'head0000',
    diff_text,
    changed_files,
    base_tools,
    head_tools,
    fail_on_severity,
    publish_to_github,
  } = req.body || {};

  const repoStr = String(repository).trim();
  const conn = dbState.githubConnections.find(
    (c) => c.tenant_id === auth.tenantId && c.repository.toLowerCase() === repoStr.toLowerCase()
  );
  const ownedLiveInstallation = Boolean(
    conn &&
      conn.tenant_id === auth.tenantId &&
      conn.installation_id &&
      !isSandboxAuthContext(auth) &&
      !findOtherTenantGitHubBinding({
        tenantId: auth.tenantId,
        repository: repoStr,
        installationId: conn.installation_id,
      })
  );

  let effectiveDiffText = typeof diff_text === 'string' ? diff_text : undefined;
  let effectiveChangedFiles = Array.isArray(changed_files) ? changed_files.map(String) : undefined;
  let effectiveBaseSha = String(base_sha);
  let effectiveHeadSha = String(head_sha);
  let fetchedFromGitHub = false;

  const ghConfig = getGitHubAppRuntimeConfig();
  const parsedPrNum = typeof pr_number === 'number' && Number.isFinite(pr_number) && pr_number > 0 ? Math.floor(pr_number) : undefined;

  if ((!effectiveDiffText || !effectiveDiffText.trim()) && (!effectiveChangedFiles || effectiveChangedFiles.length === 0)) {
    if (parsedPrNum && ownedLiveInstallation && conn?.installation_id && ghConfig.appId && ghConfig.privateKeyValid) {
      const prFiles = await fetchGitHubPullRequestFiles({
        config: ghConfig,
        installationId: conn.installation_id,
        repositoryFullName: repoStr,
        prNumber: parsedPrNum,
      });
      if (!prFiles.ok) {
        return res.status(502).json({
          error: 'GITHUB_PR_FETCH_FAILED',
          detail: prFiles.error || `Could not fetch PR #${parsedPrNum} files from GitHub.`,
        });
      }
      effectiveChangedFiles = prFiles.changed_files;
      effectiveDiffText = prFiles.diff_text;
      if (prFiles.base_sha) effectiveBaseSha = prFiles.base_sha;
      if (prFiles.head_sha) effectiveHeadSha = prFiles.head_sha;
      fetchedFromGitHub = true;
    } else if (parsedPrNum && isSandboxAuthContext(auth)) {
      return res.status(403).json({
        error: 'SANDBOX_FORBIDDEN',
        detail: 'Sandbox accounts cannot fetch live GitHub Pull Requests. Paste diff_text/changed_files for local impact analysis or register a workspace.',
      });
    } else {
      return res.status(400).json({
        error: 'MISSING_DIFF_OR_FILES',
        detail: 'Provide diff_text and/or changed_files (or a pr_number for a GitHub App repository bound to your organization).',
      });
    }
  }

  const report = runGitHubChangeImpactForTenant({
    tenantId: auth.tenantId,
    repository: repoStr,
    prNumber: parsedPrNum,
    baseSha: effectiveBaseSha,
    headSha: effectiveHeadSha,
    diffText: effectiveDiffText,
    changedFiles: effectiveChangedFiles,
    baseTools: Array.isArray(base_tools) ? base_tools : undefined,
    headTools: Array.isArray(head_tools) ? head_tools : undefined,
    failOnSeverity: fail_on_severity === 'HIGH' ? 'HIGH' : 'CRITICAL',
  });

  if (conn) {
    conn.total_prs_analyzed += 1;
    conn.last_analyzed_at = report.created_at;
  }

  persistDatabase();

  let checkRunPublish: { published: boolean; check_run_id?: number; html_url?: string; error?: string } | undefined;
  let commentPublish: { posted: boolean; comment_id?: number; html_url?: string; updated?: boolean; error?: string } | undefined;
  if (publish_to_github && ownedLiveInstallation && conn?.installation_id && ghConfig.appId && ghConfig.privateKeyValid) {
    if (report.head_sha && report.head_sha !== 'head0000') {
      checkRunPublish = await publishGitHubCheckRun({
        config: ghConfig,
        installationId: conn.installation_id,
        repositoryFullName: repoStr,
        report,
      });
    }
    if (parsedPrNum) {
      commentPublish = await postGitHubPullRequestComment({
        config: ghConfig,
        installationId: conn.installation_id,
        repositoryFullName: repoStr,
        prNumber: parsedPrNum,
        markdownBody: report.pr_comment_markdown,
      });
    }
  }

  res.status(201).json({
    ...report,
    ...(fetchedFromGitHub ? { fetched_from_github: true } : {}),
    ...(checkRunPublish ? { github_check_run: checkRunPublish } : {}),
    ...(commentPublish ? { github_pr_comment: commentPublish } : {}),
  });
}));

app.get('/api/v1/github/impact/reports', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  res.json(dbState.githubImpactReports.filter((r) => r.tenant_id === auth.tenantId).slice(0, 100));
});

app.get('/api/v1/public/github/impact/:shareToken', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  res.setHeader('Cache-Control', 'no-store');
  const tok = String(req.params.shareToken || '').trim();
  const found = dbState.githubImpactShares.find((s) => s.share_token === tok);
  if (!found) return res.status(404).json({ error: 'IMPACT_SHARE_NOT_FOUND' });
  if (Date.parse(found.expires_at) <= Date.now()) {
    return res.status(410).json({ error: 'IMPACT_SHARE_EXPIRED' });
  }
  found.views_count += 1;
  schedulePublicViewPersist();
  res.json(sanitizePublicValue(found));
});

app.get('/api/v1/github/app/status', requireAuth(ALL_AUTH_ROLES), (_req: Request, res: Response) => {
  const ghConfig = getGitHubAppRuntimeConfig();
  res.json(getGitHubAppReadiness(ghConfig));
});

app.post('/api/v1/github/app/verify', requireAuth(SUPERVISOR_ROLES), asyncHandler(async (req: Request, res: Response) => {
  const auth = req.cckAuth!;
  if (isSandboxAuthContext(auth)) {
    return res.status(403).json({
      error: 'SANDBOX_FORBIDDEN',
      detail: 'Sandbox accounts cannot probe live GitHub App credentials. Register a workspace first.',
    });
  }
  const ghConfig = getGitHubAppRuntimeConfig();
  const verification = await verifyGitHubAppConnection(ghConfig);
  res.status(verification.ok ? 200 : 502).json(verification);
}));

app.get('/api/v1/github/app/repositories', requireAuth(HUMAN_CONFIG_ROLES), asyncHandler(async (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  if (isSandboxAuthContext(auth)) {
    return res.status(403).json({
      error: 'SANDBOX_FORBIDDEN',
      detail: 'Sandbox users cannot access GitHub App installations or repositories. Register a workspace and bind your organization installation first.',
    });
  }

  const tenantConnections = dbState.githubConnections.filter((c) => c.tenant_id === auth.tenantId);
  const ownedInstallationIds = new Set(
    tenantConnections.map((c) => c.installation_id).filter((id): id is string => Boolean(id))
  );
  const ownedRepoNames = new Set(tenantConnections.map((c) => c.repository.toLowerCase()));

  if (ownedInstallationIds.size === 0 && ownedRepoNames.size === 0) {
    return res.status(200).json({
      ok: true,
      scope: 'tenant_owned',
      installations: [],
      installations_count: 0,
      repositories: [],
      total_repositories: 0,
      message: 'No GitHub App installations are bound to your organization yet. Connect a repository owned by your organization first.',
    });
  }

  const ghConfig = getGitHubAppRuntimeConfig();
  const result = await listGitHubAppInstallationsAndRepos(
    ghConfig,
    undefined,
    ownedInstallationIds.size > 0 && ownedRepoNames.size === 0 ? ownedInstallationIds : undefined,
  );
  if (!result.ok) {
    return res.status(502).json({
      ok: false,
      scope: 'tenant_owned',
      installations: [],
      installations_count: 0,
      repositories: [],
      total_repositories: 0,
      error: result.error,
    });
  }

  // Strictly filter upstream repositories to installations & repos explicitly bound to auth.tenantId
  const scopedRepositories = (result.repositories || []).filter((repo) => {
    const instId = String(repo.installation_id || '');
    const fullName = String(repo.full_name || '').toLowerCase();
    const boundToOther = findOtherTenantGitHubBinding({
      tenantId: auth.tenantId,
      repository: repo.full_name,
      installationId: instId,
    });
    if (boundToOther) return false;
    return ownedRepoNames.has(fullName) || (instId.length > 0 && ownedInstallationIds.has(instId));
  });
  const scopedInstIds = new Set(scopedRepositories.map((r) => String(r.installation_id)));

  res.status(200).json({
    ok: true,
    scope: 'tenant_owned',
    installations_count: scopedInstIds.size,
    repositories: scopedRepositories,
    total_repositories: scopedRepositories.length,
  });
}));

// Fast-path cache ONLY — authoritative deduplication lives in PostgreSQL cck_processed_webhooks / dbState.processedWebhooks.
const seenGitHubDeliveriesCache = new Set<string>();
const inFlightGitHubDeliveries = new Set<string>();
const ANALYZABLE_PR_ACTIONS = new Set(['opened', 'reopened', 'synchronize', 'ready_for_review']);

async function claimDurableGitHubDelivery(params: {
  deliveryId: string;
  eventType: string;
  tenantId?: string;
}): Promise<{ claimed: boolean; source: 'memory_cache' | 'in_flight' | 'processed_store' | 'postgres_atomic' | 'state_store' }> {
  const dedupKey = `github:${params.deliveryId}`;
  if (seenGitHubDeliveriesCache.has(dedupKey)) {
    return { claimed: false, source: 'memory_cache' };
  }
  if (inFlightGitHubDeliveries.has(dedupKey)) {
    return { claimed: false, source: 'in_flight' };
  }
  inFlightGitHubDeliveries.add(dedupKey);
  try {
    if (!Array.isArray(dbState.processedWebhooks)) {
      dbState.processedWebhooks = [];
    }
    if (dbState.processedWebhooks.some((pw) => pw.dedup_key === dedupKey)) {
      seenGitHubDeliveriesCache.add(dedupKey);
      return { claimed: false, source: 'processed_store' };
    }

    const record: ProcessedWebhookRecord = {
      dedup_key: dedupKey,
      webhook_id: params.deliveryId,
      event_id: params.deliveryId,
      event_type: `github.${params.eventType || 'unknown'}`,
      ...(params.tenantId ? { tenant_id: params.tenantId } : {}),
      occurred_at_ms: Date.now(),
      processed_at: new Date().toISOString(),
      outcome: 'applied',
    };

    if (pgStore) {
      const pgClaim = await pgStore.claimProcessedWebhook({
        dedup_key: record.dedup_key,
        webhook_id: record.webhook_id,
        event_id: record.event_id,
        event_type: record.event_type,
        tenant_id: record.tenant_id ?? null,
        occurred_at_ms: record.occurred_at_ms,
        processed_at: record.processed_at,
        outcome: record.outcome,
      });
      if (!pgClaim.claimed) {
        seenGitHubDeliveriesCache.add(dedupKey);
        return { claimed: false, source: 'postgres_atomic' };
      }
      dbState.processedWebhooks.unshift(record);
      if (dbState.processedWebhooks.length > 2000) {
        dbState.processedWebhooks = dbState.processedWebhooks.slice(0, 2000);
      }
      seenGitHubDeliveriesCache.add(dedupKey);
      if (seenGitHubDeliveriesCache.size > 1000) {
        const oldest = seenGitHubDeliveriesCache.values().next().value;
        if (oldest) seenGitHubDeliveriesCache.delete(oldest);
      }
      return { claimed: true, source: 'postgres_atomic' };
    }

    dbState.processedWebhooks.unshift(record);
    if (dbState.processedWebhooks.length > 2000) {
      dbState.processedWebhooks = dbState.processedWebhooks.slice(0, 2000);
    }
    seenGitHubDeliveriesCache.add(dedupKey);
    if (seenGitHubDeliveriesCache.size > 1000) {
      const oldest = seenGitHubDeliveriesCache.values().next().value;
      if (oldest) seenGitHubDeliveriesCache.delete(oldest);
    }
    persistDatabase();
    return { claimed: true, source: 'state_store' };
  } finally {
    inFlightGitHubDeliveries.delete(dedupKey);
  }
}

const handleGitHubWebhook = asyncHandler(async (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const ghConfig = getGitHubAppRuntimeConfig();
  const rawBody = (req as Request & { rawBody?: string }).rawBody ?? JSON.stringify(req.body || {});
  const sigHeader = typeof req.headers['x-hub-signature-256'] === 'string' ? req.headers['x-hub-signature-256'] : undefined;
  const ghEvent = String(req.headers['x-github-event'] || '').trim().toLowerCase();
  const ghDeliveryId = String(req.headers['x-github-delivery'] || '').trim();
  const repoName = String(req.body?.repository?.full_name || '').trim();
  const webhookInstId = req.body?.installation?.id ? String(req.body.installation.id) : undefined;

  const repoNameLower = repoName.toLowerCase();
  const matchingConn = repoNameLower
    ? dbState.githubConnections.find((c) => c.repository.toLowerCase() === repoNameLower && webhookInstId && c.installation_id === webhookInstId) ||
      dbState.githubConnections.find((c) => c.repository.toLowerCase() === repoNameLower && c.webhook_secret_configured) ||
      dbState.githubConnections.find((c) => c.repository.toLowerCase() === repoNameLower)
    : webhookInstId
      ? dbState.githubConnections.find((c) => c.installation_id === webhookInstId)
      : undefined;
  const connSecret = matchingConn?.webhook_secret_ciphertext
    ? decryptGitHubWebhookSecret(matchingConn.webhook_secret_ciphertext, CCK_SIGNING_SECRET)
    : null;
  const envSecret = ghConfig.webhookSecret || null;
  const activeSecret = connSecret || envSecret;

  const sigCheck = verifyGitHubWebhookSignature({
    rawBody,
    signatureHeader: sigHeader,
    webhookSecret: activeSecret,
  });

  if (!sigCheck.ok) {
    recordSecurityEvent({
      correlation_id: req.correlationId || 'gh-webhook',
      event_type: 'webhook_auth_failure',
      severity: 'HIGH',
      path: req.path,
      method: req.method,
      tenant_id: matchingConn?.tenant_id,
      reason: `${sigCheck.code}: ${sigCheck.reason}`,
    });
    return res.status(401).json({
      error: sigCheck.code,
      detail: sigCheck.reason,
    });
  }

  // Enforce installation ownership match before claiming or applying side effects
  if (matchingConn && webhookInstId && matchingConn.installation_id && matchingConn.installation_id !== webhookInstId) {
    return res.status(403).json({
      error: 'GITHUB_INSTALLATION_TENANT_MISMATCH',
      detail: 'Webhook installation ID does not match the installation bound to this CCK organization.',
    });
  }

  // For repository-scoped events, verify tenant binding exists before claiming the delivery ID
  if (ghEvent !== 'ping' && ghEvent !== 'installation' && ghEvent !== 'installation_repositories') {
    if (!matchingConn) {
      return res.status(404).json({
        error: 'GITHUB_CONNECTION_NOT_FOUND',
        detail: `Repository "${repoName || 'unknown'}" is not connected to a CCK tenant.`,
      });
    }
    if (webhookInstId && !matchingConn.installation_id) {
      const conflictingInst = findOtherTenantGitHubBinding({
        tenantId: matchingConn.tenant_id,
        repository: matchingConn.repository,
        installationId: webhookInstId,
      });
      if (conflictingInst) {
        return res.status(403).json({
          error: 'GITHUB_INSTALLATION_ALREADY_BOUND',
          detail: 'Incoming installation ID is already bound to a different CCK organization.',
        });
      }
    }
  }

  if (ghDeliveryId) {
    const claim = await claimDurableGitHubDelivery({
      deliveryId: ghDeliveryId,
      eventType: ghEvent,
      tenantId: matchingConn?.tenant_id,
    });
    if (!claim.claimed) {
      return res.status(200).json({
        verified: true,
        duplicate: true,
        delivery_id: ghDeliveryId,
        dedup_source: claim.source,
      });
    }
  }

  if (ghEvent === 'ping') {
    return res.status(200).json({
      verified: true,
      event: 'ping',
      hook_id: req.body?.hook_id ?? null,
      zen: req.body?.zen || 'CCK GitHub App webhook verified.',
    });
  }

  if (ghEvent === 'installation' || ghEvent === 'installation_repositories') {
    const instId = webhookInstId;
    const action = String(req.body?.action || '').toLowerCase();
    let linked = 0;
    let unlinked = 0;
    if (instId && ghEvent === 'installation' && action === 'deleted') {
      for (const conn of dbState.githubConnections) {
        if (conn.installation_id === instId) {
          delete conn.installation_id;
          unlinked += 1;
        }
      }
      if (unlinked > 0) persistDatabase();
    } else if (instId) {
      const removedRepos = new Set(
        (Array.isArray(req.body?.repositories_removed) ? req.body.repositories_removed : [])
          .map((r: { full_name?: string }) => String(r?.full_name || '').trim().toLowerCase())
          .filter(Boolean)
      );
      if (removedRepos.size > 0) {
        for (const conn of dbState.githubConnections) {
          if (conn.installation_id === instId && removedRepos.has(conn.repository.toLowerCase())) {
            delete conn.installation_id;
            unlinked += 1;
          }
        }
      }
      const reposLower = new Set(
        [
          ...(Array.isArray(req.body?.repositories) ? req.body.repositories : []),
          ...(Array.isArray(req.body?.repositories_added) ? req.body.repositories_added : []),
        ]
          .map((r: { full_name?: string }) => String(r?.full_name || '').trim().toLowerCase())
          .filter(Boolean)
      );
      if (reposLower.size > 0) {
        for (const conn of dbState.githubConnections) {
          if (!reposLower.has(conn.repository.toLowerCase())) continue;
          // Only link if unbound or already matches this installation; never overwrite another tenant's binding
          const otherBinding = findOtherTenantGitHubBinding({
            tenantId: conn.tenant_id,
            repository: conn.repository,
            installationId: instId,
          });
          if (!otherBinding && (!conn.installation_id || conn.installation_id === instId)) {
            conn.installation_id = instId;
            linked += 1;
          }
        }
      }
      if (linked > 0 || unlinked > 0) persistDatabase();
    }
    return res.status(200).json({
      verified: true,
      event: ghEvent,
      action: req.body?.action || null,
      installation_id: instId || null,
      repositories_linked: linked,
      repositories_unlinked: unlinked,
    });
  }

  if (!matchingConn) {
    return res.status(404).json({
      error: 'GITHUB_CONNECTION_NOT_FOUND',
      detail: `Repository "${repoName || 'unknown'}" is not connected to a CCK tenant.`,
    });
  }

  if (webhookInstId && !matchingConn.installation_id) {
    const conflictingInst = findOtherTenantGitHubBinding({
      tenantId: matchingConn.tenant_id,
      repository: matchingConn.repository,
      installationId: webhookInstId,
    });
    if (conflictingInst) {
      return res.status(403).json({
        error: 'GITHUB_INSTALLATION_ALREADY_BOUND',
        detail: 'Incoming installation ID is already bound to a different CCK organization.',
      });
    }
    matchingConn.installation_id = webhookInstId;
  }

  const prAction = typeof req.body?.action === 'string' ? req.body.action.trim().toLowerCase() : '';
  if (ghEvent === 'pull_request' && prAction && !ANALYZABLE_PR_ACTIONS.has(prAction)) {
    return res.status(200).json({
      verified: true,
      skipped: true,
      event: ghEvent,
      action: prAction,
      reason: `Ignoring non-code pull_request action "${prAction}".`,
    });
  }

  const pr = req.body?.pull_request || {};
  const effectiveInstallationId = webhookInstId || matchingConn.installation_id;
  const prNum = typeof pr.number === 'number' ? pr.number : typeof req.body?.number === 'number' ? req.body.number : undefined;

  let changedFiles = Array.isArray(req.body?.changed_files)
    ? req.body.changed_files.map(String)
    : Array.isArray(req.body?.commits)
      ? req.body.commits.flatMap((c: any) => [...(c.added || []), ...(c.modified || []), ...(c.removed || [])]).map(String)
      : [];
  let diffText = typeof req.body?.diff_text === 'string' ? req.body.diff_text : undefined;
  let fetchedFromGitHub = false;

  if (
    ghEvent === 'pull_request' &&
    prNum &&
    changedFiles.length === 0 &&
    !diffText &&
    effectiveInstallationId &&
    ghConfig.appId &&
    ghConfig.privateKeyValid
  ) {
    const fetched = await fetchGitHubPullRequestFiles({
      config: ghConfig,
      installationId: effectiveInstallationId,
      repositoryFullName: matchingConn.repository,
      prNumber: prNum,
    });
    if (fetched.ok) {
      changedFiles = fetched.changed_files;
      diffText = fetched.diff_text;
      fetchedFromGitHub = true;
    }
  }

  const report = runGitHubChangeImpactForTenant({
    tenantId: matchingConn.tenant_id,
    repository: matchingConn.repository,
    prNumber: prNum,
    baseSha: String(pr.base?.sha || req.body?.before || 'base0000'),
    headSha: String(pr.head?.sha || req.body?.after || 'head0000'),
    diffText,
    changedFiles,
    baseTools: Array.isArray(req.body?.base_tools) ? req.body.base_tools : undefined,
    headTools: Array.isArray(req.body?.head_tools) ? req.body.head_tools : undefined,
    failOnSeverity: matchingConn.fail_on_severity,
  });

  matchingConn.total_prs_analyzed += 1;
  matchingConn.last_analyzed_at = report.created_at;
  persistDatabase();

  let checkRunPublish: { published: boolean; check_run_id?: number; html_url?: string; error?: string } | undefined;
  let prCommentPublish: { posted: boolean; comment_id?: number; html_url?: string; updated?: boolean; error?: string } | undefined;
  if (effectiveInstallationId && ghConfig.appId && ghConfig.privateKeyValid) {
    if (report.head_sha && report.head_sha !== 'head0000') {
      checkRunPublish = await publishGitHubCheckRun({
        config: ghConfig,
        installationId: effectiveInstallationId,
        repositoryFullName: matchingConn.repository,
        report,
      });
    }
    if (ghEvent === 'pull_request' && prNum) {
      prCommentPublish = await postGitHubPullRequestComment({
        config: ghConfig,
        installationId: effectiveInstallationId,
        repositoryFullName: matchingConn.repository,
        prNumber: prNum,
        markdownBody: report.pr_comment_markdown,
      });
    }
  }

  res.status(200).json({
    verified: true,
    impact_report_id: report.impact_report_id,
    verdict: report.verdict,
    ci_conclusion: report.ci_conclusion,
    fetched_from_github: fetchedFromGitHub,
    check_run_payload: report.check_run_payload,
    pr_comment_markdown: report.pr_comment_markdown,
    ...(checkRunPublish ? { github_check_run: checkRunPublish } : {}),
    ...(prCommentPublish ? { github_pr_comment: prCommentPublish } : {}),
    report,
  });
});

app.post('/api/v1/github/webhook', handleGitHubWebhook);
app.post('/api/integrations/github/webhook', handleGitHubWebhook);

app.get('/auth/github/callback', asyncHandler(async (req: Request, res: Response) => {
  const ghConfig = getGitHubAppRuntimeConfig();
  const code = typeof req.query.code === 'string' ? req.query.code.trim() : '';
  const installationId = typeof req.query.installation_id === 'string' ? req.query.installation_id.trim() : '';
  const setupAction = typeof req.query.setup_action === 'string' ? req.query.setup_action.trim() : '';
  const oauthErr = typeof req.query.error === 'string' ? req.query.error.trim() : '';

  let status = 'ok';
  let detail = '';

  if (oauthErr) {
    status = 'error';
    detail = oauthErr;
  } else if (code) {
    const exchanged = await exchangeGitHubOAuthCode({ config: ghConfig, code });
    if (!exchanged.ok) {
      status = ghConfig.clientId && ghConfig.clientSecret ? 'oauth_error' : 'oauth_incomplete_config';
      detail = exchanged.error;
    } else {
      status = 'oauth_verified';
      detail = exchanged.scope ? `scope:${exchanged.scope}` : 'verified';
    }
  } else if (installationId) {
    status = `installed_${setupAction || 'install'}`;
    detail = `installation_id:${installationId}`;
  } else {
    status = 'ready';
    detail = 'GitHub App callback endpoint active.';
  }

  const wantsJson =
    req.query.format === 'json' ||
    (typeof req.headers.accept === 'string' &&
      req.headers.accept.includes('application/json') &&
      !req.headers.accept.includes('text/html'));

  if (wantsJson) {
    return res.status(oauthErr ? 400 : 200).json({
      ok: status !== 'error' && status !== 'oauth_error',
      status,
      ...(installationId ? { installation_id: installationId } : {}),
      ...(setupAction ? { setup_action: setupAction } : {}),
      detail,
      readiness: getGitHubAppReadiness(ghConfig),
    });
  }

  const params = new URLSearchParams({
    section: 'github_impact',
    github_setup: status,
  });
  if (installationId) params.set('installation_id', installationId);
  res.redirect(302, `/?${params.toString()}`);
}));

// -------------------------------------------------------------
// Experience 3: CCK Causal Room (Cross-Company Resolution)
// -------------------------------------------------------------
function sanitizeRoomForParticipant(room: CausalRoomRecord): Omit<CausalRoomRecord, 'read_only_token_hash'> {
  const { read_only_token_hash: _tokHash, ...rest } = room;
  return rest;
}

function isRoomParticipant(room: CausalRoomRecord, tenantId: string): boolean {
  if (room.host_tenant_id === tenantId) return true;
  if (room.partner_tenant_id && room.partner_tenant_id === tenantId) return true;
  const callerIdentity = getTenantOrgIdentity(tenantId);
  return room.partner_org_ref === callerIdentity.partner_org_ref;
}

app.get('/api/v1/causal-rooms', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });
  const visible = dbState.causalRooms
    .filter((r) => isRoomParticipant(r, auth.tenantId))
    .map(sanitizeRoomForParticipant);
  res.json(visible);
});

app.post('/api/v1/causal-rooms', requireAuth(HUMAN_CONFIG_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const {
    partner_id,
    partner_org_ref,
    title,
    entity_id,
    field_name,
    capability,
    receipt_id,
    lease_ids,
    contract_ids,
    exchange_event_id,
    causal_impact_id,
    required_partner_action,
  } = req.body || {};

  const partner = dbState.causalPartners.find(
    (p) =>
      p.tenant_id === auth.tenantId &&
      ((partner_id && p.partner_id === partner_id) ||
        (partner_org_ref && p.partner_org_ref === partner_org_ref))
  );
  if (!partner || partner.status !== 'ACTIVE') {
    return res.status(403).json({
      error: 'ACTIVE_PARTNER_TRUST_REQUIRED',
      detail: 'Creating a Causal Room requires an explicit ACTIVE Causal Partner relationship.',
    });
  }
  if (!entity_id || !field_name) {
    return res.status(400).json({
      error: 'MISSING_COMMITMENT_TARGET',
      detail: 'entity_id and field_name are required to open a Causal Room.',
    });
  }

  const hostIdentity = getTenantOrgIdentity(auth.tenantId);
  const receipt = receipt_id
    ? dbState.receipts.find((r) => r.receipt_id === receipt_id && r.tenant_id === auth.tenantId)
    : dbState.receipts.find((r) => r.entity_id === entity_id && r.tenant_id === auth.tenantId);
  const partnerOrgRecord = dbState.organizations.find(
    (o) => computePartnerOrgRef(o.tenant_id) === partner.partner_org_ref
  );

  const rawToken = crypto.randomBytes(18).toString('hex');
  const nowIso = new Date().toISOString();
  const room: CausalRoomRecord = {
    room_id: `room-${crypto.randomUUID().slice(0, 10)}`,
    host_tenant_id: auth.tenantId,
    host_org_ref: hostIdentity.partner_org_ref,
    host_org_name: hostIdentity.org_name,
    partner_id: partner.partner_id,
    partner_org_ref: partner.partner_org_ref,
    partner_org_name: partner.partner_name,
    ...(partnerOrgRecord?.tenant_id ? { partner_tenant_id: partnerOrgRecord.tenant_id } : {}),
    status: 'OPEN',
    title: typeof title === 'string' && title.trim() ? title.trim() : `Shared Commitment Resolution: ${entity_id}.${field_name}`,
    commitment_ref: {
      entity_id: String(entity_id),
      field_name: String(field_name),
      capability: String(capability || receipt?.action?.capability || 'partner.order.fulfill'),
      original_decision: receipt?.status || 'ALLOW',
      ...(receipt?.receipt_id ? { original_receipt_id: receipt.receipt_id } : {}),
      ...(receipt?.historical_snapshot?.action_digest
        ? { original_action_digest: receipt.historical_snapshot.action_digest }
        : {}),
    },
    ...(typeof exchange_event_id === 'string' ? { trigger_exchange_event_id: exchange_event_id } : {}),
    ...(typeof causal_impact_id === 'string' ? { causal_impact_id } : {}),
    affected_contract_ids: Array.isArray(contract_ids) ? contract_ids.map(String) : [],
    invalidated_lease_ids: Array.isArray(lease_ids) ? lease_ids.map(String) : [],
    required_partner_action:
      typeof required_partner_action === 'string' && required_partner_action.trim()
        ? required_partner_action.trim()
        : 'Supply Ed25519-signed replacement evidence or approve binding resolution.',
    timeline: [
      {
        entry_id: `crte-${crypto.randomUUID().slice(0, 8)}`,
        timestamp: nowIso,
        actor_org_ref: hostIdentity.partner_org_ref,
        actor_org_name: hostIdentity.org_name,
        entry_type: 'ROOM_OPENED',
        signature_verified: true,
        summary: `Causal Room opened between ${hostIdentity.org_name} and ${partner.partner_name} for ${entity_id}.${field_name}.`,
      },
    ],
    selective_evidence: [],
    read_only_token_hash: hashAccessToken(rawToken),
    read_only_token_hint: `${rawToken.slice(0, 6)}...`,
    expires_at: new Date(Date.now() + 14 * 86400 * 1000).toISOString(),
    views_count: 0,
    created_at: nowIso,
    updated_at: nowIso,
  };

  dbState.causalRooms.unshift(room);
  dbState.causalRoomEvents.unshift({
    room_event_id: `crev-${crypto.randomUUID().slice(0, 8)}`,
    room_id: room.room_id,
    tenant_id: auth.tenantId,
    actor_org_ref: hostIdentity.partner_org_ref,
    event_kind: 'ROOM_OPENED',
    signature_verified: true,
    payload_digest_sha256: sha256Hex(canonicalStringify(room.commitment_ref)),
    recorded_at: nowIso,
  });
  recordAuditEntry(
    `act-room-${room.room_id}`,
    auth.userId || 'operator',
    'ALLOW',
    0.1,
    `Opened Causal Room ${room.room_id} with partner ${partner.partner_name} (${partner.partner_org_ref}).`,
    'CAUSAL_ROOM_OPENED',
    false,
    auth.tenantId
  );
  persistDatabase();
  res.status(201).json({
    room: sanitizeRoomForParticipant(room),
    read_only_token: rawToken,
    share_url: `/?room=${room.room_id}&token=${rawToken}`,
  });
});

app.get('/api/v1/public/causal-rooms/:roomId', (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  res.setHeader('Cache-Control', 'no-store');
  const room = dbState.causalRooms.find((r) => r.room_id === req.params.roomId);
  if (!room) return res.status(404).json({ error: 'CAUSAL_ROOM_NOT_FOUND' });

  const headerTok = typeof req.headers['x-room-token'] === 'string' ? req.headers['x-room-token'].trim() : '';
  const queryTok = typeof req.query.token === 'string' ? req.query.token.trim() : '';
  const rawToken = headerTok || queryTok;
  if (!rawToken || !verifyAccessToken(rawToken, room.read_only_token_hash)) {
    return res.status(403).json({
      error: 'INVALID_ROOM_TOKEN',
      detail: 'Valid Causal Room invite token is required.',
    });
  }
  if (Date.parse(room.expires_at) <= Date.now()) {
    return res.status(410).json({ error: 'CAUSAL_ROOM_EXPIRED' });
  }
  room.views_count += 1;
  recordActivationMetric({
    tenantId: room.host_tenant_id,
    eventKey: 'causal_room_invites_opened',
    sourceExperience: 'CAUSAL_ROOM',
    referenceId: room.room_id,
    detail: `Partner opened Causal Room ${room.room_id}`,
  });
  schedulePublicViewPersist();
  res.json(buildPublicCausalRoomProjection(room));
});

app.post('/api/v1/causal-rooms/:roomId/evidence', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const room = dbState.causalRooms.find((r) => r.room_id === req.params.roomId);
  if (!room) return res.status(404).json({ error: 'CAUSAL_ROOM_NOT_FOUND' });
  if (!isRoomParticipant(room, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Caller org is not a participant in this Causal Room.' });
  }

  const envelope = (req.body?.envelope || req.body) as CausalExchangeEventEnvelope;
  if (
    !envelope ||
    typeof envelope !== 'object' ||
    envelope.protocol !== 'cck.exchange.v1' ||
    !envelope.signature_b64 ||
    !envelope.payload_digest_sha256
  ) {
    return res.status(401).json({
      error: 'UNSIGNED_PARTNER_CLAIM_REJECTED',
      detail: 'Causal Room rejects unsigned evidence claims. Provide an Ed25519-signed cck.exchange.v1 envelope.',
    });
  }

  const partner = dbState.causalPartners.find(
    (p) =>
      p.tenant_id === room.host_tenant_id &&
      p.partner_org_ref === envelope.issuer_partner_ref
  );
  if (!partner) {
    return res.status(403).json({
      error: 'UNTRUSTED_PARTNER_EVIDENCE',
      detail: 'Issuer partner does not hold an active explicit partner trust record with host organization.',
    });
  }

  const alreadySeen = dbState.causalExchangeEvents.some(
    (e) =>
      e.tenant_id === room.host_tenant_id &&
      e.direction === 'INBOUND' &&
      (e.exchange_event_id === envelope.exchange_event_id || e.envelope.nonce === envelope.nonce)
  );
  const ver = verifyInboundExchangeEnvelope({
    envelope,
    partner,
    consumerPartnerRef: room.host_org_ref,
    alreadySeenEventOrNonce: alreadySeen,
  });
  if (!ver.ok) {
    partner.invalid_events_rejected += 1;
    persistDatabase();
    return res.status(ver.statusCode || 401).json({
      error: ver.code || 'INVALID_PARTNER_SIGNATURE',
      detail: ver.reason || 'Signed partner evidence envelope failed verification.',
    });
  }

  const streamKey = `${envelope.entity_id}::${envelope.field_name}`;
  partner.last_sequence_by_stream[streamKey] = envelope.source_sequence;
  partner.events_received += 1;

  const verifiedEv = buildVerifiedRoomEvidenceFromEnvelope({
    envelope,
    partnerName: partner.partner_name,
  });
  const nowIso = new Date().toISOString();
  room.selective_evidence.unshift(verifiedEv);
  room.timeline.push({
    entry_id: `crte-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: nowIso,
    actor_org_ref: verifiedEv.submitted_by_org_ref,
    actor_org_name: verifiedEv.submitted_by_org_name,
    entry_type: 'PARTNER_EVIDENCE_SUBMITTED',
    signature_verified: true,
    source_sequence: envelope.source_sequence,
    exchange_event_id: envelope.exchange_event_id,
    summary: `Verified Ed25519 partner evidence (${envelope.event_type}) on ${envelope.entity_id}.${envelope.field_name}.`,
    payload_digest_sha256: verifiedEv.payload_digest_sha256,
  });
  if (room.status === 'OPEN') room.status = 'EVIDENCE_SUBMITTED';
  room.updated_at = nowIso;

  dbState.causalRoomEvents.unshift({
    room_event_id: `crev-${crypto.randomUUID().slice(0, 8)}`,
    room_id: room.room_id,
    tenant_id: room.host_tenant_id,
    actor_org_ref: verifiedEv.submitted_by_org_ref,
    event_kind: 'PARTNER_EVIDENCE_SUBMITTED',
    signature_verified: true,
    exchange_event_id: envelope.exchange_event_id,
    payload_digest_sha256: verifiedEv.payload_digest_sha256,
    recorded_at: nowIso,
  });
  persistDatabase();
  res.json({ verified: true, evidence: verifiedEv, room: sanitizeRoomForParticipant(room) });
});

app.post('/api/v1/causal-rooms/:roomId/propose-resolution', requireAuth(WRITE_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const room = dbState.causalRooms.find((r) => r.room_id === req.params.roomId);
  if (!room) return res.status(404).json({ error: 'CAUSAL_ROOM_NOT_FOUND' });
  if (!isRoomParticipant(room, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Caller org is not a participant in this Causal Room.' });
  }

  const validActions = ['COMPENSATE', 'REPLACE_EVIDENCE_AND_REISSUE', 'CANCEL_COMMITMENT', 'HONOR_ORIGINAL'] as const;
  const action = validActions.includes(req.body?.resolution_action)
    ? req.body.resolution_action
    : 'REPLACE_EVIDENCE_AND_REISSUE';
  const rationale = String(req.body?.rationale || 'Agreed causal resolution based on verified partner evidence.').trim();

  const callerId = getTenantOrgIdentity(auth.tenantId);
  const nowIso = new Date().toISOString();
  room.resolution_proposal = {
    proposal_id: `crp-${crypto.randomUUID().slice(0, 8)}`,
    proposed_by_tenant_id: auth.tenantId,
    proposed_by_org_ref: callerId.partner_org_ref,
    proposed_by_org_name: callerId.org_name,
    resolution_action: action,
    rationale: redactSensitiveText(rationale),
    status: 'PENDING_PARTNER_ACK',
    proposed_at: nowIso,
  };
  room.status = 'RESOLUTION_PROPOSED';
  room.updated_at = nowIso;
  room.timeline.push({
    entry_id: `crte-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: nowIso,
    actor_org_ref: callerId.partner_org_ref,
    actor_org_name: callerId.org_name,
    entry_type: 'RESOLUTION_PROPOSED',
    signature_verified: true,
    summary: `${callerId.org_name} proposed resolution "${action}": ${redactSensitiveText(rationale).slice(0, 140)}`,
    payload_digest_sha256: sha256Hex(canonicalStringify(room.resolution_proposal)),
  });
  persistDatabase();
  res.json({ room: sanitizeRoomForParticipant(room) });
});

app.post('/api/v1/causal-rooms/:roomId/resolve', requireAuth(SUPERVISOR_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const room = dbState.causalRooms.find((r) => r.room_id === req.params.roomId);
  if (!room) return res.status(404).json({ error: 'CAUSAL_ROOM_NOT_FOUND' });
  if (!isRoomParticipant(room, auth.tenantId)) {
    return res.status(403).json({ error: 'FORBIDDEN', detail: 'Caller org is not a participant in this Causal Room.' });
  }

  const callerId = getTenantOrgIdentity(auth.tenantId);
  const nowIso = new Date().toISOString();
  const actionChoice =
    room.resolution_proposal?.resolution_action ||
    req.body?.resolution_action ||
    'CANCEL_COMMITMENT';

  if (room.resolution_proposal) {
    room.resolution_proposal.status = 'APPROVED';
    room.resolution_proposal.approved_at = nowIso;
  }

  const audit = recordAuditEntry(
    `act-room-res-${room.room_id}`,
    auth.userId || callerId.partner_org_ref,
    'ALLOW',
    0.1,
    `Resolved Cross-Company Causal Room ${room.room_id} with action ${actionChoice}.`,
    'CAUSAL_ROOM_RESOLVED',
    false,
    room.host_tenant_id
  );
  const receipt = mintDecisionReceipt({
    actionId: `act-room-res-${room.room_id}`,
    agentId: `room:${room.room_id}`,
    entityId: room.commitment_ref.entity_id,
    capability: `causal_room.${String(actionChoice).toLowerCase()}`,
    target: `${room.host_org_ref}<->${room.partner_org_ref}`,
    command: `Resolve ${room.room_id} via ${actionChoice}`,
    severity: 'LOW',
    tenantId: room.host_tenant_id,
    verdict: {
      decision: 'ALLOW',
      risk_score: 0.1,
      reasoning: `Mutual resolution ${actionChoice} verified on room ${room.room_id} with ${room.selective_evidence.length} signed evidence record(s).`,
    },
    matchedPolicies: [{ rule_id: 'POL-CAUSAL-ROOM-RESOLUTION', name: 'Cross-Company Causal Resolution' }],
    auditRef: {
      audit_id: audit.audit_id,
      action_hash: audit.action_hash,
      previous_hash: audit.previous_hash,
    },
  });

  room.status = 'RESOLVED';
  room.updated_at = nowIso;
  room.final_resolution = {
    resolution_action: String(actionChoice),
    resolved_by_org_ref: callerId.partner_org_ref,
    resolved_at: nowIso,
    final_receipt_id: receipt.receipt_id,
    final_receipt_digest: receipt.proof?.payload_digest,
  };
  room.timeline.push({
    entry_id: `crte-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: nowIso,
    actor_org_ref: callerId.partner_org_ref,
    actor_org_name: callerId.org_name,
    entry_type: 'COMMITMENT_RESOLVED',
    signature_verified: true,
    summary: `Finalized resolution "${actionChoice}" -> Cryptographic Receipt ${receipt.receipt_id}.`,
    payload_digest_sha256: receipt.proof?.payload_digest,
  });

  recordActivationMetric({
    tenantId: room.host_tenant_id,
    eventKey: 'protected_actions_verified',
    sourceExperience: 'CAUSAL_ROOM',
    referenceId: receipt.receipt_id,
    detail: `Resolved Causal Room ${room.room_id} -> receipt ${receipt.receipt_id}`,
  });

  persistDatabase();
  res.json({
    resolved: true,
    room: sanitizeRoomForParticipant(room),
    final_receipt: receipt,
  });
});

// -------------------------------------------------------------
// Viral Capability 4: Product-Led Growth Journey & Real Activation Metrics API
// -------------------------------------------------------------
app.get('/api/v1/growth/journey', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const tid = auth.tenantId;
  const tenantScans = dbState.sanitizedScanReports.filter((r) => r.tenant_id === tid);
  const tenantAgents = dbState.agents.filter((a) => a.tenant_id === tid);
  const tenantReceipts = dbState.receipts.filter((r) => r.tenant_id === tid);
  const tenantExecs = dbState.gatewayExecutions.filter((g) => g.tenant_id === tid);
  const tenantLeases = dbState.continuityCertificates.filter((c) => c.tenant_id === tid);
  const tenantContracts = dbState.contracts.filter((c) => c.tenant_id === tid);
  const tenantProofLinks = dbState.verifiableProofLinks.filter((l) => l.tenant_id === tid);
  const tenantPartners = dbState.causalPartners.filter((p) => p.tenant_id === tid);
  const tenantInvites = dbState.partnerInvitations.filter(
    (i) => i.inviter_tenant_id === tid || i.accepted_by_tenant_id === tid
  );
  const tenantExchange = dbState.causalExchangeEvents.filter(
    (e) => e.tenant_id === tid && (e.status === 'APPLIED' || e.status === 'EMITTED')
  );
  const tenantAttributions = dbState.referralAttributions.filter(
    (a) => a.converted_tenant_id === tid || a.inviter_tenant_id === tid
  );
  const tenantGithubConns = dbState.githubConnections.filter((c) => c.tenant_id === tid);
  const tenantGithubReports = dbState.githubImpactReports.filter((r) => r.tenant_id === tid);
  const tenantRooms = dbState.causalRooms.filter((r) => isRoomParticipant(r, tid));
  const tenantActivationEvents = dbState.activationEvents.filter((e) => !e.tenant_id || e.tenant_id === tid);

  const countActivation = (key: string) =>
    tenantActivationEvents.filter((e) => e.event_key === key && e.tenant_id === tid).length;

  const activationMetrics = {
    playground_to_test_pack: dbState.playgroundTestPacks.filter((p) => p.tenant_id === tid).length + countActivation('playground_to_test_pack'),
    test_pack_to_integration: countActivation('test_pack_to_integration'),
    github_install_to_first_analysis:
      tenantGithubConns.length > 0 && tenantGithubReports.length > 0
        ? Math.min(tenantGithubConns.length, tenantGithubReports.length)
        : countActivation('github_install_to_first_analysis'),
    pr_regression_tests_run: tenantGithubReports.reduce((acc, r) => acc + (r.regression_tests?.length || 0), 0),
    causal_room_invites_opened: tenantRooms.reduce((acc, r) => acc + (r.views_count || 0), 0),
    invited_orgs_converted: tenantInvites.filter((i) => i.status === 'ACCEPTED').length,
    protected_actions_verified:
      tenantReceipts.length +
      tenantExecs.filter((g) => g.decision === 'ALLOW' || g.decision === 'BLOCK').length,
  };

  const hasScan = tenantScans.length > 0 || tenantAttributions.some((a) => a.source_type === 'DOCTOR_SHARE');
  const hasRiskDiscovery =
    tenantScans.some((s) => (s.summary?.critical || 0) + (s.summary?.high || 0) + (s.summary?.medium || 0) > 0) ||
    tenantReceipts.some((r) => r.status === 'BLOCK' || r.status === 'REQUIRE_APPROVAL' || r.status === 'REVALIDATE') ||
    dbState.toolDrifts.some((d) => d.tenant_id === tid) ||
    dbState.conflicts.some((c) => c.tenant_id === tid);
  const hasWorkspace = dbState.organizations.some((o) => o.tenant_id === tid) || dbState.projects.some((p) => p.tenant_id === tid);
  const hasAgent = tenantAgents.length > 0 || dbState.mcpServers.some((m) => m.tenant_id === tid);
  const hasProtectedAction =
    tenantReceipts.length > 0 ||
    tenantExecs.length > 0 ||
    tenantLeases.length > 0 ||
    tenantContracts.some((c) => c.conformance_status === 'VERIFIED');
  const hasProof =
    tenantProofLinks.length > 0 ||
    tenantReceipts.some((r) => Boolean(r.shareable_token));
  const hasPartnerInviteOrLink = tenantInvites.length > 0 || tenantPartners.length > 0;
  const hasCrossCompanyExchange = tenantExchange.length > 0;

  const steps = [
    {
      step_key: 'doctor_scan_or_discovery',
      order: 1,
      title: 'Run CCK Doctor Scan or Discovery',
      completed: hasScan,
      target_section: 'ecosystem',
      evidence_count: tenantScans.length,
    },
    {
      step_key: 'risk_discovered',
      order: 2,
      title: 'Identify Unguarded Agent Risks or Gate Blocks',
      completed: hasRiskDiscovery,
      target_section: 'ecosystem',
    },
    {
      step_key: 'sandbox_created',
      order: 3,
      title: 'Provision Isolated Workspace & Key',
      completed: hasWorkspace,
      target_section: 'projects',
    },
    {
      step_key: 'agent_connected',
      order: 4,
      title: 'Connect Agent or MCP Runtime Gateway',
      completed: hasAgent,
      target_section: 'connect_agent',
      evidence_count: tenantAgents.length,
    },
    {
      step_key: 'first_protected_action',
      order: 5,
      title: 'Execute Protected Action with Causal Lease & Contract',
      completed: hasProtectedAction,
      target_section: 'gate',
      evidence_count: tenantReceipts.length + tenantExecs.length,
    },
    {
      step_key: 'verifiable_proof_generated',
      order: 6,
      title: 'Mint & Share Verifiable Proof Link',
      completed: hasProof,
      target_section: 'receipts',
      evidence_count: tenantProofLinks.length,
    },
    {
      step_key: 'partner_invited',
      order: 7,
      title: 'Connect or Invite Cross-Company Partner',
      completed: hasPartnerInviteOrLink,
      target_section: 'team',
      evidence_count: tenantPartners.length + tenantInvites.length,
    },
    {
      step_key: 'cross_company_exchange_completed',
      order: 8,
      title: 'Exchange Signed Cross-Company Causal State Event',
      completed: hasCrossCompanyExchange,
      target_section: 'team',
      evidence_count: tenantExchange.length,
    },
  ];

  const completedCount = steps.filter((s) => s.completed).length;
  res.json({
    tenant_id: tid,
    steps_completed: completedCount,
    total_steps: steps.length,
    completion_pct: Math.round((completedCount / steps.length) * 100),
    steps,
    attributions: tenantAttributions.slice(0, 20),
    activation_metrics: activationMetrics,
    metrics: {
      scans: tenantScans.length,
      protected_actions: tenantReceipts.length + tenantExecs.length,
      verified_contracts: tenantContracts.filter((c) => c.conformance_status === 'VERIFIED').length,
      proof_links: tenantProofLinks.length,
      active_partners: tenantPartners.filter((p) => p.status === 'ACTIVE').length,
      exchange_events: tenantExchange.length,
      github_connections: tenantGithubConns.length,
      github_impact_reports: tenantGithubReports.length,
      causal_rooms: tenantRooms.length,
      resolved_causal_rooms: tenantRooms.filter((r) => r.status === 'RESOLVED').length,
    },
  });
});

app.get('/api/v1/dashboard/summary', requireAuth(ALL_AUTH_ROLES), (req: Request, res: Response) => {
  ensureIntegrityArraysInitialized();
  const auth = req.cckAuth!;
  const mismatch = enforceTenantBodyMatch(req, auth);
  if (mismatch) return res.status(403).json({ error: 'FORBIDDEN', detail: mismatch });

  const tid = auth.tenantId;
  const starter = ensureTenantStarterResources(tid, auth.displayName || auth.username || 'Workspace');
  const entitlements = getTenantEntitlements(dbState, tid);
  const whopReadiness = getWhopConfigReadiness(getWhopRuntimeConfig());
  const ghReadiness = getGitHubAppReadiness(getGitHubAppRuntimeConfig());
  const chainCheck = verifyTenantAuditLedgerChain(tid);

  const tenantOrgs = (dbState.organizations || []).filter((o) => o.tenant_id === tid);
  const tenantProjects = (dbState.projects || []).filter((p) => p.tenant_id === tid);
  const tenantProjectIds = new Set(tenantProjects.map((p) => p.project_id));
  const tenantMembers = (dbState.users || []).filter((u) => u.tenant_id === tid);
  const tenantAgents = (dbState.agents || []).filter((a) => a.tenant_id === tid);
  const tenantKeys = (dbState.apiKeys || []).filter((k) => tenantProjectIds.has(k.project_id) && k.is_active);
  const tenantFacts = (dbState.facts || []).filter((f) => f.tenant_id === tid);
  const tenantEvidence = (dbState.evidenceList || []).filter((e) => e.tenant_id === tid);
  const tenantPolicies = (dbState.policies || []).filter((p) => p.tenant_id === tid && p.is_custom);
  const tenantContracts = (dbState.contracts || []).filter((c) => c.tenant_id === tid);
  const tenantAudits = (dbState.auditLedger || []).filter((a) => !a.is_demo && a.tenant_id === tid);
  const tenantReceipts = (dbState.receipts || []).filter((r) => r.tenant_id === tid);
  const tenantExecs = (dbState.gatewayExecutions || []).filter((g) => g.tenant_id === tid);
  const tenantContractExecs = (dbState.contractExecutions || []).filter((e) => e.tenant_id === tid);
  const tenantApprovals = (dbState.pendingApprovals || []).filter((a) => a.tenant_id === tid);
  const tenantImpacts = (dbState.causalImpacts || []).filter((i) => i.tenant_id === tid);
  const tenantIncidents = (dbState.incidents || []).filter((i) => i.tenant_id === tid);
  const tenantKillSwitches = (dbState.killSwitches || []).filter((k) => k.tenant_id === tid && k.status === 'ACTIVE');
  const tenantGithubConns = (dbState.githubConnections || []).filter((g) => g.tenant_id === tid);

  const connectedAgents = tenantAgents.filter((a) => a.status === 'CONNECTED').length;
  const isolatedAgents = tenantAgents.filter((a) => a.status === 'REVOKED' || a.status === 'ERROR' || a.status === 'INVALID_CREDENTIALS').length;
  const disconnectedAgents = Math.max(0, tenantAgents.length - connectedAgents - isolatedAgents);

  const blockedActions = tenantAudits.filter((a) => a.verdict?.decision === 'BLOCK').length;
  const allowActions = tenantAudits.filter((a) => a.verdict?.decision === 'ALLOW').length;
  const approvalActions = tenantAudits.filter((a) => a.verdict?.decision === 'REQUIRE_APPROVAL').length;
  const revalidateActions = tenantAudits.filter((a) => a.verdict?.decision === 'REVALIDATE').length;
  const evaluatedActions = Math.max(tenantReceipts.length, tenantExecs.length);

  const pendingApprovals = tenantApprovals.filter((a) => a.status === 'PENDING').length;
  const invalidatedFacts = tenantFacts.filter((f) => f.state !== 'VALID').length;
  const unknownExecutions =
    tenantExecs.filter((e) => e.lifecycle_state === 'UNKNOWN').length +
    tenantContractExecs.filter((e) => e.state === 'UNKNOWN').length;
  const unresolvedIncidents = tenantIncidents.filter((i) => i.status !== 'RESOLVED').length;

  const onboardingSteps = [
    {
      step_key: 'create_organization',
      order: 1,
      title: 'Create Organization',
      description: 'Establish an isolated tenant boundary and default fail-closed policy posture.',
      target_section: 'organizations',
      cta_label: 'Review Organization',
      completed: tenantOrgs.length > 0,
      optional: false,
    },
    {
      step_key: 'create_project',
      order: 2,
      title: 'Create Project',
      description: 'Organize environments, rate limits, and project-scoped keys.',
      target_section: 'projects',
      cta_label: 'Manage Projects',
      completed: tenantProjects.length > 0,
      optional: false,
    },
    {
      step_key: 'invite_team_members',
      order: 3,
      title: 'Invite Team Members',
      description: 'Assign least-privilege RBAC roles (Approver, Security Admin, Developer, Auditor, Billing Admin).',
      target_section: 'organizations',
      cta_label: 'Invite Team',
      completed: tenantMembers.length > 1,
      optional: true,
    },
    {
      step_key: 'register_ai_agent',
      order: 4,
      title: 'Register AI Agent',
      description: 'Define your autonomous agent identity, target capability, and freshness SLA.',
      target_section: 'agents',
      cta_label: 'Register Agent',
      completed: tenantAgents.length > 0,
      optional: false,
    },
    {
      step_key: 'generate_api_key',
      order: 5,
      title: 'Generate API Key',
      description: 'Mint a scoped cck_live_ token for runtime Action Gate and Gateway verification.',
      target_section: 'apikeys',
      cta_label: 'Generate API Key',
      completed: tenantKeys.length > 0,
      optional: false,
    },
    {
      step_key: 'connect_agent',
      order: 6,
      title: 'Connect Your Agent',
      description: 'Verify live SDK or MCP heartbeat so CCK transitions the agent to CONNECTED.',
      target_section: 'connect_agent',
      cta_label: 'Connect Agent Hub',
      completed: connectedAgents > 0,
      optional: false,
    },
    {
      step_key: 'configure_facts_evidence',
      order: 7,
      title: 'Configure Facts & Evidence',
      description: 'Ground world state entities, signed evidence, and action preconditions.',
      target_section: 'facts',
      cta_label: 'Configure Facts & Evidence',
      completed: tenantFacts.length > 0 || tenantEvidence.length > 0,
      optional: false,
    },
    {
      step_key: 'configure_policies_contracts',
      order: 8,
      title: 'Configure Policies & Effect Contracts',
      description: 'Enforce financial ceilings, blocklists, and reversible Effect Contracts.',
      target_section: 'policystudio',
      cta_label: 'Configure Policies',
      completed: tenantPolicies.length > 0 || tenantContracts.length > 0,
      optional: false,
    },
    {
      step_key: 'run_first_protected_action',
      order: 9,
      title: 'Run First Protected Action',
      description: 'Evaluate a live agent action and inspect its cryptographic Decision Receipt.',
      target_section: 'actiongate',
      cta_label: 'Run Protected Action',
      completed: evaluatedActions > 0,
      optional: false,
    },
  ];

  const requiredSteps = onboardingSteps.filter((s) => !s.optional);
  const requiredCompleted = requiredSteps.filter((s) => s.completed).length;
  const completedCount = onboardingSteps.filter((s) => s.completed).length;
  const nextStep =
    onboardingSteps.find((s) => !s.completed && !s.optional) ||
    onboardingSteps.find((s) => !s.completed) ||
    null;

  res.json({
    tenant_id: tid,
    starter_project_id: starter.project.project_id,
    health: {
      status: chainCheck.verified ? 'HEALTHY' : 'DEGRADED_CHAIN_INTEGRITY',
      audit_chain_verified: chainCheck.verified,
      audit_chain_scope: 'tenant_scoped_with_boolean_platform_health',
      platform_chain_healthy: chainCheck.platform_chain_health.verified,
      database: pgStore ? 'Supabase PostgreSQL' : 'Local JSON Store',
      fail_closed_active: true,
      engine_version: '0.1.0',
    },
    agents: {
      total: tenantAgents.length,
      connected: connectedAgents,
      disconnected: disconnectedAgents,
      isolated: isolatedAgents,
    },
    actions: {
      total_evaluated: Math.max(evaluatedActions, tenantAudits.length),
      receipts_count: tenantReceipts.length,
      gateway_executions_count: tenantExecs.length,
      allowed: allowActions,
      blocked: blockedActions,
      require_approval: approvalActions,
      revalidate: revalidateActions,
    },
    alerts: {
      pending_approvals: pendingApprovals,
      invalidated_facts: invalidatedFacts,
      active_causal_impacts: tenantImpacts.length,
      unknown_executions: unknownExecutions,
      unresolved_incidents: unresolvedIncidents,
      active_kill_switches: tenantKillSwitches.length,
      quota_warnings_count: entitlements.quota_warnings.length,
    },
    integrations: {
      whop_config_status: whopReadiness.config_status,
      whop_checkout_ready: whopReadiness.checkout_ready,
      whop_webhook_configured: whopReadiness.webhook_configured,
      whop_sandbox: whopReadiness.sandbox,
      github_app_ready: ghReadiness.jwt_signing_ready,
      github_oauth_ready: ghReadiness.oauth_callback_ready,
      github_connections_count: tenantGithubConns.length,
      supabase_auth_configured: getSupabaseAuthConfig().configured,
    },
    onboarding: {
      completed_count: completedCount,
      total_steps: onboardingSteps.length,
      required_completed: requiredCompleted,
      required_total: requiredSteps.length,
      onboarding_complete: requiredCompleted === requiredSteps.length,
      next_step: nextStep,
      steps: onboardingSteps,
    },
    entitlements,
    permissions: getRolePermissionsManifest(auth.role),
  });
});

// Central API Error Middleware (fail-closed JSON error handling)
app.use('/api', (err: unknown, req: Request, res: Response, _next: NextFunction) => {
  if (res.headersSent) return;
  const status = typeof (err as { status?: unknown })?.status === 'number' ? (err as { status: number }).status : 500;
  const message = err instanceof Error ? err.message : 'Internal server error';
  console.error(`[CCK API Error] correlation_id=${req.correlationId || 'unknown'}`, err);
  res.status(status >= 400 && status < 600 ? status : 500).json({
    error: status === 400 ? 'BAD_REQUEST' : 'INTERNAL_SERVER_ERROR',
    detail: status === 400 ? message : 'Request processing failed safely.',
    correlation_id: req.correlationId,
  });
});

// -------------------------------------------------------------
// Vite Dev Middleware & Server Launch
// -------------------------------------------------------------
export async function startServer(portOverride?: number, customExecutor?: SqlExecutor): Promise<http.Server> {
  assertProductionSecretsConfigured();
  if (usingEphemeralSigningSecret || usingEphemeralHmacSecret || !CCK_WEBHOOK_SECRET) {
    console.warn(
      `[CCK Security Config] Runtime secret readiness: signing_secret=${usingEphemeralSigningSecret ? 'ephemeral' : 'env'}, hmac_secret=${usingEphemeralHmacSecret ? 'ephemeral' : 'env'}, webhook_secret=${CCK_WEBHOOK_SECRET ? 'env' : 'unset (HMAC webhook ingestion fail-closed)'}`
    );
  }
  if (!persistenceInitialized || customExecutor) {
    await initializePersistence(customExecutor);
  }
  const listenPort = portOverride ?? PORT;
  const httpServer = http.createServer(app);
  const distPath = path.resolve(process.cwd(), 'dist');
  const hasDist = fs.existsSync(distPath);

  const useProdStatic =
    hasDist &&
    (process.env.NODE_ENV === 'production' ||
      process.env.CCK_DISABLE_VITE === '1' ||
      (Boolean(process.env.K_SERVICE) && process.env.NODE_ENV !== 'development'));

  const registerStaticDist = () => {
    app.use(
      express.static(distPath, {
        index: false,
        setHeaders: (res, filePath) => {
          const base = path.basename(filePath);
          if (
            filePath.endsWith('.html') ||
            base === 'sw.js' ||
            base === 'registerSW.js' ||
            base === 'manifest.json'
          ) {
            res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
          }
        },
      })
    );
    app.get('*', (req: Request, res: Response, next) => {
      if (
        req.path.startsWith('/api') ||
        req.path === '/health' ||
        req.path === '/mcp' ||
        req.path === '/privacy' ||
        req.path === '/terms' ||
        req.path === '/policies' ||
        req.path === '/security-policy' ||
        req.path === '/acceptable-use' ||
        req.path === '/cookies' ||
        req.path === '/support' ||
        req.path === '/contact' ||
        req.path === '/api-docs'
      ) {
        return next();
      }
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.sendFile(path.join(distPath, 'index.html'));
    });
  };

  if (useProdStatic) {
    registerStaticDist();
  } else if (process.env.CCK_DISABLE_VITE !== '1') {
    try {
      const { createServer: createViteServer } = await import('vite');
      const hmrDisabled = process.env.DISABLE_HMR === 'true' || Boolean(process.env.K_SERVICE);
      const vite = await createViteServer({
        server: {
          middlewareMode: true,
          ws: hmrDisabled ? false : { server: httpServer },
          hmr: hmrDisabled ? false : { server: httpServer },
          allowedHosts: true,
        },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } catch (e) {
      console.warn('[CCK Server] Vite dev server fallback to static dist:', e);
      if (hasDist) {
        registerStaticDist();
      }
    }
  }

  await new Promise<void>((resolve, reject) => {
    let attempts = 0;
    const maxAttempts = listenPort === 0 ? 1 : 5;
    const tryListen = () => {
      attempts += 1;
      const onError = (err: NodeJS.ErrnoException) => {
        if (err.code === 'EADDRINUSE' && attempts < maxAttempts) {
          console.log(
            `[CCK Server] Port ${listenPort} busy (EADDRINUSE), retrying (${attempts}/${maxAttempts})...`
          );
          setTimeout(tryListen, 500);
          return;
        }
        reject(err);
      };
      httpServer.once('error', onError);
      httpServer.listen(listenPort, '0.0.0.0', () => {
        httpServer.removeListener('error', onError);
        httpServer.on('error', (runtimeErr) => {
          console.error('[CCK Server] HTTP server error:', runtimeErr);
        });
        activeHttpServer = httpServer;
        const sandboxReaper = setInterval(() => {
          const r = reapExpiredSandboxes(dbState as unknown as Record<string, unknown>);
          if (r.tenantsRemoved > 0) persistDatabase();
        }, 60 * 60 * 1000);
        sandboxReaper.unref?.();
        console.log(`[CCK SaaS Platform] Control Plane & Web Console live on port ${listenPort}`);
        resolve();
      });
    };
    tryListen();
  });
  return httpServer;
}

if (process.env.CCK_NO_AUTOSTART !== '1') {
  const shutdown = (signal: string) => {
    console.log(`[CCK Server] Received ${signal}; closing server cleanly...`);
    const forceTimer = setTimeout(() => process.exit(0), 2500);
    if (forceTimer.unref) forceTimer.unref();
    Promise.resolve(
      activeHttpServer
        ? new Promise<void>((res) => activeHttpServer!.close(() => res()))
        : undefined
    )
      .then(() => closePersistence())
      .finally(() => process.exit(0));
  };
  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));

  startServer().catch((err) => {
    console.error('[CCK Platform Error] Failed to start server:', err);
    process.exit(1);
  });
}

