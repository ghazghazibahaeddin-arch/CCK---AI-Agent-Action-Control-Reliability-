import type {
  TenantSubscriptionRecord,
  BillingHistoryRecord,
  ProcessedWebhookRecord,
  CheckoutAttemptRecord,
} from '../billing/whop_service.ts';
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
} from '../assurance/types.ts';
import type {
  DelegationRecord,
  BudgetPolicyRecord,
  McpServerRecord,
  CapabilityEvidenceReceiptRecord,
} from '../governance/types.ts';
import type {
  KillSwitchRecord,
  CircuitBreakerRule,
  AlertWebhookSubscription,
  WebhookDeliveryRecord,
  SimulationRunRecord,
  CiGateCheckReport,
} from '../assurance/unicorn_engine.ts';
import type {
  ActionExecutionRecord,
  CausalImpactEvent,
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
  CausalPartnerRecord,
  CausalExchangeEventRecord,
  PartnerInvitationRecord,
  ReferralAttributionRecord,
} from '../integrity/types.ts';
import type {
  buildCausalTestPack,
  PlaygroundEvaluationResult,
  PlaygroundScenarioSpec,
} from '../playground/playground_engine.ts';
import type {
  sanitizeScanReportForUpload,
} from '../intelligence/scanner.ts';
import type {
  GitHubChangeImpactReport,
  GitHubConnectionRecord,
} from '../github/change_impact.ts';
import type {
  CausalRoomEventRecord,
  CausalRoomRecord,
} from '../integrity/causal_room.ts';
import type {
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
  SourceHealthProfileRecord,
  ConnectorHarnessReport,
  ConnectorPackageSubmission,
  PrGuardianEvaluationReport,
  TrustProfileRecord,
  PublisherOwnershipClaim,
  AdoptionAnalyticsRecord,
  SharedDoctorReportRecord,
  ScanReport,
  FactRiskClass,
} from '../intelligence/types.ts';

export interface ProjectRecord {
  project_id: string;
  name: string;
  tenant_id: string;
  description: string;
  connectors: string[];
  rate_limit_per_minute: number;
  active_agents: number;
  created_at: string;
}

export const ALLOWED_API_KEY_SCOPES = [
  '*',
  'gate:evaluate',
  'gate:execute',
  'mcp:invoke',
  'evidence:write',
  'receipts:read',
  'agent:heartbeat',
] as const;

export type ApiKeyScope = (typeof ALLOWED_API_KEY_SCOPES)[number];

export interface ApiKeyRecord {
  key_id: string;
  project_id: string;
  name: string;
  key_prefix: string;
  key_hash: string;
  created_at: string;
  is_active: boolean;
  scopes?: string[];
  last_used_at?: string;
  rotated_from_key_id?: string;
  revoked_at?: string;
}

export interface FactRecord {
  entity_id: string;
  field_name: string;
  value: unknown;
  source: string;
  observed_at: string;
  event_time?: string;
  source_event_id?: string;
  source_sequence?: number;
  version: number;
  previous_version?: number;
  state: 'VALID' | 'INVALIDATED' | 'STALE' | 'UNKNOWN' | 'CONFLICT' | 'REVOKED';
  evidence_id?: string;
  evidence_ids?: string[];
  evidence_hashes?: string[];
  ttl_seconds: number;
  field_fingerprint: string;
  tenant_id?: string;
  risk_class?: FactRiskClass;
  expires_at?: string;
  change_timestamps?: string[];
  stability_score?: number;
  invalidation_reason?: string;
}

export interface EvidenceRecord {
  evidence_id: string;
  tenant_id?: string;
  entity_id: string;
  field_name: string;
  raw_payload: Record<string, unknown>;
  source: string;
  observed_at: string;
  event_time?: string;
  source_event_id?: string;
  source_sequence?: number;
  payload_hash: string;
  expires_at?: string;
  revoked?: boolean;
  revoked_at?: string;
  revocation_reason?: string;
  integrity_status?: 'VALID' | 'EXPIRED' | 'REVOKED' | 'CORRUPTED';
  previous_evidence_id?: string;
  metadata?: Record<string, unknown>;
}

export interface DependencyRecord {
  dep_id: string;
  tenant_id?: string;
  project_id: string;
  action_capability: string;
  required_fact_entity: string;
  required_fact_field: string;
  max_age_seconds: number;
  pinned_fact_version?: number;
  pinned_evidence_hashes?: string[];
  contract_id?: string;
  created_at: string;
}

export interface PolicyRule {
  rule_id: string;
  tenant_id?: string;
  name: string;
  description: string;
  capability_pattern: string;
  target_pattern: string;
  action_effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
  rollout_mode?: 'ENFORCE' | 'SHADOW';
  max_amount_usd?: number;
  blocked_keywords?: string[];
  risk_level: string;
  is_active: boolean;
  is_custom?: boolean;
  created_at?: string;
}

export interface PendingApprovalRecord {
  approval_id: string;
  tenant_id?: string;
  action_id: string;
  agent_id: string;
  capability: string;
  target: string;
  command: string;
  reason: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'INVALIDATED' | 'EXPIRED' | 'CONSUMED';
  created_at: string;
  reviewer?: string;
  reviewer_user_id?: string;
  requested_by_user_id?: string;
  requested_by_username?: string;
  requested_by_role?: string;
  requested_by_agent_id?: string;
  enforce_distinct_approver?: boolean;
  action_digest?: string;
  entity_id?: string;
  parameters?: Record<string, unknown>;
  amount_usd?: number;
  destination?: string;
  delegation_chain_digest?: string;
  policy_version_digest?: string;
  contract_id?: string;
  contract_version?: string;
  fact_refs?: FactVersionRef[];
  dependency_graph_version?: number;
  expires_at?: string;
  resolved_at?: string;
  consumed_at?: string;
  consumed_execution_id?: string;
  invalidated_reason?: string;
}

export interface WorkspaceRecord {
  workspace_id: string;
  name: string;
  owner_uid: string;
  created_at: string;
}

export interface OrganizationRecord {
  org_id: string;
  tenant_id: string;
  name: string;
  slug: string;
  owner_user_id: string;
  environment: 'production' | 'sandbox';
  default_guardrail_mode: 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY';
  created_at: string;
  updated_at: string;
}

export interface EntityRecord {
  entity_id: string;
  tenant_id: string;
  entity_type: 'customer' | 'order' | 'account' | 'resource' | 'service' | 'agent' | 'other';
  display_name: string;
  status: 'ACTIVE' | 'ARCHIVED';
  metadata?: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface GatewayExecutionRecord {
  execution_id: string;
  tenant_id: string;
  project_id?: string;
  agent_id: string;
  action_id: string;
  receipt_id?: string;
  certificate_id?: string;
  lease_id?: string;
  causal_impact_id?: string;
  approval_id?: string;
  action_digest?: string;
  idempotency_key?: string;
  parameters_hash?: string;
  capability: string;
  target: string;
  downstream_url?: string;
  downstream_method?: string;
  decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
  lifecycle_state?: ExecutionLifecycleState;
  downstream_called: boolean;
  upstream_status: number | null;
  downstream_response?: unknown;
  effect_footprint?: EffectFootprintSpec;
  effect_verification?: EffectVerificationReport;
  reconciled_at?: string;
  reconcile_outcome?: string;
  reconciliation_status?: ActionExecutionRecord['reconciliation_status'];
  error?: string;
  recorded_at: string;
}

export interface TenantSettingsRecord {
  setting_id: string;
  tenant_id: string;
  default_guardrail_mode: 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY';
  /** When true, request-level mode cannot downgrade below max(org default, agent guardrail_mode). */
  enforce_guardrail_floor?: boolean;
  fail_closed_on_stale: boolean;
  egress_strict_https: boolean;
  max_rate_limit_per_minute: number;
  updated_at: string;
}

export interface AuditChainAnchor {
  anchor_version: '1.0';
  total_records: number;
  genesis_hash: string;
  latest_hash: string;
  last_audit_id: string | null;
  records_digest?: string;
  anchored_at: string;
  kid: string;
  algorithm: 'Ed25519';
  signature: string;
}

export interface AuditRecord {
  audit_id: string;
  action_id: string;
  agent_id: string;
  tenant_id?: string;
  action_hash: string;
  previous_hash: string;
  verdict: {
    decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE' | 'OBSERVE';
    risk_score: number;
    reasoning?: string;
  };
  execution_status: string;
  recorded_at: string;
  is_demo?: boolean;
  chain_kid?: string;
  chain_seal?: string;
}

export interface DecisionReceiptRecord {
  receipt_id: string;
  action_id: string;
  tenant_id?: string;
  timestamp: string;
  status: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
  action: {
    capability: string;
    target: string;
    command: string;
    severity?: string;
  };
  agent_id: string;
  entity_id: string;
  relevant_facts: Array<{
    entity_id: string;
    field_name: string;
    value: unknown;
    state: string;
    version: number;
    observed_at: string;
  }>;
  evidence: Array<{
    evidence_id: string;
    source: string;
    payload_hash: string;
    observed_at: string;
    integrity_status?: string;
  }>;
  dependency: {
    dep_id?: string;
    required_fact_entity?: string;
    required_fact_field?: string;
    max_age_seconds?: number;
    drift_detected?: boolean;
  };
  matched_policies: Array<{
    rule_id: string;
    name: string;
  }>;
  verdict: {
    decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
    risk_score: number;
    reasoning: string;
    remediation_suggestions?: string[];
  };
  audit_ref: {
    audit_id: string;
    action_hash: string;
    previous_hash: string;
  };
  redacted: boolean;
  shareable_token: string;
  is_demo?: boolean;
  proof?: {
    payload_digest: string;
    hmac_signature: string;
    algorithm?: 'Ed25519';
    key_id?: string;
    ed25519_signature?: string;
    public_key_pem?: string;
  };
  certificate_ref?: {
    certificate_id: string;
    action_digest: string;
    expires_at: string;
    nonce: string;
    kid: string;
  };
  causal_lease_ref?: {
    lease_id: string;
    status: string;
    expires_at: string;
    kid: string;
    invalidated_by_impact_id?: string;
  };
  effect_footprint?: EffectFootprintSpec;
  effect_verification?: EffectVerificationReport;
  causal_impact_refs?: Array<{
    impact_id: string;
    trigger_type: string;
    trigger_ref: string;
    reason: string;
    created_at: string;
  }>;
  historical_snapshot?: HistoricalCausalSnapshot;
}

export interface AgentRecord {
  agent_id: string;
  project_id: string;
  tenant_id: string;
  name: string;
  framework: 'langgraph' | 'openai' | 'crewai' | 'mcp' | 'custom_http';
  target_capability: string;
  target_resource: string;
  guardrail_mode: 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY';
  freshness_ttl_seconds: number;
  webhook_url?: string;
  created_at: string;
  last_seen_at?: string;
  last_evaluated_at?: string;
  total_evaluations: number;
  blocked_evaluations: number;
  status: 'CONNECTED' | 'DISCONNECTED' | 'INVALID_CREDENTIALS' | 'REVOKED' | 'ERROR';
  key_id?: string;
}

export interface UserAccountRecord {
  user_id: string;
  username: string;
  email?: string;
  display_name: string;
  password_hash: string;
  role: AuthRole;
  tenant_id: string;
  auth_provider: 'password' | 'supabase' | 'sandbox';
  created_at: string;
}

export interface SessionRecord {
  session_id: string;
  token_hash: string;
  user_id: string;
  username: string;
  display_name: string;
  role: AuthRole;
  tenant_id: string;
  auth_provider: 'password' | 'supabase' | 'sandbox';
  created_at: string;
  expires_at: string;
  revoked?: boolean;
}

export type AuthRole =
  | 'org_owner'
  | 'admin'
  | 'supervisor'
  | 'security_admin'
  | 'approver'
  | 'developer'
  | 'operator'
  | 'billing_admin'
  | 'auditor'
  | 'viewer'
  | 'agent_principal'
  | 'agent';

export interface TeamInvitationRecord {
  invitation_id: string;
  tenant_id: string;
  email: string;
  display_name: string;
  role: AuthRole;
  token_hash: string;
  invited_by_user_id: string;
  status: 'pending' | 'accepted' | 'revoked' | 'expired';
  expires_at: string;
  created_at: string;
  updated_at: string;
  accepted_at?: string;
  accepted_user_id?: string;
  revoked_at?: string;
  resent_count: number;
}

export interface CCKDatabaseSchema {
  users: UserAccountRecord[];
  sessions: SessionRecord[];
  workspaces: WorkspaceRecord[];
  projects: ProjectRecord[];
  agents: AgentRecord[];
  apiKeys: ApiKeyRecord[];
  facts: FactRecord[];
  evidenceList: EvidenceRecord[];
  dependencies: DependencyRecord[];
  policies: PolicyRule[];
  pendingApprovals: PendingApprovalRecord[];
  auditLedger: AuditRecord[];
  receipts: DecisionReceiptRecord[];
  lastChainHash: string;
  auditAnchor?: AuditChainAnchor;
  // Decision & Action Assurance Capabilities
  contracts: ActionContractRecord[];
  contractExecutions: ContractExecutionRecord[];
  factHistory: FactVersionHistoryRecord[];
  conflicts: ConflictRecord[];
  revalidations: RevalidationNoticeRecord[];
  mandates: AgentMandateRecord[];
  skills: SkillRecord[];
  skillImpactReceipts: SkillImpactReceiptRecord[];
  incidents: IncidentRecord[];
  correctionPacks: CorrectionPackRecord[];
  replayPacks: ReplayPackRecord[];
  // Advanced Agent Governance & Assurance Capabilities
  delegations: DelegationRecord[];
  budgets: BudgetPolicyRecord[];
  mcpServers: McpServerRecord[];
  capabilityEvidenceReceipts: CapabilityEvidenceReceiptRecord[];
  // Unicorn Capabilities: Kill Switches, Circuit Breakers, Simulator, Webhooks, CI Gate
  killSwitches: KillSwitchRecord[];
  circuitBreakers: CircuitBreakerRule[];
  alertWebhooks: AlertWebhookSubscription[];
  webhookDeliveries: WebhookDeliveryRecord[];
  simulationRuns: SimulationRunRecord[];
  ciGateReports: CiGateCheckReport[];
  // Batch 1: Fact Intelligence + Tool Intelligence + Runtime Enforcement
  freshnessPolicies: FreshnessPolicyRecord[];
  changeSources: ChangeSourceRecord[];
  changeEvents: ChangeEventRecord[];
  failedChangeEvents: FailedChangeEventRecord[];
  semanticDiffs: SemanticDiffResult[];
  dependencyNodes: DependencyNodeRecord[];
  dependencyEdges: DependencyEdgeRecord[];
  invalidationCascades: InvalidationCascadeRecord[];
  toolIdentities: ToolIdentityRecord[];
  toolDrifts: ToolDriftFinding[];
  permissionGrants: PermissionGrantRecord[];
  mcpUpstreams: McpUpstreamToolRecord[];
  mcpGatewayInvocations: McpGatewayInvocationRecord[];
  // Batch 2: Conflict Resolution, Smart Revalidation, Secret Broker, Isolation, Data Flow, Network Egress, Behavior Baseline & Safe Replay
  factObservations: FactSourceObservation[];
  conflictPolicies: ConflictResolutionPolicy[];
  conflictEvaluations: MultiSourceConflictEvaluation[];
  revalidationPlans: RevalidationPlanRecord[];
  vaultSecrets: RegisteredSecretRecord[];
  secretLeases: EphemeralSecretLease[];
  secretAccessLogs: SecretAccessAuditRecord[];
  invocationContexts: InvocationContextSnapshot[];
  dataClassifications: DataClassificationRule[];
  dataFlowPolicies: DataFlowPolicyRecord[];
  dataFlowEvaluations: DataFlowEvaluationResult[];
  egressPolicies: NetworkEgressPolicyRecord[];
  egressReceipts: EgressDecisionReceipt[];
  behaviorBaselines: ToolBehaviorBaselineRecord[];
  behaviorDrifts: BehaviorDriftEventRecord[];
  safeReplayPacks: SafeReplayPackRecord[];
  // Batch 3: Source Health, Connector SDK & Harness, Scanner, PR Guardian, Trust Registry, Privacy Analytics
  sourceHealthProfiles: SourceHealthProfileRecord[];
  connectorHarnessReports: ConnectorHarnessReport[];
  connectorSubmissions: ConnectorPackageSubmission[];
  sanitizedScanReports: Array<ReturnType<typeof sanitizeScanReportForUpload> & { tenant_id?: string }>;
  prGuardianReports: PrGuardianEvaluationReport[];
  trustProfiles: TrustProfileRecord[];
  publisherClaims: PublisherOwnershipClaim[];
  adoptionAnalytics: AdoptionAnalyticsRecord;
  // Whop Subscriptions & Billing Entitlements
  subscriptions: TenantSubscriptionRecord[];
  billingHistory: BillingHistoryRecord[];
  processedWebhooks: ProcessedWebhookRecord[];
  checkoutAttempts: CheckoutAttemptRecord[];
  // Organizations, Explicit Entities, Proxy Executions & Tenant Settings
  organizations: OrganizationRecord[];
  entities: EntityRecord[];
  gatewayExecutions: GatewayExecutionRecord[];
  tenantSettings: TenantSettingsRecord[];
  // Deep Causal Action Integrity Engine
  continuityCertificates: DecisionContinuityCertificate[];
  actionExecutions: ActionExecutionRecord[];
  consumedNonces: ConsumedNonceRecord[];
  signingPublicKeys: SigningKeyPublicMeta[];
  tenantCausalEpochs: TenantCausalEpochRecord[];
  causalImpacts: CausalImpactEvent[];
  // Viral Product Capabilities: Doctor Shared Reports, Verifiable Proof Links, Cross-Company Causal Exchange, Growth Attribution
  sharedDoctorReports: SharedDoctorReportRecord[];
  verifiableProofLinks: VerifiableProofLinkRecord[];
  causalPartners: CausalPartnerRecord[];
  causalExchangeEvents: CausalExchangeEventRecord[];
  partnerInvitations: PartnerInvitationRecord[];
  referralAttributions: ReferralAttributionRecord[];
  // Three Viral Experiences: Action Playground, GitHub Change Impact, Causal Room & Real Activation Telemetry
  playgroundShares: Array<{
    share_token: string;
    share_id: string;
    created_at: string;
    expires_at: string;
    views_count: number;
    evaluation: PlaygroundEvaluationResult;
    test_pack: ReturnType<typeof buildCausalTestPack>;
  }>;
  playgroundTestPacks: Array<{
    pack_id: string;
    tenant_id?: string;
    created_at: string;
    pack: ReturnType<typeof buildCausalTestPack>;
  }>;
  githubConnections: GitHubConnectionRecord[];
  githubImpactReports: GitHubChangeImpactReport[];
  githubImpactShares: Array<{
    share_token: string;
    impact_report_id: string;
    created_at: string;
    expires_at: string;
    views_count: number;
    report: GitHubChangeImpactReport;
  }>;
  causalRooms: CausalRoomRecord[];
  causalRoomEvents: CausalRoomEventRecord[];
  activationEvents: Array<{
    activation_id: string;
    tenant_id?: string;
    event_key:
      | 'playground_to_test_pack'
      | 'test_pack_to_integration'
      | 'github_install_to_first_analysis'
      | 'pr_regression_tests_run'
      | 'causal_room_invites_opened'
      | 'invited_orgs_converted'
      | 'protected_actions_verified';
    source_experience: 'PLAYGROUND' | 'GITHUB_IMPACT' | 'CAUSAL_ROOM' | 'GATEWAY';
    reference_id?: string;
    detail?: string;
    created_at: string;
  }>;
  teamInvitations: TeamInvitationRecord[];
  supportInquiries?: SupportInquiryRecord[];
}

export interface SupportInquiryRecord {
  ticket_id: string;
  tenant_id?: string;
  email: string;
  category: 'bug' | 'inquiry' | 'billing' | 'privacy' | 'security';
  subject: string;
  message: string;
  status: 'open' | 'acknowledged' | 'resolved';
  email_notified: boolean;
  created_at: string;
}
