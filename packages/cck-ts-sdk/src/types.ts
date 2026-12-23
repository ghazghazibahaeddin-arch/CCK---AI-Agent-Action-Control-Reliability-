/**
 * Core type definitions for CCK TypeScript SDK.
 */

export interface AgentIdentity {
  agent_id: string;
  name: string;
  version?: string;
  tenant_id?: string;
  trust_tier?: 'sandboxed' | 'standard' | 'privileged' | 'admin';
}

export type ActionSeverity = 'INFORMATIONAL' | 'STANDARD' | 'MUTATION' | 'DESTRUCTIVE';

export type VerdictDecision = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE' | 'SIMULATE_ONLY';

export interface EffectFootprintSpec {
  expected_direct_effects: string[];
  expected_indirect_effects: string[];
  affected_resources: string[];
  downstream_operation: string;
  verification_method: 'HTTP_STATUS_AND_PAYLOAD' | 'RECONCILIATION_PROBE' | 'SIGNED_ACK' | 'NONE';
  expected_status_range?: [number, number];
  expected_response_fields?: Record<string, unknown>;
}

export interface EffectVerificationReport {
  status: 'VERIFIED' | 'MISMATCH' | 'UNCERTAIN' | 'NOT_EXECUTED' | 'PENDING_VERIFICATION';
  verification_method: string;
  expected_effects: string[];
  matched_effects: string[];
  unmet_effects: string[];
  affected_resources: string[];
  actual_status: number | null;
  actual_downstream_ref?: string;
  actual_effect_summary: string;
  downstream_dispatched: boolean;
  verified_at: string;
  proof_digest?: string;
}

export interface CausalImpactEvent {
  impact_id: string;
  tenant_id: string;
  trigger_type:
    | 'FACT_CHANGE'
    | 'EVIDENCE_REVOCATION'
    | 'CONFLICT_DETECTED'
    | 'POLICY_CHANGE'
    | 'CONTRACT_REVOCATION'
    | 'DELEGATION_REVOCATION'
    | 'DEPENDENCY_CHANGE';
  trigger_ref: string;
  source?: string;
  source_event_id?: string;
  entity_id?: string;
  field_name?: string;
  reason: string;
  graph_version_before: number;
  graph_version_after: number;
  invalidated_lease_ids: string[];
  invalidated_approval_ids: string[];
  affected_dependency_node_ids: string[];
  affected_capabilities: string[];
  cascade_id?: string;
  created_at: string;
}

export interface AgentAction {
  action_id?: string;
  agent: AgentIdentity;
  session_id: string;
  capability: string;
  target: string;
  command?: string;
  entity_id?: string;
  tool_id?: string;
  delegation_id?: string;
  contract_id?: string;
  approval_id?: string;
  lease_id?: string;
  lease_token?: string;
  certificate_id?: string;
  certificate_token?: string;
  effect_footprint?: Partial<EffectFootprintSpec>;
  amount_usd?: number;
  destination?: string;
  trace_id?: string;
  tenant_id?: string;
  parameters?: Record<string, unknown>;
  severity?: ActionSeverity;
  idempotency_key?: string;
}

export interface PolicyMatch {
  rule_id: string;
  rule_name: string;
  effect: VerdictDecision;
  reason: string;
  risk_score: number;
}

export interface ExecutionVerdict {
  verdict_id: string;
  action_id: string;
  decision: VerdictDecision;
  risk_level: string;
  risk_score: number;
  reason: string;
  matched_policies: PolicyMatch[];
  remediation_suggestions: string[];
  evaluated_at: string;
  shadow_mode?: boolean;
  simulated_decision?: VerdictDecision;
  receipt_id?: string;
  action_digest?: string;
  lease_id?: string;
  lease_token?: string;
  causal_lease?: Record<string, unknown>;
  certificate_id?: string;
  certificate_token?: string;
  certificate?: Record<string, unknown>;
  effect_footprint?: EffectFootprintSpec;
  approval_id?: string;
  fact_refs?: Array<Record<string, unknown>>;
  evidence_refs?: Array<Record<string, unknown>>;
  dependency_graph_version?: number;
  policy_version_digest?: string;
}

export interface DecisionReceipt {
  receipt_id: string;
  action_id: string;
  decision: VerdictDecision | string;
  agent_id: string;
  tenant_id: string;
  project_id: string;
  capability: string;
  target_resource: string;
  risk_score: number;
  timestamp: string;
  rule_name: string;
  receipt_hash: string;
  verified_chain_status: boolean;
  status?: VerdictDecision | string;
  action?: { capability?: string; target?: string; command?: string; severity?: string };
  verdict?: { decision?: VerdictDecision | string; risk_score?: number; reasoning?: string };
  matched_policies?: Array<{ rule_id: string; name: string }>;
  audit_ref?: { audit_id?: string; action_hash?: string; previous_hash?: string };
  proof?: {
    hmac_signature?: string;
    payload_digest?: string;
    algorithm?: string;
    key_id?: string;
    ed25519_signature?: string;
    public_key_pem?: string;
  };
  certificate_ref?: {
    certificate_id: string;
    action_digest: string;
    kid: string;
    expires_at: string;
  };
  causal_lease_ref?: {
    lease_id: string;
    status?: string;
    action_digest?: string;
    expires_at: string;
    kid?: string;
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
  historical_snapshot?: Record<string, unknown>;
  shareable_token?: string;
}

export interface HeartbeatResult {
  status: 'CONNECTED' | 'DISCONNECTED' | 'INVALID_CREDENTIALS' | 'REVOKED' | 'ERROR';
  agent_id: string;
  last_seen_at: string;
  heartbeat_acknowledged: boolean;
  message?: string;
}

export interface CCKClientOptions {
  baseUrl?: string;
  apiKey?: string;
  sessionToken?: string;
  tenantId?: string;
  timeoutMs?: number;
  maxRetries?: number;
}

export interface GatewayExecuteRequest extends AgentAction {
  downstream_url?: string;
  downstream_method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  downstream_headers?: Record<string, string>;
  downstream_body?: unknown;
  allow_loopback?: boolean;
  project_id?: string;
  contract_id?: string;
  shadow_mode?: boolean;
  timeout_ms?: number;
  compensation_supported?: boolean;
  compensation_action?: Record<string, unknown>;
}

export interface GatewayExecuteResult {
  http_status: number;
  executed: boolean;
  downstream_called: boolean;
  decision: VerdictDecision;
  action_id: string;
  receipt_id?: string;
  execution_id?: string;
  execution_state?: string;
  lease_id?: string;
  causal_impact_id?: string;
  certificate_id?: string;
  certificate_token?: string;
  action_digest?: string;
  approval_id?: string;
  commit_verification?: Record<string, unknown>;
  effect_footprint?: EffectFootprintSpec;
  effect_verification?: EffectVerificationReport;
  reconciliation_required?: boolean;
  reconciliation_status?: string;
  risk_score?: number;
  reason?: string;
  upstream_status?: number | null;
  downstream_response?: unknown;
  idempotency_replay?: boolean;
  error?: string;
  detail?: string;
}

export type DisclosurePreset = 'MINIMAL_AUDITOR' | 'PARTNER_COMPLIANCE' | 'FULL_REDACTED' | 'CUSTOM';

export interface ProofLinkSummary {
  proof_id: string;
  receipt_id: string;
  action_id: string;
  tenant_id: string;
  disclosure_preset: DisclosurePreset;
  disclosed_fields: string[];
  audience_hint?: string;
  passcode_required: boolean;
  expires_at: string;
  max_views?: number;
  views_count: number;
  revoked: boolean;
  revoked_at?: string;
  revoke_reason?: string;
  sanitized_claim_digest_sha256: string;
  proof_signature_b64?: string;
  proof_key_id?: string;
  verification_history: Array<{
    verified_at: string;
    result: string;
    verifier_source: string;
    summary: string;
  }>;
  created_at: string;
}

export interface CreateProofLinkResult {
  proof_link: ProofLinkSummary;
  access_token: string;
  proof_url: string;
  api_json_url: string;
}

export interface ContractTemplate {
  template_id: string;
  name: string;
  description: string;
  category: string;
  version: string;
  action_capability: string;
  target_resource: string;
  required_evidence: string[];
  applicable_invariants: string[];
  policy_refs: string[];
  effect_footprint: EffectFootprintSpec;
  idempotency_required: boolean;
  unknown_outcome_policy: 'FAIL_CLOSED_PROBE' | 'COMPENSATE' | 'REQUIRE_APPROVAL';
  max_occurrences: number;
  spending_ceiling: number;
  compensation_supported: boolean;
  compensation_capability?: string;
}

export interface ContractConformanceReport {
  report_id: string;
  contract_id: string;
  version: string;
  status: 'VERIFIED' | 'FAILED';
  passed_count: number;
  total_count: number;
  ran_at: string;
  cases: Array<{
    case_id: string;
    name: string;
    passed: boolean;
    detail: string;
    expected: string;
    observed: string;
  }>;
}

export interface CausalExchangeIdentity {
  partner_org_ref: string;
  org_name: string;
  key_id: string;
  algorithm: string;
  public_key_pem: string;
}

export type CausalExchangeEventType =
  | 'FACT_UPDATE'
  | 'EVIDENCE_REVOKED'
  | 'COMMITMENT_INVALIDATED'
  | 'FULFILLMENT_CONFIRMED'
  | 'CONFLICT_NOTICE';

export interface CausalPartner {
  partner_id: string;
  tenant_id: string;
  partner_org_ref: string;
  partner_name: string;
  partner_domain?: string;
  public_key_pem: string;
  key_id?: string;
  allowed_event_types: CausalExchangeEventType[];
  allowed_entity_prefixes: string[];
  direction: 'INBOUND' | 'OUTBOUND' | 'BIDIRECTIONAL';
  webhook_url?: string;
  status: 'ACTIVE' | 'SUSPENDED' | 'REVOKED';
  events_received: number;
  events_emitted: number;
  invalid_events_rejected: number;
  reliability_score: number;
  created_at: string;
  revoked_at?: string;
}

export interface GrowthJourneySummary {
  tenant_id: string;
  steps_completed: number;
  total_steps: number;
  completion_pct: number;
  next_recommended_step?: Record<string, unknown> | null;
  steps: Array<{
    step_key: string;
    order: number;
    title: string;
    completed: boolean;
    target_section: string;
    evidence_count?: number;
  }>;
  referrals?: Record<string, unknown>;
  activation_metrics?: Record<string, number>;
  metrics?: Record<string, number>;
}

export interface PlaygroundEvaluateResult {
  run_id: string;
  scenario: Record<string, unknown>;
  execution_mode: 'LIVE_CCK_EXECUTION' | 'LOCAL_SIMULATION' | 'STATIC_ANALYSIS';
  execution_honesty_notice: string;
  baseline: Record<string, unknown>;
  after_trigger: Record<string, unknown>;
  decision_flipped: boolean;
  verdict_delta: string;
  causal_chain: Array<Record<string, unknown>>;
  remediation_guidance: string[];
  evaluated_at: string;
}

export interface GitHubChangeImpactResult {
  impact_report_id: string;
  repository: string;
  pr_number?: number;
  base_sha: string;
  head_sha: string;
  verdict: 'PASS' | 'WARN' | 'BLOCK' | 'UNKNOWN';
  ci_conclusion: string;
  merge_blocked: boolean;
  coverage_status: 'MAPPED' | 'PARTIAL' | 'UNKNOWN';
  affected_protected_actions: Array<Record<string, unknown>>;
  invalidated_assumptions: string[];
  unmapped_changes: Array<Record<string, unknown>>;
  regression_tests: Array<Record<string, unknown>>;
  required_fixes: string[];
  pr_comment_markdown: string;
  check_run_payload: Record<string, unknown>;
  sanitized_share_url?: string;
}

export interface CausalRoomSummary {
  room_id: string;
  host_tenant_id: string;
  host_org_ref: string;
  host_org_name: string;
  partner_id: string;
  partner_org_ref: string;
  partner_org_name: string;
  status: string;
  title: string;
  commitment_ref: Record<string, unknown>;
  affected_contract_ids: string[];
  invalidated_lease_ids: string[];
  required_partner_action: string;
  timeline: Array<Record<string, unknown>>;
  selective_evidence: Array<Record<string, unknown>>;
  resolution_proposal?: Record<string, unknown>;
  final_resolution?: Record<string, unknown>;
}


