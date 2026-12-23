export type ExecutionLifecycleState =
  | 'PREPARED'
  | 'EVALUATED'
  | 'APPROVAL_PENDING'
  | 'AUTHORIZED'
  | 'DISPATCHING'
  | 'CONFIRMED'
  | 'FAILED'
  | 'UNKNOWN'
  | 'COMPENSATION_REQUIRED'
  | 'COMPENSATED'
  | 'BLOCKED';

export interface SigningKeyPublicMeta {
  kid: string;
  algorithm: 'Ed25519';
  public_key_pem: string;
  status: 'ACTIVE' | 'RETIRED';
  created_at: string;
  rotated_at?: string;
  rotation_salt?: string;
}

export interface FactVersionRef {
  entity_id: string;
  field_name: string;
  version: number;
  previous_version?: number;
  field_fingerprint: string;
  state: string;
  observed_at: string;
  event_time?: string;
  source: string;
  source_event_id?: string;
  source_sequence?: number;
  evidence_id?: string;
  evidence_hashes?: string[];
}

export interface EvidenceVersionRef {
  evidence_id: string;
  source: string;
  payload_hash: string;
  observed_at: string;
  event_time?: string;
  source_event_id?: string;
  source_sequence?: number;
  integrity_status: 'VALID' | 'EXPIRED' | 'REVOKED' | 'CORRUPTED';
  expires_at?: string;
}

export interface CanonicalActionInput {
  tenant_id: string;
  project_id?: string;
  agent_id: string;
  capability: string;
  target: string;
  entity_id?: string;
  command?: string;
  parameters?: Record<string, unknown>;
  amount_usd?: number;
  destination?: string;
  delegation_id?: string;
  contract_id?: string;
}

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

export interface DecisionContinuityCertificate {
  certificate_id: string;
  lease_id?: string;
  version: 'dcc.v1';
  tenant_id: string;
  project_id: string;
  agent_id: string;
  principal_id: string;
  delegation_chain: {
    delegation_id?: string;
    chain_ids: string[];
    chain_digest: string;
    max_hop_depth?: number;
  };
  action_digest: string;
  canonical_action: {
    capability: string;
    target: string;
    entity_id: string;
    command_hash: string;
    parameters_hash: string;
    amount_usd: number;
    destination?: string;
  };
  fact_refs: FactVersionRef[];
  evidence_refs: EvidenceVersionRef[];
  dependency_graph_version: number;
  dependency_ids: string[];
  policy_version_digest: string;
  matched_policy_ids: string[];
  contract_id?: string;
  contract_version?: string;
  effect_footprint?: EffectFootprintSpec;
  decision_id: string;
  verdict: 'ALLOW';
  issued_at: string;
  expires_at: string;
  execution_window_seconds: number;
  idempotency_key?: string;
  approval_id?: string;
  approval_digest?: string;
  nonce: string;
  kid: string;
  algorithm: 'Ed25519';
  signature: string;
  status: 'ACTIVE' | 'CONSUMED' | 'REVOKED' | 'EXPIRED' | 'INVALIDATED';
  invalidated_reason?: string;
  invalidated_at?: string;
  invalidated_by_impact_id?: string;
  consumed_at?: string;
  revoked_at?: string;
}

export interface ConsumedNonceRecord {
  nonce: string;
  tenant_id: string;
  certificate_id: string;
  action_digest: string;
  execution_id?: string;
  consumed_at: string;
}

export interface CommitVerificationCheck {
  check:
    | 'SIGNATURE_AND_DIGEST'
    | 'TENANT_AND_AGENT'
    | 'DELEGATION_CHAIN'
    | 'FACTS_AND_EVIDENCE'
    | 'DEPENDENCY_GRAPH'
    | 'POLICY_AND_CONTRACT'
    | 'CERTIFICATE_WINDOW'
    | 'APPROVAL_BINDING'
    | 'NONCE_AND_IDEMPOTENCY';
  passed: boolean;
  detail: string;
  drift_detected?: boolean;
}

export interface CommitVerificationResult {
  verified: boolean;
  decision: 'ALLOW' | 'REVALIDATE' | 'BLOCK';
  reason: string;
  checks: CommitVerificationCheck[];
  drifted_conditions: string[];
  certificate_id?: string;
  lease_id?: string;
  action_digest: string;
}

export interface ActionExecutionTransition {
  from?: ExecutionLifecycleState;
  to: ExecutionLifecycleState;
  timestamp: string;
  reason: string;
  actor?: string;
}

export interface ActionExecutionRecord {
  execution_id: string;
  tenant_id: string;
  project_id: string;
  agent_id: string;
  principal_id?: string;
  action_id: string;
  receipt_id?: string;
  certificate_id?: string;
  lease_id?: string;
  causal_impact_id?: string;
  approval_id?: string;
  contract_id?: string;
  action_digest: string;
  idempotency_key?: string;
  nonce?: string;
  capability: string;
  target: string;
  entity_id: string;
  downstream_url?: string;
  downstream_method?: string;
  state: ExecutionLifecycleState;
  commit_verified: boolean;
  downstream_called: boolean;
  downstream_attempts: number;
  upstream_status: number | null;
  downstream_response?: unknown;
  effect_footprint?: EffectFootprintSpec;
  effect_verification?: EffectVerificationReport;
  compensation_supported: boolean;
  compensation_action?: Record<string, unknown>;
  reconciliation_status?:
    | 'NOT_REQUIRED'
    | 'PENDING_RECONCILIATION'
    | 'RECONCILED_CONFIRMED'
    | 'RECONCILED_FAILED'
    | 'RECONCILED_COMPENSATION_REQUIRED'
    | 'RECONCILED_COMPENSATED'
    | 'COMPENSATED';
  reconciled_at?: string;
  reconciled_by?: string;
  error?: string;
  transitions: ActionExecutionTransition[];
  created_at: string;
  updated_at: string;
}

export interface TenantCausalEpochRecord {
  tenant_id: string;
  dependency_graph_version: number;
  updated_at: string;
  last_mutation_reason?: string;
}

export interface HistoricalCausalSnapshot {
  engine_version: 'cck-causal-engine-v2.0';
  inputs_digest: string;
  action_digest: string;
  parameters: Record<string, unknown>;
  amount_usd: number;
  destination?: string;
  delegation_id?: string;
  contract_id?: string;
  effect_footprint?: EffectFootprintSpec;
  effect_verification?: EffectVerificationReport;
  dependency_graph_version: number;
  policy_version_digest: string;
  fact_snapshots: FactVersionRef[];
  evidence_snapshots: EvidenceVersionRef[];
  dependency_snapshots: Array<{
    dep_id: string;
    action_capability: string;
    required_fact_entity: string;
    required_fact_field: string;
    max_age_seconds: number;
    pinned_fact_version?: number;
  }>;
  policy_snapshots: Array<{
    rule_id: string;
    name: string;
    action_effect: string;
    capability_pattern: string;
    target_pattern: string;
    max_amount_usd?: number | null;
    is_active: boolean;
  }>;
  contract_snapshot?: {
    contract_id: string;
    status: string;
    expires_at: string;
    contract_version: string;
  };
  delegation_snapshot?: {
    delegation_id: string;
    status: string;
    expires_at: string;
    hop_depth: number;
    chain_digest: string;
  };
  approval_snapshot?: {
    approval_id: string;
    status: string;
    action_digest: string;
    reviewer?: string;
    consumed_at?: string;
  };
  evaluated_at: string;
}

export interface CausalDriftFinding {
  category: 'FACT_DRIFT' | 'EVIDENCE_DRIFT' | 'POLICY_DRIFT' | 'DEPENDENCY_DRIFT' | 'APPROVAL_DRIFT' | 'CONTRACT_DRIFT' | 'DELEGATION_DRIFT';
  subject: string;
  historical_value: string;
  current_value: string;
  detail: string;
}

export type ReplayAnalysisMode = 'historical' | 'drift' | 'both';

export interface HistoricalReplayResult {
  mode: 'HISTORICAL_SNAPSHOT_ONLY';
  live_state_queried: false;
  inputs_digest_verified: boolean;
  snapshot_present: boolean;
  historical_decision: string;
  historical_risk_score: number;
  historical_reasoning: string;
  historical_evaluated_at: string;
  historical_fact_count: number;
  historical_evidence_count: number;
  fact_snapshots: FactVersionRef[];
  evidence_snapshots: EvidenceVersionRef[];
  policy_snapshots: Array<{
    rule_id: string;
    name: string;
    action_effect: string;
    capability_pattern: string;
    target_pattern: string;
    max_amount_usd?: number | null;
    is_active: boolean;
  }>;
  policy_version_digest?: string;
}

export interface CausalDriftAnalysisResult {
  mode: 'CURRENT_LIVE_STATE';
  live_state_queried: true;
  downstream_called: false;
  original_decision: string;
  live_decision: string;
  live_risk_score: number;
  live_reasoning: string;
  decision_changed: boolean;
  drift_detected: boolean;
  receipt_id?: string;
  findings: CausalDriftFinding[];
}

export interface CausalReplayReport {
  receipt_id: string;
  action_id: string;
  engine_version: string;
  analysis_mode: ReplayAnalysisMode;
  historical_only: boolean;
  historical_replay: HistoricalReplayResult;
  causal_drift_analysis?: CausalDriftAnalysisResult;
  historical_verification: {
    inputs_digest_verified: boolean;
    historical_decision: string;
    historical_risk_score: number;
    historical_reasoning: string;
    historical_evaluated_at: string;
    historical_fact_count: number;
    historical_evidence_count: number;
  };
  live_evaluation?: {
    decision: string;
    risk_score: number;
    reasoning: string;
    receipt_id?: string;
    downstream_called: false;
  };
  original_decision: string;
  original_risk_score: number;
  original_reasoning: string;
  replayed_decision: string;
  replayed_risk_score: number;
  replayed_reasoning: string;
  replayed_receipt_id?: string;
  drift_detected: boolean;
  causal_drift_findings: CausalDriftFinding[];
  replayed_at: string;
}

// -------------------------------------------------------------
// Verifiable Proof Links (Shareable, Selective-Disclosure Receipts)
// -------------------------------------------------------------
export type DisclosurePreset = 'MINIMAL_AUDITOR' | 'PARTNER_COMPLIANCE' | 'FULL_REDACTED' | 'CUSTOM';

export interface ProofVerificationHistoryEntry {
  verified_at: string;
  result: 'VERIFIED' | 'INVALID' | 'REVOKED' | 'EXPIRED' | 'PASSCODE_DENIED';
  verifier_source: string;
  summary: string;
}

export interface VerifiableProofLinkRecord {
  proof_id: string;
  receipt_id: string;
  action_id: string;
  tenant_id: string;
  created_by_user_id?: string;
  access_token_hash: string;
  access_token_hint: string;
  disclosure_preset: DisclosurePreset;
  disclosed_fields: string[];
  audience_hint?: string;
  passcode_hash?: string;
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
  verification_history: ProofVerificationHistoryEntry[];
  created_at: string;
}

// -------------------------------------------------------------
// Cross-Company Causal Exchange (Permissioned Signed State Network)
// -------------------------------------------------------------
export type CausalExchangeEventType =
  | 'FACT_UPDATE'
  | 'EVIDENCE_REVOKED'
  | 'COMMITMENT_INVALIDATED'
  | 'FULFILLMENT_CONFIRMED'
  | 'CONFLICT_NOTICE';

export interface CausalPartnerRecord {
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
  status: 'ACTIVE' | 'REVOKED' | 'SUSPENDED';
  events_received: number;
  events_emitted: number;
  invalid_events_rejected: number;
  last_sequence_by_stream: Record<string, number>;
  last_event_at?: string;
  reliability_score: number;
  created_at: string;
  revoked_at?: string;
}

export interface CausalExchangeEventEnvelope {
  protocol: 'cck.exchange.v1';
  exchange_event_id: string;
  issuer_partner_ref: string;
  issuer_org_name?: string;
  target_partner_ref?: string;
  event_type: CausalExchangeEventType;
  entity_id: string;
  field_name: string;
  value: unknown;
  source: string;
  source_sequence: number;
  nonce: string;
  observed_at: string;
  expires_at: string;
  invalidate_dependents: boolean;
  proof_receipt_id?: string;
  payload_digest_sha256: string;
  key_id: string;
  algorithm: 'Ed25519';
  signature_b64: string;
}

export interface CausalExchangeEventRecord {
  exchange_event_id: string;
  tenant_id: string;
  direction: 'INBOUND' | 'OUTBOUND';
  partner_id: string;
  partner_org_ref: string;
  envelope: CausalExchangeEventEnvelope;
  signature_verified: boolean;
  ingested_fact_version?: number;
  causal_impact_id?: string;
  invalidated_lease_ids: string[];
  invalidated_approval_ids: string[];
  delivery_status?: 'SIGNED_BUNDLE' | 'DELIVERED' | 'FAILED';
  status: 'APPLIED' | 'REJECTED' | 'EMITTED';
  rejection_reason?: string;
  processed_at: string;
}

export interface PartnerInvitationRecord {
  invitation_id: string;
  inviter_tenant_id: string;
  inviter_org_name: string;
  inviter_partner_ref: string;
  inviter_public_key_pem: string;
  invite_code: string;
  target_org_name?: string;
  allowed_event_types: CausalExchangeEventType[];
  allowed_entity_prefixes: string[];
  status: 'PENDING' | 'ACCEPTED' | 'REVOKED' | 'EXPIRED';
  accepted_by_tenant_id?: string;
  accepted_at?: string;
  expires_at: string;
  created_at: string;
}

export interface ReferralAttributionRecord {
  attribution_id: string;
  source_type: 'DOCTOR_SHARE' | 'PROOF_LINK' | 'PARTNER_INVITE' | 'SANDBOX_REF';
  source_ref: string;
  converted_tenant_id: string;
  inviter_tenant_id?: string;
  created_at: string;
}
