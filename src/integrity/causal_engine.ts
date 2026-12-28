import crypto from 'crypto';
import type {
  ActionExecutionRecord,
  ActionExecutionTransition,
  CausalDriftFinding,
  CausalImpactEvent,
  CausalReplayReport,
  CommitVerificationCheck,
  CommitVerificationResult,
  ConsumedNonceRecord,
  DecisionContinuityCertificate,
  EffectFootprintSpec,
  EffectVerificationReport,
  EvidenceVersionRef,
  ExecutionLifecycleState,
  FactVersionRef,
  HistoricalCausalSnapshot,
  TenantCausalEpochRecord,
} from './types.ts';
import {
  canonicalStringify,
  computeActionDigest,
  Ed25519Keyring,
  extractNormalizedAmountUsd,
  extractNormalizedDestination,
  sha256Hex,
  verifyContinuityCertificateSignature,
} from './crypto_keyring.ts';
import { evaluateFactFreshness, type FreshnessFactInput } from '../intelligence/freshness_engine.ts';
import {
  checkProtectedActionCascadeBlock,
  executeInvalidationCascade,
  revalidateCascadeNodes,
} from '../intelligence/dependency_cascade.ts';
import { evaluateCustomPolicyRules } from '../assurance/unicorn_engine.ts';
import type {
  DependencyEdgeRecord,
  DependencyNodeRecord,
  FreshnessPolicyRecord,
  InvalidationCascadeRecord,
} from '../intelligence/types.ts';

export interface CausalFactLike {
  entity_id: string;
  field_name: string;
  value: unknown;
  source: string;
  observed_at: string;
  version: number;
  previous_version?: number;
  state: string;
  evidence_id?: string;
  evidence_hashes?: string[];
  evidence_ids?: string[];
  source_event_id?: string;
  source_sequence?: number;
  event_time?: string;
  ttl_seconds: number;
  field_fingerprint: string;
  tenant_id?: string;
  risk_class?: string;
  expires_at?: string;
  change_timestamps?: string[];
  stability_score?: number;
  invalidation_reason?: string;
}

export interface CausalEvidenceLike {
  evidence_id: string;
  tenant_id?: string;
  entity_id: string;
  field_name: string;
  raw_payload: unknown;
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

export interface CausalDependencyLike {
  dep_id: string;
  tenant_id?: string;
  project_id: string;
  action_capability: string;
  required_fact_entity: string;
  required_fact_field: string;
  max_age_seconds: number;
  pinned_fact_version?: number;
  pinned_evidence_hashes?: string[];
  created_at: string;
}

export interface CausalPolicyLike {
  rule_id: string;
  tenant_id?: string;
  name: string;
  description: string;
  capability_pattern: string;
  target_pattern: string;
  action_effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
  rollout_mode?: 'ENFORCE' | 'SHADOW';
  max_amount_usd?: number | null;
  blocked_keywords?: string[];
  risk_level: string;
  is_active: boolean;
  is_custom?: boolean;
}

export interface CausalContractLike {
  contract_id: string;
  tenant_id?: string;
  agent_id: string;
  action_capability?: string;
  permitted_action?: string;
  target_resource: string;
  expires_at: string;
  status: string;
  version?: number;
  auth_limit?: {
    max_executions: number;
    current_executions: number;
    single_use: boolean;
  };
}

export interface CausalDelegationLike {
  delegation_id: string;
  tenant_id: string;
  parent_delegation_id?: string | null;
  delegator_agent_id: string;
  delegatee_agent_id: string;
  scope: {
    allowed_actions: string[];
    allowed_resources: string[];
    max_depth: number;
    current_depth: number;
  };
  valid_until: string;
  revoked: boolean;
  signature?: string;
}

export interface CausalApprovalLike {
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
  requested_by_agent_id?: string;
  action_digest?: string;
  entity_id?: string;
  parameters?: Record<string, unknown>;
  amount_usd?: number;
  destination?: string;
  delegation_chain_digest?: string;
  policy_version_digest?: string;
  contract_version?: string;
  fact_refs?: FactVersionRef[];
  dependency_graph_version?: number;
  expires_at?: string;
  resolved_at?: string;
  consumed_at?: string;
  consumed_execution_id?: string;
  invalidated_reason?: string;
}

export function getTenantDependencyGraphVersion(
  epochs: TenantCausalEpochRecord[],
  tenantId: string
): number {
  const row = epochs.find((e) => e.tenant_id === tenantId);
  return row?.dependency_graph_version || 1;
}

export function bumpTenantDependencyGraphVersion(
  epochs: TenantCausalEpochRecord[],
  tenantId: string,
  reason: string
): number {
  const now = new Date().toISOString();
  const existing = epochs.find((e) => e.tenant_id === tenantId);
  if (existing) {
    existing.dependency_graph_version += 1;
    existing.updated_at = now;
    existing.last_mutation_reason = reason;
    return existing.dependency_graph_version;
  }
  epochs.unshift({
    tenant_id: tenantId,
    dependency_graph_version: 2,
    updated_at: now,
    last_mutation_reason: reason,
  });
  return 2;
}

export function computePolicyVersionDigest(policies: CausalPolicyLike[], tenantId: string): string {
  const relevant = policies
    .filter((p) => !p.tenant_id || p.tenant_id === tenantId || p.tenant_id === '*')
    .map((p) => ({
      rule_id: p.rule_id,
      tenant_id: p.tenant_id || null,
      capability_pattern: p.capability_pattern,
      target_pattern: p.target_pattern,
      action_effect: p.action_effect,
      rollout_mode: p.rollout_mode || 'ENFORCE',
      max_amount_usd: p.max_amount_usd ?? null,
      blocked_keywords: p.blocked_keywords || [],
      is_active: Boolean(p.is_active),
    }))
    .sort((a, b) => a.rule_id.localeCompare(b.rule_id));
  return sha256Hex(canonicalStringify(relevant));
}

export function computeContractVersion(contract?: CausalContractLike | null): string | undefined {
  if (!contract) return undefined;
  return sha256Hex(
    canonicalStringify({
      contract_id: contract.contract_id,
      status: contract.status,
      action_capability: contract.action_capability || contract.permitted_action,
      target_resource: contract.target_resource,
      expires_at: contract.expires_at,
      version: contract.version || 1,
    })
  ).slice(0, 16);
}

export function resolveDelegationChain(
  delegations: CausalDelegationLike[],
  tenantId: string,
  delegationId?: string
): { chainIds: string[]; chainDigest: string; hopDepth: number; leaf?: CausalDelegationLike } {
  if (!delegationId) {
    return {
      chainIds: [],
      chainDigest: sha256Hex('direct_principal'),
      hopDepth: 0,
    };
  }
  const visited = new Set<string>();
  const chain: CausalDelegationLike[] = [];
  let cursor = delegations.find((d) => d.delegation_id === delegationId && d.tenant_id === tenantId);
  while (cursor && !visited.has(cursor.delegation_id)) {
    visited.add(cursor.delegation_id);
    chain.unshift(cursor);
    cursor = cursor.parent_delegation_id
      ? delegations.find((d) => d.delegation_id === cursor!.parent_delegation_id && d.tenant_id === tenantId)
      : undefined;
  }
  const chainIds = chain.map((d) => d.delegation_id);
  const chainDigest = sha256Hex(
    canonicalStringify(
      chain.map((d) => ({
        delegation_id: d.delegation_id,
        delegator_agent_id: d.delegator_agent_id,
        delegatee_agent_id: d.delegatee_agent_id,
        revoked: Boolean(d.revoked),
        valid_until: d.valid_until,
        current_depth: d.scope?.current_depth ?? 0,
      }))
    )
  );
  const leaf = chain[chain.length - 1];
  return {
    chainIds,
    chainDigest,
    hopDepth: leaf?.scope?.current_depth ?? chain.length,
    leaf,
  };
}

export function inspectEvidenceIntegrity(ev: CausalEvidenceLike, nowMs = Date.now()): {
  valid: boolean;
  status: 'VALID' | 'EXPIRED' | 'REVOKED' | 'CORRUPTED';
  reason?: string;
} {
  if (ev.revoked || ev.integrity_status === 'REVOKED') {
    return {
      valid: false,
      status: 'REVOKED',
      reason: ev.revocation_reason || `Evidence ${ev.evidence_id} was explicitly revoked.`,
    };
  }
  if (ev.integrity_status === 'CORRUPTED') {
    return {
      valid: false,
      status: 'CORRUPTED',
      reason: `Evidence ${ev.evidence_id} failed integrity hash verification.`,
    };
  }
  if (ev.expires_at) {
    const expMs = new Date(ev.expires_at).getTime();
    if (Number.isFinite(expMs) && expMs <= nowMs) {
      return {
        valid: false,
        status: 'EXPIRED',
        reason: `Evidence ${ev.evidence_id} expired at ${ev.expires_at}.`,
      };
    }
  }
  return { valid: true, status: 'VALID' };
}

export function buildFactVersionRef(fact: CausalFactLike, evidenceList: CausalEvidenceLike[]): FactVersionRef {
  const matchingEvidence = evidenceList.filter(
    (ev) =>
      (!fact.tenant_id || !ev.tenant_id || ev.tenant_id === fact.tenant_id) &&
      (ev.evidence_id === fact.evidence_id ||
        (Array.isArray(fact.evidence_ids) && fact.evidence_ids.includes(ev.evidence_id)))
  );
  const evidenceHashes = Array.from(
    new Set([
      ...(Array.isArray(fact.evidence_hashes) ? fact.evidence_hashes : []),
      ...matchingEvidence.map((e) => e.payload_hash).filter(Boolean),
    ])
  );
  return {
    entity_id: fact.entity_id,
    field_name: fact.field_name,
    version: fact.version,
    ...(fact.previous_version !== undefined ? { previous_version: fact.previous_version } : {}),
    field_fingerprint: fact.field_fingerprint,
    state: fact.state,
    observed_at: fact.observed_at,
    ...(fact.event_time ? { event_time: fact.event_time } : {}),
    source: fact.source,
    ...(fact.source_event_id ? { source_event_id: fact.source_event_id } : {}),
    ...(fact.source_sequence !== undefined ? { source_sequence: fact.source_sequence } : {}),
    ...(fact.evidence_id ? { evidence_id: fact.evidence_id } : {}),
    ...(evidenceHashes.length > 0 ? { evidence_hashes: evidenceHashes } : {}),
  };
}

export function buildEvidenceVersionRef(ev: CausalEvidenceLike): EvidenceVersionRef {
  const insp = inspectEvidenceIntegrity(ev);
  return {
    evidence_id: ev.evidence_id,
    source: ev.source,
    payload_hash: ev.payload_hash,
    observed_at: ev.observed_at,
    ...(ev.event_time ? { event_time: ev.event_time } : {}),
    ...(ev.source_event_id ? { source_event_id: ev.source_event_id } : {}),
    ...(ev.source_sequence !== undefined ? { source_sequence: ev.source_sequence } : {}),
    integrity_status: insp.status,
    ...(ev.expires_at ? { expires_at: ev.expires_at } : {}),
  };
}

export function propagateCausalInvalidation(params: {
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
  certificates: DecisionContinuityCertificate[];
  approvals: CausalApprovalLike[];
  epochs: TenantCausalEpochRecord[];
  causalImpacts?: CausalImpactEvent[];
  dependencyNodes?: DependencyNodeRecord[];
  dependencyEdges?: DependencyEdgeRecord[];
  cascades?: InvalidationCascadeRecord[];
  skipNodeCascade?: boolean;
}): {
  impact_id: string;
  impact_event: CausalImpactEvent;
  new_graph_version: number;
  invalidated_certificate_ids: string[];
  invalidated_lease_ids: string[];
  invalidated_approval_ids: string[];
  affected_dependency_node_ids: string[];
  cascade_id?: string;
} {
  const {
    tenantId,
    reason,
    triggerType,
    triggerRef,
    source,
    sourceEventId,
    factState,
    entityId,
    fieldName,
    evidenceId,
    capability,
    policyChange,
    contractId,
    delegationId,
    certificates,
    approvals,
    epochs,
    causalImpacts,
    dependencyNodes,
    dependencyEdges,
    cascades,
    skipNodeCascade,
  } = params;
  const now = new Date().toISOString();
  const prevVersion = getTenantDependencyGraphVersion(epochs, tenantId);
  const newVersion = bumpTenantDependencyGraphVersion(epochs, tenantId, reason);
  const impactId = `imp-${crypto.randomUUID().slice(0, 12)}`;
  const invalidatedCerts: string[] = [];
  const invalidatedApprovals: string[] = [];
  const affectedCapabilities = new Set<string>();
  if (capability) affectedCapabilities.add(capability);

  for (const cert of certificates) {
    if (cert.tenant_id !== tenantId || cert.status !== 'ACTIVE') continue;
    const factMatch =
      Boolean(entityId) &&
      (cert.canonical_action.entity_id === entityId ||
        cert.fact_refs.some(
          (rf) => rf.entity_id === entityId && (!fieldName || rf.field_name === fieldName)
        ));
    const evMatch = Boolean(evidenceId) && cert.evidence_refs.some((ev) => ev.evidence_id === evidenceId);
    const capMatch = Boolean(capability) && cert.canonical_action.capability === capability;
    const contractMatch = Boolean(contractId) && cert.contract_id === contractId;
    const delMatch = Boolean(delegationId && cert.delegation_chain?.chain_ids.includes(delegationId));

    if (policyChange || factMatch || evMatch || capMatch || contractMatch || delMatch) {
      cert.status = 'INVALIDATED';
      cert.invalidated_reason = reason;
      cert.invalidated_at = now;
      cert.invalidated_by_impact_id = impactId;
      invalidatedCerts.push(cert.certificate_id);
      if (cert.canonical_action?.capability) {
        affectedCapabilities.add(cert.canonical_action.capability);
      }
    }
  }

  for (const ap of approvals) {
    if (ap.tenant_id && ap.tenant_id !== tenantId) continue;
    if (ap.status !== 'PENDING' && ap.status !== 'APPROVED') continue;
    if (ap.consumed_at) continue;
    const factMatch =
      Boolean(entityId) &&
      (ap.entity_id === entityId ||
        (Array.isArray(ap.fact_refs) &&
          ap.fact_refs.some(
            (rf) => rf.entity_id === entityId && (!fieldName || rf.field_name === fieldName)
          )));
    const capMatch = Boolean(capability) && ap.capability === capability;
    if (policyChange || factMatch || capMatch || contractId || delegationId) {
      ap.status = 'INVALIDATED';
      ap.invalidated_reason = reason;
      invalidatedApprovals.push(ap.approval_id);
      if (ap.capability) affectedCapabilities.add(ap.capability);
    }
  }

  // Propagate or revalidate dependency graph nodes if matching nodes exist
  const affectedNodeIds: string[] = [];
  let cascadeId: string | undefined;
  const resolvedTriggerType: CausalImpactEvent['trigger_type'] =
    triggerType ||
    (evidenceId
      ? 'EVIDENCE_REVOCATION'
      : policyChange
        ? 'POLICY_CHANGE'
        : contractId
          ? 'CONTRACT_REVOCATION'
          : delegationId
            ? 'DELEGATION_REVOCATION'
            : capability
              ? 'DEPENDENCY_CHANGE'
              : 'FACT_CHANGE');

  if (dependencyNodes && dependencyEdges && cascades) {
    const matchingNodes = dependencyNodes.filter(
      (n) =>
        n.tenant_id === tenantId &&
        ((entityId && n.node_type === 'ENTITY' && n.ref_id === entityId) ||
          (entityId && fieldName && n.node_type === 'FACT' && (n.ref_id === `${entityId}.${fieldName}` || n.ref_id === fieldName)) ||
          (evidenceId && n.node_type === 'EVIDENCE' && n.ref_id === evidenceId) ||
          (contractId && n.node_type === 'CONTRACT' && n.ref_id === contractId))
    );
    for (const mn of matchingNodes) {
      affectedNodeIds.push(mn.node_id);
      if (skipNodeCascade) continue;
      if (resolvedTriggerType === 'EVIDENCE_REVOCATION' || resolvedTriggerType === 'CONFLICT_DETECTED' || factState === 'INVALIDATED') {
        const casc = executeInvalidationCascade({
          nodes: dependencyNodes,
          edges: dependencyEdges,
          cascades,
          tenantId,
          triggerNodeId: mn.node_id,
          targetState: resolvedTriggerType === 'CONFLICT_DETECTED' ? 'REVALIDATE_REQUIRED' : 'INVALIDATED',
          reason,
          traceId: impactId,
        });
        cascadeId = casc.cascade_id;
        for (const dn of [...casc.direct_dependents, ...casc.indirect_dependents]) {
          if (!affectedNodeIds.includes(dn)) affectedNodeIds.push(dn);
        }
        for (const cap of casc.affected_protected_actions) {
          affectedCapabilities.add(cap);
        }
      } else if (resolvedTriggerType === 'FACT_CHANGE' && factState === 'VALID') {
        revalidateCascadeNodes({
          nodes: dependencyNodes,
          edges: dependencyEdges,
          tenantId,
          rootNodeId: mn.node_id,
        });
      }
    }
  }

  const impactEvent: CausalImpactEvent = {
    impact_id: impactId,
    tenant_id: tenantId,
    trigger_type: resolvedTriggerType,
    trigger_ref:
      triggerRef ||
      evidenceId ||
      contractId ||
      delegationId ||
      (entityId && fieldName ? `${entityId}.${fieldName}` : entityId || capability || 'tenant_policy'),
    ...(source ? { source } : {}),
    ...(sourceEventId ? { source_event_id: sourceEventId } : {}),
    ...(entityId ? { entity_id: entityId } : {}),
    ...(fieldName ? { field_name: fieldName } : {}),
    reason,
    graph_version_before: prevVersion,
    graph_version_after: newVersion,
    invalidated_lease_ids: invalidatedCerts,
    invalidated_approval_ids: invalidatedApprovals,
    affected_dependency_node_ids: affectedNodeIds,
    affected_capabilities: Array.from(affectedCapabilities),
    ...(cascadeId ? { cascade_id: cascadeId } : {}),
    created_at: now,
  };

  if (causalImpacts) {
    causalImpacts.unshift(impactEvent);
    if (causalImpacts.length > 1000) causalImpacts.pop();
  }

  return {
    impact_id: impactId,
    impact_event: impactEvent,
    new_graph_version: newVersion,
    invalidated_certificate_ids: invalidatedCerts,
    invalidated_lease_ids: invalidatedCerts,
    invalidated_approval_ids: invalidatedApprovals,
    affected_dependency_node_ids: affectedNodeIds,
    ...(cascadeId ? { cascade_id: cascadeId } : {}),
  };
}

export function transitionExecutionState(
  exec: ActionExecutionRecord,
  to: ExecutionLifecycleState,
  reason: string,
  actor = 'cck_gateway'
): ActionExecutionRecord {
  const now = new Date().toISOString();
  const t: ActionExecutionTransition = {
    from: exec.state,
    to,
    timestamp: now,
    reason,
    actor,
  };
  exec.state = to;
  exec.updated_at = now;
  exec.transitions.push(t);
  return exec;
}

export function verifyCommitTimeContinuity(params: {
  keyring: Ed25519Keyring;
  certificate: DecisionContinuityCertificate;
  tenantId: string;
  projectId: string;
  agentId: string;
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
  reviewerPrincipal?: string;
  facts: CausalFactLike[];
  evidenceList: CausalEvidenceLike[];
  dependencies: CausalDependencyLike[];
  freshnessPolicies: FreshnessPolicyRecord[];
  dependencyNodes: DependencyNodeRecord[];
  dependencyEdges: DependencyEdgeRecord[];
  policies: CausalPolicyLike[];
  contracts: CausalContractLike[];
  delegations: CausalDelegationLike[];
  approvals: CausalApprovalLike[];
  consumedNonces: ConsumedNonceRecord[];
  actionExecutions: ActionExecutionRecord[];
  epochs: TenantCausalEpochRecord[];
  nowMs?: number;
}): CommitVerificationResult {
  const nowMs = params.nowMs ?? Date.now();
  const checks: CommitVerificationCheck[] = [];
  const drifted: string[] = [];

  const submittedDigest = computeActionDigest({
    tenant_id: params.tenantId,
    project_id: params.projectId,
    agent_id: params.agentId,
    capability: params.capability,
    target: params.target,
    entity_id: params.entityId,
    command: params.command,
    parameters: params.parameters,
    amount_usd: params.amountUsd,
    destination: params.destination,
    delegation_id: params.delegationId ?? params.certificate.delegation_chain?.delegation_id,
    contract_id: params.contractId ?? params.certificate.contract_id,
  });

  // 1. Signature & Action Digest check
  const sigOk = verifyContinuityCertificateSignature(params.keyring, params.certificate);
  const digestMatch = params.certificate.action_digest === submittedDigest;
  if (!sigOk || !digestMatch) {
    const detail = !sigOk
      ? `DCC cryptographic signature invalid or key unknown (kid=${params.certificate.kid}).`
      : `Submitted action digest (${submittedDigest.slice(0, 12)}) does not match certified digest (${params.certificate.action_digest.slice(0, 12)}). Payload, amount, target, or destination changed after evaluation.`;
    checks.push({ check: 'SIGNATURE_AND_DIGEST', passed: false, detail, drift_detected: !digestMatch });
    drifted.push(!sigOk ? 'certificate_signature' : 'action_payload_digest');
    return {
      verified: false,
      decision: 'BLOCK',
      reason: `Commit-time verification BLOCKED: ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  checks.push({ check: 'SIGNATURE_AND_DIGEST', passed: true, detail: 'Ed25519 signature & canonical action digest verified.' });

  // 2. Tenant & Agent Identity check
  const tenantMatch = params.certificate.tenant_id === params.tenantId;
  const agentMatch = params.certificate.agent_id === params.agentId;
  if (!tenantMatch || !agentMatch) {
    const detail = !tenantMatch
      ? `Certificate tenant (${params.certificate.tenant_id}) does not match caller tenant (${params.tenantId}).`
      : `Certificate agent (${params.certificate.agent_id}) does not match executing agent (${params.agentId}).`;
    checks.push({ check: 'TENANT_AND_AGENT', passed: false, detail, drift_detected: true });
    drifted.push(!tenantMatch ? 'tenant_mismatch' : 'agent_mismatch');
    return {
      verified: false,
      decision: 'BLOCK',
      reason: `Commit-time verification BLOCKED: ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  checks.push({ check: 'TENANT_AND_AGENT', passed: true, detail: 'Tenant and agent identities verified.' });

  // 3. Delegation Chain check
  const delId = params.delegationId ?? params.certificate.delegation_chain?.delegation_id;
  if (delId) {
    const resolved = resolveDelegationChain(params.delegations, params.tenantId, delId);
    const activeOk =
      resolved.chainIds.length > 0 &&
      resolved.chainDigest === params.certificate.delegation_chain.chain_digest &&
      resolved.chainIds.every((id) => {
        const d = params.delegations.find((x) => x.delegation_id === id && x.tenant_id === params.tenantId);
        return (
          d &&
          !d.revoked &&
          new Date(d.valid_until).getTime() > nowMs &&
          (d.scope?.current_depth ?? 0) <= (d.scope?.max_depth ?? 10)
        );
      });
    if (!activeOk) {
      const detail = `Delegated authority chain (${delId}) was revoked, expired, or altered before commit.`;
      checks.push({ check: 'DELEGATION_CHAIN', passed: false, detail, drift_detected: true });
      drifted.push('delegation_chain');
      return {
        verified: false,
        decision: 'BLOCK',
        reason: `Commit-time verification BLOCKED: ${detail}`,
        checks,
        drifted_conditions: drifted,
        certificate_id: params.certificate.certificate_id,
        action_digest: submittedDigest,
      };
    }
  }
  checks.push({ check: 'DELEGATION_CHAIN', passed: true, detail: 'Delegated authority chain intact.' });

  // 4. Facts & Evidence live commit-time verification
  const factDriftReasons: string[] = [];
  for (const ref of params.certificate.fact_refs) {
    const liveFact = params.facts.find(
      (f) =>
        (params.tenantId === 'tenant_default' ? !f.tenant_id || f.tenant_id === 'tenant_default' : f.tenant_id === params.tenantId) &&
        f.entity_id === ref.entity_id &&
        f.field_name === ref.field_name
    );
    if (!liveFact) {
      factDriftReasons.push(`Required fact ${ref.entity_id}.${ref.field_name} no longer exists.`);
      continue;
    }
    if (liveFact.state !== 'VALID') {
      factDriftReasons.push(`Fact ${ref.entity_id}.${ref.field_name} transitioned to ${liveFact.state}.`);
      continue;
    }
    if (liveFact.version !== ref.version || liveFact.field_fingerprint !== ref.field_fingerprint) {
      factDriftReasons.push(
        `Fact ${ref.entity_id}.${ref.field_name} mutated from v${ref.version} to v${liveFact.version}.`
      );
      continue;
    }
    const fresh = evaluateFactFreshness({
      fact: {
        ...liveFact,
        state: (liveFact.state || 'VALID') as FreshnessFactInput['state'],
        risk_class: liveFact.risk_class as FreshnessFactInput['risk_class'],
      },
      entityId: ref.entity_id,
      fieldName: ref.field_name,
      tenantId: params.tenantId,
      policies: params.freshnessPolicies,
      nowMs,
    });
    if (fresh.recommended_action !== 'ALLOW') {
      factDriftReasons.push(`Fact ${ref.entity_id}.${ref.field_name} failed commit-time freshness (${fresh.freshness_status}).`);
    }
  }

  for (const evRef of params.certificate.evidence_refs) {
    const liveEv = params.evidenceList.find(
      (e) =>
        e.evidence_id === evRef.evidence_id &&
        (!e.tenant_id || e.tenant_id === params.tenantId)
    );
    if (!liveEv) {
      factDriftReasons.push(`Evidence ${evRef.evidence_id} missing at commit time.`);
      continue;
    }
    if (liveEv.payload_hash !== evRef.payload_hash) {
      factDriftReasons.push(`Evidence ${evRef.evidence_id} hash mismatch at commit time.`);
      continue;
    }
    const insp = inspectEvidenceIntegrity(liveEv, nowMs);
    if (!insp.valid) {
      factDriftReasons.push(insp.reason || `Evidence ${evRef.evidence_id} is ${insp.status}.`);
    }
  }

  // Also ensure no newly registered dependency fact is missing/invalid/stale
  const matchingDeps = params.dependencies.filter(
    (d) =>
      (params.tenantId === 'tenant_default' ? !d.tenant_id || d.tenant_id === 'tenant_default' : d.tenant_id === params.tenantId) &&
      (d.action_capability === params.capability ||
        d.action_capability === '*')
  );
  for (const dep of matchingDeps) {
    const targetEnt =
      dep.required_fact_entity && dep.required_fact_entity !== '*'
        ? dep.required_fact_entity
        : params.entityId;
    const liveFact = params.facts.find(
      (f) =>
        (params.tenantId === 'tenant_default' ? !f.tenant_id || f.tenant_id === 'tenant_default' : f.tenant_id === params.tenantId) &&
        f.entity_id === targetEnt &&
        f.field_name === dep.required_fact_field
    );
    if (!liveFact || liveFact.state !== 'VALID') {
      factDriftReasons.push(
        `Dependency ${dep.dep_id} requires valid ${targetEnt}.${dep.required_fact_field} (current=${liveFact?.state || 'UNKNOWN'}).`
      );
      continue;
    }
    if (dep.max_age_seconds > 0) {
      const ageSec = (nowMs - new Date(liveFact.observed_at).getTime()) / 1000;
      if (ageSec > dep.max_age_seconds) {
        factDriftReasons.push(
          `Dependency ${dep.dep_id} fact ${targetEnt}.${dep.required_fact_field} aged ${Math.round(ageSec)}s > ${dep.max_age_seconds}s.`
        );
      }
    }
  }

  if (factDriftReasons.length > 0) {
    const detail = factDriftReasons.join(' ');
    checks.push({ check: 'FACTS_AND_EVIDENCE', passed: false, detail, drift_detected: true });
    drifted.push('facts_or_evidence_changed');
    return {
      verified: false,
      decision: 'REVALIDATE',
      reason: `Commit-time verification REJECTED (REVALIDATE): ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  checks.push({ check: 'FACTS_AND_EVIDENCE', passed: true, detail: 'All pinned facts and evidence hashes remain valid and fresh.' });

  // 5. Dependency graph cascade check
  const cascade = checkProtectedActionCascadeBlock({
    nodes: params.dependencyNodes,
    edges: params.dependencyEdges,
    tenantId: params.tenantId,
    capability: params.capability,
    entityId: params.entityId,
  });
  if (cascade.blocked || cascade.requiresRevalidation) {
    const detail = cascade.reason || 'Dependency graph cascade flagged revalidation before commit.';
    checks.push({ check: 'DEPENDENCY_GRAPH', passed: false, detail, drift_detected: true });
    drifted.push('dependency_cascade');
    return {
      verified: false,
      decision: cascade.blocked ? 'BLOCK' : 'REVALIDATE',
      reason: `Commit-time verification ${cascade.blocked ? 'BLOCKED' : 'REVALIDATE'}: ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  checks.push({ check: 'DEPENDENCY_GRAPH', passed: true, detail: 'Dependency graph state satisfied.' });

  // 6. Policy & Contract version verification
  const currentPolicyDigest = computePolicyVersionDigest(params.policies, params.tenantId);
  const policyChanged = currentPolicyDigest !== params.certificate.policy_version_digest;
  let contractBroken = false;
  let contractMsg = '';
  const effContractId = params.contractId ?? params.certificate.contract_id;
  if (effContractId) {
    const liveCtr = params.contracts.find(
      (c) => c.contract_id === effContractId && (!c.tenant_id || c.tenant_id === params.tenantId)
    );
    const liveVer = computeContractVersion(liveCtr);
    if (
      !liveCtr ||
      liveCtr.status !== 'ACTIVE' ||
      new Date(liveCtr.expires_at).getTime() <= nowMs ||
      (params.certificate.contract_version && liveVer !== params.certificate.contract_version)
    ) {
      contractBroken = true;
      contractMsg = !liveCtr
        ? `Contract ${effContractId} no longer exists.`
        : `Contract ${effContractId} changed/expired (status=${liveCtr.status}).`;
    }
  }
  if (policyChanged || contractBroken) {
    // Re-evaluate custom policies cleanly to return deterministic verdict
    const customCheck = evaluateCustomPolicyRules({
      rules: params.policies.map((p) => ({
        ...p,
        max_amount_usd: p.max_amount_usd ?? undefined,
        is_custom: p.is_custom,
      })),
      tenantId: params.tenantId,
      capability: params.capability,
      target: params.target,
      command: params.command || '',
      amountUsd: extractNormalizedAmountUsd({
        amount_usd: params.amountUsd,
        command: params.command,
        parameters: params.parameters,
      }),
    });
    const detail = contractBroken
      ? contractMsg
      : customCheck.matchedRule
        ? customCheck.reason
        : 'Tenant policy rules changed after certificate issuance; re-evaluation required.';
    checks.push({ check: 'POLICY_AND_CONTRACT', passed: false, detail, drift_detected: true });
    drifted.push(contractBroken ? 'contract_changed' : 'policy_changed');
    return {
      verified: false,
      decision: customCheck.matchedRule && !customCheck.isShadow && customCheck.effect === 'BLOCK' ? 'BLOCK' : 'REVALIDATE',
      reason: `Commit-time verification REJECTED: ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  checks.push({ check: 'POLICY_AND_CONTRACT', passed: true, detail: 'Policy digest and contract state unchanged.' });

  // 7. Certificate status & execution window
  const certExpMs = new Date(params.certificate.expires_at).getTime();
  if (params.certificate.status !== 'ACTIVE') {
    const detail = `Certificate ${params.certificate.certificate_id} is ${params.certificate.status}${params.certificate.invalidated_reason ? ` (${params.certificate.invalidated_reason})` : ''}.`;
    checks.push({ check: 'CERTIFICATE_WINDOW', passed: false, detail, drift_detected: true });
    drifted.push(`certificate_${params.certificate.status.toLowerCase()}`);
    return {
      verified: false,
      decision: params.certificate.status === 'INVALIDATED' ? 'REVALIDATE' : 'BLOCK',
      reason: `Commit-time verification REJECTED: ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  if (!Number.isFinite(certExpMs) || nowMs > certExpMs) {
    const detail = `Certificate ${params.certificate.certificate_id} expired at ${params.certificate.expires_at}.`;
    checks.push({ check: 'CERTIFICATE_WINDOW', passed: false, detail, drift_detected: true });
    drifted.push('certificate_expired');
    return {
      verified: false,
      decision: 'REVALIDATE',
      reason: `Commit-time verification REJECTED (REVALIDATE): ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  checks.push({ check: 'CERTIFICATE_WINDOW', passed: true, detail: 'Certificate is ACTIVE and within execution window.' });

  // 8. Action-Bound Approval verification
  const effApprovalId = params.approvalId ?? params.certificate.approval_id;
  if (effApprovalId) {
    const ap = params.approvals.find(
      (a) => a.approval_id === effApprovalId && (!a.tenant_id || a.tenant_id === params.tenantId)
    );
    if (!ap) {
      const detail = `Bound approval ${effApprovalId} was not found.`;
      checks.push({ check: 'APPROVAL_BINDING', passed: false, detail });
      drifted.push('approval_missing');
      return {
        verified: false,
        decision: 'BLOCK',
        reason: `Commit-time verification BLOCKED: ${detail}`,
        checks,
        drifted_conditions: drifted,
        certificate_id: params.certificate.certificate_id,
        action_digest: submittedDigest,
      };
    }
    if (ap.consumed_at || ap.status === 'CONSUMED') {
      const detail = `Approval ${effApprovalId} was already consumed (single-use enforcement).`;
      checks.push({ check: 'APPROVAL_BINDING', passed: false, detail });
      drifted.push('approval_already_consumed');
      return {
        verified: false,
        decision: 'BLOCK',
        reason: `Commit-time verification BLOCKED: ${detail}`,
        checks,
        drifted_conditions: drifted,
        certificate_id: params.certificate.certificate_id,
        action_digest: submittedDigest,
      };
    }
    if (ap.status !== 'APPROVED') {
      const detail = `Approval ${effApprovalId} is in state ${ap.status}, not APPROVED.`;
      checks.push({ check: 'APPROVAL_BINDING', passed: false, detail, drift_detected: ap.status === 'INVALIDATED' });
      drifted.push(`approval_${ap.status.toLowerCase()}`);
      return {
        verified: false,
        decision: ap.status === 'INVALIDATED' ? 'REVALIDATE' : 'BLOCK',
        reason: `Commit-time verification REJECTED: ${detail}`,
        checks,
        drifted_conditions: drifted,
        certificate_id: params.certificate.certificate_id,
        action_digest: submittedDigest,
      };
    }
    if (ap.expires_at && new Date(ap.expires_at).getTime() <= nowMs) {
      const detail = `Approval ${effApprovalId} expired at ${ap.expires_at}.`;
      checks.push({ check: 'APPROVAL_BINDING', passed: false, detail, drift_detected: true });
      drifted.push('approval_expired');
      return {
        verified: false,
        decision: 'REVALIDATE',
        reason: `Commit-time verification REJECTED: ${detail}`,
        checks,
        drifted_conditions: drifted,
        certificate_id: params.certificate.certificate_id,
        action_digest: submittedDigest,
      };
    }
    if (ap.action_digest && ap.action_digest !== submittedDigest) {
      const detail = `Approval ${effApprovalId} is bound to digest ${ap.action_digest.slice(0, 12)}, which does not match submitted action digest ${submittedDigest.slice(0, 12)}.`;
      checks.push({ check: 'APPROVAL_BINDING', passed: false, detail, drift_detected: true });
      drifted.push('approval_payload_mismatch');
      return {
        verified: false,
        decision: 'BLOCK',
        reason: `Commit-time verification BLOCKED: ${detail}`,
        checks,
        drifted_conditions: drifted,
        certificate_id: params.certificate.certificate_id,
        action_digest: submittedDigest,
      };
    }
  }
  checks.push({ check: 'APPROVAL_BINDING', passed: true, detail: effApprovalId ? `Approval ${effApprovalId} verified & bound.` : 'No human approval bound/required.' });

  // 9. Single-use Nonce & Idempotency check
  const nonceUsed = params.consumedNonces.find(
    (n) => n.nonce === params.certificate.nonce && n.tenant_id === params.tenantId
  );
  if (nonceUsed) {
    const detail = `Certificate nonce ${params.certificate.nonce} was already consumed at ${nonceUsed.consumed_at}. Replay prohibited.`;
    checks.push({ check: 'NONCE_AND_IDEMPOTENCY', passed: false, detail });
    drifted.push('nonce_replayed');
    return {
      verified: false,
      decision: 'BLOCK',
      reason: `Commit-time verification BLOCKED: ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  if (params.certificate.idempotency_key && params.idempotencyKey && params.certificate.idempotency_key !== params.idempotencyKey) {
    const detail = `Certificate idempotency_key (${params.certificate.idempotency_key}) does not match request (${params.idempotencyKey}).`;
    checks.push({ check: 'NONCE_AND_IDEMPOTENCY', passed: false, detail });
    drifted.push('idempotency_mismatch');
    return {
      verified: false,
      decision: 'BLOCK',
      reason: `Commit-time verification BLOCKED: ${detail}`,
      checks,
      drifted_conditions: drifted,
      certificate_id: params.certificate.certificate_id,
      lease_id: params.certificate.lease_id || params.certificate.certificate_id,
      action_digest: submittedDigest,
    };
  }
  if (params.idempotencyKey) {
    const existingExec = params.actionExecutions.find(
      (e) => e.tenant_id === params.tenantId && e.idempotency_key === params.idempotencyKey
    );
    if (existingExec && existingExec.state === 'UNKNOWN') {
      const detail = `Previous execution (${existingExec.execution_id}) with idempotency key '${params.idempotencyKey}' is in state UNKNOWN. Reconcile before retry.`;
      checks.push({ check: 'NONCE_AND_IDEMPOTENCY', passed: false, detail });
      drifted.push('execution_unknown_reconcile_required');
      return {
        verified: false,
        decision: 'BLOCK',
        reason: `Commit-time verification BLOCKED: ${detail}`,
        checks,
        drifted_conditions: drifted,
        certificate_id: params.certificate.certificate_id,
        action_digest: submittedDigest,
      };
    }
  }
  checks.push({ check: 'NONCE_AND_IDEMPOTENCY', passed: true, detail: 'Single-use nonce unused and idempotency clear.' });

  return {
    verified: true,
    decision: 'ALLOW',
    reason: 'All 9 commit-time causal continuity invariants verified.',
    checks,
    drifted_conditions: [],
    certificate_id: params.certificate.certificate_id,
    lease_id: params.certificate.lease_id || params.certificate.certificate_id,
    action_digest: submittedDigest,
  };
}

export function buildHistoricalCausalSnapshot(params: {
  tenantId: string;
  projectId: string;
  agentId: string;
  capability: string;
  target: string;
  entityId: string;
  command?: string;
  parameters?: Record<string, unknown>;
  amountUsd?: number;
  destination?: string;
  delegationId?: string;
  contractId?: string;
  dependencyGraphVersion: number;
  policyVersionDigest: string;
  factRefs: FactVersionRef[];
  evidenceRefs: EvidenceVersionRef[];
  dependencies: CausalDependencyLike[];
  policies: CausalPolicyLike[];
  contract?: CausalContractLike | null;
  delegation?: { delegation_id: string; status: string; expires_at: string; hop_depth: number; chain_digest: string } | null;
  approval?: CausalApprovalLike | null;
}): HistoricalCausalSnapshot {
  const actionDigest = computeActionDigest({
    tenant_id: params.tenantId,
    project_id: params.projectId,
    agent_id: params.agentId,
    capability: params.capability,
    target: params.target,
    entity_id: params.entityId,
    command: params.command,
    parameters: params.parameters,
    amount_usd: params.amountUsd,
    destination: params.destination,
    delegation_id: params.delegationId,
    contract_id: params.contractId,
  });

  const snapshotCore = {
    action_digest: actionDigest,
    parameters: params.parameters || {},
    amount_usd: extractNormalizedAmountUsd({
      amount_usd: params.amountUsd,
      command: params.command,
      parameters: params.parameters,
    }),
    destination:
      extractNormalizedDestination({
        destination: params.destination,
        target: params.target,
        parameters: params.parameters,
      }) || undefined,
    dependency_graph_version: params.dependencyGraphVersion,
    policy_version_digest: params.policyVersionDigest,
    fact_snapshots: params.factRefs,
    evidence_snapshots: params.evidenceRefs,
    dependency_snapshots: params.dependencies.map((d) => ({
      dep_id: d.dep_id,
      action_capability: d.action_capability,
      required_fact_entity: d.required_fact_entity,
      required_fact_field: d.required_fact_field,
      max_age_seconds: d.max_age_seconds,
      ...(d.pinned_fact_version !== undefined ? { pinned_fact_version: d.pinned_fact_version } : {}),
    })),
    policy_snapshots: params.policies
      .filter((p) => !p.tenant_id || p.tenant_id === params.tenantId || p.tenant_id === '*')
      .map((p) => ({
        rule_id: p.rule_id,
        name: p.name,
        action_effect: p.action_effect,
        capability_pattern: p.capability_pattern,
        target_pattern: p.target_pattern,
        max_amount_usd: p.max_amount_usd ?? null,
        is_active: Boolean(p.is_active),
      })),
  };

  return {
    engine_version: 'cck-causal-engine-v2.0',
    inputs_digest: sha256Hex(canonicalStringify(snapshotCore)),
    action_digest: actionDigest,
    parameters: snapshotCore.parameters,
    amount_usd: snapshotCore.amount_usd,
    ...(snapshotCore.destination ? { destination: snapshotCore.destination } : {}),
    ...(params.delegationId ? { delegation_id: params.delegationId } : {}),
    ...(params.contractId ? { contract_id: params.contractId } : {}),
    dependency_graph_version: params.dependencyGraphVersion,
    policy_version_digest: params.policyVersionDigest,
    fact_snapshots: params.factRefs,
    evidence_snapshots: params.evidenceRefs,
    dependency_snapshots: snapshotCore.dependency_snapshots,
    policy_snapshots: snapshotCore.policy_snapshots,
    ...(params.contract
      ? {
          contract_snapshot: {
            contract_id: params.contract.contract_id,
            status: params.contract.status,
            expires_at: params.contract.expires_at,
            contract_version: computeContractVersion(params.contract) || 'v1',
          },
        }
      : {}),
    ...(params.delegation
      ? {
          delegation_snapshot: {
            delegation_id: params.delegation.delegation_id,
            status: params.delegation.status,
            expires_at: params.delegation.expires_at,
            hop_depth: params.delegation.hop_depth,
            chain_digest: params.delegation.chain_digest,
          },
        }
      : {}),
    ...(params.approval
      ? {
          approval_snapshot: {
            approval_id: params.approval.approval_id,
            status: params.approval.status,
            action_digest: params.approval.action_digest || actionDigest,
            ...(params.approval.reviewer ? { reviewer: params.approval.reviewer } : {}),
            ...(params.approval.consumed_at ? { consumed_at: params.approval.consumed_at } : {}),
          },
        }
      : {}),
    evaluated_at: new Date().toISOString(),
  };
}

export function computeHistoricalInputsDigest(snapshot: HistoricalCausalSnapshot): string {
  return sha256Hex(
    canonicalStringify({
      action_digest: snapshot.action_digest,
      parameters: snapshot.parameters || {},
      amount_usd: snapshot.amount_usd || 0,
      destination: snapshot.destination || undefined,
      dependency_graph_version: snapshot.dependency_graph_version,
      policy_version_digest: snapshot.policy_version_digest,
      fact_snapshots: snapshot.fact_snapshots || [],
      evidence_snapshots: snapshot.evidence_snapshots || [],
      dependency_snapshots: snapshot.dependency_snapshots || [],
      policy_snapshots: snapshot.policy_snapshots || [],
    })
  );
}

export function verifyHistoricalSnapshotReplay(existingReceipt: {
  receipt_id: string;
  action_id: string;
  status: string;
  verdict?: { risk_score?: number; reasoning?: string };
  historical_snapshot?: HistoricalCausalSnapshot;
}): {
  inputsDigestVerified: boolean;
  historicalReplay: import('./types.js').HistoricalReplayResult;
} {
  const snap = existingReceipt.historical_snapshot;
  const inputsDigestVerified = Boolean(snap && computeHistoricalInputsDigest(snap) === snap.inputs_digest);
  return {
    inputsDigestVerified,
    historicalReplay: {
      mode: 'HISTORICAL_SNAPSHOT_ONLY',
      live_state_queried: false,
      inputs_digest_verified: inputsDigestVerified,
      snapshot_present: Boolean(snap),
      historical_decision: existingReceipt.status,
      historical_risk_score: existingReceipt.verdict?.risk_score ?? 0,
      historical_reasoning: existingReceipt.verdict?.reasoning || '',
      historical_evaluated_at: snap?.evaluated_at || new Date().toISOString(),
      historical_fact_count: snap?.fact_snapshots?.length || 0,
      historical_evidence_count: snap?.evidence_snapshots?.length || 0,
      fact_snapshots: snap?.fact_snapshots || [],
      evidence_snapshots: snap?.evidence_snapshots || [],
      policy_snapshots: snap?.policy_snapshots || [],
      ...(snap?.policy_version_digest ? { policy_version_digest: snap.policy_version_digest } : {}),
    },
  };
}

export function compareHistoricalSnapshotAgainstLiveState(params: {
  snapshot?: HistoricalCausalSnapshot;
  tenantId: string;
  facts: CausalFactLike[];
  evidenceList: CausalEvidenceLike[];
  policies: CausalPolicyLike[];
  contracts: CausalContractLike[];
  delegations: CausalDelegationLike[];
  approvals: CausalApprovalLike[];
}): { inputsDigestVerified: boolean; findings: CausalDriftFinding[] } {
  const { snapshot, tenantId, facts, evidenceList, policies, contracts, delegations, approvals } = params;
  const findings: CausalDriftFinding[] = [];
  if (!snapshot) {
    return { inputsDigestVerified: false, findings };
  }

  const recomputedDigest = computeHistoricalInputsDigest(snapshot);
  const inputsDigestVerified = recomputedDigest === snapshot.inputs_digest;

  // Compare facts
  for (const hFact of snapshot.fact_snapshots || []) {
    const live = facts.find(
      (f) =>
        (tenantId === 'tenant_default' ? !f.tenant_id || f.tenant_id === 'tenant_default' : f.tenant_id === tenantId) &&
        f.entity_id === hFact.entity_id &&
        f.field_name === hFact.field_name
    );
    if (!live) {
      findings.push({
        category: 'FACT_DRIFT',
        subject: `${hFact.entity_id}.${hFact.field_name}`,
        historical_value: `v${hFact.version} (${hFact.state})`,
        current_value: 'MISSING',
        detail: `Fact ${hFact.entity_id}.${hFact.field_name} existed at evaluation time but is missing now.`,
      });
    } else if (live.version !== hFact.version || live.state !== hFact.state || live.field_fingerprint !== hFact.field_fingerprint) {
      findings.push({
        category: 'FACT_DRIFT',
        subject: `${hFact.entity_id}.${hFact.field_name}`,
        historical_value: `v${hFact.version} (${hFact.state})`,
        current_value: `v${live.version} (${live.state})`,
        detail: `Fact ${hFact.entity_id}.${hFact.field_name} changed from v${hFact.version}/${hFact.state} to v${live.version}/${live.state}.`,
      });
    }
  }

  // Compare evidence
  for (const hEv of snapshot.evidence_snapshots || []) {
    const live = evidenceList.find(
      (e) => e.evidence_id === hEv.evidence_id && (!e.tenant_id || e.tenant_id === tenantId)
    );
    if (!live) {
      findings.push({
        category: 'EVIDENCE_DRIFT',
        subject: hEv.evidence_id,
        historical_value: `${hEv.integrity_status} (${hEv.payload_hash.slice(0, 10)})`,
        current_value: 'MISSING',
        detail: `Evidence ${hEv.evidence_id} is no longer present.`,
      });
    } else {
      const insp = inspectEvidenceIntegrity(live);
      if (insp.status !== hEv.integrity_status || live.payload_hash !== hEv.payload_hash) {
        findings.push({
          category: 'EVIDENCE_DRIFT',
          subject: hEv.evidence_id,
          historical_value: `${hEv.integrity_status}`,
          current_value: `${insp.status}`,
          detail: insp.reason || `Evidence ${hEv.evidence_id} integrity status changed.`,
        });
      }
    }
  }

  // Compare policy version digest
  const livePolDigest = computePolicyVersionDigest(policies, tenantId);
  if (livePolDigest !== snapshot.policy_version_digest) {
    findings.push({
      category: 'POLICY_DRIFT',
      subject: 'policy_bundle',
      historical_value: snapshot.policy_version_digest.slice(0, 12),
      current_value: livePolDigest.slice(0, 12),
      detail: 'Workspace policy rules changed after the original evaluation.',
    });
  }

  // Compare contract
  if (snapshot.contract_snapshot) {
    const liveCtr = contracts.find((c) => c.contract_id === snapshot.contract_snapshot!.contract_id);
    const liveVer = computeContractVersion(liveCtr) || 'MISSING';
    if (!liveCtr || liveVer !== snapshot.contract_snapshot.contract_version || liveCtr.status !== snapshot.contract_snapshot.status) {
      findings.push({
        category: 'CONTRACT_DRIFT',
        subject: snapshot.contract_snapshot.contract_id,
        historical_value: `${snapshot.contract_snapshot.status} (${snapshot.contract_snapshot.contract_version})`,
        current_value: liveCtr ? `${liveCtr.status} (${liveVer})` : 'MISSING',
        detail: `Contract ${snapshot.contract_snapshot.contract_id} changed since original evaluation.`,
      });
    }
  }

  // Compare delegation
  if (snapshot.delegation_snapshot) {
    const liveDel = delegations.find((d) => d.delegation_id === snapshot.delegation_snapshot!.delegation_id);
    const liveStatus = !liveDel ? 'MISSING' : liveDel.revoked ? 'REVOKED' : new Date(liveDel.valid_until).getTime() <= Date.now() ? 'EXPIRED' : 'ACTIVE';
    if (!liveDel || liveStatus !== snapshot.delegation_snapshot.status) {
      findings.push({
        category: 'DELEGATION_DRIFT',
        subject: snapshot.delegation_snapshot.delegation_id,
        historical_value: snapshot.delegation_snapshot.status,
        current_value: liveStatus,
        detail: `Delegation ${snapshot.delegation_snapshot.delegation_id} status changed to ${liveStatus}.`,
      });
    }
  }

  // Compare approval
  if (snapshot.approval_snapshot) {
    const liveAp = approvals.find((a) => a.approval_id === snapshot.approval_snapshot!.approval_id);
    if (!liveAp || liveAp.status !== snapshot.approval_snapshot.status) {
      findings.push({
        category: 'APPROVAL_DRIFT',
        subject: snapshot.approval_snapshot.approval_id,
        historical_value: snapshot.approval_snapshot.status,
        current_value: liveAp?.status || 'MISSING',
        detail: `Approval ${snapshot.approval_snapshot.approval_id} transitioned from ${snapshot.approval_snapshot.status} to ${liveAp?.status || 'MISSING'}.`,
      });
    }
  }

  return { inputsDigestVerified, findings };
}

export function buildCausalReplayReport(params: {
  existingReceipt: {
    receipt_id: string;
    action_id: string;
    status: string;
    verdict?: { risk_score?: number; reasoning?: string };
    historical_snapshot?: HistoricalCausalSnapshot;
  };
  analysisMode?: import('./types.js').ReplayAnalysisMode;
  liveEval?: {
    decision: string;
    risk_score?: number;
    reason?: string;
    receipt_id?: string;
  };
  comparison?: { inputsDigestVerified: boolean; findings: CausalDriftFinding[] };
}): CausalReplayReport {
  const { existingReceipt, analysisMode = 'both', liveEval, comparison } = params;
  const snap = existingReceipt.historical_snapshot;
  const historical = verifyHistoricalSnapshotReplay(existingReceipt);
  const findings = comparison?.findings || [];
  const driftEvaluated = analysisMode !== 'historical' && Boolean(liveEval);
  const driftDetected = driftEvaluated
    ? existingReceipt.status !== liveEval!.decision || findings.length > 0
    : false;
  const replayedDecision = driftEvaluated ? liveEval!.decision : existingReceipt.status;
  const replayedRisk = driftEvaluated ? (liveEval!.risk_score ?? 0) : (existingReceipt.verdict?.risk_score ?? 0);
  const replayedReason = driftEvaluated
    ? (liveEval!.reason || '')
    : (existingReceipt.verdict?.reasoning || 'Historical snapshot verified without live-state re-evaluation.');

  return {
    receipt_id: existingReceipt.receipt_id,
    action_id: existingReceipt.action_id,
    engine_version: snap?.engine_version || 'cck-causal-engine-v2.0',
    analysis_mode: analysisMode,
    historical_only: analysisMode === 'historical',
    historical_replay: historical.historicalReplay,
    ...(driftEvaluated && liveEval
      ? {
          causal_drift_analysis: {
            mode: 'CURRENT_LIVE_STATE',
            live_state_queried: true,
            downstream_called: false,
            original_decision: existingReceipt.status,
            live_decision: liveEval.decision,
            live_risk_score: liveEval.risk_score ?? 0,
            live_reasoning: liveEval.reason || '',
            decision_changed: existingReceipt.status !== liveEval.decision,
            drift_detected: driftDetected,
            receipt_id: liveEval.receipt_id,
            findings,
          },
          live_evaluation: {
            decision: liveEval.decision,
            risk_score: liveEval.risk_score ?? 0,
            reasoning: liveEval.reason || '',
            receipt_id: liveEval.receipt_id,
            downstream_called: false,
          },
        }
      : {}),
    historical_verification: {
      inputs_digest_verified: historical.inputsDigestVerified,
      historical_decision: existingReceipt.status,
      historical_risk_score: existingReceipt.verdict?.risk_score ?? 0,
      historical_reasoning: existingReceipt.verdict?.reasoning || '',
      historical_evaluated_at: historical.historicalReplay.historical_evaluated_at,
      historical_fact_count: historical.historicalReplay.historical_fact_count,
      historical_evidence_count: historical.historicalReplay.historical_evidence_count,
    },
    original_decision: existingReceipt.status,
    original_risk_score: existingReceipt.verdict?.risk_score ?? 0,
    original_reasoning: existingReceipt.verdict?.reasoning || '',
    replayed_decision: replayedDecision,
    replayed_risk_score: replayedRisk,
    replayed_reasoning: replayedReason,
    ...(driftEvaluated && liveEval?.receipt_id ? { replayed_receipt_id: liveEval.receipt_id } : {}),
    drift_detected: driftDetected,
    causal_drift_findings: driftEvaluated ? findings : [],
    replayed_at: new Date().toISOString(),
  };
}

export function createPreparedExecutionRecord(params: {
  tenantId: string;
  projectId: string;
  agentId: string;
  principalId?: string;
  actionId: string;
  actionDigest: string;
  capability: string;
  target: string;
  entityId: string;
  idempotencyKey?: string;
  downstreamUrl?: string;
  downstreamMethod?: string;
  contractId?: string;
  compensationSupported?: boolean;
  compensationAction?: Record<string, unknown>;
}): ActionExecutionRecord {
  const now = new Date().toISOString();
  return {
    execution_id: `aexec-${crypto.randomUUID().slice(0, 10)}`,
    tenant_id: params.tenantId,
    project_id: params.projectId,
    agent_id: params.agentId,
    ...(params.principalId ? { principal_id: params.principalId } : {}),
    action_id: params.actionId,
    action_digest: params.actionDigest,
    ...(params.idempotencyKey ? { idempotency_key: params.idempotencyKey } : {}),
    capability: params.capability,
    target: params.target,
    entity_id: params.entityId,
    ...(params.downstreamUrl ? { downstream_url: params.downstreamUrl } : {}),
    ...(params.downstreamMethod ? { downstream_method: params.downstreamMethod } : {}),
    ...(params.contractId ? { contract_id: params.contractId } : {}),
    state: 'PREPARED',
    commit_verified: false,
    downstream_called: false,
    downstream_attempts: 0,
    upstream_status: null,
    compensation_supported: Boolean(params.compensationSupported),
    ...(params.compensationAction ? { compensation_action: params.compensationAction } : {}),
    reconciliation_status: 'NOT_REQUIRED',
    transitions: [
      {
        to: 'PREPARED',
        timestamp: now,
        reason: 'Execution request entered CCK Gateway boundary.',
        actor: params.agentId,
      },
    ],
    created_at: now,
    updated_at: now,
  };
}

export function buildEffectFootprint(params: {
  rawFootprint?: unknown;
  capability: string;
  target: string;
  entityId: string;
  destination?: string;
  downstreamUrl?: string;
  downstreamMethod?: string;
}): EffectFootprintSpec {
  const raw =
    params.rawFootprint && typeof params.rawFootprint === 'object' && !Array.isArray(params.rawFootprint)
      ? (params.rawFootprint as Record<string, unknown>)
      : {};
  const expectedDirect = Array.isArray(raw.expected_direct_effects)
    ? raw.expected_direct_effects.map((x) => String(x)).filter(Boolean)
    : [`${params.capability}@${params.entityId}`];
  const expectedIndirect = Array.isArray(raw.expected_indirect_effects)
    ? raw.expected_indirect_effects.map((x) => String(x)).filter(Boolean)
    : [];
  const resources = Array.isArray(raw.affected_resources)
    ? raw.affected_resources.map((x) => String(x)).filter(Boolean)
    : Array.from(new Set([params.entityId, params.target, params.destination].filter(Boolean) as string[]));
  const downstreamOp =
    typeof raw.downstream_operation === 'string' && raw.downstream_operation.trim()
      ? raw.downstream_operation.trim()
      : params.downstreamUrl
        ? `${params.downstreamMethod || 'POST'} ${params.downstreamUrl}`
        : `${params.capability} -> ${params.target}`;
  const methodRaw = String(raw.verification_method || 'HTTP_STATUS_AND_PAYLOAD').toUpperCase();
  const verificationMethod: EffectFootprintSpec['verification_method'] =
    methodRaw === 'RECONCILIATION_PROBE' || methodRaw === 'SIGNED_ACK' || methodRaw === 'NONE'
      ? (methodRaw as EffectFootprintSpec['verification_method'])
      : 'HTTP_STATUS_AND_PAYLOAD';
  const expectedRange: [number, number] =
    Array.isArray(raw.expected_status_range) &&
    raw.expected_status_range.length === 2 &&
    Number.isFinite(Number(raw.expected_status_range[0])) &&
    Number.isFinite(Number(raw.expected_status_range[1]))
      ? [Number(raw.expected_status_range[0]), Number(raw.expected_status_range[1])]
      : [200, 299];
  const expectedFields =
    raw.expected_response_fields && typeof raw.expected_response_fields === 'object' && !Array.isArray(raw.expected_response_fields)
      ? (raw.expected_response_fields as Record<string, unknown>)
      : undefined;

  return {
    expected_direct_effects: expectedDirect,
    expected_indirect_effects: expectedIndirect,
    affected_resources: resources,
    downstream_operation: downstreamOp,
    verification_method: verificationMethod,
    expected_status_range: expectedRange,
    ...(expectedFields ? { expected_response_fields: expectedFields } : {}),
  };
}

export function verifyEffectFootprint(params: {
  footprint: EffectFootprintSpec;
  dispatched: boolean;
  httpStatus: number | null;
  responseBody?: unknown;
  timedOut?: boolean;
  error?: string;
}): EffectVerificationReport {
  const { footprint, dispatched, httpStatus, responseBody, timedOut, error } = params;
  const verifiedAt = new Date().toISOString();
  const safeDirect = Array.isArray(footprint?.expected_direct_effects) ? footprint.expected_direct_effects : [];
  const safeIndirect = Array.isArray(footprint?.expected_indirect_effects) ? footprint.expected_indirect_effects : [];
  const safeResources = Array.isArray(footprint?.affected_resources) ? footprint.affected_resources : [];
  const safeVerificationMethod = footprint?.verification_method || 'HTTP_RESPONSE';
  const expectedEffects = [...safeDirect, ...safeIndirect];

  const makeDigest = (status: EffectVerificationReport['status'], matched: string[], unmet: string[]) =>
    sha256Hex(
      canonicalStringify({
        status,
        dispatched,
        httpStatus,
        matched,
        unmet,
        affected_resources: safeResources,
        downstream_operation: footprint?.downstream_operation,
      })
    );

  if (!dispatched) {
    const status: EffectVerificationReport['status'] = 'NOT_EXECUTED';
    return {
      status,
      verification_method: safeVerificationMethod,
      expected_effects: expectedEffects,
      matched_effects: [],
      unmet_effects: expectedEffects,
      affected_resources: safeResources,
      actual_status: httpStatus,
      actual_effect_summary: error || 'Blocked before downstream dispatch; zero external side effects executed.',
      downstream_dispatched: false,
      verified_at: verifiedAt,
      proof_digest: makeDigest(status, [], expectedEffects),
    };
  }

  if (timedOut) {
    const status: EffectVerificationReport['status'] = 'UNCERTAIN';
    return {
      status,
      verification_method: safeVerificationMethod,
      expected_effects: expectedEffects,
      matched_effects: [],
      unmet_effects: expectedEffects,
      affected_resources: safeResources,
      actual_status: httpStatus,
      actual_effect_summary: error || 'Downstream timed out after dispatch; actual external effect is uncertain and requires reconciliation.',
      downstream_dispatched: true,
      verified_at: verifiedAt,
      proof_digest: makeDigest(status, [], expectedEffects),
    };
  }

  const [minOk, maxOk] = footprint?.expected_status_range || [200, 299];
  const statusOk = typeof httpStatus === 'number' && Number.isFinite(httpStatus) ? httpStatus >= minOk && httpStatus <= maxOk : false;
  const fieldMismatches: string[] = [];

  if (footprint?.expected_response_fields && Object.keys(footprint.expected_response_fields).length > 0) {
    const respObj =
      responseBody && typeof responseBody === 'object' && !Array.isArray(responseBody)
        ? (responseBody as Record<string, unknown>)
        : {};
    for (const [k, expectedVal] of Object.entries(footprint.expected_response_fields)) {
      if (canonicalStringify(respObj[k]) !== canonicalStringify(expectedVal)) {
        fieldMismatches.push(`field:${k} expected=${JSON.stringify(expectedVal)} actual=${JSON.stringify(respObj[k] ?? null)}`);
      }
    }
  }

  if (!statusOk || fieldMismatches.length > 0) {
    const status: EffectVerificationReport['status'] = 'MISMATCH';
    const unmet = [...expectedEffects, ...fieldMismatches];
    return {
      status,
      verification_method: safeVerificationMethod,
      expected_effects: expectedEffects,
      matched_effects: [],
      unmet_effects: unmet,
      affected_resources: safeResources,
      actual_status: httpStatus,
      actual_effect_summary: !statusOk
        ? `Downstream returned HTTP ${httpStatus}, outside expected status range [${minOk}..${maxOk}].`
        : `Downstream response effect verification mismatch: ${fieldMismatches.join('; ')}`,
      downstream_dispatched: true,
      verified_at: verifiedAt,
      proof_digest: makeDigest(status, [], unmet),
    };
  }

  const respRef =
    responseBody && typeof responseBody === 'object' && !Array.isArray(responseBody)
      ? String(
          (responseBody as Record<string, unknown>).id ||
            (responseBody as Record<string, unknown>).shipment_id ||
            (responseBody as Record<string, unknown>).transaction_id ||
            (responseBody as Record<string, unknown>).cck_execution_id ||
            ''
        ) || undefined
      : undefined;

  const status: EffectVerificationReport['status'] = 'VERIFIED';
  return {
    status,
    verification_method: safeVerificationMethod,
    expected_effects: expectedEffects,
    matched_effects: expectedEffects,
    unmet_effects: [],
    affected_resources: safeResources,
    actual_status: httpStatus,
    ...(respRef ? { actual_downstream_ref: respRef } : {}),
    actual_effect_summary:
      httpStatus !== null
        ? `Downstream HTTP ${httpStatus} confirmed expected Effect Footprint (${expectedEffects.join(', ')}).`
        : `Effect Footprint verified cleanly (${expectedEffects.join(', ')}).`,
    downstream_dispatched: true,
    verified_at: verifiedAt,
    proof_digest: makeDigest(status, expectedEffects, []),
  };
}
