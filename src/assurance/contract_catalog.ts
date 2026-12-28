import crypto from 'node:crypto';
import type { EffectFootprintSpec } from '../integrity/types.ts';
import type { ActionContractRecord, ContractConformanceCase, ContractConformanceReport } from './types.ts';

export interface ContractCatalogTemplate {
  template_id: string;
  name: string;
  category: string;
  version: string;
  description: string;
  action_capability: string;
  target_resource: string;
  permitted_scope: {
    max_occurrences: number;
    allowed_parameters: string[];
  };
  required_evidence: string[];
  applicable_invariants: string[];
  policy_refs: string[];
  spending_ceiling: number;
  max_occurrences: number;
  compensation_supported: boolean;
  compensation_capability?: string;
  idempotency_required: boolean;
  unknown_outcome_policy: 'FAIL_CLOSED_PROBE' | 'COMPENSATE' | 'REQUIRE_APPROVAL';
  effect_footprint: EffectFootprintSpec;
}

export const BUILT_IN_CONTRACT_CATALOG: ContractCatalogTemplate[] = [
  {
    template_id: 'tpl-payment-refund-v1',
    name: 'Payment Refund Effect Contract',
    category: 'Finance & Billing',
    version: '1.0.0',
    description:
      'Governs customer payment refunds with strict invoice/order fact verification, idempotent settlement, and UNKNOWN reconciliation probing.',
    action_capability: 'payment.refund',
    target_resource: 'api.stripe.com',
    permitted_scope: {
      max_occurrences: 50,
      allowed_parameters: ['amount', 'currency', 'order_id', 'entity_id', 'reason', 'downstream_url'],
    },
    required_evidence: ['fact:order:status', 'fact:order:refund_eligible'],
    applicable_invariants: ['INV_NEVER_CHARGE_TWICE', 'INV_NEVER_EXCEED_LIMIT', 'INV_APPROVED_DESTINATION_ONLY'],
    policy_refs: ['pol-refund-limit'],
    spending_ceiling: 1500,
    max_occurrences: 50,
    compensation_supported: true,
    compensation_capability: 'payment.void_refund',
    idempotency_required: true,
    unknown_outcome_policy: 'FAIL_CLOSED_PROBE',
    effect_footprint: {
      expected_direct_effects: ['ledger_debit_recorded', 'refund_settled'],
      expected_indirect_effects: ['customer_notification_queued'],
      affected_resources: ['api.stripe.com/v1/refunds', 'billing_ledger'],
      downstream_operation: 'POST /v1/refunds',
      verification_method: 'HTTP_STATUS_AND_PAYLOAD',
      expected_status_range: [200, 299],
    },
  },
  {
    template_id: 'tpl-wire-transfer-v1',
    name: 'Treasury Wire Transfer Guard',
    category: 'Finance & Treasury',
    version: '1.0.0',
    description:
      'High-assurance transfer contract requiring verified beneficiary fact, tight spend cap, idempotency, and compensating hold reversal.',
    action_capability: 'payment.wire_transfer',
    target_resource: 'treasury.bank.api',
    permitted_scope: {
      max_occurrences: 10,
      allowed_parameters: ['amount', 'currency', 'destination', 'beneficiary_id', 'entity_id'],
    },
    required_evidence: ['fact:beneficiary:verified_status', 'fact:treasury:liquidity_ok'],
    applicable_invariants: ['INV_NEVER_CHARGE_TWICE', 'INV_NEVER_EXCEED_LIMIT', 'INV_APPROVED_DESTINATION_ONLY'],
    policy_refs: ['pol-treasury-approval'],
    spending_ceiling: 5000,
    max_occurrences: 10,
    compensation_supported: true,
    compensation_capability: 'payment.cancel_wire',
    idempotency_required: true,
    unknown_outcome_policy: 'REQUIRE_APPROVAL',
    effect_footprint: {
      expected_direct_effects: ['wire_instruction_dispatched', 'treasury_reserve_locked'],
      expected_indirect_effects: ['compliance_audit_logged'],
      affected_resources: ['treasury.bank.api/transfers', 'treasury_account'],
      downstream_operation: 'POST /v1/wires',
      verification_method: 'SIGNED_ACK',
      expected_status_range: [200, 202],
    },
  },
  {
    template_id: 'tpl-crm-customer-write-v1',
    name: 'Customer Account Mutation Contract',
    category: 'SaaS & CRM',
    version: '1.0.0',
    description:
      'Protects production customer account/entitlement updates against stale support ticket facts and unverified retries.',
    action_capability: 'crm.account.update',
    target_resource: 'api.crm.internal',
    permitted_scope: {
      max_occurrences: 200,
      allowed_parameters: ['customer_id', 'entity_id', 'tier', 'status', 'reason'],
    },
    required_evidence: ['fact:customer:entitlement_state'],
    applicable_invariants: ['INV_NO_REVOKED_EVIDENCE'],
    policy_refs: ['pol-crm-write'],
    spending_ceiling: 0,
    max_occurrences: 200,
    compensation_supported: true,
    compensation_capability: 'crm.account.restore',
    idempotency_required: true,
    unknown_outcome_policy: 'FAIL_CLOSED_PROBE',
    effect_footprint: {
      expected_direct_effects: ['customer_record_updated'],
      expected_indirect_effects: ['entitlement_sync_triggered'],
      affected_resources: ['api.crm.internal/accounts'],
      downstream_operation: 'PATCH /v1/accounts',
      verification_method: 'HTTP_STATUS_AND_PAYLOAD',
      expected_status_range: [200, 299],
    },
  },
  {
    template_id: 'tpl-cloud-infra-mutate-v1',
    name: 'Production Infrastructure Mutation Contract',
    category: 'Cloud & DevOps',
    version: '1.0.0',
    description:
      'Governs infrastructure scaling, config rollouts, and secret rotations with Causal Lease continuity and rollback contract.',
    action_capability: 'infra.deployment.mutate',
    target_resource: 'controlplane.k8s.api',
    permitted_scope: {
      max_occurrences: 25,
      allowed_parameters: ['cluster', 'namespace', 'entity_id', 'image_digest', 'replicas'],
    },
    required_evidence: ['fact:deployment:ci_verified', 'fact:cluster:health_status'],
    applicable_invariants: ['INV_NO_REVOKED_EVIDENCE', 'INV_APPROVED_DESTINATION_ONLY'],
    policy_refs: ['pol-infra-change'],
    spending_ceiling: 0,
    max_occurrences: 25,
    compensation_supported: true,
    compensation_capability: 'infra.deployment.rollback',
    idempotency_required: true,
    unknown_outcome_policy: 'COMPENSATE',
    effect_footprint: {
      expected_direct_effects: ['deployment_revision_applied'],
      expected_indirect_effects: ['readiness_probe_verified'],
      affected_resources: ['controlplane.k8s.api/deployments'],
      downstream_operation: 'PATCH /apis/apps/v1/deployments',
      verification_method: 'RECONCILIATION_PROBE',
      expected_status_range: [200, 202],
    },
  },
  {
    template_id: 'tpl-partner-fulfillment-v1',
    name: 'Cross-Company Fulfillment Sync Contract',
    category: 'Cross-Company Causal Exchange',
    version: '1.0.0',
    description:
      'Requires fresh cross-company partner fulfillment evidence and immediately blocks if partner emits COMMITMENT_INVALIDATED or EVIDENCE_REVOKED.',
    action_capability: 'partner.order.fulfill',
    target_resource: 'fulfillment.partner.api',
    permitted_scope: {
      max_occurrences: 100,
      allowed_parameters: ['order_id', 'entity_id', 'shipment_ref', 'amount'],
    },
    required_evidence: ['fact:order:partner_commitment'],
    applicable_invariants: ['INV_NO_REVOKED_EVIDENCE', 'INV_NEVER_CHARGE_TWICE'],
    policy_refs: ['pol-partner-sync'],
    spending_ceiling: 2500,
    max_occurrences: 100,
    compensation_supported: true,
    compensation_capability: 'partner.order.cancel',
    idempotency_required: true,
    unknown_outcome_policy: 'FAIL_CLOSED_PROBE',
    effect_footprint: {
      expected_direct_effects: ['fulfillment_dispatched', 'partner_ack_recorded'],
      expected_indirect_effects: ['causal_receipt_emitted'],
      affected_resources: ['fulfillment.partner.api/shipments'],
      downstream_operation: 'POST /v1/shipments',
      verification_method: 'SIGNED_ACK',
      expected_status_range: [200, 202],
    },
  },
];

export function nextPatchVersion(currentVersion?: string): string {
  const clean = String(currentVersion || '1.0.0').trim();
  const m = clean.match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return '1.0.1';
  return `${m[1]}.${m[2]}.${Number(m[3]) + 1}`;
}

export function computeContractDigest(contract: ActionContractRecord): string {
  const canonical = {
    contract_id: contract.contract_id,
    tenant_id: contract.tenant_id,
    agent_id: contract.agent_id,
    version: contract.version || '1.0.0',
    action_capability: contract.action_capability,
    target_resource: contract.target_resource,
    permitted_scope: contract.permitted_scope,
    required_evidence_fields: contract.required_evidence_fields,
    applicable_invariants: [...(contract.applicable_invariants || [])].sort(),
    policy_refs: [...(contract.policy_refs || [])].sort(),
    max_executions: contract.auth_limit?.max_executions ?? null,
    spending_ceiling: contract.spending_ceiling ?? contract.auth_limit?.spending_ceiling ?? null,
    expires_at: contract.expires_at,
    idempotency_required: contract.idempotency_required ?? true,
    unknown_outcome_policy: contract.unknown_outcome_policy || (contract.compensation_supported ? 'COMPENSATE' : 'FAIL_CLOSED_PROBE'),
    effect_footprint: contract.effect_footprint || null,
    conformance_status: contract.conformance_status || 'UNVERIFIED',
    status: contract.status,
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

export function normalizeContractRecordForUpgrade(contract: ActionContractRecord): ActionContractRecord {
  const normalized: ActionContractRecord = {
    ...contract,
    version: contract.version || '1.0.0',
    idempotency_required: contract.idempotency_required ?? true,
    unknown_outcome_policy: contract.unknown_outcome_policy || (contract.compensation_supported ? 'COMPENSATE' : 'FAIL_CLOSED_PROBE'),
    conformance_status: contract.conformance_status || 'UNVERIFIED',
    effect_footprint: contract.effect_footprint || {
      expected_direct_effects: [`${contract.action_capability}_committed`],
      expected_indirect_effects: [],
      affected_resources: [contract.target_resource],
      downstream_operation: `${contract.action_capability} ${contract.target_resource}`,
      verification_method: 'HTTP_STATUS_AND_PAYLOAD',
      expected_status_range: [200, 299],
    },
  };
  normalized.contract_digest = computeContractDigest(normalized);
  return normalized;
}

export function assertContractExecutable(
  contract: ActionContractRecord,
  isProduction: boolean
): { ok: true } | { ok: false; status: number; error: string; detail: string; expired?: boolean } {
  if (contract.status !== 'ACTIVE') {
    return { ok: false, status: 403, error: 'CONTRACT_NOT_ACTIVE', detail: `Contract is ${contract.status}, execution rejected.` };
  }
  if (contract.conformance_status === 'FAILED') {
    return { ok: false, status: 403, error: 'CONTRACT_CONFORMANCE_FAILED', detail: 'Contract failed conformance checks.' };
  }
  if (isProduction && contract.conformance_status !== 'VERIFIED') {
    return { ok: false, status: 403, error: 'CONTRACT_UNVERIFIED_IN_PRODUCTION', detail: 'Unverified contract blocked in production.' };
  }
  if (contract.expires_at && Date.parse(contract.expires_at) <= Date.now()) {
    return { ok: false, status: 403, error: 'CONTRACT_EXPIRED', detail: `Contract expired at ${contract.expires_at}.`, expired: true };
  }
  return { ok: true };
}

export function buildConformanceReport(params: {
  contract: ActionContractRecord;
  cases: ContractConformanceCase[];
}): ContractConformanceReport {
  const passedCount = params.cases.filter((c) => c.passed).length;
  const allPassed = passedCount === params.cases.length && params.cases.length > 0;
  return {
    report_id: `conf-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    contract_id: params.contract.contract_id,
    contract_version: params.contract.version || '1.0.0',
    status: allPassed ? 'VERIFIED' : 'FAILED',
    passed_count: passedCount,
    total_count: params.cases.length,
    cases: params.cases,
    tested_at: new Date().toISOString(),
  };
}
