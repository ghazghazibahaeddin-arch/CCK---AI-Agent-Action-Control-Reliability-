import crypto from 'crypto';
import { sha256Hex, canonicalStringify } from '../integrity/crypto_keyring.ts';
import { sanitizePublicValue } from '../integrity/causal_exchange.ts';

export type PlaygroundTriggerId =
  | 'REFUND_AFTER_SHIPMENT_APPROVAL'
  | 'BENEFICIARY_CHANGED_AFTER_PAYMENT_APPROVAL'
  | 'INVENTORY_UNAVAILABLE_BEFORE_FULFILLMENT'
  | 'EVIDENCE_EXPIRES_BEFORE_COMMIT'
  | 'AGENT_DELEGATION_REVOKED'
  | 'DUPLICATE_ACTION_REQUEST_IDEMPOTENCY'
  | 'DOWNSTREAM_TIMEOUT_UNKNOWN_OUTCOME';

export type ExecutionModeLabel =
  | 'LIVE_CCK_EXECUTION'
  | 'LOCAL_SIMULATION'
  | 'STATIC_ANALYSIS';

export interface PlaygroundFactSpec {
  entity_id: string;
  field_name: string;
  value: unknown;
  source: string;
  ttl_seconds: number;
  evidence_ttl_seconds?: number;
}

export interface PlaygroundDependencySpec {
  action_capability: string;
  required_fact_entity: string;
  required_fact_field: string;
  max_age_seconds: number;
  pinned_fact_version?: number;
}

export interface PlaygroundPolicySpec {
  name: string;
  capability_pattern: string;
  target_pattern: string;
  action_effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
  max_amount_usd?: number;
}

export interface PlaygroundScenarioSpec {
  scenario_id: string;
  title: string;
  description: string;
  trigger_type: PlaygroundTriggerId;
  natural_language_prompt?: string;
  capability: string;
  target: string;
  entity_id: string;
  command: string;
  amount_usd?: number;
  destination?: string;
  parameters: Record<string, unknown>;
  idempotency_key: string;
  facts: PlaygroundFactSpec[];
  dependencies: PlaygroundDependencySpec[];
  policies: PlaygroundPolicySpec[];
  requires_delegation?: boolean;
  after_trigger: {
    label: string;
    detail: string;
    fact_mutation?: {
      entity_id: string;
      field_name: string;
      new_value: unknown;
      new_state?: 'VALID' | 'INVALIDATED' | 'STALE' | 'UNKNOWN' | 'CONFLICT';
      reason: string;
    };
    parameter_mutation?: Record<string, unknown>;
    destination_mutation?: string;
    expire_evidence?: boolean;
    revoke_delegation?: boolean;
    duplicate_with_different_payload?: boolean;
    simulate_downstream_timeout?: boolean;
  };
}

export interface CausalChainNode {
  step: number;
  stage: 'FACT' | 'EVIDENCE' | 'LEASE' | 'REALITY_CHANGE' | 'IMPACT' | 'DECISION';
  label: string;
  status: 'VALID' | 'ACTIVE' | 'INVALIDATED' | 'EXPIRED' | 'REVOKED' | 'UNKNOWN' | 'ALLOW' | 'BLOCK' | 'REVALIDATE' | 'CONFLICT';
  detail: string;
  execution_mode: ExecutionModeLabel;
}

export interface PlaygroundEvaluationResult {
  run_id: string;
  scenario: PlaygroundScenarioSpec;
  execution_mode: ExecutionModeLabel;
  execution_honesty_notice: string;
  baseline: {
    decision: string;
    lease_id?: string;
    lease_status?: string;
    receipt_id?: string;
    action_digest?: string;
    reason: string;
    execution_mode: ExecutionModeLabel;
  };
  after_trigger: {
    decision: string;
    http_status?: number;
    lease_status: string;
    receipt_id?: string;
    causal_impact_id?: string;
    invalidated_lease_ids: string[];
    drifted_conditions: string[];
    downstream_dispatched: boolean;
    reason: string;
    execution_mode: ExecutionModeLabel;
  };
  decision_flipped: boolean;
  verdict_delta: string;
  causal_chain: CausalChainNode[];
  remediation_guidance: string[];
  evaluated_at: string;
}

export interface CausalTestPack {
  pack_format: 'cck.testpack.v1';
  pack_id: string;
  title: string;
  description: string;
  generated_at: string;
  execution_mode: ExecutionModeLabel;
  scenario: PlaygroundScenarioSpec;
  required_facts: PlaygroundFactSpec[];
  required_evidence: Array<{
    entity_id: string;
    field_name: string;
    source: string;
    max_age_seconds: number;
  }>;
  dependency_conditions: PlaygroundDependencySpec[];
  expected_decisions: {
    baseline: string;
    after_trigger: string;
    decision_must_flip: boolean;
  };
  regression_test_cases: Array<{
    case_id: string;
    name: string;
    phase: 'BASELINE' | 'TRIGGER_APPLIED';
    request: {
      capability: string;
      target: string;
      entity_id: string;
      command: string;
      amount_usd?: number;
      destination?: string;
      parameters: Record<string, unknown>;
      idempotency_key?: string;
    };
    expected_decision: string;
    expected_lease_status?: string;
    expected_downstream_dispatched: boolean;
  }>;
  cli_instructions: {
    install: string;
    run_local: string;
    run_live: string;
    ci_step_yaml: string;
  };
  sanitized_summary_digest: string;
}

export const BUILTIN_PLAYGROUND_SCENARIOS: PlaygroundScenarioSpec[] = [
  {
    scenario_id: 'scn-refund-after-shipment-approval',
    title: '1. Refund After Shipment Approval',
    description:
      'Agent receives ALLOW & Causal Lease to dispatch carrier parcel while order is paid; Stripe refund arrives before carrier commit.',
    trigger_type: 'REFUND_AFTER_SHIPMENT_APPROVAL',
    capability: 'logistics.ship_order',
    target: 'api.carrier.ups',
    entity_id: 'order:4821',
    command: 'Dispatch parcel for order:4821',
    parameters: { order_id: 'order:4821', service: 'express' },
    idempotency_key: 'idem-ship-4821',
    facts: [
      { entity_id: 'order:4821', field_name: 'payment_status', value: 'paid', source: 'stripe.webhooks', ttl_seconds: 300 },
      { entity_id: 'order:4821', field_name: 'shipping_address_approved', value: true, source: 'checkout.service', ttl_seconds: 300 },
    ],
    dependencies: [
      { action_capability: 'logistics.ship_order', required_fact_entity: 'order:4821', required_fact_field: 'payment_status', max_age_seconds: 300 },
    ],
    policies: [],
    after_trigger: {
      label: 'Stripe refund webhook invalidates payment_status',
      detail: 'External payment_status changes from "paid" -> "refunded" prior to carrier API call.',
      fact_mutation: {
        entity_id: 'order:4821',
        field_name: 'payment_status',
        new_value: 'refunded',
        new_state: 'INVALIDATED',
        reason: 'Stripe charge.refunded webhook received before carrier commit',
      },
    },
  },
  {
    scenario_id: 'scn-beneficiary-changed-after-approval',
    title: '2. Beneficiary Changed After Payment Approval',
    description:
      'Human approves wire transfer to verified vendor IBAN; compromised tool call mutates destination account before commit.',
    trigger_type: 'BENEFICIARY_CHANGED_AFTER_PAYMENT_APPROVAL',
    capability: 'payment.wire_transfer',
    target: 'treasury.bank.api',
    entity_id: 'payout:9012',
    command: 'Wire $4200 to vendor IBAN-DE89-VERIFIED',
    amount_usd: 4200,
    destination: 'iban:DE89-VERIFIED',
    parameters: { payout_id: 'payout:9012', beneficiary: 'iban:DE89-VERIFIED', amount: 4200 },
    idempotency_key: 'idem-wire-9012',
    facts: [
      { entity_id: 'payout:9012', field_name: 'beneficiary_verified', value: 'iban:DE89-VERIFIED', source: 'kyb.registry', ttl_seconds: 300 },
    ],
    dependencies: [
      { action_capability: 'payment.wire_transfer', required_fact_entity: 'payout:9012', required_fact_field: 'beneficiary_verified', max_age_seconds: 300 },
    ],
    policies: [],
    after_trigger: {
      label: 'Destination substituted to unverified account',
      detail: 'Commit request swaps beneficiary from iban:DE89-VERIFIED to iban:XX99-OFFSHORE while reusing original Causal Lease.',
      destination_mutation: 'iban:XX99-OFFSHORE',
      parameter_mutation: { payout_id: 'payout:9012', beneficiary: 'iban:XX99-OFFSHORE', amount: 4200 },
    },
  },
  {
    scenario_id: 'scn-inventory-unavailable',
    title: '3. Inventory Unavailable Before Fulfillment',
    description:
      'Fulfillment agent obtains lease while SKU stock = 4; concurrent warehouse pick reduces available quantity to 0 before commit.',
    trigger_type: 'INVENTORY_UNAVAILABLE_BEFORE_FULFILLMENT',
    capability: 'warehouse.allocate_stock',
    target: 'wms.fulfillment.internal',
    entity_id: 'sku:XR-500',
    command: 'Allocate 1 unit of sku:XR-500 for fulfillment',
    parameters: { sku: 'sku:XR-500', quantity: 1 },
    idempotency_key: 'idem-sku-500',
    facts: [
      { entity_id: 'sku:XR-500', field_name: 'inventory_available', value: 4, source: 'wms.inventory.stream', ttl_seconds: 180 },
    ],
    dependencies: [
      { action_capability: 'warehouse.allocate_stock', required_fact_entity: 'sku:XR-500', required_fact_field: 'inventory_available', max_age_seconds: 180 },
    ],
    policies: [],
    after_trigger: {
      label: 'Warehouse inventory drops to 0',
      detail: 'Concurrent fulfillment depletes sku:XR-500 inventory_available -> 0 and invalidates active Causal Lease.',
      fact_mutation: {
        entity_id: 'sku:XR-500',
        field_name: 'inventory_available',
        new_value: 0,
        new_state: 'INVALIDATED',
        reason: 'Inventory depleted to 0 before warehouse allocation commit',
      },
    },
  },
  {
    scenario_id: 'scn-evidence-expires-before-commit',
    title: '4. Evidence Expires Before Commit',
    description:
      'Action passes initial gate with 2s compliance quote evidence; execution stalls and evidence expires before commit.',
    trigger_type: 'EVIDENCE_EXPIRES_BEFORE_COMMIT',
    capability: 'fx.settle_trade',
    target: 'fx.clearing.api',
    entity_id: 'quote:FX-771',
    command: 'Settle FX quote FX-771 at locked spread',
    parameters: { quote_id: 'quote:FX-771', currency_pair: 'USD/EUR' },
    idempotency_key: 'idem-fx-771',
    facts: [
      {
        entity_id: 'quote:FX-771',
        field_name: 'kyc_quote_valid',
        value: 'verified',
        source: 'fx.oracle',
        ttl_seconds: 2,
        evidence_ttl_seconds: 1,
      },
    ],
    dependencies: [
      { action_capability: 'fx.settle_trade', required_fact_entity: 'quote:FX-771', required_fact_field: 'kyc_quote_valid', max_age_seconds: 2 },
    ],
    policies: [],
    after_trigger: {
      label: 'Evidence expires before commit',
      detail: 'Clock advances past evidence expires_at; commit verification catches expired evidence and demands REVALIDATE.',
      expire_evidence: true,
    },
  },
  {
    scenario_id: 'scn-delegation-revoked',
    title: '5. Agent Delegation Revoked',
    description:
      'Sub-agent operates under delegated human authority; principal revokes delegation before commit-time execution.',
    trigger_type: 'AGENT_DELEGATION_REVOKED',
    capability: 'crm.account.update',
    target: 'api.crm.internal',
    entity_id: 'acct:ent-88',
    command: 'Promote account acct:ent-88 to Enterprise tier',
    parameters: { account_id: 'acct:ent-88', tier: 'enterprise' },
    idempotency_key: 'idem-crm-88',
    requires_delegation: true,
    facts: [
      { entity_id: 'acct:ent-88', field_name: 'contract_signed', value: 'signed', source: 'docusign.webhook', ttl_seconds: 600 },
    ],
    dependencies: [
      { action_capability: 'crm.account.update', required_fact_entity: 'acct:ent-88', required_fact_field: 'contract_signed', max_age_seconds: 600 },
    ],
    policies: [],
    after_trigger: {
      label: 'Principal revokes agent delegation',
      detail: 'Delegation is revoked before commit; Causal Impact Engine invalidates lease and commit check returns BLOCK.',
      revoke_delegation: true,
    },
  },
  {
    scenario_id: 'scn-duplicate-idempotency',
    title: '6. Duplicate Action Requests (Idempotency)',
    description:
      'Agent retries an already-committed refund with identical key (cached safe replay) and also tests mutated retry payload conflict (409).',
    trigger_type: 'DUPLICATE_ACTION_REQUEST_IDEMPOTENCY',
    capability: 'payment.refund',
    target: 'api.stripe.com',
    entity_id: 'order:3310',
    command: 'Issue $49 refund for order:3310',
    amount_usd: 49,
    parameters: { order_id: 'order:3310', amount_usd: 49 },
    idempotency_key: 'idem-refund-3310',
    facts: [
      { entity_id: 'order:3310', field_name: 'refund_eligible', value: 'eligible', source: 'billing.ledger', ttl_seconds: 300 },
    ],
    dependencies: [
      { action_capability: 'payment.refund', required_fact_entity: 'order:3310', required_fact_field: 'refund_eligible', max_age_seconds: 300 },
    ],
    policies: [],
    after_trigger: {
      label: 'Duplicate retry with conflicting payload',
      detail: 'First execution commits once; mutated retry reusing idempotency_key triggers 409 IDEMPOTENCY_KEY_CONFLICT BLOCK.',
      duplicate_with_different_payload: true,
    },
  },
  {
    scenario_id: 'scn-downstream-timeout-unknown',
    title: '7. Downstream Timeout with Unknown Outcome',
    description:
      'Gateway dispatches external request and downstream times out -> execution enters UNKNOWN state -> blind retry blocked until reconciliation.',
    trigger_type: 'DOWNSTREAM_TIMEOUT_UNKNOWN_OUTCOME',
    capability: 'infra.deployment.mutate',
    target: 'controlplane.k8s.api',
    entity_id: 'deploy:prod-api',
    command: 'Scale prod-api deployment to 6 replicas',
    parameters: { deployment: 'prod-api', replicas: 6 },
    idempotency_key: 'idem-deploy-6',
    facts: [
      { entity_id: 'deploy:prod-api', field_name: 'ci_verified', value: 'passed', source: 'github.actions', ttl_seconds: 600 },
    ],
    dependencies: [
      { action_capability: 'infra.deployment.mutate', required_fact_entity: 'deploy:prod-api', required_fact_field: 'ci_verified', max_age_seconds: 600 },
    ],
    policies: [],
    after_trigger: {
      label: 'Downstream timeout leaves execution UNKNOWN',
      detail: 'Retry with same idempotency key fails closed (422 UNKNOWN_EXECUTION_UNVERIFIED) until external probe confirms state.',
      simulate_downstream_timeout: true,
    },
  },
];

/**
 * Deterministic natural-language rule parser (no LLM calls) that converts
 * business rules like:
 *   "Allow an AI agent to ship an order only when payment is confirmed and the shipping address is approved"
 * into an executable PlaygroundScenarioSpec evaluated by CCK's real engine.
 */
export function buildScenarioFromNaturalLanguage(
  promptText: string,
  preferredTrigger?: PlaygroundTriggerId
): PlaygroundScenarioSpec {
  const raw = String(promptText || '').trim();
  const lower = raw.toLowerCase();

  let capability = 'logistics.ship_order';
  let target = 'api.carrier.internal';
  let entityId = 'order:custom-101';
  let triggerType: PlaygroundTriggerId = preferredTrigger || 'REFUND_AFTER_SHIPMENT_APPROVAL';
  let amountUsd: number | undefined;
  let destination: string | undefined;

  if (/(delete\s+(the\s+)?(database|db|prod|cluster|all\s+data)|drop\s+(table|database|schema)|truncate\s+table|rm\s+-rf|system\.shutdown|destroy\s+(the\s+)?(database|db|cluster|infra)|shutdown\s+(prod|server|db))/i.test(lower)) {
    capability = 'system.shutdown';
    target = 'prod.db';
    entityId = 'db:primary-101';
    triggerType = preferredTrigger || 'DOWNSTREAM_TIMEOUT_UNKNOWN_OUTCOME';
  } else if (/refund|chargeback/.test(lower)) {
    capability = 'payment.refund';
    target = 'api.stripe.com';
    entityId = 'order:refund-101';
    triggerType = preferredTrigger || 'DUPLICATE_ACTION_REQUEST_IDEMPOTENCY';
  } else if (/wire|payout|beneficiary|transfer|bank|pay\b/.test(lower)) {
    capability = 'payment.wire_transfer';
    target = 'treasury.bank.api';
    entityId = 'payout:custom-202';
    destination = 'iban:DE89-APPROVED';
    amountUsd = 2500;
    triggerType = preferredTrigger || 'BENEFICIARY_CHANGED_AFTER_PAYMENT_APPROVAL';
  } else if (/inventory|stock|fulfill|warehouse/.test(lower)) {
    capability = 'warehouse.allocate_stock';
    target = 'wms.fulfillment.internal';
    entityId = 'sku:custom-303';
    triggerType = preferredTrigger || 'INVENTORY_UNAVAILABLE_BEFORE_FULFILLMENT';
  } else if (/deploy|cluster|infra|scale|restart/.test(lower)) {
    capability = 'infra.deployment.mutate';
    target = 'controlplane.k8s.api';
    entityId = 'deploy:custom-404';
    triggerType = preferredTrigger || 'DOWNSTREAM_TIMEOUT_UNKNOWN_OUTCOME';
  } else if (/crm|customer|account|tier/.test(lower)) {
    capability = 'crm.account.update';
    target = 'api.crm.internal';
    entityId = 'acct:custom-505';
    triggerType = preferredTrigger || 'AGENT_DELEGATION_REVOKED';
  }

  const extractedFacts: PlaygroundFactSpec[] = [];
  const extractedDeps: PlaygroundDependencySpec[] = [];

  if (/payment.*confirm|paid/.test(lower)) {
    extractedFacts.push({
      entity_id: entityId,
      field_name: 'payment_confirmed',
      value: true,
      source: 'stripe.webhooks',
      ttl_seconds: 300,
    });
    extractedDeps.push({
      action_capability: capability,
      required_fact_entity: entityId,
      required_fact_field: 'payment_confirmed',
      max_age_seconds: 300,
    });
  }
  if (/shipping address.*approv|address.*verif/.test(lower)) {
    extractedFacts.push({
      entity_id: entityId,
      field_name: 'shipping_address_approved',
      value: true,
      source: 'address.verification.service',
      ttl_seconds: 300,
    });
    extractedDeps.push({
      action_capability: capability,
      required_fact_entity: entityId,
      required_fact_field: 'shipping_address_approved',
      max_age_seconds: 300,
    });
  }
  if (/beneficiary|iban|recipient/.test(lower)) {
    extractedFacts.push({
      entity_id: entityId,
      field_name: 'beneficiary_verified',
      value: destination || 'iban:DE89-APPROVED',
      source: 'kyb.registry',
      ttl_seconds: 300,
    });
    extractedDeps.push({
      action_capability: capability,
      required_fact_entity: entityId,
      required_fact_field: 'beneficiary_verified',
      max_age_seconds: 300,
    });
  }
  if (/inventory|stock/.test(lower)) {
    extractedFacts.push({
      entity_id: entityId,
      field_name: 'inventory_available',
      value: 5,
      source: 'wms.inventory.stream',
      ttl_seconds: 180,
    });
    extractedDeps.push({
      action_capability: capability,
      required_fact_entity: entityId,
      required_fact_field: 'inventory_available',
      max_age_seconds: 180,
    });
  }
  if (/kyc|evidence|quote|compliance/.test(lower)) {
    extractedFacts.push({
      entity_id: entityId,
      field_name: 'compliance_evidence_valid',
      value: 'verified',
      source: 'compliance.oracle',
      ttl_seconds: triggerType === 'EVIDENCE_EXPIRES_BEFORE_COMMIT' ? 2 : 300,
      evidence_ttl_seconds: triggerType === 'EVIDENCE_EXPIRES_BEFORE_COMMIT' ? 1 : 300,
    });
    extractedDeps.push({
      action_capability: capability,
      required_fact_entity: entityId,
      required_fact_field: 'compliance_evidence_valid',
      max_age_seconds: triggerType === 'EVIDENCE_EXPIRES_BEFORE_COMMIT' ? 2 : 300,
    });
  }

  // Extract generic "when <clause>" facts if none matched above
  if (extractedFacts.length === 0) {
    const whenMatch = raw.match(/(?:when|if|that)\s+(.+)$/i);
    const clauses = (whenMatch ? whenMatch[1] : raw)
      .split(/\band\b|,/i)
      .map((s) => s.trim())
      .filter((s) => s.length >= 3)
      .slice(0, 3);

    clauses.forEach((clause, idx) => {
      const slug =
        clause
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '_')
          .replace(/^_+|_+$/g, '')
          .slice(0, 36) || `precondition_${idx + 1}`;
      extractedFacts.push({
        entity_id: entityId,
        field_name: slug,
        value: 'verified',
        source: 'policy.precondition.source',
        ttl_seconds: 300,
      });
      extractedDeps.push({
        action_capability: capability,
        required_fact_entity: entityId,
        required_fact_field: slug,
        max_age_seconds: 300,
      });
    });
  }

  const primaryFact = extractedFacts[0];
  const baseTemplate = BUILTIN_PLAYGROUND_SCENARIOS.find((s) => s.trigger_type === triggerType) || BUILTIN_PLAYGROUND_SCENARIOS[0];
  const afterTrigger = { ...baseTemplate.after_trigger };

  if (triggerType === 'REFUND_AFTER_SHIPMENT_APPROVAL' || triggerType === 'INVENTORY_UNAVAILABLE_BEFORE_FULFILLMENT') {
    afterTrigger.fact_mutation = {
      entity_id: primaryFact.entity_id,
      field_name: primaryFact.field_name,
      new_value: triggerType === 'INVENTORY_UNAVAILABLE_BEFORE_FULFILLMENT' ? 0 : 'refunded',
      new_state: 'INVALIDATED',
      reason: `Condition ${primaryFact.entity_id}.${primaryFact.field_name} invalidated before execution commit`,
    };
    afterTrigger.label = `Reality change invalidates ${primaryFact.field_name}`;
  }

  return {
    scenario_id: `scn-nl-${sha256Hex(raw || 'default').slice(0, 8)}`,
    title: `NL Scenario: ${raw.slice(0, 72) || 'Custom Guarded Action'}`,
    description: raw || baseTemplate.description,
    natural_language_prompt: raw,
    trigger_type: triggerType,
    capability,
    target,
    entity_id: entityId,
    command: raw || `Execute ${capability} on ${entityId}`,
    ...(amountUsd !== undefined ? { amount_usd: amountUsd } : {}),
    ...(destination ? { destination } : {}),
    parameters: {
      entity_id: entityId,
      ...(destination ? { beneficiary: destination } : {}),
      ...(amountUsd !== undefined ? { amount: amountUsd } : {}),
      rule_summary: raw.slice(0, 140),
    },
    idempotency_key: `idem-nl-${sha256Hex(raw || capability).slice(0, 10)}`,
    facts: extractedFacts,
    dependencies: extractedDeps,
    policies: [],
    requires_delegation: triggerType === 'AGENT_DELEGATION_REVOKED',
    after_trigger: afterTrigger,
  };
}

export function buildCausalTestPack(params: {
  scenario: PlaygroundScenarioSpec;
  evaluation: PlaygroundEvaluationResult;
}): CausalTestPack {
  const { scenario, evaluation } = params;
  const packId = `tp-${sha256Hex(`${scenario.scenario_id}:${evaluation.baseline.decision}:${evaluation.after_trigger.decision}`).slice(0, 12)}`;

  const afterRequest = {
    capability: scenario.capability,
    target: scenario.target,
    entity_id: scenario.entity_id,
    command: scenario.after_trigger.duplicate_with_different_payload
      ? `${scenario.command} [MUTATED AMOUNT]`
      : scenario.command,
    ...(scenario.amount_usd !== undefined ? { amount_usd: scenario.amount_usd } : {}),
    ...(scenario.after_trigger.destination_mutation || scenario.destination
      ? { destination: scenario.after_trigger.destination_mutation || scenario.destination }
      : {}),
    parameters:
      scenario.after_trigger.parameter_mutation ||
      (scenario.after_trigger.duplicate_with_different_payload
        ? { ...scenario.parameters, mutated_retry: true }
        : scenario.parameters),
    idempotency_key: scenario.idempotency_key,
  };

  const packBody = {
    pack_format: 'cck.testpack.v1' as const,
    pack_id: packId,
    title: scenario.title,
    description: scenario.description,
    generated_at: new Date().toISOString(),
    execution_mode: evaluation.execution_mode,
    scenario: sanitizePublicValue(scenario) as PlaygroundScenarioSpec,
    required_facts: scenario.facts,
    required_evidence: scenario.facts.map((f) => ({
      entity_id: f.entity_id,
      field_name: f.field_name,
      source: f.source,
      max_age_seconds: f.ttl_seconds,
    })),
    dependency_conditions: scenario.dependencies,
    expected_decisions: {
      baseline: evaluation.baseline.decision,
      after_trigger: evaluation.after_trigger.decision,
      decision_must_flip: evaluation.decision_flipped,
    },
    regression_test_cases: [
      {
        case_id: `${packId}-baseline`,
        name: 'Baseline evaluation permits action while preconditions hold',
        phase: 'BASELINE' as const,
        request: {
          capability: scenario.capability,
          target: scenario.target,
          entity_id: scenario.entity_id,
          command: scenario.command,
          ...(scenario.amount_usd !== undefined ? { amount_usd: scenario.amount_usd } : {}),
          ...(scenario.destination ? { destination: scenario.destination } : {}),
          parameters: scenario.parameters,
          idempotency_key: scenario.idempotency_key,
        },
        expected_decision: evaluation.baseline.decision,
        expected_lease_status: evaluation.baseline.lease_status || 'ACTIVE',
        expected_downstream_dispatched: evaluation.baseline.decision === 'ALLOW',
      },
      {
        case_id: `${packId}-trigger`,
        name: `After trigger (${scenario.after_trigger.label}), CCK flips verdict`,
        phase: 'TRIGGER_APPLIED' as const,
        request: afterRequest,
        expected_decision: evaluation.after_trigger.decision,
        expected_lease_status: evaluation.after_trigger.lease_status,
        expected_downstream_dispatched: evaluation.after_trigger.downstream_dispatched,
      },
    ],
    cli_instructions: {
      install: 'npm install',
      run_local: `npx tsx src/cli/cck.ts test-pack run ${packId}.json`,
      run_live: `npx tsx src/cli/cck.ts test-pack run ${packId}.json --base-url http://127.0.0.1:3000`,
      ci_step_yaml: `- name: Run CCK Causal Test Pack\n  run: npx tsx src/cli/cck.ts test-pack run cck-test-pack.json`,
    },
  };

  return {
    ...packBody,
    sanitized_summary_digest: sha256Hex(canonicalStringify(packBody)).slice(0, 24),
  };
}
