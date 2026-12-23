import crypto from 'crypto';
import { canonicalStringify, sha256Hex } from './crypto_keyring.ts';
import { sanitizePublicValue, redactSensitiveText } from './causal_exchange.ts';
import type { CausalExchangeEventEnvelope } from './types.ts';

export type CausalRoomStatus =
  | 'OPEN'
  | 'EVIDENCE_SUBMITTED'
  | 'RESOLUTION_PROPOSED'
  | 'RESOLVED'
  | 'ESCALATED';

export interface CausalRoomTimelineEntry {
  entry_id: string;
  timestamp: string;
  actor_org_ref: string;
  actor_org_name: string;
  entry_type:
    | 'ROOM_OPENED'
    | 'EXCHANGE_EVENT_RECEIVED'
    | 'LEASE_INVALIDATED'
    | 'PARTNER_EVIDENCE_SUBMITTED'
    | 'RESOLUTION_PROPOSED'
    | 'COMMITMENT_RESOLVED';
  signature_verified: boolean;
  source_sequence?: number;
  exchange_event_id?: string;
  summary: string;
  payload_digest_sha256?: string;
}

export interface CausalRoomSelectiveEvidence {
  evidence_ref_id: string;
  submitted_by_org_ref: string;
  submitted_by_org_name: string;
  entity_id: string;
  field_name: string;
  disclosed_summary: Record<string, unknown>;
  payload_digest_sha256: string;
  signature_verified: boolean;
  exchange_event_id?: string;
  observed_at: string;
}

export interface CausalRoomResolutionProposal {
  proposal_id: string;
  proposed_by_tenant_id: string;
  proposed_by_org_ref: string;
  proposed_by_org_name: string;
  resolution_action: 'COMPENSATE' | 'REPLACE_EVIDENCE_AND_REISSUE' | 'CANCEL_COMMITMENT' | 'HONOR_ORIGINAL';
  rationale: string;
  status: 'PENDING_PARTNER_ACK' | 'APPROVED';
  proposed_at: string;
  approved_at?: string;
}

export interface CausalRoomRecord {
  room_id: string;
  host_tenant_id: string;
  host_org_ref: string;
  host_org_name: string;
  partner_id: string;
  partner_org_ref: string;
  partner_org_name: string;
  partner_tenant_id?: string;
  status: CausalRoomStatus;
  title: string;
  commitment_ref: {
    entity_id: string;
    field_name: string;
    capability: string;
    original_decision: string;
    original_receipt_id?: string;
    original_action_digest?: string;
  };
  trigger_exchange_event_id?: string;
  causal_impact_id?: string;
  affected_contract_ids: string[];
  invalidated_lease_ids: string[];
  required_partner_action: string;
  timeline: CausalRoomTimelineEntry[];
  selective_evidence: CausalRoomSelectiveEvidence[];
  resolution_proposal?: CausalRoomResolutionProposal;
  final_resolution?: {
    resolution_action: string;
    resolved_by_org_ref: string;
    resolved_at: string;
    final_receipt_id: string;
    final_receipt_digest?: string;
    verifiable_proof_id?: string;
    verifiable_proof_url?: string;
  };
  read_only_token_hash: string;
  read_only_token_hint: string;
  expires_at: string;
  views_count: number;
  created_at: string;
  updated_at: string;
}

export interface CausalRoomEventRecord {
  room_event_id: string;
  room_id: string;
  tenant_id: string;
  actor_org_ref: string;
  event_kind: string;
  signature_verified: boolean;
  exchange_event_id?: string;
  payload_digest_sha256: string;
  recorded_at: string;
}

export function buildPublicCausalRoomProjection(room: CausalRoomRecord): Record<string, unknown> {
  return sanitizePublicValue({
    room_id: room.room_id,
    status: room.status,
    title: redactSensitiveText(room.title),
    host_org: {
      org_ref: room.host_org_ref,
      org_name: room.host_org_name,
    },
    partner_org: {
      org_ref: room.partner_org_ref,
      org_name: room.partner_org_name,
    },
    commitment_ref: room.commitment_ref,
    trigger_exchange_event_id: room.trigger_exchange_event_id || null,
    causal_impact_id: room.causal_impact_id || null,
    affected_contract_ids: room.affected_contract_ids,
    invalidated_lease_ids: room.invalidated_lease_ids,
    required_partner_action: redactSensitiveText(room.required_partner_action),
    timeline: room.timeline,
    selective_evidence: room.selective_evidence,
    resolution_proposal: room.resolution_proposal
      ? {
          proposal_id: room.resolution_proposal.proposal_id,
          proposed_by_org_ref: room.resolution_proposal.proposed_by_org_ref,
          proposed_by_org_name: room.resolution_proposal.proposed_by_org_name,
          resolution_action: room.resolution_proposal.resolution_action,
          rationale: redactSensitiveText(room.resolution_proposal.rationale),
          status: room.resolution_proposal.status,
          proposed_at: room.resolution_proposal.proposed_at,
          approved_at: room.resolution_proposal.approved_at || null,
        }
      : null,
    final_resolution: room.final_resolution || null,
    views_count: room.views_count,
    expires_at: room.expires_at,
    created_at: room.created_at,
    updated_at: room.updated_at,
    access_mode: 'READ_ONLY_EXTERNAL_PARTNER_VIEW',
  }) as Record<string, unknown>;
}

export function buildVerifiedRoomEvidenceFromEnvelope(params: {
  envelope: CausalExchangeEventEnvelope;
  partnerName: string;
}): CausalRoomSelectiveEvidence {
  const { envelope, partnerName } = params;
  const disclosedSummary = sanitizePublicValue({
    event_type: envelope.event_type,
    value: envelope.value,
    source: envelope.source,
    source_sequence: envelope.source_sequence,
    proof_receipt_id: envelope.proof_receipt_id || null,
  }) as Record<string, unknown>;

  return {
    evidence_ref_id: `crev-${crypto.randomUUID().slice(0, 8)}`,
    submitted_by_org_ref: envelope.issuer_partner_ref,
    submitted_by_org_name: envelope.issuer_org_name || partnerName,
    entity_id: envelope.entity_id,
    field_name: envelope.field_name,
    disclosed_summary: disclosedSummary,
    payload_digest_sha256: envelope.payload_digest_sha256 || sha256Hex(canonicalStringify(disclosedSummary)),
    signature_verified: true,
    exchange_event_id: envelope.exchange_event_id,
    observed_at: envelope.observed_at,
  };
}
