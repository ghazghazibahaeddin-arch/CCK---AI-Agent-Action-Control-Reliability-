import crypto from 'crypto';
import type {
  CausalExchangeEventEnvelope,
  CausalExchangeEventType,
  CausalPartnerRecord,
  DisclosurePreset,
  VerifiableProofLinkRecord,
} from './types.ts';
import {
  canonicalStringify,
  deriveEd25519KeyPairFromSeed,
  sha256Hex,
} from './crypto_keyring.ts';

// -------------------------------------------------------------
// Verifiable Proof Links — Selective Disclosure & Token Guards
// -------------------------------------------------------------

export const PRESET_DISCLOSED_FIELDS: Record<DisclosurePreset, string[]> = {
  MINIMAL_AUDITOR: ['verdict', 'action_summary', 'policy_ids', 'cryptographic_proof', 'audit_chain_ref'],
  PARTNER_COMPLIANCE: [
    'verdict',
    'action_summary',
    'policy_ids',
    'fact_evidence_hashes',
    'lease_and_footprint',
    'cryptographic_proof',
    'audit_chain_ref',
  ],
  FULL_REDACTED: [
    'verdict',
    'action_summary',
    'policy_ids',
    'fact_evidence_hashes',
    'lease_and_footprint',
    'causal_impact_refs',
    'cryptographic_proof',
    'audit_chain_ref',
  ],
  CUSTOM: ['verdict', 'cryptographic_proof'],
};

const SENSITIVE_KEY_NAMES = new Set([
  'tenant_id',
  'project_id',
  'principal_id',
  'owner_tenant_id',
  'shareable_token',
  'access_token_hash',
  'passcode_hash',
  'password_hash',
  'api_key',
  'secret',
  'token',
  'authorization',
  'user_email',
  'email',
]);

const REDACT_TEXT_PATTERNS: Array<[RegExp, string]> = [
  [/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[REDACTED_EMAIL]'],
  [/tenant_[A-Za-z0-9_-]+/g, '[REDACTED_TENANT]'],
  [/proj_[A-Za-z0-9_-]+/g, '[REDACTED_PROJECT]'],
  [/(Bearer\s+)[A-Za-z0-9._-]+/gi, '$1[REDACTED]'],
  [/(sk_live_|cck_live_|ghp_|AKIA)[A-Za-z0-9_-]+/g, '[REDACTED_SECRET]'],
];

export function redactSensitiveText(raw: string): string {
  let out = raw;
  for (const [rx, replacement] of REDACT_TEXT_PATTERNS) {
    out = out.replace(rx, replacement);
  }
  return out;
}

export function sanitizePublicValue(input: unknown, depth = 0): unknown {
  if (depth > 8) return '[TRUNCATED]';
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') return redactSensitiveText(input);
  if (typeof input === 'number' || typeof input === 'boolean') return input;
  if (Array.isArray(input)) {
    return input.map((item) => sanitizePublicValue(item, depth + 1));
  }
  if (typeof input === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (SENSITIVE_KEY_NAMES.has(k.toLowerCase())) continue;
      out[k] = sanitizePublicValue(v, depth + 1);
    }
    return out;
  }
  return String(input);
}

export function hashAccessToken(rawToken: string): string {
  return sha256Hex(`cck-proof-token:${rawToken}`);
}

export function verifyAccessToken(rawToken: string, expectedHash: string): boolean {
  if (!rawToken || !expectedHash) return false;
  const candidate = Buffer.from(hashAccessToken(rawToken), 'hex');
  const expected = Buffer.from(expectedHash, 'hex');
  if (candidate.length !== expected.length || candidate.length === 0) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

export function hashPasscode(passcode: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(passcode, salt, 32).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPasscode(passcode: string, storedHash?: string): boolean {
  if (!storedHash) return true;
  if (!passcode) return false;
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, hexHash] = parts;
  const derived = crypto.scryptSync(passcode, salt, 32);
  const expected = Buffer.from(hexHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function resolveDisclosedFields(preset: DisclosurePreset, customFields?: string[]): string[] {
  if (preset === 'CUSTOM' && Array.isArray(customFields) && customFields.length > 0) {
    return Array.from(new Set(['verdict', 'cryptographic_proof', ...customFields.map(String)]));
  }
  return [...(PRESET_DISCLOSED_FIELDS[preset] || PRESET_DISCLOSED_FIELDS.MINIMAL_AUDITOR)];
}

export function buildDisclosedProofPayload(params: {
  link: VerifiableProofLinkRecord;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  receipt: Record<string, any>;
  verification: Record<string, unknown>;
  jwksUrl?: string;
}): Record<string, unknown> {
  const { link, receipt, verification, jwksUrl = '/.well-known/cck-jwks.json' } = params;
  const fields = new Set(link.disclosed_fields);
  const hist = receipt.historical_snapshot || {};

  const claims: Record<string, unknown> = {
    proof_id: link.proof_id,
    receipt_id: receipt.receipt_id,
    action_id: receipt.action_id,
    timestamp: receipt.timestamp,
    disclosure_preset: link.disclosure_preset,
    disclosed_fields: link.disclosed_fields,
    ...(link.audience_hint ? { audience_hint: redactSensitiveText(link.audience_hint) } : {}),
    expires_at: link.expires_at,
  };

  if (fields.has('verdict')) {
    claims.verdict = {
      status: receipt.status,
      decision: receipt.verdict?.decision || receipt.status,
      risk_score: receipt.verdict?.risk_score,
      reasoning: redactSensitiveText(String(receipt.verdict?.reasoning || '')),
    };
  }

  if (fields.has('action_summary')) {
    claims.action_summary = sanitizePublicValue({
      capability: receipt.action?.capability,
      target: receipt.action?.target,
      entity_id: receipt.entity_id,
      agent_id: receipt.agent_id,
      command_digest: receipt.action?.command ? sha256Hex(String(receipt.action.command)).slice(0, 24) : undefined,
      action_digest: hist.action_digest || receipt.causal_lease_ref?.action_digest,
    });
  }

  if (fields.has('policy_ids')) {
    claims.matched_policies = Array.isArray(receipt.matched_policies)
      ? receipt.matched_policies.map((p: Record<string, unknown>) => ({
          rule_id: p.rule_id,
          name: p.name,
          effect: p.effect,
        }))
      : [];
  }

  if (fields.has('fact_evidence_hashes')) {
    claims.fact_evidence_hashes = {
      facts: Array.isArray(receipt.relevant_facts)
        ? receipt.relevant_facts.map((f: Record<string, unknown>) => ({
            entity_id: redactSensitiveText(String(f.entity_id || '')),
            field_name: f.field_name,
            state: f.state,
            observed_at: f.observed_at,
            source: f.source,
            version: f.version ?? 1,
          }))
        : [],
      evidence_digests: Array.isArray(receipt.evidence)
        ? receipt.evidence.map((e: Record<string, unknown>) => ({
            evidence_id: e.evidence_id,
            source: e.source,
            payload_hash: e.payload_hash,
            integrity_status: e.integrity_status || 'VALID',
          }))
        : [],
    };
  }

  if (fields.has('lease_and_footprint')) {
    claims.lease_and_footprint = sanitizePublicValue({
      causal_lease_ref: receipt.causal_lease_ref || null,
      effect_footprint: receipt.effect_footprint || hist.effect_footprint || null,
      effect_verification: receipt.effect_verification || hist.effect_verification || null,
    });
  }

  if (fields.has('causal_impact_refs')) {
    claims.causal_impact_refs = sanitizePublicValue(
      receipt.causal_impact_refs || hist.causal_impact_refs || []
    );
  }

  if (fields.has('audit_chain_ref')) {
    claims.audit_chain_ref = {
      audit_id: receipt.audit_ref?.audit_id,
      action_hash: receipt.audit_ref?.action_hash,
      previous_hash: receipt.audit_ref?.previous_hash,
    };
  }

  if (fields.has('cryptographic_proof')) {
    claims.cryptographic_proof = {
      algorithm: receipt.proof?.algorithm || 'Ed25519',
      key_id: receipt.proof?.key_id,
      payload_digest: receipt.proof?.payload_digest,
      ed25519_signature_present: Boolean(receipt.proof?.ed25519_signature),
      sanitized_claim_digest_sha256: link.sanitized_claim_digest_sha256,
      proof_signature_b64: link.proof_signature_b64,
      proof_key_id: link.proof_key_id,
      jwks_url: jwksUrl,
    };
  }

  return {
    proof_id: link.proof_id,
    receipt_id: receipt.receipt_id,
    status: link.revoked ? 'REVOKED' : new Date(link.expires_at).getTime() <= Date.now() ? 'EXPIRED' : 'ACTIVE',
    disclosure_preset: link.disclosure_preset,
    disclosed_fields: link.disclosed_fields,
    views_count: link.views_count,
    max_views: link.max_views ?? null,
    expires_at: link.expires_at,
    audience_hint: link.audience_hint || null,
    verification,
    claims: sanitizePublicValue(claims),
  };
}

// -------------------------------------------------------------
// Cross-Company Causal Exchange — Identity, Signing & Verify
// -------------------------------------------------------------

export function computePartnerOrgRef(tenantId: string): string {
  return `orgref_${sha256Hex(`cck-partner-ref:${tenantId}`).slice(0, 16)}`;
}

export function deriveTenantExchangeIdentity(params: {
  tenantId: string;
  orgName: string;
  signingSecret: string;
}): {
  partner_org_ref: string;
  org_name: string;
  key_id: string;
  algorithm: 'Ed25519';
  public_key_pem: string;
  privateKey: crypto.KeyObject;
} {
  const partnerRef = computePartnerOrgRef(params.tenantId);
  const seed = `cck-exchange-ed25519-v1:${params.signingSecret}:${params.tenantId}`;
  const derived = deriveEd25519KeyPairFromSeed(seed);
  const keyId = `cck-xchg-${sha256Hex(derived.publicKeyPem).slice(0, 12)}`;
  return {
    partner_org_ref: partnerRef,
    org_name: params.orgName,
    key_id: keyId,
    algorithm: 'Ed25519',
    public_key_pem: derived.publicKeyPem,
    privateKey: derived.privateKey,
  };
}

export function canonicalExchangeEnvelopeBody(
  env: Omit<CausalExchangeEventEnvelope, 'payload_digest_sha256' | 'signature_b64'>
): string {
  return canonicalStringify({
    protocol: env.protocol,
    exchange_event_id: env.exchange_event_id,
    issuer_partner_ref: env.issuer_partner_ref,
    issuer_org_name: env.issuer_org_name || '',
    target_partner_ref: env.target_partner_ref || '',
    event_type: env.event_type,
    entity_id: env.entity_id,
    field_name: env.field_name,
    value: env.value,
    source: env.source,
    source_sequence: env.source_sequence,
    nonce: env.nonce,
    observed_at: env.observed_at,
    expires_at: env.expires_at,
    invalidate_dependents: env.invalidate_dependents,
    proof_receipt_id: env.proof_receipt_id || '',
    key_id: env.key_id,
    algorithm: env.algorithm,
  });
}

export function signCausalExchangeEnvelope(params: {
  tenantId: string;
  orgName: string;
  signingSecret: string;
  targetPartnerRef?: string;
  eventType: CausalExchangeEventType;
  entityId: string;
  fieldName: string;
  value: unknown;
  source?: string;
  sourceSequence: number;
  invalidateDependents?: boolean;
  proofReceiptId?: string;
  ttlSeconds?: number;
}): CausalExchangeEventEnvelope {
  const identity = deriveTenantExchangeIdentity({
    tenantId: params.tenantId,
    orgName: params.orgName,
    signingSecret: params.signingSecret,
  });
  const now = new Date();
  const ttlSec = Math.min(Math.max(Number(params.ttlSeconds) || 3600, 60), 86400 * 7);
  const unsigned: Omit<CausalExchangeEventEnvelope, 'payload_digest_sha256' | 'signature_b64'> = {
    protocol: 'cck.exchange.v1',
    exchange_event_id: `xevt-${crypto.randomUUID().slice(0, 12)}`,
    issuer_partner_ref: identity.partner_org_ref,
    issuer_org_name: identity.org_name,
    ...(params.targetPartnerRef ? { target_partner_ref: params.targetPartnerRef } : {}),
    event_type: params.eventType,
    entity_id: params.entityId,
    field_name: params.fieldName,
    value: params.value,
    source: params.source || `partner:${identity.partner_org_ref}`,
    source_sequence: params.sourceSequence,
    nonce: crypto.randomBytes(12).toString('hex'),
    observed_at: now.toISOString(),
    expires_at: new Date(now.getTime() + ttlSec * 1000).toISOString(),
    invalidate_dependents: params.invalidateDependents ?? true,
    ...(params.proofReceiptId ? { proof_receipt_id: params.proofReceiptId } : {}),
    key_id: identity.key_id,
    algorithm: 'Ed25519',
  };
  const canonicalBody = canonicalExchangeEnvelopeBody(unsigned);
  const payloadDigest = sha256Hex(canonicalBody);
  const signature = crypto.sign(null, Buffer.from(canonicalBody, 'utf8'), identity.privateKey).toString('base64url');
  return {
    ...unsigned,
    payload_digest_sha256: payloadDigest,
    signature_b64: signature,
  };
}

export function verifyInboundExchangeEnvelope(params: {
  envelope: CausalExchangeEventEnvelope;
  partner: CausalPartnerRecord;
  consumerPartnerRef: string;
  alreadySeenEventOrNonce: boolean;
}): {
  ok: boolean;
  code?: string;
  reason?: string;
  statusCode?: number;
} {
  const { envelope, partner, consumerPartnerRef, alreadySeenEventOrNonce } = params;

  if (!envelope || envelope.protocol !== 'cck.exchange.v1') {
    return { ok: false, statusCode: 400, code: 'INVALID_PROTOCOL', reason: 'Expected protocol cck.exchange.v1.' };
  }
  if (partner.status !== 'ACTIVE') {
    return {
      ok: false,
      statusCode: 403,
      code: 'PARTNER_NOT_ACTIVE',
      reason: `Trusted partner "${partner.partner_name}" status is ${partner.status}.`,
    };
  }
  if (partner.direction === 'OUTBOUND') {
    return {
      ok: false,
      statusCode: 403,
      code: 'DIRECTION_NOT_ALLOWED',
      reason: `Partner "${partner.partner_name}" is configured for OUTBOUND emission only.`,
    };
  }
  if (envelope.target_partner_ref && envelope.target_partner_ref !== consumerPartnerRef) {
    return {
      ok: false,
      statusCode: 403,
      code: 'TARGET_ORG_MISMATCH',
      reason: `Envelope target_partner_ref (${envelope.target_partner_ref}) does not match consumer org.`,
    };
  }
  if (!partner.allowed_event_types.includes(envelope.event_type) && !partner.allowed_event_types.includes('*' as CausalExchangeEventType)) {
    return {
      ok: false,
      statusCode: 403,
      code: 'EVENT_TYPE_DENIED',
      reason: `Event type ${envelope.event_type} is not permitted for partner ${partner.partner_name}.`,
    };
  }
  const prefixAllowed =
    partner.allowed_entity_prefixes.length === 0 ||
    partner.allowed_entity_prefixes.includes('*') ||
    partner.allowed_entity_prefixes.some((prefix) => envelope.entity_id.startsWith(prefix));
  if (!prefixAllowed) {
    return {
      ok: false,
      statusCode: 403,
      code: 'ENTITY_PREFIX_DENIED',
      reason: `Entity "${envelope.entity_id}" is outside partner allowed_entity_prefixes (${partner.allowed_entity_prefixes.join(', ')}).`,
    };
  }

  const nowMs = Date.now();
  const expMs = Date.parse(envelope.expires_at);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    return { ok: false, statusCode: 409, code: 'EXCHANGE_EVENT_EXPIRED', reason: 'Signed cross-company envelope has expired.' };
  }
  const obsMs = Date.parse(envelope.observed_at);
  if (!Number.isFinite(obsMs) || obsMs - nowMs > 300_000) {
    return { ok: false, statusCode: 400, code: 'INVALID_CLOCK_SKEW', reason: 'Envelope observed_at exceeds allowed clock skew.' };
  }

  const { payload_digest_sha256, signature_b64, ...unsigned } = envelope;
  const canonicalBody = canonicalExchangeEnvelopeBody(unsigned);
  const recomputedDigest = sha256Hex(canonicalBody);
  if (recomputedDigest !== payload_digest_sha256) {
    return {
      ok: false,
      statusCode: 401,
      code: 'PAYLOAD_DIGEST_MISMATCH',
      reason: 'Envelope payload_digest_sha256 failed canonical verification.',
    };
  }

  try {
    const pubKey = crypto.createPublicKey(partner.public_key_pem);
    const sigBuf = Buffer.from(signature_b64, 'base64url');
    const valid = crypto.verify(null, Buffer.from(canonicalBody, 'utf8'), pubKey, sigBuf);
    if (!valid) {
      return {
        ok: false,
        statusCode: 401,
        code: 'INVALID_PARTNER_SIGNATURE',
        reason: 'Ed25519 signature did not verify against registered partner public key.',
      };
    }
  } catch {
    return {
      ok: false,
      statusCode: 401,
      code: 'MALFORMED_PARTNER_KEY_OR_SIG',
      reason: 'Partner public key or Ed25519 signature could not be parsed.',
    };
  }

  if (alreadySeenEventOrNonce) {
    return {
      ok: false,
      statusCode: 409,
      code: 'REPLAY_DETECTED',
      reason: `Duplicate exchange_event_id or nonce (${envelope.exchange_event_id}) rejected.`,
    };
  }

  const streamKey = `${envelope.entity_id}::${envelope.field_name}`;
  const lastSeq = Number(partner.last_sequence_by_stream?.[streamKey] || 0);
  if (typeof envelope.source_sequence !== 'number' || !Number.isFinite(envelope.source_sequence) || envelope.source_sequence <= lastSeq) {
    return {
      ok: false,
      statusCode: 409,
      code: 'STALE_SEQUENCE',
      reason: `Out-of-order source_sequence ${envelope.source_sequence} <= last seen ${lastSeq} for ${streamKey}.`,
    };
  }

  return { ok: true };
}
