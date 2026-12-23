import * as crypto from 'crypto';
import { DecisionReceipt } from './types.js';

export interface OfflineJwkKey {
  kty?: string;
  crv?: string;
  kid?: string;
  x?: string;
  public_key_pem?: string;
  status?: string;
}

export interface OfflineVerifyOptions {
  receipt: Partial<DecisionReceipt> & {
    receipt_id: string;
    action_id: string;
    status?: string;
    decision?: string;
    agent_id: string;
    entity_id?: string;
    action?: { capability?: string; target?: string; command?: string };
    audit_ref?: { audit_id?: string; action_hash?: string; previous_hash?: string };
    proof?: {
      payload_digest?: string;
      hmac_signature?: string;
      algorithm?: string;
      key_id?: string;
      ed25519_signature?: string;
      public_key_pem?: string;
    };
  };
  publicKeyPem?: string;
  jwks?: { keys: OfflineJwkKey[] };
}

export interface OfflineVerifyResult {
  verified: boolean;
  receipt_id: string;
  ed25519_valid: boolean;
  digest_matches: boolean;
  tampered: boolean;
  key_id?: string;
  key_source: 'CALLER_PEM' | 'JWKS' | 'RECEIPT_EMBEDDED' | 'NONE';
  computed_digest: string;
  stored_digest: string;
  reason: string;
}

export function computeCanonicalReceiptDigestOffline(
  receipt: OfflineVerifyOptions['receipt']
): string {
  const canonical = JSON.stringify({
    receipt_id: receipt.receipt_id,
    action_id: receipt.action_id,
    status: receipt.status || receipt.decision || '',
    agent_id: receipt.agent_id,
    entity_id: receipt.entity_id || '',
    capability: receipt.action?.capability || '',
    target: receipt.action?.target || '',
    command: receipt.action?.command || '',
    action_hash: receipt.audit_ref?.action_hash || '',
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function verifyReceiptOffline(options: OfflineVerifyOptions): OfflineVerifyResult {
  const { receipt, publicKeyPem, jwks } = options;
  const computedDigest = computeCanonicalReceiptDigestOffline(receipt);
  const proof = receipt.proof;
  const storedDigest = proof?.payload_digest || '';

  if (!proof || !storedDigest || !proof.ed25519_signature) {
    return {
      verified: false,
      receipt_id: receipt.receipt_id,
      ed25519_valid: false,
      digest_matches: false,
      tampered: true,
      key_id: proof?.key_id,
      key_source: 'NONE',
      computed_digest: computedDigest,
      stored_digest: storedDigest,
      reason: 'Missing Ed25519 signature or payload_digest in receipt.proof.',
    };
  }

  let keyObj: crypto.KeyObject | null = null;
  let keySource: OfflineVerifyResult['key_source'] = 'NONE';

  try {
    if (publicKeyPem && publicKeyPem.trim()) {
      keyObj = crypto.createPublicKey(publicKeyPem.trim());
      keySource = 'CALLER_PEM';
    } else if (jwks?.keys && jwks.keys.length > 0) {
      const matched =
        (proof.key_id ? jwks.keys.find((k) => k.kid === proof.key_id) : undefined) || jwks.keys[0];
      if (matched?.public_key_pem) {
        keyObj = crypto.createPublicKey(matched.public_key_pem);
        keySource = 'JWKS';
      } else if (matched?.x) {
        keyObj = crypto.createPublicKey({
          key: {
            kty: matched.kty || 'OKP',
            crv: matched.crv || 'Ed25519',
            x: matched.x,
          },
          format: 'jwk',
        });
        keySource = 'JWKS';
      }
    }

    if (!keyObj && proof.public_key_pem) {
      keyObj = crypto.createPublicKey(proof.public_key_pem);
      keySource = 'RECEIPT_EMBEDDED';
    }
  } catch {
    keyObj = null;
  }

  if (!keyObj) {
    return {
      verified: false,
      receipt_id: receipt.receipt_id,
      ed25519_valid: false,
      digest_matches: computedDigest === storedDigest,
      tampered: true,
      key_id: proof.key_id,
      key_source: keySource,
      computed_digest: computedDigest,
      stored_digest: storedDigest,
      reason: 'No valid Ed25519 public key found in caller options, JWKS, or receipt.',
    };
  }

  const digestMatches = computedDigest === storedDigest;
  let sigValid = false;
  try {
    const sigBuf = Buffer.from(proof.ed25519_signature, 'base64url');
    sigValid = crypto.verify(null, Buffer.from(computedDigest, 'utf8'), keyObj, sigBuf);
  } catch {
    sigValid = false;
  }

  const verified = digestMatches && sigValid;
  return {
    verified,
    receipt_id: receipt.receipt_id,
    ed25519_valid: verified,
    digest_matches: digestMatches,
    tampered: !verified,
    key_id: proof.key_id,
    key_source: keySource,
    computed_digest: computedDigest,
    stored_digest: storedDigest,
    reason: verified
      ? 'Ed25519 signature and canonical SHA-256 digest verified offline.'
      : !digestMatches
        ? 'Receipt payload canonical digest mismatch (payload tampered).'
        : 'Ed25519 cryptographic signature verification failed.',
  };
}
