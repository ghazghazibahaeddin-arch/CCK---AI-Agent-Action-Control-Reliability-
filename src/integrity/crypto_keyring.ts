import crypto from 'crypto';
import type {
  CanonicalActionInput,
  DecisionContinuityCertificate,
  SigningKeyPublicMeta,
} from './types.ts';

// RFC 8410 Ed25519 PKCS#8 DER prefix wrapping a 32-byte raw private seed
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export function canonicalStringify(value: unknown): string {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'number' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`).join(',')}}`;
  }
  return JSON.stringify(String(value));
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function extractNormalizedAmountUsd(input: {
  amount_usd?: unknown;
  command?: string;
  parameters?: Record<string, unknown>;
}): number {
  if (typeof input.amount_usd === 'number' && Number.isFinite(input.amount_usd) && input.amount_usd >= 0) {
    return Math.round(input.amount_usd * 100) / 100;
  }
  const p = input.parameters || {};
  for (const key of ['amount_usd', 'estimated_cost_usd', 'amount', 'cost', 'price', 'refund_amount']) {
    const num = Number(p[key]);
    if (Number.isFinite(num) && num > 0) {
      return Math.round(num * 100) / 100;
    }
  }
  const cmd = input.command || '';
  const match = cmd.match(/(?:\$\s*(\d+(?:\.\d+)?)|(\d+(?:\.\d+)?)\s*(?:usd|dollars)\b)/i);
  const raw = match?.[1] ?? match?.[2];
  if (raw) {
    const parsed = parseFloat(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.round(parsed * 100) / 100;
    }
  }
  return 0;
}

export function extractNormalizedDestination(input: {
  destination?: unknown;
  target?: string;
  parameters?: Record<string, unknown>;
}): string | undefined {
  if (typeof input.destination === 'string' && input.destination.trim()) {
    return input.destination.trim();
  }
  const p = input.parameters || {};
  for (const key of ['destination', 'recipient', 'account', 'iban', 'url', 'downstream_url', 'target_url']) {
    const val = p[key];
    if (typeof val === 'string' && val.trim()) {
      return val.trim();
    }
  }
  return undefined;
}

export function computeActionDigest(input: CanonicalActionInput): string {
  const canonicalObj = {
    tenant_id: String(input.tenant_id || 'tenant_default').trim(),
    project_id: String(input.project_id || 'proj-default').trim(),
    agent_id: String(input.agent_id || 'agt-default').trim(),
    capability: String(input.capability || '').trim(),
    target: String(input.target || '').trim(),
    entity_id: String(input.entity_id || input.target || '').trim(),
    command: String(input.command || '').trim(),
    parameters: input.parameters && typeof input.parameters === 'object' ? input.parameters : {},
    amount_usd: extractNormalizedAmountUsd({
      amount_usd: input.amount_usd,
      command: input.command,
      parameters: input.parameters,
    }),
    destination:
      extractNormalizedDestination({
        destination: input.destination,
        target: input.target,
        parameters: input.parameters,
      }) || '',
    delegation_id: String(input.delegation_id || '').trim(),
    contract_id: String(input.contract_id || '').trim(),
  };
  return sha256Hex(canonicalStringify(canonicalObj));
}

export function deriveEd25519KeyPairFromSeed(seedString: string): {
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
} {
  const seed32 = crypto.createHash('sha256').update(seedString, 'utf8').digest();
  const pkcs8Der = Buffer.concat([ED25519_PKCS8_PREFIX, seed32]);
  const privateKey = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  return { privateKey, publicKey, publicKeyPem };
}

interface InternalSigningKey {
  kid: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyPem: string;
  status: 'ACTIVE' | 'RETIRED';
  created_at: string;
  rotated_at?: string;
  rotation_salt?: string;
}

export class Ed25519Keyring {
  private keys = new Map<string, InternalSigningKey>();
  private activeKid = '';
  private deterministicSeed?: string;

  constructor(options?: { privateKeyPem?: string; kid?: string; deterministicSeed?: string }) {
    this.deterministicSeed = options?.deterministicSeed;
    if (options?.privateKeyPem && options.privateKeyPem.trim()) {
      const priv = crypto.createPrivateKey(options.privateKeyPem.trim());
      const pub = crypto.createPublicKey(priv);
      const pubPem = pub.export({ type: 'spki', format: 'pem' }).toString();
      const kid = (options.kid || `cck-ed25519-${sha256Hex(pubPem).slice(0, 12)}`).trim();
      this.keys.set(kid, {
        kid,
        privateKey: priv,
        publicKey: pub,
        publicKeyPem: pubPem,
        status: 'ACTIVE',
        created_at: new Date().toISOString(),
      });
      this.activeKid = kid;
      return;
    }

    if (options?.deterministicSeed) {
      const derived = deriveEd25519KeyPairFromSeed(`cck-ed25519-v1:${options.deterministicSeed}`);
      const kid = (options.kid || `cck-ed25519-${sha256Hex(derived.publicKeyPem).slice(0, 12)}`).trim();
      this.keys.set(kid, {
        kid,
        privateKey: derived.privateKey,
        publicKey: derived.publicKey,
        publicKeyPem: derived.publicKeyPem,
        status: 'ACTIVE',
        created_at: new Date().toISOString(),
      });
      this.activeKid = kid;
      return;
    }

    const generated = crypto.generateKeyPairSync('ed25519');
    const pubPem = generated.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const kid = `cck-ed25519-${sha256Hex(pubPem).slice(0, 12)}`;
    this.keys.set(kid, {
      kid,
      privateKey: generated.privateKey,
      publicKey: generated.publicKey,
      publicKeyPem: pubPem,
      status: 'ACTIVE',
      created_at: new Date().toISOString(),
    });
    this.activeKid = kid;
  }

  public getActiveKid(): string {
    return this.activeKid;
  }

  public getActivePublicKeyPem(): string {
    const active = this.keys.get(this.activeKid);
    if (!active) throw new Error('KEYRING_NO_ACTIVE_KEY');
    return active.publicKeyPem;
  }

  public hydrateRetiredPublicKeys(metas: SigningKeyPublicMeta[] = []): void {
    this.hydratePersistedKeys(metas);
  }

  public hydratePersistedKeys(metas: SigningKeyPublicMeta[] = []): void {
    // First hydrate any retired public keys (or update existing key status to RETIRED)
    for (const meta of metas) {
      if (!meta || !meta.kid || !meta.public_key_pem) continue;
      if (meta.status === 'RETIRED') {
        const existing = this.keys.get(meta.kid);
        if (existing) {
          existing.status = 'RETIRED';
          existing.rotated_at = meta.rotated_at || existing.rotated_at;
          continue;
        }
        try {
          const pub = crypto.createPublicKey(meta.public_key_pem);
          this.keys.set(meta.kid, {
            kid: meta.kid,
            privateKey: this.keys.get(this.activeKid)!.privateKey,
            publicKey: pub,
            publicKeyPem: meta.public_key_pem,
            status: 'RETIRED',
            created_at: meta.created_at || new Date().toISOString(),
            rotated_at: meta.rotated_at,
            ...(meta.rotation_salt ? { rotation_salt: meta.rotation_salt } : {}),
          });
        } catch {
          // Ignore malformed external key entry
        }
      }
    }

    // Re-derive rotated ACTIVE key deterministically from CCK_SIGNING_SECRET + rotation_salt when present
    const persistedActive = metas.find((m) => m && m.status === 'ACTIVE' && m.kid && m.public_key_pem);
    if (persistedActive && persistedActive.kid !== this.activeKid) {
      if (persistedActive.rotation_salt && this.deterministicSeed) {
        try {
          const derived = deriveEd25519KeyPairFromSeed(
            `cck-ed25519-rot:${this.deterministicSeed}:${persistedActive.rotation_salt}`
          );
          if (derived.publicKeyPem === persistedActive.public_key_pem) {
            const currentActive = this.keys.get(this.activeKid);
            if (currentActive) {
              currentActive.status = 'RETIRED';
              currentActive.rotated_at =
                metas.find((m) => m.kid === currentActive.kid)?.rotated_at ||
                currentActive.rotated_at ||
                persistedActive.created_at ||
                new Date().toISOString();
            }
            this.keys.set(persistedActive.kid, {
              kid: persistedActive.kid,
              privateKey: derived.privateKey,
              publicKey: derived.publicKey,
              publicKeyPem: derived.publicKeyPem,
              status: 'ACTIVE',
              created_at: persistedActive.created_at || new Date().toISOString(),
              rotation_salt: persistedActive.rotation_salt,
            });
            this.activeKid = persistedActive.kid;
          }
        } catch {
          // Ignore derivation error
        }
      }
    }
  }

  public rotateKey(): SigningKeyPublicMeta {
    const now = new Date().toISOString();
    const prev = this.keys.get(this.activeKid);
    if (prev) {
      prev.status = 'RETIRED';
      prev.rotated_at = now;
    }
    const rotationSalt = crypto.randomBytes(16).toString('hex');
    const pair = this.deterministicSeed
      ? deriveEd25519KeyPairFromSeed(`cck-ed25519-rot:${this.deterministicSeed}:${rotationSalt}`)
      : (() => {
          const gen = crypto.generateKeyPairSync('ed25519');
          return {
            privateKey: gen.privateKey,
            publicKey: gen.publicKey,
            publicKeyPem: gen.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
          };
        })();
    const kid = `cck-ed25519-${sha256Hex(`${pair.publicKeyPem}:${now}:${rotationSalt}`).slice(0, 12)}`;
    this.keys.set(kid, {
      kid,
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      publicKeyPem: pair.publicKeyPem,
      status: 'ACTIVE',
      created_at: now,
      ...(this.deterministicSeed ? { rotation_salt: rotationSalt } : {}),
    });
    this.activeKid = kid;
    return {
      kid,
      algorithm: 'Ed25519',
      public_key_pem: pair.publicKeyPem,
      status: 'ACTIVE',
      created_at: now,
    };
  }

  public exportKeysForPersistence(): SigningKeyPublicMeta[] {
    return Array.from(this.keys.values()).map((k) => ({
      kid: k.kid,
      algorithm: 'Ed25519',
      public_key_pem: k.publicKeyPem,
      status: k.status,
      created_at: k.created_at,
      ...(k.rotated_at ? { rotated_at: k.rotated_at } : {}),
      ...(k.rotation_salt ? { rotation_salt: k.rotation_salt } : {}),
    }));
  }

  public exportPublicKeys(): SigningKeyPublicMeta[] {
    return Array.from(this.keys.values()).map((k) => ({
      kid: k.kid,
      algorithm: 'Ed25519',
      public_key_pem: k.publicKeyPem,
      status: k.status,
      created_at: k.created_at,
      ...(k.rotated_at ? { rotated_at: k.rotated_at } : {}),
    }));
  }

  public exportJwks(): {
    keys: Array<{
      kty: 'OKP';
      crv: 'Ed25519';
      alg: 'EdDSA';
      use: 'sig';
      kid: string;
      x: string;
      status: 'ACTIVE' | 'RETIRED';
      public_key_pem: string;
    }>;
  } {
    return {
      keys: Array.from(this.keys.values()).map((k) => {
        const jwk = k.publicKey.export({ format: 'jwk' }) as { x?: string };
        return {
          kty: 'OKP' as const,
          crv: 'Ed25519' as const,
          alg: 'EdDSA' as const,
          use: 'sig' as const,
          kid: k.kid,
          x: jwk.x || '',
          status: k.status,
          public_key_pem: k.publicKeyPem,
        };
      }),
    };
  }

  public signCanonical(canonicalPayload: string): {
    kid: string;
    algorithm: 'Ed25519';
    signature: string;
    public_key_pem: string;
  } {
    const active = this.keys.get(this.activeKid);
    if (!active || active.status !== 'ACTIVE') {
      throw new Error('NO_ACTIVE_ED25519_KEY');
    }
    const sig = crypto.sign(null, Buffer.from(canonicalPayload, 'utf8'), active.privateKey);
    return {
      kid: active.kid,
      algorithm: 'Ed25519',
      signature: sig.toString('base64url'),
      public_key_pem: active.publicKeyPem,
    };
  }

  public verifyCanonical(params: {
    canonicalPayload: string;
    signature: string;
    kid?: string;
    publicKeyPem?: string;
  }): boolean {
    const { canonicalPayload, signature, kid, publicKeyPem } = params;
    if (!signature || !canonicalPayload) return false;
    try {
      const sigBuf = Buffer.from(signature, 'base64url');
      if (sigBuf.length === 0) return false;

      if (publicKeyPem) {
        const keyObj = crypto.createPublicKey(publicKeyPem);
        if (crypto.verify(null, Buffer.from(canonicalPayload, 'utf8'), keyObj, sigBuf)) {
          return true;
        }
      }
      if (kid) {
        const entry = this.keys.get(kid);
        if (entry && crypto.verify(null, Buffer.from(canonicalPayload, 'utf8'), entry.publicKey, sigBuf)) {
          return true;
        }
      }
      for (const entry of this.keys.values()) {
        if (crypto.verify(null, Buffer.from(canonicalPayload, 'utf8'), entry.publicKey, sigBuf)) {
          return true;
        }
      }
      return false;
    } catch {
      return false;
    }
  }
}

export function certificateSigningBody(
  cert: Omit<
    DecisionContinuityCertificate,
    'signature' | 'status' | 'invalidated_reason' | 'invalidated_at' | 'invalidated_by_impact_id' | 'consumed_at' | 'revoked_at'
  >
): string {
  return canonicalStringify({
    certificate_id: cert.certificate_id,
    version: cert.version,
    tenant_id: cert.tenant_id,
    project_id: cert.project_id,
    agent_id: cert.agent_id,
    principal_id: cert.principal_id,
    delegation_chain: cert.delegation_chain,
    action_digest: cert.action_digest,
    canonical_action: cert.canonical_action,
    fact_refs: cert.fact_refs,
    evidence_refs: cert.evidence_refs,
    dependency_graph_version: cert.dependency_graph_version,
    dependency_ids: cert.dependency_ids,
    policy_version_digest: cert.policy_version_digest,
    matched_policy_ids: cert.matched_policy_ids,
    contract_id: cert.contract_id || null,
    contract_version: cert.contract_version || null,
    ...(cert.effect_footprint ? { effect_footprint: cert.effect_footprint } : {}),
    decision_id: cert.decision_id,
    verdict: cert.verdict,
    issued_at: cert.issued_at,
    expires_at: cert.expires_at,
    execution_window_seconds: cert.execution_window_seconds,
    idempotency_key: cert.idempotency_key || null,
    approval_id: cert.approval_id || null,
    approval_digest: cert.approval_digest || null,
    nonce: cert.nonce,
    kid: cert.kid,
    algorithm: cert.algorithm,
  });
}

export function signContinuityCertificate(
  keyring: Ed25519Keyring,
  unsignedCert: Omit<DecisionContinuityCertificate, 'signature' | 'kid' | 'algorithm' | 'status'>
): DecisionContinuityCertificate {
  const kid = keyring.getActiveKid();
  const base = {
    ...unsignedCert,
    lease_id: unsignedCert.lease_id || unsignedCert.certificate_id,
    kid,
    algorithm: 'Ed25519' as const,
  };
  const body = certificateSigningBody(base);
  const signed = keyring.signCanonical(body);
  return {
    ...base,
    signature: signed.signature,
    status: 'ACTIVE',
  };
}

export function verifyContinuityCertificateSignature(
  keyring: Ed25519Keyring,
  cert: DecisionContinuityCertificate,
  overridePublicKeyPem?: string
): boolean {
  if (!cert || !cert.signature || cert.algorithm !== 'Ed25519') return false;
  const body = certificateSigningBody(cert);
  return keyring.verifyCanonical({
    canonicalPayload: body,
    signature: cert.signature,
    kid: cert.kid,
    publicKeyPem: overridePublicKeyPem,
  });
}

export function encodeCertificateToken(cert: DecisionContinuityCertificate): string {
  return Buffer.from(JSON.stringify(cert), 'utf8').toString('base64url');
}

export function decodeCertificateToken(token: string): DecisionContinuityCertificate | null {
  try {
    const raw = Buffer.from(token.trim(), 'base64url').toString('utf8');
    const parsed = JSON.parse(raw) as DecisionContinuityCertificate;
    if (!parsed || typeof parsed !== 'object' || !parsed.certificate_id || !parsed.signature) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function verifyPortableReceiptPublicKey(params: {
  payloadDigest: string;
  signature: string;
  publicKeyPem: string;
}): boolean {
  try {
    if (!params.payloadDigest || !params.signature || !params.publicKeyPem) return false;
    const key = crypto.createPublicKey(params.publicKeyPem);
    const sigBuf = Buffer.from(params.signature, 'base64url');
    return crypto.verify(null, Buffer.from(params.payloadDigest, 'utf8'), key, sigBuf);
  } catch {
    return false;
  }
}
