/**
 * CCK Official TypeScript Client
 */

import {
  AgentAction,
  ExecutionVerdict,
  DecisionReceipt,
  HeartbeatResult,
  CCKClientOptions,
  GatewayExecuteRequest,
  GatewayExecuteResult,
  CausalImpactEvent,
  EffectFootprintSpec,
  DisclosurePreset,
  CreateProofLinkResult,
  ContractTemplate,
  ContractConformanceReport,
  CausalExchangeIdentity,
  CausalExchangeEventType,
  CausalPartner,
  GrowthJourneySummary,
  PlaygroundEvaluateResult,
  GitHubChangeImpactResult,
  CausalRoomSummary,
} from './types.js';
import { CCKConnectionError, CCKError } from './errors.js';

export class CCKClient {
  private baseUrl: string;
  private apiKey?: string;
  private sessionToken?: string;
  private tenantId?: string;
  private timeoutMs: number;
  private maxRetries: number;

  constructor(options: CCKClientOptions = {}) {
    this.baseUrl = (options.baseUrl || process.env.CCK_BASE_URL || 'http://localhost:3000').replace(/\/+$/, '');
    this.apiKey = options.apiKey || process.env.CCK_API_KEY;
    this.sessionToken = options.sessionToken || process.env.CCK_SESSION_TOKEN;
    this.tenantId = options.tenantId;
    this.timeoutMs = Number.isFinite(options.timeoutMs) && (options.timeoutMs as number) > 0 ? (options.timeoutMs as number) : 10000;
    this.maxRetries = Number.isFinite(options.maxRetries) && (options.maxRetries as number) >= 0 ? (options.maxRetries as number) : 2;
  }

  private async request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    const url = `${this.baseUrl}${endpoint}`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...(options.headers as Record<string, string>),
    };

    const bearer = this.apiKey || this.sessionToken;
    if (bearer) {
      headers['Authorization'] = `Bearer ${bearer}`;
      if (this.apiKey && this.apiKey.startsWith('cck_live_')) {
        headers['x-api-key'] = this.apiKey;
      }
    }
    if (this.tenantId) {
      headers['x-tenant-id'] = this.tenantId;
    }

    let lastError: Error | null = null;
    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await fetch(url, {
          ...options,
          headers,
          signal: controller.signal,
        });

        if (!res.ok) {
          const body = await res.text();
          let detail = body;
          try {
            const parsed = JSON.parse(body);
            detail = parsed.detail || parsed.error || body;
          } catch {
            // Keep raw body
          }
          throw new CCKError(`CCK API Error [HTTP ${res.status}]: ${detail}`);
        }

        if (res.status === 204) {
          return {} as T;
        }
        const raw = await res.text();
        return (raw ? JSON.parse(raw) : {}) as T;
      } catch (err: unknown) {
        if (err instanceof CCKError) {
          throw err;
        }
        const error = err instanceof Error ? err : new Error(String(err));
        lastError = error;

        if (attempt === this.maxRetries) {
          break;
        }

        // Brief exponential backoff
        await new Promise((r) => setTimeout(r, Math.min(1000, 100 * Math.pow(2, attempt))));
      } finally {
        clearTimeout(timer);
      }
    }

    throw new CCKConnectionError(
      `Failed to connect to CCK Control Plane at ${url}: ${lastError?.message || 'Connection timeout or network failure'}`
    );
  }

  /**
   * Check Control Plane health
   */
  async health(): Promise<{ status: string; version?: string; engine_version?: string; service?: string; persistence?: string }> {
    return this.request<{ status: string; version?: string; engine_version?: string; service?: string; persistence?: string }>('/health');
  }

  /**
   * Send heartbeat to verify agent connection and update last_seen_at
   */
  async heartbeat(agentId: string): Promise<HeartbeatResult> {
    return this.request<HeartbeatResult>(`/api/v1/agents/${encodeURIComponent(agentId)}/heartbeat`, {
      method: 'POST',
    });
  }

  /**
   * Evaluate an agent action against CCK Action Gate
   */
  async evaluateAction(action: AgentAction): Promise<ExecutionVerdict> {
    return this.request<ExecutionVerdict>('/api/v1/actions/evaluate', {
      method: 'POST',
      body: JSON.stringify(action),
    });
  }

  /**
   * Execute an action through the CCK HTTP Action Gateway Proxy.
   * Guarantees zero downstream HTTP calls on BLOCK / REQUIRE_APPROVAL / REVALIDATE.
   */
  async executeAction(action: GatewayExecuteRequest): Promise<GatewayExecuteResult> {
    const url = `${this.baseUrl}/api/v1/gateway/execute`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    const bearer = this.apiKey || this.sessionToken;
    if (bearer) {
      headers['Authorization'] = `Bearer ${bearer}`;
      if (this.apiKey && this.apiKey.startsWith('cck_live_')) {
        headers['x-api-key'] = this.apiKey;
      }
    }
    if (this.tenantId) {
      headers['x-tenant-id'] = this.tenantId;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(action),
        signal: controller.signal,
      });
      const raw = await res.text();
      let parsed: Record<string, any> = {};
      try {
        parsed = raw ? JSON.parse(raw) : {};
      } catch {
        parsed = { detail: raw };
      }
      if ((res.status === 200 || res.status === 202 || res.status === 403 || res.status === 409 || res.status === 422) && parsed.decision) {
        return {
          ...parsed,
          http_status: res.status,
          executed: Boolean(parsed.executed),
          downstream_called: Boolean(parsed.downstream_called),
          decision: parsed.decision,
          action_id: String(parsed.action_id || ''),
        } as GatewayExecuteResult;
      }
      throw new CCKError(`CCK Gateway Error [HTTP ${res.status}]: ${parsed.detail || parsed.error || raw}`);
    } catch (err) {
      if (err instanceof CCKError) throw err;
      throw new CCKConnectionError(
        `Failed to connect to CCK Gateway at ${url}: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      clearTimeout(timer);
    }
  }

  async registerEntity(params: {
    entity_id: string;
    entity_type?: string;
    display_name?: string;
    metadata?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/entities', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async replayDecision(params: {
    receipt_id?: string;
    action_id?: string;
    parameters?: Record<string, unknown>;
    analysis_mode?: 'historical' | 'drift' | 'both';
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/replay/decision', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * Record new evidence / observation to update facts
   */
  async recordEvidence(params: {
    entity_id: string;
    field_name: string;
    value: unknown;
    source?: string;
    payload?: unknown;
    idempotency_key?: string;
    trace_id?: string;
  }): Promise<{ status: string; evidence_id: string }> {
    return this.request<{ status: string; evidence_id: string }>('/api/v1/webhooks/ingest', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * Evaluate adaptive freshness of a fact
   */
  async evaluateFreshness(params: { entity_id: string; field_name: string }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/freshness/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * Evaluate permission graph & least privilege
   */
  async evaluatePermissions(params: {
    agent_id: string;
    tool_id: string;
    resource?: string;
    action?: string;
    requested_scopes?: string[];
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/permissions/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * Invoke a downstream MCP tool through CCK Runtime Enforcement Gateway
   */
  async mcpGatewayCall(params: {
    agent_id: string;
    tool_name: string;
    target: string;
    entity_id?: string;
    required_fact_field?: string;
    lease_id?: string;
    lease_token?: string;
    certificate_id?: string;
    certificate_token?: string;
    effect_footprint?: Partial<EffectFootprintSpec>;
    approval_id?: string;
    secret_ref?: string;
    secret_scope?: string;
    session_id?: string;
    arguments?: Record<string, unknown>;
    trace_id?: string;
    idempotency_key?: string;
    allow_loopback_upstream?: boolean;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/mcp/gateway/invoke', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async getPublicKeys(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/crypto/public-keys');
  }

  async fetchJwks(): Promise<{ keys: Array<Record<string, unknown>> }> {
    return this.request<{ keys: Array<Record<string, unknown>> }>('/.well-known/cck-jwks.json');
  }

  async rotateSigningKey(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/crypto/keys/rotate', {
      method: 'POST',
      body: JSON.stringify({}),
    });
  }

  async verifyReceiptPublic(receiptId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/receipts/${encodeURIComponent(receiptId)}/verify-public`);
  }

  async verifyPortableReceipt(
    receipt: Record<string, unknown>,
    publicKeyPem?: string
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/receipts/verify-portable', {
      method: 'POST',
      body: JSON.stringify({ receipt, public_key_pem: publicKeyPem }),
    });
  }

  async getCertificate(certificateId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/certificates/${encodeURIComponent(certificateId)}`);
  }

  async revokeCertificate(certificateId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/certificates/${encodeURIComponent(certificateId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    });
  }

  async listLeases(filters?: { status?: string; entity_id?: string; capability?: string }): Promise<Array<Record<string, unknown>>> {
    const qp = new URLSearchParams();
    if (filters?.status) qp.set('status', filters.status);
    if (filters?.entity_id) qp.set('entity_id', filters.entity_id);
    if (filters?.capability) qp.set('capability', filters.capability);
    const qs = qp.toString();
    return this.request<Array<Record<string, unknown>>>(`/api/v1/leases${qs ? `?${qs}` : ''}`);
  }

  async getLease(leaseId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/leases/${encodeURIComponent(leaseId)}`);
  }

  async revokeLease(leaseId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/leases/${encodeURIComponent(leaseId)}/revoke`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    });
  }

  async listCausalImpacts(filters?: { entity_id?: string; trigger_type?: string }): Promise<CausalImpactEvent[]> {
    const qp = new URLSearchParams();
    if (filters?.entity_id) qp.set('entity_id', filters.entity_id);
    if (filters?.trigger_type) qp.set('trigger_type', filters.trigger_type);
    const qs = qp.toString();
    return this.request<CausalImpactEvent[]>(`/api/v1/causal/impacts${qs ? `?${qs}` : ''}`);
  }

  async getExecution(executionId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/executions/${encodeURIComponent(executionId)}`);
  }

  async reconcileExecution(
    executionId: string,
    params: {
      outcome?: 'CONFIRMED' | 'FAILED' | 'COMPENSATION_REQUIRED' | 'COMPENSATED';
      reconciliation_url?: string;
      allow_loopback?: boolean;
      detail?: string;
    }
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/executions/${encodeURIComponent(executionId)}/reconcile`, {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async compensateExecution(
    executionId: string,
    params?: {
      reason?: string;
      compensation_url?: string;
      allow_loopback?: boolean;
      payload?: Record<string, unknown>;
    }
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/executions/${encodeURIComponent(executionId)}/compensate`, {
      method: 'POST',
      body: JSON.stringify(params || {}),
    });
  }

  async getGatewayCoverage(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/gateway/coverage');
  }

  async evaluateMultiSourceConflict(params: {
    entity_id: string;
    field_name: string;
    manual_winner_observation_id?: string;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/conflicts/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async runSmartRevalidation(params: {
    mode?: 'DELTA' | 'FULL';
    entity_id?: string;
    field_name?: string;
    source_id?: string;
    refresh_budget?: number;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/revalidation/plan-and-run', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async leaseEphemeralSecret(params: {
    secret_ref: string;
    agent_id: string;
    tool_id: string;
    requested_scope: string;
    resource_scope?: string;
    purpose?: string;
    ttl_seconds?: number;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/secrets/lease', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async evaluateDataFlow(params: {
    destination: string;
    payload: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/data-flow/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async evaluateEgress(params: {
    tool_id?: string;
    agent_id?: string;
    url: string;
    method?: string;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/egress/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async runSafeReplayPack(packId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/replay-packs/safe/${encodeURIComponent(packId)}/run`, {
      method: 'POST',
    });
  }

  async computeSourceHealth(sourceId: string, params?: { is_public?: boolean; min_sample_threshold?: number }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/sources/${encodeURIComponent(sourceId)}/health/compute`, {
      method: 'POST',
      body: JSON.stringify(params || {}),
    });
  }

  async runConnectorHarness(manifest: Record<string, unknown>, sampleItems?: unknown[]): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/connectors/harness/run', {
      method: 'POST',
      body: JSON.stringify({ manifest, sample_items: sampleItems }),
    });
  }

  async evaluatePrGuardian(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/pr-guardian/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async createTrustProfile(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/trust/profiles', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async searchTrustRegistry(query?: string): Promise<Array<Record<string, unknown>>> {
    const qs = query ? `?q=${encodeURIComponent(query)}` : '';
    return this.request<Array<Record<string, unknown>>>(`/api/v1/trust/registry${qs}`);
  }

  async verifyPublicTrustProfile(profileId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/public/trust/profiles/${encodeURIComponent(profileId)}`);
  }

  /**
   * List pending human-in-the-loop approval requests
   */
  async listPendingApprovals(): Promise<Array<Record<string, unknown>>> {
    return this.request<Array<Record<string, unknown>>>('/api/v1/approvals');
  }

  /**
   * Resolve a pending human-in-the-loop approval request
   */
  async resolveApproval(
    approvalId: string,
    params: { approved: boolean; reviewer?: string; notes?: string }
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(`/api/v1/approvals/${encodeURIComponent(approvalId)}/resolve`, {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  /**
   * List registered grounded facts for the active tenant
   */
  async listFacts(): Promise<Array<Record<string, unknown>>> {
    return this.request<Array<Record<string, unknown>>>('/api/v1/facts');
  }

  /**
   * Retrieve immutable decision receipt by ID (or signed share token)
   */
  async getReceipt(receiptId: string, shareToken?: string): Promise<DecisionReceipt> {
    const qs = shareToken ? `?share=true&share_token=${encodeURIComponent(shareToken)}` : '';
    const raw = await this.request<Record<string, any>>(`/api/v1/receipts/${encodeURIComponent(receiptId)}${qs}`);
    const action = (raw.action || {}) as Record<string, any>;
    const verdict = (raw.verdict || {}) as Record<string, any>;
    const matched = Array.isArray(raw.matched_policies) ? raw.matched_policies : [];
    const auditRef = (raw.audit_ref || {}) as Record<string, any>;
    const proof = (raw.proof || {}) as Record<string, any>;

    return {
      ...raw,
      receipt_id: String(raw.receipt_id || ''),
      action_id: String(raw.action_id || ''),
      decision: (raw.decision || raw.status || verdict.decision || 'BLOCK') as DecisionReceipt['decision'],
      agent_id: String(raw.agent_id || ''),
      tenant_id: String(raw.tenant_id || ''),
      project_id: String(raw.project_id || ''),
      capability: String(raw.capability || action.capability || ''),
      target_resource: String(raw.target_resource || action.target || ''),
      risk_score: Number(raw.risk_score ?? verdict.risk_score ?? 0),
      timestamp: String(raw.timestamp || ''),
      rule_name: String(raw.rule_name || matched[0]?.name || matched[0]?.rule_id || ''),
      receipt_hash: String(raw.receipt_hash || proof.payload_digest || auditRef.action_hash || ''),
      verified_chain_status: Boolean(
        raw.verified_chain_status ?? (Boolean(auditRef.action_hash) && Boolean(proof.hmac_signature || auditRef.audit_id))
      ),
    };
  }

  // -------------------------------------------------------------
  // Verifiable Proof Links (Selective Disclosure)
  // -------------------------------------------------------------
  async createProofLink(
    receiptId: string,
    params?: {
      disclosure_preset?: DisclosurePreset;
      disclosed_fields?: string[];
      ttl_seconds?: number;
      max_views?: number;
      passcode?: string;
      audience_hint?: string;
    }
  ): Promise<CreateProofLinkResult> {
    return this.request<CreateProofLinkResult>(
      `/api/v1/receipts/${encodeURIComponent(receiptId)}/proof-links`,
      {
        method: 'POST',
        body: JSON.stringify(params || {}),
      }
    );
  }

  async verifyPublicProofLink(
    proofId: string,
    token: string,
    passcode?: string
  ): Promise<Record<string, unknown>> {
    const headers: Record<string, string> = { 'x-proof-token': token };
    if (passcode) headers['x-proof-passcode'] = passcode;
    return this.request<Record<string, unknown>>(
      `/api/v1/public/proofs/${encodeURIComponent(proofId)}/json?token=${encodeURIComponent(token)}`,
      { headers }
    );
  }

  async revokeProofLink(proofId: string, reason?: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/proof-links/${encodeURIComponent(proofId)}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      }
    );
  }

  // -------------------------------------------------------------
  // Effect Contracts: Catalog, Versioning, Conformance, Execution
  // -------------------------------------------------------------
  async listContractCatalog(): Promise<{
    templates: ContractTemplate[];
    published_contracts: Array<Record<string, unknown>>;
  }> {
    return this.request<{
      templates: ContractTemplate[];
      published_contracts: Array<Record<string, unknown>>;
    }>('/api/v1/contracts/catalog');
  }

  async installContractTemplate(
    templateId: string,
    params?: {
      agent_id?: string;
      name?: string;
      target_resource?: string;
      spending_ceiling?: number;
      expiration_iso?: string;
    }
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/contracts/catalog/${encodeURIComponent(templateId)}/install`,
      {
        method: 'POST',
        body: JSON.stringify(params || {}),
      }
    );
  }

  async runContractConformanceTest(
    contractId: string,
    params?: { downstream_probe_url?: string; allow_loopback?: boolean }
  ): Promise<{ contract: Record<string, unknown>; report: ContractConformanceReport }> {
    return this.request<{ contract: Record<string, unknown>; report: ContractConformanceReport }>(
      `/api/v1/contracts/${encodeURIComponent(contractId)}/conformance-test`,
      {
        method: 'POST',
        body: JSON.stringify(params || {}),
      }
    );
  }

  async createContractVersion(
    contractId: string,
    params?: {
      version?: string;
      spending_ceiling?: number;
      target_resource?: string;
      effect_footprint?: Partial<EffectFootprintSpec>;
    }
  ): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/contracts/${encodeURIComponent(contractId)}/versions`,
      {
        method: 'POST',
        body: JSON.stringify(params || {}),
      }
    );
  }

  async publishContract(contractId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/contracts/${encodeURIComponent(contractId)}/publish`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      }
    );
  }

  async executeContract(
    contractId: string,
    params: {
      idempotency_key: string;
      execution_id?: string;
      parameters?: Record<string, unknown>;
      simulate_unknown?: boolean;
      downstream_url?: string;
      downstream_method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
      allow_loopback?: boolean;
      approval_id?: string;
      lease_id?: string;
      lease_token?: string;
    }
  ): Promise<Record<string, unknown>> {
    const url = `${this.baseUrl}/api/v1/contracts/${encodeURIComponent(contractId)}/execute`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    };
    const bearer = this.apiKey || this.sessionToken;
    if (bearer) {
      headers['Authorization'] = `Bearer ${bearer}`;
      if (this.apiKey && this.apiKey.startsWith('cck_live_')) {
        headers['x-api-key'] = this.apiKey;
      }
    }
    if (this.tenantId) {
      headers['x-tenant-id'] = this.tenantId;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify(params),
        signal: controller.signal,
      });
      const raw = await res.text();
      let parsed: Record<string, unknown> = {};
      try {
        parsed = raw ? JSON.parse(raw) : {};
      } catch {
        parsed = { detail: raw };
      }
      if (
        (res.status === 200 || res.status === 201 || res.status === 202 || res.status === 403 || res.status === 409 || res.status === 422) &&
        (parsed.decision || parsed.state || parsed.error)
      ) {
        return { ...parsed, http_status: res.status };
      }
      throw new CCKError(`CCK Contract Error [HTTP ${res.status}]: ${String(parsed.detail || parsed.error || raw)}`);
    } catch (err) {
      if (err instanceof CCKError) throw err;
      throw new CCKConnectionError(
        `Failed to connect to CCK Contract Execute at ${url}: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      clearTimeout(timer);
    }
  }

  // -------------------------------------------------------------
  // Cross-Company Causal Exchange
  // -------------------------------------------------------------
  async getExchangeIdentity(): Promise<CausalExchangeIdentity> {
    return this.request<CausalExchangeIdentity>('/api/v1/exchange/identity');
  }

  async registerExchangePartner(params: {
    partner_org_ref: string;
    partner_name: string;
    public_key_pem: string;
    partner_domain?: string;
    key_id?: string;
    allowed_event_types?: CausalExchangeEventType[];
    allowed_entity_prefixes?: string[];
    direction?: 'INBOUND' | 'OUTBOUND' | 'BIDIRECTIONAL';
    webhook_url?: string;
    allow_loopback?: boolean;
  }): Promise<CausalPartner> {
    return this.request<CausalPartner>('/api/v1/exchange/partners', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async revokeExchangePartner(partnerId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/exchange/partners/${encodeURIComponent(partnerId)}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      }
    );
  }

  async createPartnerInvitation(params?: {
    target_org_name?: string;
    allowed_event_types?: CausalExchangeEventType[];
    allowed_entity_prefixes?: string[];
    ttl_days?: number;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/exchange/invitations', {
      method: 'POST',
      body: JSON.stringify(params || {}),
    });
  }

  async acceptPartnerInvitation(inviteCodeOrId: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/exchange/invitations/${encodeURIComponent(inviteCodeOrId)}/accept`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      }
    );
  }

  async emitExchangeEvent(params: {
    partner_id?: string;
    target_partner_ref?: string;
    event_type?: CausalExchangeEventType;
    entity_id: string;
    field_name: string;
    value?: unknown;
    invalidate_dependents?: boolean;
    proof_receipt_id?: string;
    ttl_seconds?: number;
    source_sequence?: number;
    allow_loopback?: boolean;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/exchange/emit', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async receiveExchangeEvent(envelope: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/exchange/receive', {
      method: 'POST',
      body: JSON.stringify({ envelope }),
    });
  }

  async listExchangeEvents(): Promise<Array<Record<string, unknown>>> {
    return this.request<Array<Record<string, unknown>>>('/api/v1/exchange/events');
  }

  // -------------------------------------------------------------
  // Product-Led Growth Journey
  // -------------------------------------------------------------
  async getGrowthJourney(): Promise<GrowthJourneySummary> {
    return this.request<GrowthJourneySummary>('/api/v1/growth/journey');
  }

  // -------------------------------------------------------------
  // Three Viral Experiences: Playground, GitHub Impact, Causal Room
  // -------------------------------------------------------------
  async evaluatePlayground(params: {
    scenario_id?: string;
    prompt?: string;
    trigger_type?: string;
    scenario?: Record<string, unknown>;
  }): Promise<PlaygroundEvaluateResult> {
    return this.request<PlaygroundEvaluateResult>('/api/v1/playground/evaluate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async exportCausalTestPack(params: {
    scenario_id?: string;
    prompt?: string;
    trigger_type?: string;
    scenario?: Record<string, unknown>;
  }): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/api/v1/playground/test-pack', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async analyzeGitHubChangeImpact(params: {
    repository: string;
    pr_number?: number;
    base_sha?: string;
    head_sha?: string;
    diff_text?: string;
    changed_files?: string[];
    base_tools?: Array<Record<string, unknown>>;
    head_tools?: Array<Record<string, unknown>>;
    fail_on_severity?: 'CRITICAL' | 'HIGH';
  }): Promise<GitHubChangeImpactResult> {
    return this.request<GitHubChangeImpactResult>('/api/v1/github/impact/analyze', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async listCausalRooms(): Promise<CausalRoomSummary[]> {
    return this.request<CausalRoomSummary[]>('/api/v1/causal-rooms');
  }

  async getPublicCausalRoom(roomId: string, token: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/public/causal-rooms/${encodeURIComponent(roomId)}?token=${encodeURIComponent(token)}`
    );
  }

  async submitCausalRoomEvidence(roomId: string, envelope: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/causal-rooms/${encodeURIComponent(roomId)}/evidence`,
      {
        method: 'POST',
        body: JSON.stringify({ envelope }),
      }
    );
  }

  async resolveCausalRoom(roomId: string, resolutionAction?: string): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>(
      `/api/v1/causal-rooms/${encodeURIComponent(roomId)}/resolve`,
      {
        method: 'POST',
        body: JSON.stringify(resolutionAction ? { resolution_action: resolutionAction } : {}),
      }
    );
  }
}
