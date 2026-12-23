import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type {
  ReconciliationCollectionDiff,
  ReconciliationReport,
  SchemaMigrationRecord,
  SqlClient,
  SqlExecutor,
} from './types.ts';

export const EXTENDED_COLLECTION_KEYS = [
  'factHistory',
  'conflicts',
  'revalidations',
  'skills',
  'skillImpactReceipts',
  'incidents',
  'correctionPacks',
  'replayPacks',
  'delegations',
  'budgets',
  'mcpServers',
  'capabilityEvidenceReceipts',
  'killSwitches',
  'circuitBreakers',
  'alertWebhooks',
  'webhookDeliveries',
  'simulationRuns',
  'ciGateReports',
  'freshnessPolicies',
  'changeSources',
  'changeEvents',
  'failedChangeEvents',
  'semanticDiffs',
  'dependencyNodes',
  'dependencyEdges',
  'invalidationCascades',
  'toolIdentities',
  'toolDrifts',
  'permissionGrants',
  'mcpUpstreams',
  'mcpGatewayInvocations',
  'factObservations',
  'conflictPolicies',
  'conflictEvaluations',
  'revalidationPlans',
  'vaultSecrets',
  'secretLeases',
  'secretAccessLogs',
  'invocationContexts',
  'dataClassifications',
  'dataFlowPolicies',
  'dataFlowEvaluations',
  'egressPolicies',
  'egressReceipts',
  'behaviorBaselines',
  'behaviorDrifts',
  'safeReplayPacks',
  'sourceHealthProfiles',
  'connectorHarnessReports',
  'connectorSubmissions',
  'sanitizedScanReports',
  'prGuardianReports',
  'trustProfiles',
  'publisherClaims',
  'organizations',
  'entities',
  'gatewayExecutions',
  'tenantSettings',
  'continuityCertificates',
  'actionExecutions',
  'consumedNonces',
  'signingPublicKeys',
  'tenantCausalEpochs',
  'evidenceRevocations',
  'causalImpacts',
  'sharedDoctorReports',
  'verifiableProofLinks',
  'causalPartners',
  'causalExchangeEvents',
  'partnerInvitations',
  'referralAttributions',
  'playgroundShares',
  'playgroundTestPacks',
  'githubConnections',
  'githubImpactReports',
  'githubImpactShares',
  'causalRooms',
  'causalRoomEvents',
  'activationEvents',
  'teamInvitations',
  'supportInquiries',
] as const;

export const GLOBAL_SHARED_COLLECTIONS = new Set<string>([
  'skills',
  'trustProfiles',
  'sourceHealthProfiles',
]);

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type GenericCCKState = Record<string, any>;

function toIsoOrNull(val: unknown): string | null {
  if (val instanceof Date) return Number.isFinite(val.getTime()) ? val.toISOString() : null;
  if (typeof val !== 'string' || !val.trim()) return null;
  const parsed = Date.parse(val);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

function toIsoOrNow(val: unknown): string {
  return toIsoOrNull(val) || new Date().toISOString();
}

function parseJsonValue<T>(val: unknown, fallback: T): T {
  if (val === null || val === undefined) return fallback;
  return val as T;
}

function makeFactPk(tenantId: string, entityId: string, fieldName: string): string {
  return `${tenantId}::${entityId}::${fieldName}`;
}

function resolveCollectionRecordId(
  collection: string,
  item: Record<string, unknown>,
  index: number
): string {
  const idFields = [
    'id',
    'history_id',
    'conflict_id',
    'notice_id',
    'revalidation_id',
    'skill_id',
    'receipt_id',
    'incident_id',
    'pack_id',
    'replay_pack_id',
    'delegation_id',
    'budget_id',
    'server_id',
    'evidence_receipt_id',
    'switch_id',
    'breaker_id',
    'webhook_id',
    'delivery_id',
    'run_id',
    'simulation_id',
    'report_id',
    'policy_id',
    'source_id',
    'event_id',
    'diff_id',
    'node_id',
    'edge_id',
    'cascade_id',
    'tool_id',
    'finding_id',
    'grant_id',
    'upstream_id',
    'invocation_id',
    'observation_id',
    'evaluation_id',
    'plan_id',
    'secret_id',
    'lease_id',
    'audit_id',
    'context_id',
    'rule_id',
    'baseline_id',
    'drift_id',
    'submission_id',
    'scan_id',
    'profile_id',
    'claim_id',
    'challenge_id',
    'org_id',
    'entity_id',
    'execution_id',
    'setting_id',
    'certificate_id',
    'nonce',
    'kid',
    'key_id',
    'revocation_id',
    'impact_id',
    'share_token',
    'proof_id',
    'partner_id',
    'exchange_event_id',
    'invitation_id',
    'attribution_id',
    'room_id',
    'room_event_id',
    'connection_id',
    'impact_report_id',
    'activation_id',
  ];
  if (collection === 'tenantCausalEpochs' && typeof item.tenant_id === 'string' && item.tenant_id.trim()) {
    return item.tenant_id.trim();
  }
  if (collection === 'evidenceRevocations' && typeof item.evidence_id === 'string' && item.evidence_id.trim()) {
    return item.evidence_id.trim();
  }
  for (const field of idFields) {
    const v = item[field];
    if (typeof v === 'string' && v.trim()) {
      return v.trim();
    }
  }
  const hash = crypto
    .createHash('sha256')
    .update(`${collection}:${index}:${JSON.stringify(item)}`)
    .digest('hex')
    .slice(0, 24);
  return `${collection}_${hash}`;
}

interface SnapshotKeySets {
  users: Set<string>;
  sessions: Set<string>;
  workspaces: Set<string>;
  projects: Set<string>;
  agents: Set<string>;
  apiKeys: Set<string>;
  facts: Set<string>;
  dependencies: Set<string>;
  policies: Set<string>;
  pendingApprovals: Set<string>;
  contracts: Set<string>;
  contractExecutions: Set<string>;
  mandates: Set<string>;
  subscriptions: Set<string>;
  checkoutAttempts: Set<string>;
  collectionRecords: Map<string, Set<string>>;
}

function emptyKeySets(): SnapshotKeySets {
  return {
    users: new Set(),
    sessions: new Set(),
    workspaces: new Set(),
    projects: new Set(),
    agents: new Set(),
    apiKeys: new Set(),
    facts: new Set(),
    dependencies: new Set(),
    policies: new Set(),
    pendingApprovals: new Set(),
    contracts: new Set(),
    contractExecutions: new Set(),
    mandates: new Set(),
    subscriptions: new Set(),
    checkoutAttempts: new Set(),
    collectionRecords: new Map(),
  };
}

function computeParamDigest(params: unknown[]): string {
  return crypto.createHash('sha256').update(JSON.stringify(params)).digest('hex');
}

interface PreparedRow {
  pk: string;
  digestKey: string;
  params: unknown[];
}

function dedupePreparedRows(rows: PreparedRow[], mode: 'last_wins' | 'first_wins'): PreparedRow[] {
  const byPk = new Map<string, PreparedRow>();
  for (const row of rows) {
    if (mode === 'first_wins') {
      if (!byPk.has(row.pk)) byPk.set(row.pk, row);
    } else {
      byPk.set(row.pk, row);
    }
  }
  return Array.from(byPk.values());
}

async function executeUnnestBatch(
  tx: SqlClient,
  sql: string,
  rows: PreparedRow[],
  colCount: number,
  chunkSize = 400
): Promise<void> {
  if (rows.length === 0) return;
  for (let start = 0; start < rows.length; start += chunkSize) {
    const chunk = rows.slice(start, start + chunkSize);
    const columns: Array<Array<string | null>> = Array.from({ length: colCount }, () => []);
    for (const row of chunk) {
      for (let c = 0; c < colCount; c++) {
        const val = row.params[c];
        if (val === null || val === undefined) {
          columns[c].push(null);
        } else if (typeof val === 'boolean') {
          columns[c].push(val ? 'true' : 'false');
        } else {
          columns[c].push(String(val));
        }
      }
    }
    await tx.query(sql, columns);
  }
}

export class PostgresStorageStore {
  public readonly executor: SqlExecutor;
  private migrationsDir: string;
  private writeChain: Promise<void> = Promise.resolve();
  private localRevision = 0;
  private knownKeys: SnapshotKeySets = emptyKeySets();
  private persistedDigests: Map<string, string> = new Map();

  constructor(executor: SqlExecutor, migrationsDir = path.resolve(process.cwd(), 'migrations')) {
    this.executor = executor;
    this.migrationsDir = migrationsDir;
  }

  public getLocalRevision(): number {
    return this.localRevision;
  }

  public async runMigrations(): Promise<SchemaMigrationRecord[]> {
    await this.executor.exec(`
      CREATE TABLE IF NOT EXISTS cck_schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        checksum TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const files = fs
      .readdirSync(this.migrationsDir)
      .filter((f) => /^\d+_.+\.sql$/.test(f))
      .sort((a, b) => Number(a.split('_')[0]) - Number(b.split('_')[0]));

    for (const file of files) {
      const version = Number(file.split('_')[0]);
      const fullPath = path.join(this.migrationsDir, file);
      const sql = fs.readFileSync(fullPath, 'utf-8');
      const checksum = crypto.createHash('sha256').update(sql).digest('hex');

      const existing = await this.executor.query<{ version: number; checksum: string; name: string }>(
        'SELECT version, checksum, name FROM cck_schema_migrations WHERE version = $1',
        [version]
      );

      if (existing.rows.length > 0) {
        if (existing.rows[0].checksum !== checksum) {
          throw new Error(
            `MIGRATION_CHECKSUM_MISMATCH: Migration ${version} (${file}) checksum differs from applied record.`
          );
        }
        continue;
      }

      await this.executor.transaction(async (tx) => {
        await tx.exec(sql);
        await tx.query(
          `INSERT INTO cck_schema_migrations (version, name, checksum)
           VALUES ($1, $2, $3)
           ON CONFLICT (version) DO NOTHING`,
          [version, file, checksum]
        );
      });
    }

    try {
      await this.executor.transaction(async (tx) => {
        await tx.exec('SET LOCAL ROLE cck_app_runtime');
      });
    } catch (error) {
      throw new Error(
        'RLS_RUNTIME_ROLE_REQUIRED: PostgreSQL startup is blocked because cck_app_runtime cannot be activated.',
        { cause: error }
      );
    }

    return this.getAppliedMigrations();
  }

  public async getAppliedMigrations(): Promise<SchemaMigrationRecord[]> {
    const res = await this.executor.query<SchemaMigrationRecord>(
      'SELECT version, name, checksum, applied_at::text AS applied_at FROM cck_schema_migrations ORDER BY version ASC'
    );
    return res.rows;
  }

  public async getCurrentSchemaVersion(): Promise<number> {
    const res = await this.executor.query<{ max_ver: number | null }>(
      'SELECT COALESCE(MAX(version), 0)::integer AS max_ver FROM cck_schema_migrations'
    );
    return Number(res.rows[0]?.max_ver || 0);
  }

  /**
   * Executes a callback inside a transaction with PostgreSQL RLS active (`app.tenant_id` set transaction-locally,
   * compatible with Supavisor transaction pooling and direct PostgreSQL connections).
   */
  public async withTenantRls<T>(tenantId: string, fn: (tx: SqlClient) => Promise<T>): Promise<T> {
    if (!tenantId || typeof tenantId !== 'string') {
      throw new Error('TENANT_CONTEXT_REQUIRED: Cannot open tenant RLS transaction without tenantId.');
    }
    return this.executor.transaction(async (tx) => {
      await tx.exec('SET LOCAL ROLE cck_app_runtime');
      await tx.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
      return fn(tx);
    });
  }

  /**
   * Executes a pre-authentication or webhook lookup inside a tightly bounded transaction-local lookup context.
   */
  public async withAuthLookupRls<T>(
    contextFlag: 'auth_lookup' | 'webhook_lookup' | 'receipt_share_lookup',
    fn: (tx: SqlClient) => Promise<T>
  ): Promise<T> {
    return this.executor.transaction(async (tx) => {
      await tx.exec('SET LOCAL ROLE cck_app_runtime');
      await tx.query(`SELECT set_config($1, 'on', true)`, [`app.${contextFlag}`]);
      return fn(tx);
    });
  }

  // First-class RLS-enforced repository queries (used directly by endpoints & security tests)
  public async listProjectsForTenantRls(tenantId: string): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at FROM cck_projects ORDER BY created_at DESC'
      );
      return res.rows;
    });
  }

  public async createProjectRls(tenantId: string, proj: Record<string, unknown>): Promise<void> {
    await this.withTenantRls(tenantId, async (tx) => {
      await tx.query(
        `INSERT INTO cck_projects (project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8::timestamptz)
         ON CONFLICT (project_id) DO UPDATE SET
           name = EXCLUDED.name,
           description = EXCLUDED.description,
           connectors = EXCLUDED.connectors,
           rate_limit_per_minute = EXCLUDED.rate_limit_per_minute,
           active_agents = EXCLUDED.active_agents`,
        [
          proj.project_id,
          proj.name,
          tenantId,
          proj.description || '',
          JSON.stringify(proj.connectors || ['in_memory_sandbox']),
          Number(proj.rate_limit_per_minute || 1000),
          Number(proj.active_agents ?? 1),
          toIsoOrNow(proj.created_at),
        ]
      );
    });
  }

  public async getApiKeyByHashRls(keyHash: string): Promise<Record<string, unknown> | null> {
    return this.withAuthLookupRls('auth_lookup', async (tx) => {
      const res = await tx.query(
        'SELECT key_id, project_id, tenant_id, name, key_prefix, key_hash, created_at, is_active FROM cck_api_keys WHERE key_hash = $1 LIMIT 1',
        [keyHash]
      );
      return res.rows[0] || null;
    });
  }

  public async listFactsForTenantRls(tenantId: string): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT entity_id, field_name, value, source, observed_at, version, state, evidence_id, ttl_seconds, field_fingerprint, tenant_id, risk_class, expires_at, change_timestamps, stability_score, source_event_id, source_sequence, event_time, previous_version, evidence_ids, evidence_hashes, provenance, conflict_status, invalidation_reason, updated_at FROM cck_facts ORDER BY observed_at DESC'
      );
      return res.rows;
    });
  }

  public async listPoliciesForTenantRls(tenantId: string): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT rule_id, tenant_id, name, description, capability_pattern, target_pattern, action_effect, rollout_mode, max_amount_usd, blocked_keywords, risk_level, is_active, is_custom, created_at FROM cck_policies ORDER BY created_at DESC NULLS LAST'
      );
      return res.rows;
    });
  }

  public async listAuditLedgerRls(tenantId: string, limit = 50): Promise<Record<string, unknown>[]> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict, execution_status, recorded_at, is_demo FROM cck_audit_ledger ORDER BY seq DESC LIMIT $1',
        [limit]
      );
      return res.rows;
    });
  }

  public async appendAuditLedgerRls(tenantId: string, record: Record<string, unknown>): Promise<void> {
    await this.withTenantRls(tenantId, async (tx) => {
      await tx.query(
        `INSERT INTO cck_audit_ledger (audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict, execution_status, recorded_at, is_demo)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8, $9::timestamptz, $10)
         ON CONFLICT (audit_id) DO NOTHING`,
        [
          record.audit_id,
          record.action_id,
          record.agent_id,
          tenantId,
          record.action_hash,
          record.previous_hash,
          JSON.stringify(record.verdict || {}),
          record.execution_status || 'EVALUATED',
          toIsoOrNow(record.recorded_at),
          Boolean(record.is_demo),
        ]
      );
    });
  }

  public async getSubscriptionForTenantRls(tenantId: string): Promise<Record<string, unknown> | null> {
    return this.withTenantRls(tenantId, async (tx) => {
      const res = await tx.query(
        'SELECT * FROM cck_subscriptions WHERE tenant_id = $1 LIMIT 1',
        [tenantId]
      );
      return res.rows[0] || null;
    });
  }

  public async hydrateState(
    cleanSeedFactory: () => GenericCCKState,
    targetState?: GenericCCKState
  ): Promise<GenericCCKState> {
    await this.runMigrations();

    const seedCheck = await this.executor.query<{ state_value: unknown }>(
      "SELECT state_value FROM cck_system_state WHERE state_key = 'seed_initialized'"
    );
    const seedInitialized = parseJsonValue<boolean>(seedCheck.rows[0]?.state_value, false);

    if (!seedInitialized) {
      const existingPolicies = await this.executor.query<{ cnt: number }>(
        'SELECT COUNT(*)::integer AS cnt FROM cck_policies'
      );
      if (Number(existingPolicies.rows[0]?.cnt || 0) === 0) {
        const clean = cleanSeedFactory();
        await this.importDatabaseSnapshot(clean, { markSeedInitialized: true });
      } else {
        await this.executor.query(
          `INSERT INTO cck_system_state (state_key, state_value) VALUES ('seed_initialized', 'true'::jsonb)
           ON CONFLICT (state_key) DO UPDATE SET state_value = 'true'::jsonb, updated_at = NOW()`
        );
      }
    }

    const loaded = await this.loadFullStateFromDb(cleanSeedFactory);
    if (targetState) {
      for (const key of Object.keys(loaded)) {
        if (Array.isArray(loaded[key]) && Array.isArray(targetState[key])) {
          targetState[key].splice(0, targetState[key].length, ...loaded[key]);
        } else {
          targetState[key] = loaded[key];
        }
      }
      return targetState;
    }
    return loaded;
  }

  private async loadFullStateFromDb(cleanSeedFactory: () => GenericCCKState): Promise<GenericCCKState> {
    const base = cleanSeedFactory();
    const state: GenericCCKState = {};
    for (const k of Object.keys(base)) {
      state[k] = Array.isArray(base[k]) ? [] : base[k];
    }

    const newKeys = emptyKeySets();

    const {
      sysRows,
      usersRows,
      sessionsRows,
      workspacesRows,
      projectsRows,
      agentsRows,
      apiKeysRows,
      factsRows,
      evidenceRows,
      depRows,
      policyRows,
      approvalRows,
      auditRows,
      receiptRows,
      contractRows,
      execRows,
      mandateRows,
      subRows,
      billHistRows,
      webhookRows,
      checkoutRows,
      collRows,
    } = await this.executor.transaction(async (tx) => {
      const sysRows = await tx.query<{ state_key: string; state_value: unknown }>(
        'SELECT state_key, state_value FROM cck_system_state'
      );
      const usersRows = await tx.query('SELECT * FROM cck_users ORDER BY created_at DESC');
      const sessionsRows = await tx.query('SELECT * FROM cck_sessions ORDER BY created_at DESC');
      const workspacesRows = await tx.query('SELECT * FROM cck_workspaces ORDER BY created_at DESC');
      const projectsRows = await tx.query('SELECT * FROM cck_projects ORDER BY created_at DESC');
      const agentsRows = await tx.query('SELECT * FROM cck_agents ORDER BY created_at DESC');
      const apiKeysRows = await tx.query('SELECT * FROM cck_api_keys ORDER BY created_at DESC');
      const factsRows = await tx.query('SELECT * FROM cck_facts ORDER BY observed_at DESC');
      const evidenceRows = await tx.query('SELECT * FROM cck_evidence ORDER BY observed_at DESC');
      const depRows = await tx.query('SELECT * FROM cck_dependencies ORDER BY created_at DESC');
      const policyRows = await tx.query('SELECT * FROM cck_policies ORDER BY created_at DESC NULLS LAST');
      const approvalRows = await tx.query('SELECT * FROM cck_pending_approvals ORDER BY created_at DESC');
      const auditRows = await tx.query('SELECT * FROM cck_audit_ledger ORDER BY seq DESC');
      const receiptRows = await tx.query('SELECT * FROM cck_receipts ORDER BY seq DESC');
      const contractRows = await tx.query('SELECT * FROM cck_contracts ORDER BY created_at DESC');
      const execRows = await tx.query('SELECT * FROM cck_contract_executions ORDER BY created_at DESC');
      const mandateRows = await tx.query('SELECT * FROM cck_mandates ORDER BY created_at DESC');
      const subRows = await tx.query('SELECT * FROM cck_subscriptions ORDER BY updated_at DESC');
      const billHistRows = await tx.query('SELECT * FROM cck_billing_history ORDER BY processed_at DESC');
      const webhookRows = await tx.query('SELECT * FROM cck_processed_webhooks ORDER BY processed_at DESC');
      const checkoutRows = await tx.query('SELECT * FROM cck_checkout_attempts ORDER BY created_at DESC');
      const collRows = await tx.query<{ collection_name: string; record_id: string; payload: unknown }>(
        'SELECT collection_name, record_id, payload FROM cck_collection_records ORDER BY collection_name ASC, sort_order ASC'
      );
      return {
        sysRows,
        usersRows,
        sessionsRows,
        workspacesRows,
        projectsRows,
        agentsRows,
        apiKeysRows,
        factsRows,
        evidenceRows,
        depRows,
        policyRows,
        approvalRows,
        auditRows,
        receiptRows,
        contractRows,
        execRows,
        mandateRows,
        subRows,
        billHistRows,
        webhookRows,
        checkoutRows,
        collRows,
      };
    });

    for (const s of sysRows.rows) {
      if (s.state_key === 'last_chain_hash') {
        state.lastChainHash = parseJsonValue<string>(s.state_value, '0'.repeat(64));
      } else if (s.state_key === 'audit_chain_anchor') {
        state.auditAnchor = parseJsonValue<Record<string, unknown> | undefined>(s.state_value, undefined);
      } else if (s.state_key === 'adoption_analytics') {
        state.adoptionAnalytics = parseJsonValue(s.state_value, base.adoptionAnalytics);
      } else if (s.state_key === 'state_revision') {
        this.localRevision = Number(parseJsonValue<number>(s.state_value, 0)) || 0;
      }
    }

    state.users = usersRows.rows.map((r) => {
      newKeys.users.add(String(r.user_id));
      return {
        user_id: r.user_id,
        username: r.username,
        ...(r.email ? { email: r.email } : {}),
        display_name: r.display_name,
        password_hash: r.password_hash,
        role: r.role,
        tenant_id: r.tenant_id,
        auth_provider: r.auth_provider === 'firebase' ? 'supabase' : r.auth_provider,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.sessions = sessionsRows.rows.map((r) => {
      newKeys.sessions.add(String(r.session_id));
      return {
        session_id: r.session_id,
        token_hash: r.token_hash,
        user_id: r.user_id,
        username: r.username,
        display_name: r.display_name,
        role: r.role,
        tenant_id: r.tenant_id,
        auth_provider: r.auth_provider === 'firebase' ? 'supabase' : r.auth_provider,
        created_at: toIsoOrNow(r.created_at),
        expires_at: toIsoOrNow(r.expires_at),
        revoked: Boolean(r.revoked),
      };
    });

    state.workspaces = workspacesRows.rows.map((r) => {
      newKeys.workspaces.add(String(r.workspace_id));
      return {
        workspace_id: r.workspace_id,
        name: r.name,
        owner_uid: r.owner_uid,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.projects = projectsRows.rows.map((r) => {
      newKeys.projects.add(String(r.project_id));
      return {
        project_id: r.project_id,
        name: r.name,
        tenant_id: r.tenant_id,
        description: r.description || '',
        connectors: parseJsonValue(r.connectors, ['in_memory_sandbox']),
        rate_limit_per_minute: Number(r.rate_limit_per_minute || 1000),
        active_agents: Number(r.active_agents ?? 1),
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.agents = agentsRows.rows.map((r) => {
      newKeys.agents.add(String(r.agent_id));
      return {
        agent_id: r.agent_id,
        project_id: r.project_id,
        tenant_id: r.tenant_id,
        name: r.name,
        framework: r.framework,
        target_capability: r.target_capability,
        target_resource: r.target_resource,
        guardrail_mode: r.guardrail_mode,
        freshness_ttl_seconds: Number(r.freshness_ttl_seconds || 300),
        webhook_url: r.webhook_url || '',
        created_at: toIsoOrNow(r.created_at),
        ...(r.last_seen_at ? { last_seen_at: toIsoOrNow(r.last_seen_at) } : {}),
        ...(r.last_evaluated_at ? { last_evaluated_at: toIsoOrNow(r.last_evaluated_at) } : {}),
        total_evaluations: Number(r.total_evaluations || 0),
        blocked_evaluations: Number(r.blocked_evaluations || 0),
        status: r.status,
        ...(r.key_id ? { key_id: r.key_id } : {}),
      };
    });

    state.apiKeys = apiKeysRows.rows.map((r) => {
      newKeys.apiKeys.add(String(r.key_id));
      const parsedScopes = parseJsonValue<unknown>(r.scopes, ['*']);
      return {
        key_id: r.key_id,
        project_id: r.project_id,
        name: r.name,
        key_prefix: r.key_prefix,
        key_hash: r.key_hash,
        created_at: toIsoOrNow(r.created_at),
        is_active: Boolean(r.is_active),
        scopes: Array.isArray(parsedScopes) && parsedScopes.length > 0 ? parsedScopes.map(String) : ['*'],
        ...(r.last_used_at ? { last_used_at: toIsoOrNow(r.last_used_at) } : {}),
        ...(r.rotated_from_key_id ? { rotated_from_key_id: String(r.rotated_from_key_id) } : {}),
        ...(r.revoked_at ? { revoked_at: toIsoOrNow(r.revoked_at) } : {}),
      };
    });

    state.facts = factsRows.rows.map((r) => {
      newKeys.facts.add(String(r.fact_pk));
      return {
        entity_id: r.entity_id,
        field_name: r.field_name,
        value: parseJsonValue(r.value, null),
        source: r.source,
        observed_at: toIsoOrNow(r.observed_at),
        version: Number(r.version || 1),
        state: r.state,
        ...(r.evidence_id ? { evidence_id: r.evidence_id } : {}),
        ttl_seconds: Number(r.ttl_seconds || 300),
        field_fingerprint: r.field_fingerprint,
        tenant_id: r.tenant_id,
        ...(r.risk_class ? { risk_class: r.risk_class } : {}),
        ...(r.expires_at ? { expires_at: toIsoOrNow(r.expires_at) } : {}),
        change_timestamps: parseJsonValue(r.change_timestamps, []),
        ...(r.stability_score !== null && r.stability_score !== undefined
          ? { stability_score: Number(r.stability_score) }
          : {}),
        ...(r.source_event_id ? { source_event_id: String(r.source_event_id) } : {}),
        ...(r.source_sequence !== null && r.source_sequence !== undefined
          ? { source_sequence: Number(r.source_sequence) }
          : {}),
        ...(r.event_time ? { event_time: toIsoOrNow(r.event_time) } : {}),
        ...(r.previous_version !== null && r.previous_version !== undefined
          ? { previous_version: Number(r.previous_version) }
          : {}),
        ...(Array.isArray(r.evidence_ids) && r.evidence_ids.length > 0 ? { evidence_ids: parseJsonValue(r.evidence_ids, []) } : {}),
        ...(Array.isArray(r.evidence_hashes) && r.evidence_hashes.length > 0 ? { evidence_hashes: parseJsonValue(r.evidence_hashes, []) } : {}),
        ...(r.provenance ? { provenance: parseJsonValue(r.provenance, undefined) } : {}),
        ...(r.conflict_status ? { conflict_status: String(r.conflict_status) } : {}),
        ...(r.invalidation_reason ? { invalidation_reason: String(r.invalidation_reason) } : {}),
        ...(r.updated_at ? { updated_at: toIsoOrNow(r.updated_at) } : {}),
      };
    });

    state.evidenceList = evidenceRows.rows.map((r) => ({
      evidence_id: r.evidence_id,
      tenant_id: r.tenant_id,
      entity_id: r.entity_id,
      field_name: r.field_name,
      raw_payload: parseJsonValue(r.raw_payload, {}),
      source: r.source,
      observed_at: toIsoOrNow(r.observed_at),
      payload_hash: r.payload_hash,
      metadata: parseJsonValue(r.metadata, {}),
    }));

    state.dependencies = depRows.rows.map((r) => {
      newKeys.dependencies.add(String(r.dep_id));
      return {
        dep_id: r.dep_id,
        tenant_id: r.tenant_id,
        project_id: r.project_id,
        action_capability: r.action_capability,
        required_fact_entity: r.required_fact_entity,
        required_fact_field: r.required_fact_field,
        max_age_seconds: Number(r.max_age_seconds || 300),
        ...(r.pinned_fact_version !== null && r.pinned_fact_version !== undefined
          ? { pinned_fact_version: Number(r.pinned_fact_version) }
          : {}),
        ...(r.dependency_version !== null && r.dependency_version !== undefined
          ? { dependency_version: Number(r.dependency_version) }
          : {}),
        ...(Array.isArray(r.required_evidence_hashes) && r.required_evidence_hashes.length > 0
          ? { required_evidence_hashes: parseJsonValue(r.required_evidence_hashes, []) }
          : {}),
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.policies = policyRows.rows.map((r) => {
      newKeys.policies.add(String(r.rule_id));
      return {
        rule_id: r.rule_id,
        ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
        name: r.name,
        description: r.description,
        capability_pattern: r.capability_pattern,
        target_pattern: r.target_pattern,
        action_effect: r.action_effect,
        ...(r.rollout_mode ? { rollout_mode: r.rollout_mode } : {}),
        ...(r.max_amount_usd !== null && r.max_amount_usd !== undefined
          ? { max_amount_usd: Number(r.max_amount_usd) }
          : {}),
        ...(r.blocked_keywords ? { blocked_keywords: parseJsonValue(r.blocked_keywords, []) } : {}),
        risk_level: r.risk_level,
        is_active: Boolean(r.is_active),
        ...(r.is_custom !== null && r.is_custom !== undefined ? { is_custom: Boolean(r.is_custom) } : {}),
        ...(r.created_at ? { created_at: toIsoOrNow(r.created_at) } : {}),
      };
    });

    state.pendingApprovals = approvalRows.rows.map((r) => {
      newKeys.pendingApprovals.add(String(r.approval_id));
      return {
        approval_id: r.approval_id,
        tenant_id: r.tenant_id,
        action_id: r.action_id,
        agent_id: r.agent_id,
        capability: r.capability,
        target: r.target,
        command: r.command,
        reason: r.reason,
        status: r.status,
        created_at: toIsoOrNow(r.created_at),
        ...(r.reviewer ? { reviewer: r.reviewer } : {}),
        ...(r.entity_id ? { entity_id: r.entity_id } : {}),
        ...(r.parameters ? { parameters: parseJsonValue(r.parameters, undefined) } : {}),
        ...(r.amount_usd !== null && r.amount_usd !== undefined ? { amount_usd: Number(r.amount_usd) } : {}),
        ...(r.destination ? { destination: r.destination } : {}),
        ...(r.action_digest ? { action_digest: r.action_digest } : {}),
        ...(r.approval_digest ? { approval_digest: r.approval_digest } : {}),
        ...(Array.isArray(r.fact_refs) && r.fact_refs.length > 0 ? { fact_refs: parseJsonValue(r.fact_refs, []) } : {}),
        ...(Array.isArray(r.evidence_refs) && r.evidence_refs.length > 0 ? { evidence_refs: parseJsonValue(r.evidence_refs, []) } : {}),
        ...(r.policy_version_digest ? { policy_version_digest: r.policy_version_digest } : {}),
        ...(r.contract_id ? { contract_id: r.contract_id } : {}),
        ...(r.contract_version ? { contract_version: r.contract_version } : {}),
        ...(r.delegation_id ? { delegation_id: r.delegation_id } : {}),
        ...(Array.isArray(r.delegation_chain) ? { delegation_chain: parseJsonValue(r.delegation_chain, []) } : {}),
        ...(r.dependency_graph_version !== null && r.dependency_graph_version !== undefined
          ? { dependency_graph_version: Number(r.dependency_graph_version) }
          : {}),
        ...(r.expires_at ? { expires_at: toIsoOrNow(r.expires_at) } : {}),
        ...(r.authorized_approver_role ? { authorized_approver_role: r.authorized_approver_role } : {}),
        ...(r.authorized_approver_user_id ? { authorized_approver_user_id: r.authorized_approver_user_id } : {}),
        ...(r.requested_by_user_id ? { requested_by_user_id: r.requested_by_user_id } : {}),
        ...(r.requested_by_username ? { requested_by_username: r.requested_by_username } : {}),
        ...(r.enforce_distinct_approver !== null && r.enforce_distinct_approver !== undefined
          ? { enforce_distinct_approver: Boolean(r.enforce_distinct_approver) }
          : {}),
        ...(r.reviewer_user_id ? { reviewer_user_id: r.reviewer_user_id } : {}),
        ...(r.resolved_at ? { resolved_at: toIsoOrNow(r.resolved_at) } : {}),
        ...(r.invalidated_reason ? { invalidated_reason: r.invalidated_reason } : {}),
        ...(r.invalidated_at ? { invalidated_at: toIsoOrNow(r.invalidated_at) } : {}),
        ...(r.consumed_at ? { consumed_at: toIsoOrNow(r.consumed_at) } : {}),
        ...(r.consumed_execution_id ? { consumed_execution_id: r.consumed_execution_id } : {}),
      };
    });

    state.auditLedger = auditRows.rows.map((r) => ({
      audit_id: r.audit_id,
      action_id: r.action_id,
      agent_id: r.agent_id,
      ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
      action_hash: r.action_hash,
      previous_hash: r.previous_hash,
      verdict: parseJsonValue(r.verdict, {}),
      execution_status: r.execution_status,
      recorded_at: toIsoOrNow(r.recorded_at),
      is_demo: Boolean(r.is_demo),
    }));

    state.receipts = receiptRows.rows.map((r) => {
      const histSnap = r.historical_snapshot
        ? parseJsonValue<Record<string, unknown>>(r.historical_snapshot, {})
        : undefined;
      return {
        receipt_id: r.receipt_id,
        action_id: r.action_id,
        ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
        timestamp: toIsoOrNow(r.timestamp),
        status: r.status,
        action: parseJsonValue(r.action, {}),
        agent_id: r.agent_id,
        entity_id: r.entity_id,
        relevant_facts: parseJsonValue(r.relevant_facts, []),
        evidence: parseJsonValue(r.evidence, []),
        dependency: parseJsonValue(r.dependency, {}),
        matched_policies: parseJsonValue(r.matched_policies, []),
        verdict: parseJsonValue(r.verdict, {}),
        audit_ref: parseJsonValue(r.audit_ref, {}),
        redacted: Boolean(r.redacted),
        shareable_token: r.shareable_token ? String(r.shareable_token) : '',
        is_demo: Boolean(r.is_demo),
        ...(r.proof ? { proof: parseJsonValue(r.proof, undefined) } : {}),
        ...(r.certificate_ref ? { certificate_ref: parseJsonValue(r.certificate_ref, undefined) } : {}),
        ...(histSnap ? { historical_snapshot: histSnap } : {}),
        ...(histSnap?.causal_lease_ref ? { causal_lease_ref: histSnap.causal_lease_ref } : {}),
        ...(histSnap?.effect_footprint ? { effect_footprint: histSnap.effect_footprint } : {}),
        ...(histSnap?.effect_verification ? { effect_verification: histSnap.effect_verification } : {}),
        ...(Array.isArray(histSnap?.causal_impact_refs) ? { causal_impact_refs: histSnap.causal_impact_refs } : {}),
      };
    });

    state.contracts = contractRows.rows.map((r) => {
      newKeys.contracts.add(String(r.contract_id));
      const meta = parseJsonValue<Record<string, unknown>>(r.metadata, {});
      return {
        ...meta,
        contract_id: r.contract_id,
        tenant_id: r.tenant_id,
        agent_id: r.agent_id,
        name: r.name,
        description: r.description,
        action_capability: r.action_capability,
        target_resource: r.target_resource,
        permitted_scope: parseJsonValue(r.permitted_scope, []),
        required_evidence_fields: parseJsonValue(r.required_evidence_fields, []),
        applicable_invariants: parseJsonValue(r.applicable_invariants, []),
        expires_at: toIsoOrNow(r.expires_at),
        auth_limit: parseJsonValue(r.auth_limit, {}),
        compensation_supported: Boolean(r.compensation_supported),
        ...(r.compensation_capability ? { compensation_capability: r.compensation_capability } : {}),
        status: r.status,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.contractExecutions = execRows.rows.map((r) => {
      newKeys.contractExecutions.add(String(r.execution_id));
      const meta = parseJsonValue<Record<string, unknown>>(r.metadata, {});
      return {
        ...meta,
        execution_id: r.execution_id,
        contract_id: r.contract_id,
        tenant_id: r.tenant_id,
        idempotency_key: r.idempotency_key,
        agent_id: r.agent_id,
        capability: r.capability,
        target: r.target,
        target_resource: r.target_resource,
        command: r.command,
        parameters: parseJsonValue(r.parameters, {}),
        state: r.state,
        external_status_verified: Boolean(r.external_status_verified),
        ...(r.external_check_status ? { external_check_status: r.external_check_status } : {}),
        compensation_supported: Boolean(r.compensation_supported),
        ...(r.result_evidence ? { result_evidence: parseJsonValue(r.result_evidence, undefined) } : {}),
        created_at: toIsoOrNow(r.created_at),
        updated_at: toIsoOrNow(r.updated_at),
      };
    });

    state.mandates = mandateRows.rows.map((r) => {
      newKeys.mandates.add(String(r.mandate_id));
      return {
        mandate_id: r.mandate_id,
        tenant_id: r.tenant_id,
        agent_id: r.agent_id,
        name: r.name,
        principal: parseJsonValue(r.principal, {}),
        allowed_actions: parseJsonValue(r.allowed_actions, []),
        allowed_resources: parseJsonValue(r.allowed_resources, []),
        spending_limits: parseJsonValue(r.spending_limits, {}),
        merchant_restrictions: parseJsonValue(r.merchant_restrictions, {}),
        destination_restrictions: parseJsonValue(r.destination_restrictions, {}),
        time_limit: parseJsonValue(r.time_limit, {}),
        status: r.status,
        signature: r.signature,
        created_at: toIsoOrNow(r.created_at),
      };
    });

    state.subscriptions = subRows.rows.map((r) => {
      newKeys.subscriptions.add(String(r.subscription_id));
      return {
        subscription_id: r.subscription_id,
        tenant_id: r.tenant_id,
        user_id: r.user_id,
        plan_key: r.plan_key,
        plan_tier: r.plan_tier,
        billing_cycle: r.billing_cycle,
        status: r.status,
        ...(r.whop_membership_id ? { whop_membership_id: r.whop_membership_id } : {}),
        ...(r.whop_payment_id ? { whop_payment_id: r.whop_payment_id } : {}),
        ...(r.whop_plan_id ? { whop_plan_id: r.whop_plan_id } : {}),
        ...(r.whop_checkout_id ? { whop_checkout_id: r.whop_checkout_id } : {}),
        manage_url: r.manage_url ?? null,
        current_period_start: toIsoOrNull(r.current_period_start),
        current_period_end: toIsoOrNull(r.current_period_end),
        cancel_at_period_end: Boolean(r.cancel_at_period_end),
        last_event_timestamp_ms: Number(r.last_event_timestamp_ms || 0),
        ...(r.last_event_id ? { last_event_id: r.last_event_id } : {}),
        created_at: toIsoOrNow(r.created_at),
        updated_at: toIsoOrNow(r.updated_at),
      };
    });

    state.billingHistory = billHistRows.rows.map((r) => ({
      history_id: r.history_id,
      event_id: r.event_id,
      ...(r.webhook_id ? { webhook_id: r.webhook_id } : {}),
      event_type: r.event_type,
      tenant_id: r.tenant_id,
      ...(r.user_id ? { user_id: r.user_id } : {}),
      ...(r.plan_id ? { plan_id: r.plan_id } : {}),
      plan_tier: r.plan_tier,
      billing_cycle: r.billing_cycle,
      ...(r.amount_usd !== null && r.amount_usd !== undefined ? { amount_usd: Number(r.amount_usd) } : {}),
      currency: r.currency,
      status: r.status,
      ...(r.membership_id ? { membership_id: r.membership_id } : {}),
      ...(r.payment_id ? { payment_id: r.payment_id } : {}),
      ...(r.checkout_id ? { checkout_id: r.checkout_id } : {}),
      occurred_at: toIsoOrNow(r.occurred_at),
      processed_at: toIsoOrNow(r.processed_at),
      summary: r.summary,
    }));

    state.processedWebhooks = webhookRows.rows.map((r) => ({
      dedup_key: r.dedup_key,
      webhook_id: r.webhook_id,
      event_id: r.event_id,
      event_type: r.event_type,
      ...(r.tenant_id ? { tenant_id: r.tenant_id } : {}),
      occurred_at_ms: Number(r.occurred_at_ms || 0),
      processed_at: toIsoOrNow(r.processed_at),
      outcome: r.outcome,
    }));

    state.checkoutAttempts = checkoutRows.rows.map((r) => {
      newKeys.checkoutAttempts.add(String(r.checkout_id));
      return {
        checkout_id: r.checkout_id,
        tenant_id: r.tenant_id,
        user_id: r.user_id,
        plan_key: r.plan_key,
        whop_plan_id: r.whop_plan_id,
        purchase_url: r.purchase_url,
        status: r.status,
        sandbox: Boolean(r.sandbox),
        created_at: toIsoOrNow(r.created_at),
        ...(r.completed_at ? { completed_at: toIsoOrNow(r.completed_at) } : {}),
      };
    });

    for (const row of collRows.rows) {
      if (!Array.isArray(state[row.collection_name])) {
        state[row.collection_name] = [];
      }
      state[row.collection_name].push(parseJsonValue(row.payload, {}));
      if (!newKeys.collectionRecords.has(row.collection_name)) {
        newKeys.collectionRecords.set(row.collection_name, new Set());
      }
      newKeys.collectionRecords.get(row.collection_name)!.add(row.record_id);
    }

    // Re-apply evidence revocation tombstones onto immutable evidence rows
    if (Array.isArray(state.evidenceRevocations) && Array.isArray(state.evidenceList)) {
      const revByEvId = new Map<string, Record<string, unknown>>();
      for (const rev of state.evidenceRevocations as Array<Record<string, unknown>>) {
        if (rev && typeof rev.evidence_id === 'string') {
          revByEvId.set(rev.evidence_id, rev);
        }
      }
      for (const ev of state.evidenceList as Array<Record<string, unknown>>) {
        const rev = revByEvId.get(String(ev.evidence_id));
        if (rev) {
          ev.revoked = true;
          ev.revoked_at = rev.revoked_at;
          ev.revoked_reason = rev.revoked_reason;
          ev.revocation_reason = rev.revocation_reason || rev.revoked_reason;
          ev.integrity_status = 'REVOKED';
        }
      }
    }

    // Re-attach post-dispatch Effect Verification from mutable actionExecutions onto immutable receipts
    if (Array.isArray(state.actionExecutions) && Array.isArray(state.receipts)) {
      const execByReceiptId = new Map<string, Record<string, unknown>>();
      for (const ex of state.actionExecutions as Array<Record<string, unknown>>) {
        if (ex && typeof ex.receipt_id === 'string' && !execByReceiptId.has(ex.receipt_id)) {
          execByReceiptId.set(ex.receipt_id, ex);
        }
      }
      for (const r of state.receipts as Array<Record<string, unknown>>) {
        const ex = execByReceiptId.get(String(r.receipt_id));
        if (ex) {
          if (ex.effect_footprint && !r.effect_footprint) r.effect_footprint = ex.effect_footprint;
          if (ex.effect_verification) r.effect_verification = ex.effect_verification;
          if (ex.lease_id && !r.causal_lease_ref) {
            r.causal_lease_ref = { lease_id: ex.lease_id };
          }
        }
      }
    }

    this.knownKeys = newKeys;
    const preparedOnHydrate = this.prepareSnapshotData(state);
    this.persistedDigests = preparedOnHydrate.digests;
    return state;
  }

  public async syncIfRemoteChanged(
    targetState: GenericCCKState,
    cleanSeedFactory: () => GenericCCKState
  ): Promise<boolean> {
    await this.flush();
    const res = await this.executor.query<{ state_value: unknown }>(
      "SELECT state_value FROM cck_system_state WHERE state_key = 'state_revision'"
    );
    const remoteRev = Number(parseJsonValue<number>(res.rows[0]?.state_value, 0)) || 0;
    if (remoteRev > this.localRevision) {
      await this.hydrateState(cleanSeedFactory, targetState);
      return true;
    }
    return false;
  }

  private pendingPersistState: GenericCCKState | null = null;
  private pendingPersistWaiters: Array<{ resolve: () => void; reject: (err: unknown) => void }> = [];
  private persistLoopActive = false;

  public enqueuePersist(state: GenericCCKState): Promise<void> {
    this.pendingPersistState = state;
    return new Promise<void>((resolve, reject) => {
      this.pendingPersistWaiters.push({ resolve, reject });
      if (this.persistLoopActive) return;
      this.persistLoopActive = true;
      const drain = () => {
        const nextState = this.pendingPersistState;
        const waiters = this.pendingPersistWaiters;
        if (!nextState || waiters.length === 0) {
          this.persistLoopActive = false;
          return;
        }
        this.pendingPersistState = null;
        this.pendingPersistWaiters = [];
        const task = this.writeChain.then(() => this.persistSnapshotInternal(nextState, { trackDeletions: true }));
        this.writeChain = task.catch((err) => {
          console.error('[CCK Postgres Persistence] Write transaction failed:', err);
        });
        task.then(
          () => {
            for (const w of waiters) w.resolve();
            drain();
          },
          (err) => {
            for (const w of waiters) w.reject(err);
            drain();
          },
        );
      };
      drain();
    });
  }

  public async flush(): Promise<void> {
    while (this.persistLoopActive || this.pendingPersistWaiters.length > 0) {
      await this.writeChain;
      if (this.pendingPersistWaiters.length > 0) {
        await new Promise((r) => setImmediate(r));
      }
    }
    await this.writeChain;
  }

  public async importDatabaseSnapshot(
    snapshot: GenericCCKState,
    options: { markSeedInitialized?: boolean } = {}
  ): Promise<void> {
    const task = this.writeChain.then(() =>
      this.persistSnapshotInternal(snapshot, {
        trackDeletions: false,
        markSeedInitialized: options.markSeedInitialized,
      })
    );
    this.writeChain = task.catch((err) => {
      console.error('[CCK Postgres Import] Import transaction failed:', err);
    });
    await task;
  }

  private prepareSnapshotData(state: GenericCCKState): {
    nextKeys: SnapshotKeySets;
    digests: Map<string, string>;
    autoProjects: PreparedRow[];
    users: PreparedRow[];
    sessions: PreparedRow[];
    workspaces: PreparedRow[];
    projects: PreparedRow[];
    agents: PreparedRow[];
    apiKeys: PreparedRow[];
    facts: PreparedRow[];
    evidenceList: PreparedRow[];
    dependencies: PreparedRow[];
    policies: PreparedRow[];
    pendingApprovals: PreparedRow[];
    auditLedger: PreparedRow[];
    receipts: PreparedRow[];
    contracts: PreparedRow[];
    contractExecutions: PreparedRow[];
    mandates: PreparedRow[];
    subscriptions: PreparedRow[];
    billingHistory: PreparedRow[];
    processedWebhooks: PreparedRow[];
    checkoutAttempts: PreparedRow[];
    collectionRecords: PreparedRow[];
    sysLastChainHash: { digestKey: string; digest: string; serialized: string };
    sysAuditAnchor: { digestKey: string; digest: string; serialized: string } | null;
    sysAdoptionAnalytics: { digestKey: string; digest: string; serialized: string } | null;
  } {
    const nextKeys = emptyKeySets();
    const digests = new Map<string, string>();
    const projectTenantMap = new Map<string, string>();
    for (const p of (state.projects || []) as Array<Record<string, unknown>>) {
      if (typeof p.project_id === 'string' && typeof p.tenant_id === 'string') {
        projectTenantMap.set(p.project_id, p.tenant_id);
      }
    }
    const contractTenantMap = new Map<string, string>();
    for (const c of (state.contracts || []) as Array<Record<string, unknown>>) {
      if (typeof c.contract_id === 'string' && typeof c.tenant_id === 'string') {
        contractTenantMap.set(c.contract_id, c.tenant_id);
      }
    }

    const record = (table: string, pk: string, params: unknown[]): PreparedRow => {
      const digestKey = `${table}::${pk}`;
      return { pk, digestKey, params };
    };

    // 1. Users
    const usersRaw: PreparedRow[] = [];
    for (const u of (state.users || []) as Array<Record<string, unknown>>) {
      const uid = String(u.user_id);
      nextKeys.users.add(uid);
      usersRaw.push(
        record('cck_users', uid, [
          uid,
          String(u.username),
          u.email ? String(u.email) : null,
          String(u.display_name || u.username),
          String(u.password_hash || ''),
          String(u.role || 'supervisor'),
          String(u.tenant_id),
          String(u.auth_provider || 'password'),
          toIsoOrNow(u.created_at),
        ])
      );
    }

    // 2. Sessions
    const sessionsRaw: PreparedRow[] = [];
    for (const s of (state.sessions || []) as Array<Record<string, unknown>>) {
      const sid = String(s.session_id);
      nextKeys.sessions.add(sid);
      sessionsRaw.push(
        record('cck_sessions', sid, [
          sid,
          String(s.token_hash),
          String(s.user_id),
          String(s.username),
          String(s.display_name || s.username),
          String(s.role || 'supervisor'),
          String(s.tenant_id),
          String(s.auth_provider || 'password'),
          toIsoOrNow(s.created_at),
          toIsoOrNow(s.expires_at),
          Boolean(s.revoked),
        ])
      );
    }

    // 3. Workspaces
    const workspacesRaw: PreparedRow[] = [];
    for (const w of (state.workspaces || []) as Array<Record<string, unknown>>) {
      const wid = String(w.workspace_id);
      nextKeys.workspaces.add(wid);
      const wTenant = String(w.tenant_id || `tenant_${w.owner_uid || wid}`);
      workspacesRaw.push(
        record('cck_workspaces', wid, [
          wid,
          String(w.name || 'Workspace'),
          String(w.owner_uid || ''),
          wTenant,
          toIsoOrNow(w.created_at),
        ])
      );
    }

    // 4. Projects
    const projectsRaw: PreparedRow[] = [];
    for (const p of (state.projects || []) as Array<Record<string, unknown>>) {
      const pid = String(p.project_id);
      nextKeys.projects.add(pid);
      projectsRaw.push(
        record('cck_projects', pid, [
          pid,
          String(p.name || 'Project'),
          String(p.tenant_id),
          String(p.description || ''),
          JSON.stringify(p.connectors || ['in_memory_sandbox']),
          Number(p.rate_limit_per_minute || 1000),
          Number(p.active_agents ?? 1),
          toIsoOrNow(p.created_at),
        ])
      );
    }

    // 5 & 6. Auto-provision parent projects + Agents + API Keys
    const autoProjectsRaw: PreparedRow[] = [];
    const agentsRaw: PreparedRow[] = [];
    for (const a of (state.agents || []) as Array<Record<string, unknown>>) {
      const aid = String(a.agent_id);
      const pid = String(a.project_id);
      const tid = String(a.tenant_id);
      nextKeys.agents.add(aid);
      if (!nextKeys.projects.has(pid) && !projectTenantMap.has(pid)) {
        autoProjectsRaw.push(
          record('cck_projects_auto', pid, [
            pid,
            `Project ${pid}`,
            tid,
            'Auto-provisioned parent project',
            '["in_memory_sandbox"]',
            1000,
            1,
            toIsoOrNow(a.created_at),
          ])
        );
        projectTenantMap.set(pid, tid);
        nextKeys.projects.add(pid);
      }
      agentsRaw.push(
        record('cck_agents', aid, [
          aid,
          pid,
          tid,
          String(a.name || 'Agent'),
          String(a.framework || 'custom_http'),
          String(a.target_capability || '*'),
          String(a.target_resource || '*'),
          String(a.guardrail_mode || 'ENFORCE_AND_BLOCK'),
          Number(a.freshness_ttl_seconds || 300),
          String(a.webhook_url || ''),
          toIsoOrNow(a.created_at),
          toIsoOrNull(a.last_seen_at),
          toIsoOrNull(a.last_evaluated_at),
          Number(a.total_evaluations || 0),
          Number(a.blocked_evaluations || 0),
          String(a.status || 'DISCONNECTED'),
          a.key_id ? String(a.key_id) : null,
        ])
      );
    }

    const apiKeysRaw: PreparedRow[] = [];
    for (const k of (state.apiKeys || []) as Array<Record<string, unknown>>) {
      const kid = String(k.key_id);
      const pid = String(k.project_id);
      const keyTenant = String(k.tenant_id || projectTenantMap.get(pid) || 'tenant_default');
      nextKeys.apiKeys.add(kid);
      if (!nextKeys.projects.has(pid) && !projectTenantMap.has(pid)) {
        autoProjectsRaw.push(
          record('cck_projects_auto', pid, [
            pid,
            `Project ${pid}`,
            keyTenant,
            'Auto-provisioned parent project',
            '["in_memory_sandbox"]',
            1000,
            1,
            toIsoOrNow(k.created_at),
          ])
        );
        projectTenantMap.set(pid, keyTenant);
        nextKeys.projects.add(pid);
      }
      const keyScopes = Array.isArray(k.scopes) && k.scopes.length > 0 ? k.scopes : ['*'];
      apiKeysRaw.push(
        record('cck_api_keys', kid, [
          kid,
          pid,
          keyTenant,
          String(k.name || 'API Key'),
          String(k.key_prefix || ''),
          String(k.key_hash),
          toIsoOrNow(k.created_at),
          Boolean(k.is_active),
          JSON.stringify(keyScopes),
          toIsoOrNull(k.last_used_at),
          k.rotated_from_key_id ? String(k.rotated_from_key_id) : null,
          toIsoOrNull(k.revoked_at),
        ])
      );
    }

    // 7. Facts
    const factsRaw: PreparedRow[] = [];
    for (const f of (state.facts || []) as Array<Record<string, unknown>>) {
      const tid = String(f.tenant_id || 'tenant_default');
      const eid = String(f.entity_id);
      const fn = String(f.field_name);
      const pk = makeFactPk(tid, eid, fn);
      nextKeys.facts.add(pk);
      factsRaw.push(
        record('cck_facts', pk, [
          pk,
          tid,
          eid,
          fn,
          JSON.stringify(f.value ?? null),
          String(f.source || 'api'),
          toIsoOrNow(f.observed_at),
          Number(f.version || 1),
          String(f.state || 'VALID'),
          f.evidence_id ? String(f.evidence_id) : null,
          Number(f.ttl_seconds || 300),
          String(f.field_fingerprint || ''),
          f.risk_class ? String(f.risk_class) : null,
          toIsoOrNull(f.expires_at),
          JSON.stringify(f.change_timestamps || []),
          f.stability_score !== undefined && f.stability_score !== null ? Number(f.stability_score) : null,
          f.source_event_id ? String(f.source_event_id) : null,
          f.source_sequence !== undefined && f.source_sequence !== null ? Number(f.source_sequence) : null,
          toIsoOrNull(f.event_time),
          f.previous_version !== undefined && f.previous_version !== null ? Number(f.previous_version) : null,
          JSON.stringify(Array.isArray(f.evidence_ids) ? f.evidence_ids : []),
          JSON.stringify(Array.isArray(f.evidence_hashes) ? f.evidence_hashes : []),
          f.provenance ? JSON.stringify(f.provenance) : null,
          f.conflict_status ? String(f.conflict_status) : null,
          f.invalidation_reason ? String(f.invalidation_reason) : null,
          toIsoOrNull(f.updated_at),
        ])
      );
    }

    // 8. Append-Only Evidence + Revocations sidecar sync
    const syncedRevocations = new Map<string, Record<string, unknown>>();
    for (const existingRev of (state.evidenceRevocations || []) as Array<Record<string, unknown>>) {
      if (existingRev && typeof existingRev.evidence_id === 'string') {
        syncedRevocations.set(existingRev.evidence_id, existingRev);
      }
    }
    const evidenceRaw: PreparedRow[] = [];
    for (const ev of (state.evidenceList || []) as Array<Record<string, unknown>>) {
      const evid = String(ev.evidence_id);
      if (ev.revoked && !syncedRevocations.has(evid)) {
        syncedRevocations.set(evid, {
          evidence_id: evid,
          tenant_id: String(ev.tenant_id || 'tenant_default'),
          revoked: true,
          revoked_at: ev.revoked_at || new Date().toISOString(),
          revoked_reason: ev.revocation_reason || ev.revoked_reason || 'Revoked',
          revocation_reason: ev.revocation_reason || ev.revoked_reason || 'Revoked',
        });
      }
      evidenceRaw.push(
        record('cck_evidence', evid, [
          evid,
          String(ev.tenant_id || 'tenant_default'),
          String(ev.entity_id),
          String(ev.field_name),
          JSON.stringify(ev.raw_payload || {}),
          String(ev.source || 'api'),
          toIsoOrNow(ev.observed_at),
          String(ev.payload_hash || ''),
          JSON.stringify(ev.metadata || {}),
        ])
      );
    }
    state.evidenceRevocations = Array.from(syncedRevocations.values());

    // 9. Dependencies
    const dependenciesRaw: PreparedRow[] = [];
    for (const d of (state.dependencies || []) as Array<Record<string, unknown>>) {
      const did = String(d.dep_id);
      nextKeys.dependencies.add(did);
      dependenciesRaw.push(
        record('cck_dependencies', did, [
          did,
          String(d.tenant_id || 'tenant_default'),
          String(d.project_id || 'proj-default'),
          String(d.action_capability),
          String(d.required_fact_entity),
          String(d.required_fact_field),
          Number(d.max_age_seconds || 300),
          d.pinned_fact_version !== undefined && d.pinned_fact_version !== null ? Number(d.pinned_fact_version) : null,
          Number(d.dependency_version || 1),
          JSON.stringify(Array.isArray(d.required_evidence_hashes) ? d.required_evidence_hashes : []),
          toIsoOrNow(d.created_at),
        ])
      );
    }

    // 10. Policies
    const policiesRaw: PreparedRow[] = [];
    for (const pol of (state.policies || []) as Array<Record<string, unknown>>) {
      const rid = String(pol.rule_id);
      nextKeys.policies.add(rid);
      policiesRaw.push(
        record('cck_policies', rid, [
          rid,
          pol.tenant_id ? String(pol.tenant_id) : null,
          String(pol.name),
          String(pol.description || ''),
          String(pol.capability_pattern || '*'),
          String(pol.target_pattern || '*'),
          String(pol.action_effect || 'BLOCK'),
          pol.rollout_mode ? String(pol.rollout_mode) : null,
          pol.max_amount_usd !== undefined && pol.max_amount_usd !== null ? Number(pol.max_amount_usd) : null,
          pol.blocked_keywords ? JSON.stringify(pol.blocked_keywords) : null,
          String(pol.risk_level || 'HIGH'),
          Boolean(pol.is_active),
          Boolean(pol.is_custom),
          toIsoOrNull(pol.created_at),
        ])
      );
    }

    // 11. Pending Approvals
    const pendingApprovalsRaw: PreparedRow[] = [];
    for (const ap of (state.pendingApprovals || []) as Array<Record<string, unknown>>) {
      const aid = String(ap.approval_id);
      nextKeys.pendingApprovals.add(aid);
      pendingApprovalsRaw.push(
        record('cck_pending_approvals', aid, [
          aid,
          String(ap.tenant_id || 'tenant_default'),
          String(ap.action_id),
          String(ap.agent_id),
          String(ap.capability),
          String(ap.target),
          String(ap.command || ''),
          String(ap.reason || ''),
          String(ap.status || 'PENDING'),
          toIsoOrNow(ap.created_at),
          ap.reviewer ? String(ap.reviewer) : null,
          ap.entity_id ? String(ap.entity_id) : null,
          ap.parameters ? JSON.stringify(ap.parameters) : null,
          ap.amount_usd !== undefined && ap.amount_usd !== null ? Number(ap.amount_usd) : null,
          ap.destination ? String(ap.destination) : null,
          ap.action_digest ? String(ap.action_digest) : null,
          ap.approval_digest ? String(ap.approval_digest) : null,
          JSON.stringify(Array.isArray(ap.fact_refs) ? ap.fact_refs : []),
          JSON.stringify(Array.isArray(ap.evidence_refs) ? ap.evidence_refs : []),
          ap.policy_version_digest ? String(ap.policy_version_digest) : null,
          ap.contract_id ? String(ap.contract_id) : null,
          ap.contract_version ? String(ap.contract_version) : null,
          ap.delegation_id ? String(ap.delegation_id) : null,
          ap.delegation_chain ? JSON.stringify(ap.delegation_chain) : null,
          ap.dependency_graph_version !== undefined && ap.dependency_graph_version !== null
            ? Number(ap.dependency_graph_version)
            : null,
          toIsoOrNull(ap.expires_at),
          ap.authorized_approver_role ? String(ap.authorized_approver_role) : null,
          ap.authorized_approver_user_id ? String(ap.authorized_approver_user_id) : null,
          ap.requested_by_user_id ? String(ap.requested_by_user_id) : null,
          ap.requested_by_username ? String(ap.requested_by_username) : null,
          ap.enforce_distinct_approver !== undefined && ap.enforce_distinct_approver !== null
            ? Boolean(ap.enforce_distinct_approver)
            : null,
          ap.reviewer_user_id ? String(ap.reviewer_user_id) : null,
          toIsoOrNull(ap.resolved_at),
          ap.invalidated_reason ? String(ap.invalidated_reason) : null,
          toIsoOrNull(ap.invalidated_at),
          toIsoOrNull(ap.consumed_at),
          ap.consumed_execution_id ? String(ap.consumed_execution_id) : null,
        ])
      );
    }

    // 12. Append-Only Audit Ledger (oldest-first)
    const auditRaw: PreparedRow[] = [];
    const audits = [...((state.auditLedger || []) as Array<Record<string, unknown>>)].reverse();
    for (const a of audits) {
      const aid = String(a.audit_id);
      auditRaw.push(
        record('cck_audit_ledger', aid, [
          aid,
          String(a.action_id),
          String(a.agent_id),
          a.tenant_id ? String(a.tenant_id) : null,
          String(a.action_hash),
          String(a.previous_hash),
          JSON.stringify(a.verdict || {}),
          String(a.execution_status || 'EVALUATED'),
          toIsoOrNow(a.recorded_at),
          Boolean(a.is_demo),
        ])
      );
    }

    // 13. Append-Only Decision Receipts (oldest-first)
    const receiptsRaw: PreparedRow[] = [];
    const receipts = [...((state.receipts || []) as Array<Record<string, unknown>>)].reverse();
    for (const r of receipts) {
      const rid = String(r.receipt_id);
      receiptsRaw.push(
        record('cck_receipts', rid, [
          rid,
          String(r.action_id),
          r.tenant_id ? String(r.tenant_id) : null,
          toIsoOrNow(r.timestamp),
          String(r.status),
          JSON.stringify(r.action || {}),
          String(r.agent_id),
          String(r.entity_id || '*'),
          JSON.stringify(r.relevant_facts || []),
          JSON.stringify(r.evidence || []),
          JSON.stringify(r.dependency || {}),
          JSON.stringify(r.matched_policies || []),
          JSON.stringify(r.verdict || {}),
          JSON.stringify(r.audit_ref || {}),
          Boolean(r.redacted),
          r.shareable_token && r.shareable_token !== '***REDACTED***'
            ? String(r.shareable_token)
            : null,
          Boolean(r.is_demo),
          r.proof ? JSON.stringify(r.proof) : null,
          r.certificate_ref ? JSON.stringify(r.certificate_ref) : null,
          r.historical_snapshot ? JSON.stringify(r.historical_snapshot) : null,
        ])
      );
    }

    // 14. Contracts
    const contractsRaw: PreparedRow[] = [];
    for (const c of (state.contracts || []) as Array<Record<string, unknown>>) {
      const cid = String(c.contract_id);
      nextKeys.contracts.add(cid);
      const contractMeta = {
        ...(c.version ? { version: c.version } : {}),
        ...(c.parent_contract_id ? { parent_contract_id: c.parent_contract_id } : {}),
        ...(c.category ? { category: c.category } : {}),
        ...(c.policy_refs ? { policy_refs: c.policy_refs } : {}),
        ...(c.effect_footprint ? { effect_footprint: c.effect_footprint } : {}),
        ...(c.idempotency_required !== undefined ? { idempotency_required: c.idempotency_required } : {}),
        ...(c.unknown_outcome_policy ? { unknown_outcome_policy: c.unknown_outcome_policy } : {}),
        ...(c.published_to_catalog !== undefined ? { published_to_catalog: c.published_to_catalog } : {}),
        ...(c.conformance_status ? { conformance_status: c.conformance_status } : {}),
        ...(c.conformance_report ? { conformance_report: c.conformance_report } : {}),
        ...(c.updated_at ? { updated_at: c.updated_at } : {}),
      };
      contractsRaw.push(
        record('cck_contracts', cid, [
          cid,
          String(c.tenant_id || 'tenant_default'),
          String(c.agent_id || 'agt-console'),
          String(c.name),
          String(c.description || ''),
          String(c.action_capability),
          String(c.target_resource),
          JSON.stringify(c.permitted_scope || []),
          JSON.stringify(c.required_evidence_fields || []),
          JSON.stringify(c.applicable_invariants || []),
          toIsoOrNow(c.expires_at),
          JSON.stringify(c.auth_limit || {}),
          Boolean(c.compensation_supported),
          c.compensation_capability ? String(c.compensation_capability) : null,
          String(c.status || 'ACTIVE'),
          JSON.stringify(contractMeta),
          toIsoOrNow(c.created_at),
        ])
      );
    }

    // 15. Contract Executions
    const contractExecutionsRaw: PreparedRow[] = [];
    for (const ex of (state.contractExecutions || []) as Array<Record<string, unknown>>) {
      const eid = String(ex.execution_id);
      const cid = String(ex.contract_id);
      const tid = String(ex.tenant_id || contractTenantMap.get(cid) || 'tenant_default');
      nextKeys.contractExecutions.add(eid);
      const execMeta = {
        ...(ex.external_verification_status ? { external_verification_status: ex.external_verification_status } : {}),
        ...(ex.failure_reason ? { failure_reason: ex.failure_reason } : {}),
        ...(ex.error_details ? { error_details: ex.error_details } : {}),
        ...(ex.receipt_id ? { receipt_id: ex.receipt_id } : {}),
        ...(ex.receipt ? { receipt: ex.receipt } : {}),
        ...(ex.history ? { history: ex.history } : {}),
      };
      contractExecutionsRaw.push(
        record('cck_contract_executions', eid, [
          eid,
          cid,
          tid,
          String(ex.idempotency_key),
          String(ex.agent_id),
          String(ex.capability),
          String(ex.target),
          String(ex.target_resource),
          String(ex.command || ''),
          JSON.stringify(ex.parameters || {}),
          String(ex.state),
          Boolean(ex.external_status_verified),
          ex.external_check_status ? String(ex.external_check_status) : null,
          Boolean(ex.compensation_supported),
          ex.result_evidence ? JSON.stringify(ex.result_evidence) : null,
          JSON.stringify(execMeta),
          toIsoOrNow(ex.created_at),
          toIsoOrNow(ex.updated_at),
        ])
      );
    }

    // 16. Mandates
    const mandatesRaw: PreparedRow[] = [];
    for (const m of (state.mandates || []) as Array<Record<string, unknown>>) {
      const mid = String(m.mandate_id);
      nextKeys.mandates.add(mid);
      mandatesRaw.push(
        record('cck_mandates', mid, [
          mid,
          String(m.tenant_id || 'tenant_default'),
          String(m.agent_id),
          String(m.name),
          JSON.stringify(m.principal || {}),
          JSON.stringify(m.allowed_actions || []),
          JSON.stringify(m.allowed_resources || []),
          JSON.stringify(m.spending_limits || {}),
          JSON.stringify(m.merchant_restrictions || {}),
          JSON.stringify(m.destination_restrictions || {}),
          JSON.stringify(m.time_limit || {}),
          String(m.status || 'ACTIVE'),
          String(m.signature || ''),
          toIsoOrNow(m.created_at),
        ])
      );
    }

    // 17. Subscriptions
    const subscriptionsRaw: PreparedRow[] = [];
    for (const sub of (state.subscriptions || []) as Array<Record<string, unknown>>) {
      const sid = String(sub.subscription_id);
      nextKeys.subscriptions.add(sid);
      subscriptionsRaw.push(
        record('cck_subscriptions', sid, [
          sid,
          String(sub.tenant_id),
          String(sub.user_id || 'usr-whop'),
          String(sub.plan_key || 'free'),
          String(sub.plan_tier || 'free'),
          String(sub.billing_cycle || 'none'),
          String(sub.status || 'free_active'),
          sub.whop_membership_id ? String(sub.whop_membership_id) : null,
          sub.whop_payment_id ? String(sub.whop_payment_id) : null,
          sub.whop_plan_id ? String(sub.whop_plan_id) : null,
          sub.whop_checkout_id ? String(sub.whop_checkout_id) : null,
          sub.manage_url ? String(sub.manage_url) : null,
          toIsoOrNull(sub.current_period_start),
          toIsoOrNull(sub.current_period_end),
          Boolean(sub.cancel_at_period_end),
          Number(sub.last_event_timestamp_ms || 0),
          sub.last_event_id ? String(sub.last_event_id) : null,
          toIsoOrNow(sub.created_at),
          toIsoOrNow(sub.updated_at),
        ])
      );
    }

    // 18. Append-Only Billing History
    const billingHistoryRaw: PreparedRow[] = [];
    for (const bh of (state.billingHistory || []) as Array<Record<string, unknown>>) {
      const hid = String(bh.history_id);
      billingHistoryRaw.push(
        record('cck_billing_history', hid, [
          hid,
          String(bh.event_id),
          bh.webhook_id ? String(bh.webhook_id) : null,
          String(bh.event_type),
          String(bh.tenant_id),
          bh.user_id ? String(bh.user_id) : null,
          bh.plan_id ? String(bh.plan_id) : null,
          String(bh.plan_tier || 'free'),
          String(bh.billing_cycle || 'none'),
          bh.amount_usd !== undefined && bh.amount_usd !== null ? Number(bh.amount_usd) : null,
          String(bh.currency || 'USD'),
          String(bh.status),
          bh.membership_id ? String(bh.membership_id) : null,
          bh.payment_id ? String(bh.payment_id) : null,
          bh.checkout_id ? String(bh.checkout_id) : null,
          toIsoOrNow(bh.occurred_at),
          toIsoOrNow(bh.processed_at),
          String(bh.summary || ''),
        ])
      );
    }

    // 19. Append-Only Processed Webhooks
    const processedWebhooksRaw: PreparedRow[] = [];
    for (const pw of (state.processedWebhooks || []) as Array<Record<string, unknown>>) {
      const dk = String(pw.dedup_key);
      processedWebhooksRaw.push(
        record('cck_processed_webhooks', dk, [
          dk,
          String(pw.webhook_id),
          String(pw.event_id),
          String(pw.event_type),
          pw.tenant_id ? String(pw.tenant_id) : null,
          Number(pw.occurred_at_ms || 0),
          toIsoOrNow(pw.processed_at),
          String(pw.outcome),
        ])
      );
    }

    // 20. Checkout Attempts
    const checkoutAttemptsRaw: PreparedRow[] = [];
    for (const ca of (state.checkoutAttempts || []) as Array<Record<string, unknown>>) {
      const cid = String(ca.checkout_id);
      nextKeys.checkoutAttempts.add(cid);
      checkoutAttemptsRaw.push(
        record('cck_checkout_attempts', cid, [
          cid,
          String(ca.tenant_id),
          String(ca.user_id),
          String(ca.plan_key),
          String(ca.whop_plan_id),
          String(ca.purchase_url),
          String(ca.status || 'created'),
          Boolean(ca.sandbox),
          toIsoOrNow(ca.created_at),
          toIsoOrNull(ca.completed_at),
        ])
      );
    }

    // 21. Extended Governance, Assurance & Intelligence Collections
    const collectionRecordsRaw: PreparedRow[] = [];
    for (const collName of EXTENDED_COLLECTION_KEYS) {
      const items = (state[collName] || []) as Array<Record<string, unknown>>;
      const idSet = new Set<string>();
      nextKeys.collectionRecords.set(collName, idSet);
      for (let idx = 0; idx < items.length; idx++) {
        const item = items[idx];
        const recordId = resolveCollectionRecordId(collName, item, idx);
        idSet.add(recordId);
        const itemTenant =
          typeof item.tenant_id === 'string' && item.tenant_id
            ? item.tenant_id
            : typeof item.inviter_tenant_id === 'string' && item.inviter_tenant_id
              ? item.inviter_tenant_id
              : null;
        const isPublicCatalog =
          (collName === 'skills' && (!itemTenant || itemTenant === 'tenant_default')) ||
          ((collName === 'trustProfiles' || collName === 'sourceHealthProfiles') && item.visibility === 'PUBLIC');
        const isGlobal = !itemTenant || isPublicCatalog;
        collectionRecordsRaw.push(
          record('cck_collection_records', `${collName}::${recordId}`, [
            collName,
            recordId,
            itemTenant,
            isGlobal,
            idx,
            JSON.stringify(item),
          ])
        );
      }
    }

    const deduped = {
      autoProjects: dedupePreparedRows(autoProjectsRaw, 'first_wins'),
      users: dedupePreparedRows(usersRaw, 'last_wins'),
      sessions: dedupePreparedRows(sessionsRaw, 'last_wins'),
      workspaces: dedupePreparedRows(workspacesRaw, 'last_wins'),
      projects: dedupePreparedRows(projectsRaw, 'last_wins'),
      agents: dedupePreparedRows(agentsRaw, 'last_wins'),
      apiKeys: dedupePreparedRows(apiKeysRaw, 'last_wins'),
      facts: dedupePreparedRows(factsRaw, 'last_wins'),
      evidenceList: dedupePreparedRows(evidenceRaw, 'first_wins'),
      dependencies: dedupePreparedRows(dependenciesRaw, 'last_wins'),
      policies: dedupePreparedRows(policiesRaw, 'last_wins'),
      pendingApprovals: dedupePreparedRows(pendingApprovalsRaw, 'last_wins'),
      auditLedger: dedupePreparedRows(auditRaw, 'first_wins'),
      receipts: dedupePreparedRows(receiptsRaw, 'first_wins'),
      contracts: dedupePreparedRows(contractsRaw, 'last_wins'),
      contractExecutions: dedupePreparedRows(contractExecutionsRaw, 'last_wins'),
      mandates: dedupePreparedRows(mandatesRaw, 'last_wins'),
      subscriptions: dedupePreparedRows(subscriptionsRaw, 'last_wins'),
      billingHistory: dedupePreparedRows(billingHistoryRaw, 'first_wins'),
      processedWebhooks: dedupePreparedRows(processedWebhooksRaw, 'first_wins'),
      checkoutAttempts: dedupePreparedRows(checkoutAttemptsRaw, 'last_wins'),
      collectionRecords: dedupePreparedRows(collectionRecordsRaw, 'last_wins'),
    };

    const allLists = Object.values(deduped);
    for (const list of allLists) {
      for (const row of list) {
        digests.set(row.digestKey, computeParamDigest(row.params));
      }
    }

    const lastChainSerialized = JSON.stringify(state.lastChainHash || '0'.repeat(64));
    const sysLastChainHash = {
      digestKey: 'sys::last_chain_hash',
      digest: computeParamDigest([lastChainSerialized]),
      serialized: lastChainSerialized,
    };
    digests.set(sysLastChainHash.digestKey, sysLastChainHash.digest);

    let sysAuditAnchor: { digestKey: string; digest: string; serialized: string } | null = null;
    if (state.auditAnchor) {
      const anchorSerialized = JSON.stringify(state.auditAnchor);
      sysAuditAnchor = {
        digestKey: 'sys::audit_chain_anchor',
        digest: computeParamDigest([anchorSerialized]),
        serialized: anchorSerialized,
      };
      digests.set(sysAuditAnchor.digestKey, sysAuditAnchor.digest);
    }

    let sysAdoptionAnalytics: { digestKey: string; digest: string; serialized: string } | null = null;
    if (state.adoptionAnalytics) {
      const adoptionSerialized = JSON.stringify(state.adoptionAnalytics);
      sysAdoptionAnalytics = {
        digestKey: 'sys::adoption_analytics',
        digest: computeParamDigest([adoptionSerialized]),
        serialized: adoptionSerialized,
      };
      digests.set(sysAdoptionAnalytics.digestKey, sysAdoptionAnalytics.digest);
    }

    return {
      nextKeys,
      digests,
      ...deduped,
      sysLastChainHash,
      sysAuditAnchor,
      sysAdoptionAnalytics,
    };
  }

  private async persistSnapshotInternal(
    state: GenericCCKState,
    options: { trackDeletions: boolean; markSeedInitialized?: boolean }
  ): Promise<void> {
    const prevKeys = this.knownKeys;
    const prevDigests = this.persistedDigests;
    const prepared = this.prepareSnapshotData(state);
    const { nextKeys, digests } = prepared;

    const filterDirty = (rows: PreparedRow[]): PreparedRow[] => {
      if (!options.trackDeletions) return rows;
      return rows.filter((r) => prevDigests.get(r.digestKey) !== digests.get(r.digestKey));
    };

    const dirtyAutoProjects = filterDirty(prepared.autoProjects);
    const dirtyUsers = filterDirty(prepared.users);
    const dirtySessions = filterDirty(prepared.sessions);
    const dirtyWorkspaces = filterDirty(prepared.workspaces);
    const dirtyProjects = filterDirty(prepared.projects);
    const dirtyAgents = filterDirty(prepared.agents);
    const dirtyApiKeys = filterDirty(prepared.apiKeys);
    const dirtyFacts = filterDirty(prepared.facts);
    const dirtyEvidence = filterDirty(prepared.evidenceList);
    const dirtyDependencies = filterDirty(prepared.dependencies);
    const dirtyPolicies = filterDirty(prepared.policies);
    const dirtyApprovals = filterDirty(prepared.pendingApprovals);
    const dirtyAudits = filterDirty(prepared.auditLedger);
    const dirtyReceipts = filterDirty(prepared.receipts);
    const dirtyContracts = filterDirty(prepared.contracts);
    const dirtyContractExecs = filterDirty(prepared.contractExecutions);
    const dirtyMandates = filterDirty(prepared.mandates);
    const dirtySubscriptions = filterDirty(prepared.subscriptions);
    const dirtyBillingHistory = filterDirty(prepared.billingHistory);
    const dirtyProcessedWebhooks = filterDirty(prepared.processedWebhooks);
    const dirtyCheckoutAttempts = filterDirty(prepared.checkoutAttempts);
    const dirtyCollections = filterDirty(prepared.collectionRecords);

    const deletionPlan: Array<{ table: string; pkCol: string; removed: string[] }> = [];
    const collectionDeletionPlan: Array<{ collName: string; removed: string[] }> = [];
    if (options.trackDeletions) {
      const checkRemoved = (table: string, pkCol: string, prev: Set<string>, next: Set<string>) => {
        const removed = [...prev].filter((id) => !next.has(id));
        if (removed.length > 0) deletionPlan.push({ table, pkCol, removed });
      };
      checkRemoved('cck_sessions', 'session_id', prevKeys.sessions, nextKeys.sessions);
      checkRemoved('cck_dependencies', 'dep_id', prevKeys.dependencies, nextKeys.dependencies);
      checkRemoved('cck_policies', 'rule_id', prevKeys.policies, nextKeys.policies);
      checkRemoved('cck_pending_approvals', 'approval_id', prevKeys.pendingApprovals, nextKeys.pendingApprovals);
      checkRemoved('cck_api_keys', 'key_id', prevKeys.apiKeys, nextKeys.apiKeys);
      checkRemoved('cck_agents', 'agent_id', prevKeys.agents, nextKeys.agents);
      checkRemoved('cck_projects', 'project_id', prevKeys.projects, nextKeys.projects);
      checkRemoved('cck_facts', 'fact_pk', prevKeys.facts, nextKeys.facts);
      checkRemoved('cck_contract_executions', 'execution_id', prevKeys.contractExecutions, nextKeys.contractExecutions);
      checkRemoved('cck_contracts', 'contract_id', prevKeys.contracts, nextKeys.contracts);
      checkRemoved('cck_mandates', 'mandate_id', prevKeys.mandates, nextKeys.mandates);

      for (const [collName, prevSet] of prevKeys.collectionRecords.entries()) {
        const nextSet = nextKeys.collectionRecords.get(collName) || new Set<string>();
        const removed = [...prevSet].filter((id) => !nextSet.has(id));
        if (removed.length > 0) {
          collectionDeletionPlan.push({ collName, removed });
        }
      }
    }

    const lastChainDirty =
      !options.trackDeletions ||
      prevDigests.get(prepared.sysLastChainHash.digestKey) !== prepared.sysLastChainHash.digest;
    const auditAnchorDirty =
      prepared.sysAuditAnchor !== null &&
      (!options.trackDeletions ||
        prevDigests.get(prepared.sysAuditAnchor.digestKey) !== prepared.sysAuditAnchor.digest);
    const adoptionDirty =
      prepared.sysAdoptionAnalytics !== null &&
      (!options.trackDeletions ||
        prevDigests.get(prepared.sysAdoptionAnalytics.digestKey) !== prepared.sysAdoptionAnalytics.digest);

    const hasAnyChange =
      Boolean(options.markSeedInitialized) ||
      lastChainDirty ||
      auditAnchorDirty ||
      adoptionDirty ||
      deletionPlan.length > 0 ||
      collectionDeletionPlan.length > 0 ||
      dirtyAutoProjects.length > 0 ||
      dirtyUsers.length > 0 ||
      dirtySessions.length > 0 ||
      dirtyWorkspaces.length > 0 ||
      dirtyProjects.length > 0 ||
      dirtyAgents.length > 0 ||
      dirtyApiKeys.length > 0 ||
      dirtyFacts.length > 0 ||
      dirtyEvidence.length > 0 ||
      dirtyDependencies.length > 0 ||
      dirtyPolicies.length > 0 ||
      dirtyApprovals.length > 0 ||
      dirtyAudits.length > 0 ||
      dirtyReceipts.length > 0 ||
      dirtyContracts.length > 0 ||
      dirtyContractExecs.length > 0 ||
      dirtyMandates.length > 0 ||
      dirtySubscriptions.length > 0 ||
      dirtyBillingHistory.length > 0 ||
      dirtyProcessedWebhooks.length > 0 ||
      dirtyCheckoutAttempts.length > 0 ||
      dirtyCollections.length > 0;

    if (!hasAnyChange) {
      return;
    }

    await this.executor.transaction(async (tx) => {
      // 1. Users
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_users (user_id, username, email, display_name, password_hash, role, tenant_id, auth_provider, created_at)
         SELECT user_id, username, email, display_name, password_hash, role, tenant_id, auth_provider, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[])
           AS t(user_id, username, email, display_name, password_hash, role, tenant_id, auth_provider, created_at)
         ON CONFLICT (user_id) DO UPDATE SET
           username = EXCLUDED.username,
           email = EXCLUDED.email,
           display_name = EXCLUDED.display_name,
           password_hash = EXCLUDED.password_hash,
           role = EXCLUDED.role,
           tenant_id = EXCLUDED.tenant_id,
           auth_provider = EXCLUDED.auth_provider`,
        dirtyUsers,
        9
      );

      // 2. Sessions
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_sessions (session_id, token_hash, user_id, username, display_name, role, tenant_id, auth_provider, created_at, expires_at, revoked)
         SELECT session_id, token_hash, user_id, username, display_name, role, tenant_id, auth_provider, created_at::timestamptz, expires_at::timestamptz, revoked::boolean
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[])
           AS t(session_id, token_hash, user_id, username, display_name, role, tenant_id, auth_provider, created_at, expires_at, revoked)
         ON CONFLICT (session_id) DO UPDATE SET
           revoked = EXCLUDED.revoked,
           expires_at = EXCLUDED.expires_at,
           role = EXCLUDED.role`,
        dirtySessions,
        11
      );

      // 3. Workspaces
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_workspaces (workspace_id, name, owner_uid, tenant_id, created_at)
         SELECT workspace_id, name, owner_uid, tenant_id, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[])
           AS t(workspace_id, name, owner_uid, tenant_id, created_at)
         ON CONFLICT (workspace_id) DO UPDATE SET name = EXCLUDED.name`,
        dirtyWorkspaces,
        5
      );

      // 4. Projects (plus any auto-provisioned FK parent projects)
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_projects (project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
         SELECT project_id, name, tenant_id, description, connectors::jsonb, rate_limit_per_minute::integer, active_agents::integer, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])
           AS t(project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
         ON CONFLICT (project_id) DO UPDATE SET
           name = EXCLUDED.name,
           description = EXCLUDED.description,
           connectors = EXCLUDED.connectors,
           rate_limit_per_minute = EXCLUDED.rate_limit_per_minute,
           active_agents = EXCLUDED.active_agents`,
        dirtyProjects,
        8
      );

      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_projects (project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
         SELECT project_id, name, tenant_id, description, connectors::jsonb, rate_limit_per_minute::integer, active_agents::integer, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])
           AS t(project_id, name, tenant_id, description, connectors, rate_limit_per_minute, active_agents, created_at)
         ON CONFLICT (project_id) DO NOTHING`,
        dirtyAutoProjects,
        8
      );

      // 5. Agents
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_agents (agent_id, project_id, tenant_id, name, framework, target_capability, target_resource, guardrail_mode, freshness_ttl_seconds, webhook_url, created_at, last_seen_at, last_evaluated_at, total_evaluations, blocked_evaluations, status, key_id)
         SELECT agent_id, project_id, tenant_id, name, framework, target_capability, target_resource, guardrail_mode, freshness_ttl_seconds::integer, webhook_url, created_at::timestamptz, last_seen_at::timestamptz, last_evaluated_at::timestamptz, total_evaluations::integer, blocked_evaluations::integer, status, key_id
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[])
           AS t(agent_id, project_id, tenant_id, name, framework, target_capability, target_resource, guardrail_mode, freshness_ttl_seconds, webhook_url, created_at, last_seen_at, last_evaluated_at, total_evaluations, blocked_evaluations, status, key_id)
         ON CONFLICT (agent_id) DO UPDATE SET
           name = EXCLUDED.name,
           framework = EXCLUDED.framework,
           target_capability = EXCLUDED.target_capability,
           target_resource = EXCLUDED.target_resource,
           guardrail_mode = EXCLUDED.guardrail_mode,
           freshness_ttl_seconds = EXCLUDED.freshness_ttl_seconds,
           webhook_url = EXCLUDED.webhook_url,
           last_seen_at = EXCLUDED.last_seen_at,
           last_evaluated_at = EXCLUDED.last_evaluated_at,
           total_evaluations = EXCLUDED.total_evaluations,
           blocked_evaluations = EXCLUDED.blocked_evaluations,
           status = EXCLUDED.status,
           key_id = EXCLUDED.key_id`,
        dirtyAgents,
        17
      );

      // 6. API Keys
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_api_keys (key_id, project_id, tenant_id, name, key_prefix, key_hash, created_at, is_active, scopes, last_used_at, rotated_from_key_id, revoked_at)
         SELECT key_id, project_id, tenant_id, name, key_prefix, key_hash, created_at::timestamptz, is_active::boolean, scopes::jsonb, last_used_at::timestamptz, rotated_from_key_id, revoked_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[])
           AS t(key_id, project_id, tenant_id, name, key_prefix, key_hash, created_at, is_active, scopes, last_used_at, rotated_from_key_id, revoked_at)
         ON CONFLICT (key_id) DO UPDATE SET
           name = EXCLUDED.name,
           is_active = EXCLUDED.is_active,
           scopes = EXCLUDED.scopes,
           last_used_at = EXCLUDED.last_used_at,
           rotated_from_key_id = EXCLUDED.rotated_from_key_id,
           revoked_at = EXCLUDED.revoked_at`,
        dirtyApiKeys,
        12
      );

      // 7. Facts
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_facts (fact_pk, tenant_id, entity_id, field_name, value, source, observed_at, version, state, evidence_id, ttl_seconds, field_fingerprint, risk_class, expires_at, change_timestamps, stability_score, source_event_id, source_sequence, event_time, previous_version, evidence_ids, evidence_hashes, provenance, conflict_status, invalidation_reason, updated_at)
         SELECT fact_pk, tenant_id, entity_id, field_name, value::jsonb, source, observed_at::timestamptz, version::integer, state, evidence_id, ttl_seconds::integer, field_fingerprint, risk_class, expires_at::timestamptz, change_timestamps::jsonb, stability_score::double precision, source_event_id, source_sequence::bigint, event_time::timestamptz, previous_version::integer, evidence_ids::jsonb, evidence_hashes::jsonb, provenance::jsonb, conflict_status, invalidation_reason, updated_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[], $20::text[], $21::text[], $22::text[], $23::text[], $24::text[], $25::text[], $26::text[])
           AS t(fact_pk, tenant_id, entity_id, field_name, value, source, observed_at, version, state, evidence_id, ttl_seconds, field_fingerprint, risk_class, expires_at, change_timestamps, stability_score, source_event_id, source_sequence, event_time, previous_version, evidence_ids, evidence_hashes, provenance, conflict_status, invalidation_reason, updated_at)
         ON CONFLICT (fact_pk) DO UPDATE SET
           value = EXCLUDED.value,
           source = EXCLUDED.source,
           observed_at = EXCLUDED.observed_at,
           version = EXCLUDED.version,
           state = EXCLUDED.state,
           evidence_id = EXCLUDED.evidence_id,
           ttl_seconds = EXCLUDED.ttl_seconds,
           field_fingerprint = EXCLUDED.field_fingerprint,
           risk_class = EXCLUDED.risk_class,
           expires_at = EXCLUDED.expires_at,
           change_timestamps = EXCLUDED.change_timestamps,
           stability_score = EXCLUDED.stability_score,
           source_event_id = EXCLUDED.source_event_id,
           source_sequence = EXCLUDED.source_sequence,
           event_time = EXCLUDED.event_time,
           previous_version = EXCLUDED.previous_version,
           evidence_ids = EXCLUDED.evidence_ids,
           evidence_hashes = EXCLUDED.evidence_hashes,
           provenance = EXCLUDED.provenance,
           conflict_status = EXCLUDED.conflict_status,
           invalidation_reason = EXCLUDED.invalidation_reason,
           updated_at = EXCLUDED.updated_at`,
        dirtyFacts,
        26
      );

      // 8. Append-Only Evidence
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_evidence (evidence_id, tenant_id, entity_id, field_name, raw_payload, source, observed_at, payload_hash, metadata)
         SELECT evidence_id, tenant_id, entity_id, field_name, raw_payload::jsonb, source, observed_at::timestamptz, payload_hash, metadata::jsonb
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[])
           AS t(evidence_id, tenant_id, entity_id, field_name, raw_payload, source, observed_at, payload_hash, metadata)
         ON CONFLICT (evidence_id) DO NOTHING`,
        dirtyEvidence,
        9
      );

      // 9. Dependencies
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_dependencies (dep_id, tenant_id, project_id, action_capability, required_fact_entity, required_fact_field, max_age_seconds, pinned_fact_version, dependency_version, required_evidence_hashes, created_at)
         SELECT dep_id, tenant_id, project_id, action_capability, required_fact_entity, required_fact_field, max_age_seconds::integer, pinned_fact_version::integer, dependency_version::integer, required_evidence_hashes::jsonb, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[])
           AS t(dep_id, tenant_id, project_id, action_capability, required_fact_entity, required_fact_field, max_age_seconds, pinned_fact_version, dependency_version, required_evidence_hashes, created_at)
         ON CONFLICT (dep_id) DO UPDATE SET
           action_capability = EXCLUDED.action_capability,
           required_fact_entity = EXCLUDED.required_fact_entity,
           required_fact_field = EXCLUDED.required_fact_field,
           max_age_seconds = EXCLUDED.max_age_seconds,
           pinned_fact_version = EXCLUDED.pinned_fact_version,
           dependency_version = EXCLUDED.dependency_version,
           required_evidence_hashes = EXCLUDED.required_evidence_hashes`,
        dirtyDependencies,
        11
      );

      // 10. Policies
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_policies (rule_id, tenant_id, name, description, capability_pattern, target_pattern, action_effect, rollout_mode, max_amount_usd, blocked_keywords, risk_level, is_active, is_custom, created_at)
         SELECT rule_id, tenant_id, name, description, capability_pattern, target_pattern, action_effect, rollout_mode, max_amount_usd::double precision, blocked_keywords::jsonb, risk_level, is_active::boolean, is_custom::boolean, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[])
           AS t(rule_id, tenant_id, name, description, capability_pattern, target_pattern, action_effect, rollout_mode, max_amount_usd, blocked_keywords, risk_level, is_active, is_custom, created_at)
         ON CONFLICT (rule_id) DO UPDATE SET
           name = EXCLUDED.name,
           description = EXCLUDED.description,
           capability_pattern = EXCLUDED.capability_pattern,
           target_pattern = EXCLUDED.target_pattern,
           action_effect = EXCLUDED.action_effect,
           rollout_mode = EXCLUDED.rollout_mode,
           max_amount_usd = EXCLUDED.max_amount_usd,
           blocked_keywords = EXCLUDED.blocked_keywords,
           risk_level = EXCLUDED.risk_level,
           is_active = EXCLUDED.is_active`,
        dirtyPolicies,
        14
      );

      // 11. Pending Approvals
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_pending_approvals (approval_id, tenant_id, action_id, agent_id, capability, target, command, reason, status, created_at, reviewer, entity_id, parameters, amount_usd, destination, action_digest, approval_digest, fact_refs, evidence_refs, policy_version_digest, contract_id, contract_version, delegation_id, delegation_chain, dependency_graph_version, expires_at, authorized_approver_role, authorized_approver_user_id, requested_by_user_id, requested_by_username, enforce_distinct_approver, reviewer_user_id, resolved_at, invalidated_reason, invalidated_at, consumed_at, consumed_execution_id)
         SELECT approval_id, tenant_id, action_id, agent_id, capability, target, command, reason, status, created_at::timestamptz, reviewer, entity_id, parameters::jsonb, amount_usd::double precision, destination, action_digest, approval_digest, fact_refs::jsonb, evidence_refs::jsonb, policy_version_digest, contract_id, contract_version, delegation_id, delegation_chain::jsonb, dependency_graph_version::integer, expires_at::timestamptz, authorized_approver_role, authorized_approver_user_id, requested_by_user_id, requested_by_username, enforce_distinct_approver::boolean, reviewer_user_id, resolved_at::timestamptz, invalidated_reason, invalidated_at::timestamptz, consumed_at::timestamptz, consumed_execution_id
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[], $20::text[], $21::text[], $22::text[], $23::text[], $24::text[], $25::text[], $26::text[], $27::text[], $28::text[], $29::text[], $30::text[], $31::text[], $32::text[], $33::text[], $34::text[], $35::text[], $36::text[], $37::text[])
           AS t(approval_id, tenant_id, action_id, agent_id, capability, target, command, reason, status, created_at, reviewer, entity_id, parameters, amount_usd, destination, action_digest, approval_digest, fact_refs, evidence_refs, policy_version_digest, contract_id, contract_version, delegation_id, delegation_chain, dependency_graph_version, expires_at, authorized_approver_role, authorized_approver_user_id, requested_by_user_id, requested_by_username, enforce_distinct_approver, reviewer_user_id, resolved_at, invalidated_reason, invalidated_at, consumed_at, consumed_execution_id)
         ON CONFLICT (approval_id) DO UPDATE SET
           status = EXCLUDED.status,
           reviewer = EXCLUDED.reviewer,
           reviewer_user_id = EXCLUDED.reviewer_user_id,
           resolved_at = EXCLUDED.resolved_at,
           invalidated_reason = EXCLUDED.invalidated_reason,
           invalidated_at = EXCLUDED.invalidated_at,
           consumed_at = EXCLUDED.consumed_at,
           consumed_execution_id = EXCLUDED.consumed_execution_id`,
        dirtyApprovals,
        37
      );

      // 12. Append-Only Audit Ledger (WITH ORDINALITY preserves chronological hash chain seq order)
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_audit_ledger (audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict, execution_status, recorded_at, is_demo)
         SELECT audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict::jsonb, execution_status, recorded_at::timestamptz, is_demo::boolean
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[])
           WITH ORDINALITY AS t(audit_id, action_id, agent_id, tenant_id, action_hash, previous_hash, verdict, execution_status, recorded_at, is_demo, ord)
         ORDER BY ord ASC
         ON CONFLICT (audit_id) DO NOTHING`,
        dirtyAudits,
        10
      );

      // 13. Append-Only Decision Receipts (WITH ORDINALITY preserves chronological seq order)
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_receipts (receipt_id, action_id, tenant_id, timestamp, status, action, agent_id, entity_id, relevant_facts, evidence, dependency, matched_policies, verdict, audit_ref, redacted, shareable_token, is_demo, proof, certificate_ref, historical_snapshot)
         SELECT receipt_id, action_id, tenant_id, timestamp::timestamptz, status, action::jsonb, agent_id, entity_id, relevant_facts::jsonb, evidence::jsonb, dependency::jsonb, matched_policies::jsonb, verdict::jsonb, audit_ref::jsonb, redacted::boolean, shareable_token, is_demo::boolean, proof::jsonb, certificate_ref::jsonb, historical_snapshot::jsonb
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[], $20::text[])
           WITH ORDINALITY AS t(receipt_id, action_id, tenant_id, timestamp, status, action, agent_id, entity_id, relevant_facts, evidence, dependency, matched_policies, verdict, audit_ref, redacted, shareable_token, is_demo, proof, certificate_ref, historical_snapshot, ord)
         ORDER BY ord ASC
         ON CONFLICT (receipt_id) DO NOTHING`,
        dirtyReceipts,
        20
      );

      // 14. Contracts
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_contracts (contract_id, tenant_id, agent_id, name, description, action_capability, target_resource, permitted_scope, required_evidence_fields, applicable_invariants, expires_at, auth_limit, compensation_supported, compensation_capability, status, metadata, created_at)
         SELECT contract_id, tenant_id, agent_id, name, description, action_capability, target_resource, permitted_scope::jsonb, required_evidence_fields::jsonb, applicable_invariants::jsonb, expires_at::timestamptz, auth_limit::jsonb, compensation_supported::boolean, compensation_capability, status, metadata::jsonb, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[])
           AS t(contract_id, tenant_id, agent_id, name, description, action_capability, target_resource, permitted_scope, required_evidence_fields, applicable_invariants, expires_at, auth_limit, compensation_supported, compensation_capability, status, metadata, created_at)
         ON CONFLICT (contract_id) DO UPDATE SET
           auth_limit = EXCLUDED.auth_limit,
           status = EXCLUDED.status,
           expires_at = EXCLUDED.expires_at,
           metadata = EXCLUDED.metadata`,
        dirtyContracts,
        17
      );

      // 15. Contract Executions
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_contract_executions (execution_id, contract_id, tenant_id, idempotency_key, agent_id, capability, target, target_resource, command, parameters, state, external_status_verified, external_check_status, compensation_supported, result_evidence, metadata, created_at, updated_at)
         SELECT execution_id, contract_id, tenant_id, idempotency_key, agent_id, capability, target, target_resource, command, parameters::jsonb, state, external_status_verified::boolean, external_check_status, compensation_supported::boolean, result_evidence::jsonb, metadata::jsonb, created_at::timestamptz, updated_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[])
           AS t(execution_id, contract_id, tenant_id, idempotency_key, agent_id, capability, target, target_resource, command, parameters, state, external_status_verified, external_check_status, compensation_supported, result_evidence, metadata, created_at, updated_at)
         ON CONFLICT (execution_id) DO UPDATE SET
           state = EXCLUDED.state,
           external_status_verified = EXCLUDED.external_status_verified,
           external_check_status = EXCLUDED.external_check_status,
           result_evidence = EXCLUDED.result_evidence,
           metadata = EXCLUDED.metadata,
           updated_at = EXCLUDED.updated_at`,
        dirtyContractExecs,
        18
      );

      // 16. Mandates
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_mandates (mandate_id, tenant_id, agent_id, name, principal, allowed_actions, allowed_resources, spending_limits, merchant_restrictions, destination_restrictions, time_limit, status, signature, created_at)
         SELECT mandate_id, tenant_id, agent_id, name, principal::jsonb, allowed_actions::jsonb, allowed_resources::jsonb, spending_limits::jsonb, merchant_restrictions::jsonb, destination_restrictions::jsonb, time_limit::jsonb, status, signature, created_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[])
           AS t(mandate_id, tenant_id, agent_id, name, principal, allowed_actions, allowed_resources, spending_limits, merchant_restrictions, destination_restrictions, time_limit, status, signature, created_at)
         ON CONFLICT (mandate_id) DO UPDATE SET
           spending_limits = EXCLUDED.spending_limits,
           status = EXCLUDED.status`,
        dirtyMandates,
        14
      );

      // 17. Subscriptions
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_subscriptions (subscription_id, tenant_id, user_id, plan_key, plan_tier, billing_cycle, status, whop_membership_id, whop_payment_id, whop_plan_id, whop_checkout_id, manage_url, current_period_start, current_period_end, cancel_at_period_end, last_event_timestamp_ms, last_event_id, created_at, updated_at)
         SELECT subscription_id, tenant_id, user_id, plan_key, plan_tier, billing_cycle, status, whop_membership_id, whop_payment_id, whop_plan_id, whop_checkout_id, manage_url, current_period_start::timestamptz, current_period_end::timestamptz, cancel_at_period_end::boolean, last_event_timestamp_ms::bigint, last_event_id, created_at::timestamptz, updated_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[], $19::text[])
           AS t(subscription_id, tenant_id, user_id, plan_key, plan_tier, billing_cycle, status, whop_membership_id, whop_payment_id, whop_plan_id, whop_checkout_id, manage_url, current_period_start, current_period_end, cancel_at_period_end, last_event_timestamp_ms, last_event_id, created_at, updated_at)
         ON CONFLICT (subscription_id) DO UPDATE SET
           plan_key = EXCLUDED.plan_key,
           plan_tier = EXCLUDED.plan_tier,
           billing_cycle = EXCLUDED.billing_cycle,
           status = EXCLUDED.status,
           whop_membership_id = EXCLUDED.whop_membership_id,
           whop_payment_id = EXCLUDED.whop_payment_id,
           whop_plan_id = EXCLUDED.whop_plan_id,
           whop_checkout_id = EXCLUDED.whop_checkout_id,
           manage_url = EXCLUDED.manage_url,
           current_period_start = EXCLUDED.current_period_start,
           current_period_end = EXCLUDED.current_period_end,
           cancel_at_period_end = EXCLUDED.cancel_at_period_end,
           last_event_timestamp_ms = EXCLUDED.last_event_timestamp_ms,
           last_event_id = EXCLUDED.last_event_id,
           updated_at = EXCLUDED.updated_at`,
        dirtySubscriptions,
        19
      );

      // 18. Append-Only Billing History
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_billing_history (history_id, event_id, webhook_id, event_type, tenant_id, user_id, plan_id, plan_tier, billing_cycle, amount_usd, currency, status, membership_id, payment_id, checkout_id, occurred_at, processed_at, summary)
         SELECT history_id, event_id, webhook_id, event_type, tenant_id, user_id, plan_id, plan_tier, billing_cycle, amount_usd::double precision, currency, status, membership_id, payment_id, checkout_id, occurred_at::timestamptz, processed_at::timestamptz, summary
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], $17::text[], $18::text[])
           AS t(history_id, event_id, webhook_id, event_type, tenant_id, user_id, plan_id, plan_tier, billing_cycle, amount_usd, currency, status, membership_id, payment_id, checkout_id, occurred_at, processed_at, summary)
         ON CONFLICT (history_id) DO NOTHING`,
        dirtyBillingHistory,
        18
      );

      // 19. Append-Only Processed Webhooks
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_processed_webhooks (dedup_key, webhook_id, event_id, event_type, tenant_id, occurred_at_ms, processed_at, outcome)
         SELECT dedup_key, webhook_id, event_id, event_type, tenant_id, occurred_at_ms::bigint, processed_at::timestamptz, outcome
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[])
           AS t(dedup_key, webhook_id, event_id, event_type, tenant_id, occurred_at_ms, processed_at, outcome)
         ON CONFLICT (dedup_key) DO NOTHING`,
        dirtyProcessedWebhooks,
        8
      );

      // 20. Checkout Attempts
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_checkout_attempts (checkout_id, tenant_id, user_id, plan_key, whop_plan_id, purchase_url, status, sandbox, created_at, completed_at)
         SELECT checkout_id, tenant_id, user_id, plan_key, whop_plan_id, purchase_url, status, sandbox::boolean, created_at::timestamptz, completed_at::timestamptz
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[])
           AS t(checkout_id, tenant_id, user_id, plan_key, whop_plan_id, purchase_url, status, sandbox, created_at, completed_at)
         ON CONFLICT (checkout_id) DO UPDATE SET
           status = EXCLUDED.status,
           completed_at = EXCLUDED.completed_at`,
        dirtyCheckoutAttempts,
        10
      );

      // 21. Extended Collections (all dirty collection records across 80 collections in one batched UNNEST query)
      await executeUnnestBatch(
        tx,
        `INSERT INTO cck_collection_records (collection_name, record_id, tenant_id, is_global, sort_order, payload, updated_at)
         SELECT collection_name, record_id, tenant_id, is_global::boolean, sort_order::integer, payload::jsonb, NOW()
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])
           AS t(collection_name, record_id, tenant_id, is_global, sort_order, payload)
         ON CONFLICT (collection_name, record_id) DO UPDATE SET
           tenant_id = EXCLUDED.tenant_id,
           is_global = EXCLUDED.is_global,
           sort_order = EXCLUDED.sort_order,
           payload = EXCLUDED.payload,
           updated_at = NOW()`,
        dirtyCollections,
        6
      );

      // Explicit diff-only deletions on mutable tables (NEVER delete append-only tables!)
      for (const del of deletionPlan) {
        await tx.query(`DELETE FROM ${del.table} WHERE ${del.pkCol} = ANY($1::text[])`, [del.removed]);
      }
      for (const cdel of collectionDeletionPlan) {
        await tx.query(
          'DELETE FROM cck_collection_records WHERE collection_name = $1 AND record_id = ANY($2::text[])',
          [cdel.collName, cdel.removed]
        );
      }

      // System state + atomic revision counter
      if (lastChainDirty) {
        await tx.query(
          `INSERT INTO cck_system_state (state_key, state_value, updated_at)
           VALUES ('last_chain_hash', $1::jsonb, NOW())
           ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = NOW()`,
          [prepared.sysLastChainHash.serialized]
        );
      }
      if (auditAnchorDirty && prepared.sysAuditAnchor) {
        await tx.query(
          `INSERT INTO cck_system_state (state_key, state_value, updated_at)
           VALUES ('audit_chain_anchor', $1::jsonb, NOW())
           ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = NOW()`,
          [prepared.sysAuditAnchor.serialized]
        );
      }
      if (adoptionDirty && prepared.sysAdoptionAnalytics) {
        await tx.query(
          `INSERT INTO cck_system_state (state_key, state_value, updated_at)
           VALUES ('adoption_analytics', $1::jsonb, NOW())
           ON CONFLICT (state_key) DO UPDATE SET state_value = EXCLUDED.state_value, updated_at = NOW()`,
          [prepared.sysAdoptionAnalytics.serialized]
        );
      }
      if (options.markSeedInitialized) {
        await tx.query(
          `INSERT INTO cck_system_state (state_key, state_value, updated_at)
           VALUES ('seed_initialized', 'true'::jsonb, NOW())
           ON CONFLICT (state_key) DO UPDATE SET state_value = 'true'::jsonb, updated_at = NOW()`
        );
      }

      const revRes = await tx.query<{ state_value: unknown }>(
        `INSERT INTO cck_system_state (state_key, state_value, updated_at)
         VALUES ('state_revision', '1'::jsonb, NOW())
         ON CONFLICT (state_key) DO UPDATE SET
           state_value = to_jsonb((COALESCE((cck_system_state.state_value #>> '{}')::bigint, 0) + 1)),
           updated_at = NOW()
         RETURNING state_value`
      );
      this.localRevision = Number(parseJsonValue<number>(revRes.rows[0]?.state_value, this.localRevision + 1)) || this.localRevision + 1;
    });

    this.knownKeys = nextKeys;
    this.persistedDigests = digests;
  }

  public async getTableCounts(): Promise<Record<string, number>> {
    const tables: Array<[string, string]> = [
      ['users', 'cck_users'],
      ['sessions', 'cck_sessions'],
      ['workspaces', 'cck_workspaces'],
      ['projects', 'cck_projects'],
      ['agents', 'cck_agents'],
      ['apiKeys', 'cck_api_keys'],
      ['facts', 'cck_facts'],
      ['evidenceList', 'cck_evidence'],
      ['dependencies', 'cck_dependencies'],
      ['policies', 'cck_policies'],
      ['pendingApprovals', 'cck_pending_approvals'],
      ['auditLedger', 'cck_audit_ledger'],
      ['receipts', 'cck_receipts'],
      ['contracts', 'cck_contracts'],
      ['contractExecutions', 'cck_contract_executions'],
      ['mandates', 'cck_mandates'],
      ['subscriptions', 'cck_subscriptions'],
      ['billingHistory', 'cck_billing_history'],
      ['processedWebhooks', 'cck_processed_webhooks'],
      ['checkoutAttempts', 'cck_checkout_attempts'],
    ];

    const counts: Record<string, number> = {};
    for (const [label, table] of tables) {
      const res = await this.executor.query<{ cnt: number }>(`SELECT COUNT(*)::integer AS cnt FROM ${table}`);
      counts[label] = Number(res.rows[0]?.cnt || 0);
    }
    const extRes = await this.executor.query<{ collection_name: string; cnt: number }>(
      'SELECT collection_name, COUNT(*)::integer AS cnt FROM cck_collection_records GROUP BY collection_name'
    );
    const extMap = new Map<string, number>(extRes.rows.map((r) => [r.collection_name, Number(r.cnt || 0)]));
    for (const coll of EXTENDED_COLLECTION_KEYS) {
      counts[coll] = extMap.get(coll) || 0;
    }
    return counts;
  }

  public async reconcileAgainstSnapshot(snapshot: GenericCCKState): Promise<ReconciliationReport> {
    const dbCounts = await this.getTableCounts();
    const schemaVersion = await this.getCurrentSchemaVersion();
    const collections: ReconciliationCollectionDiff[] = [];
    let totalSource = 0;
    let totalTarget = 0;
    let allMatched = true;

    const trackedKeys = [
      'users',
      'sessions',
      'workspaces',
      'projects',
      'agents',
      'apiKeys',
      'facts',
      'evidenceList',
      'dependencies',
      'policies',
      'pendingApprovals',
      'auditLedger',
      'receipts',
      'contracts',
      'contractExecutions',
      'mandates',
      'subscriptions',
      'billingHistory',
      'processedWebhooks',
      'checkoutAttempts',
      ...EXTENDED_COLLECTION_KEYS,
    ];

    for (const key of trackedKeys) {
      const srcCnt = Array.isArray(snapshot[key]) ? snapshot[key].length : 0;
      const tgtCnt = dbCounts[key] || 0;
      totalSource += srcCnt;
      totalTarget += tgtCnt;
      const matched = tgtCnt >= srcCnt;
      if (!matched) allMatched = false;
      collections.push({
        collection: key,
        source_count: srcCnt,
        target_count: tgtCnt,
        matched,
      });
    }

    // Tenant ownership integrity check across projects, agents, and API keys
    const ownershipErrors: string[] = [];
    const orphanAgents = await this.executor.query<{ agent_id: string }>(
      `SELECT a.agent_id
       FROM cck_agents a
       LEFT JOIN cck_projects p ON a.project_id = p.project_id
       WHERE p.project_id IS NULL OR (p.tenant_id <> a.tenant_id)`
    );
    for (const row of orphanAgents.rows) {
      ownershipErrors.push(`Agent ${row.agent_id} references missing or cross-tenant project.`);
    }

    const orphanKeys = await this.executor.query<{ key_id: string }>(
      `SELECT k.key_id
       FROM cck_api_keys k
       LEFT JOIN cck_projects p ON k.project_id = p.project_id
       WHERE p.project_id IS NULL OR (p.tenant_id <> k.tenant_id)`
    );
    for (const row of orphanKeys.rows) {
      ownershipErrors.push(`API key ${row.key_id} references missing or cross-tenant project.`);
    }

    // Audit hash chain verification directly from PostgreSQL rows (oldest -> newest)
    const auditRows = await this.executor.query<{
      audit_id: string;
      action_id: string;
      agent_id: string;
      action_hash: string;
      previous_hash: string;
      verdict: unknown;
      recorded_at: string;
    }>('SELECT audit_id, action_id, agent_id, action_hash, previous_hash, verdict, recorded_at FROM cck_audit_ledger ORDER BY seq ASC');

    let expectedPrev = '0'.repeat(64);
    let chainOk = true;
    for (const row of auditRows.rows) {
      if (row.previous_hash !== expectedPrev) {
        chainOk = false;
        break;
      }
      const verdict = parseJsonValue<{ decision?: string; risk_score?: number }>(row.verdict, {});
      const iso = toIsoOrNow(row.recorded_at);
      const rawData = `${row.previous_hash}|${row.audit_id}|${row.action_id}|${row.agent_id}|${verdict.decision}|${verdict.risk_score}|${iso}`;
      const recomputed = crypto.createHash('sha256').update(rawData).digest('hex');
      if (recomputed !== row.action_hash) {
        chainOk = false;
        break;
      }
      expectedPrev = row.action_hash;
    }

    return {
      verified: allMatched && ownershipErrors.length === 0 && chainOk && schemaVersion >= 2,
      schema_version: schemaVersion,
      total_source_records: totalSource,
      total_target_records: totalTarget,
      collections,
      ownership_integrity_ok: ownershipErrors.length === 0,
      ownership_errors: ownershipErrors,
      audit_chain_verified: chainOk,
      missing_or_unrecoverable_collections: [],
    };
  }

  /**
   * Atomically claims a webhook delivery ID inside cck_processed_webhooks with
   * explicit state-machine semantics (processing -> finalized outcome).
   * - First delivery inserts outcome='processing' (never prematurely 'applied').
   * - Completed deliveries (applied, ignored_*, unmatched_tenant, rejected_invalid_event)
   *   are never reclaimed.
   * - Concurrent deliveries seeing an active 'processing' lease are not reclaimed.
   * - Crashed/stalled 'processing' rows older than staleLockSeconds or rows marked
   *   'failed_retryable' are safely reclaimed for controlled retry.
   */
  async claimProcessedWebhook(record: {
    dedup_key: string;
    webhook_id: string;
    event_id: string;
    event_type: string;
    tenant_id?: string | null;
    occurred_at_ms?: number;
    processed_at?: string;
    outcome?: string;
    staleLockSeconds?: number;
  }): Promise<{ claimed: boolean; existingOutcome?: string }> {
    const staleLockSeconds = Math.max(1, Math.floor(record.staleLockSeconds ?? 300));
    const claimTs = record.processed_at || new Date().toISOString();
    const res = await this.executor.query<{ dedup_key: string }>(
      `INSERT INTO cck_processed_webhooks (dedup_key, webhook_id, event_id, event_type, tenant_id, occurred_at_ms, processed_at, outcome)
       VALUES ($1, $2, $3, $4, $5, $6::bigint, $7::timestamptz, $8)
       ON CONFLICT (dedup_key) DO UPDATE
         SET processed_at = EXCLUDED.processed_at,
             outcome = EXCLUDED.outcome,
             tenant_id = COALESCE(EXCLUDED.tenant_id, cck_processed_webhooks.tenant_id)
       WHERE cck_processed_webhooks.outcome = 'failed_retryable'
          OR (
            cck_processed_webhooks.outcome = 'processing'
            AND cck_processed_webhooks.processed_at < ($7::timestamptz - make_interval(secs => $9::double precision))
          )
       RETURNING dedup_key`,
      [
        record.dedup_key,
        record.webhook_id,
        record.event_id,
        record.event_type,
        record.tenant_id ?? null,
        Number(record.occurred_at_ms ?? Date.now()),
        claimTs,
        record.outcome || 'processing',
        staleLockSeconds,
      ],
    );
    if (res.rows.length > 0) {
      return { claimed: true };
    }
    const existing = await this.executor.query<{ outcome: string }>(
      `SELECT outcome FROM cck_processed_webhooks WHERE dedup_key = $1`,
      [record.dedup_key],
    );
    return {
      claimed: false,
      existingOutcome: existing.rows[0]?.outcome,
    };
  }

  /**
   * Finalizes a claimed webhook row with its true processing outcome after
   * business validation and state transitions succeed or fail.
   */
  async finalizeProcessedWebhook(record: {
    dedup_key: string;
    outcome: string;
    tenant_id?: string | null;
    processed_at?: string;
  }): Promise<void> {
    await this.executor.query(
      `UPDATE cck_processed_webhooks
          SET outcome = $2,
              tenant_id = COALESCE($3, tenant_id),
              processed_at = $4::timestamptz
        WHERE dedup_key = $1`,
      [
        record.dedup_key,
        record.outcome,
        record.tenant_id ?? null,
        record.processed_at || new Date().toISOString(),
      ],
    );
  }

  /**
   * Acquires a transaction-scoped PostgreSQL advisory lock (Supavisor :6543 safe).
   * Automatically releases on commit/rollback with zero risk of leaked session locks.
   * For single-process embedded PGlite, delegates directly to avoid re-entrant deadlocks.
   */
  async withAdvisoryLock<T>(lockKey: string, fn: () => Promise<T> | T): Promise<T> {
    if (this.executor.kind === 'pglite') {
      return await fn();
    }
    return this.executor.transaction(async (tx) => {
      await tx.query('SELECT pg_advisory_xact_lock(hashtext($1)::bigint)', [lockKey]);
      return await fn();
    });
  }
}
