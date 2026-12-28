import crypto from 'crypto';
import { WhopClient, WhopEnvironment } from '@whop/sdk';
import { unwrapWebhook, WebhookVerificationError } from '@whop/sdk/helpers';
import { sanitizeAllowedOriginStrict } from '../server/audit_remediation_helpers.ts';

export type PlanKey = 'free' | 'pro_monthly';
export type PlanTier = 'free' | 'pro';
export type BillingCycle = 'none' | 'monthly';

export type SubscriptionStatus =
  | 'free_active'
  | 'pending_checkout'
  | 'active'
  | 'trialing'
  | 'past_due'
  | 'canceled_at_period_end'
  | 'canceled'
  | 'expired';

export const BILLING_SCOPE = 'organization' as const;
export const FREE_MAX_ORGANIZATIONS = 1;

export interface PlanQuotaLimits {
  max_organizations: number; // -1 = unlimited (new orgs start on Free unless upgraded)
  max_projects: number; // -1 = unlimited
  max_agents: number;
  max_custom_policies: number;
  max_simulation_runs: number;
  max_vault_secrets: number;
  max_alert_webhooks: number;
  max_team_members: number;
}

export const QUOTA_COUNTING_RULES: Record<keyof PlanQuotaLimits, {
  basis: 'active_resources' | 'retained_records' | 'owned_organizations';
  description: string;
  reclaim_action: string;
}> = {
  max_organizations: {
    basis: 'owned_organizations',
    description: 'Counts organizations owned by your account. Free accounts include 1 organization so Free quotas cannot be multiplied. Pro accounts may create additional isolated organizations; each additional organization starts on Free tier and requires its own $19/mo Pro subscription for Pro limits (no inherited Pro privileges).',
    reclaim_action: 'Upgrade to Pro ($19/mo per organization) to create additional isolated organizations or unlock Pro capacity on a secondary organization.',
  },
  max_projects: {
    basis: 'active_resources',
    description: 'Counts active projects inside this organization.',
    reclaim_action: 'Delete unused projects to free slots immediately.',
  },
  max_agents: {
    basis: 'active_resources',
    description: 'Counts registered AI agents inside this organization.',
    reclaim_action: 'Remove unused agents to free slots immediately.',
  },
  max_custom_policies: {
    basis: 'active_resources',
    description: 'Counts custom policies created in this organization (built-in policies never count).',
    reclaim_action: 'Delete unused custom policies to free slots immediately.',
  },
  max_simulation_runs: {
    basis: 'retained_records',
    description: 'Counts non-archived pre-flight simulation runs retained in this organization.',
    reclaim_action: 'Archive or remove old simulation runs to free slots immediately without affecting audit logs or receipts.',
  },
  max_vault_secrets: {
    basis: 'active_resources',
    description: 'Counts active (non-revoked) vault secrets in this organization.',
    reclaim_action: 'Revoke unused secrets to free slots immediately while preserving their access audit trail.',
  },
  max_alert_webhooks: {
    basis: 'active_resources',
    description: 'Counts active (enabled) alert webhook subscriptions in this organization.',
    reclaim_action: 'Pause or delete unused webhooks to free slots immediately without deleting delivery history.',
  },
  max_team_members: {
    basis: 'active_resources',
    description: 'Counts active members plus pending unexpired invitations in this organization.',
    reclaim_action: 'Revoke pending invitations or remove inactive members to free seats immediately.',
  },
};

export interface PlanDefinition {
  plan_key: PlanKey;
  plan_tier: PlanTier;
  billing_scope: typeof BILLING_SCOPE;
  name: string;
  tagline: string;
  price_usd: number;
  billing_cycle: BillingCycle;
  interval_label: string;
  savings_note?: string;
  limits: PlanQuotaLimits;
  highlights: string[];
  pro_features: {
    compliance_bundle_export: boolean;
    batch_simulations: boolean;
    policy_batch_validate: boolean;
    unlimited_quotas: boolean;
  };
}

export const PLAN_CATALOG: Record<PlanKey, PlanDefinition> = {
  free: {
    plan_key: 'free',
    plan_tier: 'free',
    billing_scope: BILLING_SCOPE,
    name: 'Free',
    tagline: 'Core Fail-Closed Action Gate & Decision Integrity for solo builders (1 organization)',
    price_usd: 0,
    billing_cycle: 'none',
    interval_label: 'Forever free',
    limits: {
      max_organizations: FREE_MAX_ORGANIZATIONS,
      max_projects: 3,
      max_agents: 4,
      max_custom_policies: 5,
      max_simulation_runs: 3,
      max_vault_secrets: 3,
      max_alert_webhooks: 2,
      max_team_members: 3,
    },
    highlights: [
      '1 isolated organization included (prevents accidental quota multiplication)',
      'Unlimited Fail-Closed Action Gate evaluations',
      'Fact Registry, Evidence & Dependency Graph',
      'Cryptographic SHA-256 Audit Ledger & Decision Receipts',
      'Up to 3 Projects, 4 Agents, 5 Custom Policies & 3 Team Members',
    ],
    pro_features: {
      compliance_bundle_export: false,
      batch_simulations: false,
      policy_batch_validate: false,
      unlimited_quotas: false,
    },
  },
  pro_monthly: {
    plan_key: 'pro_monthly',
    plan_tier: 'pro',
    billing_scope: BILLING_SCOPE,
    name: 'Pro Monthly',
    tagline: 'Unlimited capacity, Compliance Bundles & Batch Verification per subscribed organization',
    price_usd: 19,
    billing_cycle: 'monthly',
    interval_label: '$19 / month per organization',
    limits: {
      max_organizations: -1,
      max_projects: -1,
      max_agents: -1,
      max_custom_policies: -1,
      max_simulation_runs: -1,
      max_vault_secrets: -1,
      max_alert_webhooks: -1,
      max_team_members: -1,
    },
    highlights: [
      'Applies strictly to the subscribed organization ($19/month per org)',
      'Everything in Free + Unlimited Projects, Agents & Policies',
      'Unlimited Active Vault Secrets, Webhooks & Preflight Runs',
      'Signed Enterprise Compliance Export Bundle (SOC2 / ISO-ready)',
      'Batch Counterfactual Stress Matrix & Policy Rollout Dry-Run Validator',
    ],
    pro_features: {
      compliance_bundle_export: true,
      batch_simulations: true,
      policy_batch_validate: true,
      unlimited_quotas: true,
    },
  },
};

export interface TenantSubscriptionRecord {
  subscription_id: string;
  tenant_id: string;
  user_id: string;
  plan_key: PlanKey;
  plan_tier: PlanTier;
  billing_cycle: BillingCycle;
  status: SubscriptionStatus;
  whop_membership_id?: string;
  whop_payment_id?: string;
  whop_plan_id?: string;
  whop_checkout_id?: string;
  manage_url?: string | null;
  current_period_start?: string | null;
  current_period_end?: string | null;
  cancel_at_period_end: boolean;
  last_event_timestamp_ms: number;
  last_event_id?: string;
  updated_at: string;
  created_at: string;
}

export interface BillingHistoryRecord {
  history_id: string;
  event_id: string;
  webhook_id?: string;
  event_type: string;
  tenant_id: string;
  user_id?: string;
  plan_id?: string;
  plan_tier: PlanTier;
  billing_cycle: BillingCycle;
  amount_usd?: number;
  currency: string;
  status: string;
  membership_id?: string;
  payment_id?: string;
  checkout_id?: string;
  occurred_at: string;
  processed_at: string;
  summary: string;
}

export interface ProcessedWebhookRecord {
  dedup_key: string;
  webhook_id: string;
  event_id: string;
  event_type: string;
  tenant_id?: string;
  occurred_at_ms: number;
  processed_at: string;
  outcome:
    | 'processing'
    | 'applied'
    | 'ignored_duplicate'
    | 'ignored_stale_order'
    | 'unmatched_tenant'
    | 'ignored_unrecognized_plan'
    | 'rejected_invalid_event'
    | 'failed_retryable';
}

export interface CheckoutAttemptRecord {
  checkout_id: string;
  tenant_id: string;
  user_id: string;
  plan_key: 'pro_monthly';
  whop_plan_id: string;
  purchase_url: string;
  status: 'created' | 'completed' | 'abandoned';
  sandbox: boolean;
  created_at: string;
  completed_at?: string;
}

export interface WhopRuntimeConfig {
  companyApiKey: string;
  webhookSecret: string;
  proMonthlyPlanId: string;
  sandbox: boolean;
  appUrl: string;
}

export interface BillingStoreSlice {
  subscriptions: TenantSubscriptionRecord[];
  billingHistory: BillingHistoryRecord[];
  processedWebhooks: ProcessedWebhookRecord[];
  checkoutAttempts: CheckoutAttemptRecord[];
  organizations?: Array<{ tenant_id: string; owner_user_id?: string }>;
  projects: Array<{ tenant_id: string }>;
  agents: Array<{ tenant_id: string }>;
  policies: Array<{ tenant_id?: string; is_custom?: boolean }>;
  simulationRuns: Array<{ tenant_id: string; archived?: boolean }>;
  vaultSecrets: Array<{ tenant_id: string; revoked?: boolean }>;
  alertWebhooks: Array<{ tenant_id: string; is_active?: boolean }>;
  users: Array<{ tenant_id: string }>;
  teamInvitations?: Array<{ tenant_id: string; status?: string; expires_at?: string }>;
}

export type QuotaMetric = keyof PlanQuotaLimits;

export interface TenantUsageSnapshot {
  organizations: number;
  projects: number;
  agents: number;
  custom_policies: number;
  simulation_runs: number;
  vault_secrets: number;
  alert_webhooks: number;
  team_members: number;
}

export type QuotaWarningLevel = 'WARNING_80' | 'NEAR_LIMIT' | 'LIMIT_REACHED';

export interface QuotaWarningItem {
  metric: QuotaMetric;
  label: string;
  current: number;
  limit: number;
  percent: number;
  level: QuotaWarningLevel;
  message: string;
}

export interface TenantEntitlementsSummary {
  tenant_id: string;
  billing_scope: typeof BILLING_SCOPE;
  free_max_organizations: number;
  account_has_pro?: boolean;
  secondary_free_org_policy?: 'independent_org_billing_no_inherited_pro';
  plan_key: PlanKey;
  plan_tier: PlanTier;
  billing_cycle: BillingCycle;
  status: SubscriptionStatus;
  is_pro: boolean;
  action_gate_fail_closed: true;
  limits: PlanQuotaLimits;
  usage: TenantUsageSnapshot;
  quota_counting_rules: typeof QUOTA_COUNTING_RULES;
  quota_warnings: QuotaWarningItem[];
  pro_features: PlanDefinition['pro_features'];
  cancel_at_period_end: boolean;
  current_period_start?: string | null;
  current_period_end?: string | null;
  whop_membership_id?: string;
  manage_url?: string | null;
  quota_reset_policy: 'capacity_active_counts';
  in_grace_period: boolean;
  grace_period_ends_at: string | null;
  access_expires_at: string | null;
  expiry_note: string;
}

export function getWhopRuntimeConfig(env: NodeJS.ProcessEnv = process.env): WhopRuntimeConfig {
  const isPlaceholder = (val?: string) => {
    const clean = (val || '').trim();
    if (!clean) return true;
    return (
      clean.startsWith('MY_WHOP_') ||
      clean.startsWith('plan_YOUR_') ||
      clean === 'changeme' ||
      clean === 'placeholder'
    );
  };

  const sandboxRaw = (env.WHOP_SANDBOX || 'true').trim().toLowerCase();
  const sandbox = sandboxRaw !== 'false' && sandboxRaw !== '0' && sandboxRaw !== 'no';

  return {
    companyApiKey: isPlaceholder(env.WHOP_API_KEY) ? '' : env.WHOP_API_KEY!.trim(),
    webhookSecret: isPlaceholder(env.WHOP_WEBHOOK_SECRET) ? '' : env.WHOP_WEBHOOK_SECRET!.trim(),
    proMonthlyPlanId: isPlaceholder(env.WHOP_PRO_MONTHLY_PLAN_ID) ? '' : env.WHOP_PRO_MONTHLY_PLAN_ID!.trim(),
    sandbox,
    appUrl: isPlaceholder(env.APP_URL) ? 'http://localhost:3000' : env.APP_URL!.trim().replace(/\/+$/, ''),
  };
}

let lastWhopProviderStatus: {
  verified: 'UNKNOWN' | 'VERIFIED' | 'FAILED';
  checkedAt?: string;
  errorCode?: string;
} = { verified: 'UNKNOWN' };

export function recordWhopProviderOutcome(ok: boolean, errorCode?: string): void {
  lastWhopProviderStatus = {
    verified: ok ? 'VERIFIED' : 'FAILED',
    checkedAt: new Date().toISOString(),
    errorCode: ok ? undefined : errorCode,
  };
}

export function resetWhopProviderStatus(): void {
  lastWhopProviderStatus = { verified: 'UNKNOWN' };
}

export function getWhopConfigReadiness(config: WhopRuntimeConfig) {
  const monthly_plan_configured = Boolean(config.proMonthlyPlanId);
  const env_checkout_ready = Boolean(config.companyApiKey && monthly_plan_configured);
  const provider_auth_failed = lastWhopProviderStatus.verified === 'FAILED' && lastWhopProviderStatus.errorCode === 'WHOP_AUTH_FAILED';
  const checkout_ready = env_checkout_ready && !provider_auth_failed;
  const webhook_configured = Boolean(config.webhookSecret);
  const missing_env_vars: string[] = [];
  if (!config.companyApiKey) missing_env_vars.push('WHOP_API_KEY');
  if (!monthly_plan_configured) missing_env_vars.push('WHOP_PRO_MONTHLY_PLAN_ID');
  if (!webhook_configured) missing_env_vars.push('WHOP_WEBHOOK_SECRET');

  const config_status: 'READY' | 'PARTIAL_CONFIG' | 'CONFIG_REQUIRED' =
    checkout_ready && webhook_configured
      ? 'READY'
      : config.companyApiKey || monthly_plan_configured || webhook_configured
        ? 'PARTIAL_CONFIG'
        : 'CONFIG_REQUIRED';

  return {
    sandbox: config.sandbox,
    checkout_ready,
    monthly_plan_configured,
    webhook_configured,
    config_status,
    missing_env_vars,
    provider_verified: lastWhopProviderStatus.verified,
    ...(lastWhopProviderStatus.checkedAt ? { provider_last_checked_at: lastWhopProviderStatus.checkedAt } : {}),
    ...(lastWhopProviderStatus.errorCode ? { provider_last_error: lastWhopProviderStatus.errorCode } : {}),
  };
}

function formatWhopApiError(
  err: unknown,
  config: WhopRuntimeConfig,
  action: 'checkout' | 'cancel',
  _planKey?: 'pro_monthly',
): { statusCode: number; error: string; detail: string } {
  const errObj = (err && typeof err === 'object' ? err : {}) as {
    statusCode?: number;
    status?: number;
    message?: string;
    body?: { error?: { type?: string; message?: string }; message?: string };
  };
  const httpStatus = typeof errObj.statusCode === 'number' ? errObj.statusCode : typeof errObj.status === 'number' ? errObj.status : undefined;
  const bodyMsg = errObj.body?.error?.message || errObj.body?.message || '';
  const rawMessage = err instanceof Error ? err.message : String(err || '');
  const combined = `${rawMessage} ${bodyMsg}`.trim();
  const envLabel = config.sandbox ? 'Whop Sandbox (sandbox-api.whop.com)' : 'Whop Production (api.whop.com)';

  if (httpStatus === 401 || /status code:\s*401|unauthorized|authentication failed/i.test(combined)) {
    recordWhopProviderOutcome(false, 'WHOP_AUTH_FAILED');
    return {
      statusCode: 502,
      error: 'WHOP_AUTH_FAILED',
      detail: config.sandbox
        ? `${envLabel} rejected WHOP_API_KEY (401 Authentication failed). Because WHOP_SANDBOX=true, WHOP_API_KEY and Plan IDs must be created in Whop Sandbox (sandbox.whop.com). If you intended to use a live Production key from whop.com, set WHOP_SANDBOX=false with Production Plan IDs.`
        : `${envLabel} rejected WHOP_API_KEY (401 Authentication failed). Verify your live Company API key from whop.com has checkout/membership permissions and matches WHOP_SANDBOX=false.`,
    };
  }

  if (httpStatus === 404 || httpStatus === 422 || /not found|variant|plan/i.test(combined)) {
    const planVar = 'WHOP_PRO_MONTHLY_PLAN_ID';
    return {
      statusCode: 502,
      error: action === 'checkout' ? 'WHOP_CHECKOUT_ERROR' : 'WHOP_CANCEL_ERROR',
      detail: `${envLabel} rejected ${action === 'checkout' ? `checkout creation (${planVar})` : 'membership cancellation'} with HTTP ${httpStatus || 'error'}: verify the ID belongs to the same Whop company and ${config.sandbox ? 'Sandbox' : 'Production'} environment as WHOP_API_KEY. ${bodyMsg || rawMessage}`.trim(),
    };
  }

  const fallback = action === 'checkout' ? 'Failed to create Whop checkout session.' : 'Failed to cancel Whop membership.';
  return {
    statusCode: 502,
    error: action === 'checkout' ? 'WHOP_CHECKOUT_ERROR' : 'WHOP_CANCEL_ERROR',
    detail: rawMessage || bodyMsg || fallback,
  };
}

export function createWhopSdkClient(config: WhopRuntimeConfig, customFetch?: typeof fetch): WhopClient {
  return new WhopClient({
    token: config.companyApiKey,
    environment: config.sandbox ? WhopEnvironment.Sandbox : WhopEnvironment.Production,
    ...(customFetch ? { fetch: customFetch } : {}),
  });
}

export async function verifyWhopConnectivity(
  config: WhopRuntimeConfig,
  customFetch?: typeof fetch,
): Promise<{
  ok: boolean;
  http_status?: number;
  environment: 'sandbox' | 'production';
  error?: string;
  detail: string;
}> {
  const environment = config.sandbox ? 'sandbox' : 'production';
  const envLabel = config.sandbox ? 'Whop Sandbox (sandbox-api.whop.com)' : 'Whop Production (api.whop.com)';
  if (!config.companyApiKey) {
    return {
      ok: false,
      environment,
      error: 'WHOP_NOT_CONFIGURED',
      detail: 'WHOP_API_KEY is not configured.',
    };
  }
  const baseApi = config.sandbox ? WhopEnvironment.Sandbox.api : WhopEnvironment.Production.api;
  const fetchFn = customFetch || fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await fetchFn(`${baseApi}/memberships?first=1`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${config.companyApiKey}`,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });
    if (res.ok) {
      return {
        ok: true,
        http_status: res.status,
        environment,
        detail: `${envLabel} authenticated successfully (HTTP ${res.status}).`,
      };
    }
    if (res.status === 401 || res.status === 403) {
      return {
        ok: false,
        http_status: res.status,
        environment,
        error: 'WHOP_AUTH_FAILED',
        detail: config.sandbox
          ? `${envLabel} rejected WHOP_API_KEY (HTTP ${res.status}). If your key is from live whop.com, set WHOP_SANDBOX=false; otherwise generate a Sandbox key on sandbox.whop.com.`
          : `${envLabel} rejected WHOP_API_KEY (HTTP ${res.status}). Verify your live Company API key permissions and WHOP_SANDBOX=false.`,
      };
    }
    return {
      ok: false,
      http_status: res.status,
      environment,
      error: 'WHOP_PROBE_FAILED',
      detail: `${envLabel} returned HTTP ${res.status} during live connectivity check.`,
    };
  } catch (err) {
    return {
      ok: false,
      environment,
      error: 'WHOP_UNREACHABLE',
      detail: err instanceof Error && err.name === 'AbortError'
        ? `${envLabel} connectivity check timed out after 4s.`
        : `Unable to reach ${envLabel}.`,
    };
  } finally {
    clearTimeout(timer);
  }
}

export function computeTenantUsage(store: BillingStoreSlice, tenantId: string, nowMs = Date.now()): TenantUsageSnapshot {
  const orgRecord = Array.isArray(store.organizations)
    ? store.organizations.find((o) => o.tenant_id === tenantId)
    : undefined;
  const ownerUserId = orgRecord?.owner_user_id;
  const ownedOrgCount = Array.isArray(store.organizations)
    ? store.organizations.filter(
        (o) => o.tenant_id === tenantId || (ownerUserId && o.owner_user_id === ownerUserId)
      ).length
    : 1;
  const activeMembers = store.users.filter((u) => u.tenant_id === tenantId).length;
  const pendingInvites = Array.isArray(store.teamInvitations)
    ? store.teamInvitations.filter(
        (inv) =>
          inv.tenant_id === tenantId &&
          inv.status === 'pending' &&
          (!inv.expires_at || Date.parse(inv.expires_at) > nowMs)
      ).length
    : 0;
  return {
    organizations: Math.max(1, ownedOrgCount),
    projects: store.projects.filter((p) => p.tenant_id === tenantId).length,
    agents: store.agents.filter((a) => a.tenant_id === tenantId).length,
    custom_policies: store.policies.filter((p) => p.tenant_id === tenantId && p.is_custom).length,
    simulation_runs: store.simulationRuns.filter((s) => s.tenant_id === tenantId && !s.archived).length,
    vault_secrets: store.vaultSecrets.filter((s) => s.tenant_id === tenantId && !s.revoked).length,
    alert_webhooks: store.alertWebhooks.filter((w) => w.tenant_id === tenantId && w.is_active !== false).length,
    team_members: Math.max(1, activeMembers) + pendingInvites,
  };
}

export function isSubscriptionCurrentlyActive(sub: TenantSubscriptionRecord | undefined, nowMs = Date.now()): boolean {
  if (!sub || sub.plan_tier !== 'pro') return false;
  if (sub.status === 'active' || sub.status === 'trialing') {
    if (sub.current_period_end) {
      const endMs = Date.parse(sub.current_period_end);
      // Allow a brief buffer or exact active state when period hasn't lapsed; deactivated/expired webhooks still revoke immediately
      if (Number.isFinite(endMs) && endMs < nowMs - 86_400_000 * 3) {
        return false;
      }
    }
    return true;
  }
  if (sub.status === 'canceled_at_period_end') {
    if (!sub.current_period_end) return false;
    const endMs = Date.parse(sub.current_period_end);
    return Number.isFinite(endMs) && endMs > nowMs;
  }
  return false;
}

const QUOTA_METRIC_META: Array<{
  metric: QuotaMetric;
  usageKey: keyof TenantUsageSnapshot;
  label: string;
}> = [
  { metric: 'max_projects', usageKey: 'projects', label: 'Projects' },
  { metric: 'max_agents', usageKey: 'agents', label: 'Agents' },
  { metric: 'max_custom_policies', usageKey: 'custom_policies', label: 'Custom Policies' },
  { metric: 'max_simulation_runs', usageKey: 'simulation_runs', label: 'Simulation Runs' },
  { metric: 'max_vault_secrets', usageKey: 'vault_secrets', label: 'Vault Secrets' },
  { metric: 'max_alert_webhooks', usageKey: 'alert_webhooks', label: 'Alert Webhooks' },
  { metric: 'max_team_members', usageKey: 'team_members', label: 'Team Members' },
];

export function computeQuotaWarnings(
  limits: PlanQuotaLimits,
  usage: TenantUsageSnapshot,
  isPro: boolean,
): QuotaWarningItem[] {
  if (isPro) return [];
  const warnings: QuotaWarningItem[] = [];
  for (const item of QUOTA_METRIC_META) {
    const limit = limits[item.metric];
    if (limit <= 0) continue;
    const current = usage[item.usageKey];
    const ratio = current / limit;
    const percent = Math.min(100, Math.round(ratio * 100));
    if (current >= limit) {
      warnings.push({
        metric: item.metric,
        label: item.label,
        current,
        limit,
        percent: 100,
        level: 'LIMIT_REACHED',
        message: `${item.label} reached 100% of Free limit (${current}/${limit}). Creating additional ${item.label.toLowerCase()} requires CCK Pro.`,
      });
    } else if (ratio >= 0.9 || (limit >= 3 && limit - current === 1)) {
      warnings.push({
        metric: item.metric,
        label: item.label,
        current,
        limit,
        percent,
        level: 'NEAR_LIMIT',
        message: `${item.label} near Free limit (${current}/${limit}, ${percent}% used — ${limit - current} slot${limit - current === 1 ? '' : 's'} remaining).`,
      });
    } else if (ratio >= 0.8) {
      warnings.push({
        metric: item.metric,
        label: item.label,
        current,
        limit,
        percent,
        level: 'WARNING_80',
        message: `${item.label} at ${percent}% of Free quota (${current}/${limit}).`,
      });
    }
  }
  return warnings;
}

export function getTenantEntitlements(
  store: BillingStoreSlice,
  tenantId: string,
  nowMs = Date.now(),
): TenantEntitlementsSummary {
  const sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
  const proActive = isSubscriptionCurrentlyActive(sub, nowMs);

  let effectivePlanKey: PlanKey = 'free';
  if (proActive && sub) {
    effectivePlanKey = 'pro_monthly';
  }
  const def = PLAN_CATALOG[effectivePlanKey];
  const orgRec = Array.isArray(store.organizations)
    ? store.organizations.find((o) => o.tenant_id === tenantId)
    : undefined;
  const ownerUserId = orgRec?.owner_user_id;
  const accountHasPro =
    proActive ||
    Boolean(
      ownerUserId &&
        Array.isArray(store.organizations) &&
        store.organizations.some(
          (o) =>
            o.owner_user_id === ownerUserId &&
            o.tenant_id !== tenantId &&
            isSubscriptionCurrentlyActive(
              store.subscriptions.find((s) => s.tenant_id === o.tenant_id),
              nowMs,
            ),
        ),
    );
  const effectiveLimits: PlanQuotaLimits =
    !proActive && accountHasPro ? { ...def.limits, max_organizations: -1 } : def.limits;
  const usage = computeTenantUsage(store, tenantId, nowMs);
  const quota_warnings = computeQuotaWarnings(effectiveLimits, usage, proActive);

  const RENEWAL_GRACE_MS = 86_400_000 * 3;
  const endMs = sub?.current_period_end ? Date.parse(sub.current_period_end) : NaN;
  const hasValidEnd = Number.isFinite(endMs);
  const isRenewalGraceActive = Boolean(
    proActive &&
      sub &&
      (sub.status === 'active' || sub.status === 'trialing') &&
      hasValidEnd &&
      nowMs > endMs &&
      endMs >= nowMs - RENEWAL_GRACE_MS,
  );
  const grace_period_ends_at =
    sub && (sub.status === 'active' || sub.status === 'trialing') && hasValidEnd
      ? new Date(endMs + RENEWAL_GRACE_MS).toISOString()
      : null;

  let effectiveStatus: SubscriptionStatus = sub?.status || 'free_active';
  if (
    sub &&
    !proActive &&
    (sub.status === 'active' || sub.status === 'trialing' || sub.status === 'canceled_at_period_end')
  ) {
    effectiveStatus = 'expired';
  }

  let access_expires_at: string | null = null;
  let expiry_note =
    'Free quotas are active capacity counts (they do not reset monthly). Deleting unused records frees slots immediately, and Action Gate stays Fail-Closed.';
  if (proActive && sub) {
    if (sub.status === 'canceled_at_period_end') {
      access_expires_at = hasValidEnd ? sub.current_period_end! : null;
      expiry_note = access_expires_at
        ? `Pro access ends strictly at ${new Date(access_expires_at).toLocaleString()} (no renewal grace window). All workspace data stays preserved.`
        : 'Cancellation is scheduled for period end. All workspace data stays preserved on downgrade.';
    } else if (isRenewalGraceActive && grace_period_ends_at) {
      access_expires_at = grace_period_ends_at;
      expiry_note = `In 3-day renewal grace window while awaiting payment confirmation. Pro pauses at ${new Date(grace_period_ends_at).toLocaleString()} if unpaid.`;
    } else if (hasValidEnd) {
      access_expires_at = sub.current_period_end!;
      expiry_note = `Pro renews on ${new Date(sub.current_period_end!).toLocaleDateString()} with a 3-day renewal grace buffer for webhook propagation.`;
    } else {
      expiry_note = 'Pro subscription is active with unlimited workspace capacity.';
    }
  } else if (effectiveStatus === 'expired') {
    expiry_note = 'Previous Pro period has ended; workspace reverted to Free active capacity limits (all existing data preserved and Action Gate remains Fail-Closed).';
  } else if (effectiveStatus === 'past_due') {
    expiry_note = 'Payment is past due; Pro entitlements are paused and Free capacity limits apply until payment succeeds.';
  }

  return {
    tenant_id: tenantId,
    billing_scope: BILLING_SCOPE,
    free_max_organizations: FREE_MAX_ORGANIZATIONS,
    account_has_pro: accountHasPro,
    secondary_free_org_policy: 'independent_org_billing_no_inherited_pro',
    plan_key: effectivePlanKey,
    plan_tier: def.plan_tier,
    billing_cycle: proActive && sub ? sub.billing_cycle : 'none',
    status: effectiveStatus,
    is_pro: proActive,
    action_gate_fail_closed: true,
    limits: effectiveLimits,
    usage,
    quota_counting_rules: QUOTA_COUNTING_RULES,
    quota_warnings,
    pro_features: def.pro_features,
    cancel_at_period_end: Boolean(sub?.cancel_at_period_end),
    current_period_start: sub?.current_period_start ?? null,
    current_period_end: sub?.current_period_end ?? null,
    whop_membership_id: sub?.whop_membership_id,
    manage_url: sub?.manage_url ?? null,
    quota_reset_policy: 'capacity_active_counts',
    in_grace_period: isRenewalGraceActive,
    grace_period_ends_at,
    access_expires_at,
    expiry_note,
  };
}

export function checkTenantQuota(
  store: BillingStoreSlice,
  tenantId: string,
  metric: QuotaMetric,
): { allowed: true } | { allowed: false; statusCode: 402; body: Record<string, unknown> } {
  const entitlements = getTenantEntitlements(store, tenantId);
  if (entitlements.is_pro) {
    return { allowed: true };
  }
  const limit = entitlements.limits[metric];
  if (limit < 0) return { allowed: true };

  const usageMap: Record<QuotaMetric, number> = {
    max_organizations: entitlements.usage.organizations,
    max_projects: entitlements.usage.projects,
    max_agents: entitlements.usage.agents,
    max_custom_policies: entitlements.usage.custom_policies,
    max_simulation_runs: entitlements.usage.simulation_runs,
    max_vault_secrets: entitlements.usage.vault_secrets,
    max_alert_webhooks: entitlements.usage.alert_webhooks,
    max_team_members: entitlements.usage.team_members,
  };

  const current = usageMap[metric];
  if (current >= limit) {
    const rule = QUOTA_COUNTING_RULES[metric];
    return {
      allowed: false,
      statusCode: 402,
      body: {
        error: 'PRO_PLAN_REQUIRED',
        required_plan: 'pro',
        current_plan: entitlements.plan_key,
        billing_scope: BILLING_SCOPE,
        quota_metric: metric,
        limit,
        current,
        counting_basis: rule.basis,
        reclaim_action: rule.reclaim_action,
        upgrade_url: '/?section=billing',
        detail: `Free tier limit reached (${current}/${limit} for ${metric.replace('max_', '')}). ${rule.reclaim_action} Or upgrade this organization to CCK Pro ($19/month) for unlimited capacity.`,
      },
    };
  }
  return { allowed: true };
}

export function checkProFeatureAccess(
  store: BillingStoreSlice,
  tenantId: string,
  featureKey: keyof PlanDefinition['pro_features'],
  featureLabel: string,
): { allowed: true } | { allowed: false; statusCode: 402; body: Record<string, unknown> } {
  const entitlements = getTenantEntitlements(store, tenantId);
  if (entitlements.is_pro && entitlements.pro_features[featureKey]) {
    return { allowed: true };
  }
  return {
    allowed: false,
    statusCode: 402,
    body: {
      error: 'PRO_PLAN_REQUIRED',
      required_plan: 'pro',
      current_plan: entitlements.plan_key,
      feature: featureKey,
      upgrade_url: '/?section=billing',
      detail: `${featureLabel} requires an active CCK Pro subscription ($19/month).`,
    },
  };
}

export async function createWhopCheckoutSession(params: {
  store: BillingStoreSlice;
  config: WhopRuntimeConfig;
  tenantId: string;
  userId: string;
  userEmail?: string;
  planKey: 'pro_monthly';
  originUrl?: string;
  customFetch?: typeof fetch;
}): Promise<
  | {
      ok: true;
      checkout_id: string;
      purchase_url: string;
      plan_key: 'pro_monthly';
      billing_cycle: 'monthly';
      amount_usd: number;
      sandbox: boolean;
    }
  | { ok: false; statusCode: number; error: string; detail: string }
> {
  const { store, config, tenantId, userId, userEmail, planKey, originUrl, customFetch } = params;

  if (!config.companyApiKey) {
    return {
      ok: false,
      statusCode: 503,
      error: 'WHOP_NOT_CONFIGURED',
      detail: 'WHOP_API_KEY is not configured on the server.',
    };
  }

  const whopPlanId = config.proMonthlyPlanId;
  if (!whopPlanId) {
    return {
      ok: false,
      statusCode: 503,
      error: 'WHOP_PLAN_NOT_CONFIGURED',
      detail: 'WHOP_PRO_MONTHLY_PLAN_ID is not configured on the server.',
    };
  }

  const existingSub = store.subscriptions.find((s) => s.tenant_id === tenantId);
  if (
    existingSub &&
    existingSub.plan_tier === 'pro' &&
    !existingSub.cancel_at_period_end &&
    (existingSub.status === 'active' || existingSub.status === 'trialing') &&
    isSubscriptionCurrentlyActive(existingSub)
  ) {
    return {
      ok: false,
      statusCode: 409,
      error: 'ALREADY_SUBSCRIBED_TO_PLAN',
      detail: 'This workspace already has an active Pro Monthly subscription.',
    };
  }

  const fallbackOrigin = (config.appUrl || 'http://localhost:3000').replace(/\/+$/, '');
  const baseOrigin = sanitizeAllowedOriginStrict(originUrl, fallbackOrigin);
  const redirectUrl = `${baseOrigin}/?section=billing&checkout=success&plan=${planKey}`;
  const billingCycle = 'monthly' as const;
  const planDef = PLAN_CATALOG[planKey];

  const client = createWhopSdkClient(config, customFetch);
  try {
    // Verified against installed @whop/sdk@2.8.1 CreateCheckoutConfigurationsRequest.d.ts:
    // The only supported checkout modes are 'payment' (charge immediately — used for BOTH
    // recurring renewal variants and one-time variants) and 'setup' (save payment method only).
    // Recurring monthly billing semantics are configured on the Whop Plan/Variant itself
    // (billing_type: 'renewal', billing_period: 30) referenced by WHOP_PRO_MONTHLY_PLAN_ID.
    const checkout = await client.checkoutConfigurations.create({
      variant_id: whopPlanId,
      mode: 'payment',
      redirect_url: redirectUrl,
      metadata: {
        cck_tenant_id: tenantId,
        cck_user_id: userId,
        cck_user_email: userEmail || '',
        cck_plan_key: planKey,
        cck_billing_cycle: billingCycle,
        cck_environment: config.sandbox ? 'sandbox' : 'production',
      },
    });

    const purchaseUrl = typeof checkout.purchase_url === 'string' ? checkout.purchase_url : '';
    if (!purchaseUrl) {
      return {
        ok: false,
        statusCode: 502,
        error: 'WHOP_CHECKOUT_ERROR',
        detail: 'Whop did not return a hosted purchase_url for this checkout configuration.',
      };
    }
    recordWhopProviderOutcome(true);

    const now = new Date().toISOString();
    const attempt: CheckoutAttemptRecord = {
      checkout_id: checkout.id,
      tenant_id: tenantId,
      user_id: userId,
      plan_key: planKey,
      whop_plan_id: whopPlanId,
      purchase_url: purchaseUrl,
      status: 'created',
      sandbox: config.sandbox,
      created_at: now,
    };
    store.checkoutAttempts.unshift(attempt);
    if (store.checkoutAttempts.length > 500) {
      store.checkoutAttempts = store.checkoutAttempts.slice(0, 500);
    }

    // Ensure subscription record tracks pending checkout WITHOUT elevating entitlements
    let sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
    if (!sub) {
      sub = {
        subscription_id: `sub-${crypto.randomUUID().slice(0, 10)}`,
        tenant_id: tenantId,
        user_id: userId,
        plan_key: 'free',
        plan_tier: 'free',
        billing_cycle: 'none',
        status: 'pending_checkout',
        whop_checkout_id: checkout.id,
        whop_plan_id: whopPlanId,
        cancel_at_period_end: false,
        last_event_timestamp_ms: 0,
        created_at: now,
        updated_at: now,
      };
      store.subscriptions.unshift(sub);
    } else if (sub.plan_tier === 'free') {
      sub.status = 'pending_checkout';
      sub.whop_checkout_id = checkout.id;
      sub.whop_plan_id = whopPlanId;
      sub.updated_at = now;
    }

    return {
      ok: true,
      checkout_id: checkout.id,
      purchase_url: purchaseUrl,
      plan_key: planKey,
      billing_cycle: billingCycle,
      amount_usd: planDef.price_usd,
      sandbox: config.sandbox,
    };
  } catch (err) {
    const formatted = formatWhopApiError(err, config, 'checkout', planKey);
    return {
      ok: false,
      ...formatted,
    };
  }
}

export async function cancelWhopSubscription(params: {
  store: BillingStoreSlice;
  config: WhopRuntimeConfig;
  tenantId: string;
  userId: string;
  cancelAtPeriodEnd: boolean;
  reason?: string;
  customFetch?: typeof fetch;
}): Promise<
  | { ok: true; subscription: TenantSubscriptionRecord; entitlements: TenantEntitlementsSummary }
  | { ok: false; statusCode: number; error: string; detail: string }
> {
  const { store, config, tenantId, userId, cancelAtPeriodEnd, reason, customFetch } = params;
  const sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
  if (!sub || !sub.whop_membership_id) {
    return {
      ok: false,
      statusCode: 404,
      error: 'NO_ACTIVE_WHOP_MEMBERSHIP',
      detail: 'No active Whop membership is linked to this tenant.',
    };
  }
  if (!config.companyApiKey) {
    return {
      ok: false,
      statusCode: 503,
      error: 'WHOP_NOT_CONFIGURED',
      detail: 'WHOP_API_KEY is not configured on the server.',
    };
  }

  const client = createWhopSdkClient(config, customFetch);
  try {
    const updatedMembership = await client.memberships.cancel({
      id: sub.whop_membership_id,
      cancel_at_period_end: cancelAtPeriodEnd,
      reason: reason ? String(reason).slice(0, 240) : 'Canceled from CCK Billing Dashboard',
    });

    const now = new Date().toISOString();
    sub.updated_at = now;
    if (cancelAtPeriodEnd || updatedMembership?.cancel_at_period_end) {
      sub.cancel_at_period_end = true;
      sub.status = 'canceled_at_period_end';
      if (updatedMembership?.current_period_end) {
        sub.current_period_end = updatedMembership.current_period_end;
      }
    } else {
      sub.cancel_at_period_end = false;
      sub.status = 'canceled';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
    }

    store.billingHistory.unshift({
      history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
      event_id: `local-cancel-${crypto.randomUUID().slice(0, 8)}`,
      event_type: cancelAtPeriodEnd ? 'subscription.cancel_scheduled' : 'subscription.canceled_immediately',
      tenant_id: tenantId,
      user_id: userId,
      plan_id: sub.whop_plan_id,
      plan_tier: sub.plan_tier,
      billing_cycle: sub.billing_cycle,
      currency: 'USD',
      status: sub.status,
      membership_id: sub.whop_membership_id,
      occurred_at: now,
      processed_at: now,
      summary: cancelAtPeriodEnd
        ? `Cancellation scheduled at period end (${sub.current_period_end || 'current cycle end'}) via Whop API.`
        : 'Subscription canceled immediately via Whop API; reverted to Free plan.',
    });

    return {
      ok: true,
      subscription: sub,
      entitlements: getTenantEntitlements(store, tenantId),
    };
  } catch (err) {
    const formatted = formatWhopApiError(err, config, 'cancel');
    return {
      ok: false,
      ...formatted,
    };
  }
}

function parseTimestampMs(raw: unknown): number {
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    return raw < 1e12 ? raw * 1000 : raw;
  }
  if (typeof raw === 'string' && raw.trim()) {
    const asNum = Number(raw);
    if (Number.isFinite(asNum) && /^\d+(\.\d+)?$/.test(raw.trim())) {
      return asNum < 1e12 ? asNum * 1000 : asNum;
    }
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed)) return parsed;
  }
  return Date.now();
}

function resolvePlanKeyFromWebhook(
  data: Record<string, unknown>,
  config: WhopRuntimeConfig,
  existingSub?: TenantSubscriptionRecord,
  _currency: string = 'USD',
): { planKey: 'pro_monthly'; billingCycle: 'monthly'; whopPlanId?: string } | null {
  const metadata = (data.metadata as Record<string, unknown> | undefined) || {};
  const membership = (data.membership as Record<string, unknown> | undefined) || {};
  const memberMeta = (membership.metadata as Record<string, unknown> | undefined) || {};
  const planObj = (data.plan as Record<string, unknown> | undefined) || {};

  const whopPlanId = String(
    data.plan_id ||
      planObj.id ||
      data.variant_id ||
      membership.variant_id ||
      existingSub?.whop_plan_id ||
      '',
  ).trim();

  if (!config.proMonthlyPlanId || !whopPlanId || whopPlanId !== config.proMonthlyPlanId) {
    // Fail closed: never grant Pro unless WHOP_PRO_MONTHLY_PLAN_ID is configured and matches the event.
    return null;
  }

  return { planKey: 'pro_monthly', billingCycle: 'monthly', whopPlanId };
}

export const WEBHOOK_PROCESSING_STALE_LOCK_MS = 5 * 60 * 1000;

export async function verifyAndProcessWhopWebhook(params: {
  rawBody: string;
  headers: Record<string, string | string[] | undefined>;
  store: BillingStoreSlice;
  config: WhopRuntimeConfig;
  claimDedupKey?: (record: ProcessedWebhookRecord) => Promise<{ claimed: boolean; existingOutcome?: string }>;
  finalizeDedupKey?: (record: {
    dedup_key: string;
    outcome: ProcessedWebhookRecord['outcome'];
    tenant_id?: string | null;
    processed_at?: string;
  }) => Promise<void>;
  /** Optional hook strictly for testing interrupted processing / retry recovery. */
  onBeforeApply?: (ctx: { eventId: string; eventType: string; tenantId: string }) => Promise<void> | void;
}): Promise<{
  ok: boolean;
  httpStatus: number;
  outcome: ProcessedWebhookRecord['outcome'] | 'signature_rejected' | 'not_configured';
  event_id?: string;
  event_type?: string;
  tenant_id?: string;
  error?: string;
  detail?: string;
}> {
  const { rawBody, headers, store, config, claimDedupKey, finalizeDedupKey, onBeforeApply } = params;

  if (!config.webhookSecret) {
    return {
      ok: false,
      httpStatus: 503,
      outcome: 'not_configured',
      error: 'WHOP_WEBHOOK_NOT_CONFIGURED',
      detail: 'WHOP_WEBHOOK_SECRET is not configured on the server.',
    };
  }

  const normalizedHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers || {})) {
    if (typeof v === 'string') {
      normalizedHeaders[k.toLowerCase()] = v;
    } else if (Array.isArray(v) && typeof v[0] === 'string') {
      normalizedHeaders[k.toLowerCase()] = v[0];
    }
  }

  let verifiedEvent: Record<string, unknown>;
  try {
    verifiedEvent = (await unwrapWebhook(rawBody, {
      headers: normalizedHeaders,
      key: config.webhookSecret,
    })) as unknown as Record<string, unknown>;
  } catch (err) {
    const isSigErr = err instanceof WebhookVerificationError;
    return {
      ok: false,
      httpStatus: 401,
      outcome: 'signature_rejected',
      error: 'INVALID_WEBHOOK_SIGNATURE',
      detail: isSigErr ? err.message : 'Whop webhook signature verification failed.',
    };
  }

  const webhookId = normalizedHeaders['webhook-id'] || '';
  const eventId = String(verifiedEvent.id || webhookId || `evt_${crypto.randomUUID().slice(0, 12)}`);
  const eventType = String(verifiedEvent.type || 'unknown').toLowerCase().replace(/_/g, '.');
  const data = ((verifiedEvent.data as Record<string, unknown> | undefined) || {}) as Record<string, unknown>;

  const occurredAtMs = parseTimestampMs(
    data.updated_at || verifiedEvent.timestamp || data.created_at || normalizedHeaders['webhook-timestamp'],
  );
  const occurredAtIso = new Date(occurredAtMs).toISOString();
  const processedAtIso = new Date().toISOString();

  // Deduplication / Idempotency key: prefer Standard Webhooks webhook-id, fallback to event id
  const dedupKey = webhookId ? `wh:${webhookId}:${eventType}` : `evt:${eventId}:${eventType}`;
  const nowMs = Date.now();
  const alreadyProcessed = store.processedWebhooks.find(
    (w) => w.dedup_key === dedupKey || (webhookId && w.webhook_id === webhookId) || (eventId && w.event_id === eventId && w.event_type === eventType),
  );
  const canReclaimInMemory =
    alreadyProcessed &&
    (alreadyProcessed.outcome === 'failed_retryable' ||
      (alreadyProcessed.outcome === 'processing' &&
        nowMs - Date.parse(alreadyProcessed.processed_at || '') > WEBHOOK_PROCESSING_STALE_LOCK_MS));
  if (alreadyProcessed && !canReclaimInMemory) {
    return {
      ok: true,
      httpStatus: 200,
      outcome: 'ignored_duplicate',
      event_id: eventId,
      event_type: eventType,
      tenant_id: alreadyProcessed.tenant_id,
    };
  }

  // Resolve tenant & user cleanly from metadata, checkout reference, or membership ID
  const metadata = (data.metadata as Record<string, unknown> | undefined) || {};
  const membershipObj = (data.membership as Record<string, unknown> | undefined) || {};
  const memberMeta = (membershipObj.metadata as Record<string, unknown> | undefined) || {};

  const membershipId = String(
    (eventType.startsWith('membership.') ? data.id : data.membership_id || membershipObj.id) || '',
  ).trim();
  const paymentId = String(
    (eventType.startsWith('payment.') || eventType.startsWith('invoice.') ? data.id : data.payment_id) || '',
  ).trim();
  const checkoutId = String(
    data.checkout_configuration_id ||
      (data.checkout_configuration as Record<string, unknown> | undefined)?.id ||
      metadata.checkout_configuration_id ||
      '',
  ).trim();

  let tenantId = String(metadata.cck_tenant_id || memberMeta.cck_tenant_id || '').trim();
  let userId = String(metadata.cck_user_id || memberMeta.cck_user_id || '').trim();

  if (checkoutId) {
    const attempt = store.checkoutAttempts.find((c) => c.checkout_id === checkoutId);
    if (attempt) {
      if (tenantId && attempt.tenant_id && attempt.tenant_id !== tenantId) {
        tenantId = '';
      } else if (!tenantId) {
        tenantId = attempt.tenant_id;
        if (!userId) userId = attempt.user_id;
      }
    }
  }
  if (!tenantId && membershipId) {
    const existingByMem = store.subscriptions.find((s) => s.whop_membership_id === membershipId);
    if (existingByMem) {
      tenantId = existingByMem.tenant_id;
      if (!userId) userId = existingByMem.user_id;
    }
  }

  const recordProcessed = async (outcome: ProcessedWebhookRecord['outcome']) => {
    const finalTs = new Date().toISOString();
    const existingIdx = store.processedWebhooks.findIndex((w) => w.dedup_key === dedupKey);
    const rec: ProcessedWebhookRecord = {
      dedup_key: dedupKey,
      webhook_id: webhookId || eventId,
      event_id: eventId,
      event_type: eventType,
      tenant_id: tenantId || undefined,
      occurred_at_ms: occurredAtMs,
      processed_at: finalTs,
      outcome,
    };
    if (existingIdx >= 0) {
      store.processedWebhooks[existingIdx] = rec;
    } else {
      store.processedWebhooks.unshift(rec);
    }
    if (store.processedWebhooks.length > 2000) {
      store.processedWebhooks = store.processedWebhooks.slice(0, 2000);
    }
    if (finalizeDedupKey) {
      await finalizeDedupKey({
        dedup_key: dedupKey,
        outcome,
        tenant_id: tenantId || null,
        processed_at: finalTs,
      });
    }
  };

  // Validate basic structural integrity before claiming so malformed payloads are rejected explicitly
  if (!eventType || eventType === 'unknown' || !verifiedEvent.data || typeof verifiedEvent.data !== 'object') {
    if (claimDedupKey) {
      const claimInvalid = await claimDedupKey({
        dedup_key: dedupKey,
        webhook_id: webhookId || eventId,
        event_id: eventId,
        event_type: eventType || 'unknown',
        tenant_id: tenantId || undefined,
        occurred_at_ms: occurredAtMs,
        processed_at: processedAtIso,
        outcome: 'processing',
      });
      if (!claimInvalid.claimed) {
        return {
          ok: true,
          httpStatus: 200,
          outcome: 'ignored_duplicate',
          event_id: eventId,
          event_type: eventType,
          tenant_id: tenantId || undefined,
        };
      }
    }
    await recordProcessed('rejected_invalid_event');
    return {
      ok: false,
      httpStatus: 400,
      outcome: 'rejected_invalid_event',
      event_id: eventId,
      event_type: eventType,
      error: 'INVALID_WEBHOOK_EVENT',
      detail: 'Webhook event is missing required event type or data payload object.',
    };
  }

  // Atomic state-machine claim: ALWAYS claim as 'processing', NEVER prematurely as 'applied'.
  if (claimDedupKey) {
    const claim = await claimDedupKey({
      dedup_key: dedupKey,
      webhook_id: webhookId || eventId,
      event_id: eventId,
      event_type: eventType,
      tenant_id: tenantId || undefined,
      occurred_at_ms: occurredAtMs,
      processed_at: processedAtIso,
      outcome: 'processing',
    });
    if (!claim.claimed) {
      return {
        ok: true,
        httpStatus: 200,
        outcome: 'ignored_duplicate',
        event_id: eventId,
        event_type: eventType,
        tenant_id: tenantId || undefined,
      };
    }
  } else {
    // Record in-memory processing lease immediately before applying business logic
    const existingIdx = store.processedWebhooks.findIndex((w) => w.dedup_key === dedupKey);
    const processingRec: ProcessedWebhookRecord = {
      dedup_key: dedupKey,
      webhook_id: webhookId || eventId,
      event_id: eventId,
      event_type: eventType,
      tenant_id: tenantId || undefined,
      occurred_at_ms: occurredAtMs,
      processed_at: processedAtIso,
      outcome: 'processing',
    };
    if (existingIdx >= 0) {
      store.processedWebhooks[existingIdx] = processingRec;
    } else {
      store.processedWebhooks.unshift(processingRec);
    }
  }

  try {
  if (!tenantId) {
    await recordProcessed('unmatched_tenant');
    return {
      ok: true,
      httpStatus: 202,
      outcome: 'unmatched_tenant',
      event_id: eventId,
      event_type: eventType,
    };
  }

  let sub = store.subscriptions.find((s) => s.tenant_id === tenantId);
  if (!sub) {
    sub = {
      subscription_id: `sub-${crypto.randomUUID().slice(0, 10)}`,
      tenant_id: tenantId,
      user_id: userId || 'usr-whop',
      plan_key: 'free',
      plan_tier: 'free',
      billing_cycle: 'none',
      status: 'free_active',
      cancel_at_period_end: false,
      last_event_timestamp_ms: 0,
      created_at: processedAtIso,
      updated_at: processedAtIso,
    };
    store.subscriptions.unshift(sub);
  }

  // Out-of-order protection: never let a strictly older event overwrite a newer subscription state
  if (
    sub.last_event_timestamp_ms > 0 &&
    occurredAtMs < sub.last_event_timestamp_ms &&
    (!membershipId || !sub.whop_membership_id || membershipId === sub.whop_membership_id)
  ) {
    await recordProcessed('ignored_stale_order');
    store.billingHistory.unshift({
      history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
      event_id: eventId,
      webhook_id: webhookId || undefined,
      event_type: eventType,
      tenant_id: tenantId,
      user_id: userId || sub.user_id,
      plan_tier: sub.plan_tier,
      billing_cycle: sub.billing_cycle,
      currency: String(data.currency || 'USD').toUpperCase(),
      status: 'ignored_stale_order',
      membership_id: membershipId || sub.whop_membership_id,
      payment_id: paymentId || undefined,
      checkout_id: checkoutId || undefined,
      occurred_at: occurredAtIso,
      processed_at: processedAtIso,
      summary: `Ignored stale out-of-order Whop webhook (${eventType} @ ${occurredAtIso} < latest ${new Date(sub.last_event_timestamp_ms).toISOString()}).`,
    });
    return {
      ok: true,
      httpStatus: 200,
      outcome: 'ignored_stale_order',
      event_id: eventId,
      event_type: eventType,
      tenant_id: tenantId,
    };
  }

  const currency = String(data.currency || 'USD').toUpperCase();
  const resolvedPlan = resolvePlanKeyFromWebhook(data, config, sub, currency);
  const rawExplicitAmount = data.total ?? data.final_amount ?? data.subtotal;
  const amountRaw =
    rawExplicitAmount !== undefined && rawExplicitAmount !== null && String(rawExplicitAmount).trim() !== ''
      ? Number(rawExplicitAmount)
      : Number.NaN;

  const isElevationEvent =
    eventType === 'payment.succeeded' ||
    eventType === 'invoice.paid' ||
    eventType === 'membership.activated' ||
    eventType === 'membership.went.valid' ||
    eventType === 'membership.created';

  if (isElevationEvent && !resolvedPlan) {
    await recordProcessed('ignored_unrecognized_plan');
    store.billingHistory.unshift({
      history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
      event_id: eventId,
      webhook_id: webhookId || undefined,
      event_type: eventType,
      tenant_id: tenantId,
      user_id: userId || sub.user_id,
      plan_tier: sub.plan_tier,
      billing_cycle: sub.billing_cycle,
      currency,
      status: 'ignored_unrecognized_plan',
      membership_id: membershipId || sub.whop_membership_id,
      payment_id: paymentId || undefined,
      checkout_id: checkoutId || undefined,
      occurred_at: occurredAtIso,
      processed_at: processedAtIso,
      summary: `Rejected Pro entitlement elevation for ${eventType}: unrecognized Whop plan ID.`,
    });
    return {
      ok: true,
      httpStatus: 202,
      outcome: 'ignored_unrecognized_plan',
      event_id: eventId,
      event_type: eventType,
      tenant_id: tenantId,
    };
  }

  const effectivePlan = resolvedPlan || { planKey: 'pro_monthly' as const, billingCycle: 'monthly' as const, whopPlanId: undefined };

  const periodStartRaw = (data.current_period_start || membershipObj.current_period_start || data.paid_at) as string | undefined;
  const periodEndRaw = (data.current_period_end || membershipObj.current_period_end || data.expires_at) as string | undefined;
  const defaultDurationMs = 30 * 86_400_000;
  const manageUrl = (data.manage_url || membershipObj.manage_url || sub.manage_url || null) as string | null;

  let summary = `Processed Whop event ${eventType}`;

  if (eventType === 'payment.succeeded' || eventType === 'invoice.paid') {
    const minUsdPrice = PLAN_CATALOG[effectivePlan.planKey]?.price_usd ?? PLAN_CATALOG.pro_monthly.price_usd;
    const isUnderpaidUsd = currency === 'USD' && Number.isFinite(amountRaw) && amountRaw + 1e-6 < minUsdPrice;
    if (!Number.isFinite(amountRaw) || amountRaw <= 0 || isUnderpaidUsd) {
      await recordProcessed('ignored_unrecognized_plan');
      store.billingHistory.unshift({
        history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
        event_id: eventId,
        webhook_id: webhookId || undefined,
        event_type: eventType,
        tenant_id: tenantId,
        user_id: userId || sub.user_id,
        plan_tier: sub.plan_tier,
        billing_cycle: sub.billing_cycle,
        amount_usd: Number.isFinite(amountRaw) ? amountRaw : 0,
        currency,
        status: 'ignored_zero_amount',
        membership_id: membershipId || sub.whop_membership_id,
        payment_id: paymentId || undefined,
        checkout_id: checkoutId || undefined,
        occurred_at: occurredAtIso,
        processed_at: processedAtIso,
        summary: isUnderpaidUsd
          ? `Rejected ${eventType}: underpaid amount ($${amountRaw} USD < required $${minUsdPrice} USD).`
          : `Rejected ${eventType}: positive settled amount required before activating Pro.`,
      });
      return {
        ok: true,
        httpStatus: 202,
        outcome: 'ignored_unrecognized_plan',
        event_id: eventId,
        event_type: eventType,
        tenant_id: tenantId,
      };
    }
    sub.plan_key = effectivePlan.planKey;
    sub.plan_tier = 'pro';
    sub.billing_cycle = effectivePlan.billingCycle;
    sub.status = 'active';
    sub.cancel_at_period_end = false;
    if (membershipId) sub.whop_membership_id = membershipId;
    if (paymentId) sub.whop_payment_id = paymentId;
    if (effectivePlan.whopPlanId) sub.whop_plan_id = effectivePlan.whopPlanId;
    if (checkoutId) sub.whop_checkout_id = checkoutId;
    if (manageUrl) sub.manage_url = manageUrl;
    sub.current_period_start = periodStartRaw || sub.current_period_start || occurredAtIso;
    sub.current_period_end = periodEndRaw || sub.current_period_end || new Date(occurredAtMs + defaultDurationMs).toISOString();
    const formattedSuccessAmt = currency.toUpperCase() === 'USD' ? `$${amountRaw} USD` : `${amountRaw} ${currency.toUpperCase()}`;
    summary = `Payment succeeded (${formattedSuccessAmt}) — CCK Pro (${effectivePlan.billingCycle}) active.`;
  } else if (
    eventType === 'membership.activated' ||
    eventType === 'membership.went.valid' ||
    eventType === 'membership.created'
  ) {
    const rawStatus = String(data.status || (eventType === 'membership.created' ? '' : 'active')).toLowerCase();
    const isCreatedNonActive =
      eventType === 'membership.created' &&
      rawStatus !== 'active' &&
      rawStatus !== 'trialing' &&
      rawStatus !== 'valid' &&
      rawStatus !== 'canceling';
    if (isCreatedNonActive) {
      if (membershipId) sub.whop_membership_id = membershipId;
      if (effectivePlan.whopPlanId) sub.whop_plan_id = effectivePlan.whopPlanId;
      if (sub.plan_tier === 'free') {
        sub.status = rawStatus === 'past_due' ? 'past_due' : 'pending_checkout';
      }
      summary = `Membership created with non-active status (${rawStatus}) — Pro entitlements NOT granted until active/paid.`;
    } else {
      sub.plan_key = effectivePlan.planKey;
      sub.plan_tier = 'pro';
      sub.billing_cycle = effectivePlan.billingCycle;
      sub.status = rawStatus === 'trialing' ? 'trialing' : 'active';
      sub.cancel_at_period_end = Boolean(data.cancel_at_period_end) || rawStatus === 'canceling';
      if (sub.cancel_at_period_end) {
        sub.status = 'canceled_at_period_end';
      }
      if (membershipId) sub.whop_membership_id = membershipId;
      if (effectivePlan.whopPlanId) sub.whop_plan_id = effectivePlan.whopPlanId;
      if (manageUrl) sub.manage_url = manageUrl;
      sub.current_period_start = periodStartRaw || sub.current_period_start || occurredAtIso;
      sub.current_period_end = periodEndRaw || sub.current_period_end || new Date(occurredAtMs + defaultDurationMs).toISOString();
      summary = `Membership activated (${sub.status}) on CCK Pro (${effectivePlan.billingCycle}).`;
    }
  } else if (eventType === 'membership.updated') {
    const rawStatus = String(data.status || '').toLowerCase();
    if (membershipId) sub.whop_membership_id = membershipId;
    if (effectivePlan.whopPlanId) sub.whop_plan_id = effectivePlan.whopPlanId;
    if (manageUrl) sub.manage_url = manageUrl;
    if (periodStartRaw) sub.current_period_start = periodStartRaw;
    if (periodEndRaw) sub.current_period_end = periodEndRaw;

    if (rawStatus === 'canceled' || rawStatus === 'expired' || rawStatus === 'unresolved') {
      sub.status = rawStatus === 'expired' ? 'expired' : 'canceled';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
      summary = `Membership updated to ${sub.status}; downgraded to Free plan (all data preserved).`;
    } else if (rawStatus === 'past_due') {
      sub.status = 'past_due';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
      summary = 'Membership marked past_due; Pro entitlements paused until successful payment.';
    } else if (Boolean(data.cancel_at_period_end) || rawStatus === 'canceling') {
      if (!resolvedPlan) {
        await recordProcessed('ignored_unrecognized_plan');
        return { ok: true, httpStatus: 202, outcome: 'ignored_unrecognized_plan', event_id: eventId, event_type: eventType, tenant_id: tenantId };
      }
      sub.status = 'canceled_at_period_end';
      sub.plan_tier = 'pro';
      sub.plan_key = effectivePlan.planKey;
      sub.billing_cycle = effectivePlan.billingCycle;
      sub.cancel_at_period_end = true;
      summary = `Membership scheduled to cancel at period end (${sub.current_period_end || 'end of cycle'}).`;
    } else if (rawStatus === 'active' || rawStatus === 'trialing') {
      if (!resolvedPlan) {
        await recordProcessed('ignored_unrecognized_plan');
        return { ok: true, httpStatus: 202, outcome: 'ignored_unrecognized_plan', event_id: eventId, event_type: eventType, tenant_id: tenantId };
      }
      sub.status = rawStatus;
      sub.plan_tier = 'pro';
      sub.plan_key = effectivePlan.planKey;
      sub.billing_cycle = effectivePlan.billingCycle;
      sub.cancel_at_period_end = false;
      summary = `Membership updated to ${rawStatus} on CCK Pro (${effectivePlan.billingCycle}).`;
    }
  } else if (eventType === 'payment.failed' || eventType === 'invoice.payment.failed') {
    if (membershipId) sub.whop_membership_id = membershipId;
    if (paymentId) sub.whop_payment_id = paymentId;
    sub.status = 'past_due';
    sub.plan_tier = 'free';
    sub.plan_key = 'free';
    sub.billing_cycle = 'none';
    sub.cancel_at_period_end = false;
    const formattedFailedAmt = currency.toUpperCase() === 'USD' ? `$${amountRaw} USD` : `${amountRaw} ${currency.toUpperCase()}`;
    summary = `Payment failed (${formattedFailedAmt}) — subscription marked past_due and Pro access paused.`;
  } else if (
    eventType === 'payment.dispute.created' ||
    eventType === 'payment.dispute.opened' ||
    eventType === 'dispute.created' ||
    eventType === 'chargeback.created'
  ) {
    if (membershipId) sub.whop_membership_id = membershipId;
    if (paymentId) sub.whop_payment_id = paymentId;
    sub.status = 'past_due';
    sub.plan_tier = 'free';
    sub.plan_key = 'free';
    sub.billing_cycle = 'none';
    sub.cancel_at_period_end = false;
    summary = `Chargeback/dispute received (${eventType}) — Pro entitlements suspended immediately and workspace reverted to Free tier.`;
  } else if (eventType === 'membership.canceled' || eventType === 'membership.cancel.at.period.end.changed') {
    const cancelAtEnd = Boolean(data.cancel_at_period_end);
    const periodEndMs = periodEndRaw ? Date.parse(periodEndRaw) : sub.current_period_end ? Date.parse(sub.current_period_end) : 0;
    const rawCancelStatus = String(data.status || '').toLowerCase();
    if (cancelAtEnd && resolvedPlan && Number.isFinite(periodEndMs) && periodEndMs > Date.now() && rawCancelStatus !== 'canceled' && rawCancelStatus !== 'expired') {
      sub.status = 'canceled_at_period_end';
      sub.plan_tier = 'pro';
      sub.plan_key = effectivePlan.planKey;
      sub.billing_cycle = effectivePlan.billingCycle;
      sub.cancel_at_period_end = true;
      if (periodEndRaw) sub.current_period_end = periodEndRaw;
      summary = `Subscription set to cancel at period end (${sub.current_period_end}). Pro access remains active until then.`;
    } else {
      sub.status = 'canceled';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
      summary = 'Subscription canceled immediately; tenant reverted to Free tier (all workspace data preserved).';
    }
  } else if (
    eventType === 'membership.deactivated' ||
    eventType === 'membership.went.invalid' ||
    eventType === 'membership.expired' ||
    eventType === 'payment.refunded' ||
    eventType === 'refund.created'
  ) {
    sub.status = eventType.includes('refund') || eventType.includes('canceled') ? 'canceled' : 'expired';
    sub.plan_tier = 'free';
    sub.plan_key = 'free';
    sub.billing_cycle = 'none';
    sub.cancel_at_period_end = false;
    summary = `Whop ${eventType} received — Pro entitlements revoked and workspace reverted to Free tier (data & Fail-Closed Action Gate preserved).`;
  } else if (
    eventType === 'payment.requires.action' ||
    eventType === 'payment.action.required' ||
    eventType === 'invoice.payment.action.required'
  ) {
    if (membershipId) sub.whop_membership_id = membershipId;
    if (paymentId) sub.whop_payment_id = paymentId;
    if (sub.plan_tier === 'free') {
      sub.status = 'pending_checkout';
    }
    summary = `Payment requires customer action (${eventType}) — Pro entitlements NOT granted until settled payment succeeds.`;
  } else if (eventType === 'payment.pending') {
    if (sub.plan_tier === 'free') {
      sub.status = 'pending_checkout';
    }
    summary = 'Payment pending confirmation from Whop.';
  }

  if (onBeforeApply) {
    await onBeforeApply({ eventId, eventType, tenantId });
  }

  if (checkoutId) {
    const attempt = store.checkoutAttempts.find((c) => c.checkout_id === checkoutId);
    if (attempt && (eventType === 'payment.succeeded' || eventType === 'membership.activated')) {
      attempt.status = 'completed';
      attempt.completed_at = processedAtIso;
    }
  }

  sub.last_event_timestamp_ms = Math.max(sub.last_event_timestamp_ms || 0, occurredAtMs);
  sub.last_event_id = eventId;
  sub.updated_at = processedAtIso;

  store.billingHistory.unshift({
    history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
    event_id: eventId,
    webhook_id: webhookId || undefined,
    event_type: eventType,
    tenant_id: tenantId,
    user_id: userId || sub.user_id,
    plan_id: effectivePlan.whopPlanId || sub.whop_plan_id,
    plan_tier: sub.plan_tier,
    billing_cycle: sub.billing_cycle,
    amount_usd: currency === 'USD' && Number.isFinite(amountRaw) ? amountRaw : undefined,
    currency,
    status: sub.status,
    membership_id: membershipId || sub.whop_membership_id,
    payment_id: paymentId || undefined,
    checkout_id: checkoutId || undefined,
    occurred_at: occurredAtIso,
    processed_at: processedAtIso,
    summary,
  });
  if (store.billingHistory.length > 1000) {
    store.billingHistory = store.billingHistory.slice(0, 1000);
  }

  await recordProcessed('applied');

  return {
    ok: true,
    httpStatus: 200,
    outcome: 'applied',
    event_id: eventId,
    event_type: eventType,
    tenant_id: tenantId,
  };
  } catch (err) {
    await recordProcessed('failed_retryable');
  return {
    ok: false,
    httpStatus: 500,
    outcome: 'failed_retryable',
    event_id: eventId,
    event_type: eventType,
    tenant_id: tenantId || undefined,
    error: 'WEBHOOK_PROCESSING_FAILED',
    detail: err instanceof Error ? err.message : 'Unexpected webhook processing error; safe to retry.',
  };
  }
}

export interface ReconcileWhopResult {
  ok: boolean;
  status: 'reconciled' | 'unchanged' | 'no_active_membership' | 'provider_unavailable' | 'provider_error';
  changed: boolean;
  httpStatus: number;
  tenant_id: string;
  subscription: TenantSubscriptionRecord | null;
  entitlements: TenantEntitlementsSummary;
  detail: string;
}

export async function reconcileWhopSubscription(params: {
  store: BillingStoreSlice;
  config: WhopRuntimeConfig;
  tenantId: string;
  userId?: string;
  customFetch?: typeof fetch;
}): Promise<ReconcileWhopResult> {
  const { store, config, tenantId, userId, customFetch } = params;
  const sub = store.subscriptions.find((s) => s.tenant_id === tenantId) || null;
  if (!sub || !sub.whop_membership_id) {
    return {
      ok: true,
      status: 'no_active_membership',
      changed: false,
      httpStatus: 200,
      tenant_id: tenantId,
      subscription: sub,
      entitlements: getTenantEntitlements(store, tenantId),
      detail: 'No Whop membership is currently linked to this organization.',
    };
  }
  if (!config.companyApiKey) {
    return {
      ok: false,
      status: 'provider_unavailable',
      changed: false,
      httpStatus: 503,
      tenant_id: tenantId,
      subscription: sub,
      entitlements: getTenantEntitlements(store, tenantId),
      detail: 'WHOP_API_KEY is not configured; cannot reconcile against Whop provider state.',
    };
  }

  const baseApi = config.sandbox ? WhopEnvironment.Sandbox.api : WhopEnvironment.Production.api;
  const fetchFn = customFetch || fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetchFn(`${baseApi}/memberships/${encodeURIComponent(sub.whop_membership_id)}`, {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${config.companyApiKey}`,
        Accept: 'application/json',
      },
      signal: controller.signal,
    });
    if (!res.ok) {
      return {
        ok: false,
        status: res.status === 404 ? 'no_active_membership' : 'provider_error',
        changed: false,
        httpStatus: res.status === 404 ? 200 : 502,
        tenant_id: tenantId,
        subscription: sub,
        entitlements: getTenantEntitlements(store, tenantId),
        detail: `Whop returned HTTP ${res.status} while querying membership ${sub.whop_membership_id}.`,
      };
    }

    const remote = (await res.json()) as Record<string, unknown>;
    const remoteStatus = String(remote.status || '').trim().toLowerCase();
    const remoteCancelAtEnd = Boolean(remote.cancel_at_period_end);
    const remotePeriodEnd = typeof remote.current_period_end === 'string'
      ? remote.current_period_end
      : typeof remote.renewal_period_end === 'string'
        ? remote.renewal_period_end
        : null;

    const prevStatus = sub.status;
    const prevTier = sub.plan_tier;
    const prevEnd = sub.current_period_end || null;
    const prevCancelAtEnd = Boolean(sub.cancel_at_period_end);

    const remotePlanObj = (remote.plan && typeof remote.plan === 'object' ? remote.plan : {}) as Record<string, unknown>;
    const remotePlanId = String(remote.plan_id || remotePlanObj.id || remote.variant_id || '').trim();
    if (remoteStatus === 'active' || remoteStatus === 'trialing') {
      if (config.proMonthlyPlanId && remotePlanId !== config.proMonthlyPlanId) {
        return {
          ok: false,
          status: 'provider_error',
          changed: false,
          httpStatus: 409,
          tenant_id: tenantId,
          subscription: sub,
          entitlements: getTenantEntitlements(store, tenantId),
          detail: `Remote Whop membership plan (${remotePlanId || 'missing'}) does not match configured CCK Pro plan ID; refused entitlement elevation.`,
        };
      }
      if (remoteCancelAtEnd && remotePeriodEnd && Date.parse(remotePeriodEnd) > Date.now()) {
        sub.status = 'canceled_at_period_end';
        sub.plan_tier = 'pro';
        sub.plan_key = 'pro_monthly';
        sub.billing_cycle = 'monthly';
        sub.cancel_at_period_end = true;
      } else {
        sub.status = remoteStatus;
        sub.plan_tier = 'pro';
        sub.plan_key = 'pro_monthly';
        sub.billing_cycle = 'monthly';
        sub.cancel_at_period_end = false;
      }
      if (remotePeriodEnd) sub.current_period_end = remotePeriodEnd;
    } else if (remoteStatus === 'canceled' || remoteStatus === 'cancelled') {
      sub.status = 'canceled';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
    } else if (remoteStatus === 'expired' || remoteStatus === 'invalid' || remoteStatus === 'deactivated') {
      sub.status = 'expired';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
    } else if (remoteStatus === 'past_due' || remoteStatus === 'unpaid') {
      sub.status = 'past_due';
      sub.plan_tier = 'free';
      sub.plan_key = 'free';
      sub.billing_cycle = 'none';
      sub.cancel_at_period_end = false;
    }

    const changed =
      prevStatus !== sub.status ||
      prevTier !== sub.plan_tier ||
      prevEnd !== (sub.current_period_end || null) ||
      prevCancelAtEnd !== Boolean(sub.cancel_at_period_end);

    if (changed) {
      const nowIso = new Date().toISOString();
      sub.updated_at = nowIso;
      store.billingHistory.unshift({
        history_id: `bh-${crypto.randomUUID().slice(0, 10)}`,
        event_id: `reconcile-${sub.whop_membership_id}-${Date.now()}`,
        event_type: 'subscription.reconciled',
        tenant_id: tenantId,
        user_id: userId || sub.user_id,
        plan_id: sub.whop_plan_id,
        plan_tier: sub.plan_tier,
        billing_cycle: sub.billing_cycle,
        currency: 'USD',
        status: sub.status,
        membership_id: sub.whop_membership_id,
        occurred_at: nowIso,
        processed_at: nowIso,
        summary: `Reconciled subscription against Whop API (${prevStatus} -> ${sub.status}).`,
      });
    }

    return {
      ok: true,
      status: changed ? 'reconciled' : 'unchanged',
      changed,
      httpStatus: 200,
      tenant_id: tenantId,
      subscription: sub,
      entitlements: getTenantEntitlements(store, tenantId),
      detail: changed
        ? `Subscription reconciled from ${prevStatus} to ${sub.status}.`
        : 'Local subscription state already matches Whop provider state.',
    };
  } catch (err) {
    return {
      ok: false,
      status: 'provider_unavailable',
      changed: false,
      httpStatus: 503,
      tenant_id: tenantId,
      subscription: sub,
      entitlements: getTenantEntitlements(store, tenantId),
      detail: err instanceof Error ? `Whop reconciliation failed: ${err.message}` : 'Whop API unreachable.',
    };
  } finally {
    clearTimeout(timer);
  }
}
