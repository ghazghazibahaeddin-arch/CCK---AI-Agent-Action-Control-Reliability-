import { getRoleCapabilities, isSectionAllowedForRole } from '../utils/rbac.ts';
import type { TenantEntitlementsSummary } from '../billing/whop_service.ts';

export type CapabilityState =
  | 'available_and_ready'
  | 'available_not_configured'
  | 'disabled_by_admin'
  | 'role_restricted'
  | 'plan_restricted'
  | 'integration_unavailable'
  | 'blocked_by_policy';

export type CapabilityGroupId =
  | 'build_test'
  | 'connect'
  | 'protect'
  | 'operate'
  | 'proof_audit'
  | 'org_admin';

export interface CapabilityGroupMeta {
  id: CapabilityGroupId;
  label: string;
  description: string;
}

export const CAPABILITY_GROUPS: CapabilityGroupMeta[] = [
  {
    id: 'build_test',
    label: 'Build & Test',
    description: 'Safely inspect, simulate, and stress-test agent actions before connecting live systems.',
  },
  {
    id: 'connect',
    label: 'Connect',
    description: 'Link AI agents, MCP servers, SDKs, REST workflows, and CI repositories into the control plane.',
  },
  {
    id: 'protect',
    label: 'Protect',
    description: 'Define business facts, dependencies, policies, contracts, mandates, and execution boundaries.',
  },
  {
    id: 'operate',
    label: 'Operate',
    description: 'Monitor live decisions, approve escalated actions, handle incidents, and manage kill switches.',
  },
  {
    id: 'proof_audit',
    label: 'Proof & Audit',
    description: 'Verify cryptographic receipts, replay historical decisions, and export compliance bundles.',
  },
  {
    id: 'org_admin',
    label: 'Organization & Admin',
    description: 'Manage workspaces, roles, API keys, webhooks, vault secrets, billing, and guardrail defaults.',
  },
];

export interface CapabilityIntegrationContext {
  postgresConnected: boolean;
  whopConfigured: boolean;
  whopSandbox: boolean;
  githubAppReady: boolean;
  githubOauthReady: boolean;
  emailProviderConfigured: boolean;
  supabaseAuthConfigured: boolean;
  geminiConfigured: boolean;
  webhookSecretConfigured: boolean;
}

export interface CapabilityOrgContext {
  tenantId: string;
  defaultGuardrailMode: 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY';
  enforceGuardrailFloor: boolean;
  killSwitchActive: boolean;
  agentsCount: number;
  factsCount: number;
  policiesCount: number;
  alertWebhooksCount: number;
  secretsCount: number;
  githubConnectionsCount: number;
}

export interface CapabilityStaticDefinition {
  capability_key: string;
  group: CapabilityGroupId;
  name: string;
  section_id: string;
  what_it_does: string;
  why_it_matters: string;
  configure_first: string;
  when_activated: string;
  dependencies: string[];
  how_to_verify: string;
  plan_required: 'free' | 'pro';
  pro_feature_key?: keyof TenantEntitlementsSummary['pro_features'];
  required_capability?: 'org' | 'members' | 'security' | 'policies' | 'billing' | 'approvals' | 'audit_exports' | 'config' | 'runtime';
  integration_dependency?: 'whop' | 'github' | 'email' | 'postgres' | 'supabase_auth';
  public_availability: CapabilityState;
  public_note?: string;
}

export interface ResolvedCapabilityStatus {
  capability_key: string;
  group: CapabilityGroupId;
  name: string;
  section_id: string;
  what_it_does: string;
  why_it_matters: string;
  configure_first: string;
  when_activated: string;
  dependencies: string[];
  how_to_verify: string;
  state: CapabilityState;
  state_label: string;
  reason: string;
  plan_required: 'free' | 'pro';
  dimensions: {
    rbac_allowed: boolean;
    entitlement_allowed: boolean;
    org_enabled: boolean;
    integration_configured: boolean;
    runtime_healthy: boolean;
    policy_blocking: boolean;
  };
  activation_target: string;
}

export const CAPABILITY_STATE_LABELS: Record<CapabilityState, string> = {
  available_and_ready: 'Ready',
  available_not_configured: 'Needs setup',
  disabled_by_admin: 'Disabled by admin',
  role_restricted: 'Role restricted',
  plan_restricted: 'Pro plan',
  integration_unavailable: 'Integration unavailable',
  blocked_by_policy: 'Blocked by policy',
};

export const CAPABILITY_CATALOG: CapabilityStaticDefinition[] = [
  // Build & Test
  {
    capability_key: 'action_playground',
    group: 'build_test',
    name: 'Action Playground',
    section_id: 'playground',
    what_it_does: 'Simulates an AI agent action against sample or custom facts, policies, and drift conditions.',
    why_it_matters: 'Teams can verify ALLOW, BLOCK, REQUIRE_APPROVAL, and REVALIDATE verdicts before touching real APIs.',
    configure_first: 'No setup required to run preset scenarios; connect your workspace to test custom policies.',
    when_activated: 'Evaluates your proposed action through the real CCK Action Gate logic without calling external systems.',
    dependencies: ['CCK Action Gate evaluation engine'],
    how_to_verify: 'Run a drift scenario and confirm the returned verdict and receipt ID match expectations.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'cck_doctor',
    group: 'build_test',
    name: 'CCK Doctor Scanner',
    section_id: 'doctor',
    what_it_does: 'Scans mcp.json and agent tool manifests for exposed secrets, SSRF risks, and missing approval gates.',
    why_it_matters: 'Surfaces common agent misconfigurations before granting production tool credentials.',
    configure_first: 'Paste or upload a sanitized MCP configuration file.',
    when_activated: 'Produces a scored findings report with concrete remediation steps and redacts detected secret values.',
    dependencies: ['Static manifest parser'],
    how_to_verify: 'Scan a manifest containing a test secret key and verify the critical finding is flagged and redacted.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'testing_labs',
    group: 'build_test',
    name: 'Testing Labs & Failure Scenarios',
    section_id: 'testing_labs',
    what_it_does: 'Runs repeatable failure-mode experiments for stale facts, timeouts, and unauthorized escalations.',
    why_it_matters: 'Confirms how your guardrails behave under realistic drift and downstream faults.',
    configure_first: 'Select a scenario preset or define custom fact drift parameters.',
    when_activated: 'Executes controlled before-and-after gate evaluations and logs lab verdicts separately from production audits.',
    dependencies: ['Action Gate engine', 'Fact registry'],
    how_to_verify: 'Compare before_drift and after_drift verdicts inside the lab output.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'preflight_simulator',
    group: 'build_test',
    name: 'Pre-Flight Blast-Radius Simulator',
    section_id: 'simulations',
    what_it_does: 'Replays candidate policy changes against historical decision receipts.',
    why_it_matters: 'Helps prevent deploying a policy rule that unexpectedly blocks legitimate workflows.',
    configure_first: 'Have at least a few recorded receipts or supply candidate actions.',
    when_activated: 'Compares proposed policy overrides against past decisions without altering live enforcement.',
    dependencies: ['Decision receipts history'],
    how_to_verify: 'Run a pre-flight simulation and review affected ALLOW/BLOCK transitions.',
    plan_required: 'free',
    required_capability: 'config',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'batch_stress_matrix',
    group: 'build_test',
    name: 'Batch Counterfactual Stress Matrix',
    section_id: 'simulations',
    what_it_does: 'Evaluates up to 20 policy scenarios in a single batch run.',
    why_it_matters: 'Speeds up regression verification across complex multi-agent permission changes.',
    configure_first: 'Upgrade this organization to CCK Pro and prepare scenario payloads.',
    when_activated: 'Executes parallel counterfactual evaluations scoped to your organization receipts.',
    dependencies: ['Pro organization subscription', 'Decision receipts'],
    how_to_verify: 'Submit multiple scenarios via POST /api/v1/simulator/batch and inspect per-scenario counts.',
    plan_required: 'pro',
    pro_feature_key: 'batch_simulations',
    required_capability: 'runtime',
    public_availability: 'plan_restricted',
    public_note: 'Available on CCK Pro ($19/month per organization).',
  },

  // Connect
  {
    capability_key: 'mcp_gateway',
    group: 'connect',
    name: 'MCP Runtime Gateway (HTTP & stdio)',
    section_id: 'connect_agent',
    what_it_does: 'Exposes CCK tools over Streamable HTTP (/mcp) and local stdio bridge for MCP-compatible agents.',
    why_it_matters: 'Lets agents check CCK verdicts, query grounded facts, and verify receipts using standard MCP tooling.',
    configure_first: 'Create a project API key and set CCK_BASE_URL and CCK_API_KEY in your MCP client config.',
    when_activated: 'Authenticates each MCP request to your tenant and enforces the same server-side policies and quotas.',
    dependencies: ['Valid tenant API key', 'HTTPS or local CCK server'],
    how_to_verify: 'List tools via POST /mcp (tools/list) and run cck_evaluate_action.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'sdk_rest_integration',
    group: 'connect',
    name: 'TypeScript SDK, Python SDK & REST API',
    section_id: 'connect_agent',
    what_it_does: 'Wraps agent tool execution calls with typed CCK clients and standard REST endpoints.',
    why_it_matters: 'Enables direct integration inside LangGraph, CrewAI, OpenAI tool loops, and custom backend services.',
    configure_first: 'Generate an API key inside your project; install local workspace SDK packages (not yet published to public npm/PyPI).',
    when_activated: 'Calls /api/v1/actions/evaluate or /api/v1/actions/execute with tenant-scoped authorization.',
    dependencies: ['Project or agent API key'],
    how_to_verify: 'Call /api/v1/agents/:id/test-gate and inspect the returned verdict and receipt.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'github_app_impact',
    group: 'connect',
    name: 'GitHub PR Causal Change Impact',
    section_id: 'github_impact',
    what_it_does: 'Checks pull requests for policy, contract, or dependency regressions against CCK rules.',
    why_it_matters: 'Catches risky changes during code review before they reach live agents.',
    configure_first: 'Configure GitHub App credentials (App ID, private key, webhook secret) and link your repository.',
    when_activated: 'Validates GitHub webhook signatures, deduplicates deliveries in PostgreSQL, and posts PR checks scoped to your tenant.',
    dependencies: ['GitHub App credentials', 'PostgreSQL webhook deduplication'],
    how_to_verify: 'Run POST /api/v1/ci/gate-check locally or inspect a linked repository PR check.',
    plan_required: 'free',
    integration_dependency: 'github',
    public_availability: 'available_not_configured',
    public_note: 'Local CI gate check works immediately; live GitHub App requires configured credentials.',
  },
  {
    capability_key: 'agent_registry',
    group: 'connect',
    name: 'Agent Registry & Heartbeats',
    section_id: 'agents',
    what_it_does: 'Tracks registered agents, capabilities, frameworks, guardrail modes, and connection heartbeats.',
    why_it_matters: 'Gives operators one authoritative inventory of every autonomous agent bound to the organization.',
    configure_first: 'Register your first agent under a project and issue a scoped key.',
    when_activated: 'Counts active agents against organization quota and surfaces stale or isolated agents.',
    dependencies: ['At least one project'],
    how_to_verify: 'Send a heartbeat and confirm the agent status transitions to CONNECTED.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },

  // Protect
  {
    capability_key: 'facts_registry',
    group: 'protect',
    name: 'Grounded Facts, Evidence & Conflicts',
    section_id: 'facts',
    what_it_does: 'Stores verified business facts, uploaded evidence hashes, freshness TTLs, and conflicting source alerts.',
    why_it_matters: 'Ensures actions rely on current, corroborated facts instead of stale agent memory.',
    configure_first: 'Register key entities (for example order:1099) and record facts or evidence files.',
    when_activated: 'Invalidated or expired facts trigger BLOCK or REVALIDATE outcomes on dependent actions.',
    dependencies: ['Entity identifiers matching action targets'],
    how_to_verify: 'Invalidate a fact and verify the Action Gate refuses the dependent action.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'dependency_graph',
    group: 'protect',
    name: 'Causal Dependency Graph',
    section_id: 'dependencies',
    what_it_does: 'Links agent capabilities to the exact entity facts and fields that must remain valid at execution time.',
    why_it_matters: 'Automatically propagates a fact change to every affected action and active lease.',
    configure_first: 'Bind at least one capability (for example logistics.ship) to an entity field (order:1099.status).',
    when_activated: 'Evaluates all bound dependencies on every gate check and invalidates affected leases on drift.',
    dependencies: ['Facts registry'],
    how_to_verify: 'Update the bound fact and confirm the linked action switches from ALLOW to BLOCK.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'policy_studio',
    group: 'protect',
    name: 'Policy Studio & Guardrails',
    section_id: 'policystudio',
    what_it_does: 'Creates and manages tenant-specific rules, spend caps, approval thresholds, and built-in fail-closed safeguards.',
    why_it_matters: 'Translates business and security rules into deterministic runtime enforcement.',
    configure_first: 'Review built-in policies first, then add custom rules for high-impact capabilities.',
    when_activated: 'Every gate evaluation checks active policies; built-in rules do not consume Free custom policy quota.',
    dependencies: ['Role with policy management permission'],
    how_to_verify: 'Create a custom rule targeting a test capability and confirm the matching rule ID appears in the receipt.',
    plan_required: 'free',
    required_capability: 'policies',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'policy_batch_validate',
    group: 'protect',
    name: 'Policy Rollout Dry-Run Validator',
    section_id: 'policystudio',
    what_it_does: 'Batch-validates candidate policy bundles against organization fixtures prior to activation.',
    why_it_matters: 'Reduces policy misconfiguration risk during rapid team iteration.',
    configure_first: 'Upgrade this organization to CCK Pro and supply candidate policy definitions.',
    when_activated: 'Checks conflicts and outcome shifts without modifying active rules.',
    dependencies: ['Pro organization subscription', 'Policy management role'],
    how_to_verify: 'Submit a bundle to POST /api/v1/policies/batch-validate and review validation output.',
    plan_required: 'pro',
    pro_feature_key: 'policy_batch_validate',
    required_capability: 'policies',
    public_availability: 'plan_restricted',
    public_note: 'Available on CCK Pro ($19/month per organization).',
  },
  {
    capability_key: 'contracts_mandates',
    group: 'protect',
    name: 'Effect Contracts, Mandates & Delegations',
    section_id: 'contracts',
    what_it_does: 'Enforces preconditions, idempotency, spend ceilings, delegation scopes, and compensation expectations.',
    why_it_matters: 'Prevents approval reuse, double charges, and authority creep across delegated workflows.',
    configure_first: 'Create a contract or mandate specifying allowed capability, ceiling, and expiration.',
    when_activated: 'Checks contract invariants at both evaluation time and commit time.',
    dependencies: ['Agent registry', 'Grounded facts'],
    how_to_verify: 'Attempt an action exceeding the mandate ceiling and verify the gate blocks or escalates.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },

  // Operate
  {
    capability_key: 'action_gate',
    group: 'operate',
    name: 'Live Action Gate & Gateway Dispatch',
    section_id: 'actiongate',
    what_it_does: 'Evaluates proposed actions and optionally dispatches authorized requests through the CCK Gateway with commit-time re-checking.',
    why_it_matters: 'Closes the gap between agent planning time and actual external execution.',
    configure_first: 'Send actions through /api/v1/actions/evaluate (advisory check) or /api/v1/actions/execute (gateway execution boundary).',
    when_activated: 'Re-verifies facts, leases, kill switches, and contracts before dispatch, recording actual outcomes including UNKNOWN.',
    dependencies: ['Policies', 'Facts & dependencies (recommended)'],
    how_to_verify: 'Execute an action with a simulated timeout and confirm status is recorded as UNKNOWN without automatic double-retry.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'approvals_queue',
    group: 'operate',
    name: 'Human Approval Queue (Separation of Duties)',
    section_id: 'actiongate',
    what_it_does: 'Queues high-impact actions for explicit human review, approval, or rejection.',
    why_it_matters: 'Prevents self-approval by agents or requestors on sensitive mutations.',
    configure_first: 'Configure policies returning REQUIRE_APPROVAL and assign an Approver role.',
    when_activated: 'Freezes execution until a distinct authorized approver decides within the lease window.',
    dependencies: ['Approver role assignment'],
    how_to_verify: 'Trigger a REQUIRE_APPROVAL action and verify a different approver can resolve it.',
    plan_required: 'free',
    required_capability: 'approvals',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'incidents_causal_room',
    group: 'operate',
    name: 'Incidents, Kill Switches & Causal Room',
    section_id: 'incidents',
    what_it_does: 'Tracks UNKNOWN outcomes, circuit-breaker trips, manual kill switches, and shared partner drift investigations.',
    why_it_matters: 'Lets operators stop runaway execution immediately and coordinate reconciliation cleanly.',
    configure_first: 'No setup needed to view incidents; authorize security/supervisor roles to toggle kill switches.',
    when_activated: 'Blocks matching actions immediately while an active kill switch or circuit breaker is engaged.',
    dependencies: ['Action Gate runtime'],
    how_to_verify: 'Engage a test kill switch and verify subsequent evaluations return BLOCK.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },

  // Proof & Audit
  {
    capability_key: 'receipts_audit_chain',
    group: 'proof_audit',
    name: 'Decision Receipts & Audit Hash Chain',
    section_id: 'receipts',
    what_it_does: 'Issues cryptographically signed decision receipts linked into a tamper-evident SHA-256 hash chain.',
    why_it_matters: 'Provides verifiable evidence of why each action was allowed, blocked, or escalated at that exact moment.',
    configure_first: 'Enabled automatically on every workspace evaluation.',
    when_activated: 'Seals inputs, verdict, rule IDs, and parent hash for tenant-scoped chain verification.',
    dependencies: ['Configured signing secret in production'],
    how_to_verify: 'Open GET /api/v1/audits/verify-chain and confirm verified: true.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'replay_recovery',
    group: 'proof_audit',
    name: 'Historical Replay & Drift Recovery',
    section_id: 'replay',
    what_it_does: 'Compares the decision snapshot recorded at execution time against current live business state.',
    why_it_matters: 'Clarifies whether past actions would still be valid today and guides safe remediation.',
    configure_first: 'Generate at least one decision receipt.',
    when_activated: 'Replays rules read-only without re-executing external side effects.',
    dependencies: ['Decision receipts', 'Fact registry'],
    how_to_verify: 'Inspect any receipt, modify the related fact, and run Analyze Current-State Drift.',
    plan_required: 'free',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'compliance_bundle_export',
    group: 'proof_audit',
    name: 'Signed Compliance Export Bundle',
    section_id: 'receipts',
    what_it_does: 'Exports a structured, signed bundle of tenant receipts, policies, and chain verification metadata.',
    why_it_matters: 'Streamlines security reviews and audit evidence preparation.',
    configure_first: 'Upgrade this organization to CCK Pro and use an authorized audit/owner role.',
    when_activated: 'Packages tenant-only records with hash-chain integrity proofs.',
    dependencies: ['Pro organization subscription', 'Audit export role'],
    how_to_verify: 'Request the export bundle and verify the included chain verification digest.',
    plan_required: 'pro',
    pro_feature_key: 'compliance_bundle_export',
    required_capability: 'audit_exports',
    public_availability: 'plan_restricted',
    public_note: 'Available on CCK Pro ($19/month per organization).',
  },

  // Organization & Admin
  {
    capability_key: 'organizations_rbac',
    group: 'org_admin',
    name: 'Organizations, Team Invitations & RBAC',
    section_id: 'organizations',
    what_it_does: 'Manages isolated organizations, team member invitations, and 12 distinct role permission boundaries.',
    why_it_matters: 'Enforces least-privilege separation between owners, developers, approvers, auditors, billing admins, and agents.',
    configure_first: 'Create invitations from Organizations & Team. Note: manual copy-link sharing is used when no email provider is configured.',
    when_activated: 'Scopes all records, keys, and billing subscriptions strictly to the active organization.',
    dependencies: ['Org owner/admin role'],
    how_to_verify: 'Invite a viewer or auditor and confirm mutating endpoints return HTTP 403.',
    plan_required: 'free',
    required_capability: 'members',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'vault_and_webhooks',
    group: 'org_admin',
    name: 'Secrets Vault & Alert Webhooks',
    section_id: 'settings',
    what_it_does: 'Manages leased workspace secrets and HMAC-signed outbound security alert webhooks.',
    why_it_matters: 'Minimizes standing credential exposure and delivers verified notifications when high-risk blocks happen.',
    configure_first: 'Add a secret or register an HTTPS webhook destination (active items count against Free limits; revoke/pause frees slots).',
    when_activated: 'Encrypts signing secrets at rest, redacts sensitive delivery fields, and isolates deliveries strictly by tenant.',
    dependencies: ['Security/supervisor role'],
    how_to_verify: 'Trigger a webhook test and confirm cross-tenant access returns HTTP 403.',
    plan_required: 'free',
    required_capability: 'security',
    public_availability: 'available_and_ready',
  },
  {
    capability_key: 'billing_whop',
    group: 'org_admin',
    name: 'Organization Billing (Whop Pro Monthly)',
    section_id: 'billing',
    what_it_does: 'Manages Free vs Pro Monthly ($19/month per organization) subscriptions, usage quotas, and webhook-driven reconciliation.',
    why_it_matters: 'Keeps billing strictly per organization with transparent capacity counts and no unexpected quota resets.',
    configure_first: 'Configure WHOP_API_KEY, WHOP_PRO_MONTHLY_PLAN_ID, and WHOP_WEBHOOK_SECRET for live or sandbox checkout.',
    when_activated: 'Creates hosted Whop checkout sessions; Pro entitlements activate only after verified webhook settlement.',
    dependencies: ['Billing role (org_owner/admin/supervisor/billing_admin)', 'Whop provider configuration'],
    how_to_verify: 'Inspect GET /api/v1/billing/subscription and verify usage counts match active records.',
    plan_required: 'free',
    required_capability: 'billing',
    integration_dependency: 'whop',
    public_availability: 'available_not_configured',
    public_note: 'Requires Whop API key, plan ID, and webhook secret to process hosted checkout.',
  },
  {
    capability_key: 'workspace_guardrail_settings',
    group: 'org_admin',
    name: 'Workspace Security & Guardrail Floor',
    section_id: 'settings',
    what_it_does: 'Controls default guardrail mode, enforce_guardrail_floor lock, privacy opt-out, and default project rate caps.',
    why_it_matters: 'Prevents individual agents from silently downgrading enforcement to OBSERVE_ONLY.',
    configure_first: 'Review default_guardrail_mode and enable enforce_guardrail_floor for production orgs.',
    when_activated: 'Server-side Action Gate resolves effective mode centrally, preserving REQUIRE_APPROVAL and fail-closed stale checks.',
    dependencies: ['Admin or security admin role'],
    how_to_verify: 'Enable enforce_guardrail_floor and verify OBSERVE_ONLY cannot bypass blocking.',
    plan_required: 'free',
    required_capability: 'config',
    public_availability: 'available_and_ready',
  },
];

function checkRoleCapabilityAllowed(
  userRole: string,
  def: CapabilityStaticDefinition,
): boolean {
  const caps = getRoleCapabilities(userRole);
  if (!isSectionAllowedForRole(def.section_id, userRole)) {
    return false;
  }
  switch (def.required_capability) {
    case 'org':
      return caps.canManageOrg;
    case 'members':
      return caps.canManageMembers;
    case 'security':
      return caps.canManageSecurity;
    case 'policies':
      return caps.canManagePolicies;
    case 'billing':
      return caps.canManageBilling;
    case 'approvals':
      return caps.canApproveActions;
    case 'audit_exports':
      return caps.canReadAuditExports;
    case 'config':
      return caps.canConfigureWorkspace;
    case 'runtime':
      return caps.canOperateRuntime;
    default:
      return true;
  }
}

export function resolveTenantCapabilityDirectory(params: {
  userRole: string;
  entitlements: TenantEntitlementsSummary;
  integrations: CapabilityIntegrationContext;
  org: CapabilityOrgContext;
}): {
  tenant_id: string;
  role: string;
  plan_key: string;
  is_pro: boolean;
  groups: CapabilityGroupMeta[];
  capabilities: ResolvedCapabilityStatus[];
  summary_counts: Record<CapabilityState, number>;
  integration_health: CapabilityIntegrationContext;
  generated_at: string;
} {
  const { userRole, entitlements, integrations, org } = params;
  const summary_counts: Record<CapabilityState, number> = {
    available_and_ready: 0,
    available_not_configured: 0,
    disabled_by_admin: 0,
    role_restricted: 0,
    plan_restricted: 0,
    integration_unavailable: 0,
    blocked_by_policy: 0,
  };

  const capabilities: ResolvedCapabilityStatus[] = CAPABILITY_CATALOG.map((def) => {
    const rbac_allowed = checkRoleCapabilityAllowed(userRole, def);
    const entitlement_allowed =
      def.plan_required === 'free' ||
      (entitlements.is_pro && (!def.pro_feature_key || Boolean(entitlements.pro_features[def.pro_feature_key])));

    let integration_configured = true;
    let integrationUnavailable = false;
    let integrationReason = '';
    if (def.integration_dependency === 'whop') {
      integration_configured = integrations.whopConfigured;
      if (!integrations.whopConfigured) {
        integrationReason = 'Whop checkout credentials are not configured on this server.';
      }
    } else if (def.integration_dependency === 'github') {
      integration_configured = integrations.githubAppReady || integrations.githubOauthReady;
      if (!integration_configured) {
        integrationReason = 'Live GitHub App credentials are not configured. Local CI gate-check remains available.';
      }
    } else if (def.integration_dependency === 'email') {
      integration_configured = integrations.emailProviderConfigured;
      if (!integrations.emailProviderConfigured) {
        integrationReason = 'Automated email delivery is not configured; manual copy-link flow is active.';
      }
    } else if (def.integration_dependency === 'postgres') {
      integration_configured = integrations.postgresConnected;
      integrationUnavailable = !integrations.postgresConnected;
      if (!integrations.postgresConnected) {
        integrationReason = 'PostgreSQL database is unavailable.';
      }
    } else if (def.integration_dependency === 'supabase_auth') {
      integration_configured = integrations.supabaseAuthConfigured;
      if (!integrations.supabaseAuthConfigured) {
        integrationReason = 'External auth provider is not configured; local workspace auth is active.';
      }
    }

    // Check org-level setup completeness for core workflow items
    let needsOrgSetup = false;
    let setupReason = '';
    if (def.capability_key === 'agent_registry' && org.agentsCount === 0) {
      needsOrgSetup = true;
      setupReason = 'No agents registered in this organization yet.';
    } else if (def.capability_key === 'facts_registry' && org.factsCount === 0) {
      needsOrgSetup = true;
      setupReason = 'No business facts recorded yet.';
    } else if (def.capability_key === 'vault_and_webhooks' && org.alertWebhooksCount === 0 && org.secretsCount === 0) {
      needsOrgSetup = true;
      setupReason = 'No vault secrets or alert webhooks configured yet.';
    } else if (def.capability_key === 'github_app_impact' && integration_configured && org.githubConnectionsCount === 0) {
      needsOrgSetup = true;
      setupReason = 'GitHub App is configured, waiting for repository installation.';
    }

    const disabled_by_admin =
      def.capability_key === 'action_gate' && org.defaultGuardrailMode === 'OBSERVE_ONLY' && !org.enforceGuardrailFloor;
    const policy_blocking = def.capability_key === 'action_gate' && org.killSwitchActive;

    let state: CapabilityState = 'available_and_ready';
    let reason = 'Available and ready for your organization.';

    if (policy_blocking) {
      state = 'blocked_by_policy';
      reason = 'An active kill switch is currently blocking live executions in this organization.';
    } else if (!rbac_allowed) {
      state = 'role_restricted';
      reason = `Your current role (${userRole}) does not have permission for this module.`;
    } else if (!entitlement_allowed) {
      state = 'plan_restricted';
      reason = 'Requires an active CCK Pro subscription ($19/month per organization).';
    } else if (integrationUnavailable) {
      state = 'integration_unavailable';
      reason = integrationReason || 'Required backing service is currently unavailable.';
    } else if (disabled_by_admin) {
      state = 'disabled_by_admin';
      reason = 'Workspace default guardrail mode is set to OBSERVE_ONLY by an administrator.';
    } else if (!integration_configured) {
      state = 'available_not_configured';
      reason = integrationReason || 'Requires external integration configuration.';
    } else if (needsOrgSetup) {
      state = 'available_not_configured';
      reason = setupReason;
    }

    summary_counts[state] += 1;

    return {
      capability_key: def.capability_key,
      group: def.group,
      name: def.name,
      section_id: def.section_id,
      what_it_does: def.what_it_does,
      why_it_matters: def.why_it_matters,
      configure_first: def.configure_first,
      when_activated: def.when_activated,
      dependencies: def.dependencies,
      how_to_verify: def.how_to_verify,
      state,
      state_label: CAPABILITY_STATE_LABELS[state],
      reason,
      plan_required: def.plan_required,
      dimensions: {
        rbac_allowed,
        entitlement_allowed,
        org_enabled: !disabled_by_admin,
        integration_configured,
        runtime_healthy: !integrationUnavailable,
        policy_blocking,
      },
      activation_target: `/?section=${def.section_id}`,
    };
  });

  return {
    tenant_id: org.tenantId,
    role: userRole,
    plan_key: entitlements.plan_key,
    is_pro: entitlements.is_pro,
    groups: CAPABILITY_GROUPS,
    capabilities,
    summary_counts,
    integration_health: integrations,
    generated_at: new Date().toISOString(),
  };
}

export function getPublicCapabilityDirectory(integrations: {
  whopConfigured: boolean;
  githubAppReady: boolean;
  githubOauthReady: boolean;
}) {
  return {
    groups: CAPABILITY_GROUPS,
    capabilities: CAPABILITY_CATALOG.map((def) => {
      let state: CapabilityState = def.public_availability;
      if (def.integration_dependency === 'whop') {
        state = integrations.whopConfigured ? 'available_and_ready' : 'available_not_configured';
      } else if (def.integration_dependency === 'github') {
        state = integrations.githubAppReady || integrations.githubOauthReady
          ? 'available_and_ready'
          : 'available_not_configured';
      }
      return {
        capability_key: def.capability_key,
        group: def.group,
        name: def.name,
        section_id: def.section_id,
        what_it_does: def.what_it_does,
        why_it_matters: def.why_it_matters,
        configure_first: def.configure_first,
        plan_required: def.plan_required,
        state,
        state_label: CAPABILITY_STATE_LABELS[state],
        note: def.public_note || null,
      };
    }),
  };
}
