export type CCKRole =
  | 'org_owner'
  | 'admin'
  | 'supervisor'
  | 'security_admin'
  | 'approver'
  | 'developer'
  | 'operator'
  | 'billing_admin'
  | 'auditor'
  | 'viewer'
  | 'agent_principal'
  | 'agent';

export interface RoleCapabilities {
  role: CCKRole;
  label: string;
  canManageOrg: boolean;
  canManageMembers: boolean;
  canManageSecurity: boolean;
  canManagePolicies: boolean;
  canManageBilling: boolean;
  canApproveActions: boolean;
  canReadAuditExports: boolean;
  canConfigureWorkspace: boolean;
  canGenerateKeys: boolean;
  canRotateOrRevokeKeys: boolean;
  canOperateRuntime: boolean;
  canEditFactsAndEvidence: boolean;
  isReadOnly: boolean;
  isAgentIdentity: boolean;
}

const ORG_OWNER_SET = new Set<string>(['org_owner', 'admin', 'supervisor']);
const SUPERVISOR_SET = new Set<string>(['org_owner', 'admin', 'supervisor', 'security_admin']);
const APPROVAL_SET = new Set<string>(['org_owner', 'admin', 'supervisor', 'security_admin', 'approver']);
const BILLING_SET = new Set<string>(['org_owner', 'admin', 'supervisor', 'billing_admin']);
const AUDIT_READ_SET = new Set<string>(['org_owner', 'admin', 'supervisor', 'security_admin', 'auditor']);
const HUMAN_CONFIG_SET = new Set<string>(['org_owner', 'admin', 'supervisor', 'security_admin', 'developer']);
const WRITE_SET = new Set<string>([
  'org_owner',
  'admin',
  'supervisor',
  'security_admin',
  'developer',
  'operator',
  'agent_principal',
  'agent',
]);

const ROLE_LABELS: Record<string, string> = {
  org_owner: 'Organization Owner',
  admin: 'Administrator',
  supervisor: 'Supervisor',
  security_admin: 'Security Admin',
  approver: 'Human Approver',
  developer: 'Developer',
  operator: 'Operator',
  billing_admin: 'Billing Admin',
  auditor: 'Auditor (Read-Only)',
  viewer: 'Viewer (Read-Only)',
  agent_principal: 'Agent Principal',
  agent: 'Agent Key',
};

export function getRoleCapabilities(rawRole?: string | null): RoleCapabilities {
  const role = ((rawRole || 'viewer').trim().toLowerCase() as CCKRole) || 'viewer';
  return {
    role,
    label: ROLE_LABELS[role] || role,
    canManageOrg: ORG_OWNER_SET.has(role),
    canManageMembers: ORG_OWNER_SET.has(role),
    canManageSecurity: SUPERVISOR_SET.has(role),
    canManagePolicies: SUPERVISOR_SET.has(role),
    canManageBilling: BILLING_SET.has(role),
    canApproveActions: APPROVAL_SET.has(role),
    canReadAuditExports: AUDIT_READ_SET.has(role),
    canConfigureWorkspace: HUMAN_CONFIG_SET.has(role),
    canGenerateKeys: HUMAN_CONFIG_SET.has(role),
    canRotateOrRevokeKeys: SUPERVISOR_SET.has(role),
    canOperateRuntime: WRITE_SET.has(role),
    canEditFactsAndEvidence: WRITE_SET.has(role),
    isReadOnly: role === 'auditor' || role === 'viewer',
    isAgentIdentity: role === 'agent' || role === 'agent_principal',
  };
}

// Consolidated section mapping so legacy ?section=<id> URLs resolve cleanly to their
// unified navigation home and corresponding secondary tab.
export type ConsolidatedNavTarget = {
  section: string;
  subTab?: string;
};

export const LEGACY_SECTION_TARGETS: Record<string, ConsolidatedNavTarget> = {
  failurelab: { section: 'testing_labs', subTab: 'failurelab' },
  scenarios: { section: 'testing_labs', subTab: 'scenarios' },
  benchmark: { section: 'testing_labs', subTab: 'benchmark' },
  architecture: { section: 'testing_labs', subTab: 'architecture' },
  integrations: { section: 'connect_agent', subTab: 'integrations' },
  tool_mcp_gateway: { section: 'connect_agent', subTab: 'tool_mcp_gateway' },
  mcp_governance: { section: 'connect_agent', subTab: 'mcp_governance' },
  fact_intelligence: { section: 'facts', subTab: 'fact_intelligence' },
  conflicts: { section: 'facts', subTab: 'conflicts' },
  mandates: { section: 'contracts', subTab: 'mandates' },
  delegations: { section: 'contracts', subTab: 'delegations' },
  trustverifier: { section: 'receipts', subTab: 'trustverifier' },
  capabilities: { section: 'receipts', subTab: 'capabilities' },
  skills: { section: 'evaluations', subTab: 'skills' },
  gate: { section: 'actiongate' },
  policies: { section: 'policystudio' },
  mcp_gateway: { section: 'connect_agent', subTab: 'tool_mcp_gateway' },
  team: { section: 'organizations' },
  ecosystem: { section: 'developer_ecosystem' },
};

export function resolveConsolidatedNavTarget(sectionId: string): ConsolidatedNavTarget {
  return LEGACY_SECTION_TARGETS[sectionId] || { section: sectionId };
}

export function canonicalizeNavSection(sectionId: string): string {
  return LEGACY_SECTION_TARGETS[sectionId]?.section || sectionId;
}

// Sections shown during Guided Onboarding (Stage B) so brand-new users focus on
// setup & essential operational verification without overwhelming views.
export const GUIDED_ONBOARDING_SECTIONS = new Set<string>([
  'overview',
  'playground',
  'simulator',
  'github_impact',
  'developer_ecosystem',
  'connect_agent',
  'facts',
  'dependencies',
  'policystudio',
  'contracts',
  'actiongate',
  'approvals',
  'receipts',
  'replay',
  'organizations',
  'projects',
  'apikeys',
  'billing',
  'settings',
]);

const ROLE_SECTION_ALLOWLIST: Partial<Record<CCKRole, Set<string>>> = {
  auditor: new Set([
    'overview',
    'agents',
    'facts',
    'dependencies',
    'replay',
    'incidents',
    'causal_room',
    'audit',
    'receipts',
    'trustverifier',
    'capabilities',
    'organizations',
    'diagnostics',
    'billing',
    'developer_ecosystem',
  ]),
  billing_admin: new Set([
    'overview',
    'billing',
    'projects',
    'organizations',
    'diagnostics',
  ]),
  approver: new Set([
    'overview',
    'actiongate',
    'approvals',
    'replay',
    'facts',
    'fact_intelligence',
    'conflicts',
    'dependencies',
    'receipts',
    'trustverifier',
    'capabilities',
    'incidents',
    'causal_room',
    'audit',
  ]),
  viewer: new Set([
    'overview',
    'agents',
    'facts',
    'fact_intelligence',
    'conflicts',
    'dependencies',
    'receipts',
    'trustverifier',
    'capabilities',
    'audit',
    'billing',
    'diagnostics',
  ]),
  operator: new Set([
    'overview',
    'playground',
    'connect_agent',
    'tool_mcp_gateway',
    'actiongate',
    'agents',
    'facts',
    'fact_intelligence',
    'conflicts',
    'dependencies',
    'approvals',
    'receipts',
    'trustverifier',
    'capabilities',
    'replay',
    'incidents',
    'causal_room',
    'diagnostics',
  ]),
  developer: new Set([
    'overview',
    'playground',
    'simulator',
    'testing_labs',
    'failurelab',
    'scenarios',
    'benchmark',
    'architecture',
    'developer_ecosystem',
    'connect_agent',
    'integrations',
    'tool_mcp_gateway',
    'mcp_governance',
    'facts',
    'fact_intelligence',
    'conflicts',
    'dependencies',
    'contracts',
    'actiongate',
    'agents',
    'causal_room',
    'receipts',
    'trustverifier',
    'capabilities',
    'replay',
    'evaluations',
    'skills',
    'projects',
    'apikeys',
    'github_impact',
    'billing',
    'diagnostics',
  ]),
  security_admin: new Set([
    'overview',
    'playground',
    'simulator',
    'testing_labs',
    'developer_ecosystem',
    'connect_agent',
    'tool_mcp_gateway',
    'mcp_governance',
    'facts',
    'fact_intelligence',
    'conflicts',
    'dependencies',
    'policystudio',
    'contracts',
    'mandates',
    'delegations',
    'budgets',
    'secure_runtime',
    'actiongate',
    'approvals',
    'agents',
    'incidents',
    'causal_room',
    'killswitch',
    'receipts',
    'trustverifier',
    'capabilities',
    'audit',
    'replay',
    'evaluations',
    'skills',
    'organizations',
    'projects',
    'apikeys',
    'github_impact',
    'settings',
    'diagnostics',
  ]),
};

export function isSectionAllowedForRole(sectionId: string, role?: string | null): boolean {
  const normalized = ((role || 'viewer').trim().toLowerCase() as CCKRole) || 'viewer';
  if (normalized === 'org_owner' || normalized === 'admin' || normalized === 'supervisor') {
    return true;
  }
  const allow = ROLE_SECTION_ALLOWLIST[normalized];
  const canonical = canonicalizeNavSection(sectionId);
  if (!allow) {
    return sectionId === 'overview' || sectionId === 'receipts' || canonical === 'overview' || canonical === 'receipts';
  }
  return allow.has(sectionId) || (sectionId !== canonical && allow.has(canonical));
}

export function filterNavItemsForContext<T extends { id: string }>(
  items: T[],
  options: {
    role?: string | null;
    isSandbox: boolean;
    onboardingComplete: boolean;
    showAdvancedModules: boolean;
  }
): { visibleItems: T[]; hiddenAdvancedCount: number } {
  const roleAllowed = items.filter((item) => isSectionAllowedForRole(item.id, options.role));

  if (options.isSandbox) {
    return { visibleItems: roleAllowed, hiddenAdvancedCount: 0 };
  }

  const isAdminFamily = ORG_OWNER_SET.has((options.role || '').toLowerCase());
  if (isAdminFamily && !options.onboardingComplete && !options.showAdvancedModules) {
    const focused = roleAllowed.filter((item) => GUIDED_ONBOARDING_SECTIONS.has(item.id));
    return {
      visibleItems: focused,
      hiddenAdvancedCount: Math.max(0, roleAllowed.length - focused.length),
    };
  }

  return { visibleItems: roleAllowed, hiddenAdvancedCount: 0 };
}
