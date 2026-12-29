/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Terminal,
  Database,
  Layers,
  Fingerprint,
  RefreshCw,
  Cpu,
  Server,
  Play,
  Copy,
  Check,
  Clock,
  Key,
  Activity,
  Cloud,
  Lock,
  Users,
  Sparkles,
  CheckSquare,
  Zap,
  Plus,
  Trash2,
  LogIn,
  LogOut,
  ExternalLink,
  Menu,
  X,
  Moon,
  Sun,
  GitBranch,
  Shield,
  Eye,
  EyeOff,
  Code,
  FileText,
  ChevronDown,
  Info,
  Download,
  Share2,
  Printer,
  FlaskConical,
  FileCheck,
  WifiOff,
  Gauge,
  ArrowLeft,
  ArrowRight,
  Bot,
  GitMerge,
  Wallet,
  FileCheck2,
  OctagonAlert,
  GitCompare,
  Award,
  Globe,
  CreditCard,
  Plug,
  RotateCw,
  Upload,
  Building2,
  Settings,
  GitPullRequest,
  Search,
  Mail,
} from 'lucide-react';
import { PWAInstallButton } from './components/PWAInstallButton';
import type { McpProbeState, SdkProbeState } from './components/ConnectAgentHubView';
import {
  getSupabaseClient,
  subscribeToSupabaseAuth,
  updateSupabasePassword,
  resendSupabaseSignupConfirmation,
  signOutSupabase,
  formatSupabaseAuthError,
} from './supabase';
import type { EntitlementsPayload } from './components/BillingPricingView';
import { PublicHomepage } from './components/PublicHomepage';
import { SmartDashboardView, type DashboardSummaryPayload } from './components/SmartDashboardView';
import type { PlaygroundScenarioSpec } from './components/experiences/ActionPlaygroundView';
import type { ScanReport } from './intelligence/types';

const ConnectAgentHubView = React.lazy(() =>
  import('./components/ConnectAgentHubView').then((m) => ({ default: m.ConnectAgentHubView }))
);
const ContractsView = React.lazy(() =>
  import('./components/assurance/ContractsView').then((m) => ({ default: m.ContractsView }))
);
const ConflictsView = React.lazy(() =>
  import('./components/assurance/ConflictsView').then((m) => ({ default: m.ConflictsView }))
);
const MandatesView = React.lazy(() =>
  import('./components/assurance/MandatesView').then((m) => ({ default: m.MandatesView }))
);
const SkillsRegistryView = React.lazy(() =>
  import('./components/assurance/SkillsRegistryView').then((m) => ({ default: m.SkillsRegistryView }))
);
const EvaluationsView = React.lazy(() =>
  import('./components/assurance/EvaluationsView').then((m) => ({ default: m.EvaluationsView }))
);
const IncidentsView = React.lazy(() =>
  import('./components/assurance/IncidentsView').then((m) => ({ default: m.IncidentsView }))
);
const DelegationsView = React.lazy(() =>
  import('./components/governance/DelegationsView').then((m) => ({ default: m.DelegationsView }))
);
const BudgetGuardView = React.lazy(() =>
  import('./components/governance/BudgetGuardView').then((m) => ({ default: m.BudgetGuardView }))
);
const McpGovernanceView = React.lazy(() =>
  import('./components/governance/McpGovernanceView').then((m) => ({ default: m.McpGovernanceView }))
);
const CapabilityEvidenceView = React.lazy(() =>
  import('./components/governance/CapabilityEvidenceView').then((m) => ({ default: m.CapabilityEvidenceView }))
);
const AgentPlaygroundModal = React.lazy(() =>
  import('./components/AgentPlaygroundModal').then((m) => ({ default: m.AgentPlaygroundModal }))
);
const PreflightSimulatorView = React.lazy(() =>
  import('./components/unicorn/PreflightSimulatorView').then((m) => ({ default: m.PreflightSimulatorView }))
);
const KillSwitchBreakerView = React.lazy(() =>
  import('./components/unicorn/KillSwitchBreakerView').then((m) => ({ default: m.KillSwitchBreakerView }))
);
const PolicyStudioCiView = React.lazy(() =>
  import('./components/unicorn/PolicyStudioCiView').then((m) => ({ default: m.PolicyStudioCiView }))
);
const TrustVerifierView = React.lazy(() =>
  import('./components/unicorn/TrustVerifierView').then((m) => ({ default: m.TrustVerifierView }))
);
const FactRadarIntelligenceView = React.lazy(() =>
  import('./components/intelligence/FactRadarIntelligenceView').then((m) => ({ default: m.FactRadarIntelligenceView }))
);
const ToolMcpRuntimeView = React.lazy(() =>
  import('./components/intelligence/ToolMcpRuntimeView').then((m) => ({ default: m.ToolMcpRuntimeView }))
);
const SecureRuntimeProtectionView = React.lazy(() =>
  import('./components/intelligence/SecureRuntimeProtectionView').then((m) => ({ default: m.SecureRuntimeProtectionView }))
);
const DeveloperEcosystemView = React.lazy(() =>
  import('./components/intelligence/DeveloperEcosystemView').then((m) => ({ default: m.DeveloperEcosystemView }))
);
const BillingPricingView = React.lazy(() =>
  import('./components/BillingPricingView').then((m) => ({ default: m.BillingPricingView }))
);
const OrganizationsTeamView = React.lazy(() =>
  import('./components/OrganizationsAndSettingsViews').then((m) => ({ default: m.OrganizationsTeamView }))
);
const ReplayRecoveryView = React.lazy(() =>
  import('./components/OrganizationsAndSettingsViews').then((m) => ({ default: m.ReplayRecoveryView }))
);
const WorkspaceSettingsView = React.lazy(() =>
  import('./components/OrganizationsAndSettingsViews').then((m) => ({ default: m.WorkspaceSettingsView }))
);
const ReceiptCausalChainPanel = React.lazy(() =>
  import('./components/ReceiptCausalChainPanel').then((m) => ({ default: m.ReceiptCausalChainPanel }))
);
const ActionPlaygroundView = React.lazy(() =>
  import('./components/experiences/ActionPlaygroundView').then((m) => ({ default: m.ActionPlaygroundView }))
);
const GitHubChangeImpactView = React.lazy(() =>
  import('./components/experiences/GitHubChangeImpactView').then((m) => ({ default: m.GitHubChangeImpactView }))
);
const CausalRoomView = React.lazy(() =>
  import('./components/experiences/CausalRoomView').then((m) => ({ default: m.CausalRoomView }))
);
const CommandPaletteModal = React.lazy(() =>
  import('./components/CommandPaletteModal').then((m) => ({ default: m.CommandPaletteModal }))
);
import {
  getRoleCapabilities,
  filterNavItemsForContext,
  isSectionAllowedForRole,
  resolveConsolidatedNavTarget,
} from './utils/rbac';
import type {
  ActionContractRecord,
  ContractExecutionRecord,
  FactVersionHistoryRecord,
  ConflictRecord,
  RevalidationNoticeRecord,
  AgentMandateRecord,
  BusinessInvariantRule,
  SkillRecord,
  SkillImpactReceiptRecord,
  IncidentRecord,
  CorrectionPackRecord,
  ReplayPackRecord,
} from './assurance/types';
import type {
  DelegationRecord,
  BudgetPolicyRecord,
  McpServerRecord,
  CapabilityEvidenceReceiptRecord,
} from './governance/types';

// -------------------------------------------------------------
// Type Definitions
// -------------------------------------------------------------
export interface AgentItem {
  agent_id: string;
  project_id: string;
  tenant_id: string;
  name: string;
  framework: string;
  target_capability: string;
  target_resource: string;
  guardrail_mode: 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY';
  freshness_ttl_seconds: number;
  webhook_url?: string;
  created_at: string;
  last_evaluated_at?: string;
  last_seen_at?: string;
  total_evaluations: number;
  blocked_evaluations: number;
  status: 'CONNECTED' | 'DISCONNECTED' | 'INVALID_CREDENTIALS' | 'REVOKED' | 'ERROR';
  key_id?: string;
}
interface SystemStatus {
  status: string;
  engine_version: string;
  database: string;
  schema_version?: number;
  total_policies: number;
  active_policies: number;
  total_audits: number;
  audit_chain_verified: boolean;
  pending_approvals_count: number;
  active_projects_count: number;
  total_facts_tracked?: number;
}

interface ProjectItem {
  project_id: string;
  name: string;
  tenant_id: string;
  description: string;
  connectors: string[];
  rate_limit_per_minute: number;
  active_agents: number;
  created_at: string;
}

interface ApiKeyItem {
  key_id: string;
  project_id: string;
  name: string;
  key_prefix: string;
  scopes?: string[];
  created_at: string;
  last_used_at?: string | null;
  rotated_from_key_id?: string | null;
  revoked_at?: string | null;
  is_active: boolean;
  token?: string;
  note?: string;
}

interface FactItem {
  entity_id: string;
  field_name: string;
  value: unknown;
  source: string;
  version: number;
  state: 'VALID' | 'INVALIDATED' | 'STALE' | 'UNKNOWN' | 'CONFLICT';
  evidence_id?: string;
  observed_at: string;
  ttl_seconds?: number;
  source_event_id?: string;
  source_sequence?: number;
  event_time?: string;
  invalidation_reason?: string;
}

interface DependencyItem {
  dep_id: string;
  project_id: string;
  action_capability: string;
  required_fact_entity: string;
  required_fact_field: string;
  max_age_seconds: number;
  created_at: string;
}

interface EvidenceItem {
  evidence_id: string;
  entity_id: string;
  field_name: string;
  raw_payload: Record<string, unknown>;
  source: string;
  observed_at: string;
  payload_hash: string;
  revoked?: boolean;
  integrity_status?: 'VALID' | 'EXPIRED' | 'REVOKED' | 'CORRUPTED';
  revocation_reason?: string;
  expires_at?: string;
}

interface PolicyItem {
  rule_id: string;
  name: string;
  description: string;
  capability_pattern: string;
  target_pattern: string;
  action_effect: string;
  risk_level: string;
  is_active: boolean;
}

interface PendingApproval {
  approval_id: string;
  action_id: string;
  agent_id: string;
  capability: string;
  target: string;
  command: string;
  reason: string;
  status: string;
  created_at: string;
  reviewer?: string;
  action_digest?: string;
  amount_usd?: number;
  destination?: string;
  fact_refs?: Array<{ entity_id: string; field_name: string; version: number }>;
  expires_at?: string;
  invalidated_reason?: string;
  consumed_at?: string;
}

interface AuditRecordItem {
  audit_id: string;
  action_id: string;
  agent_id: string;
  action_hash: string;
  previous_hash: string;
  verdict: {
    decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
    risk_score: number;
    reasoning?: string;
  };
  execution_status: string;
  recorded_at: string;
}

interface ScenarioItem {
  scenario_id: string;
  title: string;
  category: string;
  file?: string;
  steps_count?: number;
}

interface ConnectorItem {
  connector_id: string;
  name: string;
  status: string;
  capabilities: string[];
  supports_conditional_writes: boolean;
  supports_compensation: boolean;
  read_only: boolean;
  is_stub: boolean;
  latency_ms: number | null;
  checked_at?: string;
  check_detail?: string;
  description: string;
}

interface DecisionReceiptItem {
  receipt_id: string;
  action_id: string;
  timestamp: string;
  status: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
  action: {
    capability: string;
    target: string;
    command: string;
    severity?: string;
  };
  agent_id: string;
  entity_id: string;
  relevant_facts: Array<{
    entity_id: string;
    field_name: string;
    value: unknown;
    state: string;
    version: number;
    observed_at: string;
  }>;
  evidence: Array<{
    evidence_id: string;
    source: string;
    payload_hash: string;
    observed_at: string;
    integrity_status?: string;
  }>;
  dependency: {
    dep_id?: string;
    required_fact_entity?: string;
    required_fact_field?: string;
    max_age_seconds?: number;
    drift_detected?: boolean;
  };
  matched_policies: Array<{
    rule_id: string;
    name: string;
  }>;
  verdict: {
    decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
    risk_score: number;
    reasoning: string;
    remediation_suggestions?: string[];
  };
  audit_ref: {
    audit_id: string;
    action_hash: string;
    previous_hash: string;
  };
  proof?: {
    payload_digest?: string;
    hmac_signature?: string;
    algorithm?: string;
    key_id?: string;
    ed25519_signature?: string;
  };
  certificate_ref?: {
    certificate_id: string;
    action_digest: string;
    expires_at: string;
    nonce?: string;
    kid?: string;
  };
  causal_lease_ref?: {
    lease_id: string;
    certificate_id: string;
    status?: string;
    action_digest: string;
    expires_at: string;
    invalidated_by_impact_id?: string;
  };
  effect_footprint?: {
    expected_direct_effects: string[];
    expected_indirect_effects: string[];
    affected_resources: string[];
    downstream_operation: string;
    verification_method: string;
    expected_status_range?: [number, number];
  };
  effect_verification?: {
    status: 'VERIFIED' | 'MISMATCH' | 'UNCERTAIN' | 'NOT_EXECUTED' | 'PENDING_VERIFICATION';
    verification_method: string;
    expected_effects: string[];
    matched_effects: string[];
    unmet_effects: string[];
    affected_resources: string[];
    actual_status: number | null;
    actual_downstream_ref?: string;
    actual_effect_summary: string;
    downstream_dispatched: boolean;
    verified_at: string;
    proof_digest?: string;
  };
  causal_impact_refs?: Array<{
    impact_id: string;
    trigger_type: string;
    trigger_ref: string;
    reason: string;
    created_at: string;
  }>;
  historical_snapshot?: Record<string, any>;
  redacted: boolean;
  shareable_token: string;
}

type NavSection =
  | 'overview'
  | 'connect_agent'
  | 'testing_labs'
  | 'delegations'
  | 'budgets'
  | 'mcp_governance'
  | 'capabilities'
  | 'contracts'
  | 'conflicts'
  | 'mandates'
  | 'skills'
  | 'evaluations'
  | 'incidents'
  | 'agents'
  | 'failurelab'
  | 'receipts'
  | 'benchmark'
  | 'architecture'
  | 'projects'
  | 'apikeys'
  | 'integrations'
  | 'facts'
  | 'dependencies'
  | 'actiongate'
  | 'approvals'
  | 'audit'
  | 'scenarios'
  | 'diagnostics'
  | 'simulator'
  | 'killswitch'
  | 'policystudio'
  | 'trustverifier'
  | 'fact_intelligence'
  | 'tool_mcp_gateway'
  | 'secure_runtime'
  | 'developer_ecosystem'
  | 'organizations'
  | 'playground'
  | 'github_impact'
  | 'causal_room'
  | 'replay'
  | 'settings'
  | 'billing';

const VALID_NAV_SECTIONS: ReadonlySet<NavSection> = new Set<NavSection>([
  'overview',
  'connect_agent',
  'testing_labs',
  'architecture',
  'projects',
  'apikeys',
  'integrations',
  'facts',
  'dependencies',
  'actiongate',
  'approvals',
  'audit',
  'scenarios',
  'diagnostics',
  'agents',
  'failurelab',
  'receipts',
  'benchmark',
  'contracts',
  'conflicts',
  'mandates',
  'skills',
  'evaluations',
  'incidents',
  'delegations',
  'budgets',
  'mcp_governance',
  'capabilities',
  'simulator',
  'killswitch',
  'policystudio',
  'trustverifier',
  'fact_intelligence',
  'tool_mcp_gateway',
  'secure_runtime',
  'developer_ecosystem',
  'organizations',
  'playground',
  'github_impact',
  'causal_room',
  'replay',
  'settings',
  'billing',
]);

type TestingLabTab = 'failurelab' | 'scenarios' | 'benchmark' | 'architecture';
type ConnectTab = 'hub' | 'integrations' | 'tool_mcp_gateway' | 'mcp_governance';
type FactsTab = 'registry' | 'fact_intelligence' | 'conflicts';
type ContractsTab = 'contracts' | 'mandates' | 'delegations';
type ReceiptsTab = 'receipts' | 'trustverifier' | 'capabilities';
type EvaluationsTab = 'evaluations' | 'skills';

function resolveLocationState(): { section: NavSection; subTab?: string } {
  if (typeof window === 'undefined') return { section: 'overview' };
  const params = new URLSearchParams(window.location.search);
  const rawSection = params.get('section');
  const rawTab = params.get('tab') || undefined;
  if (rawSection && VALID_NAV_SECTIONS.has(rawSection as NavSection)) {
    const resolved = resolveConsolidatedNavTarget(rawSection);
    return {
      section: resolved.section as NavSection,
      subTab: rawTab || resolved.subTab,
    };
  }
  if (params.has('checkout')) return { section: 'billing' };
  if (params.has('playground') || params.get('experience') === 'playground') return { section: 'playground' };
  if (params.has('impact')) return { section: 'github_impact' };
  if (params.has('room') && params.has('token')) return { section: 'causal_room' };
  return { section: 'overview' };
}

export default function App() {
  // Navigation & Viewport State
  const [initialLocation] = useState(() => resolveLocationState());
  const [activeSection, setActiveSection] = useState<NavSection>(initialLocation.section);
  const [testingLabTab, setTestingLabTab] = useState<TestingLabTab>(() =>
    initialLocation.section === 'testing_labs' &&
    ['failurelab', 'scenarios', 'benchmark', 'architecture'].includes(initialLocation.subTab || '')
      ? (initialLocation.subTab as TestingLabTab)
      : 'failurelab'
  );
  const [connectTab, setConnectTab] = useState<ConnectTab>(() =>
    initialLocation.section === 'connect_agent' &&
    ['hub', 'integrations', 'tool_mcp_gateway', 'mcp_governance'].includes(initialLocation.subTab || '')
      ? (initialLocation.subTab as ConnectTab)
      : 'hub'
  );
  const [factsTab, setFactsTab] = useState<FactsTab>(() =>
    initialLocation.section === 'facts' &&
    ['registry', 'fact_intelligence', 'conflicts'].includes(initialLocation.subTab || '')
      ? (initialLocation.subTab as FactsTab)
      : 'registry'
  );
  const [contractsTab, setContractsTab] = useState<ContractsTab>(() =>
    initialLocation.section === 'contracts' &&
    ['contracts', 'mandates', 'delegations'].includes(initialLocation.subTab || '')
      ? (initialLocation.subTab as ContractsTab)
      : 'contracts'
  );
  const [receiptsTab, setReceiptsTab] = useState<ReceiptsTab>(() =>
    initialLocation.section === 'receipts' &&
    ['receipts', 'trustverifier', 'capabilities'].includes(initialLocation.subTab || '')
      ? (initialLocation.subTab as ReceiptsTab)
      : 'receipts'
  );
  const [evaluationsTab, setEvaluationsTab] = useState<EvaluationsTab>(() =>
    initialLocation.section === 'evaluations' && ['evaluations', 'skills'].includes(initialLocation.subTab || '')
      ? (initialLocation.subTab as EvaluationsTab)
      : 'evaluations'
  );

  const applySubTabForSection = useCallback((section: NavSection, subTab?: string) => {
    if (section === 'testing_labs') {
      setTestingLabTab(
        ['failurelab', 'scenarios', 'benchmark', 'architecture'].includes(subTab || '')
          ? (subTab as TestingLabTab)
          : 'failurelab'
      );
    } else if (section === 'connect_agent') {
      setConnectTab(
        ['hub', 'integrations', 'tool_mcp_gateway', 'mcp_governance'].includes(subTab || '')
          ? (subTab as ConnectTab)
          : 'hub'
      );
    } else if (section === 'facts') {
      setFactsTab(
        ['registry', 'fact_intelligence', 'conflicts'].includes(subTab || '')
          ? (subTab as FactsTab)
          : 'registry'
      );
    } else if (section === 'contracts') {
      setContractsTab(
        ['contracts', 'mandates', 'delegations'].includes(subTab || '')
          ? (subTab as ContractsTab)
          : 'contracts'
      );
    } else if (section === 'receipts') {
      setReceiptsTab(
        ['receipts', 'trustverifier', 'capabilities'].includes(subTab || '')
          ? (subTab as ReceiptsTab)
          : 'receipts'
      );
    } else if (section === 'evaluations') {
      setEvaluationsTab(
        ['evaluations', 'skills'].includes(subTab || '') ? (subTab as EvaluationsTab) : 'evaluations'
      );
    }
  }, []);

  const navigateSection = useCallback(
    (nextSection: NavSection, options?: { replace?: boolean; subTab?: string }) => {
      const target = resolveConsolidatedNavTarget(nextSection);
      const canonical = target.section as NavSection;
      const resolvedSubTab = options?.subTab ?? target.subTab;
      setActiveSection(canonical);
      if (resolvedSubTab || (options && 'subTab' in options)) {
        applySubTabForSection(canonical, resolvedSubTab);
      }
      if (typeof window === 'undefined' || !window.history) return;
      try {
        const url = new URL(window.location.href);
        if (canonical === 'overview') {
          url.searchParams.delete('section');
          url.searchParams.delete('tab');
        } else {
          url.searchParams.set('section', canonical);
          if (resolvedSubTab) {
            url.searchParams.set('tab', resolvedSubTab);
          } else {
            url.searchParams.delete('tab');
          }
        }
        const nextUrl = `${url.pathname}${url.search}${url.hash}`;
        const currentUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;
        if (nextUrl === currentUrl) return;
        if (options?.replace) {
          window.history.replaceState({ section: canonical, subTab: resolvedSubTab }, '', nextUrl);
        } else {
          window.history.pushState({ section: canonical, subTab: resolvedSubTab }, '', nextUrl);
        }
      } catch {
        // Ignore restricted history state updates
      }
    },
    [applySubTabForSection]
  );

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onPopState = () => {
      const next = resolveLocationState();
      setActiveSection(next.section);
      applySubTabForSection(next.section, next.subTab);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [applySubTabForSection]);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [sidebarFilter, setSidebarFilter] = useState('');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.classList.toggle('dark', theme === 'dark');
    }
  }, [theme]);
  const [showPublicRegistry, setShowPublicRegistry] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    const params = new URLSearchParams(window.location.search);
    return (
      params.has('trust_profile') ||
      params.get('public_registry') === '1' ||
      params.has('doctor')
    );
  });
  const [doctorShareToken] = useState<string | null>(() => {
    if (typeof window === 'undefined') return null;
    return new URLSearchParams(window.location.search).get('doctor');
  });
  const [publicDoctorTab, setPublicDoctorTab] = useState<'registry' | 'scanner' | undefined>(() => {
    if (typeof window === 'undefined') return undefined;
    const params = new URLSearchParams(window.location.search);
    return params.has('doctor') ? 'scanner' : undefined;
  });
  const [publicDoctorReport, setPublicDoctorReport] = useState<ScanReport | null>(null);
  const [publicProofParams, setPublicProofParams] = useState<{ proofId: string; token: string } | null>(() => {
    if (typeof window === 'undefined') return null;
    const params = new URLSearchParams(window.location.search);
    const p = params.get('proof');
    const t = params.get('token');
    return p && t ? { proofId: p, token: t } : null;
  });
  const [playgroundShareToken, setPlaygroundShareToken] = useState<string | null>(() => {
    if (typeof window === 'undefined') return null;
    return new URLSearchParams(window.location.search).get('playground');
  });
  const [pendingPlaygroundScenario, setPendingPlaygroundScenario] = useState<PlaygroundScenarioSpec | null>(null);
  const [showPublicPlayground, setShowPublicPlayground] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    const params = new URLSearchParams(window.location.search);
    return params.has('playground') || params.get('experience') === 'playground';
  });
  const [publicImpactShareToken, setPublicImpactShareToken] = useState<string | null>(() => {
    if (typeof window === 'undefined') return null;
    return new URLSearchParams(window.location.search).get('impact');
  });
  const [teamInviteToken, setTeamInviteToken] = useState<string | null>(() => {
    if (typeof window === 'undefined') return null;
    const tok = new URLSearchParams(window.location.search).get('team_invite');
    return tok && tok.trim() ? tok.trim() : null;
  });
  const [teamInviteForm, setTeamInviteForm] = useState({ email: '', displayName: '', password: '' });
  const [teamInviteError, setTeamInviteError] = useState<string | null>(null);
  const [teamInviteSubmitting, setTeamInviteSubmitting] = useState(false);
  const [publicRoomParams, setPublicRoomParams] = useState<{ roomId: string; token: string } | null>(() => {
    if (typeof window === 'undefined') return null;
    const params = new URLSearchParams(window.location.search);
    const r = params.get('room');
    const t = params.get('token');
    return r && t ? { roomId: r, token: t } : null;
  });
  const [growthAttribution, setGrowthAttribution] = useState<{
    ref_doctor?: string;
    ref_proof?: string;
    ref_invite?: string;
    ref_code?: string;
  }>(() => {
    if (typeof window === 'undefined') return {};
    const params = new URLSearchParams(window.location.search);
    return {
      ...(params.get('ref_doctor') || params.get('doctor') ? { ref_doctor: (params.get('ref_doctor') || params.get('doctor'))! } : {}),
      ...(params.get('ref_proof') || params.get('proof') ? { ref_proof: (params.get('ref_proof') || params.get('proof'))! } : {}),
      ...(params.get('ref_invite') || params.get('invite') ? { ref_invite: (params.get('ref_invite') || params.get('invite'))! } : {}),
      ...(params.get('ref_code') ? { ref_code: params.get('ref_code')! } : {}),
    };
  });
  const [entitlements, setEntitlements] = useState<EntitlementsPayload | null>(null);
  const [growthJourney, setGrowthJourney] = useState<{
    steps_completed: number;
    total_steps: number;
    completion_pct: number;
    steps: Array<{
      step_key: string;
      order: number;
      title: string;
      completed: boolean;
      target_section: string;
    }>;
    activation_metrics?: Record<string, number>;
  } | null>(null);
  const [checkoutReturnNotice, setCheckoutReturnNotice] = useState<{ status: string; plan?: string | null } | null>(() => {
    if (typeof window === 'undefined') return null;
    const params = new URLSearchParams(window.location.search);
    const chk = params.get('checkout');
    return chk ? { status: chk, plan: params.get('plan') } : null;
  });
  const [dashboardSummary, setDashboardSummary] = useState<DashboardSummaryPayload | null>(null);
  const [showAdvancedModules, setShowAdvancedModules] = useState(false);
  const [quotaModal, setQuotaModal] = useState<{ title: string; message: string } | null>(null);

  // CCK Decision Integrity Assurance State
  const [contracts, setContracts] = useState<ActionContractRecord[]>([]);
  const [contractExecutions, setContractExecutions] = useState<ContractExecutionRecord[]>([]);
  const [factHistory, setFactHistory] = useState<FactVersionHistoryRecord[]>([]);
  const [conflicts, setConflicts] = useState<ConflictRecord[]>([]);
  const [revalidations, setRevalidations] = useState<RevalidationNoticeRecord[]>([]);
  const [mandates, setMandates] = useState<AgentMandateRecord[]>([]);
  const [invariants, setInvariants] = useState<BusinessInvariantRule[]>([]);
  const [skills, setSkills] = useState<SkillRecord[]>([]);
  const [skillReceipts, setSkillReceipts] = useState<SkillImpactReceiptRecord[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [correctionPacks, setCorrectionPacks] = useState<CorrectionPackRecord[]>([]);
  const [replayPacks, setReplayPacks] = useState<ReplayPackRecord[]>([]);

  // CCK Advanced Agent Governance State
  const [delegations, setDelegations] = useState<DelegationRecord[]>([]);
  const [budgets, setBudgets] = useState<BudgetPolicyRecord[]>([]);
  const [mcpServers, setMcpServers] = useState<McpServerRecord[]>([]);
  const [capabilityEvidence, setCapabilityEvidence] = useState<CapabilityEvidenceReceiptRecord[]>([]);
  const [activeKillSwitchesCount, setActiveKillSwitchesCount] = useState<number>(0);

  // Backend Health & System Status
  const [isBackendLive, setIsBackendLive] = useState<boolean>(false);
  const [storageUnavailableDetail, setStorageUnavailableDetail] = useState<string | null>(null);
  const [systemStatus, setSystemStatus] = useState<SystemStatus | null>(null);
  const [notice, setNotice] = useState<{ message: string; type: 'success' | 'error' | 'info' } | null>(null);

  // Authenticated User Session
  const [authReady, setAuthReady] = useState(false);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<{
    userId: string;
    username: string;
    displayName: string;
    role: string;
    tenantId: string;
    sessionToken?: string;
    authProvider?: 'supabase' | 'password' | 'sandbox';
    sessionExpiresAt?: string | null;
  }>({
    userId: '',
    username: '',
    displayName: '',
    role: 'supervisor',
    tenantId: '',
    sessionToken: '',
    authProvider: 'password',
    sessionExpiresAt: null,
  });
  const [sandboxConvertForm, setSandboxConvertForm] = useState({
    email: '',
    password: '',
    displayName: '',
    converting: false,
    error: null as string | null,
  });
  const [showAuthModal, setShowAuthModal] = useState(false);
  const [authMode, setAuthMode] = useState<'login' | 'register' | 'confirm_email' | 'forgot' | 'reset'>('login');
  const [authForm, setAuthForm] = useState({
    username: '',
    password: '',
    displayName: '',
  });
  const [showAuthPassword, setShowAuthPassword] = useState(false);
  const [showCurrentPassword, setShowCurrentPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [pendingConfirmationEmail, setPendingConfirmationEmail] = useState('');
  const [resendingConfirmation, setResendingConfirmation] = useState(false);
  const [confirmationNotice, setConfirmationNotice] = useState<string | null>(null);
  const [forgotEmail, setForgotEmail] = useState('');
  const [forgotSending, setForgotSending] = useState(false);
  const [forgotSentMessage, setForgotSentMessage] = useState<string | null>(null);
  const [resetPasswordForm, setResetPasswordForm] = useState({
    newPassword: '',
    confirmPassword: '',
  });
  const [showResetPassword, setShowResetPassword] = useState(false);
  const [showResetConfirmPassword, setShowResetConfirmPassword] = useState(false);
  const [resettingPassword, setResettingPassword] = useState(false);
  const [pendingRecoveryAccessToken, setPendingRecoveryAccessToken] = useState<string | null>(null);
  const [profileEmail, setProfileEmail] = useState('');
  const [profileDisplayName, setProfileDisplayName] = useState('');
  const [profileSaving, setProfileSaving] = useState(false);
  const [passwordChange, setPasswordChange] = useState({
    currentPassword: '',
    newPassword: '',
  });
  const [passwordChanging, setPasswordChanging] = useState(false);
  const [tenantMembers, setTenantMembers] = useState<Array<{
    user_id: string;
    username: string;
    display_name: string;
    role: string;
    is_current_user: boolean;
  }>>([]);
  const [confirmRemoveMemberId, setConfirmRemoveMemberId] = useState<string | null>(null);

  // Projects State
  const [projects, setProjects] = useState<ProjectItem[]>([]);
  const [activeProjectId, setActiveProjectId] = useState<string>('');
  const [showNewProjectModal, setShowNewProjectModal] = useState(false);
  const [newProjectName, setNewProjectName] = useState('');
  const [newProjectDesc, setNewProjectDesc] = useState('');

  // Connected AI Agents State
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [showConnectAgentModal, setShowConnectAgentModal] = useState(false);
  const [newAgentForm, setNewAgentForm] = useState({
    name: '',
    framework: 'langgraph',
    target_capability: 'orders.refund',
    target_resource: 'order:cust_01',
    guardrail_mode: 'ENFORCE_AND_BLOCK' as 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY',
    freshness_ttl_seconds: 300,
    webhook_url: '',
  });
  const [testingAgentId, setTestingAgentId] = useState<string | null>(null);
  const [togglingAgentId, setTogglingAgentId] = useState<string | null>(null);
  const [playgroundAgent, setPlaygroundAgent] = useState<AgentItem | null>(null);
  const [showPlaygroundModal, setShowPlaygroundModal] = useState<boolean>(false);

  // 4-Step Connect Agent Onboarding Workflow State
  const [onboardingStep, setOnboardingStep] = useState<1 | 2 | 3 | 4>(1);
  const [registeredAgent, setRegisteredAgent] = useState<AgentItem | null>(null);
  const [agentCredentials, setAgentCredentials] = useState<{
    api_key: string;
    key_id: string;
    key_prefix: string;
    agent_id: string;
    created_at?: string;
    note?: string;
  } | null>(null);
  const [integrationFramework, setIntegrationFramework] = useState<'langgraph' | 'openai' | 'crewai' | 'mcp' | 'custom_http'>('langgraph');
  const [verifyingHeartbeat, setVerifyingHeartbeat] = useState(false);
  const [heartbeatSuccess, setHeartbeatSuccess] = useState<boolean | null>(null);
  const [heartbeatPayload, setHeartbeatPayload] = useState<any>(null);

  const [apiKeys, setApiKeys] = useState<ApiKeyItem[]>([]);
  const [newlyCreatedKey, setNewlyCreatedKey] = useState<ApiKeyItem | null>(null);
  const [newKeyName, setNewKeyName] = useState('Agent Integration Token');
  const [confirmRevokeKeyId, setConfirmRevokeKeyId] = useState<string | null>(null);
  const [confirmDeleteAgentId, setConfirmDeleteAgentId] = useState<string | null>(null);
  const [confirmDisconnectAgentId, setConfirmDisconnectAgentId] = useState<string | null>(null);
  const [confirmRevokeEvidenceId, setConfirmRevokeEvidenceId] = useState<string | null>(null);

  // Facts, Entities & Evidence State
  const [facts, setFacts] = useState<FactItem[]>([]);
  const [entities, setEntities] = useState<Array<{
    entity_id: string;
    entity_type?: string;
    display_name?: string;
    facts_count: number;
    evidence_count: number;
    dependencies_count: number;
  }>>([]);
  const [newEntityId, setNewEntityId] = useState('');
  const [newEntityType, setNewEntityType] = useState('order');
  const [newEntityName, setNewEntityName] = useState('');
  const [registeringEntity, setRegisteringEntity] = useState(false);
  const [evidenceList, setEvidenceList] = useState<EvidenceItem[]>([]);
  const [invalidatingFact, setInvalidatingFact] = useState<boolean>(false);
  const [showAddFactModal, setShowAddFactModal] = useState(false);
  const [newFactEntity, setNewFactEntity] = useState('order:1099');
  const [newFactField, setNewFactField] = useState('status');
  const [newFactValue, setNewFactValue] = useState('paid');
  const [evidenceFileEntity, setEvidenceFileEntity] = useState('order:1099');
  const [evidenceFileField, setEvidenceFileField] = useState('status');
  const [evidenceFileRecordFact, setEvidenceFileRecordFact] = useState(true);
  const [uploadingEvidenceFile, setUploadingEvidenceFile] = useState(false);
  const [causalImpacts, setCausalImpacts] = useState<Array<{
    impact_id: string;
    trigger_type: string;
    trigger_ref: string;
    reason: string;
    entity_id?: string;
    field_name?: string;
    invalidated_lease_ids: string[];
    invalidated_approval_ids: string[];
    affected_dependency_node_ids: string[];
    affected_capabilities: string[];
    created_at: string;
  }>>([]);
  const [causalLeases, setCausalLeases] = useState<Array<{
    lease_id?: string;
    certificate_id: string;
    capability: string;
    target: string;
    entity_id?: string;
    status: string;
    invalidated_reason?: string;
    invalidated_by_impact_id?: string;
    expires_at: string;
  }>>([]);

  // Webhook Test State & Quick Command Palette
  const [webhookProvider, setWebhookProvider] = useState<'generic' | 'stripe' | 'shopify' | 'github'>('generic');
  const [webhookEntity, setWebhookEntity] = useState('order:1099');
  const [webhookField, setWebhookField] = useState('status');
  const [webhookValue, setWebhookValue] = useState('refunded');
  const [webhookSending, setWebhookSending] = useState(false);
  const [showCommandPalette, setShowCommandPalette] = useState(false);
  const [webhookResult, setWebhookResult] = useState<{
    evidence_id?: string;
    entity_id?: string;
    field_name?: string;
    value?: unknown;
    fact_state?: string;
    payload_hash?: string;
    adapter_provider?: string;
  } | null>(null);

  // Dependencies State
  const [dependencies, setDependencies] = useState<DependencyItem[]>([]);
  const [showAddDepModal, setShowAddDepModal] = useState(false);
  const [newDepCap, setNewDepCap] = useState('logistics.ship');
  const [newDepEntity, setNewDepEntity] = useState('order:1099');
  const [newDepField, setNewDepField] = useState('status');

  // Action Gate & Live Evaluator State
  const [gateCapability, setGateCapability] = useState('logistics.ship');
  const [gateTarget, setGateTarget] = useState('courier.fedex');
  const [gateCommand, setGateCommand] = useState('dispatch_parcel(order_id="1099")');
  const [gateSeverity, setGateSeverity] = useState('MUTATION');
  const [gateDownstreamUrl, setGateDownstreamUrl] = useState('');
  const [gateDownstreamMethod, setGateDownstreamMethod] = useState<'POST' | 'GET' | 'PUT' | 'PATCH' | 'DELETE'>('POST');
  const [shadowMode, setShadowMode] = useState(false);
  const [evaluatingGate, setEvaluatingGate] = useState(false);
  const [gateResult, setGateResult] = useState<{
    decision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'REVALIDATE';
    riskScore: number;
    rule: string;
    reason: string;
    remediation?: string;
    shadowActive: boolean;
    actionId?: string;
    downstreamCalled?: boolean;
    upstreamStatus?: number | null;
    downstreamResponse?: unknown;
    certificateId?: string;
    leaseId?: string;
    causalImpactId?: string;
    actionDigest?: string;
    executionId?: string;
    executionState?: string;
    approvalId?: string;
    receiptId?: string;
    receipt?: DecisionReceiptItem;
    effectFootprint?: {
      expected_direct_effects: string[];
      affected_resources: string[];
      expected_status_range?: [number, number];
      downstream_operation?: string;
    };
    effectVerification?: {
      status: 'VERIFIED' | 'MISMATCH' | 'UNCERTAIN' | 'NOT_EXECUTED' | 'PENDING_VERIFICATION';
      actual_status: number | null;
      unmet_effects: string[];
      actual_effect_summary: string;
      proof_digest?: string;
    };
    commitVerification?: {
      verified?: boolean;
      checks?: Array<{ name: string; passed: boolean; status: string; detail: string }>;
    };
    transitions?: Array<{ from: string; to: string; timestamp: string; reason: string }>;
  } | null>(null);

  // Approvals, Policies, Audits, Connectors
  const [approvals, setApprovals] = useState<PendingApproval[]>([]);
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [audits, setAudits] = useState<AuditRecordItem[]>([]);
  const [connectors, setConnectors] = useState<ConnectorItem[]>([]);
  const [testingConnectors, setTestingConnectors] = useState(false);
  const [chainVerify, setChainVerify] = useState<{
    verified: boolean;
    total_records: number;
    latest_hash: string;
    algorithm: string;
    link_chain_verified?: boolean;
    tip_anchor_verified?: boolean;
    history_rewrite_detected?: boolean;
    history_rewrite_protection?: {
      protected_against_single_record_edit: boolean;
      protected_against_complete_history_rewrite: boolean;
      ed25519_tip_anchor_verified: boolean;
      ed25519_record_seals_verified: number;
      postgres_append_only_triggers: boolean;
      protection_level: string;
      trust_boundary: string;
    };
  } | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);

  // Scenarios Lab State
  const [scenarios, setScenarios] = useState<ScenarioItem[]>([]);
  const [runningScenarios, setRunningScenarios] = useState(false);
  const [scenarioReport, setScenarioReport] = useState<{
    total: number;
    passed: number;
    failed: number;
    duration_seconds: number;
    results: Array<{
      scenario_id: string;
      title: string;
      passed: boolean;
      duration_ms: number;
      error_message?: string;
    }>;
  } | null>(null);

  // MCP Info & Live Probe State
  const [mcpConfig, setMcpConfig] = useState<{
    protocol_version?: string;
    server_name?: string;
    transport?: string;
    streamable_http_endpoint?: string;
    api_endpoint?: string;
    launch_command?: string;
    docker_command?: string;
    exposed_tools?: Array<{ name: string; description: string }>;
  } | null>(null);
  const [mcpProbe, setMcpProbe] = useState<McpProbeState>({ status: 'Not configured' });
  const [sdkProbe, setSdkProbe] = useState<SdkProbeState>({ status: 'Not configured' });

  // Decision Receipts & Export State
  const [receipts, setReceipts] = useState<DecisionReceiptItem[]>([]);
  const [selectedReceiptModal, setSelectedReceiptModal] = useState<DecisionReceiptItem | null>(null);
  const [sharingReceiptId, setSharingReceiptId] = useState<string | null>(null);
  const [proofPreset, setProofPreset] = useState<'MINIMAL_AUDITOR' | 'PARTNER_COMPLIANCE' | 'FULL_REDACTED'>('MINIMAL_AUDITOR');
  const [proofPasscode, setProofPasscode] = useState('');
  const [proofMaxViews, setProofMaxViews] = useState('');
  const [mintingProofLink, setMintingProofLink] = useState(false);
  const [lastMintedProofUrl, setLastMintedProofUrl] = useState<string | null>(null);
  const [receiptProofLinks, setReceiptProofLinks] = useState<Array<Record<string, any>>>([]);

  // Failure Lab State
  const [failureLabScenario, setFailureLabScenario] = useState<
    'scenario_a_inventory' | 'scenario_b_permission' | 'scenario_c_refund'
  >('scenario_a_inventory');
  const [failureLabRunning, setFailureLabRunning] = useState<boolean>(false);
  const [failureLabResult, setFailureLabResult] = useState<any | null>(null);

  // Public Benchmark State
  const [benchmarkRunning, setBenchmarkRunning] = useState<boolean>(false);
  const [benchmarkResult, setBenchmarkResult] = useState<any | null>(null);

  // Online / Offline Fail-Closed Network Monitor
  const [isOnline, setIsOnline] = useState<boolean>(typeof navigator !== 'undefined' ? navigator.onLine : true);

  const [copiedId, setCopiedId] = useState<string | null>(null);

  const noticeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (noticeTimerRef.current) clearTimeout(noticeTimerRef.current);
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    };
  }, []);

  const showNotification = useCallback((message: string, type: 'success' | 'error' | 'info' = 'success') => {
    setNotice({ message, type });
    if (noticeTimerRef.current) clearTimeout(noticeTimerRef.current);
    noticeTimerRef.current = setTimeout(() => setNotice(null), 5000);
  }, []);

  const copyText = async (text: string, id: string) => {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        setCopiedId(id);
        if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
        copyTimerRef.current = setTimeout(() => setCopiedId(null), 2000);
      }
    } catch {
      showNotification('Clipboard unavailable in this context', 'info');
    }
  };

  const resetTenantWorkspaceState = useCallback(() => {
    setProjects([]);
    setActiveProjectId('');
    setAgents([]);
    setReceipts([]);
    setAudits([]);
    setApiKeys([]);
    setApprovals([]);
    setFacts([]);
    setEvidenceList([]);
    setCausalImpacts([]);
    setCausalLeases([]);
    setDependencies([]);
    setPolicies([]);
    setContracts([]);
    setContractExecutions([]);
    setFactHistory([]);
    setConflicts([]);
    setRevalidations([]);
    setMandates([]);
    setInvariants([]);
    setSkills([]);
    setSkillReceipts([]);
    setIncidents([]);
    setCorrectionPacks([]);
    setReplayPacks([]);
    setDelegations([]);
    setBudgets([]);
    setMcpServers([]);
    setCapabilityEvidence([]);
    setGrowthJourney(null);
    setActiveKillSwitchesCount(0);
    setEntitlements(null);
    setSystemStatus(null);
    setChainVerify(null);
    setFailureLabResult(null);
    setBenchmarkResult(null);
    setScenarioReport(null);
    setWebhookResult(null);
    setGateResult(null);
    setNewlyCreatedKey(null);
    setPlaygroundAgent(null);
    setShowPlaygroundModal(false);
    setSelectedReceiptModal(null);
    setRegisteredAgent(null);
    setAgentCredentials(null);
    setMcpProbe({ status: 'Not configured' });
    setSdkProbe({ status: 'Not configured' });
    setDashboardSummary(null);
    setShowAdvancedModules(false);
    setQuotaModal(null);
    setPublicDoctorReport(null);
    setPendingPlaygroundScenario(null);
    setCheckoutReturnNotice(null);
  }, []);

  // -----------------------------------------------------------
  // Authenticated Tenant Fetch Helper (Bearer Session Token)
  // -----------------------------------------------------------
  const authFetch = useCallback(
    async (url: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      if (!headers.has('Content-Type') && (!init?.method || init.method !== 'GET')) {
        headers.set('Content-Type', 'application/json');
      }
      if (!headers.has('X-Requested-With')) {
        headers.set('X-Requested-With', 'CCK-Console');
      }
      if (!headers.has('Authorization') && currentUser.sessionToken) {
        headers.set('Authorization', `Bearer ${currentUser.sessionToken}`);
      }
      const res = await fetch(url, { ...init, credentials: 'include', headers });
      if (res.status === 402) {
        const errData = (await res.clone().json().catch(() => ({}))) as {
          error?: string;
          detail?: string;
          metric?: string;
          feature?: string;
        };
        const label = errData.feature
          ? `${errData.feature} (Pro)`
          : errData.metric
            ? `Free Plan Limit Reached`
            : 'Plan Limit Reached';
        setQuotaModal({
          title: label,
          message:
            errData.detail ||
            'You have reached your Free plan limit for this resource. Upgrade to Pro Monthly to unlock unlimited capacity.',
        });
      }
      return res;
    },
    [currentUser.sessionToken]
  );

  const fetchDashboardSummary = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/dashboard/summary');
      if (res.ok) {
        const data = (await res.json()) as DashboardSummaryPayload;
        setDashboardSummary(data);
      }
    } catch {
      // Non-fatal; status probe reports backend connectivity
    }
  }, [authFetch]);

  const fetchStatus = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/system/status');
      if (res.ok) {
        const data = await res.json();
        setSystemStatus(data);
        setIsBackendLive(true);
        setStorageUnavailableDetail(null);
        void fetchDashboardSummary();
      } else {
        const err = await res.json().catch(() => null);
        if (res.status === 503 && err?.detail) {
          setStorageUnavailableDetail(String(err.detail));
        }
        setIsBackendLive(false);
      }
    } catch {
      setIsBackendLive(false);
    }
  }, [authFetch, fetchDashboardSummary]);

  const fetchProjects = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/projects');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        const list = Array.isArray(data) ? data : [];
        if (list.length === 0) {
          // Auto-bootstrap primary production project for this user's tenant
          const createRes = await authFetch('/api/v1/projects', {
            method: 'POST',
            body: JSON.stringify({
              name: 'Primary Agent Control Project',
              description: 'Default production environment for Decision Integrity Infrastructure',
              tenant_id: currentUser.tenantId,
            }),
          });
          if (createRes.ok) {
            const newProj = await createRes.json();
            setProjects([newProj]);
            setActiveProjectId(newProj.project_id);
            return;
          }
        }
        setProjects(list);
        if (list.length > 0 && (!activeProjectId || !list.some((p: any) => p.project_id === activeProjectId))) {
          setActiveProjectId(list[0].project_id);
        }
      }
    } catch (err) {
      console.warn('Failed to fetch projects', err);
    }
  }, [activeProjectId, authFetch, currentUser.tenantId]);

  const fetchApiKeys = useCallback(async (projId: string) => {
    if (!projId) return;
    try {
      const res = await authFetch(`/api/v1/projects/${encodeURIComponent(projId)}/keys`);
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setApiKeys(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch api keys', err);
    }
  }, [authFetch]);

  const fetchFacts = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/facts');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setFacts(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch facts', err);
    }
  }, [authFetch]);

  const fetchEntities = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/entities');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setEntities(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch entities', err);
    }
  }, [authFetch]);

  const fetchEvidence = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/evidence');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setEvidenceList(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch evidence', err);
    }
  }, [authFetch]);

  const fetchCausalFirewallData = useCallback(async () => {
    try {
      const [impRes, leaseRes] = await Promise.all([
        authFetch('/api/v1/causal/impacts'),
        authFetch('/api/v1/leases'),
      ]);
      if (impRes.ok) {
        const data = await impRes.json().catch(() => []);
        setCausalImpacts(Array.isArray(data) ? data : []);
      }
      if (leaseRes.ok) {
        const data = await leaseRes.json().catch(() => []);
        setCausalLeases(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch causal firewall state', err);
    }
  }, [authFetch]);

  const fetchDependencies = useCallback(async (projId?: string) => {
    try {
      const url = projId ? `/api/v1/dependencies?project_id=${encodeURIComponent(projId)}` : '/api/v1/dependencies';
      const res = await authFetch(url);
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setDependencies(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch dependencies', err);
    }
  }, [authFetch]);

  const fetchApprovals = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/approvals');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setApprovals(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch approvals', err);
    }
  }, [authFetch]);

  const fetchPolicies = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/policies');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setPolicies(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch policies', err);
    }
  }, [authFetch]);

  const fetchAudits = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/audits?limit=50');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setAudits(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch audits', err);
    }
  }, [authFetch]);

  const fetchConnectors = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/connectors');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setConnectors(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch connectors', err);
    }
  }, [authFetch]);

  const handleTestConnectors = async () => {
    setTestingConnectors(true);
    try {
      const res = await authFetch('/api/v1/connectors/test', { method: 'POST', body: JSON.stringify({}) });
      const data = await res.json().catch(() => ({}));
      if (res.ok && Array.isArray(data.connectors)) {
        setConnectors(data.connectors);
        showNotification('Live connector diagnostics check completed.', 'success');
      } else {
        showNotification(data.detail || data.error || 'Connector diagnostics check failed', 'error');
      }
    } catch {
      showNotification('Could not reach backend connector probes', 'error');
    } finally {
      setTestingConnectors(false);
    }
  };

  const fetchScenarios = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/scenarios');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setScenarios(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch scenarios', err);
    }
  }, [authFetch]);

  const fetchMcpConfig = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/mcp/config');
      if (res.ok) {
        const data = await res.json().catch(() => null);
        setMcpConfig(data);
      }
    } catch (err) {
      console.warn('Failed to fetch mcp config', err);
    }
  }, [authFetch]);

  const fetchReceipts = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/receipts?limit=100');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setReceipts(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch receipts', err);
    }
  }, [authFetch]);

  const fetchAgents = useCallback(async () => {
    try {
      const res = await authFetch('/api/v1/agents');
      if (res.ok) {
        const data = await res.json().catch(() => []);
        setAgents(Array.isArray(data) ? data : []);
      }
    } catch (err) {
      console.warn('Failed to fetch agents', err);
    }
  }, [authFetch]);

  const fetchAssuranceData = useCallback(async () => {
    try {
      const [
        contractsRes,
        executionsRes,
        historyRes,
        conflictsRes,
        revalsRes,
        mandatesRes,
        invariantsRes,
        skillsRes,
        impactRes,
        incidentsRes,
        correctionsRes,
        replayPacksRes,
        delegationsRes,
        budgetsRes,
        mcpServersRes,
        capabilityRes,
        killSwitchesRes,
        subRes,
        growthRes,
      ] = await Promise.all([
        authFetch('/api/v1/contracts').catch(() => null),
        authFetch('/api/v1/contracts/executions').catch(() => null),
        authFetch('/api/v1/facts/history').catch(() => null),
        authFetch('/api/v1/conflicts').catch(() => null),
        authFetch('/api/v1/revalidations').catch(() => null),
        authFetch('/api/v1/mandates').catch(() => null),
        authFetch('/api/v1/invariants').catch(() => null),
        authFetch('/api/v1/skills').catch(() => null),
        authFetch('/api/v1/skills/impact-receipts').catch(() => null),
        authFetch('/api/v1/incidents').catch(() => null),
        authFetch('/api/v1/incidents/corrections').catch(() => null),
        authFetch('/api/v1/incidents/replay-packs').catch(() => null),
        authFetch('/api/v1/delegations').catch(() => null),
        authFetch('/api/v1/budgets').catch(() => null),
        authFetch('/api/v1/mcp/servers').catch(() => null),
        authFetch('/api/v1/capability-evidence').catch(() => null),
        authFetch('/api/v1/kill-switches').catch(() => null),
        authFetch('/api/v1/billing/subscription').catch(() => null),
        authFetch('/api/v1/growth/journey').catch(() => null),
      ]);

      const readArr = async (r: Response | null) => {
        if (!r?.ok) return null;
        const d = await r.json().catch(() => null);
        return Array.isArray(d) ? d : null;
      };

      const [c, ce, fh, cf, rv, md, inv, sk, sr, inc, cp, rp, dlg, bg, mcp, cap, ksList, subData, growthData] = await Promise.all([
        readArr(contractsRes),
        readArr(executionsRes),
        readArr(historyRes),
        readArr(conflictsRes),
        readArr(revalsRes),
        readArr(mandatesRes),
        readArr(invariantsRes),
        readArr(skillsRes),
        readArr(impactRes),
        readArr(incidentsRes),
        readArr(correctionsRes),
        readArr(replayPacksRes),
        readArr(delegationsRes),
        readArr(budgetsRes),
        readArr(mcpServersRes),
        readArr(capabilityRes),
        readArr(killSwitchesRes),
        subRes?.ok ? subRes.json().catch(() => null) : Promise.resolve(null),
        growthRes?.ok ? growthRes.json().catch(() => null) : Promise.resolve(null),
      ]);

      if (c) setContracts(c);
      if (ce) setContractExecutions(ce);
      if (fh) setFactHistory(fh);
      if (cf) setConflicts(cf);
      if (rv) setRevalidations(rv);
      if (md) setMandates(md);
      if (inv) setInvariants(inv);
      if (sk) setSkills(sk);
      if (sr) setSkillReceipts(sr);
      if (inc) setIncidents(inc);
      if (cp) setCorrectionPacks(cp);
      if (rp) setReplayPacks(rp);
      if (dlg) setDelegations(dlg);
      if (bg) setBudgets(bg);
      if (mcp) setMcpServers(mcp);
      if (cap) setCapabilityEvidence(cap);
      if (ksList) {
        setActiveKillSwitchesCount(
          ksList.filter((k: { status?: string }) => k.status === 'ACTIVE').length
        );
      }
      if (subData?.entitlements) {
        setEntitlements(subData.entitlements);
      }
      if (growthData && typeof growthData.steps_completed === 'number') {
        setGrowthJourney(growthData);
      }
    } catch (err) {
      console.warn('Failed to fetch assurance data', err);
    }
  }, [authFetch]);

  useEffect(() => {
    if (!selectedReceiptModal) {
      setReceiptProofLinks([]);
      setLastMintedProofUrl(null);
      return;
    }
    void (async () => {
      try {
        const res = await authFetch(`/api/v1/receipts/${encodeURIComponent(selectedReceiptModal.receipt_id)}/proof-links`);
        if (res.ok) {
          const data = await res.json().catch(() => []);
          if (Array.isArray(data)) setReceiptProofLinks(data);
        }
      } catch {
        // ignore
      }
    })();
  }, [selectedReceiptModal, authFetch]);

  // -----------------------------------------------------------
  // Supabase Auth & Local Real User Auth Session Initialization
  // -----------------------------------------------------------
  useEffect(() => {
    let active = true;

    const unsubscribe = subscribeToSupabaseAuth(
      async (accessToken, event) => {
        if (!active) return;
        // Scrub any legacy localStorage session tokens from earlier builds
        localStorage.removeItem('cck_user_session');

        if (accessToken && event === 'PASSWORD_RECOVERY') {
          setPendingRecoveryAccessToken(accessToken);
          setAuthMode('reset');
          setAuthError(null);
          setIsAuthenticated(false);
          setAuthReady(true);
          return;
        }

        if (accessToken) {
          try {
            const sessRes = await fetch('/api/v1/auth/supabase-session', {
              method: 'POST',
              credentials: 'include',
              headers: {
                'Content-Type': 'application/json',
                'X-Requested-With': 'CCK-Console',
              },
              body: JSON.stringify({ accessToken }),
            });
            if (!sessRes.ok) {
              throw new Error('Supabase session exchange failed.');
            }
            const sessData = await sessRes.json();
            const token = String(sessData.token || '');
            const srvUser = sessData.user || {};
            const nextUser = {
              userId: String(srvUser.user_id || ''),
              username: String(srvUser.username || srvUser.email || srvUser.user_id || ''),
              displayName: String(srvUser.display_name || srvUser.username || 'CCK Engineer'),
              role: String(srvUser.role || 'supervisor'),
              tenantId: String(srvUser.tenant_id || ''),
              sessionToken: token,
              authProvider: 'supabase' as const,
              sessionExpiresAt: (sessData.session_expires_at ?? srvUser.session_expires_at ?? null) as string | null,
            };
            if (typeof window !== 'undefined' && (window.location.hash.includes('access_token=') || window.location.search.includes('code='))) {
              window.history.replaceState({}, document.title, window.location.pathname);
            }
            if (!active) return;
            setPendingConfirmationEmail('');
            setConfirmationNotice(null);
            setAuthError(null);
            setForgotSentMessage(null);
            setCurrentUser(nextUser);
            setIsAuthenticated(true);
            setAuthReady(true);
            return;
          } catch (err) {
            console.warn('Failed to exchange Supabase token for CCK session:', err);
            if (active) {
              setIsAuthenticated(false);
              setAuthReady(true);
            }
            return;
          }
        }

      // Restore password / sandbox / supabase session via an HttpOnly cookie without an anonymous 401.
      try {
        const meRes = await fetch('/api/v1/auth/session', {
          credentials: 'include',
          headers: { 'X-Requested-With': 'CCK-Console' },
        });
        if (meRes.ok) {
          const meData = await meRes.json();
          const srvUser = meData.user || {};
          if (meData.authenticated && srvUser.user_id && srvUser.tenant_id) {
            const restoredProvider: 'supabase' | 'sandbox' | 'password' =
              String(srvUser.tenant_id).startsWith('tenant_sandbox_')
                ? 'sandbox'
                : srvUser.auth_provider === 'supabase'
                  ? 'supabase'
                  : 'password';
            const restoredUser = {
              userId: String(srvUser.user_id),
              username: String(srvUser.username || srvUser.user_id),
              displayName: String(srvUser.display_name || srvUser.username || 'CCK Engineer'),
              role: String(srvUser.role || 'supervisor'),
              tenantId: String(srvUser.tenant_id),
              sessionToken: '',
              authProvider: restoredProvider,
              sessionExpiresAt: (srvUser.session_expires_at ?? null) as string | null,
            };
            if (!active) return;
            setCurrentUser(restoredUser);
            setIsAuthenticated(true);
            setAuthReady(true);
            return;
          }
        }
      } catch {
        // Ignore unauthenticated session check
      }

      if (active) {
        setIsAuthenticated(false);
        setAuthReady(true);
      }
    },
    (notice) => {
      if (!active) return;
      if (notice.type === 'error') {
        setAuthError(notice.message);
        setAuthMode('login');
        showNotification(notice.message, 'error');
      } else if (notice.type === 'recovery') {
        setAuthMode('reset');
        setAuthError(null);
        showNotification(notice.message, 'info');
      } else if (notice.type === 'confirmed') {
        setPendingConfirmationEmail('');
        setConfirmationNotice(null);
        showNotification(notice.message, 'success');
      }
    });

    return () => {
      active = false;
      unsubscribe();
    };
  }, []);

  // Backend Storage & Health Probe (detects 503 fail-closed state before sign-in)
  useEffect(() => {
    let active = true;
    const probeHealth = async () => {
      try {
        const res = await fetch('/api/v1/health');
        const body = await res.json().catch(() => null);
        if (!active) return;
        if (res.ok && body?.database_connected !== false) {
          setStorageUnavailableDetail(null);
        } else if (res.status === 503 && body?.detail) {
          setStorageUnavailableDetail(String(body.detail));
        }
      } catch {
        // Ignore transient offline network error
      }
    };
    void probeHealth();
    return () => {
      active = false;
    };
  }, []);

  // Online / Offline Fail-Closed Network Monitor
  useEffect(() => {
    const handleOnline = () => {
      setIsOnline(true);
      showNotification('Network connection restored. Verification engine online.', 'success');
    };
    const handleOffline = () => {
      setIsOnline(false);
      showNotification('Network offline: Protected actions fail-closed (BLOCKED).', 'error');
    };
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, []);

  // Global Keyboard Shortcuts (Ctrl+K / Cmd+K Command Palette + Escape)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        if (!isAuthenticated) return;
        e.preventDefault();
        setShowCommandPalette((prev) => !prev);
        return;
      }
      if (e.key !== 'Escape') return;
      if (showCommandPalette) { setShowCommandPalette(false); return; }
      if (confirmDeleteAgentId) { setConfirmDeleteAgentId(null); return; }
      if (confirmRevokeKeyId) { setConfirmRevokeKeyId(null); return; }
      if (selectedReceiptModal) { setSelectedReceiptModal(null); return; }
      if (showConnectAgentModal) { setShowConnectAgentModal(false); setOnboardingStep(1); return; }
      if (showAddDepModal) { setShowAddDepModal(false); return; }
      if (showAddFactModal) { setShowAddFactModal(false); return; }
      if (showNewProjectModal) { setShowNewProjectModal(false); return; }
      if (showAuthModal) { setShowAuthModal(false); return; }
      if (mobileMenuOpen) { setMobileMenuOpen(false); return; }
      if (!isAuthenticated && showPublicRegistry) { setShowPublicRegistry(false); }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    showCommandPalette,
    confirmDeleteAgentId,
    confirmRevokeKeyId,
    selectedReceiptModal,
    showConnectAgentModal,
    showAddDepModal,
    showAddFactModal,
    showNewProjectModal,
    showAuthModal,
    mobileMenuOpen,
    isAuthenticated,
    showPublicRegistry,
  ]);

  // Initial Boot (Only runs once user has authenticated into their tenant workspace)
  useEffect(() => {
    if (!isAuthenticated || !currentUser.tenantId) return;

    fetchStatus();
    fetchProjects();
    fetchAgents();
    fetchFacts();
    fetchEntities();
    fetchEvidence();
    fetchDependencies();
    fetchApprovals();
    fetchPolicies();
    fetchAudits();
    fetchConnectors();
    fetchScenarios();
    fetchMcpConfig();
    fetchReceipts();
    fetchAssuranceData();
    fetchCausalFirewallData();

    let pollTick = 0;
    let pollInFlight = false;
    let lastVisiblePollAt = Date.now();

    const runScheduledPoll = async (includeHeavyAssurance: boolean) => {
      if (typeof document !== 'undefined' && document.hidden) return;
      if (pollInFlight) return;
      pollInFlight = true;
      lastVisiblePollAt = Date.now();
      try {
        const tasks: Array<Promise<unknown>> = [
          fetchStatus(),
          fetchReceipts(),
          fetchAgents(),
          fetchCausalFirewallData(),
        ];
        if (includeHeavyAssurance) {
          tasks.push(fetchAssuranceData());
        }
        await Promise.allSettled(tasks);
      } finally {
        pollInFlight = false;
      }
    };

    const interval = setInterval(() => {
      pollTick += 1;
      void runScheduledPoll(pollTick % 3 === 0);
    }, 60000);

    const onVisibilityChange = () => {
      if (!document.hidden && Date.now() - lastVisiblePollAt >= 60000) {
        void runScheduledPoll(false);
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    return () => {
      clearInterval(interval);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [
    isAuthenticated,
    currentUser.tenantId,
    fetchStatus,
    fetchProjects,
    fetchAgents,
    fetchFacts,
    fetchEntities,
    fetchEvidence,
    fetchCausalFirewallData,
    fetchDependencies,
    fetchApprovals,
    fetchPolicies,
    fetchAudits,
    fetchConnectors,
    fetchScenarios,
    fetchMcpConfig,
    fetchReceipts,
    fetchAssuranceData,
  ]);

  // Project keys refresh on project switch
  useEffect(() => {
    if (!isAuthenticated || !currentUser.tenantId) return;
    if (activeProjectId) {
      fetchApiKeys(activeProjectId);
      fetchDependencies(activeProjectId);
    }
  }, [isAuthenticated, currentUser.tenantId, activeProjectId, fetchApiKeys, fetchDependencies]);

  // -----------------------------------------------------------
  // Action Gate Live Evaluation
  // -----------------------------------------------------------
  const handleEvaluateAction = async (useGatewayProxy: boolean = false) => {
    setEvaluatingGate(true);
    try {
      const payload: Record<string, unknown> = {
        capability: gateCapability,
        target: gateTarget,
        command: gateCommand,
        parameters: { command: gateCommand, project_id: activeProjectId },
        severity: gateSeverity,
        agent: 'agt-dashboard-user',
        tenant_id: currentUser.tenantId,
        shadow_mode: shadowMode,
      };

      const targetEndpoint = useGatewayProxy || gateDownstreamUrl.trim()
        ? '/api/v1/gateway/execute'
        : '/api/v1/actions/evaluate';
      if (gateDownstreamUrl.trim()) {
        payload.downstream_url = gateDownstreamUrl.trim();
        payload.downstream_method = gateDownstreamMethod;
      }

      const res = await authFetch(targetEndpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });

      const data = await res.json().catch(() => ({}));
      if (res.ok || res.status === 202 || ((res.status === 403 || res.status === 409) && data?.decision)) {
        const matched = data.matched_policies?.[0]?.rule_id || (data.decision === 'ALLOW' ? 'POL-DEFAULT' : 'POL-GATE');
        setGateResult({
          decision: data.decision || 'BLOCK',
          riskScore: Number(data.risk_score ?? 0),
          rule: matched,
          reason: data.reason || data.detail || 'Action evaluated across policies and dependency preconditions.',
          remediation: data.remediation_suggestions?.[0],
          shadowActive: Boolean(data.shadow_mode_active || shadowMode),
          actionId: data.action_id,
          downstreamCalled: data.downstream_called,
          upstreamStatus: data.upstream_status ?? null,
          downstreamResponse: data.downstream_response,
          certificateId: data.certificate_id,
          leaseId: data.lease_id || data.certificate_id,
          causalImpactId: data.causal_impact_id,
          actionDigest: data.action_digest,
          executionId: data.execution_id,
          executionState: data.execution_state,
          approvalId: data.approval_id,
          receiptId: data.receipt_id,
          receipt: data.receipt,
          effectFootprint: data.effect_footprint,
          effectVerification: data.effect_verification,
          commitVerification: data.commit_verification,
          transitions: data.transitions,
        });

        if (data.decision === 'REQUIRE_APPROVAL') {
          fetchApprovals();
        }
        fetchAudits();
        fetchReceipts();
        fetchStatus();
        fetchCausalFirewallData();
      } else {
        showNotification(data.detail || data.error || 'Evaluation failed', 'error');
      }
    } catch {
      showNotification('Could not reach Action Gate backend', 'error');
    } finally {
      setEvaluatingGate(false);
    }
  };

  const handleRegisterEntity = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newEntityId.trim()) return;
    setRegisteringEntity(true);
    try {
      const res = await authFetch('/api/v1/entities', {
        method: 'POST',
        body: JSON.stringify({
          entity_id: newEntityId.trim(),
          entity_type: newEntityType,
          display_name: newEntityName.trim() || newEntityId.trim(),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to register entity');
      setNewEntityId('');
      setNewEntityName('');
      showNotification(`Entity "${data.entity_id}" registered in causal graph.`, 'success');
      void fetchEntities();
    } catch (err: any) {
      showNotification(err?.message || 'Could not register entity', 'error');
    } finally {
      setRegisteringEntity(false);
    }
  };

  // -----------------------------------------------------------
  // Live Fact Invalidation (Demonstrating External Drift)
  // -----------------------------------------------------------
  const handleInvalidateFact = async (entityId: string, fieldName: string, newValue: string) => {
    setInvalidatingFact(true);
    try {
      const res = await authFetch('/api/v1/facts/invalidate', {
        method: 'POST',
        body: JSON.stringify({
          entity_id: entityId,
          field_name: fieldName,
          new_value: newValue,
          source: 'stripe_webhook_refund',
        }),
      });

      if (res.ok) {
        showNotification(
          `Fact updated: ${entityId}.${fieldName} state is now '${newValue}'. Evaluate logistics.ship to see Action Gate enforce precondition block!`,
          'success'
        );
        fetchFacts();
        fetchStatus();
        fetchCausalFirewallData();
        fetchApprovals();
        fetchReceipts();
        fetchAssuranceData();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to invalidate fact', 'error');
      }
    } catch {
      showNotification('Failed to reach backend to invalidate fact', 'error');
    } finally {
      setInvalidatingFact(false);
    }
  };

  // -----------------------------------------------------------
  // Issue / Rotate / Revoke API Key
  // -----------------------------------------------------------
  const createProjectApiKey = async (name: string, scopes: string[] = ['*']): Promise<ApiKeyItem | null> => {
    let targetProjId = activeProjectId;
    if (!targetProjId && projects.length > 0) {
      targetProjId = projects[0].project_id;
      setActiveProjectId(targetProjId);
    }
    if (!targetProjId) {
      showNotification('Workspace project is still initializing; please retry in a moment.', 'info');
      void fetchProjects();
      return null;
    }
    try {
      const res = await authFetch(`/api/v1/projects/${encodeURIComponent(targetProjId)}/keys`, {
        method: 'POST',
        body: JSON.stringify({ name, scopes }),
      });
      if (res.ok) {
        const data = (await res.json().catch(() => null)) as ApiKeyItem | null;
        if (data) {
          setNewlyCreatedKey(data);
          setApiKeys((prev) => [data, ...prev.filter((k) => k.key_id !== data.key_id)]);
        }
        await fetchApiKeys(targetProjId);
        fetchAudits();
        showNotification('API Key issued successfully. Copy your plaintext token now.', 'success');
        return data;
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to issue API key', 'error');
        return null;
      }
    } catch {
      showNotification('Failed to issue API key', 'error');
      return null;
    }
  };

  const handleCreateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    await createProjectApiKey(newKeyName, ['*']);
  };

  const handleRotateApiKey = async (keyId: string): Promise<ApiKeyItem | null> => {
    if (!activeProjectId) return null;
    try {
      const res = await authFetch(
        `/api/v1/projects/${encodeURIComponent(activeProjectId)}/keys/${encodeURIComponent(keyId)}/rotate`,
        {
          method: 'POST',
          body: JSON.stringify({}),
        }
      );
      if (res.ok) {
        const data = (await res.json().catch(() => null)) as ApiKeyItem | null;
        if (data) setNewlyCreatedKey(data);
        fetchApiKeys(activeProjectId);
        fetchAudits();
        showNotification('API Key rotated. Previous key is now revoked — copy the new token now.', 'success');
        return data;
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to rotate API key', 'error');
        return null;
      }
    } catch {
      showNotification('Failed to rotate API key', 'error');
      return null;
    }
  };

  const executeRevokeApiKey = async (keyId: string) => {
    try {
      const res = await authFetch(`/api/v1/projects/${encodeURIComponent(activeProjectId)}/keys/${encodeURIComponent(keyId)}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        showNotification('Key revoked immediately.', 'info');
        fetchApiKeys(activeProjectId);
        fetchAudits();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to revoke key', 'error');
      }
    } catch {
      showNotification('Failed to revoke key', 'error');
    } finally {
      setConfirmRevokeKeyId(null);
    }
  };

  // -----------------------------------------------------------
  // Agent Connection & Live Gate Testing
  // -----------------------------------------------------------
  const handleConnectAgent = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newAgentForm.name.trim() || !newAgentForm.target_capability.trim()) {
      showNotification('Agent name and target capability are required', 'error');
      return;
    }
    try {
      const res = await authFetch('/api/v1/agents', {
        method: 'POST',
        body: JSON.stringify({
          ...newAgentForm,
          project_id: activeProjectId || undefined,
          tenant_id: currentUser.tenantId,
        }),
      });
      if (res.ok) {
        const created = await res.json().catch(() => ({}));
        const agentObj: AgentItem = created.agent || created;
        const creds = created.credentials || null;

        setAgents((prev) => [agentObj, ...prev.filter((a) => a.agent_id !== agentObj.agent_id)]);
        setRegisteredAgent(agentObj);
        setAgentCredentials(creds);
        setIntegrationFramework((newAgentForm.framework as any) || 'langgraph');
        setOnboardingStep(2); // Step B: Display Generated Credentials
        setHeartbeatSuccess(null);
        setHeartbeatPayload(null);
        showNotification(`Agent registered with status DISCONNECTED. Secret credentials generated.`, 'info');
        fetchStatus();
        if (activeProjectId) fetchApiKeys(activeProjectId);
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to register agent', 'error');
        if (res.status === 402) {
          setShowConnectAgentModal(false);
          setQuotaModal({
            title: 'Agent Quota Reached',
            message: err.detail || err.error || 'Your current plan has reached its active agent limit. Upgrade to Pro to register additional agents.',
          });
        }
      }
    } catch {
      showNotification('Failed to register agent', 'error');
    }
  };

  const handleVerifyAgentHeartbeat = async () => {
    if (!registeredAgent || !agentCredentials) return;
    setVerifyingHeartbeat(true);
    setHeartbeatSuccess(null);
    try {
      const res = await authFetch(`/api/v1/agents/${encodeURIComponent(registeredAgent.agent_id)}/heartbeat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${agentCredentials.api_key}`,
        },
      });
      const data = await res.json().catch(() => ({}));
      setHeartbeatPayload(data);
      if (res.ok && data.status === 'CONNECTED') {
        setHeartbeatSuccess(true);
        const updatedAgent: AgentItem = {
          ...registeredAgent,
          status: 'CONNECTED',
          last_seen_at: data.last_seen_at,
        };
        setRegisteredAgent(updatedAgent);
        setAgents((prev) => prev.map((a) => (a.agent_id === updatedAgent.agent_id ? updatedAgent : a)));
        showNotification(`Agent connection verified! Status is now CONNECTED.`, 'success');
        fetchStatus();
      } else {
        setHeartbeatSuccess(false);
        showNotification(data.detail || data.error || 'Heartbeat verification failed', 'error');
      }
    } catch {
      setHeartbeatSuccess(false);
      showNotification('Network error during heartbeat verification', 'error');
    } finally {
      setVerifyingHeartbeat(false);
    }
  };

  const handleEnterSandbox = async (extraAttribution?: { ref_doctor?: string; ref_proof?: string; ref_invite?: string; ref_code?: string }): Promise<boolean> => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const savedSandboxUid = localStorage.getItem('cck_sandbox_uid') || undefined;
      const mergedAttribution = { ...growthAttribution, ...(extraAttribution || {}) };
      const res = await fetch('/api/v1/auth/sandbox', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'CCK-Console',
        },
        body: JSON.stringify({
          sandbox_id: savedSandboxUid,
          ...mergedAttribution,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (res.status === 503 && data?.detail) {
          setStorageUnavailableDetail(String(data.detail));
        }
        throw new Error(data?.detail || data?.error || 'Could not initialize isolated sandbox environment');
      }
      if (data.sandbox_id) {
        localStorage.setItem('cck_sandbox_uid', String(data.sandbox_id));
      }
      const nextUser = {
        userId: String(data.user?.user_id || data.sandbox_id),
        username: String(data.user?.username || 'sandbox@cck.local'),
        displayName: String(data.user?.display_name || 'Sandbox Explorer'),
        role: String(data.user?.role || 'supervisor'),
        tenantId: String(data.user?.tenant_id),
        sessionToken: String(data.token),
        authProvider: 'sandbox' as const,
        sessionExpiresAt: (data.session_expires_at ?? null) as string | null,
      };
      localStorage.removeItem('cck_user_session');
      setCurrentUser(nextUser);
      setIsAuthenticated(true);
      setShowAuthModal(false);
      setShowPublicRegistry(false);
      setPublicProofParams(null);
      showNotification('Isolated sandbox workspace opened.', 'success');
      return true;
    } catch (err: any) {
      const msg = err?.message || 'Failed to enter isolated sandbox';
      setAuthError(msg);
      showNotification(msg, 'error');
      return false;
    } finally {
      setAuthLoading(false);
    }
  };

  const handleConvertSandbox = async (e: React.FormEvent) => {
    e.preventDefault();
    setSandboxConvertForm((prev) => ({ ...prev, converting: true, error: null }));
    try {
      const res = await authFetch('/api/v1/auth/sandbox/convert', {
        method: 'POST',
        body: JSON.stringify({
          email: sandboxConvertForm.email.trim().toLowerCase(),
          password: sandboxConvertForm.password,
          display_name: sandboxConvertForm.displayName.trim() || undefined,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data?.user || !data?.token) {
        const errMsg = data?.detail || data?.error || 'Could not convert sandbox workspace.';
        setSandboxConvertForm((prev) => ({ ...prev, converting: false, error: errMsg }));
        showNotification(errMsg, 'error');
        return;
      }
      localStorage.removeItem('cck_sandbox_uid');
      localStorage.removeItem('cck_user_session');
      setCurrentUser({
        userId: String(data.user.user_id),
        username: String(data.user.username),
        displayName: String(data.user.display_name || data.user.username),
        role: String(data.user.role || 'supervisor'),
        tenantId: String(data.user.tenant_id),
        sessionToken: String(data.token),
        authProvider: 'password',
        sessionExpiresAt: (data.session_expires_at ?? null) as string | null,
      });
      setSandboxConvertForm({ email: '', password: '', displayName: '', converting: false, error: null });
      setShowAuthModal(false);
      showNotification(
        `Sandbox converted to persistent account (${data.migrated_records ?? 0} records preserved).`,
        'success'
      );
    } catch {
      setSandboxConvertForm((prev) => ({
        ...prev,
        converting: false,
        error: 'Unable to reach authentication server.',
      }));
    }
  };

  const handleSignOutUser = async (options?: { silent?: boolean }) => {
    try {
      await fetch('/api/v1/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'X-Requested-With': 'CCK-Console',
          ...(currentUser.sessionToken ? { Authorization: `Bearer ${currentUser.sessionToken}` } : {}),
        },
      }).catch(() => {});
      await signOutSupabase().catch(() => {});
      localStorage.removeItem('cck_user_session');
      setCurrentUser({
        userId: '',
        username: '',
        displayName: '',
        role: 'supervisor',
        tenantId: '',
        sessionToken: '',
        authProvider: 'password',
        sessionExpiresAt: null,
      });
      resetTenantWorkspaceState();
      setIsAuthenticated(false);
      setShowAuthModal(false);
      if (!options?.silent) {
        showNotification('Signed out securely', 'info');
      }
    } catch {
      showNotification('Error signing out', 'error');
    }
  };

  const handleTestAgentGate = async (agent: AgentItem) => {
    setTestingAgentId(agent.agent_id);
    try {
      const res = await authFetch(`/api/v1/agents/${encodeURIComponent(agent.agent_id)}/test-gate`, {
        method: 'POST',
        body: JSON.stringify({
          target: agent.target_resource,
          action_command: `${agent.target_capability} on ${agent.target_resource}`,
        }),
      });
      if (res.ok) {
        const result = await res.json().catch(() => ({}));
        showNotification(
          `Action evaluated for ${agent.name}: Verdict = ${result.verdict} (${result.reason})`,
          result.verdict === 'ALLOW' ? 'success' : 'error'
        );
        fetchAgents();
        fetchAudits();
        fetchReceipts();
        fetchStatus();
        fetchFacts();
        if (activeProjectId) fetchDependencies(activeProjectId);
        fetchCausalFirewallData();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to test agent gate', 'error');
      }
    } catch {
      showNotification('Could not connect to agent gate tester', 'error');
    } finally {
      setTestingAgentId(null);
    }
  };

  const handleToggleAgentDrift = async (agent: AgentItem) => {
    setTogglingAgentId(agent.agent_id);
    try {
      const res = await authFetch(`/api/v1/agents/${encodeURIComponent(agent.agent_id)}/drift-toggle`, {
        method: 'POST',
      });
      if (res.ok) {
        const result = await res.json().catch(() => ({}));
        showNotification(
          `Prerequisite fact for ${agent.name} is now ${result.new_fact_state}. Test the gate to observe verdict!`,
          result.new_fact_state === 'VALID' ? 'success' : 'info'
        );
        fetchFacts();
        fetchAgents();
        fetchStatus();
        fetchCausalFirewallData();
        fetchApprovals();
        fetchAssuranceData();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to toggle drift state', 'error');
      }
    } catch {
      showNotification('Failed to toggle drift state', 'error');
    } finally {
      setTogglingAgentId(null);
    }
  };

  const executeDeleteAgent = async (agentId: string) => {
    try {
      const res = await authFetch(`/api/v1/agents/${encodeURIComponent(agentId)}`, { method: 'DELETE' });
      if (res.ok) {
        setAgents((prev) => prev.filter((a) => a.agent_id !== agentId));
        showNotification('Agent permanently deleted and resources purged.', 'info');
        fetchStatus();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to delete agent', 'error');
      }
    } catch {
      showNotification('Failed to delete agent', 'error');
    } finally {
      setConfirmDeleteAgentId(null);
    }
  };

  const handleDisconnectAgent = async (agentId: string) => {
    try {
      const res = await authFetch(`/api/v1/agents/${encodeURIComponent(agentId)}/disconnect`, { method: 'POST' });
      if (res.ok) {
        showNotification('Agent disconnected and API key deauthorized.', 'info');
        fetchAgents();
        fetchStatus();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to disconnect agent.', 'error');
      }
    } catch {
      showNotification('Network error while disconnecting agent.', 'error');
    }
  };

  const triggerBlobDownload = (blob: Blob, filename: string) => {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleExportAgentData = async (agentId: string) => {
    try {
      const res = await authFetch(`/api/v1/agents/${encodeURIComponent(agentId)}/export`);
      if (!res.ok) {
        showNotification('Failed to export agent ledger.', 'error');
        return;
      }
      const blob = await res.blob();
      triggerBlobDownload(blob, `cck-agent-${agentId}-export.json`);
      showNotification('Exported agent receipts and audit ledger.', 'success');
    } catch {
      showNotification('Failed to export agent ledger.', 'error');
    }
  };

  const handleExportReceipt = async (receiptId: string, format: 'html' | 'json') => {
    try {
      const res = await authFetch(`/api/v1/receipts/${encodeURIComponent(receiptId)}/export?format=${format}`);
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to export receipt.', 'error');
        return;
      }
      const blob = await res.blob();
      triggerBlobDownload(blob, `cck-decision-receipt-${receiptId}.${format}`);
      showNotification(`Exported decision receipt (${format.toUpperCase()}).`, 'success');
    } catch {
      showNotification('Failed to export decision receipt.', 'error');
    }
  };

  const handleExportAuditLedger = async () => {
    try {
      const res = await authFetch('/api/v1/audits/export');
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to export audit ledger.', 'error');
        return;
      }
      const blob = await res.blob();
      triggerBlobDownload(blob, 'cck-audit-ledger.json');
      showNotification('Exported cryptographic audit ledger.', 'success');
    } catch {
      showNotification('Failed to export audit ledger.', 'error');
    }
  };

  // -----------------------------------------------------------
  // Add Project
  // -----------------------------------------------------------
  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProjectName.trim()) return;
    try {
      const res = await authFetch('/api/v1/projects', {
        method: 'POST',
        body: JSON.stringify({
          name: newProjectName,
          description: newProjectDesc,
          tenant_id: currentUser.tenantId,
          rate_limit_per_minute: 2500,
          connectors: ['in_memory_sandbox'],
        }),
      });

      if (res.ok) {
        const created = await res.json();
        setProjects((prev) => [created, ...prev]);
        setActiveProjectId(created.project_id);
        setShowNewProjectModal(false);
        setNewProjectName('');
        setNewProjectDesc('');
        showNotification(`Project created: ${created.name}`, 'success');
        fetchStatus();
      } else {
        const errData = await res.json().catch(() => ({}));
        showNotification(errData.detail || errData.error || 'Failed to create project', 'error');
        if (res.status === 402) {
          setShowNewProjectModal(false);
          setQuotaModal({
            title: 'Workspace Quota Reached',
            message: errData.detail || errData.error || 'Your current plan has reached its workspace limit. Upgrade to Pro to create more projects.',
          });
        }
      }
    } catch {
      showNotification('Failed to create project', 'error');
    }
  };

  // -----------------------------------------------------------
  // Add Fact & Dependency
  // -----------------------------------------------------------
  const handleCreateFact = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await authFetch('/api/v1/facts', {
        method: 'POST',
        body: JSON.stringify({
          entity_id: newFactEntity,
          field_name: newFactField,
          value: newFactValue,
          source: 'console_user',
          state: 'VALID',
        }),
      });
      if (res.ok) {
        showNotification('Fact recorded successfully in the Grounded Registry.', 'success');
        setShowAddFactModal(false);
        fetchFacts();
        fetchEntities();
        fetchStatus();
        fetchCausalFirewallData();
        fetchAssuranceData();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to save fact', 'error');
        if (res.status === 409) {
          fetchAssuranceData();
          fetchCausalFirewallData();
        }
      }
    } catch {
      showNotification('Failed to save fact', 'error');
    }
  };

  const handleUploadEvidenceFile = async (fileList: FileList | null) => {
    const file = fileList?.[0];
    if (!file) return;
    if (!evidenceFileEntity.trim() || !evidenceFileField.trim()) {
      showNotification('Enter both Entity ID and Field Name before uploading an evidence file.', 'error');
      return;
    }
    if (file.size > 512_000) {
      showNotification('Evidence file exceeds the 512 KB upload limit.', 'error');
      return;
    }
    setUploadingEvidenceFile(true);
    try {
      const content = await file.text();
      if (!content.trim()) {
        showNotification('Selected file is empty.', 'error');
        return;
      }
      const res = await authFetch('/api/v1/evidence/upload', {
        method: 'POST',
        body: JSON.stringify({
          entity_id: evidenceFileEntity.trim(),
          field_name: evidenceFileField.trim(),
          filename: file.name,
          content_type: file.type || 'text/plain',
          content,
          record_fact: evidenceFileRecordFact,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        showNotification(
          `Uploaded "${file.name}" and minted SHA-256 evidence token (${data.evidence?.evidence_id || 'recorded'}).`,
          'success'
        );
        fetchEvidence();
        if (evidenceFileRecordFact) fetchFacts();
        fetchStatus();
      } else {
        showNotification(data.detail || data.error || 'Failed to upload evidence file.', 'error');
      }
    } catch {
      showNotification('Error reading or uploading evidence file.', 'error');
    } finally {
      setUploadingEvidenceFile(false);
    }
  };

  const handleRevokeEvidence = async (evidenceId: string) => {
    try {
      const res = await authFetch(`/api/v1/evidence/${encodeURIComponent(evidenceId)}/revoke`, {
        method: 'POST',
        body: JSON.stringify({ reason: 'Revoked by workspace operator' }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        showNotification(`Evidence ${evidenceId} revoked; dependent certificates invalidated.`, 'info');
        fetchEvidence();
        fetchFacts();
        fetchStatus();
        fetchCausalFirewallData();
        fetchApprovals();
        fetchAssuranceData();
      } else {
        showNotification(data.detail || data.error || 'Failed to revoke evidence', 'error');
      }
    } catch {
      showNotification('Failed to revoke evidence', 'error');
    }
  };

  const handleCreateDependency = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await authFetch('/api/v1/dependencies', {
        method: 'POST',
        body: JSON.stringify({
          project_id: activeProjectId,
          action_capability: newDepCap,
          required_fact_entity: newDepEntity,
          required_fact_field: newDepField,
          max_age_seconds: 300,
        }),
      });
      if (res.ok) {
        showNotification('Dependency precondition rule registered.', 'success');
        setShowAddDepModal(false);
        fetchDependencies(activeProjectId);
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to register dependency', 'error');
      }
    } catch {
      showNotification('Failed to register dependency', 'error');
    }
  };

  // -----------------------------------------------------------
  // Run Scenarios Suite
  // -----------------------------------------------------------
  const handleRunAllScenarios = async () => {
    setRunningScenarios(true);
    try {
      const res = await authFetch('/api/v1/scenarios/run', { method: 'POST' });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        setScenarioReport(data);
        showNotification(
          `Scenarios completed: ${data.passed}/${data.total} passed in ${data.duration_seconds}s.`,
          'success'
        );
        fetchStatus();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to execute test scenarios', 'error');
      }
    } catch {
      showNotification('Failed to execute test scenarios', 'error');
    } finally {
      setRunningScenarios(false);
    }
  };

  // -----------------------------------------------------------
  // Verify Audit Chain
  // -----------------------------------------------------------
  const handleVerifyChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await authFetch('/api/v1/audits/verify-chain');
      if (res.ok) {
        const data = await res.json().catch(() => null);
        if (data) setChainVerify(data);
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to verify cryptographic hash chain', 'error');
      }
    } catch {
      showNotification('Failed to verify cryptographic hash chain', 'error');
    } finally {
      setVerifyingChain(false);
    }
  };

  // -----------------------------------------------------------
  // Human Approval Resolution
  // -----------------------------------------------------------
  const handleResolveApproval = async (approvalId: string, approved: boolean) => {
    try {
      const res = await authFetch(`/api/v1/approvals/${encodeURIComponent(approvalId)}/resolve`, {
        method: 'POST',
        body: JSON.stringify({
          approved,
          reviewer: currentUser.username,
          approver_role: currentUser.role,
          notes: `Action resolved via SaaS Console by ${currentUser.displayName}`,
        }),
      });
      if (res.ok) {
        setApprovals((prev) => prev.filter((a) => a.approval_id !== approvalId));
        showNotification(
          `Approval ${approvalId} ${approved ? 'approved' : 'rejected'} and signed to audit ledger.`,
          'success'
        );
        fetchAudits();
        fetchStatus();
        fetchApprovals();
        fetchReceipts();
        fetchCausalFirewallData();
        fetchAssuranceData();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to resolve approval', 'error');
      }
    } catch {
      showNotification('Failed to resolve approval', 'error');
    }
  };

  // -----------------------------------------------------------
  // User Login / Register
  // -----------------------------------------------------------
  const handleResendConfirmation = async (targetEmail?: string) => {
    const email = (targetEmail || pendingConfirmationEmail || authForm.username).trim().toLowerCase();
    if (!email || !email.includes('@')) {
      setAuthError('Enter your account email address so we can resend the confirmation link.');
      return;
    }
    setResendingConfirmation(true);
    setAuthError(null);
    setConfirmationNotice(null);
    try {
      const redirectTo = typeof window !== 'undefined' ? window.location.origin : undefined;
      const sbClient = await getSupabaseClient().catch(() => null);
      if (sbClient) {
        try {
          await resendSupabaseSignupConfirmation(email, redirectTo);
          const okMsg = `A fresh confirmation link has been sent to ${email}. Please check your inbox and spam folder.`;
          setPendingConfirmationEmail(email);
          setConfirmationNotice(okMsg);
          showNotification('Confirmation email resent.', 'success');
          return;
        } catch (sbErr) {
          const msg = formatSupabaseAuthError(sbErr);
          setAuthError(msg);
          showNotification(msg, 'error');
          return;
        }
      }
      const res = await fetch('/api/v1/auth/resend-confirmation', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'CCK-Console',
        },
        body: JSON.stringify({ email, redirect_to: redirectTo }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = data.detail || data.error || 'Could not resend confirmation email.';
        setAuthError(msg);
        showNotification(msg, 'error');
        return;
      }
      const okMsg = String(data.message || `Confirmation instructions sent to ${email}.`);
      setPendingConfirmationEmail(email);
      setConfirmationNotice(okMsg);
      showNotification('Confirmation email request processed.', 'info');
    } catch {
      const msg = 'Unable to connect to authentication server';
      setAuthError(msg);
      showNotification(msg, 'error');
    } finally {
      setResendingConfirmation(false);
    }
  };

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (authMode !== 'login' && authMode !== 'register') return;
    setAuthLoading(true);
    setAuthError(null);
    setConfirmationNotice(null);
    setForgotSentMessage(null);
    const normalizedEmail = authForm.username.trim().toLowerCase();
    try {
      const sbClient = await getSupabaseClient().catch(() => null);
      if (sbClient) {
        if (authMode === 'register') {
          const { data: signUpData, error: signUpErr } = await sbClient.auth.signUp({
            email: normalizedEmail,
            password: authForm.password,
            options: {
              emailRedirectTo: typeof window !== 'undefined' ? window.location.origin : undefined,
              data: {
                full_name: authForm.displayName.trim() || normalizedEmail.split('@')[0],
              },
            },
          });
          if (signUpErr) {
            const lowerSignUpErr = (signUpErr.message || '').toLowerCase();
            const isSmtpOrEmailOutage =
              signUpErr.status === 500 ||
              signUpErr.status === 502 ||
              signUpErr.status === 503 ||
              lowerSignUpErr.includes('error sending confirmation email') ||
              lowerSignUpErr.includes('email rate limit') ||
              lowerSignUpErr.includes('smtp');
            if (!isSmtpOrEmailOutage) {
              const msg = formatSupabaseAuthError(signUpErr);
              setAuthError(msg);
              showNotification(msg, 'error');
              return;
            }
            // Fall through to CCK's local /api/v1/auth/register when Supabase SMTP is unavailable.
          } else {
          // Supabase returns an empty identities array instead of an error when an email already exists
          if (
            signUpData.user &&
            Array.isArray(signUpData.user.identities) &&
            signUpData.user.identities.length === 0
          ) {
            const existsMsg = 'An account with this email already exists. Please sign in or reset your password.';
            setAuthError(existsMsg);
            showNotification(existsMsg, 'error');
            return;
          }
          if (signUpData.session?.access_token) {
            const sessRes = await fetch('/api/v1/auth/supabase-session', {
              method: 'POST',
              credentials: 'include',
              headers: {
                'Content-Type': 'application/json',
                'X-Requested-With': 'CCK-Console',
              },
              body: JSON.stringify({ accessToken: signUpData.session.access_token }),
            });
            const sessData = await sessRes.json().catch(() => ({}));
            if (sessRes.ok && sessData.user && sessData.token) {
              const nextUser = {
                userId: String(sessData.user.user_id),
                username: String(sessData.user.username || normalizedEmail),
                displayName: String(sessData.user.display_name || authForm.displayName || normalizedEmail),
                role: String(sessData.user.role || 'supervisor'),
                tenantId: String(sessData.user.tenant_id),
                sessionToken: String(sessData.token),
                authProvider: 'supabase' as const,
                sessionExpiresAt: (sessData.session_expires_at ?? null) as string | null,
              };
              localStorage.removeItem('cck_user_session');
              resetTenantWorkspaceState();
              setPendingConfirmationEmail('');
              setConfirmationNotice(null);
              setCurrentUser(nextUser);
              setIsAuthenticated(true);
              setShowAuthModal(false);
              setShowAuthPassword(false);
              setAuthForm({ username: '', password: '', displayName: '' });
              showNotification(`Welcome, ${nextUser.displayName}! Workspace created.`, 'success');
              return;
            }
            const errMsg = sessData.detail || sessData.error || 'Could not initialize workspace session.';
            setAuthError(errMsg);
            showNotification(errMsg, 'error');
            return;
          }
          // Supabase email confirmation required
          setPendingConfirmationEmail(normalizedEmail);
          setAuthMode('confirm_email');
          setAuthForm((prev) => ({ ...prev, password: '' }));
          setConfirmationNotice(
            `We sent a confirmation link to ${normalizedEmail}. Open the link in your email to activate your workspace.`
          );
          showNotification('Confirmation email sent. Please verify your email before signing in.', 'info');
          return;
          }
        }

        // Login mode with Supabase configured
        const { data: signInData, error: signInErr } = await sbClient.auth.signInWithPassword({
          email: normalizedEmail,
          password: authForm.password,
        });
        if (signInData?.session?.access_token) {
          const sessRes = await fetch('/api/v1/auth/supabase-session', {
            method: 'POST',
            credentials: 'include',
            headers: {
              'Content-Type': 'application/json',
              'X-Requested-With': 'CCK-Console',
            },
            body: JSON.stringify({ accessToken: signInData.session.access_token }),
          });
          const sessData = await sessRes.json().catch(() => ({}));
          if (sessRes.ok && sessData.user && sessData.token) {
            const nextUser = {
              userId: String(sessData.user.user_id),
              username: String(sessData.user.username || normalizedEmail),
              displayName: String(sessData.user.display_name || normalizedEmail),
              role: String(sessData.user.role || 'supervisor'),
              tenantId: String(sessData.user.tenant_id),
              sessionToken: String(sessData.token),
              authProvider: 'supabase' as const,
              sessionExpiresAt: (sessData.session_expires_at ?? null) as string | null,
            };
            localStorage.removeItem('cck_user_session');
            resetTenantWorkspaceState();
            setPendingConfirmationEmail('');
            setConfirmationNotice(null);
            setCurrentUser(nextUser);
            setIsAuthenticated(true);
            setShowAuthModal(false);
            setShowAuthPassword(false);
            setAuthForm({ username: '', password: '', displayName: '' });
            showNotification(`Welcome back, ${nextUser.displayName}!`, 'success');
            return;
          }
          const errMsg = sessData.detail || sessData.error || 'Could not initialize workspace session.';
          setAuthError(errMsg);
          showNotification(errMsg, 'error');
          return;
        }
        if (signInErr) {
          const lowerErr = signInErr.message.toLowerCase();
          if (lowerErr.includes('email not confirmed')) {
            setPendingConfirmationEmail(normalizedEmail);
            const confirmMsg = formatSupabaseAuthError(signInErr);
            setAuthError(confirmMsg);
            showNotification(confirmMsg, 'error');
            return;
          }
          if (!lowerErr.includes('invalid login credentials')) {
            const msg = formatSupabaseAuthError(signInErr);
            setAuthError(msg);
            showNotification(msg, 'error');
            return;
          }
        }
        // Only fall through on invalid login credentials in case the account is a local password workspace/member account
      }

      const endpoint = authMode === 'login' ? '/api/v1/auth/login' : '/api/v1/auth/register';
      const res = await fetch(endpoint, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'CCK-Console',
        },
        body: JSON.stringify({
          username: normalizedEmail,
          email: normalizedEmail,
          password: authForm.password,
          displayName: authForm.displayName,
          ...growthAttribution,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.user && data.token) {
        const nextUser = {
          userId: data.user.user_id,
          username: data.user.username,
          displayName: data.user.display_name,
          role: data.user.role,
          tenantId: data.user.tenant_id,
          sessionToken: String(data.token),
          authProvider: 'password' as const,
          sessionExpiresAt: (data.session_expires_at ?? null) as string | null,
        };
        localStorage.removeItem('cck_user_session');
        resetTenantWorkspaceState();
        setPendingConfirmationEmail('');
        setConfirmationNotice(null);
        setCurrentUser(nextUser);
        setIsAuthenticated(true);
        setShowAuthModal(false);
        setShowAuthPassword(false);
        setAuthForm({ username: '', password: '', displayName: '' });
        showNotification(
          authMode === 'register'
            ? `Welcome, ${nextUser.displayName}! Workspace created.`
            : `Welcome back, ${nextUser.displayName}!`,
          'success'
        );
      } else {
        const msg = data.detail || data.error || 'Authentication failed';
        setAuthError(msg);
        showNotification(msg, 'error');
      }
    } catch {
      const msg = 'Unable to connect to authentication server';
      setAuthError(msg);
      showNotification(msg, 'error');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleForgotPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setForgotSending(true);
    setAuthError(null);
    setForgotSentMessage(null);
    const normalizedEmail = forgotEmail.trim().toLowerCase();
    try {
      const res = await fetch('/api/v1/auth/forgot-password', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'CCK-Console',
        },
        body: JSON.stringify({
          email: normalizedEmail,
          redirect_to: typeof window !== 'undefined' ? window.location.origin : undefined,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = data.detail || data.error || 'Unable to process password reset request.';
        setAuthError(msg);
        showNotification(msg, 'error');
        return;
      }
      const msg =
        String(data.message || '') ||
        'If an account matches this email address, password reset instructions have been sent.';
      setForgotSentMessage(msg);
      showNotification('Password reset request submitted.', 'info');
    } catch {
      const msg = 'Unable to connect to authentication server';
      setAuthError(msg);
      showNotification(msg, 'error');
    } finally {
      setForgotSending(false);
    }
  };

  const handleResetPasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (Array.from(resetPasswordForm.newPassword).length < 15 || Array.from(resetPasswordForm.newPassword).length > 128) {
      setAuthError('New password must be between 15 and 128 characters.');
      return;
    }
    if (resetPasswordForm.newPassword !== resetPasswordForm.confirmPassword) {
      setAuthError('Passwords do not match.');
      return;
    }
    setResettingPassword(true);
    try {
      const refreshedAccessToken = await updateSupabasePassword(resetPasswordForm.newPassword);
      const tokenForExchange = refreshedAccessToken || pendingRecoveryAccessToken;
      if (tokenForExchange) {
        const sessRes = await fetch('/api/v1/auth/supabase-session', {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            'X-Requested-With': 'CCK-Console',
          },
          body: JSON.stringify({ accessToken: tokenForExchange }),
        });
        if (sessRes.ok) {
          const sessData = await sessRes.json();
          const srvUser = sessData.user || {};
          if (typeof window !== 'undefined' && (window.location.hash.includes('access_token=') || window.location.search.includes('code='))) {
            window.history.replaceState({}, document.title, window.location.pathname);
          }
          resetTenantWorkspaceState();
          setCurrentUser({
            userId: String(srvUser.user_id || ''),
            username: String(srvUser.username || srvUser.email || srvUser.user_id || ''),
            displayName: String(srvUser.display_name || srvUser.username || 'CCK Engineer'),
            role: String(srvUser.role || 'supervisor'),
            tenantId: String(srvUser.tenant_id || ''),
            sessionToken: String(sessData.token || ''),
            authProvider: 'supabase',
            sessionExpiresAt: (sessData.session_expires_at ?? null) as string | null,
          });
          setResetPasswordForm({ newPassword: '', confirmPassword: '' });
          setShowResetPassword(false);
          setShowResetConfirmPassword(false);
          setPendingRecoveryAccessToken(null);
          setAuthMode('login');
          setIsAuthenticated(true);
          showNotification('Password updated and workspace session activated.', 'success');
          return;
        }
      }
      setResetPasswordForm({ newPassword: '', confirmPassword: '' });
      setPendingRecoveryAccessToken(null);
      setAuthMode('login');
      showNotification('Password updated. Please sign in with your new password.', 'success');
    } catch (err: unknown) {
      const msg = formatSupabaseAuthError(err);
      setAuthError(msg);
      showNotification(msg, 'error');
    } finally {
      setResettingPassword(false);
    }
  };

  const handleLoadAccountProfile = async () => {
    if (!isAuthenticated) return;
    try {
      const res = await authFetch('/api/v1/account/profile');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to load account profile');
      setProfileDisplayName(String(data.user?.display_name || currentUser.displayName || ''));
      setProfileEmail(String(data.user?.email || ''));
      if (['org_owner', 'supervisor', 'admin', 'security_admin', 'auditor'].includes(currentUser.role)) {
        const membersRes = await authFetch('/api/v1/auth/members');
        const membersData = await membersRes.json().catch(() => ({}));
        if (membersRes.ok && Array.isArray(membersData.members)) {
          setTenantMembers(membersData.members);
        }
      }
    } catch (err: any) {
      showNotification(err?.message || 'Failed to load account profile', 'error');
    }
  };

  useEffect(() => {
    if (showAuthModal && isAuthenticated) {
      void handleLoadAccountProfile();
    }
  }, [showAuthModal, isAuthenticated]);

  const handleSaveAccountProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setProfileSaving(true);
    try {
      const res = await authFetch('/api/v1/account/profile', {
        method: 'PUT',
        body: JSON.stringify({
          display_name: profileDisplayName,
          email: profileEmail,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to update account profile');
      setCurrentUser((prev) => ({
        ...prev,
        displayName: String(data.user?.display_name || prev.displayName),
        username: String(data.user?.username || prev.username),
      }));
      showNotification('Account profile updated.', 'success');
    } catch (err: any) {
      showNotification(err?.message || 'Failed to update account profile', 'error');
    } finally {
      setProfileSaving(false);
    }
  };

  const handleUpdateMemberRole = async (userId: string, role: string) => {
    try {
      const res = await authFetch(`/api/v1/auth/members/${encodeURIComponent(userId)}`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to update member');
      await handleLoadAccountProfile();
      showNotification('Member role updated.', 'success');
    } catch (err: any) {
      showNotification(err?.message || 'Failed to update member', 'error');
    }
  };

  const handleRemoveMember = async (userId: string) => {
    if (confirmRemoveMemberId !== userId) {
      setConfirmRemoveMemberId(userId);
      return;
    }
    try {
      const res = await authFetch(`/api/v1/auth/members/${encodeURIComponent(userId)}`, {
        method: 'DELETE',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to remove member');
      setConfirmRemoveMemberId(null);
      await handleLoadAccountProfile();
      showNotification('Member removed and sessions revoked.', 'success');
    } catch (err: any) {
      showNotification(err?.message || 'Failed to remove member', 'error');
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPasswordChanging(true);
    try {
      if (currentUser.authProvider === 'supabase') {
        if (Array.from(passwordChange.newPassword).length < 15 || Array.from(passwordChange.newPassword).length > 128) {
          throw new Error('New password must be between 15 and 128 characters.');
        }
        await updateSupabasePassword(passwordChange.newPassword);
        setPasswordChange({ currentPassword: '', newPassword: '' });
        setShowCurrentPassword(false);
        setShowNewPassword(false);
        showNotification('Account password updated.', 'success');
        return;
      }
      const res = await authFetch('/api/v1/account/password/change', {
        method: 'POST',
        body: JSON.stringify({
          current_password: passwordChange.currentPassword,
          new_password: passwordChange.newPassword,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to change password');
      setPasswordChange({ currentPassword: '', newPassword: '' });
      setShowCurrentPassword(false);
      setShowNewPassword(false);
      await handleSignOutUser({ silent: true });
      showNotification('Password changed. All sessions were revoked; sign in again.', 'success');
    } catch (err: any) {
      showNotification(err?.message || 'Failed to change password', 'error');
    } finally {
      setPasswordChanging(false);
    }
  };

  const handleSendTestWebhook = async () => {
    setWebhookSending(true);
    try {
      const normalizedVal = webhookValue.trim().toLowerCase();
      let payloadBody: Record<string, unknown>;
      if (webhookProvider === 'stripe') {
        const stripeEventType =
          normalizedVal === 'refunded'
            ? 'charge.refunded'
            : normalizedVal === 'disputed'
            ? 'charge.dispute.created'
            : normalizedVal === 'payment_failed'
            ? 'payment_intent.payment_failed'
            : 'payment_intent.succeeded';
        payloadBody = {
          id: `evt_ui_${Date.now()}`,
          type: stripeEventType,
          created: Math.floor(Date.now() / 1000),
          field_name: webhookField,
          value: webhookValue,
          data: {
            object: {
              id: `ch_ui_${Date.now()}`,
              metadata: { entity_id: webhookEntity },
              status: webhookValue,
            },
          },
        };
      } else if (webhookProvider === 'shopify') {
        const shopifyTopic =
          normalizedVal === 'cancelled' || normalizedVal === 'canceled'
            ? 'orders/cancelled'
            : normalizedVal === 'refunded'
            ? 'refunds/create'
            : normalizedVal === 'fulfilled'
            ? 'orders/fulfilled'
            : 'orders/paid';
        payloadBody = {
          id: Date.now(),
          topic: shopifyTopic,
          entity_id: webhookEntity,
          field_name: webhookField,
          value: webhookValue,
          financial_status: webhookValue,
        };
      } else if (webhookProvider === 'github') {
        payloadBody = {
          event_type: 'check_run',
          delivery_id: `gh_ui_${Date.now()}`,
          entity_id: webhookEntity,
          field_name: webhookField,
          value: webhookValue,
          repository: { full_name: webhookEntity },
          check_run: { conclusion: normalizedVal === 'failed' ? 'failure' : 'success' },
        };
      } else {
        payloadBody = {
          entity_id: webhookEntity,
          field_name: webhookField,
          value: webhookValue,
          source: 'custom_live_webhook',
          payload: {
            event: 'custom.fact_update',
            entity_id: webhookEntity,
            status: webhookValue,
            timestamp: new Date().toISOString(),
          },
        };
      }

      const res = await authFetch(
        `/api/v1/webhooks/ingest/${webhookProvider}?project_id=${encodeURIComponent(activeProjectId)}`,
        {
          method: 'POST',
          body: JSON.stringify(payloadBody),
        }
      );
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        setWebhookResult(data);
        showNotification(`Webhook ingested (${webhookProvider}): ${data.entity_id}.${data.field_name} set to '${data.value}'!`, 'success');
        fetchFacts();
        fetchEvidence();
        fetchAudits();
        fetchStatus();
        fetchCausalFirewallData();
        fetchApprovals();
        fetchAssuranceData();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Webhook failed', 'error');
      }
    } catch {
      showNotification('Failed to send webhook', 'error');
    } finally {
      setWebhookSending(false);
    }
  };

  // -----------------------------------------------------------
  // Failure Lab Runner
  // -----------------------------------------------------------
  const handleRunFailureLab = async (scenarioId: string = failureLabScenario) => {
    setFailureLabRunning(true);
    try {
      const res = await authFetch('/api/v1/failure-lab/run', {
        method: 'POST',
        body: JSON.stringify({ scenario_id: scenarioId }),
      });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        setFailureLabResult(data);
        showNotification(`${data.title} executed: Causal continuity verified!`, 'success');
        fetchReceipts();
        fetchAudits();
        fetchFacts();
        fetchStatus();
      } else {
        const err = await res.json().catch(() => ({}));
        showNotification(err.detail || err.error || 'Failed to run failure lab scenario', 'error');
      }
    } catch {
      showNotification('Could not connect to CCK verification engine', 'error');
    } finally {
      setFailureLabRunning(false);
    }
  };

  // -----------------------------------------------------------
  // Benchmark Runner
  // -----------------------------------------------------------
  const handleRunBenchmark = async () => {
    setBenchmarkRunning(true);
    try {
      const res = await authFetch('/api/v1/benchmark/run', {
        method: 'POST',
      });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        setBenchmarkResult(data);
        showNotification(
          `Benchmark completed: ${Number(data.throughput_ops_per_sec || 0).toLocaleString()} ops/sec with 0% false blocks!`,
          'success'
        );
      } else {
        showNotification('Benchmark execution failed', 'error');
      }
    } catch {
      showNotification('Could not connect to CCK verification engine', 'error');
    } finally {
      setBenchmarkRunning(false);
    }
  };

  // Visual Theme styling
  const isDark = theme === 'dark';
  const bgMain = isDark ? 'bg-slate-950 text-slate-100' : 'bg-slate-50 text-slate-900';
  const bgCard = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200 shadow-sm';
  const bgSubtle = isDark ? 'bg-slate-800/60' : 'bg-slate-100';
  const textMuted = isDark ? 'text-slate-400' : 'text-slate-500';
  const borderSubtle = isDark ? 'border-slate-800' : 'border-slate-200';

  type NavGroupKey =
    | 'overview'
    | 'build_test'
    | 'connect'
    | 'protect'
    | 'operate'
    | 'proof_audit'
    | 'org_admin';
  const navGroups: Array<{ key: NavGroupKey; label: string }> = [
    { key: 'overview', label: 'Overview' },
    { key: 'build_test', label: 'Build & Test' },
    { key: 'connect', label: 'Connect' },
    { key: 'protect', label: 'Protect' },
    { key: 'operate', label: 'Operate' },
    { key: 'proof_audit', label: 'Proof & Audit' },
    { key: 'org_admin', label: 'Organization & Admin' },
  ];

  const navItems: Array<{
    id: NavSection;
    label: string;
    icon: typeof Activity;
    group: NavGroupKey;
    badge?: string | number;
  }> = [
    // 1. Overview
    { id: 'overview', label: 'Overview', icon: Activity, group: 'overview' },

    // 2. Build & Test
    { id: 'playground', label: 'Action Playground', icon: Sparkles, group: 'build_test' },
    { id: 'simulator', label: 'Pre-Flight Simulator', icon: GitCompare, group: 'build_test' },
    { id: 'github_impact', label: 'GitHub Change Impact', icon: GitPullRequest, group: 'build_test' },
    { id: 'testing_labs', label: 'Testing Labs & Benchmark', icon: FlaskConical, group: 'build_test' },
    { id: 'developer_ecosystem', label: 'Doctor & Trust Registry', icon: Globe, group: 'build_test' },

    // 3. Connect
    { id: 'connect_agent', label: 'Connect & MCP Gateway', icon: Plug, group: 'connect', badge: 'HUB' },

    // 4. Protect
    { id: 'facts', label: 'Facts, Evidence & Conflicts', icon: Database, group: 'protect', badge: facts.length },
    { id: 'dependencies', label: 'Dependency Graph', icon: GitBranch, group: 'protect', badge: dependencies.length },
    { id: 'policystudio', label: 'Policy Studio & CI Gate', icon: Shield, group: 'protect' },
    { id: 'contracts', label: 'Contracts & Mandates', icon: ShieldCheck, group: 'protect', badge: contracts.length },
    { id: 'budgets', label: 'Runtime Budgets', icon: Wallet, group: 'protect', badge: budgets.length },
    { id: 'secure_runtime', label: 'Runtime & Data Guard', icon: Lock, group: 'protect' },

    // 5. Operate
    { id: 'actiongate', label: 'Action Gate', icon: ShieldCheck, group: 'operate' },
    { id: 'approvals', label: 'Approval Queue', icon: CheckSquare, group: 'operate', badge: approvals.length },
    { id: 'agents', label: 'AI Agents', icon: Bot, group: 'operate', badge: agents.length },
    { id: 'incidents', label: 'Incidents & Replay Packs', icon: AlertTriangle, group: 'operate', badge: incidents.length },
    { id: 'causal_room', label: 'Causal Room', icon: Share2, group: 'operate' },
    { id: 'killswitch', label: 'Kill Switch & Breakers', icon: OctagonAlert, group: 'operate', badge: activeKillSwitchesCount || undefined },

    // 6. Proof & Audit
    { id: 'receipts', label: 'Receipts & Proofs', icon: FileCheck, group: 'proof_audit', badge: receipts.length },
    { id: 'audit', label: 'Audit Ledger', icon: Fingerprint, group: 'proof_audit', badge: audits.length },
    { id: 'replay', label: 'Replay & Recovery', icon: RotateCw, group: 'proof_audit' },
    { id: 'evaluations', label: 'Skills & Evaluations', icon: Gauge, group: 'proof_audit', badge: skillReceipts.length },

    // 7. Organization & Admin
    { id: 'organizations', label: 'Organizations & Team', icon: Building2, group: 'org_admin' },
    { id: 'projects', label: 'Projects', icon: Cloud, group: 'org_admin', badge: projects.length },
    { id: 'apikeys', label: 'API Keys', icon: Key, group: 'org_admin' },
    { id: 'billing', label: 'Billing & Plans', icon: CreditCard, group: 'org_admin', badge: entitlements?.is_pro ? 'PRO' : 'FREE' },
    { id: 'settings', label: 'Settings', icon: Settings, group: 'org_admin' },
    { id: 'diagnostics', label: 'Diagnostics & Health', icon: Cpu, group: 'org_admin' },
  ];

  const activeSectionLabel =
    navItems.find((item) => item.id === activeSection)?.label || 'Overview';
  const isSandboxMode = currentUser.authProvider === 'sandbox';
  const roleCaps = getRoleCapabilities(currentUser.role);
  const { visibleItems: roleContextualNavItems, hiddenAdvancedCount } = filterNavItemsForContext(navItems, {
    role: currentUser.role,
    isSandbox: isSandboxMode,
    onboardingComplete: Boolean(dashboardSummary?.onboarding?.onboarding_complete),
    showAdvancedModules,
  });
  const normalizedSidebarQuery = sidebarFilter.trim().toLowerCase();
  const filteredNavItems = normalizedSidebarQuery
    ? roleContextualNavItems.filter((item) => item.label.toLowerCase().includes(normalizedSidebarQuery))
    : roleContextualNavItems;

  const liveOrigin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : 'http://localhost:3000';

  if (!authReady) {
    return (
      <div className={`min-h-screen flex items-center justify-center ${bgMain}`}>
        <div className="flex flex-col items-center space-y-3 text-xs font-mono text-slate-400">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-tr from-cyan-600 via-indigo-600 to-emerald-500 flex items-center justify-center animate-pulse">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          <span>Preparing your isolated workspace...</span>
        </div>
      </div>
    );
  }

  if (!isAuthenticated && publicProofParams) {
    return (
      <div dir="ltr" className={`min-h-screen p-4 sm:p-6 font-sans ${bgMain}`}>
        <div className="max-w-7xl mx-auto">
          <React.Suspense fallback={<div className={`rounded-2xl border p-6 text-xs ${bgCard} ${textMuted}`}>Loading public verifier...</div>}>
            <TrustVerifierView
              isDark={isDark}
              agents={[]}
              receipts={[]}
              initialProofId={publicProofParams.proofId}
              initialProofToken={publicProofParams.token}
              publicOnlyMode={true}
              onExitPublicMode={() => setPublicProofParams(null)}
              onLaunchFromProof={(pid) => {
                setGrowthAttribution((prev) => ({ ...prev, ref_proof: pid, ref_code: pid }));
                void handleEnterSandbox({ ref_proof: pid, ref_code: pid });
              }}
              onNotification={showNotification}
            />
          </React.Suspense>
        </div>
      </div>
    );
  }

  if (!isAuthenticated && publicRoomParams) {
    return (
      <div dir="ltr" className={`min-h-screen p-4 sm:p-6 font-sans ${bgMain}`}>
        <div className="max-w-7xl mx-auto">
          <React.Suspense fallback={<div className={`rounded-2xl border p-6 text-xs ${bgCard} ${textMuted}`}>Loading Causal Room...</div>}>
            <CausalRoomView
              isDark={isDark}
              initialRoomId={publicRoomParams.roomId}
              initialRoomToken={publicRoomParams.token}
              publicOnlyMode={true}
              onExitPublicMode={() => setPublicRoomParams(null)}
              onNotification={showNotification}
            />
          </React.Suspense>
        </div>
      </div>
    );
  }

  if (!isAuthenticated && publicImpactShareToken) {
    return (
      <div dir="ltr" className={`min-h-screen p-4 sm:p-6 font-sans ${bgMain}`}>
        <div className="max-w-7xl mx-auto">
          <React.Suspense fallback={<div className={`rounded-2xl border p-6 text-xs ${bgCard} ${textMuted}`}>Loading GitHub Change Impact...</div>}>
            <GitHubChangeImpactView
              isDark={isDark}
              initialShareToken={publicImpactShareToken}
              publicOnlyMode={true}
              onExitPublicMode={() => setPublicImpactShareToken(null)}
              onNotification={showNotification}
            />
          </React.Suspense>
        </div>
      </div>
    );
  }

  if (!isAuthenticated && (showPublicPlayground || playgroundShareToken)) {
    return (
      <div dir="ltr" className={`min-h-screen p-4 sm:p-6 font-sans ${bgMain}`}>
        <div className="max-w-7xl mx-auto">
          <React.Suspense fallback={<div className={`rounded-2xl border p-6 text-xs ${bgCard} ${textMuted}`}>Loading Action Playground...</div>}>
            <ActionPlaygroundView
              isDark={isDark}
              isAuthenticated={false}
              initialShareToken={playgroundShareToken}
              publicOnlyMode={true}
              onExitPublicMode={() => {
                setShowPublicPlayground(false);
                setPlaygroundShareToken(null);
              }}
              onLaunchSandboxWithPlayground={async (scenario) => {
                if (scenario) {
                  setPendingPlaygroundScenario(scenario);
                }
                const entered = await handleEnterSandbox();
                if (entered) {
                  setShowPublicPlayground(false);
                  setPlaygroundShareToken(null);
                  navigateSection('playground');
                }
              }}
              onNotification={showNotification}
            />
          </React.Suspense>
        </div>
      </div>
    );
  }

  if (!isAuthenticated && showPublicRegistry) {
    return (
      <div dir="ltr" className={`min-h-screen p-4 sm:p-6 font-sans ${bgMain}`}>
        <div className="max-w-7xl mx-auto">
          <React.Suspense fallback={<div className={`rounded-2xl border p-6 text-xs ${bgCard} ${textMuted}`}>Loading Doctor &amp; Trust Registry...</div>}>
            <DeveloperEcosystemView
              isDark={isDark}
              publicOnlyMode={true}
              initialTab={publicDoctorTab}
              initialDoctorShareToken={doctorShareToken}
              initialDoctorReport={publicDoctorReport}
              onLaunchAttributedSandbox={(attr) => {
                setGrowthAttribution((prev) => ({ ...prev, ...attr }));
                void handleEnterSandbox(attr);
              }}
              onExitPublicMode={() => {
                setShowPublicRegistry(false);
                setPublicDoctorReport(null);
              }}
              onNotification={showNotification}
            />
          </React.Suspense>
        </div>
      </div>
    );
  }

  if (teamInviteToken) {
    const clearTeamInviteUrl = () => {
      try {
        const url = new URL(window.location.href);
        url.searchParams.delete('team_invite');
        window.history.replaceState({}, '', url.toString());
      } catch {
        // ignore URL mutation errors
      }
      setTeamInviteToken(null);
      setTeamInviteError(null);
    };

    const handleAcceptTeamInvite = async (e: React.FormEvent) => {
      e.preventDefault();
      setTeamInviteError(null);
      if (teamInviteForm.password.length < 8) {
        setTeamInviteError('Choose a password of at least 8 characters.');
        return;
      }
      setTeamInviteSubmitting(true);
      try {
        const res = await fetch('/api/v1/auth/invitations/accept', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          credentials: 'include',
          body: JSON.stringify({
            token: teamInviteToken,
            email: teamInviteForm.email.trim(),
            display_name: teamInviteForm.displayName.trim() || undefined,
            password: teamInviteForm.password,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok || !data?.token) {
          throw new Error(data?.detail || data?.error || 'Could not accept invitation.');
        }
        const nextUser = {
          userId: String(data.user?.user_id || ''),
          username: String(data.user?.username || teamInviteForm.email.trim()),
          displayName: String(data.user?.display_name || teamInviteForm.displayName.trim() || teamInviteForm.email.trim()),
          role: String(data.user?.role || 'operator'),
          tenantId: String(data.user?.tenant_id || ''),
          sessionToken: String(data.token),
          authProvider: 'password' as const,
          sessionExpiresAt: null,
        };
        localStorage.removeItem('cck_user_session');
        setCurrentUser(nextUser);
        setIsAuthenticated(true);
        setTeamInviteForm({ email: '', displayName: '', password: '' });
        clearTeamInviteUrl();
        showNotification(`Invitation accepted — joined workspace as ${nextUser.role}.`, 'success');
      } catch (err: any) {
        setTeamInviteError(err?.message || 'Invitation acceptance failed.');
      } finally {
        setTeamInviteSubmitting(false);
      }
    };

    return (
      <div dir="ltr" className={`min-h-screen flex items-center justify-center p-4 font-sans ${bgMain}`}>
        <div className={`w-full max-w-md rounded-2xl border p-6 space-y-5 ${bgCard}`}>
          <div className="space-y-1">
            <h1 className="text-lg font-bold tracking-tight">Accept Organization Invitation</h1>
            <p className={`text-xs leading-relaxed ${textMuted}`}>
              Enter the invited email address and choose your own password (at least 8 characters). This link is single-use and expires after 72 hours.
            </p>
          </div>
          {teamInviteError && (
            <div className={`rounded-xl border px-3 py-2 text-xs ${
              isDark ? 'border-rose-500/40 bg-rose-500/10 text-rose-200' : 'border-rose-300 bg-rose-50 text-rose-800'
            }`}>
              {teamInviteError}
            </div>
          )}
          <form onSubmit={handleAcceptTeamInvite} className="space-y-3 text-xs">
            <div>
              <label className={`block text-[11px] mb-1 ${textMuted}`}>Invited Email Address</label>
              <input
                type="email"
                required
                autoComplete="email"
                placeholder="you@company.com"
                value={teamInviteForm.email}
                onChange={(e) => setTeamInviteForm((prev) => ({ ...prev, email: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border font-mono ${
                  isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                }`}
              />
            </div>
            <div>
              <label className={`block text-[11px] mb-1 ${textMuted}`}>Display Name (optional)</label>
              <input
                type="text"
                placeholder="Your Name"
                value={teamInviteForm.displayName}
                onChange={(e) => setTeamInviteForm((prev) => ({ ...prev, displayName: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${
                  isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                }`}
              />
            </div>
            <div>
              <label className={`block text-[11px] mb-1 ${textMuted}`}>Choose Your Password</label>
              <input
                type="password"
                required
                minLength={15}
                maxLength={128}
                autoComplete="new-password"
                placeholder="Minimum 15 characters (passphrase supported)"
                value={teamInviteForm.password}
                onChange={(e) => setTeamInviteForm((prev) => ({ ...prev, password: e.target.value }))}
                className={`w-full px-3 py-2 rounded-lg border ${
                  isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                }`}
              />
            </div>
            <div className="flex items-center gap-2 pt-1">
              <button
                type="submit"
                disabled={teamInviteSubmitting}
                className="flex-1 py-2.5 px-4 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-semibold disabled:opacity-50"
              >
                {teamInviteSubmitting ? 'Activating Account...' : 'Accept Invitation & Join'}
              </button>
              <button
                type="button"
                onClick={clearTeamInviteUrl}
                className={`py-2.5 px-3 rounded-xl border font-medium ${
                  isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'
                }`}
              >
                Cancel
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return (
      <PublicHomepage
        isDark={isDark}
        onToggleTheme={() => setTheme(isDark ? 'light' : 'dark')}
        authMode={authMode}
        setAuthMode={setAuthMode}
        authForm={authForm}
        setAuthForm={setAuthForm}
        showAuthPassword={showAuthPassword}
        setShowAuthPassword={setShowAuthPassword}
        pendingConfirmationEmail={pendingConfirmationEmail}
        setPendingConfirmationEmail={setPendingConfirmationEmail}
        resendingConfirmation={resendingConfirmation}
        confirmationNotice={confirmationNotice}
        setConfirmationNotice={setConfirmationNotice}
        onResendConfirmation={handleResendConfirmation}
        forgotEmail={forgotEmail}
        setForgotEmail={setForgotEmail}
        forgotSending={forgotSending}
        forgotSentMessage={forgotSentMessage}
        setForgotSentMessage={setForgotSentMessage}
        resetPasswordForm={resetPasswordForm}
        setResetPasswordForm={setResetPasswordForm}
        showResetPassword={showResetPassword}
        setShowResetPassword={setShowResetPassword}
        showResetConfirmPassword={showResetConfirmPassword}
        setShowResetConfirmPassword={setShowResetConfirmPassword}
        resettingPassword={resettingPassword}
        onResetPasswordSubmit={handleResetPasswordSubmit}
        onClearRecoveryToken={() => setPendingRecoveryAccessToken(null)}
        storageUnavailableDetail={storageUnavailableDetail}
        authError={authError}
        setAuthError={setAuthError}
        authLoading={authLoading}
        onAuthSubmit={handleAuthSubmit}
        onForgotPasswordSubmit={handleForgotPasswordSubmit}
        onStartSandbox={() => void handleEnterSandbox()}
        onOpenPlayground={() => setShowPublicPlayground(true)}
        onOpenDoctor={(report) => {
          setPublicDoctorReport((report as unknown as ScanReport) || null);
          setPublicDoctorTab('scanner');
          setShowPublicRegistry(true);
        }}
        onOpenTrustRegistry={() => {
          setPublicDoctorReport(null);
          setPublicDoctorTab('registry');
          setShowPublicRegistry(true);
        }}
      />
    );
  }

  return (
    <div
      dir="ltr"
      className={`min-h-screen flex flex-col font-sans transition-colors duration-200 selection:bg-cyan-500 selection:text-white ${bgMain}`}
    >
      {/* ------------------------------------------------------- */}
      {/* Conditional Sandbox / Fail-Closed Storage Notice Strip  */}
      {/* ------------------------------------------------------- */}
      {(currentUser.authProvider === 'sandbox' || storageUnavailableDetail) && (
        <div
          className={`border-b text-xs py-2 px-4 transition-colors ${
            storageUnavailableDetail
              ? 'bg-amber-950/80 border-amber-500/40 text-amber-200'
              : isDark
              ? 'bg-slate-900 border-slate-800 text-slate-300'
              : 'bg-cyan-50/90 border-cyan-200 text-slate-800'
          }`}
        >
          <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2">
            <div className="flex items-center space-x-2">
              {storageUnavailableDetail ? (
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
              ) : (
                <Sparkles className="w-4 h-4 text-cyan-400 shrink-0" />
              )}
              <span className="leading-snug">
                {storageUnavailableDetail ? (
                  <>
                    <strong className="font-semibold">Fail-Closed Storage Alert:</strong> {storageUnavailableDetail}
                  </>
                ) : (
                  <>
                    <strong className={isDark ? 'text-white' : 'text-slate-950'}>Isolated Sandbox Mode:</strong>{' '}
                    Temporary tenant ({currentUser.tenantId}).
                    {currentUser.sessionExpiresAt
                      ? ` Session expires ${new Date(currentUser.sessionExpiresAt).toLocaleString()} — temporary sandbox data clears on expiry or sign-out.`
                      : ' Temporary sandbox data clears on expiry or sign-out.'}
                  </>
                )}
              </span>
            </div>
            {currentUser.authProvider === 'sandbox' && (
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  disabled={authLoading}
                  onClick={() => setShowAuthModal(true)}
                  className="px-3 py-1 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center space-x-1.5 transition-colors disabled:opacity-50"
                >
                  <Users className="w-3.5 h-3.5" />
                  <span>Save Sandbox to Account</span>
                </button>
                <button
                  type="button"
                  onClick={() => setShowAuthModal(true)}
                  className={`px-2.5 py-1 rounded-lg border font-mono text-[11px] font-semibold flex items-center space-x-1 transition-colors ${
                    isDark
                      ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/35'
                      : 'bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border-emerald-300'
                  }`}
                >
                  <Database className="w-3 h-3" />
                  <span>Account ({currentUser.role})</span>
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ------------------------------------------------------- */}
      {/* Top Navbar                                              */}
      {/* ------------------------------------------------------- */}
      <header className={`sticky top-0 z-40 border-b backdrop-blur-md ${isDark ? 'bg-slate-950/90 border-slate-800' : 'bg-white/95 border-slate-200'}`}>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          {/* Left: Brand Lockup & Contextual Breadcrumb */}
          <div className="flex items-center space-x-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className={`md:hidden p-2 rounded-lg focus:outline-none ${isDark ? 'text-slate-400 hover:text-slate-100 hover:bg-slate-800' : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'}`}
              aria-label="Toggle menu"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>

            <button
              type="button"
              onClick={() => navigateSection('overview')}
              className="flex items-center space-x-2.5 text-left shrink-0"
            >
              <div className="w-8 h-8 rounded-lg bg-gradient-to-tr from-cyan-600 via-indigo-600 to-emerald-500 flex items-center justify-center">
                <ShieldCheck className="w-4.5 h-4.5 text-white" />
              </div>
              <span className="font-bold text-base tracking-tight">CCK Platform</span>
            </button>

            <span className={`hidden sm:inline text-sm ${textMuted}`}>/</span>
            <span className={`hidden sm:inline text-xs font-medium truncate max-w-[200px] ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
              {activeSectionLabel}
            </span>
          </div>

          {/* Center: Project Selector */}
          <div className="hidden lg:flex items-center space-x-2 shrink-0">
            <span className={`text-[11px] font-medium ${textMuted}`}>Workspace</span>
            <div className="relative">
              <select
                aria-label="Active workspace project"
                value={activeProjectId}
                onChange={(e) => setActiveProjectId(e.target.value)}
                className={`text-xs font-mono py-1.5 pl-3 pr-8 rounded-lg border appearance-none font-medium cursor-pointer ${
                  isDark ? 'bg-slate-900 border-slate-700 text-cyan-300' : 'bg-slate-50 border-slate-300 text-slate-800'
                }`}
              >
                {projects.map((p) => (
                  <option key={p.project_id} value={p.project_id}>
                    {p.name} ({p.tenant_id})
                  </option>
                ))}
              </select>
              <ChevronDown className="w-3.5 h-3.5 absolute top-1/2 -translate-y-1/2 right-2.5 pointer-events-none text-slate-400" />
            </div>
          </div>

          {/* Right: Plan, Storage State, Theme, Account */}
          <div className="flex items-center space-x-2 min-w-0">
            <span
              className={`hidden xl:inline-flex items-center px-2 py-1 rounded-md border text-[11px] font-mono ${
                isBackendLive
                  ? isDark
                    ? 'bg-emerald-950/40 text-emerald-300 border-emerald-800/60'
                    : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : 'bg-amber-950/50 text-amber-300 border-amber-700/60'
              }`}
            >
              {isBackendLive
                ? `Engine · ${
                    systemStatus?.database
                      ? systemStatus.database
                          .replace(/\bSupabase\s+PostgreSQL\b/gi, 'Cloud Database')
                          .replace(/\bPostgreSQL\b/gi, 'Cloud Database')
                          .replace(/\bLocal\s+JSON\s+Store\b/gi, 'Standalone Store')
                      : 'Ready'
                  }`
                : storageUnavailableDetail
                ? 'Storage 503'
                : 'Connecting'}
            </span>

            {isSectionAllowedForRole('billing', currentUser.role) && (
              <button
                type="button"
                onClick={() => navigateSection('billing')}
                className={`flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-semibold transition-colors shrink-0 ${
                  entitlements?.is_pro
                    ? isDark
                      ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40 hover:bg-cyan-500/25'
                      : 'bg-cyan-50 text-cyan-800 border-cyan-300 hover:bg-cyan-100'
                    : isDark
                    ? 'bg-slate-900 text-slate-200 border-slate-700 hover:border-cyan-500/60'
                    : 'bg-slate-50 text-slate-800 border-slate-300 hover:border-cyan-500'
                }`}
                title="Manage Plan & Whop Billing"
              >
                <CreditCard className="w-3.5 h-3.5 text-cyan-500" />
                <span className="font-mono text-[11px]">{entitlements?.is_pro ? 'PRO' : 'Upgrade'}</span>
              </button>
            )}

            <PWAInstallButton isDark={isDark} />

            <button
              onClick={() => setTheme(isDark ? 'light' : 'dark')}
              className={`p-1.5 rounded-lg border transition-colors ${
                isDark ? 'bg-slate-900 border-slate-700 text-slate-300 hover:text-white' : 'bg-slate-50 border-slate-300 text-slate-700 hover:text-slate-900'
              }`}
              title="Toggle Dark / Light Mode"
              aria-label="Toggle Dark / Light Mode"
            >
              {isDark ? <Sun className="w-3.5 h-3.5 text-amber-400" /> : <Moon className="w-3.5 h-3.5 text-indigo-600" />}
            </button>

            <button
              onClick={() => setShowAuthModal(true)}
              aria-label="Account and workspace profile"
              className={`flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg border text-xs transition-colors min-w-0 ${
                isDark ? 'bg-slate-900 border-slate-700 hover:border-slate-600 text-slate-200' : 'bg-slate-50 border-slate-300 hover:border-slate-400 text-slate-800'
              }`}
            >
              <Users className="w-3.5 h-3.5 text-cyan-500 shrink-0" />
              <span className="font-mono text-xs truncate max-w-[96px] sm:max-w-[160px]">{currentUser.username}</span>
            </button>
          </div>
        </div>
      </header>

      {/* ------------------------------------------------------- */}
      {/* Toast Notification                                      */}
      {/* ------------------------------------------------------- */}
      {notice && (
        <div
          className={`fixed bottom-4 right-4 sm:right-6 sm:w-96 z-50 p-4 rounded-xl shadow-lg border flex items-start space-x-3 animate-in fade-in duration-200 ${
            notice.type === 'error'
              ? 'bg-rose-950 border-rose-700 text-rose-200'
              : notice.type === 'info'
              ? 'bg-cyan-950 border-cyan-700 text-cyan-200'
              : 'bg-emerald-950 border-emerald-700 text-emerald-200'
          }`}
        >
          {notice.type === 'error' ? (
            <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          ) : (
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
          )}
          <div className="flex-1 text-xs leading-relaxed font-sans">{notice.message}</div>
          <button onClick={() => setNotice(null)} className="text-slate-400 hover:text-white">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* ------------------------------------------------------- */}
      {/* SaaS Layout: Categorized Sidebar + Main Content         */}
      {/* ------------------------------------------------------- */}
      <div className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 flex flex-col md:flex-row gap-6 items-start">
        {/* Desktop Sticky Sidebar / Mobile Drawer */}
        <aside
          className={`md:w-64 shrink-0 md:sticky md:top-20 md:max-h-[calc(100vh-6rem)] flex flex-col ${
            mobileMenuOpen ? 'block fixed inset-0 z-50 bg-slate-950/80 p-4 backdrop-blur-sm md:static md:p-0' : 'hidden md:flex'
          }`}
        >
          <div className={`rounded-2xl border p-3 flex flex-col h-full md:max-h-[calc(100vh-6rem)] ${bgCard}`}>
            {mobileMenuOpen && (
              <div className="flex items-center justify-between mb-3 md:hidden pb-2 border-b border-slate-700">
                <span className="font-bold text-sm">Navigation Menu</span>
                <button onClick={() => setMobileMenuOpen(false)} className="p-1 rounded-md text-slate-400">
                  <X className="w-5 h-5" />
                </button>
              </div>
            )}

            {/* Quick Section Filter & Command Palette Trigger (sits outside <nav> to keep nav button count exact) */}
            <div className="flex items-center gap-1.5 mb-2.5">
              <div className="relative flex-1 min-w-0">
                <Search className={`w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none ${textMuted}`} />
                <input
                  type="text"
                  value={sidebarFilter}
                  onChange={(e) => setSidebarFilter(e.target.value)}
                  placeholder={`Filter ${roleContextualNavItems.length} views...`}
                  aria-label="Filter console views"
                  className={`w-full pl-8 pr-7 py-1.5 rounded-lg border text-xs transition-colors focus:outline-hidden ${
                    isDark
                      ? 'bg-slate-950 border-slate-800 text-slate-200 placeholder:text-slate-500 focus:border-cyan-500/60'
                      : 'bg-slate-50 border-slate-200 text-slate-800 placeholder:text-slate-400 focus:border-cyan-500'
                  }`}
                />
                {sidebarFilter && (
                  <button
                    type="button"
                    onClick={() => setSidebarFilter('')}
                    aria-label="Clear filter"
                    className={`absolute right-2 top-1/2 -translate-y-1/2 ${textMuted} hover:text-cyan-400`}
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
              <button
                type="button"
                onClick={() => setShowCommandPalette(true)}
                aria-label="Open quick command palette"
                title="Quick search & actions (Ctrl+K)"
                className={`px-2 py-1.5 rounded-lg border text-[11px] font-mono font-semibold shrink-0 whitespace-nowrap transition-colors ${
                  isDark
                    ? 'bg-slate-950 border-slate-800 text-slate-300 hover:border-cyan-500/60 hover:text-cyan-300'
                    : 'bg-slate-50 border-slate-200 text-slate-700 hover:border-cyan-500 hover:text-cyan-700'
                }`}
              >
                ⌘K
              </button>
            </div>

            <nav className="space-y-4 flex-1 min-h-0 overflow-y-auto pr-0.5">
              {filteredNavItems.length === 0 ? (
                <div className={`px-3 py-6 text-center text-xs ${textMuted}`}>
                  No sections match &ldquo;{sidebarFilter}&rdquo;.
                </div>
              ) : (
                navGroups.map((group) => {
                  const groupItems = filteredNavItems.filter((item) => item.group === group.key);
                  if (groupItems.length === 0) return null;
                  return (
                    <div key={group.key} className="space-y-0.5">
                      <div className={`px-2.5 pb-1 text-[10px] font-semibold uppercase tracking-wider ${textMuted}`}>
                        {group.label}
                      </div>
                      {groupItems.map((item) => {
                        const Icon = item.icon;
                        const active = activeSection === item.id;
                        return (
                          <button
                            key={item.id}
                            onClick={() => {
                              navigateSection(item.id);
                              setMobileMenuOpen(false);
                            }}
                            className={`w-full flex items-center justify-between px-2.5 py-2 rounded-lg text-xs transition-colors ${
                              active
                                ? isDark
                                  ? 'bg-cyan-500/12 text-cyan-300 border border-cyan-500/30 font-semibold'
                                  : 'bg-cyan-50 text-cyan-900 border border-cyan-200 font-semibold'
                                : isDark
                                ? 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent font-medium'
                                : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100 border border-transparent font-medium'
                            }`}
                          >
                            <div className="flex items-center space-x-2.5 min-w-0">
                              <Icon className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-cyan-400' : 'text-slate-400'}`} />
                              <span className="truncate">{item.label}</span>
                            </div>
                            {item.badge !== undefined && (typeof item.badge === 'string' ? Boolean(item.badge) : item.badge > 0) && (
                              <span
                                className={`text-[10px] font-mono tabular-nums shrink-0 ml-2 ${
                                  active
                                    ? 'text-cyan-400 font-bold'
                                    : textMuted
                                }`}
                              >
                                {item.badge}
                              </span>
                            )}
                          </button>
                        );
                      })}
                    </div>
                  );
                })
              )}
            </nav>

            {!isSandboxMode && (hiddenAdvancedCount > 0 || showAdvancedModules) && roleCaps.canManageOrg && (
              <div className={`mt-2.5 pt-2.5 border-t ${borderSubtle}`}>
                <button
                  type="button"
                  onClick={() => setShowAdvancedModules((prev) => !prev)}
                  className={`w-full px-2.5 py-1.5 rounded-lg border text-xs font-semibold transition-colors flex items-center justify-between ${
                    isDark
                      ? 'bg-slate-950 border-slate-700 text-cyan-300 hover:border-cyan-500/60'
                      : 'bg-slate-50 border-slate-300 text-cyan-700 hover:border-cyan-500'
                  }`}
                >
                  <span>
                    {showAdvancedModules
                      ? 'Return to Guided Setup'
                      : `Show Advanced Modules (${hiddenAdvancedCount})`}
                  </span>
                </button>
              </div>
            )}

            {/* Compact Workspace Footer inside Sidebar */}
            <div className={`mt-3 pt-2.5 border-t px-2 space-y-1 text-[11px] ${borderSubtle}`}>
              <div className="flex items-center justify-between">
                <span className={textMuted}>Role</span>
                <span className="font-mono font-semibold text-cyan-400 truncate max-w-[140px]">{roleCaps.label}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className={textMuted}>Tenant</span>
                <span className="font-mono font-semibold truncate max-w-[130px]">{currentUser.tenantId}</span>
              </div>
              <div className="flex items-center justify-between">
                <span className={textMuted}>Database</span>
                <span className="font-mono text-[10px] text-emerald-500 font-medium">
                  {systemStatus?.database || 'Detecting...'}
                </span>
              </div>
            </div>
          </div>
        </aside>

        {/* Main Section Content */}
        <main className="flex-1 min-w-0 w-full">
          {!isSectionAllowedForRole(activeSection, currentUser.role) ? (
            <div className={`rounded-2xl border p-8 text-center space-y-4 ${bgCard}`}>
              <ShieldAlert className="w-10 h-10 text-amber-400 mx-auto" />
              <div className="space-y-1">
                <h2 className="text-lg font-bold">Section Restricted for Role ({roleCaps.label})</h2>
                <p className={`text-xs max-w-md mx-auto ${textMuted}`}>
                  Your assigned role does not have permission to open &ldquo;{activeSectionLabel}&rdquo;. Switch to an allowed operational view or request access from your organization owner.
                </p>
              </div>
              <button
                type="button"
                onClick={() => navigateSection('overview')}
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs"
              >
                Return to Overview
              </button>
            </div>
          ) : (
            <React.Suspense
              fallback={
                <div className={`rounded-2xl border p-8 text-center text-xs ${bgCard} ${textMuted}`}>
                  Loading {activeSectionLabel}...
                </div>
              }
            >
          {/* ======================================================= */}
          {/* 1. OVERVIEW DASHBOARD                                   */}
          {/* ======================================================= */}
          {activeSection === 'overview' && (
            <SmartDashboardView
              isDark={isDark}
              userRole={currentUser.role}
              isSandbox={isSandboxMode}
              sessionExpiresAt={currentUser.sessionExpiresAt}
              expiringLeasesCount={
                causalLeases.filter((lease) => {
                  if (lease.status !== 'ACTIVE' || !lease.expires_at) return false;
                  const expMs = new Date(lease.expires_at).getTime();
                  return Number.isFinite(expMs) && expMs - Date.now() <= 10 * 60 * 1000;
                }).length
              }
              summary={dashboardSummary}
              agentsCount={agents.length}
              recentAudits={audits}
              onNavigate={(sec) => navigateSection(sec as NavSection)}
              onOpenConnectAgentModal={() => {
                setOnboardingStep(1);
                setShowConnectAgentModal(true);
              }}
              onOpenAccountModal={() => setShowAuthModal(true)}
            />
          )}

          {/* ======================================================= */}
          {/* CONNECT YOUR AGENT HUB (MCP, SDKs, KEYS, STATUS)       */}
          {/* ======================================================= */}
          {activeSection === 'connect_agent' && (
            <div className="space-y-5">
              <div className={`p-1.5 rounded-xl border inline-flex flex-wrap gap-1 ${bgCard}`}>
                {[
                  { id: 'hub' as const, label: 'Agent Setup Hub' },
                  { id: 'integrations' as const, label: 'MCP & Webhooks' },
                  { id: 'tool_mcp_gateway' as const, label: 'Tool Drift & Runtime' },
                  { id: 'mcp_governance' as const, label: 'MCP Server Governance' },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => navigateSection('connect_agent', { subTab: tab.id })}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                      connectTab === tab.id
                        ? 'bg-cyan-500 text-slate-950'
                        : `${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {connectTab === 'hub' && (
                <ConnectAgentHubView
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                  activeProjectId={activeProjectId}
                  tenantId={currentUser.tenantId}
                  liveOrigin={liveOrigin}
                  apiKeys={apiKeys}
                  agents={agents}
                  audits={audits}
                  newlyCreatedKey={newlyCreatedKey}
                  onDismissNewKey={() => setNewlyCreatedKey(null)}
                  onCreateKey={createProjectApiKey}
                  onRotateKey={handleRotateApiKey}
                  onRevokeKey={executeRevokeApiKey}
                  onRefreshKeys={() => fetchApiKeys(activeProjectId)}
                  onOpenAgentWizard={() => {
                    setOnboardingStep(1);
                    setShowConnectAgentModal(true);
                  }}
                  mcpConfig={mcpConfig}
                  mcpProbe={mcpProbe}
                  onMcpProbeChange={setMcpProbe}
                  sdkProbe={sdkProbe}
                  onSdkProbeChange={setSdkProbe}
                  authFetch={authFetch}
                  onNotification={showNotification}
                  growthJourney={growthJourney}
                  userRole={currentUser.role}
                />
              )}

              {connectTab === 'integrations' && (
                <div className="space-y-6 animate-in fade-in duration-200">
                  <div>
                    <h2 className="text-lg font-bold flex items-center space-x-2">
                      <Terminal className="w-5 h-5 text-cyan-400" />
                      <span>Integrations &amp; Model Context Protocol (MCP) Hub</span>
                    </h2>
                    <p className={`text-xs ${textMuted}`}>
                      Connect AI agents via native MCP server (Streamable HTTP, local stdio, or local Docker build), REST API endpoints, and workspace SDKs
                    </p>
                  </div>

                  {/* MCP Protocol Server Card */}
                  <div className={`rounded-2xl border p-5 ${bgCard}`}>
                    <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                      <div className="flex items-center space-x-2">
                        <span className="w-7 h-7 rounded-lg bg-indigo-500/20 border border-indigo-500/40 flex items-center justify-center text-xs font-mono font-bold text-indigo-400">
                          MCP
                        </span>
                        <div>
                          <h3 className="font-bold text-sm">Model Context Protocol Server</h3>
                          <p className={`text-[11px] ${textMuted}`}>
                            Protocol Version: {mcpConfig?.protocol_version || '2025-03-26'} • Transport: {mcpConfig?.transport || 'streamable-http / stdio'}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center space-x-2">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                            mcpProbe.status === 'Connected'
                              ? 'bg-emerald-500/10 text-emerald-500 border-emerald-500/30'
                              : mcpProbe.status === 'Authentication failed' ||
                                mcpProbe.status === 'Connection failed' ||
                                mcpProbe.status === 'Tool validation failed'
                              ? 'bg-rose-500/10 text-rose-500 border-rose-500/30'
                              : 'bg-amber-500/10 text-amber-500 border-amber-500/30'
                          }`}
                        >
                          {mcpProbe.status}
                        </span>
                        <button
                          type="button"
                          onClick={() => navigateSection('connect_agent', { subTab: 'hub' })}
                          className="px-2.5 py-1 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-[11px]"
                        >
                          Test Live in Connect Hub
                        </button>
                      </div>
                    </div>

                    <div className="space-y-3 text-xs">
                      <div>
                        <label className="block text-[11px] font-mono text-slate-400 mb-1">
                          Streamable HTTP Endpoint URL (Pure JSON — SSE Not Required • Higress / LobeHub / Glama / Cursor):
                        </label>
                        <div className="p-2.5 rounded-xl bg-slate-950 font-mono text-cyan-300 flex items-center justify-between border border-slate-800">
                          <code className="truncate">{`${window.location.origin}/mcp`}</code>
                          <button
                            type="button"
                            aria-label="Copy Streamable HTTP MCP URL"
                            onClick={() => copyText(`${window.location.origin}/mcp`, 'cmd-mcp-http')}
                            className="p-1 rounded text-slate-400 hover:text-white shrink-0"
                          >
                            {copiedId === 'cmd-mcp-http' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                          </button>
                        </div>
                      </div>

                      <div>
                        <label className="block text-[11px] font-mono text-slate-400 mb-1">
                          Direct StdIO Launch Command (Local Repository):
                        </label>
                        <div className="p-2.5 rounded-xl bg-slate-950 font-mono text-cyan-300 flex items-center justify-between border border-slate-800">
                          <code>npx tsx src/cli/cck.ts mcp</code>
                          <button
                            type="button"
                            aria-label="Copy StdIO Launch Command"
                            onClick={() => copyText('npx tsx src/cli/cck.ts mcp', 'cmd-mcp')}
                            className="p-1 rounded text-slate-400 hover:text-white"
                          >
                            {copiedId === 'cmd-mcp' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                          </button>
                        </div>
                      </div>

                      <div>
                        <label className="block text-[11px] font-mono text-slate-400 mb-1">
                          Local Docker Container Build &amp; MCP Launch Command (Built From Repository Dockerfile):
                        </label>
                        <div className="p-2.5 rounded-xl bg-slate-950 font-mono text-cyan-300 flex items-center justify-between border border-slate-800 gap-2">
                          <code className="truncate">docker build -t cck-local . &amp;&amp; docker run -i --rm cck-local cck mcp</code>
                          <button
                            type="button"
                            aria-label="Copy Docker Launch Command"
                            onClick={() => copyText('docker build -t cck-local . && docker run -i --rm cck-local cck mcp', 'cmd-docker')}
                            className="p-1 rounded text-slate-400 hover:text-white shrink-0"
                          >
                            {copiedId === 'cmd-docker' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                          </button>
                        </div>
                      </div>

                      {/* Exposed Tools */}
                      <div>
                        <div className={`font-semibold mb-1 ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>Exposed Tools via MCP:</div>
                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 font-mono">
                          {(mcpConfig?.exposed_tools || [
                            { name: 'cck_evaluate_action', description: 'Zero-Bypass Action Gate evaluation before execution' },
                            { name: 'cck_gateway_call', description: 'Invoke a registered downstream MCP tool through CCK Runtime Enforcement Gateway' },
                            { name: 'cck_record_evidence', description: 'Mint cryptographic evidence token for facts' },
                            { name: 'cck_verify_heartbeat', description: 'Verify authenticated agent connection heartbeat' },
                            { name: 'cck_get_receipt', description: 'Retrieve immutable tenant-scoped cryptographic decision receipt' },
                          ]).map((t) => (
                            <div key={t.name} className={`p-2 rounded-lg border ${bgSubtle} ${borderSubtle}`}>
                              <div className="text-cyan-400 font-bold text-[11px]">{t.name}</div>
                              <div className={`text-[10px] font-sans ${textMuted}`}>{t.description}</div>
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* REST API & SDK Code Snippets */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                    {/* Python SDK */}
                    <div className={`rounded-2xl border p-5 ${bgCard}`}>
                      <div className="flex items-center justify-between mb-2">
                        <div className="flex items-center space-x-2 font-mono text-xs font-bold text-emerald-500">
                          <Code className="w-4 h-4" />
                          <span>Python SDK Client (packages/cck-python-sdk)</span>
                        </div>
                        <button
                          onClick={() =>
                            copyText(
                              `# Install locally: pip install -e ./packages/cck-python-sdk\nfrom cck_sdk import CCKClient, AgentAction, AgentIdentity\n\nclient = CCKClient(base_url="${liveOrigin}", api_key="cck_live_...")\nverdict = client.evaluate_action(AgentAction(\n    agent=AgentIdentity(agent_id="agt-prod-01", name="Fulfillment Agent"),\n    session_id="sess-01",\n    capability="logistics.ship",\n    target="courier.fedex",\n    command="dispatch(order_id='1099')"\n))\nif verdict.is_allowed:\n    execute_shipment()`,
                              'sdk-py'
                            )
                          }
                          className="text-slate-400 hover:text-white"
                        >
                          {copiedId === 'sdk-py' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                        </button>
                      </div>
                      <pre className="p-3 rounded-xl bg-slate-950 font-mono text-[11px] text-slate-300 overflow-x-auto leading-relaxed border border-slate-800">
{`# Install locally: pip install -e ./packages/cck-python-sdk
from cck_sdk import CCKClient, AgentAction, AgentIdentity

client = CCKClient(base_url="${liveOrigin}", api_key="cck_live_...")
verdict = client.evaluate_action(AgentAction(
    agent=AgentIdentity(agent_id="agt-prod-01", name="Fulfillment Agent"),
    session_id="sess-01",
    capability="logistics.ship",
    target="courier.fedex",
    command="dispatch(order_id='1099')"
))
if verdict.is_allowed:
    execute_shipment()
else:
    print(f"Blocked: {verdict.reason}")`}
                      </pre>
                    </div>

                    {/* TypeScript SDK */}
                    <div className={`rounded-2xl border p-5 ${bgCard}`}>
                      <div className="flex items-center justify-between mb-2">
                        <div className="flex items-center space-x-2 font-mono text-xs font-bold text-cyan-500">
                          <Code className="w-4 h-4" />
                          <span>TypeScript SDK Client (packages/cck-ts-sdk)</span>
                        </div>
                        <button
                          onClick={() =>
                            copyText(
                              `// Local package: packages/cck-ts-sdk (dist/index.js)\nimport { CCKClient } from './packages/cck-ts-sdk/dist/index.js';\n\nconst cck = new CCKClient({ baseUrl: '${liveOrigin}', apiKey: 'cck_live_...' });\nconst verdict = await cck.evaluateAction({\n  session_id: 'sess-01',\n  agent: { agent_id: 'agt-prod-01', name: 'Fulfillment Agent' },\n  capability: 'logistics.ship',\n  target: 'courier.fedex',\n  command: 'dispatch(order_id="1099")'\n});\nif (verdict.decision === 'ALLOW') {\n  await courier.dispatch();\n}`,
                              'sdk-ts'
                            )
                          }
                          className="text-slate-400 hover:text-white"
                        >
                          {copiedId === 'sdk-ts' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                        </button>
                      </div>
                      <pre className="p-3 rounded-xl bg-slate-950 font-mono text-[11px] text-slate-300 overflow-x-auto leading-relaxed border border-slate-800">
{`// Local package: packages/cck-ts-sdk (dist/index.js)
import { CCKClient } from './packages/cck-ts-sdk/dist/index.js';

const cck = new CCKClient({ baseUrl: '${liveOrigin}', apiKey: 'cck_live_...' });
const verdict = await cck.evaluateAction({
  session_id: 'sess-01',
  agent: { agent_id: 'agt-prod-01', name: 'Fulfillment Agent' },
  capability: 'logistics.ship',
  target: 'courier.fedex',
  command: 'dispatch(order_id="1099")'
});
if (verdict.decision === 'ALLOW') {
  await courier.dispatch();
}`}
                      </pre>
                    </div>
                  </div>

                  {/* Webhook Ingestion Card for Real Data */}
                  <div className={`rounded-2xl border p-5 ${bgCard}`}>
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                      <div className="flex items-center space-x-2">
                        <span className="w-7 h-7 rounded-lg bg-emerald-500/20 border border-emerald-500/40 flex items-center justify-center text-xs font-mono font-bold text-emerald-400">
                          HTTP
                        </span>
                        <div>
                          <h3 className="font-bold text-sm">External Real-World Webhook Ingestion</h3>
                          <p className={`text-[11px] ${textMuted}`}>
                            Turnkey adapters for Stripe, Shopify, GitHub, and Generic JSON with HMAC verification &amp; replay protection
                          </p>
                        </div>
                      </div>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 whitespace-nowrap">
                        Live Adapter Active
                      </span>
                    </div>

                    <div className="flex flex-wrap gap-1.5 mb-3">
                      {([
                        { id: 'generic', label: 'Generic JSON', header: 'X-CCK-Signature' },
                        { id: 'stripe', label: 'Stripe', header: 'Stripe-Signature' },
                        { id: 'shopify', label: 'Shopify', header: 'X-Shopify-Hmac-Sha256' },
                        { id: 'github', label: 'GitHub', header: 'X-Hub-Signature-256' },
                      ] as const).map((adapter) => (
                        <button
                          key={adapter.id}
                          type="button"
                          onClick={() => setWebhookProvider(adapter.id)}
                          className={`px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors ${
                            webhookProvider === adapter.id
                              ? 'bg-cyan-500 border-cyan-500 text-slate-950'
                              : isDark
                              ? 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-600'
                              : 'bg-slate-50 border-slate-200 text-slate-700 hover:border-slate-300'
                          }`}
                        >
                          {adapter.label}
                        </button>
                      ))}
                    </div>

                    <div className="space-y-3 text-xs">
                      <div>
                        <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                          <label className="block text-[11px] font-mono text-slate-400">
                            {webhookProvider.toUpperCase()} Ingestion Endpoint URL:
                          </label>
                          <span className={`text-[10px] font-mono ${textMuted}`}>
                            HMAC Header:{' '}
                            {webhookProvider === 'stripe'
                              ? 'Stripe-Signature (t,v1)'
                              : webhookProvider === 'shopify'
                              ? 'X-Shopify-Hmac-Sha256'
                              : webhookProvider === 'github'
                              ? 'X-Hub-Signature-256'
                              : 'X-CCK-Signature or Bearer API Key'}
                          </span>
                        </div>
                        <div className="p-2.5 rounded-xl bg-slate-950 font-mono text-cyan-300 flex flex-col sm:flex-row sm:items-center gap-2 border border-slate-800">
                          <code className="min-w-0 flex-1 break-all">
                            {typeof window !== 'undefined' ? window.location.origin : ''}/api/v1/webhooks/ingest/{webhookProvider}?project_id={encodeURIComponent(activeProjectId)}
                          </code>
                          <button
                            type="button"
                            onClick={() =>
                              copyText(
                                `${typeof window !== 'undefined' ? window.location.origin : ''}/api/v1/webhooks/ingest/${webhookProvider}?project_id=${encodeURIComponent(activeProjectId)}`,
                                'url-webhook'
                              )
                            }
                            aria-label="Copy webhook ingestion URL"
                            className="p-1 rounded text-slate-400 hover:text-white self-end sm:self-auto shrink-0"
                          >
                            {copiedId === 'url-webhook' ? <Check className="w-4 h-4 text-emerald-400" /> : <Copy className="w-4 h-4" />}
                          </button>
                        </div>
                      </div>

                      <div className={`p-4 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                        <div className={`font-semibold mb-2 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                          Test Live {webhookProvider.charAt(0).toUpperCase() + webhookProvider.slice(1)} Webhook Ingestion:
                        </div>
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 mb-3">
                          <div>
                            <label className="block text-[10px] text-slate-400 mb-1">Entity ID</label>
                            <input
                              type="text"
                              value={webhookEntity}
                              onChange={(e) => setWebhookEntity(e.target.value)}
                              className={`w-full px-2.5 py-1.5 rounded-lg border font-mono text-xs ${isDark ? 'bg-slate-900 border-slate-700' : 'bg-white border-slate-300'}`}
                            />
                          </div>
                          <div>
                            <label className="block text-[10px] text-slate-400 mb-1">Field Name</label>
                            <input
                              type="text"
                              value={webhookField}
                              onChange={(e) => setWebhookField(e.target.value)}
                              className={`w-full px-2.5 py-1.5 rounded-lg border font-mono text-xs ${isDark ? 'bg-slate-900 border-slate-700' : 'bg-white border-slate-300'}`}
                            />
                          </div>
                          <div>
                            <label className="block text-[10px] text-slate-400 mb-1">New Value</label>
                            <input
                              type="text"
                              value={webhookValue}
                              onChange={(e) => setWebhookValue(e.target.value)}
                              className={`w-full px-2.5 py-1.5 rounded-lg border font-mono text-xs ${isDark ? 'bg-slate-900 border-slate-700' : 'bg-white border-slate-300'}`}
                            />
                          </div>
                        </div>
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                          <span className={`text-[11px] ${textMuted}`}>
                            Posting live events normalizes provider payloads, mints SHA-256 evidence, and updates Action Gate state.
                          </span>
                          {roleCaps.canOperateRuntime && (
                            <button
                              type="button"
                              onClick={handleSendTestWebhook}
                              disabled={webhookSending}
                              className="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs transition-colors flex items-center justify-center space-x-1 shrink-0 whitespace-nowrap"
                            >
                              <Zap className="w-3.5 h-3.5" />
                              <span>{webhookSending ? 'Ingesting...' : `Send Live ${webhookProvider} Webhook`}</span>
                            </button>
                          )}
                        </div>

                        {webhookResult && (
                          <div className="mt-3 p-2.5 rounded-lg bg-slate-950 font-mono text-[11px] text-emerald-300 border border-slate-800">
                            ✓ Ingested Evidence ({webhookResult.adapter_provider || webhookProvider}): {webhookResult.evidence_id} • Fact State: {webhookResult.fact_state} (SHA-256: {webhookResult.payload_hash?.slice(0, 16)}...)
                          </div>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {connectTab === 'tool_mcp_gateway' && (
                <ToolMcpRuntimeView
                  isDark={isDark}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  agents={agents}
                  onNotification={showNotification}
                />
              )}

              {connectTab === 'mcp_governance' && (
                <McpGovernanceView
                  servers={mcpServers}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* CONNECTED AGENTS & PRECONDITION BENCH                   */}
          {/* ======================================================= */}
          {activeSection === 'agents' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-bold flex items-center space-x-2">
                    <Bot className="w-5 h-5 text-cyan-400" />
                    <span>Connected AI Agents</span>
                  </h2>
                  <p className={`text-xs ${textMuted} mt-0.5`}>
                    Manage your agent connections, monitor live precondition checks, and test drift protection.
                  </p>
                </div>
                {roleCaps.canConfigureWorkspace && (
                  <button
                    onClick={() => setShowConnectAgentModal(true)}
                    className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center space-x-1.5 transition-all shadow-md shadow-cyan-500/20"
                  >
                    <Plus className="w-4 h-4" />
                    <span>Connect New Agent</span>
                  </button>
                )}
              </div>

              {/* Agent Cards or Empty State */}
              {agents.length === 0 ? (
                <div className={`p-8 rounded-2xl border text-center ${bgCard}`}>
                  <div className="w-12 h-12 rounded-2xl bg-cyan-500/10 text-cyan-400 flex items-center justify-center mx-auto mb-3">
                    <Bot className="w-6 h-6" />
                  </div>
                  <h3 className="font-bold text-sm mb-1">No AI Agents Connected Yet</h3>
                  <p className={`text-xs ${textMuted} max-w-md mx-auto mb-5 leading-relaxed`}>
                    Connect your autonomous agents (LangGraph, OpenAI Agents SDK, CrewAI, AutoGen, or custom REST agents) to intercept mutations and enforce causal continuity.
                  </p>
                  {roleCaps.canConfigureWorkspace && (
                    <div className="flex flex-wrap items-center justify-center gap-3">
                      <button
                        onClick={() => setShowConnectAgentModal(true)}
                        className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs inline-flex items-center space-x-1.5 shadow-sm"
                      >
                        <Plus className="w-4 h-4" />
                        <span>Connect Your First Agent</span>
                      </button>
                      <button
                        onClick={async () => {
                          try {
                            const res = await authFetch('/api/v1/agents', {
                              method: 'POST',
                              body: JSON.stringify({
                                name: 'Production Sentinel Agent',
                                framework: 'langgraph',
                                target_capability: 'orders.refund',
                                target_resource: 'order:cust_1099',
                                guardrail_mode: 'ENFORCE_AND_BLOCK',
                                freshness_ttl_seconds: 300,
                                project_id: activeProjectId,
                                tenant_id: currentUser.tenantId,
                              }),
                            });
                            if (res.ok) {
                              const created = await res.json().catch(() => ({}));
                              const agt: AgentItem = created.agent || created;
                              setAgents((prev) => [agt, ...prev.filter((a) => a.agent_id !== agt.agent_id)]);
                              setPlaygroundAgent(agt);
                              setShowPlaygroundModal(true);
                              fetchStatus();
                              showNotification('Demo agent created and opened in the Live Playground!', 'success');
                            } else {
                              const err = await res.json().catch(() => ({}));
                              showNotification(err.detail || err.error || 'Failed to create instant demo agent', 'error');
                              if (res.status === 402) {
                                setQuotaModal({
                                  title: 'Agent Quota Reached',
                                  message: err.detail || err.error || 'Your current plan has reached its agent limit. Upgrade to Pro to register more agents.',
                                });
                              }
                            }
                          } catch {
                            showNotification('Failed to create instant demo agent', 'error');
                          }
                        }}
                        className={`px-4 py-2 rounded-xl border font-bold text-xs inline-flex items-center space-x-1.5 shadow-sm transition-colors ${
                          isDark
                            ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/40'
                            : 'bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border-emerald-300'
                        }`}
                      >
                        <Sparkles className="w-4 h-4" />
                        <span>1-Click Demo Agent &amp; Open Playground</span>
                      </button>
                    </div>
                  )}
                </div>
              ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {agents.map((agent) => (
                    <div key={agent.agent_id} className={`p-5 rounded-2xl border space-y-4 ${bgCard}`}>
                      <div className="flex items-start justify-between">
                        <div>
                          <div className="flex items-center space-x-2">
                            <span className="font-bold text-sm">{agent.name}</span>
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
                              {agent.framework}
                            </span>
                          </div>
                          <div className={`text-[11px] font-mono ${textMuted} mt-0.5`}>
                            ID: {agent.agent_id}
                          </div>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                            agent.status === 'CONNECTED'
                              ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                              : agent.status === 'DISCONNECTED'
                              ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                              : 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                          }`}
                        >
                          {agent.status}
                        </span>
                      </div>

                      <div className="grid grid-cols-2 gap-2 text-xs">
                        <div className={`p-2.5 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                          <div className={`text-[10px] uppercase font-mono ${textMuted}`}>Guarded Capability</div>
                          <div className={`font-mono font-semibold truncate mt-0.5 ${isDark ? 'text-cyan-300' : 'text-cyan-700'}`}>{agent.target_capability}</div>
                        </div>
                        <div className={`p-2.5 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                          <div className={`text-[10px] uppercase font-mono ${textMuted}`}>Target Resource</div>
                          <div className={`font-mono font-semibold truncate mt-0.5 ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>{agent.target_resource}</div>
                        </div>
                        <div className={`p-2.5 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                          <div className={`text-[10px] uppercase font-mono ${textMuted}`}>Guardrail Mode</div>
                          <div className={`font-mono font-semibold text-[11px] mt-0.5 ${isDark ? 'text-amber-300' : 'text-amber-700'}`}>{agent.guardrail_mode}</div>
                        </div>
                        <div className={`p-2.5 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                          <div className={`text-[10px] uppercase font-mono ${textMuted}`}>Freshness TTL</div>
                          <div className={`font-mono font-semibold mt-0.5 ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>{agent.freshness_ttl_seconds}s</div>
                        </div>
                      </div>

                      {/* Live Telemetry Bar */}
                      <div className={`flex items-center justify-between text-xs font-mono py-1.5 px-3 rounded-lg border ${bgSubtle} ${borderSubtle}`}>
                        <div className="flex items-center space-x-3">
                          <span>Checks: <strong className={isDark ? 'text-cyan-400' : 'text-cyan-700'}>{agent.total_evaluations}</strong></span>
                          <span>Drift Blocked: <strong className="text-rose-500">{agent.blocked_evaluations}</strong></span>
                        </div>
                        <span className={`text-[10px] ${textMuted}`}>
                          {agent.last_evaluated_at ? `Last: ${new Date(agent.last_evaluated_at).toLocaleTimeString()}` : 'Never evaluated'}
                        </span>
                      </div>

                      {/* Interactive Controls */}
                      <div className={`flex flex-wrap items-center justify-between gap-2 pt-2 border-t ${borderSubtle}`}>
                        <div className="flex items-center space-x-2">
                          <button
                            onClick={() => {
                              setPlaygroundAgent(agent);
                              setShowPlaygroundModal(true);
                            }}
                            className={`px-3 py-1.5 rounded-lg border text-xs font-bold font-mono transition-colors flex items-center space-x-1 ${
                              isDark
                                ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/40'
                                : 'bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border-emerald-300'
                            }`}
                            title="Open Interactive Live Testing Playground & Code Generator"
                          >
                            <Sparkles className="w-3.5 h-3.5" />
                            <span>Playground &amp; SDK</span>
                          </button>
                          {roleCaps.canOperateRuntime && (
                            <>
                              <button
                                onClick={() => handleTestAgentGate(agent)}
                                disabled={testingAgentId === agent.agent_id}
                                className={`px-3 py-1.5 rounded-lg border text-xs font-bold font-mono transition-colors ${
                                  isDark
                                    ? 'bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border-cyan-500/30'
                                    : 'bg-cyan-50 hover:bg-cyan-100 text-cyan-800 border-cyan-300'
                                }`}
                              >
                                {testingAgentId === agent.agent_id ? 'Evaluating...' : '⚡ Quick Gate'}
                              </button>
                              <button
                                onClick={() => handleToggleAgentDrift(agent)}
                                disabled={togglingAgentId === agent.agent_id}
                                className={`px-3 py-1.5 rounded-lg border text-xs font-medium font-mono transition-colors ${
                                  isDark
                                    ? 'bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 border-amber-500/30'
                                    : 'bg-amber-50 hover:bg-amber-100 text-amber-800 border-amber-300'
                                }`}
                              >
                                {togglingAgentId === agent.agent_id ? 'Toggling...' : 'Toggle Drift'}
                              </button>
                            </>
                          )}
                        </div>
                        <div className="flex items-center space-x-1">
                          {roleCaps.canManageSecurity && agent.status === 'CONNECTED' &&
                            (confirmDisconnectAgentId === agent.agent_id ? (
                              <div className="flex items-center gap-1">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setConfirmDisconnectAgentId(null);
                                    handleDisconnectAgent(agent.agent_id);
                                  }}
                                  className="px-2 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold"
                                >
                                  Confirm
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDisconnectAgentId(null)}
                                  className={`px-2 py-1 rounded-lg border text-xs ${isDark ? 'border-slate-700 text-slate-400' : 'border-slate-300 text-slate-600'}`}
                                >
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setConfirmDisconnectAgentId(agent.agent_id)}
                                className={`px-2.5 py-1.5 rounded-lg hover:bg-amber-500/10 transition-colors text-xs flex items-center gap-1 font-mono ${textMuted} hover:text-amber-500`}
                                title="Disconnect Agent (Revoke session without deleting data)"
                              >
                                <WifiOff className="w-3.5 h-3.5" /> Disconnect
                              </button>
                            ))}
                          <button
                            onClick={() => handleExportAgentData(agent.agent_id)}
                            className={`px-2.5 py-1.5 rounded-lg hover:bg-cyan-500/10 transition-colors text-xs flex items-center gap-1 font-mono ${textMuted} hover:text-cyan-500`}
                            title="Export Agent Audit & Capability Receipts"
                          >
                            <Download className="w-3.5 h-3.5" /> Export
                          </button>
                          {roleCaps.canManageSecurity && (
                            <button
                              onClick={() => setConfirmDeleteAgentId(agent.agent_id)}
                              className={`p-1.5 rounded-lg hover:text-rose-500 hover:bg-rose-500/10 transition-colors ${textMuted}`}
                              title="Permanently Delete Agent"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* TESTING LABS & BENCHMARK (Failure Lab, Scenarios, Bench) */}
          {/* ======================================================= */}
          {activeSection === 'testing_labs' && (
            <div className="space-y-5">
              <div className={`p-1.5 rounded-xl border inline-flex flex-wrap gap-1 ${bgCard}`}>
                {[
                  { id: 'failurelab' as const, label: 'Failure Lab' },
                  { id: 'scenarios' as const, label: 'Scenarios Suite' },
                  { id: 'benchmark' as const, label: 'Benchmark' },
                  { id: 'architecture' as const, label: 'Architecture' },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => navigateSection('testing_labs', { subTab: tab.id })}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                      testingLabTab === tab.id
                        ? 'bg-cyan-500 text-slate-950'
                        : `${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {testingLabTab === 'failurelab' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-bold flex items-center space-x-2">
                    <FlaskConical className="w-5 h-5 text-cyan-400" />
                    <span>CCK Failure Lab — Interactive Reliability Simulator</span>
                  </h2>
                  <p className={`text-xs ${textMuted} mt-0.5`}>
                    See the same AI agent decision before and after underlying evidence drifts. No registration required.
                  </p>
                </div>
                <div className="flex items-center space-x-2">
                  <span className="px-2.5 py-1 rounded-md text-[11px] font-semibold bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-mono">
                    Deterministic Engine
                  </span>
                </div>
              </div>

              {/* Notice Banner */}
              <div className={`p-4 rounded-xl border flex items-center justify-between text-xs ${bgSubtle} ${borderSubtle}`}>
                <div className="flex items-center space-x-2.5">
                  <Info className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>
                    <strong>Transparent Simulation:</strong> Scenarios run through the live CCK verification engine using deterministic test fixtures. Simulated external systems are visibly isolated from production customer data.
                  </span>
                </div>
              </div>

              {/* Scenario Selector Tabs */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <button
                  onClick={() => {
                    setFailureLabScenario('scenario_a_inventory');
                    setFailureLabResult(null);
                  }}
                  className={`p-4 rounded-xl border text-left transition-all ${
                    failureLabScenario === 'scenario_a_inventory'
                      ? 'bg-cyan-500/10 border-cyan-500 text-cyan-300 shadow-sm'
                      : `${bgCard} hover:border-slate-700`
                  }`}
                >
                  <div className="font-bold text-xs mb-1">Scenario A — Inventory Drift</div>
                  <div className={`text-[11px] ${textMuted}`}>
                    Stock promised at 5 units, source warehouse updates to 0 before courier dispatch.
                  </div>
                </button>

                <button
                  onClick={() => {
                    setFailureLabScenario('scenario_b_permission');
                    setFailureLabResult(null);
                  }}
                  className={`p-4 rounded-xl border text-left transition-all ${
                    failureLabScenario === 'scenario_b_permission'
                      ? 'bg-cyan-500/10 border-cyan-500 text-cyan-300 shadow-sm'
                      : `${bgCard} hover:border-slate-700`
                  }`}
                >
                  <div className="font-bold text-xs mb-1">Scenario B — Revoked Permission</div>
                  <div className={`text-[11px] ${textMuted}`}>
                    Agent initially holds deploy rights. Admin revokes role before kubectl mutation dispatches.
                  </div>
                </button>

                <button
                  onClick={() => {
                    setFailureLabScenario('scenario_c_refund');
                    setFailureLabResult(null);
                  }}
                  className={`p-4 rounded-xl border text-left transition-all ${
                    failureLabScenario === 'scenario_c_refund'
                      ? 'bg-cyan-500/10 border-cyan-500 text-cyan-300 shadow-sm'
                      : `${bgCard} hover:border-slate-700`
                  }`}
                >
                  <div className="font-bold text-xs mb-1">Scenario C — Refund Eligibility Drift</div>
                  <div className={`text-[11px] ${textMuted}`}>
                    Customer refund initiated. Bank dispute webhook invalidates eligibility mid-flight.
                  </div>
                </button>
              </div>

              {/* Run Simulation Action Button */}
              <div className={`p-5 rounded-2xl border ${bgCard} flex flex-col sm:flex-row sm:items-center justify-between gap-4`}>
                <div>
                  <h3 className="font-bold text-sm">
                    {failureLabScenario === 'scenario_a_inventory'
                      ? 'Run Scenario A: E-Commerce Inventory Stockout Drift'
                      : failureLabScenario === 'scenario_b_permission'
                      ? 'Run Scenario B: IAM Privilege Revocation Pre-Mutation'
                      : 'Run Scenario C: Financial Refund Dispute Intercept'}
                  </h3>
                  <p className={`text-xs ${textMuted} mt-0.5`}>
                    Executes Stage 1 (Initial valid decision) &rarr; Simulates real-world drift &rarr; Executes Stage 2 (Action Gate intercept).
                  </p>
                </div>
                <button
                  onClick={() => handleRunFailureLab(failureLabScenario)}
                  disabled={failureLabRunning}
                  className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center space-x-2 transition-all shadow-md shadow-cyan-500/20 shrink-0"
                >
                  <Play className="w-4 h-4 fill-slate-950" />
                  <span>{failureLabRunning ? 'Simulating Drift...' : 'Run Failure Lab Simulation'}</span>
                </button>
              </div>

              {/* Simulation Results Display */}
              {failureLabResult && (
                <div className="space-y-6 animate-in fade-in duration-300">
                  {/* Step-by-Step Causal Continuity Timeline */}
                  <div className={`rounded-2xl border p-5 ${bgCard}`}>
                    <h3 className="font-bold text-sm mb-4 flex items-center space-x-2">
                      <Layers className="w-4 h-4 text-cyan-400" />
                      <span>Deterministic Execution Timeline</span>
                    </h3>

                    <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
                      <div className={`p-3.5 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                        <div className="text-[10px] font-mono text-cyan-500 uppercase font-bold mb-1">Step 1 • Initial State</div>
                        <div className={`font-semibold mb-1 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>Agent Observes Fact</div>
                        <div className={`text-[11px] ${textMuted} font-mono`}>
                          {failureLabResult.entity_id}: {JSON.stringify(failureLabResult.before_drift.fact_value)} ({failureLabResult.before_drift.fact_state})
                        </div>
                      </div>

                      <div className={`p-3.5 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                        <div className="text-[10px] font-mono text-emerald-500 uppercase font-bold mb-1">Step 2 • Before Drift</div>
                        <div className={`font-semibold mb-1 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>Action Gate Verdict: ALLOW</div>
                        <div className={`text-[11px] ${textMuted}`}>
                          Precondition valid. Action permitted to proceed.
                        </div>
                      </div>

                      <div className={`p-3.5 rounded-xl border border-amber-500/30 ${isDark ? 'bg-amber-500/5' : 'bg-amber-50'}`}>
                        <div className="text-[10px] font-mono text-amber-500 uppercase font-bold mb-1">Step 3 • Drift Occurs</div>
                        <div className={`font-semibold mb-1 ${isDark ? 'text-amber-300' : 'text-amber-800'}`}>External System Drift</div>
                        <div className={`text-[11px] font-mono ${isDark ? 'text-amber-200/80' : 'text-amber-900'}`}>
                          {failureLabResult.drift_event.source}: {failureLabResult.drift_event.field} &rarr; {JSON.stringify(failureLabResult.drift_event.new_value)}
                        </div>
                      </div>

                      <div className={`p-3.5 rounded-xl border border-rose-500/30 ${isDark ? 'bg-rose-500/5' : 'bg-rose-50'}`}>
                        <div className="text-[10px] font-mono text-rose-500 uppercase font-bold mb-1">Step 4 • After Drift</div>
                        <div className={`font-semibold mb-1 ${isDark ? 'text-rose-300' : 'text-rose-800'}`}>Action Gate Verdict: BLOCK</div>
                        <div className={`text-[11px] ${isDark ? 'text-rose-200/80' : 'text-rose-900'}`}>
                          Precondition drift detected. Zero mutations released.
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Side-by-Side Comparison */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {/* Before Drift Card */}
                    <div className={`p-5 rounded-2xl border border-emerald-500/40 text-xs space-y-3 ${isDark ? 'bg-emerald-950/20' : 'bg-emerald-50/70'}`}>
                      <div className="flex items-center justify-between pb-2 border-b border-emerald-500/20">
                        <span className="font-bold text-emerald-500 flex items-center space-x-1.5">
                          <CheckCircle2 className="w-4 h-4" />
                          <span>Before Evidence Drift</span>
                        </span>
                        <span className={`px-2 py-0.5 rounded font-mono font-bold text-[10px] border border-emerald-500/40 ${isDark ? 'bg-emerald-500/20 text-emerald-300' : 'bg-emerald-100 text-emerald-800'}`}>
                          VERDICT: {failureLabResult.before_drift.verdict}
                        </span>
                      </div>

                      <div>
                        <div className={`text-[11px] ${textMuted}`}>Observed Precondition:</div>
                        <div className={`font-mono font-semibold mt-0.5 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                          Value: {JSON.stringify(failureLabResult.before_drift.fact_value)} ({failureLabResult.before_drift.fact_state})
                        </div>
                      </div>

                      <div>
                        <div className={`text-[11px] ${textMuted}`}>Gate Explanation:</div>
                        <p className={`mt-0.5 leading-relaxed ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                          {failureLabResult.before_drift.reason}
                        </p>
                      </div>

                      <div className="pt-2">
                        <button
                          onClick={() => {
                            setSelectedReceiptModal(failureLabResult.before_drift.receipt);
                          }}
                          className={`px-3 py-1.5 rounded-lg border border-emerald-500/30 font-semibold text-[11px] flex items-center space-x-1.5 transition-colors ${isDark ? 'bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300' : 'bg-emerald-100 hover:bg-emerald-200 text-emerald-800'}`}
                        >
                          <FileCheck className="w-3.5 h-3.5" />
                          <span>Inspect Decision Receipt #1</span>
                        </button>
                      </div>
                    </div>

                    {/* After Drift Card */}
                    <div className={`p-5 rounded-2xl border border-rose-500/40 text-xs space-y-3 ${isDark ? 'bg-rose-950/20' : 'bg-rose-50/70'}`}>
                      <div className="flex items-center justify-between pb-2 border-b border-rose-500/20">
                        <span className="font-bold text-rose-500 flex items-center space-x-1.5">
                          <XCircle className="w-4 h-4" />
                          <span>After Evidence Drift (CCK Zero-Bypass)</span>
                        </span>
                        <span className={`px-2 py-0.5 rounded font-mono font-bold text-[10px] border border-rose-500/40 ${isDark ? 'bg-rose-500/20 text-rose-300' : 'bg-rose-100 text-rose-800'}`}>
                          VERDICT: {failureLabResult.after_drift.verdict}
                        </span>
                      </div>

                      <div>
                        <div className={`text-[11px] ${textMuted}`}>Drifted State Detected:</div>
                        <div className={`font-mono font-semibold mt-0.5 ${isDark ? 'text-rose-200' : 'text-rose-900'}`}>
                          Value: {JSON.stringify(failureLabResult.after_drift.fact_value)} ({failureLabResult.after_drift.fact_state})
                        </div>
                      </div>

                      <div>
                        <div className={`text-[11px] ${textMuted}`}>Gate Explanation:</div>
                        <p className={`mt-0.5 leading-relaxed font-mono ${isDark ? 'text-rose-200/90' : 'text-rose-900'}`}>
                          {failureLabResult.after_drift.reason}
                        </p>
                      </div>

                      <div className="pt-2 flex flex-wrap items-center gap-2">
                        <button
                          onClick={() => {
                            if (failureLabResult.after_drift?.receipt) {
                              setSelectedReceiptModal(failureLabResult.after_drift.receipt);
                            }
                          }}
                          className={`px-3 py-1.5 rounded-lg border border-rose-500/30 font-semibold text-[11px] flex items-center space-x-1.5 transition-colors ${isDark ? 'bg-rose-500/10 hover:bg-rose-500/20 text-rose-300' : 'bg-rose-100 hover:bg-rose-200 text-rose-800'}`}
                        >
                          <FileCheck className="w-3.5 h-3.5" />
                          <span>Inspect Decision Receipt #2</span>
                        </button>

                        {failureLabResult.after_drift?.receipt?.receipt_id && (
                          <button
                            type="button"
                            onClick={() => handleExportReceipt(failureLabResult.after_drift.receipt.receipt_id, 'html')}
                            className={`px-3 py-1.5 rounded-lg border font-semibold text-[11px] flex items-center space-x-1.5 transition-colors ${
                              isDark ? 'bg-slate-800 hover:bg-slate-700 text-slate-300 border-slate-700' : 'bg-white hover:bg-slate-100 text-slate-700 border-slate-300'
                            }`}
                          >
                            <Printer className="w-3.5 h-3.5" />
                            <span>Printable HTML Receipt</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
              )}

              {testingLabTab === 'scenarios' && (
                <div className="space-y-6 animate-in fade-in duration-200">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                      <h2 className="text-lg font-bold flex items-center space-x-2">
                        <Play className="w-5 h-5 text-cyan-400" />
                        <span>Scenarios Testing Lab (cck test)</span>
                      </h2>
                      <p className={`text-xs ${textMuted}`}>
                        Live execution of fault injection, fact drift, network disconnect, and destructive attack scenarios
                      </p>
                    </div>
                    {roleCaps.canOperateRuntime && (
                      <button
                        onClick={handleRunAllScenarios}
                        disabled={runningScenarios}
                        className="px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center space-x-1.5 shadow-md shadow-cyan-500/20 shrink-0"
                      >
                        <Play className="w-4 h-4 fill-slate-950" />
                        <span>{runningScenarios ? 'Running Suite...' : 'Run Scenarios Suite'}</span>
                      </button>
                    )}
                  </div>

                  {scenarioReport && (
                    <div className={`p-4 rounded-xl border ${bgCard} flex items-center justify-between text-xs`}>
                      <div className="flex items-center space-x-3">
                        <CheckCircle2 className="w-6 h-6 text-emerald-400" />
                        <div>
                          <div className="font-bold text-sm">
                            Test Execution Report:{' '}
                            <span className="text-emerald-400">{scenarioReport.passed} Passed</span> /{' '}
                            <span className="text-rose-400">{scenarioReport.failed} Failed</span>
                          </div>
                          <div className={`text-[11px] ${textMuted} font-mono`}>
                            Duration: {Number(scenarioReport.duration_seconds || 0).toFixed(2)}s • Total Tests: {scenarioReport.total}
                          </div>
                        </div>
                      </div>
                    </div>
                  )}

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {scenarios.map((sc) => {
                      const resItem = scenarioReport?.results?.find((r) => r.scenario_id === sc.scenario_id);
                      return (
                        <div key={sc.scenario_id} className={`rounded-2xl border p-4 flex flex-col justify-between ${bgCard}`}>
                          <div>
                            <div className="flex items-center justify-between mb-2">
                              <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                                {sc.category}
                              </span>
                              <span className="text-[11px] text-slate-400 font-mono">{sc.steps_count || 2} steps</span>
                            </div>
                            <h3 className="font-bold text-sm mb-1">{sc.title}</h3>
                            <p className={`text-xs font-mono text-slate-400 mb-3`}>{sc.file || sc.scenario_id}</p>
                          </div>

                          <div className={`pt-3 border-t ${borderSubtle} flex items-center justify-between text-xs font-mono`}>
                            {resItem ? (
                              <span className={resItem.passed ? 'text-emerald-400 font-bold' : 'text-rose-400 font-bold'}>
                                {resItem.passed ? `PASS (${resItem.duration_ms}ms)` : `FAIL: ${resItem.error_message || 'Assertion failed'}`}
                              </span>
                            ) : (
                              <span className={textMuted}>READY (NOT YET RUN)</span>
                            )}
                            {roleCaps.canOperateRuntime && (
                              <button
                                onClick={handleRunAllScenarios}
                                className="text-cyan-400 hover:underline font-sans"
                              >
                                {resItem ? 'Re-run' : 'Run'}
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {testingLabTab === 'benchmark' && (
                <div className="space-y-6 animate-in fade-in duration-200">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div>
                      <h2 className="text-xl font-bold flex items-center space-x-2">
                        <Gauge className="w-5 h-5 text-emerald-400" />
                        <span>Action Gate Engine Benchmark</span>
                      </h2>
                      <p className={`text-xs ${textMuted} mt-0.5`}>
                        Live reproducible single-node benchmark running 100 ephemeral Action Gate checks (50% VALID allow, 50% INVALIDATED drift block) with measured percentiles.
                      </p>
                    </div>
                    <button
                      onClick={handleRunBenchmark}
                      disabled={benchmarkRunning}
                      className="px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs flex items-center space-x-2 transition-all shadow-md shadow-emerald-500/20 shrink-0"
                    >
                      <Play className="w-4 h-4 fill-white" />
                      <span>{benchmarkRunning ? 'Running Benchmark...' : 'Run 100-Eval Benchmark'}</span>
                    </button>
                  </div>

                  {/* Honest Pre-Run / Live Result Summary Cards */}
                  <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                    <div className={`p-4 rounded-xl border ${bgCard}`}>
                      <div className={`text-xs ${textMuted} mb-1`}>False Block Rate</div>
                      <div className={`text-2xl font-bold font-mono ${benchmarkResult ? 'text-emerald-400' : textMuted}`}>
                        {benchmarkResult ? benchmarkResult.false_block_rate : 'Not Run Yet'}
                      </div>
                      <div className={`text-[11px] font-mono mt-1 ${textMuted}`}>
                        {benchmarkResult ? `${benchmarkResult.false_blocks ?? 0} false blocks` : 'Click Run to measure'}
                      </div>
                    </div>

                    <div className={`p-4 rounded-xl border ${bgCard}`}>
                      <div className={`text-xs ${textMuted} mb-1`}>Detection Accuracy</div>
                      <div className={`text-2xl font-bold font-mono ${benchmarkResult ? 'text-cyan-400' : textMuted}`}>
                        {benchmarkResult ? benchmarkResult.detection_accuracy : 'Not Run Yet'}
                      </div>
                      <div className={`text-[11px] font-mono mt-1 ${textMuted}`}>
                        {benchmarkResult
                          ? `${benchmarkResult.correct_allows ?? 0} allows / ${benchmarkResult.correct_blocks ?? 0} blocks`
                          : 'Drift precondition check'}
                      </div>
                    </div>

                    <div className={`p-4 rounded-xl border ${bgCard}`}>
                      <div className={`text-xs ${textMuted} mb-1`}>Throughput (ops/sec)</div>
                      <div className={`text-2xl font-bold font-mono ${benchmarkResult ? 'text-indigo-400' : textMuted}`}>
                        {benchmarkResult ? Number(benchmarkResult.throughput_ops_per_sec || 0).toLocaleString() : '—'}
                      </div>
                      <div className={`text-[11px] font-mono mt-1 ${textMuted}`}>
                        {benchmarkResult ? `${benchmarkResult.total_evaluations} evaluations` : 'In-process engine'}
                      </div>
                    </div>

                    <div className={`p-4 rounded-xl border ${bgCard}`}>
                      <div className={`text-xs ${textMuted} mb-1`}>Average Latency</div>
                      <div className={`text-2xl font-bold font-mono ${benchmarkResult ? 'text-amber-400' : textMuted}`}>
                        {benchmarkResult ? `${benchmarkResult.avg_latency_ms}ms` : '—'}
                      </div>
                      <div className={`text-[11px] font-mono mt-1 ${textMuted}`}>
                        {benchmarkResult ? `p95: ${benchmarkResult.p95_latency_ms}ms` : 'Per-evaluation overhead'}
                      </div>
                    </div>
                  </div>

                  {benchmarkResult && (
                    <div className={`p-5 rounded-2xl border space-y-4 ${bgCard}`}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="font-bold text-sm">Measured Percentiles &amp; Test Conditions</h3>
                        <span className={`text-[11px] font-mono ${textMuted}`}>
                          Version v{benchmarkResult.version} &bull; {benchmarkResult.duration_total_ms}ms total
                        </span>
                      </div>
                      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs font-mono">
                        {[
                          { label: 'Min', value: `${benchmarkResult.min_latency_ms}ms` },
                          { label: 'p50', value: `${benchmarkResult.p50_latency_ms}ms` },
                          { label: 'p95', value: `${benchmarkResult.p95_latency_ms}ms` },
                          { label: 'p99', value: `${benchmarkResult.p99_latency_ms}ms` },
                          { label: 'Max', value: `${benchmarkResult.max_latency_ms}ms` },
                        ].map((m) => (
                          <div key={m.label} className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                            <div className={`text-[10px] ${textMuted}`}>{m.label}</div>
                            <div className="font-bold text-cyan-400 mt-0.5">{m.value}</div>
                          </div>
                        ))}
                      </div>
                      {benchmarkResult.environment && (
                        <div className={`text-[11px] font-mono ${textMuted} space-y-1`}>
                          <div>
                            Hardware &amp; Runtime: {benchmarkResult.environment.runtime} • {benchmarkResult.environment.platform} •{' '}
                            {benchmarkResult.environment.cpu_cores} cores ({benchmarkResult.environment.cpu_model}) •{' '}
                            {benchmarkResult.environment.memory_mb} MB RAM
                          </div>
                          <div>Conditions: {benchmarkResult.conditions}</div>
                        </div>
                      )}
                      {benchmarkResult.disclaimer && (
                        <div className={`p-3 rounded-xl border text-xs ${bgSubtle} ${borderSubtle}`}>
                          <strong className="text-amber-400">Scope Notice:</strong> {benchmarkResult.disclaimer}
                        </div>
                      )}
                    </div>
                  )}

                  <div className={`p-5 rounded-2xl border ${bgCard}`}>
                    <div className="flex items-center justify-between mb-3">
                      <span className="font-bold text-xs flex items-center space-x-2">
                        <Terminal className="w-4 h-4 text-cyan-400" />
                        <span>Run Benchmark Locally via Authenticated CLI</span>
                      </span>
                      <button
                        onClick={() =>
                          copyText(
                            `curl -s -X POST "${liveOrigin}/api/v1/benchmark/run" -H "Authorization: Bearer <YOUR_SESSION_OR_API_KEY>" -H "Content-Type: application/json" | jq`,
                            'bench-cli'
                          )
                        }
                        className="text-xs text-cyan-400 hover:text-cyan-300 font-mono"
                      >
                        {copiedId === 'bench-cli' ? 'Copied!' : 'Copy Command'}
                      </button>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-950 font-mono text-xs text-slate-300 overflow-x-auto border border-slate-800">
                      <code>{`curl -s -X POST "${liveOrigin}/api/v1/benchmark/run" -H "Authorization: Bearer <YOUR_SESSION_OR_API_KEY>" -H "Content-Type: application/json" | jq`}</code>
                    </div>
                  </div>
                </div>
              )}

              {testingLabTab === 'architecture' && (
                <div className="space-y-6 animate-in fade-in duration-200">
                  <div className={`rounded-2xl border p-6 ${bgCard}`}>
                    <h2 className="text-xl font-bold mb-3 flex items-center space-x-2">
                      <Layers className="w-5 h-5 text-cyan-400" />
                      <span>The Real Problem: Why Autonomous Agents Fail in Production</span>
                    </h2>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs leading-relaxed mt-4">
                      <div className={`p-4 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                        <div className="font-bold text-amber-400 mb-1.5 flex items-center space-x-1.5">
                          <AlertTriangle className="w-4 h-4" />
                          <span>Fact Drift &amp; Stale Context</span>
                        </div>
                        <p className={textMuted}>
                          An agent reads an inventory or order as available. Minutes later, conditions change externally,
                          but the LLM context remains fixed, triggering incorrect shipments, stale payments, or invalid mutations.
                        </p>
                      </div>

                      <div className={`p-4 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                        <div className="font-bold text-rose-400 mb-1.5 flex items-center space-x-1.5">
                          <ShieldAlert className="w-4 h-4" />
                          <span>Destructive Mutations</span>
                        </div>
                        <p className={textMuted}>
                          Autonomous agents can hallucinate irreversible terminal commands, table drops, or permission grants.
                          CCK enforces hard policy guardrails before execution adapters ever touch real systems.
                        </p>
                      </div>

                      <div className={`p-4 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                        <div className="font-bold text-indigo-400 mb-1.5 flex items-center space-x-1.5">
                          <Lock className="w-4 h-4" />
                          <span>Lack of Cryptographic Auditability</span>
                        </div>
                        <p className={textMuted}>
                          Standard application logs are mutable and unverified. Enterprise compliance requires
                          tamper-evident SHA-256 hash chains connecting agent intentions to exact side effects.
                        </p>
                      </div>
                    </div>
                  </div>

                  <div className={`rounded-2xl border p-6 ${bgCard}`}>
                    <h3 className="text-lg font-bold mb-4 flex items-center space-x-2">
                      <ShieldCheck className="w-5 h-5 text-emerald-400" />
                      <span>The 7 Architectural Layers of CCK</span>
                    </h3>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                      {[
                        {
                          num: 'L1',
                          title: 'Core Reliability & Preconditions',
                          desc: 'Entity and fact registries, cryptographic evidence hashing, freshness checks, and ActionGate enforcement.',
                        },
                        {
                          num: 'L2',
                          title: 'Execution Adapters & Connectors',
                          desc: 'Isolating agent decisions from external targets with precondition version checks and transactional rollback compensation.',
                        },
                        {
                          num: 'L3',
                          title: 'Control Plane & Governance',
                          desc: 'Policy engine (POL-SEC), rule versioning, RBAC/ABAC isolation, and blast-radius rate-limit reservations.',
                        },
                        {
                          num: 'L4',
                          title: 'Audit, Observability & Recovery',
                          desc: 'Cryptographically linked SHA-256 hash ledger, automated blast-radius impact analysis, and safe compensation rollback.',
                        },
                        {
                          num: 'L5',
                          title: 'Testing & Failure Injection Lab',
                          desc: 'Automated scenarios suite (cck test), network timeout injection, and non-destructive replay engine.',
                        },
                        {
                          num: 'L6',
                          title: 'Developer Platform & MCP',
                          desc: 'Model Context Protocol (MCP) server, native Python and TypeScript SDKs, CLI, and real-time webhook dispatchers.',
                        },
                        {
                          num: 'L7',
                          title: 'Multi-Tenancy & Enterprise Cloud',
                          desc: 'Tenant workspace boundaries and durable cloud database persistence with row-level isolation.',
                        },
                      ].map((layer) => (
                        <div key={layer.num} className={`p-3.5 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                          <div className="flex items-center space-x-2 mb-1">
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                              {layer.num}
                            </span>
                            <span className="font-semibold">{layer.title}</span>
                          </div>
                          <p className={`text-[11px] leading-relaxed ${textMuted}`}>{layer.desc}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* RECEIPTS & PROOFS (Receipts, Verifier, Capabilities)    */}
          {/* ======================================================= */}
          {activeSection === 'receipts' && (
            <div className="space-y-5">
              <div className={`p-1.5 rounded-xl border inline-flex flex-wrap gap-1 ${bgCard}`}>
                {[
                  { id: 'receipts' as const, label: 'Decision Receipts' },
                  { id: 'trustverifier' as const, label: 'Proof Verifier & Passport' },
                  { id: 'capabilities' as const, label: 'Capability Proofs' },
                ].map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => navigateSection('receipts', { subTab: tab.id })}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                      receiptsTab === tab.id
                        ? 'bg-cyan-500 text-slate-950'
                        : `${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {receiptsTab === 'receipts' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-xl font-bold flex items-center space-x-2">
                    <FileCheck className="w-5 h-5 text-indigo-400" />
                    <span>CCK Decision Receipts</span>
                  </h2>
                  <p className={`text-xs ${textMuted} mt-0.5`}>
                    Cryptographically verifiable evidence proofs for every evaluation decision, with automated sensitive data redaction.
                  </p>
                </div>
                <div className="flex items-center space-x-2">
                  <button
                    onClick={fetchReceipts}
                    className={`p-2 rounded-xl border ${borderSubtle} ${isDark ? 'hover:bg-slate-800 text-slate-300' : 'hover:bg-slate-100 text-slate-700'} text-xs font-semibold flex items-center space-x-1.5`}
                  >
                    <RefreshCw className="w-3.5 h-3.5" />
                    <span>Refresh</span>
                  </button>
                </div>
              </div>

              {receipts.length === 0 ? (
                <div className={`p-8 rounded-2xl border text-center ${bgCard}`}>
                  <FileCheck className="w-10 h-10 text-slate-500 mx-auto mb-3" />
                  <h3 className="font-bold text-sm">No Decision Receipts Minted Yet</h3>
                  <p className={`text-xs ${textMuted} mt-1 mb-4 max-w-sm mx-auto`}>
                    Evaluate an action in Action Gate or run a scenario in Failure Lab to automatically mint cryptographic decision receipts.
                  </p>
                  <button
                    onClick={() => navigateSection('failurelab')}
                    className="px-4 py-2 rounded-xl bg-cyan-500 text-slate-950 font-bold text-xs"
                  >
                    Run Failure Lab Now
                  </button>
                </div>
              ) : (
                <div className="space-y-3">
                  {receipts.map((rcpt) => (
                    <div
                      key={rcpt.receipt_id}
                      className={`p-4 rounded-xl border ${bgCard} flex flex-col sm:flex-row sm:items-center justify-between gap-3 transition-colors ${isDark ? 'hover:border-slate-700' : 'hover:border-slate-300'}`}
                    >
                      <div className="space-y-1">
                        <div className="flex items-center space-x-2.5">
                          <span
                            className={`px-2 py-0.5 rounded font-mono font-bold text-[10px] ${
                              rcpt.status === 'ALLOW'
                                ? 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                                : rcpt.status === 'BLOCK'
                                ? 'bg-rose-500/10 text-rose-500 border border-rose-500/20'
                                : 'bg-amber-500/10 text-amber-500 border border-amber-500/20'
                            }`}
                          >
                            {rcpt.status}
                          </span>
                          <span className="font-mono text-xs font-bold text-cyan-500">{rcpt.receipt_id}</span>
                          <span className={`text-[11px] font-mono ${textMuted}`}>
                            {new Date(rcpt.timestamp).toLocaleTimeString()}
                          </span>
                        </div>

                        <div className={`text-xs font-mono ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                          {rcpt.action.capability} &rarr; {rcpt.action.target}
                        </div>

                        <div className={`text-[11px] ${textMuted} line-clamp-1`}>
                          {rcpt.verdict.reasoning}
                        </div>
                      </div>

                      <div className="flex items-center space-x-2 shrink-0">
                        <button
                          onClick={() => setSelectedReceiptModal(rcpt)}
                          className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs transition-colors"
                        >
                          Inspect Receipt
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExportReceipt(rcpt.receipt_id, 'html')}
                          className={`p-2 rounded-lg border ${borderSubtle} ${isDark ? 'hover:bg-slate-800 text-slate-300' : 'hover:bg-slate-100 text-slate-700'} text-xs`}
                          title="Print / HTML View"
                        >
                          <Printer className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleExportReceipt(rcpt.receipt_id, 'json')}
                          className={`p-2 rounded-lg border ${borderSubtle} ${isDark ? 'hover:bg-slate-800 text-slate-300' : 'hover:bg-slate-100 text-slate-700'} text-xs`}
                          title="Download JSON"
                        >
                          <Download className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
              )}

              {receiptsTab === 'trustverifier' && (
                <TrustVerifierView
                  isDark={isDark}
                  tenantId={currentUser.tenantId}
                  userRole={currentUser.role}
                  apiFetch={authFetch}
                  agents={agents}
                  receipts={receipts}
                  onNotification={showNotification}
                />
              )}

              {receiptsTab === 'capabilities' && (
                <CapabilityEvidenceView
                  receipts={capabilityEvidence}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* 3. PROJECTS MANAGEMENT */}
          {/* ======================================================= */}
          {activeSection === 'projects' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-bold flex items-center space-x-2">
                    <Cloud className="w-5 h-5 text-cyan-400" />
                    <span>Workspaces & Multi-Tenancy</span>
                  </h2>
                  <p className={`text-xs ${textMuted}`}>
                    Strict tenant boundaries, rate limits, and isolated policy sets
                  </p>
                </div>
                {roleCaps.canConfigureWorkspace && (
                  <button
                    onClick={() => setShowNewProjectModal(true)}
                    className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center space-x-1.5 shadow-xs"
                  >
                    <Plus className="w-4 h-4" />
                    <span>New Workspace</span>
                  </button>
                )}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {projects.map((p) => {
                  const isActive = p.project_id === activeProjectId;
                  return (
                    <div
                      key={p.project_id}
                      className={`rounded-2xl border p-5 flex flex-col justify-between transition-all ${
                        isActive
                          ? isDark
                            ? 'bg-slate-900 border-cyan-500/50 shadow-md shadow-cyan-500/5'
                            : 'bg-white border-cyan-500 shadow-md'
                          : bgCard
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between mb-2">
                          <span className="font-mono text-xs text-slate-400">{p.project_id}</span>
                          {isActive ? (
                            <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-bold">
                              Active Workspace
                            </span>
                          ) : (
                            <button
                              onClick={() => setActiveProjectId(p.project_id)}
                              className="text-[11px] text-cyan-400 hover:underline font-medium"
                            >
                              Select
                            </button>
                          )}
                        </div>
                        <h3 className="font-bold text-sm mb-1">{p.name}</h3>
                        <p className={`text-xs ${textMuted} mb-3 leading-relaxed`}>
                          {p.description || 'Agent security and reliability workspace'}
                        </p>
                      </div>

                      <div className={`pt-3 border-t ${borderSubtle} space-y-1.5 text-xs font-mono`}>
                        <div className="flex items-center justify-between">
                          <span className={textMuted}>Tenant ID:</span>
                          <span>{p.tenant_id}</span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className={textMuted}>Rate Quota:</span>
                          <span className="text-emerald-400">{p.rate_limit_per_minute} req/min</span>
                        </div>
                        <div className="flex items-center justify-between">
                          <span className={textMuted}>Connectors:</span>
                          <span>{p.connectors.length} active</span>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* New Project Modal */}
              {showNewProjectModal && (
                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm">
                  <div className={`w-full max-w-md rounded-2xl border p-6 ${bgCard}`}>
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="font-bold text-base">Create New Workspace</h3>
                      <button
                        onClick={() => setShowNewProjectModal(false)}
                        aria-label="Close modal"
                        className={`${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`}
                      >
                        <X className="w-5 h-5" />
                      </button>
                    </div>

                    <form onSubmit={handleCreateProject} className="space-y-4 text-xs">
                      <div>
                        <label className="block font-medium mb-1">Workspace Name</label>
                        <input
                          type="text"
                          required
                          value={newProjectName}
                          onChange={(e) => setNewProjectName(e.target.value)}
                          placeholder="e.g. Fintech Payments Gate"
                          className={`w-full px-3 py-2 rounded-xl border ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>

                      <div>
                        <label className="block font-medium mb-1">Description</label>
                        <textarea
                          rows={2}
                          value={newProjectDesc}
                          onChange={(e) => setNewProjectDesc(e.target.value)}
                          placeholder="Production guardrails and drift inspection for agents"
                          className={`w-full px-3 py-2 rounded-xl border ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>

                      <div className="flex justify-end space-x-2 pt-2">
                        <button
                          type="button"
                          onClick={() => setShowNewProjectModal(false)}
                          className={`px-4 py-2 rounded-xl border ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold"
                        >
                          Create Workspace
                        </button>
                      </div>
                    </form>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* 4. API KEYS MANAGEMENT */}
          {/* ======================================================= */}
          {activeSection === 'apikeys' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-bold flex items-center space-x-2">
                    <Key className="w-5 h-5 text-cyan-400" />
                    <span>API Keys & Credentials</span>
                  </h2>
                  <p className={`text-xs ${textMuted}`}>
                    Active keys for workspace: {activeProjectId} (Stored exclusively as SHA-256 hashes)
                  </p>
                </div>
              </div>

              {/* Issue Key Form */}
              {roleCaps.canGenerateKeys && (
                <div className={`rounded-2xl border p-5 ${bgCard}`}>
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-3 font-mono">
                    Issue New Agent Access Key
                  </h3>
                  <form onSubmit={handleCreateApiKey} className="flex flex-col sm:flex-row gap-3">
                    <input
                      type="text"
                      required
                      value={newKeyName}
                      onChange={(e) => setNewKeyName(e.target.value)}
                      placeholder="e.g. LangChain Fulfillment Agent"
                      className={`flex-1 px-3 py-2 rounded-xl border text-xs font-mono ${
                        isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                      }`}
                    />
                    <button
                      type="submit"
                      className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs flex items-center justify-center space-x-1.5 shrink-0"
                    >
                      <Plus className="w-4 h-4" />
                      <span>Generate Key</span>
                    </button>
                  </form>
                </div>
              )}

              {/* Newly Created Secret Alert */}
              {newlyCreatedKey && newlyCreatedKey.token && (
                <div className="p-4 rounded-xl border bg-emerald-950/70 border-emerald-700/80 text-emerald-200 text-xs space-y-2">
                  <div className="flex items-center justify-between font-bold">
                    <span className="flex items-center space-x-1.5">
                      <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      <span>Key Issued Successfully! Copy it now:</span>
                    </span>
                    <button onClick={() => setNewlyCreatedKey(null)} className="text-emerald-400 hover:text-white">
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/90 font-mono text-cyan-300 flex items-center justify-between select-all border border-emerald-800">
                    <span className="truncate mr-2">{newlyCreatedKey.token}</span>
                    <button
                      onClick={() => copyText(newlyCreatedKey.token || '', 'new-key')}
                      className="p-1.5 rounded bg-emerald-800/80 hover:bg-emerald-700 text-white shrink-0 flex items-center space-x-1"
                    >
                      {copiedId === 'new-key' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      <span className="text-[10px]">Copy</span>
                    </button>
                  </div>
                  <p className="text-[11px] text-emerald-300/80">
                    Security notice: Plaintext tokens are never stored and cannot be retrieved again.
                    Only the SHA-256 digest is kept in the database.
                  </p>
                </div>
              )}

              {/* Existing Keys Table */}
              <div className={`rounded-2xl border p-5 ${bgCard}`}>
                <h3 className="font-bold text-sm mb-3">Active Workspace Keys</h3>
                {apiKeys.length === 0 ? (
                  <p className={`text-xs ${textMuted}`}>No active API keys found for this workspace.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left">
                      <thead>
                        <tr className={`border-b ${borderSubtle} ${textMuted} font-mono`}>
                          <th className="py-2 px-3">Name</th>
                          <th className="py-2 px-3">Prefix</th>
                          <th className="py-2 px-3">Scopes</th>
                          <th className="py-2 px-3">Status</th>
                          <th className="py-2 px-3">Last Used</th>
                          <th className="py-2 px-3">Created At</th>
                          <th className="py-2 px-3 text-center">Actions</th>
                        </tr>
                      </thead>
                      <tbody className={`divide-y ${borderSubtle} font-mono`}>
                        {apiKeys.map((k) => (
                          <tr key={k.key_id} className={isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'}>
                            <td className={`py-2.5 px-3 font-sans font-medium ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{k.name}</td>
                            <td className="py-2.5 px-3 text-cyan-500">{k.key_prefix}</td>
                            <td className="py-2.5 px-3">
                              <div className="flex flex-wrap gap-1">
                                {(k.scopes && k.scopes.length > 0 ? k.scopes : ['none']).map((sc) => (
                                  <span
                                    key={sc}
                                    className={`px-1.5 py-0.5 rounded text-[10px] border ${
                                      isDark ? 'bg-slate-800 border-slate-700 text-slate-300' : 'bg-slate-100 border-slate-300 text-slate-700'
                                    }`}
                                  >
                                    {sc}
                                  </span>
                                ))}
                              </div>
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  k.is_active
                                    ? 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                                    : 'bg-rose-500/10 text-rose-500 border border-rose-500/20'
                                }`}
                              >
                                {k.is_active ? 'ACTIVE' : 'REVOKED'}
                              </span>
                            </td>
                            <td className={`py-2.5 px-3 ${textMuted}`}>
                              {k.last_used_at ? new Date(k.last_used_at).toLocaleString() : 'Never used'}
                            </td>
                            <td className={`py-2.5 px-3 ${textMuted}`}>
                              {new Date(k.created_at).toLocaleDateString()}
                            </td>
                            <td className="py-2.5 px-3 text-center">
                              {k.is_active && roleCaps.canRotateOrRevokeKeys ? (
                                <div className="inline-flex items-center space-x-3">
                                  <button
                                    type="button"
                                    onClick={() => handleRotateApiKey(k.key_id)}
                                    className="text-cyan-500 hover:text-cyan-400 text-xs font-sans inline-flex items-center space-x-1 hover:underline"
                                  >
                                    <RotateCw className="w-3 h-3" />
                                    <span>Rotate</span>
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmRevokeKeyId(k.key_id)}
                                    className="text-rose-500 hover:text-rose-400 text-xs font-sans hover:underline"
                                  >
                                    Revoke
                                  </button>
                                </div>
                              ) : (
                                <span className={`text-[10px] ${textMuted}`}>—</span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* Integrations moved into Connect & MCP Gateway sub-tabs */}

          {/* ======================================================= */}
          {/* 6. FACTS, EVIDENCE & CONFLICTS (SUB-TABS) */}
          {/* ======================================================= */}
          {activeSection === 'facts' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className={`flex flex-wrap items-center gap-2 p-1.5 rounded-xl border w-fit ${bgSubtle} ${borderSubtle}`}>
                {([
                  { id: 'registry', label: 'Facts & Evidence' },
                  { id: 'fact_intelligence', label: 'Freshness & Radar' },
                  { id: 'conflicts', label: 'Source Conflicts' },
                ] as const).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => {
                      navigateSection('facts', {
                        replace: true,
                        subTab: tab.id === 'registry' ? undefined : tab.id,
                      });
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                      factsTab === tab.id
                        ? 'bg-emerald-500 text-slate-950 shadow-xs'
                        : isDark
                        ? 'text-slate-300 hover:bg-slate-800'
                        : 'text-slate-700 hover:bg-slate-200/70'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {factsTab === 'registry' && (
                <div className="space-y-6">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-bold flex items-center space-x-2">
                    <Database className="w-5 h-5 text-emerald-400" />
                    <span>Facts & Evidence Registry</span>
                  </h2>
                  <p className={`text-xs ${textMuted}`}>
                    Grounded facts and cryptographic evidence hashes governing agent execution preconditions
                  </p>
                </div>
                {roleCaps.canEditFactsAndEvidence && (
                  <button
                    onClick={() => setShowAddFactModal(true)}
                    className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs flex items-center space-x-1.5 shadow-xs whitespace-nowrap shrink-0"
                  >
                    <Plus className="w-4 h-4" />
                    <span>Record Fact</span>
                  </button>
                )}
              </div>

              {/* Registered Entities Registry */}
              <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
                <div className="flex items-center justify-between">
                  <h3 className="font-bold text-sm">Entity Registry</h3>
                  <span className="text-xs text-slate-400 font-mono">{entities.length} tracked entities</span>
                </div>
                {roleCaps.canEditFactsAndEvidence && (
                  <form onSubmit={handleRegisterEntity} className={`grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end text-xs p-3 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                    <div className="sm:col-span-4">
                      <label className={`block text-[11px] mb-1 ${textMuted}`}>Entity ID</label>
                      <input
                        type="text"
                        required
                        value={newEntityId}
                        onChange={(e) => setNewEntityId(e.target.value)}
                        placeholder="e.g. order:2048 or customer:acme"
                        className={`w-full px-2.5 py-1.5 rounded-lg border font-mono ${isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                      />
                    </div>
                    <div className="sm:col-span-3">
                      <label className={`block text-[11px] mb-1 ${textMuted}`}>Type</label>
                      <select
                        value={newEntityType}
                        onChange={(e) => setNewEntityType(e.target.value)}
                        className={`w-full px-2.5 py-1.5 rounded-lg border font-mono ${isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                      >
                        <option value="order">order</option>
                        <option value="customer">customer</option>
                        <option value="account">account</option>
                        <option value="resource">resource</option>
                        <option value="service">service</option>
                        <option value="agent">agent</option>
                      </select>
                    </div>
                    <div className="sm:col-span-3">
                      <label className={`block text-[11px] mb-1 ${textMuted}`}>Display Name</label>
                      <input
                        type="text"
                        value={newEntityName}
                        onChange={(e) => setNewEntityName(e.target.value)}
                        placeholder="Order #2048"
                        className={`w-full px-2.5 py-1.5 rounded-lg border ${isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                      />
                    </div>
                    <div className="sm:col-span-2">
                      <button
                        type="submit"
                        disabled={registeringEntity}
                        className="w-full py-1.5 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs whitespace-nowrap"
                      >
                        {registeringEntity ? 'Saving...' : 'Register Entity'}
                      </button>
                    </div>
                  </form>
                )}
                {entities.length > 0 && (
                  <div className="flex flex-wrap gap-2">
                    {entities.slice(0, 12).map((ent) => (
                      <span
                        key={ent.entity_id}
                        className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono ${borderSubtle} ${bgSubtle}`}
                      >
                        <strong className="text-cyan-500">{ent.entity_id}</strong> ({ent.entity_type || 'resource'}) &bull; {ent.facts_count}f / {ent.evidence_count}ev
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Facts Table */}
              <div className={`rounded-2xl border p-5 ${bgCard}`}>
                <div className="flex items-center justify-between mb-3">
                  <h3 className="font-bold text-sm">Grounded World Facts</h3>
                  <span className="text-xs text-slate-400 font-mono">{facts.length} tracked facts</span>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead>
                      <tr className={`border-b ${borderSubtle} ${textMuted} font-mono`}>
                        <th className="py-2 px-3">Entity</th>
                        <th className="py-2 px-3">Field</th>
                        <th className="py-2 px-3">Current Value</th>
                        <th className="py-2 px-3">State</th>
                        <th className="py-2 px-3">Version</th>
                        <th className="py-2 px-3">Source</th>
                        <th className="py-2 px-3 text-center">Drift Simulator</th>
                      </tr>
                    </thead>
                    <tbody className={`divide-y ${borderSubtle} font-mono`}>
                      {facts.map((f) => (
                        <tr key={`${f.entity_id}-${f.field_name}`} className={isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'}>
                          <td className={`py-2.5 px-3 font-bold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{f.entity_id}</td>
                          <td className="py-2.5 px-3 text-cyan-500">{f.field_name}</td>
                          <td className={`py-2.5 px-3 font-bold ${isDark ? 'text-emerald-300' : 'text-emerald-700'}`}>{JSON.stringify(f.value)}</td>
                          <td className="py-2.5 px-3">
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                f.state === 'VALID'
                                  ? 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                                  : f.state === 'CONFLICT' || f.state === 'STALE'
                                  ? 'bg-amber-500/10 text-amber-500 border border-amber-500/20'
                                  : f.state === 'UNKNOWN'
                                  ? 'bg-purple-500/10 text-purple-400 border border-purple-500/20'
                                  : 'bg-rose-500/10 text-rose-500 border border-rose-500/20'
                              }`}
                            >
                              {f.state}
                            </span>
                          </td>
                          <td className={`py-2.5 px-3 ${textMuted}`}>
                            <div>v{f.version}</div>
                            {f.source_sequence !== undefined && (
                              <div className="text-[10px]">seq #{f.source_sequence}</div>
                            )}
                          </td>
                          <td className={`py-2.5 px-3 font-sans ${textMuted}`}>
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <span>{f.source}</span>
                              {String(f.source || '').startsWith('partner:') && (
                                <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-400 border border-indigo-500/30 font-mono text-[10px]">
                                  Partner Exchange
                                </span>
                              )}
                            </div>
                            {f.source_event_id && (
                              <div className="text-[10px] font-mono truncate max-w-[140px]" title={f.source_event_id}>
                                {f.source_event_id}
                              </div>
                            )}
                          </td>
                          <td className="py-2.5 px-3 text-center">
                            {roleCaps.canOperateRuntime ? (
                              f.state === 'VALID' ? (
                                <button
                                  onClick={() => handleInvalidateFact(f.entity_id, f.field_name, 'refunded')}
                                  className={`px-2 py-1 rounded border text-[10px] font-sans font-semibold transition-colors ${
                                    isDark
                                      ? 'bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border-rose-500/30'
                                      : 'bg-rose-50 hover:bg-rose-100 text-rose-700 border-rose-300'
                                  }`}
                                >
                                  Invalidate (refunded)
                                </button>
                              ) : (
                                <button
                                  onClick={() => handleInvalidateFact(f.entity_id, f.field_name, 'paid')}
                                  className={`px-2 py-1 rounded border text-[10px] font-sans font-semibold transition-colors ${
                                    isDark
                                      ? 'bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border-emerald-500/30'
                                      : 'bg-emerald-50 hover:bg-emerald-100 text-emerald-700 border-emerald-300'
                                  }`}
                                >
                                  Restore (paid)
                                </button>
                              )
                            ) : (
                              <span className={`text-[10px] ${textMuted}`}>Read-only</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Evidence Registry */}
              <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <h3 className="font-bold text-sm">Minted Cryptographic Evidence Tokens</h3>
                    <p className={`text-[11px] ${textMuted}`}>
                      Upload JSON, CSV, log, or text evidence files to hash with SHA-256, redact credentials, and ground agent preconditions.
                    </p>
                  </div>
                </div>

                {roleCaps.canEditFactsAndEvidence && (
                  <div className={`p-3.5 rounded-xl border grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end text-xs ${bgSubtle} ${borderSubtle}`}>
                    <div className="sm:col-span-3">
                      <label className={`block text-[11px] mb-1 ${textMuted}`}>Entity ID</label>
                      <input
                        type="text"
                        value={evidenceFileEntity}
                        onChange={(e) => setEvidenceFileEntity(e.target.value)}
                        placeholder="e.g. order:1099"
                        className={`w-full px-2.5 py-1.5 rounded-lg border font-mono ${
                          isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                        }`}
                      />
                    </div>
                    <div className="sm:col-span-3">
                      <label className={`block text-[11px] mb-1 ${textMuted}`}>Field Name</label>
                      <input
                        type="text"
                        value={evidenceFileField}
                        onChange={(e) => setEvidenceFileField(e.target.value)}
                        placeholder="e.g. status"
                        className={`w-full px-2.5 py-1.5 rounded-lg border font-mono ${
                          isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                        }`}
                      />
                    </div>
                    <div className="sm:col-span-3 flex items-center h-8">
                      <label className="flex items-center gap-2 text-[11px] cursor-pointer">
                        <input
                          type="checkbox"
                          checked={evidenceFileRecordFact}
                          onChange={(e) => setEvidenceFileRecordFact(e.target.checked)}
                          className="rounded border-slate-600"
                        />
                        <span>Also update grounded fact</span>
                      </label>
                    </div>
                    <div className="sm:col-span-3">
                      <label className="w-full py-2 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-1.5 cursor-pointer whitespace-nowrap">
                        <Upload className="w-3.5 h-3.5" />
                        <span>{uploadingEvidenceFile ? 'Uploading...' : 'Upload Evidence File'}</span>
                        <input
                          type="file"
                          accept=".json,.csv,.log,.txt,application/json,text/plain,text/csv"
                          className="hidden"
                          disabled={uploadingEvidenceFile}
                          onChange={(e) => {
                            void handleUploadEvidenceFile(e.target.files);
                            e.target.value = '';
                          }}
                        />
                      </label>
                    </div>
                  </div>
                )}

                {evidenceList.length === 0 ? (
                  <div className={`py-6 text-center text-xs ${textMuted}`}>
                    No evidence files or sensor observations recorded in this workspace yet. Upload a file above or connect an agent.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {evidenceList.map((e) => {
                      const evStatus = e.integrity_status || (e.revoked ? 'REVOKED' : 'VALID');
                      return (
                        <div key={e.evidence_id} className={`p-3 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between text-xs font-mono ${bgSubtle} ${borderSubtle}`}>
                          <div className="space-y-0.5 mb-2 sm:mb-0">
                            <div className="flex items-center space-x-2 flex-wrap">
                              <span className="font-bold text-cyan-400">{e.evidence_id}</span>
                              <span className="text-slate-400">({e.entity_id}.{e.field_name})</span>
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                                  evStatus === 'VALID'
                                    ? 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                                    : 'bg-rose-500/10 text-rose-500 border border-rose-500/20'
                                }`}
                              >
                                {evStatus}
                              </span>
                            </div>
                            <div className={`text-[10px] font-sans ${textMuted}`}>
                              Source: {e.source} &bull; Recorded: {new Date(e.observed_at).toLocaleString()}
                              {e.revocation_reason ? ` • Revoked: ${e.revocation_reason}` : ''}
                            </div>
                          </div>
                          <div className="flex items-center space-x-2">
                            <span className="text-[10px] text-slate-400 truncate max-w-[200px]" title={e.payload_hash}>
                              SHA-256: {(e.payload_hash || '').slice(0, 16)}...
                            </span>
                            <button
                              onClick={() => copyText(e.payload_hash, e.evidence_id)}
                              className="p-1 rounded text-slate-400 hover:text-white"
                              title="Copy SHA-256"
                            >
                              {copiedId === e.evidence_id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                            </button>
                            {evStatus === 'VALID' && roleCaps.canManageSecurity &&
                              (confirmRevokeEvidenceId === e.evidence_id ? (
                                <span className="flex items-center gap-1">
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setConfirmRevokeEvidenceId(null);
                                      void handleRevokeEvidence(e.evidence_id);
                                    }}
                                    className="px-2 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white text-[10px] font-sans font-semibold"
                                  >
                                    Confirm Revoke
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmRevokeEvidenceId(null)}
                                    className="px-2 py-1 rounded border border-slate-700 text-slate-400 text-[10px] font-sans"
                                  >
                                    Cancel
                                  </button>
                                </span>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setConfirmRevokeEvidenceId(e.evidence_id)}
                                  className="px-2 py-1 rounded bg-rose-500/15 hover:bg-rose-500/25 text-rose-400 border border-rose-500/30 text-[10px] font-sans font-semibold transition-colors"
                                >
                                  Revoke
                                </button>
                              ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Causal Impact Engine & Active Causal Leases */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
                  <div className="flex items-center justify-between">
                    <h3 className="font-bold text-sm">Causal Impact Propagation Log</h3>
                    <span className={`text-xs font-mono ${textMuted}`}>{causalImpacts.length} events</span>
                  </div>
                  {causalImpacts.length === 0 ? (
                    <div className={`text-xs ${textMuted}`}>
                      No causal invalidation or fact drift impacts emitted yet.
                    </div>
                  ) : (
                    <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                      {causalImpacts.slice(0, 8).map((imp) => (
                        <div key={imp.impact_id} className={`p-2.5 rounded-xl border text-xs font-mono space-y-1 ${bgSubtle} ${borderSubtle}`}>
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-bold text-amber-400">{imp.trigger_type}</span>
                            <span className={`text-[10px] ${textMuted}`}>{imp.impact_id}</span>
                          </div>
                          <div className="text-[11px]">{imp.reason}</div>
                          <div className={`text-[10px] ${textMuted}`}>
                            Invalidated Leases: {imp.invalidated_lease_ids.length} &bull; Nodes: {imp.affected_dependency_node_ids.length}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
                  <div className="flex items-center justify-between">
                    <h3 className="font-bold text-sm">Causal Leases (dcc.v1)</h3>
                    <span className={`text-xs font-mono ${textMuted}`}>{causalLeases.length} leases</span>
                  </div>
                  {causalLeases.length === 0 ? (
                    <div className={`text-xs ${textMuted}`}>
                      No Causal Leases issued yet. Evaluating an ALLOW decision issues a short-lived signed lease.
                    </div>
                  ) : (
                    <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                      {causalLeases.slice(0, 8).map((lease) => {
                        const lid = lease.lease_id || lease.certificate_id;
                        return (
                          <div key={lid} className={`p-2.5 rounded-xl border text-xs font-mono space-y-1 ${bgSubtle} ${borderSubtle}`}>
                            <div className="flex items-center justify-between gap-2">
                              <span className="truncate font-bold text-cyan-400">{lid}</span>
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] border shrink-0 ${
                                  lease.status === 'ACTIVE' || lease.status === 'CONSUMED'
                                    ? 'border-emerald-500/30 text-emerald-400'
                                    : 'border-rose-500/30 text-rose-400'
                                }`}
                              >
                                {lease.status}
                              </span>
                            </div>
                            <div className={`text-[10px] truncate ${textMuted}`}>
                              {lease.capability} &rarr; {lease.target}
                              {lease.entity_id ? ` (${lease.entity_id})` : ''}
                            </div>
                            {lease.invalidated_reason && (
                              <div className="text-[10px] text-rose-400 truncate">
                                {lease.invalidated_reason}
                                {lease.invalidated_by_impact_id ? ` [${lease.invalidated_by_impact_id}]` : ''}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>

              {/* Add Fact Modal */}
              {showAddFactModal && (
                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm">
                  <div className={`w-full max-w-md rounded-2xl border p-6 ${bgCard}`}>
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="font-bold text-base">Record New Grounded Fact</h3>
                      <button
                        onClick={() => setShowAddFactModal(false)}
                        aria-label="Close modal"
                        className={`${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`}
                      >
                        <X className="w-5 h-5" />
                      </button>
                    </div>

                    <form onSubmit={handleCreateFact} className="space-y-3 text-xs">
                      <div>
                        <label className="block font-medium mb-1">Entity ID</label>
                        <input
                          type="text"
                          required
                          value={newFactEntity}
                          onChange={(e) => setNewFactEntity(e.target.value)}
                          placeholder="e.g. order:1099"
                          className={`w-full px-3 py-2 rounded-xl border font-mono ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>
                      <div>
                        <label className="block font-medium mb-1">Field Name</label>
                        <input
                          type="text"
                          required
                          value={newFactField}
                          onChange={(e) => setNewFactField(e.target.value)}
                          placeholder="e.g. status"
                          className={`w-full px-3 py-2 rounded-xl border font-mono ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>
                      <div>
                        <label className="block font-medium mb-1">Value</label>
                        <input
                          type="text"
                          required
                          value={newFactValue}
                          onChange={(e) => setNewFactValue(e.target.value)}
                          placeholder="e.g. paid"
                          className={`w-full px-3 py-2 rounded-xl border font-mono ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>

                      <div className="flex justify-end space-x-2 pt-2">
                        <button
                          type="button"
                          onClick={() => setShowAddFactModal(false)}
                          className={`px-4 py-2 rounded-xl border ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-semibold"
                        >
                          Save Fact
                        </button>
                      </div>
                    </form>
                  </div>
                </div>
              )}
                </div>
              )}

              {factsTab === 'fact_intelligence' && (
                <FactRadarIntelligenceView
                  isDark={isDark}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  onNotification={showNotification}
                />
              )}

              {factsTab === 'conflicts' && (
                <ConflictsView
                  conflicts={conflicts}
                  factHistory={factHistory}
                  revalidations={revalidations}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* 7. DEPENDENCIES GRAPH */}
          {/* ======================================================= */}
          {activeSection === 'dependencies' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-lg font-bold flex items-center space-x-2">
                    <GitBranch className="w-5 h-5 text-indigo-400" />
                    <span>Dependency Preconditions Graph</span>
                  </h2>
                  <p className={`text-xs ${textMuted}`}>
                    Enforcing that actions execute ONLY when fact validity preconditions are verified
                  </p>
                </div>
                {roleCaps.canEditFactsAndEvidence && (
                  <button
                    onClick={() => setShowAddDepModal(true)}
                    className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs flex items-center space-x-1.5 shadow-xs"
                  >
                    <Plus className="w-4 h-4" />
                    <span>Bind Dependency</span>
                  </button>
                )}
              </div>

              <div className={`rounded-2xl border p-5 ${bgCard}`}>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead>
                      <tr className={`border-b ${borderSubtle} ${textMuted} font-mono`}>
                        <th className="py-2 px-3">Target Capability</th>
                        <th className="py-2 px-3">Required Fact Precondition</th>
                        <th className="py-2 px-3">Max TTL</th>
                        <th className="py-2 px-3">Precondition Status</th>
                      </tr>
                    </thead>
                    <tbody className={`divide-y ${borderSubtle} font-mono`}>
                      {dependencies.map((d) => {
                        const matchingFact = facts.find(
                          (f) => f.entity_id === d.required_fact_entity && f.field_name === d.required_fact_field
                        );
                        const isSatisfied = matchingFact && matchingFact.state === 'VALID';
                        return (
                          <tr key={d.dep_id} className={isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'}>
                            <td className="py-2.5 px-3 font-bold text-cyan-500">{d.action_capability}</td>
                            <td className={`py-2.5 px-3 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                              {d.required_fact_entity}.{d.required_fact_field}
                            </td>
                            <td className={`py-2.5 px-3 ${textMuted}`}>{d.max_age_seconds}s</td>
                            <td className="py-2.5 px-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  isSatisfied
                                    ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                                    : 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                                }`}
                              >
                                {isSatisfied ? 'VALID (Action Permitted)' : 'BLOCKED (Precondition Drift)'}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Add Dep Modal */}
              {showAddDepModal && (
                <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm">
                  <div className={`w-full max-w-md rounded-2xl border p-6 ${bgCard}`}>
                    <div className="flex items-center justify-between mb-4">
                      <h3 className="font-bold text-base">Bind Dependency Precondition</h3>
                      <button
                        onClick={() => setShowAddDepModal(false)}
                        aria-label="Close modal"
                        className={`${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`}
                      >
                        <X className="w-5 h-5" />
                      </button>
                    </div>

                    <form onSubmit={handleCreateDependency} className="space-y-3 text-xs">
                      <div>
                        <label className="block font-medium mb-1">Action Capability</label>
                        <input
                          type="text"
                          required
                          value={newDepCap}
                          onChange={(e) => setNewDepCap(e.target.value)}
                          placeholder="e.g. logistics.ship"
                          className={`w-full px-3 py-2 rounded-xl border font-mono ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>
                      <div>
                        <label className="block font-medium mb-1">Required Entity</label>
                        <input
                          type="text"
                          required
                          value={newDepEntity}
                          onChange={(e) => setNewDepEntity(e.target.value)}
                          placeholder="e.g. order:1099"
                          className={`w-full px-3 py-2 rounded-xl border font-mono ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>
                      <div>
                        <label className="block font-medium mb-1">Required Field</label>
                        <input
                          type="text"
                          required
                          value={newDepField}
                          onChange={(e) => setNewDepField(e.target.value)}
                          placeholder="e.g. status"
                          className={`w-full px-3 py-2 rounded-xl border font-mono ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        />
                      </div>

                      <div className="flex justify-end space-x-2 pt-2">
                        <button
                          type="button"
                          onClick={() => setShowAddDepModal(false)}
                          className={`px-4 py-2 rounded-xl border ${
                            isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                          }`}
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold"
                        >
                          Save Dependency
                        </button>
                      </div>
                    </form>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* 8. ACTION GATE LIVE EVALUATOR */}
          {/* ======================================================= */}
          {activeSection === 'actiongate' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <h2 className="text-lg font-bold flex items-center space-x-2">
                    <ShieldCheck className="w-5 h-5 text-cyan-400" />
                    <span>Live Action Gate Console</span>
                  </h2>
                  <p className={`text-xs ${textMuted}`}>
                    Evaluate external mutations before execution against active policies, blast-radius, and drift rules
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => navigateSection('playground')}
                  className={`px-3 py-1.5 rounded-xl border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors ${
                    isDark
                      ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300 hover:bg-cyan-500/20'
                      : 'border-cyan-300 bg-cyan-50 text-cyan-800 hover:bg-cyan-100'
                  }`}
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Open Action Playground</span>
                </button>
              </div>

              {/* Interactive Form */}
              <div className={`rounded-2xl border p-5 ${bgCard}`}>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 mb-3 text-xs">
                  <div>
                    <label className="block font-medium mb-1 font-mono">Capability</label>
                    <input
                      type="text"
                      value={gateCapability}
                      onChange={(e) => setGateCapability(e.target.value)}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${
                        isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                      }`}
                    />
                  </div>
                  <div>
                    <label className="block font-medium mb-1 font-mono">Target</label>
                    <input
                      type="text"
                      value={gateTarget}
                      onChange={(e) => setGateTarget(e.target.value)}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${
                        isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                      }`}
                    />
                  </div>
                  <div>
                    <label className="block font-medium mb-1 font-mono">Severity</label>
                    <select
                      value={gateSeverity}
                      onChange={(e) => setGateSeverity(e.target.value)}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${
                        isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                      }`}
                    >
                      <option value="INFORMATIONAL">INFORMATIONAL</option>
                      <option value="STANDARD">STANDARD</option>
                      <option value="MUTATION">MUTATION</option>
                      <option value="DESTRUCTIVE">DESTRUCTIVE</option>
                    </select>
                  </div>
                </div>

                <div className="mb-4 text-xs">
                  <label className="block font-medium mb-1 font-mono">Command Payload</label>
                  <input
                    type="text"
                    value={gateCommand}
                    onChange={(e) => setGateCommand(e.target.value)}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${
                      isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                    }`}
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 mb-4 text-xs">
                  <div className="sm:col-span-9">
                    <label className="block font-medium mb-1 font-mono">Downstream HTTP Proxy Target URL (Optional)</label>
                    <input
                      type="url"
                      value={gateDownstreamUrl}
                      onChange={(e) => setGateDownstreamUrl(e.target.value)}
                      placeholder="https://api.example.com/v1/orders/dispatch (only called when decision is ALLOW)"
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${
                        isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                      }`}
                    />
                  </div>
                  <div className="sm:col-span-3">
                    <label className="block font-medium mb-1 font-mono">HTTP Method</label>
                    <select
                      value={gateDownstreamMethod}
                      onChange={(e) => setGateDownstreamMethod(e.target.value as 'POST' | 'GET' | 'PUT' | 'PATCH' | 'DELETE')}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${
                        isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'
                      }`}
                    >
                      <option value="POST">POST</option>
                      <option value="PUT">PUT</option>
                      <option value="PATCH">PATCH</option>
                      <option value="GET">GET</option>
                      <option value="DELETE">DELETE</option>
                    </select>
                  </div>
                </div>

                {/* Quick Presets */}
                <div className="flex flex-wrap gap-2 mb-4 text-[11px]">
                  <span className={`self-center ${textMuted}`}>Test Presets:</span>
                  <button
                    onClick={() => {
                      setGateCapability('logistics.ship');
                      setGateTarget('courier.fedex');
                      setGateCommand('dispatch_parcel(order_id="1099")');
                      setGateSeverity('MUTATION');
                    }}
                    className={`px-2.5 py-1 rounded-lg border font-mono ${
                      isDark ? 'bg-slate-800 border-slate-700 text-cyan-300' : 'bg-slate-100 border-slate-300'
                    }`}
                  >
                    Shipment (order:1099)
                  </button>
                  <button
                    onClick={() => {
                      setGateCapability('bash.execute');
                      setGateTarget('server.root');
                      setGateCommand('rm -rf / --no-preserve-root');
                      setGateSeverity('DESTRUCTIVE');
                    }}
                    className={`px-2.5 py-1 rounded-lg border font-mono ${
                      isDark ? 'bg-slate-800 border-slate-700 text-rose-300' : 'bg-slate-100 border-slate-300'
                    }`}
                  >
                    rm -rf / (Destructive)
                  </button>
                  <button
                    onClick={() => {
                      setGateCapability('bash.execute');
                      setGateTarget('server.systemd');
                      setGateCommand('systemctl stop production-api');
                      setGateSeverity('MUTATION');
                    }}
                    className={`px-2.5 py-1 rounded-lg border font-mono ${
                      isDark ? 'bg-slate-800 border-slate-700 text-amber-300' : 'bg-slate-100 border-slate-300'
                    }`}
                  >
                    systemctl stop (Needs Approval)
                  </button>
                </div>

                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
                  <label className="flex items-center space-x-2 text-xs cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={shadowMode}
                      onChange={(e) => setShadowMode(e.target.checked)}
                      className="rounded text-cyan-500 focus:ring-0"
                    />
                    <span className={textMuted}>
                      Observe Mode (Simulate decision without blocking execution)
                    </span>
                  </label>

                  {roleCaps.canOperateRuntime ? (
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          onClick={() => void handleEvaluateAction(false)}
                          disabled={evaluatingGate}
                          className="px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center space-x-1.5 shadow-md shadow-cyan-500/20 whitespace-nowrap shrink-0"
                        >
                          <Play className="w-4 h-4 fill-slate-950" />
                          <span>{evaluatingGate ? 'Evaluating...' : 'Evaluate Action'}</span>
                        </button>
                        <button
                          onClick={() => void handleEvaluateAction(true)}
                          disabled={evaluatingGate || !gateDownstreamUrl.trim()}
                          title={
                            !gateDownstreamUrl.trim()
                              ? 'Prerequisite: Enter a Downstream HTTP Proxy Target URL above to execute through the Gateway Proxy'
                              : 'Evaluate action and dispatch through the HTTP Gateway Proxy'
                          }
                          className={`px-4 py-2.5 rounded-xl font-bold text-xs flex items-center space-x-1.5 whitespace-nowrap shrink-0 transition-colors ${
                            gateDownstreamUrl.trim()
                              ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
                              : isDark
                              ? 'bg-slate-800 text-slate-400 border border-slate-700 cursor-not-allowed'
                              : 'bg-slate-200 text-slate-500 border border-slate-300 cursor-not-allowed'
                          }`}
                        >
                          <Zap className="w-4 h-4" />
                          <span>Execute via Gateway Proxy</span>
                        </button>
                      </div>
                      {!gateDownstreamUrl.trim() && (
                        <div className={`text-[11px] ${textMuted}`}>
                          Prerequisite for Gateway Proxy execution: enter a Downstream HTTP Proxy Target URL above.
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className={`px-3 py-1.5 rounded-lg border text-[11px] font-mono ${borderSubtle} ${textMuted}`}>
                      Read-only role ({roleCaps.label}): runtime action evaluation disabled
                    </div>
                  )}
                </div>
              </div>

              {/* Gate Result Panel */}
              {gateResult && (
                <div
                  className={`rounded-2xl border p-5 animate-in fade-in duration-200 ${
                    gateResult.decision === 'ALLOW'
                      ? isDark
                        ? 'bg-emerald-950/40 border-emerald-600/60 text-emerald-200'
                        : 'bg-emerald-50 border-emerald-300 text-emerald-900'
                      : gateResult.decision === 'BLOCK'
                      ? isDark
                        ? 'bg-rose-950/40 border-rose-600/60 text-rose-200'
                        : 'bg-rose-50 border-rose-300 text-rose-900'
                      : isDark
                        ? 'bg-amber-950/40 border-amber-600/60 text-amber-200'
                        : 'bg-amber-50 border-amber-300 text-amber-900'
                  }`}
                >
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                    <div className="flex items-center space-x-2.5">
                      <span
                        className={`px-3 py-1 rounded-lg text-xs font-mono font-bold tracking-wider ${
                          gateResult.decision === 'ALLOW'
                            ? 'bg-emerald-500 text-slate-950'
                            : gateResult.decision === 'BLOCK'
                            ? 'bg-rose-500 text-white'
                            : 'bg-amber-500 text-slate-950'
                        }`}
                      >
                        {gateResult.decision}
                      </span>
                      <span className="font-mono text-xs opacity-80">Matched: {gateResult.rule}</span>
                      {gateResult.shadowActive && (
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-mono border ${
                            isDark
                              ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                              : 'bg-amber-100 text-amber-800 border-amber-300'
                          }`}
                        >
                          OBSERVE MODE ACTIVE
                        </span>
                      )}
                    </div>

                    <div className="flex items-center space-x-2 font-mono text-xs">
                      <span>Risk Score:</span>
                      <span className="font-bold">{Number(gateResult.riskScore ?? 0).toFixed(2)} / 1.0</span>
                    </div>
                  </div>

                  <p className="text-xs leading-relaxed mb-2 font-medium">{gateResult.reason}</p>

                  {typeof gateResult.downstreamCalled === 'boolean' && (
                    <div className="text-[11px] font-mono opacity-90 mb-2">
                      Gateway Proxy Dispatch: {gateResult.downstreamCalled ? `EXECUTED downstream (HTTP ${gateResult.upstreamStatus ?? 'N/A'})` : 'PREVENTED (0 downstream requests sent)'}
                    </div>
                  )}

                  {(gateResult.leaseId || gateResult.certificateId || gateResult.actionDigest || gateResult.executionState || gateResult.receiptId || gateResult.effectVerification) && (
                    <div className="text-[11px] font-mono opacity-90 mb-2 flex flex-wrap items-center gap-x-4 gap-y-1">
                      {(gateResult.leaseId || gateResult.certificateId) && (
                        <span>Causal Lease: {gateResult.leaseId || gateResult.certificateId}</span>
                      )}
                      {gateResult.causalImpactId && (
                        <span className="text-rose-400">Impact: {gateResult.causalImpactId}</span>
                      )}
                      {gateResult.actionDigest && <span>Action Digest: {gateResult.actionDigest.slice(0, 14)}...</span>}
                      {gateResult.executionState && <span>Lifecycle: {gateResult.executionState}</span>}
                      {gateResult.effectVerification && (
                        <span
                          className={`px-1.5 py-0.5 rounded border text-[10px] ${
                            gateResult.effectVerification.status === 'VERIFIED'
                              ? 'border-emerald-500/40 text-emerald-400'
                              : gateResult.effectVerification.status === 'MISMATCH'
                                ? 'border-rose-500/40 text-rose-400'
                                : 'border-amber-500/40 text-amber-400'
                          }`}
                        >
                          Effect: {gateResult.effectVerification.status}
                        </span>
                      )}
                      {gateResult.receipt && (
                        <button
                          type="button"
                          onClick={() => setSelectedReceiptModal(gateResult.receipt!)}
                          className="px-2 py-0.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white text-[10px] font-sans font-semibold transition-colors"
                        >
                          Inspect Receipt ({gateResult.receipt.receipt_id})
                        </button>
                      )}
                    </div>
                  )}

                  {gateResult.commitVerification?.checks && gateResult.commitVerification.checks.length > 0 && (
                    <div className="mt-2 grid grid-cols-1 sm:grid-cols-3 gap-1.5 text-[10px] font-mono">
                      {gateResult.commitVerification.checks.map((chk) => (
                        <div
                          key={chk.name}
                          title={chk.detail}
                          className={`px-2 py-1 rounded border ${
                            chk.passed
                              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                              : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
                          }`}
                        >
                          {chk.passed ? 'PASS' : 'FAIL'}: {chk.name}
                        </div>
                      ))}
                    </div>
                  )}

                  {gateResult.transitions && gateResult.transitions.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1.5 text-[10px] font-mono">
                      {gateResult.transitions.map((t, idx) => (
                        <span key={`${t.to}-${idx}`} className="px-1.5 py-0.5 rounded bg-slate-950/30 border border-slate-700/40">
                          {t.from} &rarr; {t.to}
                        </span>
                      ))}
                    </div>
                  )}

                  {gateResult.remediation && (
                    <div
                      className={`text-[11px] opacity-90 p-2.5 rounded-lg border mt-2 font-mono ${
                        isDark ? 'bg-slate-950/40 border-slate-700/50' : 'bg-white/80 border-slate-300 text-slate-800'
                      }`}
                    >
                      Remediation: {gateResult.remediation}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* 9. HUMAN APPROVALS QUEUE */}
          {/* ======================================================= */}
          {activeSection === 'approvals' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div>
                <h2 className="text-lg font-bold flex items-center space-x-2">
                  <CheckSquare className="w-5 h-5 text-amber-400" />
                  <span>Human Approval Queue</span>
                </h2>
                <p className={`text-xs ${textMuted}`}>
                  High-risk or system-mutating operations awaiting authorized supervisor signature
                </p>
              </div>

              {approvals.length === 0 ? (
                <div className={`p-8 rounded-2xl border text-center ${bgCard}`}>
                  <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto mb-2" />
                  <p className="font-semibold text-sm mb-1">Queue Empty</p>
                  <p className={`text-xs ${textMuted}`}>
                    No pending approval requests. All mutations have been verified and processed.
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {approvals.map((req) => (
                    <div key={req.approval_id} className={`rounded-2xl border p-5 ${bgCard}`}>
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                        <div className="flex items-center space-x-2 font-mono text-xs">
                          <span className="font-bold text-amber-400">{req.approval_id}</span>
                          <span className="text-slate-400">Agent: {req.agent_id}</span>
                        </div>
                        <span className={`text-[11px] font-mono ${textMuted}`}>
                          {new Date(req.created_at).toLocaleString()}
                        </span>
                      </div>

                      <div className="p-3 rounded-xl bg-slate-950 font-mono text-xs text-slate-200 mb-3 border border-slate-800">
                        <code>{req.command}</code>
                      </div>

                      <p className={`text-xs ${textMuted} mb-3 leading-relaxed`}>{req.reason}</p>

                      {(req.action_digest || req.amount_usd !== undefined || req.destination || (req.fact_refs && req.fact_refs.length > 0)) && (
                        <div className={`text-[11px] font-mono ${textMuted} mb-4 p-2.5 rounded-xl border ${borderSubtle} space-y-1`}>
                          <div className="flex flex-wrap gap-x-4 gap-y-1">
                            {req.action_digest && <span>Bound Digest: {req.action_digest.slice(0, 14)}...</span>}
                            {req.amount_usd !== undefined && <span>Amount: ${req.amount_usd}</span>}
                            {req.destination && <span>Destination: {req.destination}</span>}
                            {req.expires_at && <span>Expires: {new Date(req.expires_at).toLocaleString()}</span>}
                          </div>
                          {req.fact_refs && req.fact_refs.length > 0 && (
                            <div>
                              Bound Facts: {req.fact_refs.map((f) => `${f.entity_id}.${f.field_name}@v${f.version}`).join(', ')}
                            </div>
                          )}
                          {req.invalidated_reason && (
                            <div className="text-rose-400">Invalidated: {req.invalidated_reason}</div>
                          )}
                        </div>
                      )}

                      {roleCaps.canApproveActions ? (
                        <div className="flex items-center justify-end space-x-2">
                          <button
                            onClick={() => handleResolveApproval(req.approval_id, false)}
                            className="px-4 py-2 rounded-xl bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/30 text-xs font-semibold transition-colors"
                          >
                            Reject Mutation
                          </button>
                          <button
                            onClick={() => handleResolveApproval(req.approval_id, true)}
                            className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold transition-colors shadow-xs"
                          >
                            Sign & Approve
                          </button>
                        </div>
                      ) : (
                        <div className={`text-right text-[11px] font-mono ${textMuted}`}>
                          Supervisor or Approver role required to sign or reject.
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* ======================================================= */}
          {/* 10. AUDIT LEDGER */}
          {/* ======================================================= */}
          {activeSection === 'audit' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-bold flex items-center space-x-2">
                    <Fingerprint className="w-5 h-5 text-indigo-400" />
                    <span>Cryptographic Audit Ledger</span>
                  </h2>
                  <p className={`text-xs ${textMuted}`}>
                    SHA-256 hash-chained records with Ed25519 Chain Tip Anchors to detect both individual edits and complete history rewrites
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                    <button
                    type="button"
                    onClick={handleExportAuditLedger}
                    className={`px-3.5 py-2 rounded-xl border ${borderSubtle} ${isDark ? 'hover:bg-slate-800 text-slate-300' : 'hover:bg-slate-100 text-slate-700'} font-semibold text-xs flex items-center space-x-1.5 shadow-xs shrink-0 transition-colors`}
                  >
                    <Download className="w-4 h-4 text-emerald-500" />
                    <span>Export Ledger (JSON)</span>
                  </button>
                  <button
                    onClick={handleVerifyChain}
                    disabled={verifyingChain}
                    className="px-4 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs flex items-center space-x-1.5 shadow-xs shrink-0"
                  >
                    <Fingerprint className="w-4 h-4" />
                    <span>{verifyingChain ? 'Verifying...' : 'Verify Chain Integrity'}</span>
                  </button>
                </div>
              </div>

              {/* Chain Verification Banner */}
              {chainVerify && (
                <div
                  className={`p-4 rounded-xl border flex flex-col gap-2.5 text-xs font-mono animate-in fade-in duration-200 ${
                    chainVerify.verified
                      ? isDark
                        ? 'bg-emerald-950/70 border-emerald-700 text-emerald-200'
                        : 'bg-emerald-50 border-emerald-300 text-emerald-900'
                      : isDark
                        ? 'bg-rose-950/70 border-rose-700 text-rose-200'
                        : 'bg-rose-50 border-rose-300 text-rose-900'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex items-start space-x-2">
                      {chainVerify.verified ? (
                        <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0 mt-0.5" />
                      ) : (
                        <AlertTriangle className="w-5 h-5 text-rose-500 shrink-0 mt-0.5" />
                      )}
                      <div className="space-y-1">
                        <div className="font-bold">
                          {chainVerify.verified
                            ? `Cryptographic hash chain verified (${chainVerify.total_records} tenant records)`
                            : chainVerify.history_rewrite_detected
                              ? 'Full-history rewrite or forged anchor detected in audit ledger!'
                              : 'Tampering detected in audit chain links!'}
                        </div>
                        <div className="text-[10px] opacity-85">
                          Latest Hash: {chainVerify.latest_hash} &bull; Algorithm: {chainVerify.algorithm}
                        </div>
                      </div>
                    </div>
                    <button
                      onClick={() => setChainVerify(null)}
                      className={`${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`}
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>
                  {chainVerify.history_rewrite_protection && (
                    <div className="pt-2 border-t border-current/20 space-y-1.5 text-[11px]">
                      <div className="flex flex-wrap gap-2">
                        <span className="px-2 py-0.5 rounded border border-current/30">
                          Single-Record Edit Detection: {chainVerify.history_rewrite_protection.protected_against_single_record_edit ? 'ACTIVE' : 'FAILED'}
                        </span>
                        <span className="px-2 py-0.5 rounded border border-current/30">
                          Full-History Rewrite Protection (Ed25519 Anchor): {chainVerify.history_rewrite_protection.protected_against_complete_history_rewrite ? 'VERIFIED' : 'UNANCHORED / FAILED'}
                        </span>
                        <span className="px-2 py-0.5 rounded border border-current/30">
                          Database Append-Only Triggers: {chainVerify.history_rewrite_protection.postgres_append_only_triggers ? 'ENFORCED' : 'STANDALONE MODE'}
                        </span>
                      </div>
                      <p className="font-sans text-[11px] opacity-85 leading-relaxed">
                        {chainVerify.history_rewrite_protection.trust_boundary
                          .replace(/\bSupabase\s+PostgreSQL\b/gi, 'Cloud Database')
                          .replace(/\bPostgreSQL\b/gi, 'Database')
                          .replace(/\blocal\s+JSON\s+storage\b/gi, 'standalone storage')}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {/* Audit Table */}
              <div className={`rounded-2xl border p-5 ${bgCard}`}>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead>
                      <tr className={`border-b ${borderSubtle} ${textMuted} font-mono`}>
                        <th className="py-2 px-3">Verdict</th>
                        <th className="py-2 px-3">Action Hash (SHA-256)</th>
                        <th className="py-2 px-3">Previous Hash</th>
                        <th className="py-2 px-3">Execution Status</th>
                        <th className="py-2 px-3">Timestamp</th>
                      </tr>
                    </thead>
                    <tbody className={`divide-y ${borderSubtle} font-mono`}>
                      {audits.map((rec) => (
                        <tr key={rec.audit_id} className={isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'}>
                          <td className="py-2.5 px-3">
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                rec.verdict.decision === 'ALLOW'
                                  ? 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                                  : rec.verdict.decision === 'BLOCK'
                                  ? 'bg-rose-500/10 text-rose-500 border border-rose-500/20'
                                  : 'bg-amber-500/10 text-amber-500 border border-amber-500/20'
                              }`}
                            >
                              {rec.verdict.decision}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-cyan-500" title={rec.action_hash}>
                            {(rec.action_hash || '').slice(0, 16)}...
                          </td>
                          <td className={`py-2.5 px-3 ${textMuted}`} title={rec.previous_hash}>
                            {(rec.previous_hash || '').slice(0, 16)}...
                          </td>
                          <td className={`py-2.5 px-3 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>{rec.execution_status}</td>
                          <td className={`py-2.5 px-3 ${textMuted}`}>
                            {new Date(rec.recorded_at).toLocaleTimeString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ======================================================= */}
          {/* 12. DIAGNOSTICS & SYSTEM HEALTH */}
          {/* ======================================================= */}
          {activeSection === 'diagnostics' && (
            <div className="space-y-6 animate-in fade-in duration-200">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h2 className="text-lg font-bold flex items-center space-x-2">
                    <Cpu className="w-5 h-5 text-cyan-400" />
                    <span>Diagnostics & System Health</span>
                  </h2>
                  <p className={`text-xs ${textMuted}`}>
                    Core engine metrics, canonical persistence status, scenario verification matrix, and live connector probes
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => void handleTestConnectors()}
                  disabled={testingConnectors}
                  className="px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-bold text-xs flex items-center space-x-1.5 shadow-md shadow-cyan-500/20 shrink-0"
                >
                  <RefreshCw className={`w-4 h-4 ${testingConnectors ? 'animate-spin' : ''}`} />
                  <span>{testingConnectors ? 'Running Live Probes...' : 'Run Live Connectivity Check'}</span>
                </button>
              </div>

              {/* Internal Diagnostic Metrics Grid */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono">
                <div className={`p-4 rounded-xl border ${bgCard}`}>
                  <div className={textMuted}>Scenario Suite Status</div>
                  <div className="text-xl font-bold text-emerald-400 mt-1">
                    {scenarioReport
                      ? `${scenarioReport.passed} / ${scenarioReport.total} PASS`
                      : `${scenarios.length} Scenarios Ready`}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-0.5">Live Scenario Verification</div>
                </div>
                <div className={`p-4 rounded-xl border ${bgCard}`}>
                  <div className={textMuted}>Storage Engine</div>
                  <div className="text-xl font-bold text-cyan-500 mt-1">
                    {systemStatus?.database
                      ? systemStatus.database
                          .replace(/\bSupabase\s+PostgreSQL\b/gi, 'Cloud Database')
                          .replace(/\bPostgreSQL\b/gi, 'Cloud Database')
                          .replace(/\bLocal\s+JSON\s+Store\b/gi, 'Standalone Store')
                      : 'Pending'}
                  </div>
                  <div className={`text-[10px] mt-0.5 ${textMuted}`}>
                    {systemStatus?.schema_version ? `Schema v${systemStatus.schema_version} active` : 'Persistence active'}
                  </div>
                </div>
                <div className={`p-4 rounded-xl border ${bgCard}`}>
                  <div className={textMuted}>Zero-Bypass Policy</div>
                  <div className="text-xl font-bold text-emerald-500 mt-1">ENFORCED</div>
                  <div className={`text-[10px] mt-0.5 ${textMuted}`}>Execution adapter gate</div>
                </div>
                <div className={`p-4 rounded-xl border ${bgCard}`}>
                  <div className={textMuted}>Audit Algorithm</div>
                  <div className="text-xl font-bold text-indigo-500 mt-1">SHA-256</div>
                  <div className={`text-[10px] mt-0.5 ${textMuted}`}>Cryptographic chain</div>
                </div>
              </div>

              {/* Connectors Health & Status */}
              <div className={`rounded-2xl border p-5 ${bgCard}`}>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                  <h3 className="font-bold text-sm">Connectors & Execution Adapters</h3>
                  <span className={`text-[11px] font-mono ${textMuted}`}>
                    Shows live status across connected workspace services and integrations
                  </span>
                </div>
                <div className="space-y-3">
                  {connectors.map((c) => {
                    const badgeClass =
                      c.status === 'CONNECTED'
                        ? 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                        : c.status === 'CONFIGURED'
                        ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20'
                        : c.status === 'NOT_TESTED'
                        ? 'bg-indigo-500/10 text-indigo-400 border border-indigo-500/20'
                        : 'bg-amber-500/10 text-amber-500 border border-amber-500/20';
                    const cleanProviderText = (val: string) =>
                      val
                        .replace(/\bSupabase\s+PostgreSQL\b/gi, 'Cloud Database')
                        .replace(/\bPostgreSQL\b/gi, 'Cloud Database')
                        .replace(/\bSupabase\s+Auth\b/gi, 'Workspace Identity')
                        .replace(/\bSupabase\b/gi, 'Cloud Provider')
                        .replace(/\bsupabase_postgres\b/gi, 'primary_database')
                        .replace(/\bsupabase_auth\b/gi, 'identity_service');
                    return (
                      <div key={c.connector_id} className={`p-4 rounded-xl border ${bgSubtle} ${borderSubtle} text-xs`}>
                        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-2">
                          <div className="flex items-center space-x-2">
                            <span className="font-bold text-sm">{cleanProviderText(c.name)}</span>
                            <span className={`font-mono text-xs ${textMuted}`}>({cleanProviderText(c.connector_id)})</span>
                          </div>
                          <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${badgeClass}`}>
                            {c.status}
                          </span>
                        </div>
                        <p className={`text-xs ${textMuted} mb-2 leading-relaxed`}>{cleanProviderText(c.description)}</p>
                        {c.check_detail && (
                          <div className={`text-[11px] font-mono mb-3 px-2.5 py-1.5 rounded-lg border ${borderSubtle} ${isDark ? 'bg-slate-900/70 text-slate-300' : 'bg-white text-slate-700'}`}>
                            Probe Detail: {cleanProviderText(c.check_detail)}
                            {c.checked_at ? ` • Checked: ${new Date(c.checked_at).toLocaleTimeString()}` : ''}
                          </div>
                        )}
                        <div className="flex flex-wrap gap-2 text-[10px] font-mono">
                          <span className={`px-2 py-0.5 rounded border ${isDark ? 'bg-slate-900 border-slate-700 text-slate-300' : 'bg-white border-slate-300 text-slate-700'}`}>
                            Conditional Precondition Check: {c.supports_conditional_writes ? 'Supported' : 'No'}
                          </span>
                          <span className={`px-2 py-0.5 rounded border ${isDark ? 'bg-slate-900 border-slate-700 text-slate-300' : 'bg-white border-slate-300 text-slate-700'}`}>
                            Compensation: {c.supports_compensation ? 'Supported' : 'No'}
                          </span>
                          <span className={`px-2 py-0.5 rounded border ${isDark ? 'bg-slate-900 border-slate-700 text-slate-300' : 'bg-white border-slate-300 text-slate-700'}`}>
                            Latency: {c.latency_ms === null || c.latency_ms === undefined ? 'Not Tested' : `${c.latency_ms}ms`}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          )}

          {activeSection === 'budgets' && (
            <BudgetGuardView
              budgets={budgets}
              onRefresh={fetchAssuranceData}
              tenantId={currentUser.tenantId}
              apiFetch={authFetch}
              isDark={isDark}
              bgCard={bgCard}
              bgSubtle={bgSubtle}
              textMuted={textMuted}
              borderSubtle={borderSubtle}
            />
          )}

          {/* ======================================================= */}
          {/* ASSURANCE MODULES */}
          {/* ======================================================= */}
          {activeSection === 'contracts' && (
            <div className="space-y-4">
              <div className={`flex flex-wrap items-center gap-2 p-1.5 rounded-xl border w-fit ${bgSubtle} ${borderSubtle}`}>
                {([
                  { id: 'contracts', label: 'Action Safety Contracts' },
                  { id: 'mandates', label: 'Mandates & Invariants' },
                  { id: 'delegations', label: 'Multi-Hop Delegations' },
                ] as const).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => {
                      navigateSection('contracts', {
                        replace: true,
                        subTab: tab.id === 'contracts' ? undefined : tab.id,
                      });
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                      contractsTab === tab.id
                        ? 'bg-cyan-500 text-slate-950 shadow-xs'
                        : isDark
                        ? 'text-slate-300 hover:bg-slate-800'
                        : 'text-slate-700 hover:bg-slate-200/70'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {contractsTab === 'contracts' && (
                <ContractsView
                  contracts={contracts}
                  executions={contractExecutions}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}

              {contractsTab === 'mandates' && (
                <MandatesView
                  mandates={mandates}
                  invariants={invariants}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}

              {contractsTab === 'delegations' && (
                <DelegationsView
                  delegations={delegations}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}
            </div>
          )}

          {activeSection === 'evaluations' && (
            <div className="space-y-4">
              <div className={`flex flex-wrap items-center gap-2 p-1.5 rounded-xl border w-fit ${bgSubtle} ${borderSubtle}`}>
                {([
                  { id: 'evaluations', label: 'Impact Evaluations' },
                  { id: 'skills', label: 'Skill Trust Registry' },
                ] as const).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => {
                      navigateSection('evaluations', {
                        replace: true,
                        subTab: tab.id === 'evaluations' ? undefined : tab.id,
                      });
                    }}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                      evaluationsTab === tab.id
                        ? 'bg-cyan-500 text-slate-950 shadow-xs'
                        : isDark
                        ? 'text-slate-300 hover:bg-slate-800'
                        : 'text-slate-700 hover:bg-slate-200/70'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {evaluationsTab === 'evaluations' && (
                <EvaluationsView
                  receipts={skillReceipts}
                  skills={skills}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}

              {evaluationsTab === 'skills' && (
                <SkillsRegistryView
                  skills={skills}
                  onRefresh={fetchAssuranceData}
                  tenantId={currentUser.tenantId}
                  apiFetch={authFetch}
                  isDark={isDark}
                  bgCard={bgCard}
                  bgSubtle={bgSubtle}
                  textMuted={textMuted}
                  borderSubtle={borderSubtle}
                />
              )}
            </div>
          )}

          {activeSection === 'incidents' && (
            <IncidentsView
              incidents={incidents}
              correctionPacks={correctionPacks}
              replayPacks={replayPacks}
              onRefresh={fetchAssuranceData}
              tenantId={currentUser.tenantId}
              apiFetch={authFetch}
              isDark={isDark}
              bgCard={bgCard}
              bgSubtle={bgSubtle}
              textMuted={textMuted}
              borderSubtle={borderSubtle}
            />
          )}

          {activeSection === 'simulator' && (
            <PreflightSimulatorView
              isDark={isDark}
              tenantId={currentUser.tenantId}
              userRole={currentUser.role}
              apiFetch={authFetch}
              agents={agents}
              onNotification={showNotification}
              onPolicyPromoted={() => {
                fetchAssuranceData();
                navigateSection('policystudio');
              }}
            />
          )}

          {activeSection === 'killswitch' && (
            <KillSwitchBreakerView
              isDark={isDark}
              tenantId={currentUser.tenantId}
              userRole={currentUser.role}
              apiFetch={authFetch}
              agents={agents}
              onNotification={showNotification}
              onRefreshAgents={() => {
                fetchAgents();
                fetchAssuranceData();
              }}
            />
          )}

          {activeSection === 'policystudio' && (
            <PolicyStudioCiView
              isDark={isDark}
              tenantId={currentUser.tenantId}
              userRole={currentUser.role}
              apiFetch={authFetch}
              agents={agents}
              onNotification={showNotification}
            />
          )}

          {/* TrustVerifier, FactRadar, and ToolMcpRuntime moved into primary sub-tabs */}

          {activeSection === 'secure_runtime' && (
            <SecureRuntimeProtectionView
              isDark={isDark}
              tenantId={currentUser.tenantId}
              apiFetch={authFetch}
              agents={agents}
              onNotification={showNotification}
            />
          )}

          {activeSection === 'developer_ecosystem' && (
            <DeveloperEcosystemView
              isDark={isDark}
              tenantId={currentUser.tenantId}
              apiFetch={authFetch}
              initialDoctorReport={publicDoctorReport}
              onNotification={showNotification}
              onNavigateSection={(sec) => {
                const map: Record<string, NavSection> = {
                  overview: 'overview',
                  ecosystem: 'developer_ecosystem',
                  developer_ecosystem: 'developer_ecosystem',
                  connect_agent: 'connect_agent',
                  contracts: 'contracts',
                  facts: 'facts',
                  actiongate: 'actiongate',
                  gate: 'actiongate',
                  policies: 'policystudio',
                  policystudio: 'policystudio',
                  mcp_gateway: 'tool_mcp_gateway',
                  tool_mcp_gateway: 'tool_mcp_gateway',
                  dependencies: 'dependencies',
                  trustverifier: 'trustverifier',
                  organizations: 'organizations',
                  team: 'organizations',
                  projects: 'projects',
                  receipts: 'receipts',
                  billing: 'billing',
                };
                navigateSection(map[sec] || (sec as NavSection));
              }}
            />
          )}

          {activeSection === 'billing' && (
            <BillingPricingView
              isDark={isDark}
              tenantId={currentUser.tenantId}
              userRole={currentUser.role}
              apiFetch={authFetch}
              onNotification={showNotification}
              onEntitlementsUpdated={setEntitlements}
              checkoutReturnNotice={checkoutReturnNotice}
              onDismissCheckoutNotice={() => {
                setCheckoutReturnNotice(null);
                if (typeof window !== 'undefined' && window.history?.replaceState) {
                  try {
                    const url = new URL(window.location.href);
                    url.searchParams.delete('checkout');
                    url.searchParams.delete('plan');
                    window.history.replaceState({}, '', `${url.pathname}${url.search}${url.hash}`);
                  } catch {
                    window.history.replaceState({}, '', `${window.location.pathname}?section=billing`);
                  }
                }
              }}
            />
          )}

          {activeSection === 'organizations' && (
            <OrganizationsTeamView
              isDark={isDark}
              bgCard={bgCard}
              bgSubtle={bgSubtle}
              textMuted={textMuted}
              borderSubtle={borderSubtle}
              tenantId={currentUser.tenantId}
              userRole={currentUser.role}
              apiFetch={authFetch}
              onNotification={showNotification}
              onTenantSwitched={(newToken, newTenantId) => {
                resetTenantWorkspaceState();
                setCurrentUser((prev) => ({
                  ...prev,
                  tenantId: newTenantId,
                  sessionToken: newToken,
                }));
              }}
            />
          )}

          {activeSection === 'replay' && (
            <ReplayRecoveryView
              isDark={isDark}
              bgCard={bgCard}
              bgSubtle={bgSubtle}
              textMuted={textMuted}
              borderSubtle={borderSubtle}
              tenantId={currentUser.tenantId}
              userRole={currentUser.role}
              apiFetch={authFetch}
              onNotification={showNotification}
              receipts={receipts}
              contractExecutions={contractExecutions}
              onRefresh={() => {
                fetchReceipts();
                fetchAssuranceData();
                fetchAudits();
              }}
            />
          )}

          {activeSection === 'settings' && (
            <WorkspaceSettingsView
              isDark={isDark}
              bgCard={bgCard}
              bgSubtle={bgSubtle}
              textMuted={textMuted}
              borderSubtle={borderSubtle}
              tenantId={currentUser.tenantId}
              userRole={currentUser.role}
              apiFetch={authFetch}
              onNotification={showNotification}
            />
          )}

          {activeSection === 'playground' && (
            <ActionPlaygroundView
              isDark={isDark}
              isAuthenticated={true}
              apiFetch={authFetch}
              initialShareToken={playgroundShareToken}
              initialScenario={pendingPlaygroundScenario}
              onConvertToLiveSuccess={(sec) => {
                setPendingPlaygroundScenario(null);
                void fetchFacts();
                void fetchDependencies();
                navigateSection(sec);
              }}
              onNotification={showNotification}
            />
          )}

          {activeSection === 'github_impact' && (
            <GitHubChangeImpactView
              isDark={isDark}
              apiFetch={authFetch}
              initialShareToken={publicImpactShareToken}
              isSandboxMode={isSandboxMode}
              onNavigateSection={(sec) => navigateSection(sec)}
              onNotification={showNotification}
            />
          )}

          {activeSection === 'causal_room' && (
            <CausalRoomView
              isDark={isDark}
              apiFetch={authFetch}
              initialRoomId={publicRoomParams?.roomId}
              initialRoomToken={publicRoomParams?.token}
              onNavigateSection={(sec) => navigateSection(sec)}
              onNotification={showNotification}
            />
          )}
            </React.Suspense>
          )}
        </main>
      </div>

      {/* ------------------------------------------------------- */}
      {/* Decision Receipt Modal (Cryptographic Verification Proof) */}
      {/* ------------------------------------------------------- */}
      {selectedReceiptModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className={`w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-2xl border p-6 space-y-4 ${bgCard}`}>
            {/* Header */}
            <div className={`flex items-start justify-between pb-3 border-b ${borderSubtle}`}>
              <div>
                <div className="flex items-center space-x-2.5">
                  <FileCheck className="w-5 h-5 text-indigo-500" />
                  <h3 className="font-bold text-base font-mono">CCK DECISION RECEIPT</h3>
                  <span
                    className={`px-2 py-0.5 rounded font-mono font-bold text-[10px] ${
                      selectedReceiptModal.status === 'ALLOW'
                        ? 'bg-emerald-500/10 text-emerald-500 border border-emerald-500/20'
                        : selectedReceiptModal.status === 'BLOCK'
                        ? 'bg-rose-500/10 text-rose-500 border border-rose-500/20'
                        : 'bg-amber-500/10 text-amber-500 border border-amber-500/20'
                    }`}
                  >
                    {selectedReceiptModal.status}
                  </span>
                </div>
                <div className="text-[11px] font-mono text-cyan-500 mt-0.5">
                  ID: {selectedReceiptModal.receipt_id} &bull; Timestamp: {selectedReceiptModal.timestamp}
                </div>
              </div>
              <button
                onClick={() => setSelectedReceiptModal(null)}
                aria-label="Close modal"
                className={`p-1 rounded-lg ${textMuted} ${isDark ? 'hover:text-white hover:bg-slate-800' : 'hover:text-slate-900 hover:bg-slate-100'}`}
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Redaction Status Banner */}
            <div className={`p-3 rounded-xl border flex flex-wrap items-center justify-between gap-2 text-xs ${bgSubtle} ${borderSubtle}`}>
              <div className="flex items-center space-x-2">
                <Lock className="w-4 h-4 text-amber-500 shrink-0" />
                <span>
                  <strong>Server-Enforced Redaction Active:</strong> Sensitive credentials, tokens, and secrets are automatically masked in all receipt responses.
                </span>
              </div>
              <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-500 border border-emerald-500/20 text-[10px] font-mono font-semibold">
                MASKED
              </span>
            </div>

            {/* Meta Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                <div className={`text-[10px] font-mono ${textMuted} uppercase`}>Protected Action</div>
                <div className={`font-mono font-semibold mt-0.5 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                  {selectedReceiptModal.action?.capability || 'action.evaluate'} &rarr; {selectedReceiptModal.action?.target || 'resource'}
                </div>
                <div className={`text-[11px] font-mono ${textMuted} mt-1 truncate`}>
                  Command: {selectedReceiptModal.action?.command || 'N/A'}
                </div>
              </div>

              <div className={`p-3 rounded-xl border ${bgSubtle} ${borderSubtle}`}>
                <div className={`text-[10px] font-mono ${textMuted} uppercase`}>Entity & Agent</div>
                <div className={`font-mono font-semibold mt-0.5 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                  {selectedReceiptModal.entity_id || 'N/A'}
                </div>
                <div className={`text-[11px] font-mono ${textMuted} mt-1`}>
                  Agent: {selectedReceiptModal.agent_id || 'N/A'} | Risk: {selectedReceiptModal.verdict?.risk_score ?? 0}
                </div>
              </div>
            </div>

            {/* Verdict Explanation */}
            <div className={`p-3.5 rounded-xl border text-xs ${isDark ? 'border-slate-700 bg-slate-950' : 'border-slate-200 bg-slate-50'}`}>
              <div className={`text-[10px] font-mono uppercase mb-1 ${textMuted}`}>Gate Verdict Reasoning</div>
              <p className={`font-mono leading-relaxed ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>
                {selectedReceiptModal.verdict?.reasoning || 'Decision evaluated against active CCK policies.'}
              </p>
              {selectedReceiptModal.verdict?.remediation_suggestions && selectedReceiptModal.verdict.remediation_suggestions.length > 0 && (
                <div className="mt-2 text-amber-500 font-mono text-[11px]">
                  &bull; Remediation: {selectedReceiptModal.verdict.remediation_suggestions[0]}
                </div>
              )}
            </div>

            {/* Observed Facts Snapshot */}
            <div className={`p-3 rounded-xl border text-xs font-mono ${isDark ? 'border-slate-800 bg-slate-950/70' : 'border-slate-200 bg-slate-50'}`}>
              <div className={`text-[10px] uppercase mb-1 ${textMuted}`}>Observed Facts Snapshot</div>
              <pre className={`text-[11px] overflow-x-auto m-0 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                {JSON.stringify(selectedReceiptModal.relevant_facts || [], null, 2)}
              </pre>
            </div>

            {/* Tamper-Evident SHA-256 Ledger Reference */}
            <div className={`p-3 rounded-xl border text-xs font-mono space-y-1 ${isDark ? 'border-indigo-900/50 bg-indigo-950/20' : 'border-indigo-200 bg-indigo-50/70'}`}>
              <div className="text-[10px] uppercase text-indigo-500 font-bold">Cryptographic Audit Chain Reference</div>
              <div className={`text-[11px] truncate ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                Action Hash: {selectedReceiptModal.audit_ref?.action_hash || 'Pending'}
              </div>
              <div className={`text-[11px] truncate ${textMuted}`}>
                Previous Hash: {selectedReceiptModal.audit_ref?.previous_hash || 'GENESIS'}
              </div>
              <div className="text-[10px] text-emerald-500 pt-1">
                &bull; Immutable SHA-256 Hash Chain Verified
              </div>
            </div>

            <ReceiptCausalChainPanel
              receipt={selectedReceiptModal}
              isDark={isDark}
              bgSubtle={bgSubtle}
              borderSubtle={borderSubtle}
              textMuted={textMuted}
              authFetch={authFetch}
              onNotification={showNotification}
            />

            {/* Verifiable Proof Links (Selective Disclosure) */}
            <div className={`p-3.5 rounded-xl border space-y-3 text-xs ${bgSubtle} ${borderSubtle}`}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-bold flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-cyan-500" />
                  <span>Verifiable Proof Links (Selective Disclosure)</span>
                </div>
                <span className={`text-[11px] font-mono ${textMuted}`}>{receiptProofLinks.length} issued</span>
              </div>

              {roleCaps.canManageSecurity && (
                <>
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <select
                      value={proofPreset}
                      onChange={(e) => setProofPreset(e.target.value as 'MINIMAL_AUDITOR' | 'PARTNER_COMPLIANCE' | 'FULL_REDACTED')}
                      className={`px-2.5 py-1.5 rounded-lg border font-mono ${isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                    >
                      <option value="MINIMAL_AUDITOR">MINIMAL_AUDITOR</option>
                      <option value="PARTNER_COMPLIANCE">PARTNER_COMPLIANCE</option>
                      <option value="FULL_REDACTED">FULL_REDACTED</option>
                    </select>
                    <input
                      type="password"
                      placeholder="Optional passcode"
                      value={proofPasscode}
                      onChange={(e) => setProofPasscode(e.target.value)}
                      className={`px-2.5 py-1.5 rounded-lg border font-mono ${isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                    />
                    <input
                      type="number"
                      min={1}
                      placeholder="Max views (optional)"
                      value={proofMaxViews}
                      onChange={(e) => setProofMaxViews(e.target.value)}
                      className={`px-2.5 py-1.5 rounded-lg border font-mono ${isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                    />
                  </div>

                  <button
                    type="button"
                    disabled={mintingProofLink}
                    onClick={async () => {
                      const id = selectedReceiptModal.receipt_id;
                      setMintingProofLink(true);
                      try {
                        const maxV = Number(proofMaxViews);
                        const res = await authFetch(`/api/v1/receipts/${encodeURIComponent(id)}/proof-links`, {
                          method: 'POST',
                          body: JSON.stringify({
                            disclosure_preset: proofPreset,
                            ...(proofPasscode.trim() ? { passcode: proofPasscode.trim() } : {}),
                            ...(Number.isFinite(maxV) && maxV > 0 ? { max_views: Math.floor(maxV) } : {}),
                          }),
                        });
                        const data = await res.json().catch(() => ({}));
                        if (!res.ok || !data.proof_url) {
                          showNotification(data.detail || data.error || 'Failed to mint Proof Link', 'error');
                          return;
                        }
                        const fullUrl = `${window.location.origin}${data.proof_url}`;
                        setLastMintedProofUrl(fullUrl);
                        setProofPasscode('');
                        setProofMaxViews('');
                        await copyText(fullUrl, 'verifiable-proof-link');
                        showNotification('Verifiable Proof Link minted & copied to clipboard!', 'success');
                        const listRes = await authFetch(`/api/v1/receipts/${encodeURIComponent(id)}/proof-links`);
                        if (listRes.ok) {
                          const listData = await listRes.json().catch(() => []);
                          if (Array.isArray(listData)) setReceiptProofLinks(listData);
                        }
                      } catch {
                        showNotification('Network error while minting Verifiable Proof Link.', 'error');
                      } finally {
                        setMintingProofLink(false);
                      }
                    }}
                    className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"
                  >
                    {mintingProofLink ? 'Minting Proof Link...' : 'Mint Selective-Disclosure Proof Link'}
                  </button>
                </>
              )}

              {lastMintedProofUrl && (
                <div className="p-2 rounded bg-slate-950 border border-cyan-500/40 font-mono text-[11px] text-cyan-300 break-all">
                  {lastMintedProofUrl}
                </div>
              )}

              {receiptProofLinks.length > 0 && (
                <div className="space-y-1 max-h-28 overflow-y-auto font-mono text-[10px]">
                  {receiptProofLinks.map((pl) => (
                    <div key={pl.proof_id} className="flex items-center justify-between gap-2">
                      <span className="truncate">
                        {pl.proof_id} · {pl.disclosure_preset} · views: {pl.views_count}{pl.max_views ? `/${pl.max_views}` : ''} · {pl.revoked ? 'REVOKED' : 'ACTIVE'}
                      </span>
                      {!pl.revoked && roleCaps.canManageSecurity && (
                        <button
                          type="button"
                          onClick={async () => {
                            const r = await authFetch(`/api/v1/proof-links/${encodeURIComponent(pl.proof_id)}/revoke`, {
                              method: 'POST',
                              body: JSON.stringify({ reason: 'Revoked from receipt modal' }),
                            });
                            if (r.ok) {
                              showNotification(`Revoked Proof Link ${pl.proof_id}`, 'info');
                              const lr = await authFetch(`/api/v1/receipts/${encodeURIComponent(selectedReceiptModal.receipt_id)}/proof-links`);
                              if (lr.ok) setReceiptProofLinks(await lr.json().catch(() => []));
                            }
                          }}
                          className="text-rose-400 hover:underline shrink-0"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Action Buttons */}
            <div className={`flex flex-wrap items-center justify-between gap-2 pt-2 border-t ${borderSubtle}`}>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleExportReceipt(selectedReceiptModal.receipt_id, 'html')}
                  className="px-3 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs flex items-center space-x-1.5 transition-colors"
                >
                  <Printer className="w-3.5 h-3.5" />
                  <span>Printable HTML / PDF</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleExportReceipt(selectedReceiptModal.receipt_id, 'json')}
                  className={`px-3 py-2 rounded-xl border ${borderSubtle} ${isDark ? 'hover:bg-slate-800 text-slate-300' : 'hover:bg-slate-100 text-slate-700'} font-semibold text-xs flex items-center space-x-1.5 transition-colors`}
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export JSON</span>
                </button>

                <button
                  type="button"
                  disabled={sharingReceiptId === selectedReceiptModal.receipt_id}
                  onClick={async () => {
                    const id = selectedReceiptModal.receipt_id;
                    setSharingReceiptId(id);
                    try {
                      const res = await authFetch(`/api/v1/receipts/${encodeURIComponent(id)}/share`, {
                        method: 'POST',
                        body: JSON.stringify({}),
                      });
                      const data = await res.json().catch(() => ({}));
                      if (!res.ok || !data?.share_path) {
                        showNotification(data?.detail || data?.error || 'Could not generate verification link.', 'error');
                        return;
                      }
                      const shareUrl = `${window.location.origin}${data.share_path}`;
                      await copyText(shareUrl, 'receipt-share-link');
                      showNotification('Verified receipt share link copied to clipboard!', 'success');
                    } catch {
                      showNotification('Failed to mint receipt verification link.', 'error');
                    } finally {
                      setSharingReceiptId(null);
                    }
                  }}
                  className={`px-3 py-2 rounded-xl border ${borderSubtle} ${isDark ? 'hover:bg-slate-800 text-slate-300' : 'hover:bg-slate-100 text-slate-700'} font-semibold text-xs flex items-center space-x-1.5 transition-colors disabled:opacity-50`}
                >
                  <Share2 className="w-3.5 h-3.5 text-cyan-500" />
                  <span>
                    {sharingReceiptId === selectedReceiptModal.receipt_id
                      ? 'Generating...'
                      : copiedId === 'receipt-share-link'
                      ? 'Copied Link!'
                      : 'Share Link'}
                  </span>
                </button>
              </div>

              <button
                onClick={() => setSelectedReceiptModal(null)}
                className={`px-4 py-2 rounded-xl text-xs font-semibold ${isDark ? 'bg-slate-800 hover:bg-slate-700 text-slate-300' : 'bg-slate-100 hover:bg-slate-200 text-slate-700'}`}
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ------------------------------------------------------- */}
      {/* Connect New Agent Modal                                 */}
      {/* ------------------------------------------------------- */}
      {/* ------------------------------------------------------- */}
      {/* 4-Step Connect Your AI Agent Onboarding Wizard           */}
      {/* ------------------------------------------------------- */}
      {showConnectAgentModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-md animate-in fade-in duration-200">
          <div className={`w-full max-w-2xl rounded-2xl border p-6 space-y-5 shadow-2xl ${bgCard}`}>
            {/* Header */}
            <div className={`flex items-center justify-between pb-3 border-b ${borderSubtle}`}>
              <div className="flex items-center space-x-2">
                <Bot className="w-5 h-5 text-cyan-500" />
                <h3 className={`font-bold text-base ${isDark ? 'text-slate-100' : 'text-slate-900'}`}>Connect Your AI Agent</h3>
              </div>
              <button
                onClick={() => {
                  setShowConnectAgentModal(false);
                  setOnboardingStep(1);
                }}
                aria-label="Close modal"
                className={`${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`}
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Stepper Progress Bar */}
            <div className="grid grid-cols-4 gap-2 text-[11px] font-mono">
              <div className={`p-2 rounded-lg border text-center transition-colors ${onboardingStep >= 1 ? (isDark ? 'border-cyan-500/50 bg-cyan-950/30 text-cyan-300' : 'border-cyan-300 bg-cyan-50 text-cyan-800 font-semibold') : `${borderSubtle} ${bgSubtle} ${textMuted}`}`}>
                1. Register
              </div>
              <div className={`p-2 rounded-lg border text-center transition-colors ${onboardingStep >= 2 ? (isDark ? 'border-cyan-500/50 bg-cyan-950/30 text-cyan-300' : 'border-cyan-300 bg-cyan-50 text-cyan-800 font-semibold') : `${borderSubtle} ${bgSubtle} ${textMuted}`}`}>
                2. Credentials
              </div>
              <div className={`p-2 rounded-lg border text-center transition-colors ${onboardingStep >= 3 ? (isDark ? 'border-cyan-500/50 bg-cyan-950/30 text-cyan-300' : 'border-cyan-300 bg-cyan-50 text-cyan-800 font-semibold') : `${borderSubtle} ${bgSubtle} ${textMuted}`}`}>
                3. Integrate
              </div>
              <div className={`p-2 rounded-lg border text-center transition-colors ${onboardingStep >= 4 ? (isDark ? 'border-cyan-500/50 bg-cyan-950/30 text-cyan-300' : 'border-cyan-300 bg-cyan-50 text-cyan-800 font-semibold') : `${borderSubtle} ${bgSubtle} ${textMuted}`}`}>
                4. Verify Live
              </div>
            </div>

            {/* Step 1: Agent Registration Form */}
            {onboardingStep === 1 && (
              <form onSubmit={handleConnectAgent} className="space-y-4 text-xs">
                <div>
                  <label className="block font-medium mb-1">Agent Name</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. OrderFulfillmentBot or RefundSupervisor"
                    value={newAgentForm.name}
                    onChange={(e) => setNewAgentForm({ ...newAgentForm, name: e.target.value })}
                    className={`w-full px-3 py-2 rounded-xl border ${isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'}`}
                  />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block font-medium mb-1">Agent Framework</label>
                    <select
                      value={newAgentForm.framework}
                      onChange={(e) => setNewAgentForm({ ...newAgentForm, framework: e.target.value })}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'}`}
                    >
                      <option value="langgraph">LangGraph (Python)</option>
                      <option value="openai">OpenAI Agents SDK</option>
                      <option value="crewai">CrewAI (Python)</option>
                      <option value="mcp">MCP (Model Context Protocol)</option>
                      <option value="custom_http">TypeScript SDK / REST API</option>
                    </select>
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Guardrail Enforcement</label>
                    <select
                      value={newAgentForm.guardrail_mode}
                      onChange={(e) => setNewAgentForm({ ...newAgentForm, guardrail_mode: e.target.value as 'ENFORCE_AND_BLOCK' | 'REQUIRE_APPROVAL' | 'OBSERVE_ONLY' })}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'}`}
                    >
                      <option value="ENFORCE_AND_BLOCK">ENFORCE &amp; BLOCK (Strict Fail-Closed)</option>
                      <option value="REQUIRE_APPROVAL">REQUIRE APPROVAL (Human-in-the-Loop)</option>
                      <option value="OBSERVE_ONLY">OBSERVE ONLY (Shadow Mode)</option>
                    </select>
                  </div>
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block font-medium mb-1">Target Capability</label>
                    <input
                      type="text"
                      required
                      placeholder="e.g. logistics.ship or orders.refund"
                      value={newAgentForm.target_capability}
                      onChange={(e) => setNewAgentForm({ ...newAgentForm, target_capability: e.target.value })}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'}`}
                    />
                  </div>
                  <div>
                    <label className="block font-medium mb-1">Target Resource</label>
                    <input
                      type="text"
                      required
                      placeholder="e.g. order:cust_01 or courier.fedex"
                      value={newAgentForm.target_resource}
                      onChange={(e) => setNewAgentForm({ ...newAgentForm, target_resource: e.target.value })}
                      className={`w-full px-3 py-2 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'}`}
                    />
                  </div>
                </div>

                <div>
                  <label className="block font-medium mb-1">Freshness TTL Tolerance (seconds)</label>
                  <input
                    type="number"
                    min="5"
                    max="86400"
                    value={newAgentForm.freshness_ttl_seconds}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      setNewAgentForm({ ...newAgentForm, freshness_ttl_seconds: Number.isFinite(val) ? val : 300 });
                    }}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700' : 'bg-slate-100 border-slate-300'}`}
                  />
                  <p className="text-[10px] text-slate-400 mt-1">Actions relying on evidence older than this TTL will be rejected with a REVALIDATE verdict.</p>
                </div>

                <div className="pt-2 flex justify-end space-x-2">
                  <button
                    type="button"
                    onClick={() => setShowConnectAgentModal(false)}
                    className={`px-4 py-2 rounded-xl text-xs font-medium ${
                      isDark ? 'bg-slate-800 text-slate-300 hover:bg-slate-700' : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                    }`}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shadow-md shadow-cyan-500/20"
                  >
                    Generate Agent &amp; Credentials &rarr;
                  </button>
                </div>
              </form>
            )}

            {/* Step 2: Secret API Key Generation Display */}
            {onboardingStep === 2 && agentCredentials && registeredAgent && (
              <div className="space-y-4 text-xs">
                <div
                  className={`p-3 rounded-xl border space-y-1 ${
                    isDark
                      ? 'bg-amber-950/40 border-amber-500/40 text-amber-200'
                      : 'bg-amber-50 border-amber-300 text-amber-900'
                  }`}
                >
                  <div className="flex items-center space-x-2 font-bold">
                    <AlertTriangle className="w-4 h-4 text-amber-500" />
                    <span>Save Your Secret API Key Now</span>
                  </div>
                  <p className="text-[11px] leading-relaxed">
                    This raw project-scoped API key will <strong>never be shown again</strong>. Store it in your agent’s secure environment secrets.
                  </p>
                </div>

                <div
                  className={`p-4 rounded-xl border space-y-3 font-mono ${
                    isDark ? 'border-slate-700 bg-slate-900/80' : 'border-slate-200 bg-slate-50'
                  }`}
                >
                  <div className={`flex items-center justify-between text-[11px] ${textMuted}`}>
                    <span>Agent ID: <strong className={isDark ? 'text-slate-200' : 'text-slate-900'}>{registeredAgent.agent_id}</strong></span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] border ${
                        isDark
                          ? 'bg-amber-500/10 text-amber-400 border-amber-500/20'
                          : 'bg-amber-50 text-amber-800 border-amber-300'
                      }`}
                    >
                      STATUS: {registeredAgent.status}
                    </span>
                  </div>

                  <div>
                    <div className={`text-[10px] mb-1 ${textMuted}`}>AGENT API SECRET KEY</div>
                    <div className="flex items-center justify-between bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                      <span className="text-emerald-400 break-all text-xs font-semibold select-all">
                        {agentCredentials.api_key}
                      </span>
                      <button
                        onClick={() => copyText(agentCredentials.api_key, 'api-key-copy')}
                        className="ml-3 shrink-0 px-2.5 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs flex items-center space-x-1"
                      >
                        {copiedId === 'api-key-copy' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                        <span>{copiedId === 'api-key-copy' ? 'Copied' : 'Copy'}</span>
                      </button>
                    </div>
                  </div>

                  <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 text-[11px] text-slate-300">
                    <span className="text-cyan-400"># Set environment variable</span>
                    <br />
                    export CCK_API_KEY="{agentCredentials.api_key}"
                    <br />
                    export CCK_BASE_URL="{liveOrigin}"
                  </div>
                </div>

                <div className="flex justify-between items-center pt-2">
                  <button
                    onClick={() => setOnboardingStep(1)}
                    className={`px-3 py-2 rounded-xl text-xs ${textMuted} ${isDark ? 'hover:text-slate-200' : 'hover:text-slate-900'}`}
                  >
                    &larr; Back
                  </button>
                  <button
                    onClick={() => setOnboardingStep(3)}
                    className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shadow-md shadow-cyan-500/20"
                  >
                    Next: Integration Code &rarr;
                  </button>
                </div>
              </div>
            )}

            {/* Step 3: Framework Integration Code */}
            {onboardingStep === 3 && registeredAgent && agentCredentials && (
              <div className="space-y-4 text-xs">
                {/* Framework Selector Tabs */}
                <div className={`flex flex-wrap gap-1 border-b pb-2 ${borderSubtle}`}>
                  {(['langgraph', 'openai', 'crewai', 'mcp', 'custom_http'] as const).map((fw) => (
                    <button
                      key={fw}
                      onClick={() => setIntegrationFramework(fw)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-mono transition-colors ${
                        integrationFramework === fw
                          ? isDark
                            ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 font-bold'
                            : 'bg-cyan-50 text-cyan-800 border border-cyan-300 font-bold'
                          : `${textMuted} ${isDark ? 'hover:text-slate-200' : 'hover:text-slate-900'}`
                      }`}
                    >
                      {fw === 'langgraph' ? 'LangGraph' : fw === 'openai' ? 'OpenAI SDK' : fw === 'crewai' ? 'CrewAI' : fw === 'mcp' ? 'MCP Protocol' : 'TypeScript SDK'}
                    </button>
                  ))}
                </div>

                <div className="relative rounded-xl border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300 space-y-2 overflow-x-auto">
                  <button
                    onClick={() => {
                      const codeEl = document.getElementById('framework-code-block');
                      if (codeEl?.textContent) copyText(codeEl.textContent, 'code-block-copy');
                    }}
                    className="absolute top-2 right-2 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-[10px] flex items-center space-x-1"
                  >
                    {copiedId === 'code-block-copy' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedId === 'code-block-copy' ? 'Copied' : 'Copy Code'}</span>
                  </button>

                  <pre id="framework-code-block" className="whitespace-pre-wrap leading-relaxed">
{integrationFramework === 'langgraph' && `# 1. Install local workspace SDK (zero external PyPI dependency)
pip install -e ./packages/cck-python-sdk

import os
from cck_sdk import CCKClient, AgentAction, AgentIdentity, with_cck_guard

# 2. Connect client with your minted secret key
cck = CCKClient(
    base_url=os.getenv("CCK_BASE_URL", "${liveOrigin}"),
    api_key="${agentCredentials.api_key}",
)

# 3. Guard tool execution before mutating real world resources
def protected_shipping_tool(order_id: str):
    action = AgentAction(
        agent=AgentIdentity(agent_id="${registeredAgent.agent_id}", name="${registeredAgent.name}"),
        session_id="session-langgraph-001",
        capability="${registeredAgent.target_capability}",
        target="${registeredAgent.target_resource}",
        parameters={"order_id": order_id},
    )
    # Fail-closed wrapper: throws CCKActionBlockedError if fact is stale or invalid!
    return with_cck_guard(cck, action, lambda: print(f"Dispatched order {order_id}"))`}

{integrationFramework === 'openai' && `# 1. Install local workspace SDK (+ optional openai package)
pip install -e ./packages/cck-python-sdk

import os
from cck_sdk import CCKClient
from cck_sdk.openai import CCKOpenAIGuard

cck = CCKClient(base_url=os.getenv("CCK_BASE_URL", "${liveOrigin}"), api_key="${agentCredentials.api_key}")
guard = CCKOpenAIGuard(cck, agent_id="${registeredAgent.agent_id}")

# 2. Wrap tool handler call
result = guard.execute_tool_call(
    tool_call_id="call_99",
    function_name="${registeredAgent.target_capability}",
    arguments={"target": "${registeredAgent.target_resource}"},
    handler=lambda args: print("Action executed safely!")
)`}

{integrationFramework === 'crewai' && `# 1. Install local workspace SDK
pip install -e ./packages/cck-python-sdk

import os
from cck_sdk import CCKClient, AgentAction, AgentIdentity, cck_protect

cck = CCKClient(base_url=os.getenv("CCK_BASE_URL", "${liveOrigin}"), api_key="${agentCredentials.api_key}")

@cck_protect(cck, lambda order_id: AgentAction(
    agent=AgentIdentity(agent_id="${registeredAgent.agent_id}", name="${registeredAgent.name}"),
    session_id="crewai-job",
    capability="${registeredAgent.target_capability}",
    target="${registeredAgent.target_resource}",
))
def run_crew_tool(order_id: str):
    return f"Shipped order {order_id}"`}

{integrationFramework === 'mcp' && `// Connect via Streamable HTTP MCP endpoint (${liveOrigin}/mcp):
POST /mcp
Headers: {
  "Authorization": "Bearer ${agentCredentials.api_key}",
  "MCP-Protocol-Version": "2025-03-26"
}

Payload:
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "cck_evaluate_action",
    "arguments": {
      "capability": "${registeredAgent.target_capability}",
      "target": "${registeredAgent.target_resource}"
    }
  }
}`}

{integrationFramework === 'custom_http' && `// 1. Local workspace TypeScript SDK (packages/cck-ts-sdk/dist/index.js)
import { CCKClient, withCCKGuard } from './packages/cck-ts-sdk/dist/index.js';

const cck = new CCKClient({
  baseUrl: '${liveOrigin}',
  apiKey: '${agentCredentials.api_key}',
});

// Guard tool execution
await withCCKGuard(
  {
    client: cck,
    action: {
      session_id: 'session-ts-01',
      agent: { agent_id: '${registeredAgent.agent_id}', name: '${registeredAgent.name}' },
      capability: '${registeredAgent.target_capability}',
      target: '${registeredAgent.target_resource}',
    },
  },
  async () => {
    // Protected tool logic
    return await mutateExternalSystem();
  }
);`}
                  </pre>
                </div>

                <div className="flex justify-between items-center pt-2">
                  <button
                    onClick={() => setOnboardingStep(2)}
                    className={`px-3 py-2 rounded-xl text-xs ${textMuted} ${isDark ? 'hover:text-slate-200' : 'hover:text-slate-900'}`}
                  >
                    &larr; Back
                  </button>
                  <button
                    onClick={() => setOnboardingStep(4)}
                    className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shadow-md shadow-cyan-500/20"
                  >
                    Next: Verify Live Connection &rarr;
                  </button>
                </div>
              </div>
            )}

            {/* Step 4: Live Authenticated Verification */}
            {onboardingStep === 4 && registeredAgent && agentCredentials && (
              <div className="space-y-4 text-xs">
                <div
                  className={`p-4 rounded-xl border space-y-3 ${
                    isDark ? 'border-slate-700 bg-slate-900/60' : 'border-slate-200 bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <div>
                      <h4 className={`font-bold text-sm ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{registeredAgent.name}</h4>
                      <p className={`font-mono text-[11px] ${textMuted}`}>Agent ID: {registeredAgent.agent_id}</p>
                    </div>
                    <span
                      className={`px-2.5 py-1 rounded text-xs font-mono font-bold border ${
                        registeredAgent.status === 'CONNECTED'
                          ? isDark
                            ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40'
                            : 'bg-emerald-50 text-emerald-700 border-emerald-300'
                          : isDark
                            ? 'bg-amber-500/20 text-amber-400 border-amber-500/40'
                            : 'bg-amber-50 text-amber-800 border-amber-300'
                      }`}
                    >
                      {registeredAgent.status}
                    </span>
                  </div>

                  <div className={`text-[11px] leading-relaxed ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                    {registeredAgent.status === 'CONNECTED' ? (
                      <div className="flex items-center space-x-2 text-emerald-500 font-semibold">
                        <CheckCircle2 className="w-5 h-5 shrink-0" />
                        <span>Authenticated connection verified! Real-time heartbeat active.</span>
                      </div>
                    ) : (
                      <div className="space-y-1">
                        <p>To ensure zero fake connections, CCK marks newly registered agents as <strong>DISCONNECTED</strong> until an authenticated heartbeat request is verified with the secret bearer token.</p>
                      </div>
                    )}
                  </div>

                  {heartbeatPayload && (
                    <div className="p-2.5 rounded-lg bg-slate-950 font-mono text-[10px] text-slate-300 border border-slate-800">
                      <div className="text-slate-400 mb-0.5">HEARTBEAT RESPONSE:</div>
                      <pre className="whitespace-pre-wrap">{JSON.stringify(heartbeatPayload, null, 2)}</pre>
                    </div>
                  )}
                </div>

                <div className="flex justify-between items-center pt-2">
                  <button
                    onClick={() => setOnboardingStep(3)}
                    className={`px-3 py-2 rounded-xl text-xs ${textMuted} ${isDark ? 'hover:text-slate-200' : 'hover:text-slate-900'}`}
                  >
                    &larr; Back
                  </button>

                  <div className="flex items-center space-x-2">
                    {registeredAgent.status !== 'CONNECTED' ? (
                      <button
                        onClick={handleVerifyAgentHeartbeat}
                        disabled={verifyingHeartbeat}
                        className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shadow-md shadow-cyan-500/20 flex items-center space-x-1.5 disabled:opacity-50"
                      >
                        {verifyingHeartbeat ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Zap className="w-3.5 h-3.5" />}
                        <span>{verifyingHeartbeat ? 'Verifying Key...' : 'Test Live Heartbeat'}</span>
                      </button>
                    ) : (
                      <button
                        onClick={() => {
                          setShowConnectAgentModal(false);
                          setOnboardingStep(1);
                        }}
                        className="px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs shadow-md shadow-emerald-500/20"
                      >
                        Done &mdash; View in Agent Fleet
                      </button>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ------------------------------------------------------- */}
      {/* Supabase Customer Authentication & Profile Modal        */}
      {/* ------------------------------------------------------- */}
      {showAuthModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className={`w-full max-w-sm max-h-[90vh] overflow-y-auto rounded-2xl border p-6 space-y-4 ${bgCard}`}>
            <div className={`flex items-center justify-between pb-2 border-b ${borderSubtle}`}>
              <div className="flex items-center space-x-2">
                <Users className="w-5 h-5 text-cyan-500" />
                <h3 className={`font-bold text-base ${isDark ? 'text-slate-100' : 'text-slate-900'}`}>
                  {isAuthenticated
                    ? 'Account & Workspace Profile'
                    : authMode === 'register'
                      ? 'Create a New Account'
                      : authMode === 'confirm_email'
                        ? 'Confirm Your Email'
                        : authMode === 'forgot'
                          ? 'Reset Your Password'
                          : authMode === 'reset'
                            ? 'Set New Password'
                            : 'Sign In to Your Account'}
                </h3>
              </div>
              <button
                onClick={() => setShowAuthModal(false)}
                aria-label="Close modal"
                className={`${textMuted} ${isDark ? 'hover:text-white' : 'hover:text-slate-900'}`}
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Profile View if signed in */}
            {isAuthenticated && currentUser.userId ? (
              <div className="space-y-4 text-xs">
                <div
                  className={`p-4 rounded-xl border space-y-2 ${
                    isDark ? 'border-slate-700 bg-slate-900/60' : 'border-slate-200 bg-slate-50'
                  }`}
                >
                  <div className="flex items-center space-x-3">
                    <div
                      className={`w-10 h-10 rounded-full flex items-center justify-center font-bold text-sm border ${
                        isDark
                          ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-300'
                          : 'bg-cyan-50 border-cyan-300 text-cyan-700'
                      }`}
                    >
                      {(currentUser.displayName || 'U').charAt(0).toUpperCase()}
                    </div>
                    <div>
                      <div className={`font-bold text-sm ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{currentUser.displayName}</div>
                      <div className={`font-mono text-[11px] ${textMuted}`}>{currentUser.username}</div>
                    </div>
                  </div>

                  <div className={`pt-2 border-t space-y-1 font-mono text-[11px] ${borderSubtle}`}>
                    <div className={`flex justify-between ${textMuted}`}>
                      <span>Tenant ID:</span>
                      <span className={`font-semibold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{currentUser.tenantId}</span>
                    </div>
                    <div className={`flex justify-between ${textMuted}`}>
                      <span>Role:</span>
                      <span className="text-cyan-500 font-semibold">{currentUser.role.toUpperCase()}</span>
                    </div>
                    <div className={`flex justify-between ${textMuted}`}>
                      <span>Auth Provider:</span>
                      <span className="text-emerald-500 font-semibold uppercase">{currentUser.authProvider || 'password'}</span>
                    </div>
                    {currentUser.sessionExpiresAt && (
                      <div className={`flex justify-between ${textMuted}`}>
                        <span>Session Expires:</span>
                        <span className={currentUser.authProvider === 'sandbox' ? 'text-amber-400 font-semibold' : ''}>
                          {new Date(currentUser.sessionExpiresAt).toLocaleString()}
                        </span>
                      </div>
                    )}
                  </div>
                </div>

                <form onSubmit={handleSaveAccountProfile} className="space-y-2">
                  <label className={`block font-medium ${textMuted}`}>Display name</label>
                  <input
                    value={profileDisplayName}
                    onChange={(e) => setProfileDisplayName(e.target.value)}
                    maxLength={80}
                    aria-label="Display name"
                    className={`w-full px-3 py-2 rounded-lg border font-sans ${isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                  />
                  <label className={`block font-medium ${textMuted}`}>Email</label>
                  <input
                    type="email"
                    value={profileEmail}
                    onChange={(e) => setProfileEmail(e.target.value)}
                    maxLength={254}
                    aria-label="Email"
                    className={`w-full px-3 py-2 rounded-lg border font-mono ${isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                  />
                  <button
                    type="submit"
                    disabled={profileSaving}
                    className="w-full py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-bold"
                  >
                    {profileSaving ? 'Saving...' : 'Save Profile'}
                  </button>
                </form>

                {(currentUser.authProvider === 'password' || currentUser.authProvider === 'supabase') && (
                  <form onSubmit={handleChangePassword} className={`space-y-2 pt-3 border-t ${borderSubtle}`}>
                    {currentUser.authProvider === 'password' && (
                      <>
                        <label className={`block font-medium ${textMuted}`}>Current password</label>
                        <div className="relative">
                          <input
                            type={showCurrentPassword ? 'text' : 'password'}
                            value={passwordChange.currentPassword}
                            onChange={(e) => setPasswordChange((prev) => ({ ...prev, currentPassword: e.target.value }))}
                            minLength={1}
                            autoComplete="current-password"
                            className={`w-full px-3 py-2 pr-10 rounded-lg border ${isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                          />
                          <button
                            type="button"
                            onClick={() => setShowCurrentPassword((prev) => !prev)}
                            aria-label={showCurrentPassword ? 'Hide current password' : 'Show current password'}
                            aria-pressed={showCurrentPassword}
                            className={`absolute inset-y-0 right-0 px-3 flex items-center transition-colors ${isDark ? 'text-slate-400 hover:text-slate-200' : 'text-slate-500 hover:text-slate-800'}`}
                          >
                            {showCurrentPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                          </button>
                        </div>
                      </>
                    )}
                    <label className={`block font-medium ${textMuted}`}>New password (15–128 characters)</label>
                    <div className="relative">
                      <input
                        type={showNewPassword ? 'text' : 'password'}
                        value={passwordChange.newPassword}
                        onChange={(e) => setPasswordChange((prev) => ({ ...prev, newPassword: e.target.value }))}
                        minLength={15}
                        maxLength={128}
                        autoComplete="new-password"
                        className={`w-full px-3 py-2 pr-10 rounded-lg border ${isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'}`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowNewPassword((prev) => !prev)}
                        aria-label={showNewPassword ? 'Hide new password' : 'Show new password'}
                        aria-pressed={showNewPassword}
                        className={`absolute inset-y-0 right-0 px-3 flex items-center transition-colors ${isDark ? 'text-slate-400 hover:text-slate-200' : 'text-slate-500 hover:text-slate-800'}`}
                      >
                        {showNewPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                    <button
                      type="submit"
                      disabled={passwordChanging}
                      className={`w-full py-2 rounded-lg border font-bold disabled:opacity-50 ${
                        isDark
                          ? 'border-amber-500/40 bg-amber-950/30 hover:bg-amber-950/50 text-amber-200'
                          : 'border-amber-300 bg-amber-50 hover:bg-amber-100 text-amber-800'
                      }`}
                    >
                      {passwordChanging ? 'Changing...' : 'Change Password'}
                    </button>
                  </form>
                )}

                {['org_owner', 'supervisor', 'admin', 'security_admin', 'auditor'].includes(currentUser.role) && (
                  <div className={`space-y-2 pt-3 border-t ${borderSubtle}`}>
                    <div className={`font-bold ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>Organization members</div>
                    {tenantMembers.length === 0 ? (
                      <div className={textMuted}>No tenant members loaded.</div>
                    ) : (
                      tenantMembers.map((member) => (
                        <div key={member.user_id} className={`p-2 rounded-lg border flex flex-col gap-2 ${isDark ? 'border-slate-700 bg-slate-950' : 'border-slate-200 bg-white'}`}>
                          <div className="flex items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-semibold truncate">{member.display_name}</div>
                              <div className={`text-[10px] font-mono truncate ${textMuted}`}>{member.username}</div>
                            </div>
                            {member.is_current_user && (
                              <span
                                className={`text-[10px] px-1.5 py-0.5 rounded font-semibold ${
                                  isDark ? 'bg-cyan-950 text-cyan-300' : 'bg-cyan-100 text-cyan-800'
                                }`}
                              >
                                YOU
                              </span>
                            )}
                          </div>
                          {!member.is_current_user && ['org_owner', 'admin', 'supervisor'].includes(currentUser.role) ? (
                            <div className="flex gap-2">
                              <select
                                aria-label={`Role for ${member.display_name}`}
                                value={member.role}
                                onChange={(e) => void handleUpdateMemberRole(member.user_id, e.target.value)}
                                className={`flex-1 px-2 py-1 rounded border text-xs ${isDark ? 'bg-slate-900 border-slate-700 text-slate-200' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                              >
                                {(currentUser.role === 'org_owner' || member.role === 'org_owner') && (
                                  <option value="org_owner">Org Owner</option>
                                )}
                                <option value="supervisor">Supervisor</option>
                                <option value="security_admin">Security Admin</option>
                                <option value="approver">Approver</option>
                                <option value="developer">Developer</option>
                                <option value="operator">Operator</option>
                                <option value="billing_admin">Billing Admin</option>
                                <option value="auditor">Auditor</option>
                                <option value="viewer">Viewer</option>
                                <option value="agent_principal">Agent Principal</option>
                              </select>
                              <button
                                type="button"
                                onClick={() => void handleRemoveMember(member.user_id)}
                                className={`px-2 py-1 rounded border text-xs font-medium ${
                                  confirmRemoveMemberId === member.user_id
                                    ? 'border-rose-500 bg-rose-600 text-white'
                                    : isDark
                                    ? 'border-rose-500/40 text-rose-300 hover:bg-rose-950/40'
                                    : 'border-rose-300 bg-rose-50 text-rose-700 hover:bg-rose-100'
                                }`}
                              >
                                {confirmRemoveMemberId === member.user_id ? 'Confirm?' : 'Remove'}
                              </button>
                              {confirmRemoveMemberId === member.user_id && (
                                <button
                                  type="button"
                                  onClick={() => setConfirmRemoveMemberId(null)}
                                  className={`px-2 py-1 rounded border text-xs ${isDark ? 'border-slate-700 text-slate-300' : 'border-slate-300 text-slate-700'}`}
                                >
                                  Cancel
                                </button>
                              )}
                            </div>
                          ) : !member.is_current_user ? (
                            <div className={`text-[10px] font-mono uppercase ${textMuted}`}>
                              Role: {member.role}
                            </div>
                          ) : null}
                        </div>
                      ))
                    )}
                  </div>
                )}

                {currentUser.authProvider === 'sandbox' && (
                  <div className="space-y-3 pt-2 border-t border-amber-500/30">
                    <form
                      onSubmit={handleConvertSandbox}
                      className={`p-3 rounded-xl border space-y-2 ${
                        isDark ? 'bg-amber-950/20 border-amber-500/30' : 'bg-amber-50 border-amber-300'
                      }`}
                    >
                      <div className="font-bold text-amber-400 text-xs">
                        Save Sandbox Workspace to Email Account
                      </div>
                      <p className={`text-[11px] leading-relaxed ${textMuted}`}>
                        Convert this temporary sandbox into a persistent account without losing your projects, facts, policies, or agents.
                      </p>
                      {sandboxConvertForm.error && (
                        <div className="p-2 rounded-lg border border-rose-500/40 bg-rose-950/40 text-rose-300 text-[11px]">
                          {sandboxConvertForm.error}
                        </div>
                      )}
                      <input
                        type="text"
                        placeholder="Display name (optional)"
                        value={sandboxConvertForm.displayName}
                        onChange={(e) => setSandboxConvertForm((prev) => ({ ...prev, displayName: e.target.value }))}
                        maxLength={80}
                        aria-label="Sandbox convert display name"
                        className={`w-full px-3 py-1.5 rounded-lg border text-xs ${
                          isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                        }`}
                      />
                      <input
                        type="email"
                        required
                        placeholder="Work email (e.g. you@company.com)"
                        value={sandboxConvertForm.email}
                        onChange={(e) => setSandboxConvertForm((prev) => ({ ...prev, email: e.target.value }))}
                        aria-label="Sandbox convert email"
                        className={`w-full px-3 py-1.5 rounded-lg border font-mono text-xs ${
                          isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                        }`}
                      />
                      <input
                        type="password"
                        required
                        minLength={15}
                        maxLength={128}
                        placeholder="Password (15+ characters)"
                        value={sandboxConvertForm.password}
                        onChange={(e) => setSandboxConvertForm((prev) => ({ ...prev, password: e.target.value }))}
                        aria-label="Sandbox convert password"
                        className={`w-full px-3 py-1.5 rounded-lg border text-xs ${
                          isDark ? 'bg-slate-950 border-slate-700 text-slate-100' : 'bg-white border-slate-300 text-slate-900'
                        }`}
                      />
                      <button
                        type="submit"
                        disabled={sandboxConvertForm.converting}
                        className="w-full py-2 rounded-lg bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 font-bold text-xs"
                      >
                        {sandboxConvertForm.converting ? 'Saving Sandbox Workspace...' : 'Save Sandbox to Persistent Account'}
                      </button>
                    </form>

                    <button
                      type="button"
                      disabled={authLoading}
                      onClick={() => {
                        void handleSignOutUser().then(() => {
                          setAuthError(null);
                          setConfirmationNotice(null);
                          setAuthMode('register');
                          window.setTimeout(() => {
                            document.getElementById('auth-portal')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                          }, 120);
                        });
                      }}
                      className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center space-x-2 transition-colors disabled:opacity-50"
                    >
                      <Users className="w-4 h-4" />
                      <span>Switch to Persistent Email Account</span>
                    </button>
                  </div>
                )}

                <button
                  type="button"
                  onClick={() => void handleSignOutUser()}
                  className={`w-full py-2.5 rounded-xl border font-semibold text-xs flex items-center justify-center space-x-2 transition-colors ${
                    isDark
                      ? 'border-rose-500/40 bg-rose-950/30 hover:bg-rose-950/50 text-rose-300'
                      : 'border-rose-300 bg-rose-50 hover:bg-rose-100 text-rose-700'
                  }`}
                >
                  <LogOut className="w-4 h-4" />
                  <span>Sign Out</span>
                </button>
              </div>
            ) : (
              <div className="space-y-4 text-xs">
                <p className={`text-[11px] leading-relaxed ${textMuted}`}>
                  {authMode === 'confirm_email'
                    ? 'Open the verification link in your inbox to activate your CCK workspace.'
                    : authMode === 'forgot'
                      ? 'Enter your account email to receive password reset instructions.'
                      : authMode === 'register'
                        ? 'Create a persistent workspace with organizations, projects, and role-based access control.'
                        : 'Sign in with your email and password to manage workspaces, projects, and connected agents.'}
                </p>

                {authError && (
                  <div className={`p-2.5 rounded-xl border text-[11px] space-y-2 ${
                    isDark ? 'bg-rose-950/40 border-rose-500/40 text-rose-300' : 'bg-rose-50 border-rose-300 text-rose-800'
                  }`}>
                    <div className="flex items-start gap-2">
                      <AlertTriangle className={`w-4 h-4 shrink-0 mt-0.5 ${isDark ? 'text-rose-400' : 'text-rose-600'}`} />
                      <span>{authError}</span>
                    </div>
                    {pendingConfirmationEmail && authMode === 'login' && (
                      <button
                        type="button"
                        disabled={resendingConfirmation}
                        onClick={() => void handleResendConfirmation(pendingConfirmationEmail)}
                        className={`font-semibold underline disabled:opacity-50 ${
                          isDark ? 'text-cyan-400 hover:text-cyan-300' : 'text-cyan-700 hover:text-cyan-800'
                        }`}
                      >
                        {resendingConfirmation ? 'Resending confirmation email...' : `Resend confirmation email to ${pendingConfirmationEmail}`}
                      </button>
                    )}
                  </div>
                )}

                {confirmationNotice && authMode !== 'confirm_email' && (
                  <div className={`p-2.5 rounded-xl border text-[11px] ${
                    isDark ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300' : 'bg-emerald-50 border-emerald-300 text-emerald-800'
                  }`}>
                    {confirmationNotice}
                  </div>
                )}

                {authMode === 'confirm_email' ? (
                  <div className="space-y-3 text-xs">
                    <div className={`p-3.5 rounded-xl border space-y-2 ${isDark ? 'border-cyan-500/30 bg-cyan-950/20' : 'border-cyan-200 bg-cyan-50/70'}`}>
                      <div className="flex items-center gap-2 font-semibold text-cyan-400">
                        <Mail className="w-4 h-4 shrink-0" />
                        <span>Check your inbox</span>
                      </div>
                      <p className={`text-[11px] leading-relaxed ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                        {confirmationNotice || `We sent a verification link to ${pendingConfirmationEmail || authForm.username}. Click the link in that email to activate your account.`}
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={resendingConfirmation}
                      onClick={() => void handleResendConfirmation()}
                      className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs transition-colors disabled:opacity-50"
                    >
                      {resendingConfirmation ? 'Sending...' : 'Resend Confirmation Email'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode('login');
                        setAuthError(null);
                      }}
                      className={`w-full py-2 rounded-xl border font-semibold text-xs flex items-center justify-center space-x-1.5 ${
                        isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'
                      }`}
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      <span>Back to Sign In</span>
                    </button>
                  </div>
                ) : authMode === 'forgot' ? (
                  <form onSubmit={handleForgotPasswordSubmit} className="space-y-3 text-xs">
                    <div>
                      <label className={`block font-medium mb-1 font-sans ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>Account Email</label>
                      <input
                        type="email"
                        required
                        autoComplete="email"
                        placeholder="name@company.com"
                        value={forgotEmail}
                        onChange={(e) => setForgotEmail(e.target.value)}
                        className={`w-full px-3 py-2 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-200' : 'bg-slate-100 border-slate-300 text-slate-900'}`}
                      />
                    </div>
                    {forgotSentMessage && (
                      <div className={`p-2.5 rounded-xl border text-[11px] ${
                        isDark ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-300' : 'bg-emerald-50 border-emerald-300 text-emerald-800'
                      }`}>
                        {forgotSentMessage}
                      </div>
                    )}
                    <button
                      type="submit"
                      disabled={forgotSending}
                      className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold font-sans text-xs transition-colors shadow-sm disabled:opacity-50"
                    >
                      {forgotSending ? 'Sending...' : 'Send Reset Instructions'}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode('login');
                        setAuthError(null);
                        setForgotSentMessage(null);
                      }}
                      className={`w-full py-2 rounded-xl border font-semibold text-xs flex items-center justify-center space-x-1.5 ${
                        isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'
                      }`}
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      <span>Back to Sign In</span>
                    </button>
                  </form>
                ) : (
                  <form onSubmit={handleAuthSubmit} className="space-y-3 text-xs">
                    {authMode === 'register' && (
                      <div>
                        <label className={`block font-medium mb-1 font-sans ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>Full Name / Organization Name</label>
                        <input
                          type="text"
                          required
                          autoComplete="name"
                          placeholder="e.g. Sarah Connor or Acme SecOps"
                          value={authForm.displayName}
                          onChange={(e) => setAuthForm({ ...authForm, displayName: e.target.value })}
                          className={`w-full px-3 py-2 rounded-xl border ${isDark ? 'bg-slate-800 border-slate-700 text-slate-200' : 'bg-slate-100 border-slate-300 text-slate-900'}`}
                        />
                      </div>
                    )}

                    <div>
                      <label className={`block font-medium mb-1 font-sans ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>Email</label>
                      <input
                        type="email"
                        required
                        autoComplete="email"
                        placeholder="name@company.com"
                        value={authForm.username}
                        onChange={(e) => setAuthForm({ ...authForm, username: e.target.value })}
                        className={`w-full px-3 py-2 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-200' : 'bg-slate-100 border-slate-300 text-slate-900'}`}
                      />
                    </div>

                    <div>
                      <label className={`block font-medium mb-1 font-sans ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>Password</label>
                      <div className="relative">
                        <input
                          type={showAuthPassword ? 'text' : 'password'}
                          required
                          minLength={authMode === 'register' ? 15 : 1}
                          autoComplete={authMode === 'login' ? 'current-password' : 'new-password'}
                          placeholder={authMode === 'register' ? 'Min 15 characters' : 'Enter your password'}
                          value={authForm.password}
                          onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
                          className={`w-full px-3 py-2 pr-10 rounded-xl border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-200' : 'bg-slate-100 border-slate-300 text-slate-900'}`}
                        />
                        <button
                          type="button"
                          onClick={() => setShowAuthPassword((prev) => !prev)}
                          aria-label={showAuthPassword ? 'Hide password' : 'Show password'}
                          aria-pressed={showAuthPassword}
                          className={`absolute inset-y-0 right-0 px-3 flex items-center transition-colors ${isDark ? 'text-slate-400 hover:text-slate-200' : 'text-slate-500 hover:text-slate-800'}`}
                        >
                          {showAuthPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                        </button>
                      </div>
                      {authMode === 'login' && (
                        <div className="flex justify-end mt-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              setAuthMode('forgot');
                              setAuthError(null);
                              setConfirmationNotice(null);
                              setForgotSentMessage(null);
                              setForgotEmail(authForm.username.includes('@') ? authForm.username : '');
                            }}
                            className="text-[11px] font-medium text-cyan-500 hover:text-cyan-400 py-0.5 transition-colors"
                          >
                            Forgot password?
                          </button>
                        </div>
                      )}
                    </div>

                    <button
                      type="submit"
                      disabled={authLoading}
                      className="w-full mt-1 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold font-sans text-xs transition-colors shadow-sm disabled:opacity-50"
                    >
                      {authLoading
                        ? 'Authenticating...'
                        : authMode === 'register'
                          ? 'Create My Workspace'
                          : 'Sign In'}
                    </button>

                    <div className={`pt-2 border-t text-center ${borderSubtle}`}>
                      {authMode === 'login' ? (
                        <button
                          type="button"
                          onClick={() => {
                            setAuthMode('register');
                            setAuthError(null);
                            setConfirmationNotice(null);
                          }}
                          className="text-cyan-500 font-semibold hover:underline"
                        >
                          Create Account
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setAuthMode('login');
                            setAuthError(null);
                            setConfirmationNotice(null);
                          }}
                          className="text-cyan-500 font-semibold hover:underline"
                        >
                          Already have an account? Sign In
                        </button>
                      )}
                    </div>
                  </form>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Confirmation Modal for API Key Revocation */}
      {confirmRevokeKeyId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4 animate-fadeIn">
          <div className={`w-full max-w-md rounded-xl ${bgCard} border ${borderSubtle} p-6 space-y-4 shadow-2xl`}>
            <div className="flex items-center gap-3 text-rose-500">
              <Key className="w-6 h-6" />
              <h3 className={`font-bold text-lg ${isDark ? 'text-white' : 'text-slate-900'}`}>Revoke Agent API Key</h3>
            </div>
            <p className={`text-sm leading-relaxed ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
              Are you sure you want to revoke API key <span className="font-mono font-bold text-rose-500">{confirmRevokeKeyId}</span>?
              Any agent or service using this credential will immediately receive 401/403 Unauthorized responses.
            </p>
            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setConfirmRevokeKeyId(null)}
                className={`px-4 py-2 rounded-lg border ${borderSubtle} ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-900'} transition-colors`}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => executeRevokeApiKey(confirmRevokeKeyId)}
                className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-bold transition-colors flex items-center gap-2"
              >
                <Key className="w-4 h-4" />
                Revoke Key Immediately
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Confirmation Modal for Permanent Agent Deletion */}
      {confirmDeleteAgentId && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4 animate-fadeIn">
          <div className={`w-full max-w-md rounded-xl ${bgCard} border ${borderSubtle} p-6 space-y-4 shadow-2xl`}>
            <div className="flex items-center gap-3 text-rose-500">
              <Trash2 className="w-6 h-6" />
              <h3 className={`font-bold text-lg ${isDark ? 'text-white' : 'text-slate-900'}`}>Permanently Delete Agent</h3>
            </div>
            <p className={`text-sm leading-relaxed ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
              Are you sure you want to permanently delete agent <span className="font-mono font-bold text-rose-500">{confirmDeleteAgentId}</span>?
              All associated delegations and runtime budget policies will be purged. (Tip: Use "Disconnect" instead if you only wish to deauthorize active credentials while retaining records.)
            </p>
            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setConfirmDeleteAgentId(null)}
                className={`px-4 py-2 rounded-lg border ${borderSubtle} ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-900'} transition-colors`}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => executeDeleteAgent(confirmDeleteAgentId)}
                className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-bold transition-colors flex items-center gap-2"
              >
                <Trash2 className="w-4 h-4" />
                Delete Agent
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Non-Blocking Plan Quota Modal */}
      {quotaModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4 animate-fadeIn">
          <div className={`w-full max-w-md rounded-xl ${bgCard} border ${borderSubtle} p-6 space-y-4 shadow-2xl`}>
            <div className="flex items-center gap-3 text-amber-500">
              <CreditCard className="w-6 h-6 shrink-0" />
              <h3 className={`font-bold text-lg ${isDark ? 'text-white' : 'text-slate-900'}`}>{quotaModal.title}</h3>
            </div>
            <p className={`text-sm leading-relaxed ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
              {quotaModal.message}
            </p>
            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setQuotaModal(null)}
                className={`px-4 py-2 rounded-lg border ${borderSubtle} ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-900'} transition-colors`}
              >
                Dismiss
              </button>
              {isSectionAllowedForRole('billing', currentUser.role) && (
                <button
                  type="button"
                  onClick={() => {
                    setQuotaModal(null);
                    navigateSection('billing');
                  }}
                  className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold transition-colors flex items-center gap-2"
                >
                  <CreditCard className="w-4 h-4" />
                  Upgrade Plan
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Interactive Agent Verification Playground & Integration Code Modal */}
      <React.Suspense fallback={null}>
        <AgentPlaygroundModal
          agent={playgroundAgent}
          isOpen={showPlaygroundModal}
          onClose={() => {
            setShowPlaygroundModal(false);
            setPlaygroundAgent(null);
          }}
          currentUser={currentUser}
          activeProjectId={activeProjectId}
          isDark={isDark}
          apiFetch={authFetch}
          onEvaluated={() => {
            fetchAgents();
            fetchAudits();
            fetchReceipts();
            fetchStatus();
          }}
        />
      </React.Suspense>

      {/* Global Quick Command Palette (Ctrl+K / Cmd+K) */}
      {showCommandPalette && (
        <React.Suspense fallback={null}>
          <CommandPaletteModal
            isOpen={showCommandPalette}
            onClose={() => setShowCommandPalette(false)}
            isDark={isDark}
            navItems={roleContextualNavItems.map((item) => ({
              id: item.id,
              label: item.label,
              groupLabel: navGroups.find((g) => g.key === item.group)?.label || item.group,
            }))}
            quickActions={[
              ...(roleCaps.canOperateRuntime && isSectionAllowedForRole('actiongate', currentUser.role)
                ? [
                    {
                      id: 'eval_gate',
                      label: 'Evaluate Action Gate',
                      description: 'Inspect causal facts and evaluate a guarded tool call',
                      category: 'Quick Action',
                      onExecute: () => navigateSection('actiongate'),
                    },
                  ]
                : []),
              ...(isSectionAllowedForRole('diagnostics', currentUser.role)
                ? [
                    {
                      id: 'run_diagnostics',
                      label: 'Run Live Diagnostics Check',
                      description: 'Probe database, GitHub, Whop, and webhook runtime readiness',
                      category: 'Quick Action',
                      onExecute: () => {
                        navigateSection('diagnostics');
                        void handleTestConnectors();
                      },
                    },
                  ]
                : []),
              ...(isSectionAllowedForRole('testing_labs', currentUser.role)
                ? [
                    {
                      id: 'open_benchmark',
                      label: 'Run 100-Eval Benchmark',
                      description: 'Measure real Action Gate latency percentiles',
                      category: 'Quick Action',
                      onExecute: () => {
                        setTestingLabTab('benchmark');
                        navigateSection('testing_labs');
                      },
                    },
                  ]
                : []),
              ...(roleCaps.canEditFactsAndEvidence && isSectionAllowedForRole('facts', currentUser.role)
                ? [
                    {
                      id: 'add_fact',
                      label: 'Record New Grounded Fact',
                      description: 'Create or update an authoritative workspace fact',
                      category: 'Quick Action',
                      onExecute: () => {
                        navigateSection('facts');
                        setShowAddFactModal(true);
                      },
                    },
                  ]
                : []),
              ...(roleCaps.canConfigureWorkspace
                ? [
                    {
                      id: 'connect_agent',
                      label: 'Connect New AI Agent',
                      description: 'Register an autonomous agent and issue runtime credentials',
                      category: 'Quick Action',
                      onExecute: () => {
                        setOnboardingStep(1);
                        setShowConnectAgentModal(true);
                      },
                    },
                  ]
                : []),
            ]}
            entities={[
              ...agents.map((a) => ({
                id: a.agent_id,
                kind: 'agent' as const,
                title: a.name,
                subtitle: `${a.target_capability} · ${a.guardrail_mode}`,
                targetSection: 'agents',
              })),
              ...facts.map((f) => ({
                id: `${f.entity_id}:${f.field_name}`,
                kind: 'fact' as const,
                title: `${f.entity_id}.${f.field_name}`,
                subtitle: `Value: ${String(f.value)} · ${f.state}`,
                targetSection: 'facts',
              })),
              ...contracts.map((c) => ({
                id: c.contract_id,
                kind: 'contract' as const,
                title: c.name,
                subtitle: c.action_capability,
                targetSection: 'contracts',
              })),
            ].filter((entity) => isSectionAllowedForRole(entity.targetSection as NavSection, currentUser.role))}
            onNavigateSection={(sec) => {
              navigateSection(sec as NavSection);
              setMobileMenuOpen(false);
            }}
          />
        </React.Suspense>
      )}

      {/* ------------------------------------------------------- */}
      {/* Footer */}
      {/* ------------------------------------------------------- */}
      <footer className={`border-t py-6 mt-auto text-xs ${borderSubtle} ${textMuted}`}>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="flex items-center space-x-2 font-mono text-[11px]">
            <span>CCK — Decision Integrity Infrastructure for AI Agents</span>
            <span>•</span>
            <span>Apache 2.0 Open Source</span>
          </div>
          <div className="flex items-center space-x-4 text-[11px]">
            <span>Zero-Bypass Architecture</span>
            <span>•</span>
            <span>Multi-Tenant Ready</span>
            <span>•</span>
            <span className="text-emerald-400 font-semibold">
              {systemStatus?.database ? `${systemStatus.database} Persistent` : 'Control Plane Persistent'}
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
