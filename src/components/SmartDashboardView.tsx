import React from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  Bot,
  AlertTriangle,
  CheckCircle2,
  ArrowRight,
  Clock,
  Activity,
  GitBranch,
  Database,
  Play,
  Lock,
  Sparkles,
  FileText,
  RotateCcw,
} from 'lucide-react';
import { getRoleCapabilities, isSectionAllowedForRole } from '../utils/rbac';
import { CapabilityEducationHeader } from './CapabilityEducationHeader';
import { FeatureDirectorySection } from './FeatureDirectorySection';

export interface OnboardingStepItem {
  step_key: string;
  order: number;
  title: string;
  description: string;
  target_section: string;
  cta_label: string;
  completed: boolean;
  optional: boolean;
}

export interface DashboardSummaryPayload {
  tenant_id: string;
  starter_project_id: string;
  health: {
    status: string;
    audit_chain_verified: boolean;
    database: string;
    fail_closed_active: boolean;
    engine_version: string;
  };
  agents: {
    total: number;
    connected: number;
    disconnected: number;
    isolated: number;
  };
  actions: {
    total_evaluated: number;
    receipts_count: number;
    gateway_executions_count: number;
    allowed: number;
    blocked: number;
    require_approval: number;
    revalidate: number;
  };
  alerts: {
    pending_approvals: number;
    invalidated_facts: number;
    active_causal_impacts: number;
    unknown_executions: number;
    unresolved_incidents: number;
    active_kill_switches: number;
    quota_warnings_count: number;
  };
  integrations: {
    whop_config_status: 'READY' | 'PARTIAL_CONFIG' | 'CONFIG_REQUIRED';
    whop_checkout_ready: boolean;
    whop_webhook_configured: boolean;
    whop_sandbox: boolean;
    github_app_ready: boolean;
    github_oauth_ready: boolean;
    github_connections_count: number;
    supabase_auth_configured: boolean;
  };
  onboarding: {
    completed_count: number;
    total_steps: number;
    required_completed: number;
    required_total: number;
    onboarding_complete: boolean;
    next_step: OnboardingStepItem | null;
    steps: OnboardingStepItem[];
  };
  entitlements?: {
    plan_key: string;
    plan_tier: string;
    is_pro: boolean;
    quota_warnings: Array<{
      metric: string;
      label: string;
      current: number;
      limit: number;
      percent: number;
      level: 'WARNING_80' | 'NEAR_LIMIT' | 'LIMIT_REACHED';
      message: string;
    }>;
  };
}

interface SmartDashboardViewProps {
  isDark: boolean;
  userRole: string;
  isSandbox: boolean;
  sessionExpiresAt?: string | null;
  expiringLeasesCount?: number;
  summary: DashboardSummaryPayload | null;
  agentsCount: number;
  recentAudits: Array<{
    audit_id: string;
    agent_id: string;
    recorded_at: string;
    execution_status: string;
    verdict?: { decision: string; reasoning?: string };
  }>;
  onNavigate: (section: string) => void;
  onOpenConnectAgentModal: () => void;
  onOpenAccountModal?: () => void;
}

export const SmartDashboardView: React.FC<SmartDashboardViewProps> = ({
  isDark,
  userRole,
  isSandbox,
  sessionExpiresAt,
  expiringLeasesCount = 0,
  summary,
  agentsCount,
  recentAudits,
  onNavigate,
  onOpenConnectAgentModal,
  onOpenAccountModal,
}) => {
  const caps = getRoleCapabilities(userRole);
  const bgCard = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200 shadow-xs';
  const bgSubtle = isDark ? 'bg-slate-950/70 border-slate-800' : 'bg-slate-50 border-slate-200';
  const textMuted = isDark ? 'text-slate-400' : 'text-slate-600';

  const onboardingIncomplete = Boolean(
    !isSandbox && (!summary || !summary.onboarding.onboarding_complete)
  );
  const nextStep = summary?.onboarding.next_step || null;
  const quotaWarnings = summary?.entitlements?.quota_warnings || [];

  const sandboxExpiryMs = sessionExpiresAt ? new Date(sessionExpiresAt).getTime() : NaN;
  const sandboxRemainingMinutes =
    isSandbox && Number.isFinite(sandboxExpiryMs)
      ? Math.max(0, Math.round((sandboxExpiryMs - Date.now()) / 60000))
      : null;
  const hasSandboxExpiryAlert = Boolean(
    isSandbox && sandboxRemainingMinutes !== null && sandboxRemainingMinutes <= 120
  );

  const canGo = (section: string) => isSectionAllowedForRole(section, userRole);

  const workflowLoop = [
    { label: 'Facts & Evidence', section: 'facts', icon: Database },
    { label: 'Dependencies', section: 'dependencies', icon: GitBranch },
    { label: 'Policies & Contracts', section: 'policystudio', icon: Lock },
    { label: 'Action Gate', section: 'actiongate', icon: ShieldCheck },
    { label: 'Approvals', section: 'approvals', icon: Clock },
    { label: 'Receipts & Audit', section: 'receipts', icon: FileText },
    { label: 'Replay & Incidents', section: 'replay', icon: RotateCcw },
  ].filter((step) => canGo(step.section));

  return (
    <div className="space-y-6 animate-in fade-in duration-200">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Activity className="w-5 h-5 text-cyan-400" />
            <span>
              {onboardingIncomplete ? 'Workspace Setup & Guided Activation' : 'Operational Security & Action Integrity'}
            </span>
          </h2>
          <p className={`text-xs mt-1 ${textMuted}`}>
            {onboardingIncomplete
              ? `Signed in as ${caps.label}. Complete the next recommended step below to protect live agent actions.`
              : `Signed in as ${caps.label}. Live system health, active causal risks, and evaluated agent actions.`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {caps.canOperateRuntime && canGo('actiongate') && !onboardingIncomplete && (
            <button
              type="button"
              onClick={() => onNavigate('actiongate')}
              className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Evaluate Action</span>
            </button>
          )}
          {caps.canConfigureWorkspace && (agentsCount === 0 || !onboardingIncomplete) && (
            <button
              type="button"
              onClick={onOpenConnectAgentModal}
              className={`px-3.5 py-2 rounded-xl border font-semibold text-xs flex items-center gap-1.5 ${
                isDark ? 'border-slate-700 hover:bg-slate-800 text-slate-100' : 'border-slate-300 hover:bg-slate-100 text-slate-900'
              }`}
            >
              <Bot className="w-3.5 h-3.5 text-cyan-400" />
              <span>Register Agent</span>
            </button>
          )}
        </div>
      </div>

      <CapabilityEducationHeader
        isDark={isDark}
        title="How CCK Protects This Workspace"
        whatItDoes="CCK verifies that facts, permissions, policies, approvals, and causal conditions stay valid before an agent action executes."
        whyItMatters="It helps prevent stale-fact mistakes, approval reuse, budget overruns, and blind retries on ambiguous timeouts."
        configureFirst="Register an agent, record key business facts, and bind capabilities to those facts in the Dependency Graph."
        whenActivated="Calls to /api/v1/actions/evaluate return advisory verdicts; /api/v1/actions/execute re-verifies at commit time and captures outcomes including UNKNOWN."
        dependencies={['Valid project or agent API key', 'Active workspace policies (built-in rules enabled by default)']}
        howToVerify="Evaluate a drift scenario in the Action Gate or Playground, then inspect the sealed receipt hash chain."
        stateLabel={summary?.health?.audit_chain_verified ? 'Chain verified' : undefined}
        stateTone="ready"
        actionLabel="Try Action Gate"
        onAction={canGo('actiongate') ? () => onNavigate('actiongate') : undefined}
      />

      {/* PRIORITY ALERTS (Critical Issues First — Real Data Only) */}
      {(hasSandboxExpiryAlert ||
        expiringLeasesCount > 0 ||
        (summary && (
          summary.alerts.active_kill_switches > 0 ||
          summary.alerts.unknown_executions > 0 ||
          summary.alerts.pending_approvals > 0 ||
          summary.alerts.invalidated_facts > 0 ||
          quotaWarnings.length > 0 ||
          !summary.health.audit_chain_verified
        ))) && (
        <div className="space-y-2.5">
          {hasSandboxExpiryAlert && (
            <div className={`p-3.5 rounded-xl border flex flex-wrap items-center justify-between gap-3 text-xs ${
              isDark ? 'border-amber-500/45 bg-amber-950/25 text-amber-200' : 'border-amber-300 bg-amber-50 text-amber-900'
            }`}>
              <div className="flex items-center gap-2.5">
                <Clock className="w-4 h-4 text-amber-400 shrink-0" />
                <span>
                  <strong>Sandbox Session Expiring Soon:</strong>{' '}
                  {sandboxRemainingMinutes === 0
                    ? 'Temporary sandbox session is expiring now.'
                    : `Approximately ${sandboxRemainingMinutes} minute(s) remaining before temporary sandbox data clears.`}
                </span>
              </div>
              {onOpenAccountModal && (
                <button
                  type="button"
                  onClick={onOpenAccountModal}
                  className="px-3 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold whitespace-nowrap"
                >
                  Save Sandbox Account
                </button>
              )}
            </div>
          )}

          {expiringLeasesCount > 0 && (
            <div className={`p-3.5 rounded-xl border flex flex-wrap items-center justify-between gap-3 text-xs ${
              isDark ? 'border-indigo-500/45 bg-indigo-950/25 text-indigo-200' : 'border-indigo-300 bg-indigo-50 text-indigo-900'
            }`}>
              <div className="flex items-center gap-2.5">
                <Clock className="w-4 h-4 text-indigo-400 shrink-0" />
                <span>
                  <strong>{expiringLeasesCount} Causal Lease(s) Expiring Soon:</strong> Active execution leases expire within 10 minutes and will require fresh evidence revalidation.
                </span>
              </div>
              {canGo('facts') && (
                <button
                  type="button"
                  onClick={() => onNavigate('facts')}
                  className="px-3 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold whitespace-nowrap"
                >
                  Inspect Leases
                </button>
              )}
            </div>
          )}

          {summary && (
            <>
              {!summary.health.audit_chain_verified && (
                <div className="p-3.5 rounded-xl border border-rose-500/50 bg-rose-950/30 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2.5 text-rose-200">
                    <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                    <span>
                      <strong>Audit Chain Verification Alert:</strong> Cryptographic hash chain check reported degraded integrity.
                    </span>
                  </div>
                  {canGo('audit') && (
                    <button
                      type="button"
                      onClick={() => onNavigate('audit')}
                      className="px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-semibold"
                    >
                      Inspect Audit Ledger
                    </button>
                  )}
                </div>
              )}

              {summary.alerts.active_kill_switches > 0 && (
                <div className="p-3.5 rounded-xl border border-rose-500/50 bg-rose-950/30 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2.5 text-rose-200">
                    <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                    <span>
                      <strong>{summary.alerts.active_kill_switches} Emergency Kill Switch(es) Active:</strong> Matching agent actions are frozen.
                    </span>
                  </div>
                  {canGo('killswitch') && (
                    <button
                      type="button"
                      onClick={() => onNavigate('killswitch')}
                      className="px-3 py-1 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-semibold"
                    >
                      Manage Kill Switch
                    </button>
                  )}
                </div>
              )}

              {summary.alerts.unknown_executions > 0 && (
                <div className="p-3.5 rounded-xl border border-amber-500/50 bg-amber-950/30 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2.5 text-amber-200">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                    <span>
                      <strong>{summary.alerts.unknown_executions} Unresolved UNKNOWN Execution Outcome(s):</strong> Downstream timeout or unconfirmed commit requires reconciliation before retry.
                    </span>
                  </div>
                  {canGo('contracts') && (
                    <button
                      type="button"
                      onClick={() => onNavigate('contracts')}
                      className="px-3 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold"
                    >
                      Reconcile Outcomes
                    </button>
                  )}
                </div>
              )}

              {summary.alerts.pending_approvals > 0 && (
                <div className="p-3.5 rounded-xl border border-amber-500/40 bg-amber-950/25 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-2.5 text-amber-200">
                    <Clock className="w-4 h-4 text-amber-400 shrink-0" />
                    <span>
                      <strong>{summary.alerts.pending_approvals} Pending Human Approval(s):</strong> Agent mutations awaiting review.
                    </span>
                  </div>
                  {canGo('approvals') && (
                    <button
                      type="button"
                      onClick={() => onNavigate('approvals')}
                      className="px-3 py-1 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold"
                    >
                      Review Queue
                    </button>
                  )}
                </div>
              )}

              {summary.alerts.invalidated_facts > 0 && (
                <div className={`p-3.5 rounded-xl border flex flex-wrap items-center justify-between gap-3 text-xs ${isDark ? 'border-cyan-500/35 bg-cyan-950/20 text-cyan-200' : 'border-cyan-300 bg-cyan-50 text-cyan-900'}`}>
                  <div className="flex items-center gap-2.5">
                    <Database className="w-4 h-4 text-cyan-400 shrink-0" />
                    <span>
                      <strong>{summary.alerts.invalidated_facts} Invalidated / Stale Fact(s)</strong> ({summary.alerts.active_causal_impacts} causal impact event(s) logged).
                    </span>
                  </div>
                  {canGo('facts') && (
                    <button
                      type="button"
                      onClick={() => onNavigate('facts')}
                      className="px-3 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"
                    >
                      Inspect Facts
                    </button>
                  )}
                </div>
              )}
            </>
          )}

          {quotaWarnings.length > 0 && (
            <div className={`p-3.5 rounded-xl border flex flex-wrap items-center justify-between gap-3 text-xs ${
              quotaWarnings.some((w) => w.level === 'LIMIT_REACHED')
                ? 'border-rose-500/40 bg-rose-950/25 text-rose-200'
                : 'border-amber-500/40 bg-amber-950/25 text-amber-200'
            }`}>
              <div className="space-y-0.5">
                <div className="font-bold">
                  {quotaWarnings.some((w) => w.level === 'LIMIT_REACHED')
                    ? 'Free Tier Resource Limit Reached (100%)'
                    : 'Free Tier Quota Warning (80%+ / Near Limit)'}
                </div>
                <div>{quotaWarnings[0].message}</div>
              </div>
              {canGo('billing') && (
                <button
                  type="button"
                  onClick={() => onNavigate('billing')}
                  className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold"
                >
                  {caps.canManageBilling ? 'View Upgrade Options' : 'View Quota Details'}
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {/* STAGE B LOADING FALLBACK (Ensures immediate Connect Agent anchor while summary loads) */}
      {onboardingIncomplete && !summary && (
        <div className="space-y-4">
          <div className={`rounded-2xl border p-5 text-xs ${bgCard} ${textMuted}`}>
            Loading workspace setup checklist...
          </div>
          {agentsCount === 0 && (
            <div className={`rounded-2xl border p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${bgCard}`}>
              <div className="space-y-1">
                <h3 className="font-bold text-base">Connect Your First Autonomous Agent</h3>
                <p className={`text-xs max-w-xl ${textMuted}`}>
                  Register an agent and verify a real SDK or MCP heartbeat before running your first protected action.
                </p>
              </div>
              {caps.canConfigureWorkspace && (
                <button
                  type="button"
                  onClick={onOpenConnectAgentModal}
                  className="px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shrink-0"
                >
                  Connect First Agent
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {/* STAGE B: GUIDED ONBOARDING CHECKLIST (Newly Registered User, Incomplete Setup) */}
      {onboardingIncomplete && summary && (
        <div className="space-y-5">
          {/* Next Recommended Step Hero Card */}
          {nextStep && (
            <div className={`rounded-2xl border p-6 space-y-4 ${isDark ? 'bg-slate-900 border-cyan-500/40' : 'bg-white border-cyan-400 shadow-sm'}`}>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="font-mono text-[11px] font-bold text-cyan-400 uppercase tracking-wider">
                    Next Recommended Step ({summary.onboarding.required_completed} of {summary.onboarding.required_total} core steps done)
                  </div>
                  <h3 className="text-lg font-bold">
                    Step {nextStep.order}: {nextStep.title}
                  </h3>
                  <p className={`text-xs max-w-xl ${textMuted}`}>{nextStep.description}</p>
                </div>

                {canGo(nextStep.target_section) ? (
                  <button
                    type="button"
                    onClick={() =>
                      nextStep.step_key === 'register_ai_agent' && caps.canConfigureWorkspace
                        ? onOpenConnectAgentModal()
                        : onNavigate(nextStep.target_section)
                    }
                    className="px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-2 shrink-0 self-start sm:self-center"
                  >
                    <span>{nextStep.cta_label}</span>
                    <ArrowRight className="w-4 h-4" />
                  </button>
                ) : (
                  <span className={`text-xs font-mono ${textMuted}`}>
                    Requires Workspace Owner or Developer permissions
                  </span>
                )}
              </div>

              <div className={`w-full h-2 rounded-lg overflow-hidden ${isDark ? 'bg-slate-800' : 'bg-slate-200'}`}>
                <div
                  className="h-full bg-cyan-500 transition-all duration-300"
                  style={{
                    width: `${Math.round(
                      (summary.onboarding.required_completed / Math.max(1, summary.onboarding.required_total)) * 100
                    )}%`,
                  }}
                />
              </div>
            </div>
          )}

          {/* Complete 9-Step Onboarding Checklist */}
          <div className={`rounded-2xl border p-5 space-y-4 ${bgCard}`}>
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-bold text-sm">Guided Setup Checklist (9 Steps)</h3>
              <span className={`font-mono text-xs ${textMuted}`}>
                {summary.onboarding.completed_count}/{summary.onboarding.total_steps} completed
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {summary.onboarding.steps.map((step) => {
                const isNext = nextStep?.step_key === step.step_key;
                const allowed = canGo(step.target_section);
                return (
                  <div
                    key={step.step_key}
                    className={`p-3.5 rounded-xl border flex flex-col justify-between gap-3 ${
                      step.completed
                        ? isDark
                          ? 'border-emerald-500/30 bg-emerald-950/15'
                          : 'border-emerald-300 bg-emerald-50/70'
                        : isNext
                          ? isDark
                            ? 'border-cyan-500/50 bg-cyan-950/20'
                            : 'border-cyan-400 bg-cyan-50/70'
                          : bgSubtle
                    }`}
                  >
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-mono font-bold text-[11px] text-cyan-400">
                          STEP {step.order} {step.optional ? '· OPTIONAL' : ''}
                        </span>
                        {step.completed ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                        ) : (
                          <span className={`font-mono text-[10px] ${isNext ? 'text-cyan-400 font-bold' : textMuted}`}>
                            {isNext ? 'NEXT' : 'PENDING'}
                          </span>
                        )}
                      </div>
                      <div className="font-bold text-xs">{step.title}</div>
                      <p className={`text-[11px] leading-relaxed ${textMuted}`}>{step.description}</p>
                    </div>

                    {allowed && (
                      <button
                        type="button"
                        onClick={() => onNavigate(step.target_section)}
                        className={`text-left text-[11px] font-semibold flex items-center gap-1 ${
                          step.completed ? 'text-emerald-400' : 'text-cyan-400'
                        } hover:underline`}
                      >
                        <span>{step.completed ? 'Review' : step.cta_label}</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Preserve explicit empty-agent onboarding anchor for first-time workspaces */}
          {agentsCount === 0 && (
            <div className={`rounded-2xl border p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4 ${bgCard}`}>
              <div className="space-y-1">
                <h3 className="font-bold text-base">Connect Your First Autonomous Agent</h3>
                <p className={`text-xs max-w-xl ${textMuted}`}>
                  Register an agent and verify a real SDK or MCP heartbeat before running your first protected action.
                </p>
              </div>
              {caps.canConfigureWorkspace && (
                <button
                  type="button"
                  onClick={onOpenConnectAgentModal}
                  className="px-4 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs shrink-0"
                >
                  Connect First Agent
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {/* STAGE C: SMART OPERATIONAL DASHBOARD (Complete Onboarding OR Sandbox Mode) */}
      {(!onboardingIncomplete || isSandbox) && (
        <>
          {/* Sandbox Preservation Anchor + Operational Quick Bar */}
          {isSandbox && (
            <div className={`rounded-2xl border p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${bgCard}`}>
              <div className="flex items-center gap-2.5 text-xs">
                <Sparkles className="w-4 h-4 text-cyan-400 shrink-0" />
                <div>
                  <span className="font-bold">Causal Change Firewall Activation</span>
                  <span className={`ml-2 ${textMuted}`}>
                    Explore live evaluation, Causal Leases, Effect Contracts, and Proof Links in this isolated sandbox.
                  </span>
                </div>
              </div>
              {canGo('developer_ecosystem') && (
                <button
                  type="button"
                  onClick={() => onNavigate('developer_ecosystem')}
                  className="px-3 py-1.5 rounded-lg border border-cyan-500/40 text-cyan-400 text-xs font-semibold shrink-0"
                >
                  Open Activation Checklist
                </button>
              )}
            </div>
          )}

          {/* Contextual Operational Experiences Bar */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {canGo('playground') && (
              <button
                type="button"
                onClick={() => onNavigate('playground')}
                className={`text-left p-4 rounded-2xl border transition-colors hover:border-cyan-500/60 ${bgCard}`}
              >
                <div className="font-mono text-[11px] font-semibold text-cyan-400 uppercase tracking-wide mb-1">
                  1. Zero-Signup Sandbox
                </div>
                <div className="font-bold text-sm mb-1">Test an Action — Playground</div>
                <p className={`text-xs leading-relaxed ${textMuted}`}>
                  Simulate all 7 reality-change triggers directly on CCK&apos;s Causal Engine and export runnable Test Packs.
                </p>
              </button>
            )}
            {canGo('github_impact') && (
              <button
                type="button"
                onClick={() => onNavigate('github_impact')}
                className={`text-left p-4 rounded-2xl border transition-colors hover:border-indigo-500/60 ${bgCard}`}
              >
                <div className="font-mono text-[11px] font-semibold text-indigo-400 uppercase tracking-wide mb-1">
                  2. Daily PR Guard
                </div>
                <div className="font-bold text-sm mb-1">Review a Change — GitHub Impact</div>
                <p className={`text-xs leading-relaxed ${textMuted}`}>
                  Map PR diffs against Action Safety Contracts and run isolated causal regression checks before merge.
                </p>
              </button>
            )}
            {canGo('causal_room') && (
              <button
                type="button"
                onClick={() => onNavigate('causal_room')}
                className={`text-left p-4 rounded-2xl border transition-colors hover:border-emerald-500/60 ${bgCard}`}
              >
                <div className="font-mono text-[11px] font-semibold text-emerald-400 uppercase tracking-wide mb-1">
                  3. Cross-Org Resolution
                </div>
                <div className="font-bold text-sm mb-1">Resolve a Shared Change — Causal Room</div>
                <p className={`text-xs leading-relaxed ${textMuted}`}>
                  Resolve partner lease invalidations with Ed25519 evidence and finalize verifiable DecisionReceipts.
                </p>
              </button>
            )}
          </div>

          {/* 5 Real Operational Status KPIs (Zero Decorative Fake Numbers) */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
            <div className={`rounded-2xl border p-4 space-y-1.5 ${bgCard}`}>
              <div className={`text-[11px] font-mono ${textMuted}`}>CCK SYSTEM HEALTH</div>
              <div className={`text-lg font-bold font-mono ${summary?.health.audit_chain_verified !== false ? 'text-emerald-400' : 'text-rose-400'}`}>
                {summary?.health.status || 'HEALTHY'}
              </div>
              <div className={`text-[11px] ${textMuted}`}>
                {summary?.health.database || 'Control Plane'} · Fail-Closed
              </div>
            </div>

            <div className={`rounded-2xl border p-4 space-y-1.5 ${bgCard}`}>
              <div className={`text-[11px] font-mono ${textMuted}`}>CONNECTED AGENTS</div>
              <div className="text-lg font-bold font-mono tabular-nums">
                {summary?.agents.connected ?? 0} / {summary?.agents.total ?? agentsCount}
              </div>
              <div className={`text-[11px] ${textMuted}`}>
                {summary?.agents.disconnected ?? 0} awaiting heartbeat · {summary?.agents.isolated ?? 0} isolated
              </div>
            </div>

            <div className={`rounded-2xl border p-4 space-y-1.5 ${bgCard}`}>
              <div className={`text-[11px] font-mono ${textMuted}`}>EVALUATED ACTIONS</div>
              <div className="text-lg font-bold font-mono tabular-nums text-cyan-400">
                {summary?.actions.total_evaluated ?? 0}
              </div>
              <div className={`text-[11px] ${textMuted}`}>
                {summary?.actions.allowed ?? 0} allowed · {summary?.actions.receipts_count ?? 0} receipts
              </div>
            </div>

            <div className={`rounded-2xl border p-4 space-y-1.5 ${bgCard}`}>
              <div className={`text-[11px] font-mono ${textMuted}`}>BLOCKED / ESCALATED</div>
              <div className="text-lg font-bold font-mono tabular-nums text-rose-400">
                {(summary?.actions.blocked ?? 0) + (summary?.actions.revalidate ?? 0)}
              </div>
              <div className={`text-[11px] ${textMuted}`}>
                {summary?.actions.blocked ?? 0} blocked · {summary?.actions.revalidate ?? 0} revalidate
              </div>
            </div>

            <div className={`rounded-2xl border p-4 space-y-1.5 ${bgCard}`}>
              <div className={`text-[11px] font-mono ${textMuted}`}>PENDING APPROVALS &amp; UNKNOWN</div>
              <div className="text-lg font-bold font-mono tabular-nums text-amber-400">
                {(summary?.alerts.pending_approvals ?? 0) + (summary?.alerts.unknown_executions ?? 0)}
              </div>
              <div className={`text-[11px] ${textMuted}`}>
                {summary?.alerts.pending_approvals ?? 0} approvals · {summary?.alerts.unknown_executions ?? 0} unknown outcomes
              </div>
            </div>
          </div>

          {/* Workflow Continuity Loop (Clickable Feature-to-Feature Navigation) */}
          {workflowLoop.length > 0 && (
            <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-bold text-sm">End-to-End Decision Integrity Pipeline</h3>
                <span className={`text-[11px] font-mono ${textMuted}`}>Click any stage to inspect or act</span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
                {workflowLoop.map((stage, idx) => {
                  const Icon = stage.icon;
                  return (
                    <button
                      key={stage.section}
                      type="button"
                      onClick={() => onNavigate(stage.section)}
                      className={`p-3 rounded-xl border text-left transition-colors hover:border-cyan-500/60 ${bgSubtle}`}
                    >
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-mono text-[10px] text-cyan-400 font-bold">0{idx + 1}</span>
                        <Icon className="w-3.5 h-3.5 text-cyan-400" />
                      </div>
                      <div className="text-xs font-semibold leading-snug">{stage.label}</div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Integration & Configuration Warnings (Honest Live Readiness) */}
          {summary && (
            <div className={`rounded-2xl border p-5 grid grid-cols-1 md:grid-cols-3 gap-4 text-xs ${bgCard}`}>
              <div className={`p-3.5 rounded-xl border space-y-1 ${bgSubtle}`}>
                <div className="font-mono text-[11px] font-bold">BILLING &amp; PLANS</div>
                <div className={`font-semibold ${summary.integrations.whop_checkout_ready ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {summary.integrations.whop_checkout_ready
                    ? summary.integrations.whop_sandbox ? 'Test Billing Active' : 'Active & Ready'
                    : 'Unavailable — Setup Pending'}
                </div>
                {canGo('billing') && (
                  <button type="button" onClick={() => onNavigate('billing')} className="text-cyan-400 hover:underline font-medium">
                    Manage billing &amp; quotas &rarr;
                  </button>
                )}
              </div>

              <div className={`p-3.5 rounded-xl border space-y-1 ${bgSubtle}`}>
                <div className="font-mono text-[11px] font-bold">GITHUB APP &amp; PR IMPACT</div>
                <div className={`font-semibold ${summary.integrations.github_app_ready ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {summary.integrations.github_app_ready
                    ? `Connected (${summary.integrations.github_connections_count} repo connection(s))`
                    : 'Not Connected Yet'}
                </div>
                {canGo('github_impact') && (
                  <button type="button" onClick={() => onNavigate('github_impact')} className="text-cyan-400 hover:underline font-medium">
                    Open GitHub Change Impact &rarr;
                  </button>
                )}
              </div>

              <div className={`p-3.5 rounded-xl border space-y-1 ${bgSubtle}`}>
                <div className="font-mono text-[11px] font-bold">RECENT VERDICT ACTIVITY</div>
                <div className="font-semibold">
                  {recentAudits.length > 0
                    ? `Latest: ${recentAudits[0]?.verdict?.decision || 'ALLOW'} (${recentAudits[0]?.agent_id})`
                    : 'No non-demo actions evaluated yet'}
                </div>
                {canGo('audit') && (
                  <button type="button" onClick={() => onNavigate('audit')} className="text-cyan-400 hover:underline font-medium">
                    Inspect cryptographic audit ledger &rarr;
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Recent Audited Actions Table */}
          {recentAudits.length > 0 && (
            <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
              <div className="flex items-center justify-between">
                <h3 className="font-bold text-sm">Latest Protected Action Decisions</h3>
                {canGo('receipts') && (
                  <button
                    type="button"
                    onClick={() => onNavigate('receipts')}
                    className="text-xs text-cyan-400 font-semibold hover:underline"
                  >
                    View all receipts &rarr;
                  </button>
                )}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className={`border-b font-mono ${isDark ? 'border-slate-800 text-slate-400' : 'border-slate-200 text-slate-600'}`}>
                      <th className="py-2 pr-3">Decision</th>
                      <th className="py-2 pr-3">Principal / Agent</th>
                      <th className="py-2 pr-3">Reason</th>
                      <th className="py-2">Time</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y ${isDark ? 'divide-slate-800/70' : 'divide-slate-200'}`}>
                    {recentAudits.slice(0, 6).map((a) => (
                      <tr key={a.audit_id}>
                        <td className="py-2.5 pr-3 font-mono font-bold">
                          <span
                            className={
                              a.verdict?.decision === 'ALLOW'
                                ? 'text-emerald-400'
                                : a.verdict?.decision === 'REQUIRE_APPROVAL'
                                  ? 'text-amber-400'
                                  : 'text-rose-400'
                            }
                          >
                            {a.verdict?.decision || 'LOG'}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono">{a.agent_id}</td>
                        <td className={`py-2.5 pr-3 max-w-md truncate ${textMuted}`}>{a.verdict?.reasoning}</td>
                        <td className={`py-2.5 font-mono text-[11px] whitespace-nowrap ${textMuted}`}>
                          {new Date(a.recorded_at).toLocaleTimeString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </>
      )}

      <div className="pt-2">
        <FeatureDirectorySection
          isDark={isDark}
          mode="authenticated"
          onSelectSection={onNavigate}
          title="Workspace Feature Directory"
          subtitle="Live module availability resolved from your role, organization plan, guardrail settings, and connected integrations."
        />
      </div>
    </div>
  );
};
