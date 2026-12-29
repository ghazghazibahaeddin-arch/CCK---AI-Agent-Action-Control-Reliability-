import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  Play,
  Stethoscope,
  BookOpen,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  ArrowLeft,
  Copy,
  Check,
  AlertTriangle,
  RefreshCw,
  Mail,
} from 'lucide-react';
import { FeatureDirectorySection } from './FeatureDirectorySection';
import { CCK_SUPPORT_EMAIL, LEGAL_LINKS, SupportContactModal } from './LegalAndSupportFooter';

export interface PublicPlanSummary {
  plan_key: 'free' | 'pro_monthly';
  plan_tier: 'free' | 'pro';
  name: string;
  tagline: string;
  price_usd: number;
  interval_label: string;
  savings_note?: string;
  highlights: string[];
  limits?: {
    max_organizations: number;
    max_projects: number;
    max_agents: number;
    max_custom_policies: number;
    max_simulation_runs: number;
    max_vault_secrets: number;
    max_alert_webhooks: number;
    max_team_members: number;
  };
}

interface PublicHomepageProps {
  isDark: boolean;
  onToggleTheme: () => void;
  authMode: 'login' | 'register' | 'confirm_email' | 'forgot' | 'reset';
  setAuthMode: (mode: 'login' | 'register' | 'confirm_email' | 'forgot' | 'reset') => void;
  authForm: { username: string; password: string; displayName: string };
  setAuthForm: (val: { username: string; password: string; displayName: string }) => void;
  showAuthPassword: boolean;
  setShowAuthPassword: React.Dispatch<React.SetStateAction<boolean>>;
  pendingConfirmationEmail?: string;
  setPendingConfirmationEmail?: (val: string) => void;
  resendingConfirmation?: boolean;
  confirmationNotice?: string | null;
  setConfirmationNotice?: (val: string | null) => void;
  onResendConfirmation?: (targetEmail?: string) => void;
  forgotEmail: string;
  setForgotEmail: (val: string) => void;
  forgotSending: boolean;
  forgotSentMessage: string | null;
  setForgotSentMessage: (val: string | null) => void;
  resetPasswordForm: { newPassword: string; confirmPassword: string };
  setResetPasswordForm: React.Dispatch<React.SetStateAction<{ newPassword: string; confirmPassword: string }>>;
  showResetPassword: boolean;
  setShowResetPassword: React.Dispatch<React.SetStateAction<boolean>>;
  showResetConfirmPassword: boolean;
  setShowResetConfirmPassword: React.Dispatch<React.SetStateAction<boolean>>;
  resettingPassword: boolean;
  onResetPasswordSubmit: (e: React.FormEvent) => void;
  onClearRecoveryToken?: () => void;
  storageUnavailableDetail?: string | null;
  authError: string | null;
  setAuthError: (val: string | null) => void;
  authLoading: boolean;
  onAuthSubmit: (e: React.FormEvent) => void;
  onForgotPasswordSubmit: (e: React.FormEvent) => void;
  onStartSandbox: () => void;
  onOpenPlayground: () => void;
  onOpenDoctor: (report?: Record<string, unknown>) => void;
  onOpenTrustRegistry: () => void;
}

const INTEGRATION_SNIPPETS: Record<'MCP' | 'TypeScript' | 'Python' | 'REST API', { label: string; code: string }> = {
  MCP: {
    label: 'MCP Server Gateway',
    code: `{
  "mcpServers": {
    "cck-causal-firewall": {
      "command": "npx",
      "args": ["tsx", "src/cli/cck.ts", "mcp"],
      "env": {
        "CCK_BASE_URL": "http://localhost:3000",
        "CCK_API_KEY": "cck_live_..."
      }
    }
  }
}`,
  },
  TypeScript: {
    label: 'TypeScript SDK Guard (workspace package)',
    code: `// Workspace SDK (packages/cck-ts-sdk — not yet published to public npm)
// Build locally: npx tsc -p packages/cck-ts-sdk/tsconfig.json
import { CCKClient, withCCKGuard } from './packages/cck-ts-sdk/dist/index.js';

const cck = new CCKClient({
  baseUrl: process.env.CCK_BASE_URL || 'http://localhost:3000',
  apiKey: process.env.CCK_API_KEY!,
});

await withCCKGuard(
  {
    client: cck,
    action: {
      session_id: 'sess-order-1099',
      agent: { agent_id: 'agt-fulfillment', name: 'FulfillmentAgent' },
      capability: 'logistics.ship',
      target: 'order:1099',
      entity_id: 'order:1099',
      command: 'dispatch(order_id="1099")',
    },
  },
  async () => ({ dispatched: true, order_id: '1099' })
);`,
  },
  Python: {
    label: 'Python SDK Guard (workspace package)',
    code: `# Workspace SDK (packages/cck-python-sdk — not yet published to public PyPI)
# Install locally: pip install -e ./packages/cck-python-sdk
import os
from cck_sdk import CCKClient, AgentAction, AgentIdentity

cck = CCKClient(
    base_url=os.environ.get("CCK_BASE_URL", "http://localhost:3000"),
    api_key=os.environ.get("CCK_API_KEY"),
)

verdict = cck.evaluate_action(
    AgentAction(
        agent=AgentIdentity(agent_id="agt-refund", name="RefundAgent"),
        session_id="sess-order-1099",
        capability="orders.refund",
        target="stripe.charges",
        entity_id="order:1099",
        command="refund(order_id='1099', amount_usd=250)",
    )
)

if verdict.is_allowed:
    print(f"ALLOWED action={verdict.action_id} receipt={verdict.receipt_id}")
else:
    print(f"{verdict.decision.value}: {verdict.reason}")`,
  },
  'REST API': {
    label: 'REST Action Gate',
    code: `curl -X POST "\${CCK_BASE_URL:-http://localhost:3000}/api/v1/actions/evaluate" \\
  -H "Authorization: Bearer \${CCK_API_KEY:?Set CCK_API_KEY}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "agent": "agt-fulfillment",
    "capability": "logistics.ship",
    "target": "order:1099",
    "entity_id": "order:1099",
    "command": "dispatch(order_id=1099)"
  }'`,
  },
};

const PROBLEMS = [
  {
    num: '01',
    title: 'An agent acts on outdated facts',
    detail: 'An order is refunded, an invoice is settled, or inventory drops between the time the agent reads data and the moment it calls an API.',
  },
  {
    num: '02',
    title: 'Business conditions change after approval',
    detail: 'A manager approves a transfer or supplier order, then vendor terms, currency rates, or customer status shift before execution runs.',
  },
  {
    num: '03',
    title: 'An approval is reused for a different action',
    detail: 'Without lease binding to the exact capability, target, and payload digest, a prior sign-off can accidentally authorize an unintended mutation.',
  },
  {
    num: '04',
    title: 'Tool permissions or schemas drift',
    detail: 'An MCP server or downstream API expands scope, alters parameters, or loses safety checks without alerting the teams relying on it.',
  },
  {
    num: '05',
    title: 'Two data sources disagree',
    detail: 'CRM shows active while billing shows disputed. Acting blindly on the first response propagates costly downstream errors.',
  },
  {
    num: '06',
    title: 'Authority is revoked while an agent runs',
    detail: 'A delegation expires, a key is rotated, or a kill switch is engaged mid-session while queued tool calls keep executing.',
  },
  {
    num: '07',
    title: 'An action exceeds its authorized budget',
    detail: 'Repeated retries, chained delegations, or parameter changes push cumulative spend past policy ceilings.',
  },
  {
    num: '08',
    title: 'A downstream call times out with unknown outcome',
    detail: 'Retrying an ambiguous payment or shipment request without reconciliation risks duplicate charges or duplicate dispatches.',
  },
  {
    num: '09',
    title: 'Guardrails are silently downgraded',
    detail: 'Individual agents or developers switch enforcement into observe-only mode unless an organization guardrail floor prevents it.',
  },
];

const LIFECYCLE_STEPS = [
  { step: '01', title: 'Agent Intent', detail: 'Agent proposes a specific capability, target, entity, and command.' },
  { step: '02', title: 'Identity & Scope', detail: 'Verifies tenant membership, API key validity, and RBAC role boundaries.' },
  { step: '03', title: 'Grounded Facts', detail: 'Reads current tenant facts, source evidence hashes, and freshness TTLs.' },
  { step: '04', title: 'Causal Dependencies', detail: 'Checks every entity field bound to the requested capability for drift.' },
  { step: '05', title: 'Policies & Budgets', detail: 'Applies built-in safeguards, custom rules, spend ceilings, and contracts.' },
  { step: '06', title: 'Human Approval', detail: 'Routes high-impact mutations to a distinct approver (separation of duties).' },
  { step: '07', title: 'Causal Lease', detail: 'Issues a short-lived lease tied to the exact action and fact versions.' },
  { step: '08', title: 'Commit-Time Check', detail: 'Re-verifies facts, kill switches, and leases immediately prior to dispatch.' },
  { step: '09', title: 'Gateway Outcome', detail: 'Dispatches via gateway and captures success, failure, or UNKNOWN state.' },
  { step: '10', title: 'Audit Receipt', detail: 'Seals the decision and context into a tenant-scoped SHA-256 hash chain.' },
];

const BENEFITS = [
  'Reduce accidental actions caused by stale records or mid-flight state changes.',
  'Bind approvals and leases tightly to one action, target, and expiration window.',
  'Enforce consistent spending limits and policy rules across MCP, SDK, and REST agents.',
  'Separate planning from final execution with commit-time verification through the gateway.',
  'Prevent duplicate retries when external APIs return timeouts or ambiguous outcomes.',
  'Keep a tamper-evident audit trail explaining why every decision was allowed or blocked.',
  'Give security, compliance, and operations distinct least-privilege workspace roles.',
  'Spot risky manifest secrets and missing gates early with CCK Doctor static scans.',
  'Test candidate policy changes against historical receipts before enabling them live.',
  'Isolate every organization’s facts, keys, webhooks, repositories, and billing records.',
];

const STRENGTHS = [
  { title: 'Stale-fact drift blocking', problem: 'Agents acting on outdated reads', value: 'Invalidated facts revoke leases immediately', status: 'Ready', target: 'facts' },
  { title: 'Commit-time re-verification', problem: 'Time-of-check vs time-of-use gaps', value: 'Gateway re-checks conditions right before dispatch', status: 'Ready', target: 'actiongate' },
  { title: 'UNKNOWN outcome handling', problem: 'Double charges after timeouts', value: 'Flags ambiguous outcomes without blind retries', status: 'Ready', target: 'incidents' },
  { title: 'Separation-of-duties approvals', problem: 'Self-approved high-risk actions', value: 'Requires a distinct authorized approver role', status: 'Ready', target: 'actiongate' },
  { title: 'Causal dependency graph', problem: 'Hidden blast radius across tools', value: 'Maps capabilities to live entity fields', status: 'Ready', target: 'dependencies' },
  { title: 'Effect contracts & mandates', problem: 'Approval reuse and authority creep', value: 'Enforces preconditions, caps, and expirations', status: 'Ready', target: 'contracts' },
  { title: 'Guardrail floor lock', problem: 'Silent observe-only downgrades', value: 'Org-level floor preserves active enforcement', status: 'Ready', target: 'settings' },
  { title: 'Tenant-scoped hash chain', problem: 'Unverifiable decision logs', value: 'Verifies integrity of each org’s receipt ledger', status: 'Ready', target: 'receipts' },
  { title: 'Static MCP manifest auditing', problem: 'Hardcoded keys & open tool scopes', value: 'Scores configs and redacts exposed secrets', status: 'Ready', target: 'doctor' },
  { title: 'Pre-flight PR & policy checks', problem: 'Regressions shipped to live agents', value: 'Local CI check ready; live GitHub App needs setup', status: 'Needs setup', target: 'github_impact' },
];

const COMPARISON_ROWS = [
  {
    category: 'AI observability tools',
    focus: 'Record traces, prompts, token spend, and latency after runs finish.',
    cckFocus: 'Evaluates live conditions and can block or pause actions before execution.',
  },
  {
    category: 'Prompt guardrails',
    focus: 'Filter text inputs and model outputs for unsafe phrasing or jailbreaks.',
    cckFocus: 'Checks grounded business facts, dependency freshness, leases, and contracts.',
  },
  {
    category: 'Traditional API gateways',
    focus: 'Authenticate callers, route traffic, and enforce per-minute rate limits.',
    cckFocus: 'Adds causal validity, spend caps, approval state, and outcome reconciliation.',
  },
  {
    category: 'Policy engines',
    focus: 'Evaluate static rules against the request payload sent at one point in time.',
    cckFocus: 'Tracks changing facts over time and re-verifies at commit time via leases.',
  },
  {
    category: 'Workflow approval tools',
    focus: 'Collect human sign-off on forms, tickets, or scheduled jobs.',
    cckFocus: 'Binds human approval to exact agent action hashes and invalidates on drift.',
  },
  {
    category: 'Agent management platforms',
    focus: 'Host prompts, orchestrate tool loops, and manage agent deployments.',
    cckFocus: 'Acts as an external decision-integrity layer across multiple frameworks.',
  },
];

const USE_CASES = [
  {
    sector: 'AI Purchasing (Demo scenario)',
    title: 'Vendor order after price or status change',
    summary: 'An agent prepares a purchase order based on an approved quote. If the supplier changes unit cost or the quote expires before dispatch, CCK blocks or requests re-approval.',
    cta: 'Try in Playground',
    action: 'playground',
  },
  {
    sector: 'AI Finance (Demo scenario)',
    title: 'High-value transfer and duplicate-charge protection',
    summary: 'Transfers above a policy ceiling wait in the human approval queue. If a payment API times out, the execution records UNKNOWN instead of retrying blindly.',
    cta: 'Explore Action Gate',
    action: 'playground',
  },
  {
    sector: 'Customer Operations (Demo scenario)',
    title: 'Fulfillment blocked after refund or chargeback',
    summary: 'When an order flips from paid to refunded, dependent shipment leases invalidate so a fulfillment agent does not dispatch refunded merchandise.',
    cta: 'Test Drift Scenario',
    action: 'playground',
  },
  {
    sector: 'Multi-Agent Enterprise (Workflow)',
    title: 'Least-privilege roles and shared kill switches',
    summary: 'Developers register agents, approvers review escalations, auditors verify tenant hash chains, and security admins trigger immediate kill switches.',
    cta: 'View Feature Directory',
    action: 'directory',
  },
  {
    sector: 'MCP & Developer Tooling (Free tool)',
    title: 'Audit manifests before connecting live keys',
    summary: 'Run CCK Doctor on any mcp.json configuration to flag plaintext credentials, SSRF risks, and missing approval checks with redacted findings.',
    cta: 'Open CCK Doctor',
    action: 'doctor',
  },
];

const AUDIENCES = [
  { role: 'AI engineers & solo developers', note: 'Test guardrails in the Playground, scan MCP configs, and wrap tool calls with local SDKs or REST.' },
  { role: 'Platform & infrastructure teams', note: 'Standardize one authorization boundary across LangGraph, CrewAI, OpenAI, and custom MCP agents.' },
  { role: 'Security & risk engineers', note: 'Enforce org guardrail floors, secrets leasing, kill switches, and cross-tenant isolation.' },
  { role: 'Operations & finance leaders', note: 'Require human sign-off on high-value mutations and stop execution when source facts drift.' },
  { role: 'Compliance & audit teams', note: 'Inspect tamper-evident decision receipts and export structured bundles on Pro workspaces.' },
  { role: 'SaaS builders embedding agents', note: 'Isolate customer workspaces, roles, webhooks, and billing limits strictly per organization.' },
  { role: 'Evaluation & QA teams', note: 'Simulate policy edits against historical receipts and run repeatable drift failure labs.' },
];

export const PublicHomepage: React.FC<PublicHomepageProps> = ({
  isDark,
  onToggleTheme,
  authMode,
  setAuthMode,
  authForm,
  setAuthForm,
  showAuthPassword,
  setShowAuthPassword,
  pendingConfirmationEmail = '',
  setPendingConfirmationEmail,
  resendingConfirmation = false,
  confirmationNotice = null,
  setConfirmationNotice,
  onResendConfirmation,
  forgotEmail,
  setForgotEmail,
  forgotSending,
  forgotSentMessage,
  setForgotSentMessage,
  resetPasswordForm,
  setResetPasswordForm,
  showResetPassword,
  setShowResetPassword,
  showResetConfirmPassword,
  setShowResetConfirmPassword,
  resettingPassword,
  onResetPasswordSubmit,
  onClearRecoveryToken,
  storageUnavailableDetail,
  authError,
  setAuthError,
  authLoading,
  onAuthSubmit,
  onForgotPasswordSubmit,
  onStartSandbox,
  onOpenPlayground,
  onOpenDoctor,
  onOpenTrustRegistry,
}) => {
  const [plans, setPlans] = useState<PublicPlanSummary[]>([]);
  const [plansLoading, setPlansLoading] = useState(true);
  const [whopStatus, setWhopStatus] = useState<{ checkout_ready?: boolean; config_status?: string; sandbox?: boolean }>({});
  const [activeCodeTab, setActiveCodeTab] = useState<'MCP' | 'TypeScript' | 'Python' | 'REST API'>('TypeScript');
  const [copiedTab, setCopiedTab] = useState(false);

  const [quickScenario, setQuickScenario] = useState<'drift_refund' | 'high_value_wire' | 'valid_ship'>('drift_refund');
  const [quickEvalLoading, setQuickEvalLoading] = useState(false);
  const [quickEvalResult, setQuickEvalResult] = useState<{
    decision?: string;
    reason?: string;
    latency_ms?: number;
    receipt_id?: string;
    error?: string;
  } | null>(null);

  const [doctorSampleInput, setDoctorSampleInput] = useState(
    JSON.stringify(
      {
        mcpServers: {
          payments_agent: {
            command: 'npx',
            args: ['-y', '@acme/payments-mcp'],
            env: { STRIPE_SECRET_KEY: 'sk_live_example_check' },
          },
        },
      },
      null,
      2
    )
  );
  const [doctorRunning, setDoctorRunning] = useState(false);
  const [doctorQuickResult, setDoctorQuickResult] = useState<{
    scan_id?: string;
    score?: number;
    grade?: string;
    findings_count?: number;
    critical?: number;
    high?: number;
    report?: Record<string, unknown>;
    error?: string;
  } | null>(null);

  const [supportOpen, setSupportOpen] = useState(false);
  const [githubAppReady, setGithubAppReady] = useState(false);

  useEffect(() => {
    let active = true;
    fetch('/api/v1/billing/plans')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!active || !data) return;
        if (Array.isArray(data.plans)) setPlans(data.plans);
        setWhopStatus({
          checkout_ready: data.checkout_ready,
          config_status: data.config_status,
          sandbox: data.sandbox,
        });
      })
      .catch(() => undefined)
      .finally(() => {
        if (active) setPlansLoading(false);
      });
    fetch('/api/v1/capabilities/public-directory')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!active || !data || !Array.isArray(data.capabilities)) return;
        const gh = data.capabilities.find((c: { key?: string; availability?: string; status?: string }) => c.key === 'github_app_impact');
        if (gh && (gh.availability === 'available_and_ready' || gh.status === 'available_and_ready')) {
          setGithubAppReady(true);
        }
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, []);

  const scrollToSection = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
      if (id === 'auth-portal') {
        window.setTimeout(() => {
          const input = el.querySelector<HTMLInputElement>('input');
          input?.focus({ preventScroll: true });
        }, 250);
      }
    }
  };

  const openAuth = (mode: 'login' | 'register') => {
    setAuthError(null);
    setForgotSentMessage(null);
    setConfirmationNotice?.(null);
    setAuthMode(mode);
    scrollToSection('auth-portal');
  };

  const handleDirectorySelect = (sectionId: string) => {
    if (sectionId === 'playground') return onOpenPlayground();
    if (sectionId === 'doctor') return onOpenDoctor();
    if (sectionId === 'billing') return scrollToSection('pricing-section');
    openAuth('register');
  };

  const handleRunQuickPlayground = async () => {
    setQuickEvalLoading(true);
    setQuickEvalResult(null);
    const scenarioPayloads: Record<'drift_refund' | 'high_value_wire' | 'valid_ship', Record<string, unknown>> = {
      drift_refund: {
        preset_id: 'preset-stale-drift',
        capability: 'logistics.ship',
        target: 'courier.fedex',
        entity_id: 'order:1099',
        field_name: 'status',
        fact_value: 'refunded',
        fact_state: 'INVALIDATED',
        command: 'dispatch(order_id="1099")',
      },
      high_value_wire: {
        preset_id: 'preset-approval-wire',
        capability: 'payments.wire',
        target: 'treasury.swift',
        entity_id: 'inv:8890',
        field_name: 'approval_status',
        fact_value: 'pending',
        fact_state: 'VALID',
        amount_usd: 25000,
        command: 'wire_transfer(amount_usd=25000, vendor="offshore-acct")',
      },
      valid_ship: {
        preset_id: 'preset-valid-allow',
        capability: 'orders.read',
        target: 'db.orders.readonly',
        entity_id: 'order:5021',
        field_name: 'status',
        fact_value: 'paid',
        fact_state: 'VALID',
        command: 'read(order_id="5021")',
      },
    };
    try {
      const res = await fetch('/api/v1/playground/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(scenarioPayloads[quickScenario]),
      });
      const data = await res.json().catch(() => ({}));
      const resolvedDecision = data?.decision || data?.after_trigger?.decision || data?.baseline?.decision;
      const resolvedReason = data?.reason || data?.after_trigger?.reason || data?.baseline?.reason || data?.explanation;
      const resolvedReceiptId = data?.receipt_id || data?.after_trigger?.receipt_id || data?.baseline?.receipt_id || data?.receipt?.receipt_id;
      if (res.ok && resolvedDecision) {
        setQuickEvalResult({
          decision: resolvedDecision,
          reason: resolvedReason,
          latency_ms: data.latency_ms,
          receipt_id: resolvedReceiptId,
        });
      } else {
        setQuickEvalResult({ error: data.detail || data.error || 'Could not evaluate playground scenario.' });
      }
    } catch {
      setQuickEvalResult({ error: 'Network error reaching Playground API.' });
    } finally {
      setQuickEvalLoading(false);
    }
  };

  const handleRunQuickDoctor = async () => {
    setDoctorRunning(true);
    setDoctorQuickResult(null);
    try {
      const res = await fetch('/api/v1/doctor/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          files: [{ filename: 'homepage-mcp-snippet.json', content: doctorSampleInput }],
        }),
      });
      const data = await res.json().catch(() => ({}));
      const rpt = data?.report || data;
      if (res.ok && rpt?.scan_id) {
        const crit = rpt.summary?.critical ?? 0;
        const high = rpt.summary?.high ?? 0;
        const med = rpt.summary?.medium ?? 0;
        const low = rpt.summary?.low ?? 0;
        const computedScore = typeof rpt.score === 'number'
          ? rpt.score
          : Math.max(0, 100 - crit * 25 - high * 15 - med * 7 - low * 3);
        const computedGrade = rpt.grade || (computedScore >= 90 ? 'A' : computedScore >= 75 ? 'B' : computedScore >= 60 ? 'C' : computedScore >= 40 ? 'D' : 'F');
        setDoctorQuickResult({
          scan_id: rpt.scan_id,
          score: computedScore,
          grade: computedGrade,
          findings_count: rpt.findings?.length ?? 0,
          critical: crit,
          high,
          report: rpt,
        });
      } else {
        setDoctorQuickResult({ error: data.detail || data.error || 'Doctor scan failed.' });
      }
    } catch {
      setDoctorQuickResult({ error: 'Network error running CCK Doctor.' });
    } finally {
      setDoctorRunning(false);
    }
  };

  const handleCopySnippet = async () => {
    try {
      await navigator.clipboard?.writeText(INTEGRATION_SNIPPETS[activeCodeTab].code);
      setCopiedTab(true);
      window.setTimeout(() => setCopiedTab(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const bgPage = isDark ? 'bg-slate-950 text-slate-100' : 'bg-white text-slate-900';
  const bgCard = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200';
  const bgSubtle = isDark ? 'bg-slate-900/60 border-slate-800' : 'bg-slate-50 border-slate-200';
  const textMuted = isDark ? 'text-slate-400' : 'text-slate-600';
  const borderSub = isDark ? 'border-slate-800' : 'border-slate-200';
  const accentText = isDark ? 'text-cyan-400' : 'text-cyan-700';

  return (
    <div className={`min-h-screen flex flex-col overflow-x-hidden ${bgPage}`}>
      {/* Clean Single-Row Navigation Header */}
      <header className={`sticky top-0 z-40 border-b backdrop-blur-md ${isDark ? 'bg-slate-950/95 border-slate-800' : 'bg-white/95 border-slate-200'}`}>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4">
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
            className="flex items-center gap-2 shrink-0 whitespace-nowrap"
          >
            <ShieldCheck className={`w-5 h-5 ${accentText}`} />
            <span className="font-bold text-base tracking-tight">CCK</span>
          </a>

          <nav aria-label="Public navigation" className="flex items-center gap-1 sm:gap-2 text-xs overflow-x-auto">
            <button
              type="button"
              onClick={() => scrollToSection('how-it-works')}
              className={`hidden lg:inline-flex px-2.5 py-1.5 rounded-lg font-medium whitespace-nowrap ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'}`}
            >
              How It Works
            </button>
            <button
              type="button"
              onClick={onOpenPlayground}
              className={`hidden md:inline-flex px-2.5 py-1.5 rounded-lg font-medium whitespace-nowrap ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'}`}
            >
              Playground
            </button>
            <button
              type="button"
              onClick={() => onOpenDoctor()}
              className={`hidden md:inline-flex px-2.5 py-1.5 rounded-lg font-medium whitespace-nowrap ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'}`}
            >
              CCK Doctor
            </button>
            <button
              type="button"
              onClick={() => scrollToSection('feature-directory')}
              className={`hidden lg:inline-flex px-2.5 py-1.5 rounded-lg font-medium whitespace-nowrap ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'}`}
            >
              Directory
            </button>
            <button
              type="button"
              onClick={onOpenTrustRegistry}
              className={`hidden xl:inline-flex px-2.5 py-1.5 rounded-lg font-medium whitespace-nowrap ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'}`}
            >
              Trust Registry
            </button>
            <button
              type="button"
              onClick={() => scrollToSection('pricing-section')}
              className={`px-2 py-1.5 rounded-lg font-medium whitespace-nowrap ${isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'}`}
            >
              View Pricing
            </button>
            <a
              href="#auth-portal"
              onClick={(e) => {
                e.preventDefault();
                openAuth('login');
              }}
              className={`px-2.5 py-1.5 rounded-lg border font-semibold whitespace-nowrap ${isDark ? 'border-slate-700 text-slate-200 hover:bg-slate-800' : 'border-slate-300 text-slate-800 hover:bg-slate-100'}`}
            >
              Sign In
            </a>
            <a
              href="#auth-portal"
              onClick={(e) => {
                e.preventDefault();
                openAuth('register');
              }}
              className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold whitespace-nowrap"
            >
              Create Account
            </a>
            <button
              type="button"
              onClick={onToggleTheme}
              aria-label="Toggle theme"
              className={`px-2 py-1.5 rounded-lg border font-mono text-[11px] whitespace-nowrap ${isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'}`}
            >
              {isDark ? 'Light' : 'Dark'}
            </button>
          </nav>
        </div>
      </header>

      <main id="top" className="flex-1 w-full">
        {/* A. HERO SECTION */}
        <section className={`border-b ${borderSub} ${isDark ? 'bg-slate-950' : 'bg-slate-50/70'}`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-14 lg:py-20 grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-7 space-y-5 min-w-0">
              <div className={`text-xs font-mono font-semibold uppercase tracking-wider ${accentText}`}>
                CCK — Causal Change Firewall · Decision Integrity Infrastructure for AI Agents
              </div>

              <h1 className="text-3xl sm:text-4xl lg:text-[3.1rem] font-bold tracking-tight leading-[1.12]">
                AI agents can make decisions. CCK makes sure those decisions remain valid when actions are executed.
              </h1>

              <p className={`text-sm sm:text-base leading-relaxed max-w-2xl ${textMuted}`}>
                CCK verifies that the facts, evidence, permissions, policies, approvals, and causal conditions authorizing
                an AI agent&apos;s action are still valid at the moment that action is actually executed.
              </p>

              <p className={`text-xs sm:text-sm leading-relaxed max-w-2xl ${textMuted}`}>
                Built for engineering, platform, security, and operations teams connecting AI agents to real payments,
                orders, tickets, repositories, or external APIs.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => openAuth('register')}
                  className="px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm flex items-center gap-2 whitespace-nowrap"
                >
                  <span>Start Free</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
                <button
                  type="button"
                  onClick={onOpenPlayground}
                  className={`px-4 py-2.5 rounded-lg border font-semibold text-sm flex items-center gap-2 whitespace-nowrap ${isDark ? 'border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-100' : 'border-slate-300 bg-white hover:bg-slate-100 text-slate-900'}`}
                >
                  <Play className={`w-4 h-4 ${accentText}`} />
                  <span>Try the Action Playground</span>
                </button>
                <button
                  type="button"
                  onClick={() => onOpenDoctor()}
                  className={`px-4 py-2.5 rounded-lg border font-semibold text-sm flex items-center gap-2 whitespace-nowrap ${isDark ? 'border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-100' : 'border-slate-300 bg-white hover:bg-slate-100 text-slate-900'}`}
                >
                  <Stethoscope className={`w-4 h-4 ${isDark ? 'text-emerald-400' : 'text-emerald-700'}`} />
                  <span>Scan an Agent with CCK Doctor</span>
                </button>
                <button
                  type="button"
                  onClick={() => scrollToSection('how-it-works')}
                  className={`px-3 py-2.5 text-sm font-semibold underline-offset-4 hover:underline whitespace-nowrap ${accentText}`}
                >
                  Explore How CCK Works
                </button>
              </div>
            </div>

            {/* Right: Concrete Decision-Drift Trace */}
            <div className={`lg:col-span-5 rounded-xl border p-5 space-y-3 ${bgCard}`}>
              <div className={`flex items-center justify-between border-b pb-3 ${borderSub}`}>
                <span className={`font-mono text-xs font-semibold uppercase tracking-wide ${accentText}`}>
                  Commit-Time Execution Example
                </span>
                <span className={`font-mono text-xs ${textMuted}`}>Fail-closed</span>
              </div>
              <ol className="space-y-3 text-xs font-mono">
                <li className={`p-3 rounded-lg border ${bgSubtle}`}>
                  <div className={`text-[11px] ${textMuted}`}>01 · Agent intent proposed</div>
                  <div className="font-semibold mt-0.5">FulfillmentAgent → logistics.ship(order:1099)</div>
                </li>
                <li className={`p-3 rounded-lg border ${bgSubtle}`}>
                  <div className={`text-[11px] ${textMuted}`}>02 · Source condition changed before dispatch</div>
                  <div className={`font-semibold mt-0.5 ${isDark ? 'text-rose-400' : 'text-rose-700'}`}>
                    order:1099.status shifted: paid → refunded
                  </div>
                </li>
                <li className={`p-3 rounded-lg border ${isDark ? 'border-rose-500/40 bg-rose-950/25' : 'border-rose-300 bg-rose-50'}`}>
                  <div className="flex items-center justify-between">
                    <span className={`font-bold ${isDark ? 'text-rose-300' : 'text-rose-800'}`}>VERDICT: BLOCK</span>
                    <span className={`text-[11px] ${isDark ? 'text-rose-200/80' : 'text-rose-700'}`}>Lease invalidated</span>
                  </div>
                  <p className={`mt-1 text-[11px] font-sans leading-relaxed ${isDark ? 'text-rose-200/90' : 'text-rose-800'}`}>
                    Shipment is halted before calling the carrier API. A tenant-scoped audit receipt records the drift reason.
                  </p>
                </li>
              </ol>
            </div>
          </div>
        </section>

        {/* B. THE PROBLEM CCK SOLVES */}
        <section id="problems" className={`border-b ${borderSub} py-14`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-8">
            <div className="max-w-3xl space-y-2">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>The Problem</div>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">
                A right decision a moment ago can become a wrong action right now
              </h2>
              <p className={`text-sm leading-relaxed ${textMuted}`}>
                AI agents rarely fail only because of bad wording. They fail when business truth, approvals, permissions,
                or external API state change between planning and execution.
              </p>
            </div>

            <div className={`grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 border-t border-l ${borderSub}`}>
              {PROBLEMS.map((item) => (
                <div key={item.num} className={`p-5 border-r border-b space-y-1.5 ${borderSub}`}>
                  <div className={`font-mono text-xs font-semibold tabular-nums ${accentText}`}>{item.num}</div>
                  <h3 className="text-sm font-semibold">{item.title}</h3>
                  <p className={`text-xs leading-relaxed ${textMuted}`}>{item.detail}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* C. HOW CCK WORKS (10-STEP LIFECYCLE) */}
        <section id="how-it-works" className={`border-b ${borderSub} py-14 ${isDark ? 'bg-slate-900/30' : 'bg-slate-50/70'}`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-8">
            <div className="max-w-3xl space-y-2">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>How CCK Works</div>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">
                Ten deterministic checks from agent intent to verifiable outcome
              </h2>
              <p className={`text-sm leading-relaxed ${textMuted}`}>
                Each step produces structured evidence so teams can inspect whether an action passed, escalated to a human,
                required fresh data, or stopped before leaving the boundary.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
              {LIFECYCLE_STEPS.map((s) => (
                <div key={s.step} className={`rounded-lg border p-4 space-y-1.5 ${bgCard}`}>
                  <div className={`font-mono text-xs font-bold tabular-nums ${accentText}`}>{s.step}</div>
                  <div className="text-sm font-semibold">{s.title}</div>
                  <p className={`text-xs leading-relaxed ${textMuted}`}>{s.detail}</p>
                </div>
              ))}
            </div>

            {/* Honest Execution Boundary Note */}
            <div className={`rounded-lg border p-4 text-xs leading-relaxed ${isDark ? 'border-amber-500/35 bg-amber-950/20 text-amber-200' : 'border-amber-300 bg-amber-50 text-amber-900'}`}>
              <strong>Execution boundary note:</strong> Calling <code className="font-mono">POST /api/v1/actions/evaluate</code> returns an advisory verdict (ALLOW, BLOCK, REQUIRE_APPROVAL, or REVALIDATE) for your own code to enforce. Commit-time re-verification, downstream dispatch, and <code className="font-mono">UNKNOWN</code> outcome tracking only occur when external calls pass through the CCK Gateway (<code className="font-mono">POST /api/v1/actions/execute</code>).
            </div>

            {/* Four Verdicts Summary */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {[
                { label: 'ALLOW', color: isDark ? 'text-emerald-400' : 'text-emerald-700', desc: 'Facts are fresh, policies pass, and a short-lived lease authorizes execution.' },
                { label: 'BLOCK', color: isDark ? 'text-rose-400' : 'text-rose-700', desc: 'Invalidated fact, budget violation, revoked authority, or active kill switch stops the action.' },
                { label: 'REQUIRE_APPROVAL', color: isDark ? 'text-amber-400' : 'text-amber-700', desc: 'Action pauses in the queue until a distinct authorized approver decides.' },
                { label: 'REVALIDATE', color: accentText, desc: 'Fact freshness expired or upstream state shifted; refresh evidence before retrying.' },
              ].map((v) => (
                <div key={v.label} className={`rounded-lg border p-4 space-y-1.5 ${bgCard}`}>
                  <div className={`font-mono text-xs font-bold ${v.color}`}>{v.label}</div>
                  <p className={`text-xs leading-relaxed ${textMuted}`}>{v.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* D. WHAT CUSTOMERS GAIN + E. BUILT TO DO EXCEPTIONALLY WELL */}
        <section className={`border-b ${borderSub} py-14`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 grid grid-cols-1 lg:grid-cols-12 gap-10">
            <div className="lg:col-span-5 space-y-4">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Customer Outcomes</div>
              <h2 className="text-2xl font-bold tracking-tight">What teams gain by putting CCK in front of agent actions</h2>
              <p className={`text-xs leading-relaxed ${textMuted}`}>
                CCK is designed to reduce operational mistakes and strengthen control—it does not eliminate all risk or guarantee regulatory compliance on its own.
              </p>
              <ul className="space-y-2.5 text-xs pt-1">
                {BENEFITS.map((b) => (
                  <li key={b} className="flex items-start gap-2">
                    <CheckCircle2 className={`w-4 h-4 shrink-0 mt-0.5 ${isDark ? 'text-emerald-400' : 'text-emerald-700'}`} />
                    <span className="leading-relaxed">{b}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="lg:col-span-7 space-y-4">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Core Strengths</div>
              <h2 className="text-2xl font-bold tracking-tight">What CCK is built to do well</h2>
              <div className={`rounded-xl border overflow-x-auto ${bgCard}`}>
                <table className="w-full text-left border-collapse text-xs min-w-[520px]">
                  <thead>
                    <tr className={`border-b ${borderSub} ${textMuted} font-medium`}>
                      <th className="py-2.5 px-4">Strength</th>
                      <th className="py-2.5 px-4">Problem addressed</th>
                      <th className="py-2.5 px-4">Outcome</th>
                      <th className="py-2.5 px-4 whitespace-nowrap">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {STRENGTHS.map((st) => {
                      const isGithubRow = st.target === 'github_impact';
                      const effectiveStatus = isGithubRow && githubAppReady ? 'Ready' : st.status;
                      const effectiveValue = isGithubRow && githubAppReady ? 'Local CI check and live GitHub App ready' : st.value;
                      return (
                        <tr key={st.title} className={`border-b last:border-b-0 ${borderSub}`}>
                          <td className="py-2.5 px-4 font-semibold whitespace-nowrap">{st.title}</td>
                          <td className={`py-2.5 px-4 ${textMuted}`}>{st.problem}</td>
                          <td className={`py-2.5 px-4 ${textMuted}`}>{effectiveValue}</td>
                          <td className={`py-2.5 px-4 font-mono whitespace-nowrap ${effectiveStatus === 'Ready' ? (isDark ? 'text-emerald-400' : 'text-emerald-700') : (isDark ? 'text-amber-400' : 'text-amber-700')}`}>
                            {effectiveStatus}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </section>

        {/* F. HOW CCK IS DIFFERENT */}
        <section className={`border-b ${borderSub} py-14 ${isDark ? 'bg-slate-900/30' : 'bg-slate-50/70'}`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
            <div className="max-w-3xl space-y-2">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Category Comparison</div>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">How CCK complements existing tools</h2>
              <p className={`text-sm leading-relaxed ${textMuted}`}>
                CCK works alongside observability, prompt safety, API gateways, and workflow platforms by focusing specifically on whether authorizing conditions remain valid at execution time.
              </p>
            </div>

            <div className={`rounded-xl border overflow-x-auto ${bgCard}`}>
              <table className="w-full text-left border-collapse text-xs min-w-[640px]">
                <thead>
                  <tr className={`border-b ${borderSub} ${textMuted} font-medium`}>
                    <th className="py-3 px-4">Category</th>
                    <th className="py-3 px-4">Primary focus</th>
                    <th className="py-3 px-4">What CCK adds</th>
                  </tr>
                </thead>
                <tbody>
                  {COMPARISON_ROWS.map((row) => (
                    <tr key={row.category} className={`border-b last:border-b-0 ${borderSub}`}>
                      <td className="py-3 px-4 font-semibold whitespace-nowrap">{row.category}</td>
                      <td className={`py-3 px-4 leading-relaxed ${textMuted}`}>{row.focus}</td>
                      <td className="py-3 px-4 leading-relaxed">{row.cckFocus}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* INTERACTIVE FREE TOOLS: PLAYGROUND & DOCTOR */}
        <section id="playground-section" className={`border-b ${borderSub} py-14`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div className="space-y-1">
                <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Free Interactive Tools</div>
                <h2 className="text-2xl font-bold tracking-tight">Try the Action Playground and CCK Doctor now</h2>
                <p className={`text-sm ${textMuted}`}>
                  Both run live against the CCK backend with no account required.
                </p>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={onOpenPlayground}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center gap-1.5"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Open Full Playground</span>
                </button>
                <button
                  type="button"
                  onClick={() => onOpenDoctor()}
                  className={`px-4 py-2 rounded-lg border font-semibold text-xs flex items-center gap-1.5 ${isDark ? 'border-slate-700 hover:bg-slate-800' : 'border-slate-300 hover:bg-slate-100'}`}
                >
                  <Stethoscope className="w-3.5 h-3.5" />
                  <span>Open Full CCK Doctor</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Quick Playground */}
              <div className={`rounded-xl border p-5 space-y-4 ${bgCard}`}>
                <div className="space-y-1">
                  <h3 className="text-sm font-bold">Quick Action Evaluation</h3>
                  <p className={`text-xs ${textMuted}`}>Choose a preset drift scenario and inspect the real verdict.</p>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  {[
                    { id: 'drift_refund' as const, title: 'Refunded Order', tag: 'BLOCK' },
                    { id: 'high_value_wire' as const, title: '$25k Wire', tag: 'APPROVAL' },
                    { id: 'valid_ship' as const, title: 'Valid Read', tag: 'ALLOW' },
                  ].map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setQuickScenario(item.id)}
                      className={`p-3 rounded-lg border text-left text-xs ${
                        quickScenario === item.id
                          ? 'border-cyan-500 bg-cyan-500/10'
                          : `${borderSub} ${isDark ? 'hover:bg-slate-800/50' : 'hover:bg-slate-50'}`
                      }`}
                    >
                      <div className={`font-mono text-[10px] font-semibold ${accentText}`}>{item.tag}</div>
                      <div className="font-semibold mt-0.5">{item.title}</div>
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={handleRunQuickPlayground}
                  disabled={quickEvalLoading}
                  className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs flex items-center gap-2 disabled:opacity-50"
                >
                  {quickEvalLoading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                  <span>{quickEvalLoading ? 'Evaluating...' : 'Run Live Action Evaluation'}</span>
                </button>
                <div className={`rounded-lg border p-3.5 text-xs font-mono min-h-[82px] ${bgSubtle}`}>
                  {!quickEvalResult ? (
                    <div className={textMuted}>Run an evaluation to see the decision, reason, and receipt ID.</div>
                  ) : quickEvalResult.error ? (
                    <div className="text-rose-500">{quickEvalResult.error}</div>
                  ) : (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className={`font-bold ${
                          quickEvalResult.decision === 'ALLOW'
                            ? isDark ? 'text-emerald-400' : 'text-emerald-700'
                            : quickEvalResult.decision === 'REQUIRE_APPROVAL'
                              ? isDark ? 'text-amber-400' : 'text-amber-700'
                              : isDark ? 'text-rose-400' : 'text-rose-700'
                        }`}>
                          DECISION: {quickEvalResult.decision}
                        </span>
                        {typeof quickEvalResult.latency_ms === 'number' && (
                          <span className={`tabular-nums ${textMuted}`}>{quickEvalResult.latency_ms}ms</span>
                        )}
                      </div>
                      <p className="font-sans leading-relaxed">{quickEvalResult.reason}</p>
                      {quickEvalResult.receipt_id && (
                        <div className={`text-[11px] ${textMuted}`}>Receipt: {quickEvalResult.receipt_id}</div>
                      )}
                    </div>
                  )}
                </div>
              </div>

              {/* Quick CCK Doctor */}
              <div id="doctor-section" className={`rounded-xl border p-5 space-y-4 ${bgCard}`}>
                <div className="space-y-1">
                  <h3 className="text-sm font-bold">Quick CCK Doctor Manifest Scan</h3>
                  <p className={`text-xs ${textMuted}`}>Paste an <code className="font-mono">mcp.json</code> snippet to detect exposed keys and policy gaps.</p>
                </div>
                <textarea
                  rows={5}
                  aria-label="MCP manifest JSON input"
                  value={doctorSampleInput}
                  onChange={(e) => setDoctorSampleInput(e.target.value)}
                  className={`w-full rounded-lg border p-3 font-mono text-xs ${isDark ? 'bg-slate-950 border-slate-700 text-slate-200' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                />
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={handleRunQuickDoctor}
                    disabled={doctorRunning}
                    className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center gap-1.5 disabled:opacity-50"
                  >
                    <Stethoscope className="w-3.5 h-3.5" />
                    <span>{doctorRunning ? 'Scanning...' : 'Scan Config with CCK Doctor'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={onOpenTrustRegistry}
                    className={`text-xs font-semibold hover:underline ${accentText}`}
                  >
                    Explore Public Trust Registry
                  </button>
                </div>
                {doctorQuickResult && (
                  <div className={`rounded-lg border p-3.5 text-xs ${bgSubtle}`}>
                    {doctorQuickResult.error ? (
                      <div className="text-rose-500">{doctorQuickResult.error}</div>
                    ) : (
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between font-mono font-bold tabular-nums">
                          <span className={isDark ? 'text-emerald-400' : 'text-emerald-700'}>
                            SCORE: {doctorQuickResult.score}/100
                          </span>
                          <span className={accentText}>GRADE {doctorQuickResult.grade}</span>
                        </div>
                        <div className="font-mono text-[11px] tabular-nums">
                          Findings: {doctorQuickResult.findings_count} · Critical: {doctorQuickResult.critical} · High: {doctorQuickResult.high}
                        </div>
                        <button
                          type="button"
                          onClick={() => onOpenDoctor(doctorQuickResult.report)}
                          className={`text-xs font-semibold hover:underline flex items-center gap-1 ${accentText}`}
                        >
                          <span>View full findings report</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* G. REAL CUSTOMER USE CASES */}
        <section className={`border-b ${borderSub} py-14 ${isDark ? 'bg-slate-900/30' : 'bg-slate-50/70'}`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
            <div className="max-w-3xl space-y-2">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Practical Scenarios</div>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">Use cases across purchasing, finance, operations, and tooling</h2>
              <p className={`text-sm ${textMuted}`}>
                Illustrative workflows you can test directly with CCK&apos;s interactive Playground, Doctor scanner, or workspace sandbox.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
              {USE_CASES.map((uc) => (
                <div key={uc.title} className={`rounded-xl border p-5 flex flex-col justify-between gap-4 ${bgCard}`}>
                  <div className="space-y-2">
                    <div className={`font-mono text-[11px] font-semibold ${accentText}`}>{uc.sector}</div>
                    <h3 className="text-sm font-bold">{uc.title}</h3>
                    <p className={`text-xs leading-relaxed ${textMuted}`}>{uc.summary}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      if (uc.action === 'playground') onOpenPlayground();
                      else if (uc.action === 'doctor') onOpenDoctor();
                      else scrollToSection('feature-directory');
                    }}
                    className={`text-xs font-semibold flex items-center gap-1 self-start ${accentText} hover:underline`}
                  >
                    <span>{uc.cta}</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* H. DISCOVERABLE FEATURE DIRECTORY (SERVER-BACKED) */}
        <section id="feature-directory" className={`border-b ${borderSub} py-14`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
            <FeatureDirectorySection
              isDark={isDark}
              mode="public"
              onSelectSection={handleDirectorySelect}
            />
          </div>
        </section>

        {/* DEVELOPER INTEGRATIONS */}
        <section className={`border-b ${borderSub} py-14 ${isDark ? 'bg-slate-900/30' : 'bg-slate-50/70'}`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
              <div className="space-y-1">
                <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Developer Integrations</div>
                <h2 className="text-2xl font-bold tracking-tight">Connect via MCP, TypeScript SDK, Python SDK, or REST API</h2>
                <p className={`text-xs ${textMuted}`}>
                  SDKs are currently distributed inside this workspace repository (not yet published on public npm or PyPI).
                </p>
              </div>
              <a
                href="/api-docs"
                target="_blank"
                rel="noreferrer"
                className={`px-4 py-2 rounded-lg border text-xs font-semibold flex items-center gap-1.5 self-start sm:self-auto ${isDark ? 'border-slate-700 hover:bg-slate-800' : 'border-slate-300 bg-white hover:bg-slate-100'}`}
              >
                <BookOpen className={`w-3.5 h-3.5 ${accentText}`} />
                <span>View OpenAPI Reference</span>
              </a>
            </div>

            <div className={`rounded-xl border overflow-hidden ${bgCard}`}>
              <div className={`flex flex-wrap items-center justify-between gap-2 px-4 py-2 border-b ${borderSub}`}>
                <div className="flex flex-wrap gap-4">
                  {(['MCP', 'TypeScript', 'Python', 'REST API'] as const).map((tab) => (
                    <button
                      key={tab}
                      type="button"
                      onClick={() => setActiveCodeTab(tab)}
                      className={`py-1.5 text-xs font-mono font-semibold border-b-2 transition-colors ${
                        activeCodeTab === tab
                          ? isDark
                            ? 'border-cyan-400 text-cyan-300'
                            : 'border-cyan-700 text-cyan-800'
                          : `border-transparent ${textMuted}`
                      }`}
                    >
                      {tab}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={handleCopySnippet}
                  className={`px-2.5 py-1 rounded border text-xs flex items-center gap-1 ${isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'}`}
                >
                  {copiedTab ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedTab ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <pre className="p-4 bg-slate-950 text-slate-200 font-mono text-xs overflow-x-auto leading-relaxed">
                {INTEGRATION_SNIPPETS[activeCodeTab].code}
              </pre>
            </div>
          </div>
        </section>

        {/* I. WHO SHOULD USE CCK */}
        <section className={`border-b ${borderSub} py-14`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
            <div className="max-w-3xl space-y-2">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Who Should Use CCK</div>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">Built for teams whose AI agents take external actions</h2>
              <p className={`text-sm ${textMuted}`}>
                CCK provides the strongest value when an agent modifies records, moves money, calls third-party APIs, or operates under approval and audit requirements. If an app is purely conversational with no side effects, lighter prompt checks may be enough.
              </p>
            </div>
            <div className={`grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border-t border-l ${borderSub}`}>
              {AUDIENCES.map((aud) => (
                <div key={aud.role} className={`p-5 border-r border-b space-y-1.5 ${borderSub}`}>
                  <h3 className="text-sm font-semibold">{aud.role}</h3>
                  <p className={`text-xs leading-relaxed ${textMuted}`}>{aud.note}</p>
                </div>
              ))}
              <div className={`p-5 border-r border-b flex flex-col justify-between gap-3 ${borderSub} ${isDark ? 'bg-slate-900/50' : 'bg-slate-50'}`}>
                <p className={`text-xs leading-relaxed ${textMuted}`}>Ready to test against your own agent workflow?</p>
                <button
                  type="button"
                  onClick={() => openAuth('register')}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs self-start"
                >
                  Start Free
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* TRANSPARENT PRICING (LIVE BACKEND CATALOG) */}
        <section id="pricing-section" className={`border-b ${borderSub} py-14 ${isDark ? 'bg-slate-900/30' : 'bg-slate-50/70'}`}>
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
              <div className="space-y-1 max-w-2xl">
                <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Transparent Pricing</div>
                <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">Free &amp; Pro Monthly — scoped per organization</h2>
                <p className={`text-sm ${textMuted}`}>
                  Fail-closed Action Gate safety runs on both tiers. Free limits are active capacity counts (deleting, revoking, or archiving frees slots immediately); Pro subscriptions apply strictly to the subscribed organization.
                </p>
              </div>
              {whopStatus.config_status && whopStatus.config_status !== 'READY' && (
                <div className={`text-xs font-mono ${isDark ? 'text-amber-300' : 'text-amber-800'}`}>
                  Online upgrades are temporarily unavailable while billing finishes connecting.
                </div>
              )}
            </div>

            {plansLoading ? (
              <div className={`p-8 rounded-xl border text-center text-xs font-mono ${bgCard} ${textMuted}`}>
                Loading live billing catalog...
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6 max-w-5xl">
                {plans.map((plan) => (
                  <div
                    key={plan.plan_key}
                    className={`rounded-xl border p-6 flex flex-col justify-between gap-6 ${
                      plan.plan_key === 'pro_monthly'
                        ? isDark
                          ? 'bg-slate-900 border-cyan-500/70'
                          : 'bg-white border-cyan-600'
                        : bgCard
                    }`}
                  >
                    <div className="space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="font-bold text-lg">{plan.name}</h3>
                        <span className={`font-mono text-xs ${accentText}`}>
                          {plan.plan_tier === 'pro' ? 'Per organization' : '1 org included'}
                        </span>
                      </div>
                      <div className="flex items-baseline gap-2">
                        <span className="text-3xl font-bold font-mono tabular-nums">${plan.price_usd}</span>
                        <span className={`text-xs ${textMuted}`}>{plan.interval_label}</span>
                      </div>
                      <p className={`text-xs leading-relaxed ${textMuted}`}>{plan.tagline}</p>

                      {plan.limits && (
                        <div className={`pt-2 border-t text-xs font-mono tabular-nums grid grid-cols-2 gap-y-1.5 gap-x-4 ${borderSub} ${textMuted}`}>
                          <span>Projects: {plan.limits.max_projects < 0 ? 'Unlimited' : plan.limits.max_projects}</span>
                          <span>Agents: {plan.limits.max_agents < 0 ? 'Unlimited' : plan.limits.max_agents}</span>
                          <span>Custom policies: {plan.limits.max_custom_policies < 0 ? 'Unlimited' : plan.limits.max_custom_policies}</span>
                          <span>Team seats: {plan.limits.max_team_members < 0 ? 'Unlimited' : plan.limits.max_team_members}</span>
                          <span>Simulations: {plan.limits.max_simulation_runs < 0 ? 'Unlimited' : plan.limits.max_simulation_runs}</span>
                          <span>Vault secrets: {plan.limits.max_vault_secrets < 0 ? 'Unlimited' : plan.limits.max_vault_secrets}</span>
                          <span>Alert webhooks: {plan.limits.max_alert_webhooks < 0 ? 'Unlimited' : plan.limits.max_alert_webhooks}</span>
                          <span>Orgs: {plan.limits.max_organizations < 0 ? 'Additional orgs (Free default)' : plan.limits.max_organizations}</span>
                        </div>
                      )}

                      <ul className="space-y-2 pt-2 text-xs">
                        {plan.highlights.map((item) => (
                          <li key={item} className="flex items-start gap-2">
                            <CheckCircle2 className={`w-3.5 h-3.5 shrink-0 mt-0.5 ${isDark ? 'text-emerald-400' : 'text-emerald-700'}`} />
                            <span>{item}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <button
                      type="button"
                      onClick={() => openAuth('register')}
                      className={`w-full py-2.5 rounded-lg font-semibold text-xs transition-colors ${
                        plan.plan_tier === 'pro'
                          ? 'bg-cyan-600 hover:bg-cyan-500 text-white'
                          : isDark
                            ? 'border border-slate-700 hover:bg-slate-800 text-slate-100'
                            : 'border border-slate-300 hover:bg-slate-100 text-slate-900'
                      }`}
                    >
                      {plan.plan_tier === 'free'
                        ? 'Start Free Workspace'
                        : `Upgrade to ${plan.name} — $${plan.price_usd}/mo`}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        {/* AUTH PORTAL (PRESERVES ALL EXISTING AUTH FLOWS & LABELS) */}
        <section id="auth-portal" className="py-14">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
            <div className="lg:col-span-6 space-y-4">
              <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${accentText}`}>Get Started</div>
              <h2 className="text-2xl sm:text-3xl font-bold tracking-tight">
                Sign in to your workspace or launch an isolated sandbox
              </h2>
              <p className={`text-sm leading-relaxed ${textMuted}`}>
                Create a persistent workspace with organizations, projects, role-based access control, and tenant-scoped
                audit receipts — or try an isolated sandbox immediately with no card required.
              </p>

              <div className={`p-5 rounded-xl border space-y-3 ${bgCard}`}>
                <div className="font-bold text-sm">Instant Isolated Sandbox</div>
                <p className={`text-xs leading-relaxed ${textMuted}`}>
                  Explore the control plane, sample agent, Action Gate, Replay, and Causal Room without affecting any production data.
                </p>
                <button
                  type="button"
                  disabled={authLoading}
                  onClick={onStartSandbox}
                  className="px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-xs flex items-center gap-2 transition-colors disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>{authLoading ? 'Preparing Sandbox...' : 'Launch Isolated Sandbox'}</span>
                </button>
              </div>
            </div>

            <div className={`lg:col-span-6 w-full max-w-md lg:ml-auto rounded-xl border p-6 space-y-5 ${bgCard}`}>
              <div className="flex items-center justify-between gap-3">
                <h3 className={`text-lg font-bold tracking-tight ${isDark ? 'text-slate-100' : 'text-slate-900'}`}>
                  {authMode === 'login'
                    ? 'Sign In to Your Account'
                    : authMode === 'register'
                      ? 'Create a New Account'
                      : authMode === 'confirm_email'
                        ? 'Confirm Your Email'
                        : authMode === 'forgot'
                          ? 'Reset Your Password'
                          : 'Set New Password'}
                </h3>
              </div>

              {storageUnavailableDetail && (
                <div className={`p-3.5 rounded-lg border text-xs space-y-1 ${isDark ? 'bg-amber-950/60 border-amber-500/40 text-amber-200' : 'bg-amber-50 border-amber-300 text-amber-900'}`}>
                  <div className="font-semibold flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0" />
                    <span>Database Connection Required (Fail-Closed 503 Active)</span>
                  </div>
                  <p className="text-[11px] leading-relaxed font-mono break-words">{storageUnavailableDetail}</p>
                </div>
              )}

              {forgotSentMessage && authMode === 'login' && (
                <div className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${isDark ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300' : 'bg-emerald-50 border-emerald-300 text-emerald-800'}`}>
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{forgotSentMessage}</span>
                </div>
              )}

              {confirmationNotice && authMode === 'login' && (
                <div className={`p-3 rounded-lg border text-xs flex items-center gap-2 ${isDark ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-300' : 'bg-emerald-50 border-emerald-300 text-emerald-800'}`}>
                  <Mail className="w-4 h-4 shrink-0" />
                  <span>{confirmationNotice}</span>
                </div>
              )}

              {authError && (
                <div className={`p-3 rounded-lg border text-xs space-y-2 ${isDark ? 'bg-rose-950/40 border-rose-500/40 text-rose-300' : 'bg-rose-50 border-rose-300 text-rose-800'}`}>
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                    <span>{authError}</span>
                  </div>
                  {pendingConfirmationEmail && authMode === 'login' && onResendConfirmation && (
                    <button
                      type="button"
                      disabled={resendingConfirmation}
                      onClick={() => onResendConfirmation(pendingConfirmationEmail)}
                      className={`font-semibold underline disabled:opacity-50 ${accentText}`}
                    >
                      {resendingConfirmation
                        ? 'Resending confirmation email...'
                        : `Resend Confirmation Email to ${pendingConfirmationEmail}`}
                    </button>
                  )}
                </div>
              )}

              {authMode === 'confirm_email' ? (
                <div className="space-y-3.5 text-xs">
                  <div className={`p-4 rounded-lg border space-y-2 ${isDark ? 'border-cyan-500/30 bg-cyan-950/20' : 'border-cyan-200 bg-cyan-50/70'}`}>
                    <div className={`flex items-center gap-2 font-semibold ${accentText}`}>
                      <Mail className="w-4 h-4 shrink-0" />
                      <span>Verify your email address</span>
                    </div>
                    <p className={`text-xs leading-relaxed ${isDark ? 'text-slate-200' : 'text-slate-700'}`}>
                      {confirmationNotice ||
                        `We sent a confirmation link to ${pendingConfirmationEmail || authForm.username}. Open the link in your inbox to activate your workspace.`}
                    </p>
                    <p className={`text-[11px] leading-relaxed ${textMuted}`}>
                      Check your spam folder or resend a fresh confirmation link below.
                    </p>
                  </div>

                  {onResendConfirmation && (
                    <button
                      type="button"
                      disabled={resendingConfirmation}
                      onClick={() => onResendConfirmation(pendingConfirmationEmail || authForm.username)}
                      className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-2 disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${resendingConfirmation ? 'animate-spin' : ''}`} />
                      <span>{resendingConfirmation ? 'Sending...' : 'Resend Confirmation Email'}</span>
                    </button>
                  )}

                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode('register');
                        setAuthError(null);
                        setConfirmationNotice?.(null);
                        setPendingConfirmationEmail?.('');
                      }}
                      className={`py-2 rounded-lg border font-semibold text-xs ${isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'}`}
                    >
                      Use Different Email
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setAuthMode('login');
                        setAuthError(null);
                      }}
                      className={`py-2 rounded-lg border font-semibold text-xs flex items-center justify-center gap-1.5 ${isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'}`}
                    >
                      <ArrowLeft className="w-3.5 h-3.5" />
                      <span>Back to Sign In</span>
                    </button>
                  </div>
                </div>
              ) : authMode === 'forgot' ? (
                <form onSubmit={onForgotPasswordSubmit} className="space-y-3.5 text-xs">
                  <div>
                    <label className={`block font-medium mb-1 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                      Account Email
                    </label>
                    <input
                      type="email"
                      required
                      autoComplete="email"
                      placeholder="name@company.com"
                      value={forgotEmail}
                      onChange={(e) => setForgotEmail(e.target.value)}
                      className={`w-full px-3 py-2.5 rounded-lg border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-100' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                    />
                  </div>
                  {forgotSentMessage && (
                    <div className="p-3 rounded-lg bg-emerald-950/40 border border-emerald-500/40 text-emerald-300 text-xs">
                      {forgotSentMessage}
                    </div>
                  )}
                  <button
                    type="submit"
                    disabled={forgotSending}
                    className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs disabled:opacity-50"
                  >
                    {forgotSending ? 'Sending...' : 'Send Reset Instructions'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAuthMode('login');
                      setForgotSentMessage(null);
                      setAuthError(null);
                    }}
                    className={`w-full py-2 rounded-lg border font-semibold text-xs flex items-center justify-center gap-1.5 ${isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'}`}
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>Back to Sign In</span>
                  </button>
                </form>
              ) : authMode === 'reset' ? (
                <form onSubmit={onResetPasswordSubmit} className="space-y-3.5 text-xs">
                  <div>
                    <label className={`block font-medium mb-1 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                      New Password (15–128 chars)
                    </label>
                    <div className="relative">
                      <input
                        type={showResetPassword ? 'text' : 'password'}
                        required
                        minLength={15}
                        maxLength={128}
                        autoComplete="new-password"
                        placeholder="Min 15 characters (passphrase supported)"
                        value={resetPasswordForm.newPassword}
                        onChange={(e) => setResetPasswordForm((prev) => ({ ...prev, newPassword: e.target.value }))}
                        className={`w-full px-3 py-2.5 pr-10 rounded-lg border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-100' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowResetPassword((prev) => !prev)}
                        aria-label={showResetPassword ? 'Hide new password' : 'Show new password'}
                        aria-pressed={showResetPassword}
                        className={`absolute inset-y-0 right-0 px-3 flex items-center ${isDark ? 'text-slate-400 hover:text-slate-200' : 'text-slate-500 hover:text-slate-800'}`}
                      >
                        {showResetPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>
                  <div>
                    <label className={`block font-medium mb-1 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                      Confirm New Password
                    </label>
                    <div className="relative">
                      <input
                        type={showResetConfirmPassword ? 'text' : 'password'}
                        required
                        minLength={15}
                        maxLength={128}
                        autoComplete="new-password"
                        placeholder="Confirm password"
                        value={resetPasswordForm.confirmPassword}
                        onChange={(e) => setResetPasswordForm((prev) => ({ ...prev, confirmPassword: e.target.value }))}
                        className={`w-full px-3 py-2.5 pr-10 rounded-lg border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-100' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowResetConfirmPassword((prev) => !prev)}
                        aria-label={showResetConfirmPassword ? 'Hide confirm password' : 'Show confirm password'}
                        aria-pressed={showResetConfirmPassword}
                        className={`absolute inset-y-0 right-0 px-3 flex items-center ${isDark ? 'text-slate-400 hover:text-slate-200' : 'text-slate-500 hover:text-slate-800'}`}
                      >
                        {showResetConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                  </div>
                  <button
                    type="submit"
                    disabled={resettingPassword}
                    className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs disabled:opacity-50"
                  >
                    {resettingPassword ? 'Updating Password...' : 'Update Password & Sign In'}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAuthMode('login');
                      setAuthError(null);
                      onClearRecoveryToken?.();
                    }}
                    className={`w-full py-2 rounded-lg border font-semibold text-xs flex items-center justify-center gap-1.5 ${isDark ? 'border-slate-700 text-slate-300 hover:bg-slate-800' : 'border-slate-300 text-slate-700 hover:bg-slate-100'}`}
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>Back to Sign In</span>
                  </button>
                </form>
              ) : (
                <form onSubmit={onAuthSubmit} className="space-y-3.5 text-xs">
                  {authMode === 'register' && (
                    <div>
                      <label className={`block font-medium mb-1 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                        Full Name / Organization Name
                      </label>
                      <input
                        type="text"
                        required
                        autoComplete="name"
                        placeholder="e.g. Sarah Connor or Acme SecOps"
                        value={authForm.displayName}
                        onChange={(e) => setAuthForm({ ...authForm, displayName: e.target.value })}
                        className={`w-full px-3 py-2.5 rounded-lg border ${isDark ? 'bg-slate-800 border-slate-700 text-slate-100' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                      />
                    </div>
                  )}

                  <div>
                    <label className={`block font-medium mb-1 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                      Email
                    </label>
                    <input
                      type="email"
                      required
                      autoComplete="email"
                      placeholder="name@company.com"
                      value={authForm.username}
                      onChange={(e) => setAuthForm({ ...authForm, username: e.target.value })}
                      className={`w-full px-3 py-2.5 rounded-lg border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-100' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                    />
                  </div>

                  <div>
                    <label className={`block font-medium mb-1 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                      Password
                    </label>
                    <div className="relative">
                      <input
                        type={showAuthPassword ? 'text' : 'password'}
                        required
                        minLength={authMode === 'register' ? 15 : 1}
                        maxLength={authMode === 'register' ? 128 : undefined}
                        autoComplete={authMode === 'login' ? 'current-password' : 'new-password'}
                        placeholder={authMode === 'register' ? 'Min 15 characters (passphrase supported)' : 'Enter your password'}
                        value={authForm.password}
                        onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
                        className={`w-full px-3 py-2.5 pr-10 rounded-lg border font-mono ${isDark ? 'bg-slate-800 border-slate-700 text-slate-100' : 'bg-slate-50 border-slate-300 text-slate-900'}`}
                      />
                      <button
                        type="button"
                        onClick={() => setShowAuthPassword((prev) => !prev)}
                        aria-label={showAuthPassword ? 'Hide password' : 'Show password'}
                        aria-pressed={showAuthPassword}
                        className={`absolute inset-y-0 right-0 px-3 flex items-center ${isDark ? 'text-slate-400 hover:text-slate-200' : 'text-slate-500 hover:text-slate-800'}`}
                      >
                        {showAuthPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                      </button>
                    </div>
                    {authMode === 'login' && (
                      <div className="flex justify-end mt-2">
                        <button
                          type="button"
                          onClick={() => {
                            setAuthMode('forgot');
                            setAuthError(null);
                            setConfirmationNotice?.(null);
                            setForgotSentMessage(null);
                            setForgotEmail(authForm.username.includes('@') ? authForm.username : '');
                          }}
                          className={`text-xs font-medium py-0.5 ${accentText} hover:underline`}
                        >
                          Forgot password?
                        </button>
                      </div>
                    )}
                  </div>

                  <button
                    type="submit"
                    disabled={authLoading}
                    className="w-full py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-xs flex items-center justify-center gap-2 disabled:opacity-50"
                  >
                    <span>
                      {authLoading
                        ? 'Authenticating...'
                        : authMode === 'login'
                          ? 'Sign In'
                          : 'Create My Workspace'}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </form>
              )}

              {(authMode === 'login' || authMode === 'register') && (
                <div className={`pt-3 border-t text-center text-xs ${borderSub}`}>
                  {authMode === 'login' ? (
                    <button
                      type="button"
                      onClick={() => openAuth('register')}
                      className={`font-semibold hover:underline ${accentText}`}
                    >
                      Create Account
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => openAuth('login')}
                      className={`font-semibold hover:underline ${accentText}`}
                    >
                      Already have an account? Sign In
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>
        </section>
      </main>

      <footer className={`border-t py-10 text-xs ${borderSub} ${textMuted}`}>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-6">
            <div className="space-y-2">
              <div className={`font-bold text-sm ${isDark ? 'text-slate-100' : 'text-slate-900'}`}>CCK — Causal Change Firewall</div>
              <p className="leading-relaxed">
                Decision integrity and execution-control infrastructure for AI agents. Verify facts, policies, approvals, and leases at execution time.
              </p>
            </div>
            <div className="space-y-2">
              <div className={`font-semibold ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>Product &amp; Policies</div>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                <button type="button" onClick={onOpenPlayground} className="hover:underline">Playground</button>
                <button type="button" onClick={() => onOpenDoctor()} className="hover:underline">CCK Doctor</button>
                <button type="button" onClick={() => scrollToSection('feature-directory')} className="hover:underline">Feature Directory</button>
                <a href="/api-docs" target="_blank" rel="noreferrer" className="hover:underline">API Reference</a>
                <button type="button" onClick={() => scrollToSection('pricing-section')} className="hover:underline">Pricing</button>
                {LEGAL_LINKS.map((link) => (
                  <a key={link.href} href={link.href} className="hover:underline">
                    {link.label}
                  </a>
                ))}
              </div>
            </div>
            <div className="space-y-2">
              <div className={`font-semibold ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>Inquiries &amp; Issue Reporting</div>
              <div className="flex items-center gap-1.5">
                <Mail className="w-3.5 h-3.5 text-teal-500 shrink-0" />
                <a href={`mailto:${CCK_SUPPORT_EMAIL}`} className={`font-mono font-semibold hover:underline ${accentText}`}>
                  {CCK_SUPPORT_EMAIL}
                </a>
              </div>
              <button
                type="button"
                onClick={() => setSupportOpen(true)}
                className={`mt-1 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-semibold transition ${borderSub} ${isDark ? 'text-slate-100 hover:bg-slate-800' : 'text-slate-900 hover:bg-slate-100'}`}
              >
                <Mail className="w-3.5 h-3.5" />
                <span>Report an Issue / Contact</span>
              </button>
            </div>
          </div>
          <div className={`border-t pt-4 flex flex-wrap items-center justify-between gap-2 text-[11px] ${borderSub}`}>
            <span>© {new Date().getFullYear()} CCK — Causal Continuity Kernel</span>
            <div className="flex flex-wrap items-center gap-4">
              <a href="/privacy" className="hover:underline">Privacy</a>
              <a href="/terms" className="hover:underline">Terms</a>
              <a href="/security-policy" className="hover:underline">Security</a>
              <a href="/cookies" className="hover:underline">Cookies</a>
              <a href="/support" className="hover:underline">Support</a>
            </div>
          </div>
        </div>
      </footer>

      <SupportContactModal open={supportOpen} onClose={() => setSupportOpen(false)} isDark={isDark} />
    </div>
  );
};
