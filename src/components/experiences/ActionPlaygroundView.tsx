import React, { useState, useEffect, useCallback } from 'react';
import {
  FlaskConical,
  Play,
  Download,
  Share2,
  ArrowRight,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Copy,
  Check,
  Terminal,
  Sparkles,
  ShieldAlert,
  ArrowLeft,
  Info,
} from 'lucide-react';

export interface PlaygroundFactSpec {
  entity_id: string;
  field_name: string;
  value: unknown;
  source: string;
  ttl_seconds: number;
  evidence_ttl_seconds?: number;
}

export interface PlaygroundScenarioSpec {
  scenario_id: string;
  title: string;
  description: string;
  trigger_type: string;
  natural_language_prompt?: string;
  capability: string;
  target: string;
  entity_id: string;
  command: string;
  amount_usd?: number;
  destination?: string;
  parameters: Record<string, unknown>;
  idempotency_key: string;
  facts: PlaygroundFactSpec[];
  dependencies: Array<{
    action_capability: string;
    required_fact_entity: string;
    required_fact_field: string;
    max_age_seconds: number;
  }>;
  policies: Array<Record<string, unknown>>;
  requires_delegation?: boolean;
  after_trigger: {
    label: string;
    detail: string;
    fact_mutation?: {
      entity_id: string;
      field_name: string;
      new_value: unknown;
      new_state?: string;
      reason: string;
    };
    parameter_mutation?: Record<string, unknown>;
    destination_mutation?: string;
    expire_evidence?: boolean;
    revoke_delegation?: boolean;
    duplicate_with_different_payload?: boolean;
    simulate_downstream_timeout?: boolean;
  };
}

export interface PlaygroundEvaluationResult {
  run_id: string;
  scenario: PlaygroundScenarioSpec;
  execution_mode: 'LIVE_CCK_EXECUTION' | 'LOCAL_SIMULATION' | 'STATIC_ANALYSIS';
  execution_honesty_notice: string;
  baseline: {
    decision: string;
    lease_id?: string;
    lease_status?: string;
    receipt_id?: string;
    action_digest?: string;
    reason: string;
    execution_mode: string;
  };
  after_trigger: {
    decision: string;
    http_status?: number;
    lease_status: string;
    receipt_id?: string;
    causal_impact_id?: string;
    invalidated_lease_ids: string[];
    drifted_conditions: string[];
    downstream_dispatched: boolean;
    reason: string;
    execution_mode: string;
  };
  decision_flipped: boolean;
  verdict_delta: string;
  causal_chain: Array<{
    step: number;
    stage: string;
    label: string;
    status: string;
    detail: string;
    execution_mode: string;
  }>;
  remediation_guidance: string[];
  evaluated_at: string;
}

interface ActionPlaygroundViewProps {
  isDark: boolean;
  isAuthenticated: boolean;
  apiFetch?: (path: string, init?: RequestInit) => Promise<Response>;
  initialShareToken?: string | null;
  initialScenario?: PlaygroundScenarioSpec | null;
  publicOnlyMode?: boolean;
  onExitPublicMode?: () => void;
  onConvertToLiveSuccess?: (section: 'facts' | 'dependencies' | 'actiongate') => void;
  onLaunchSandboxWithPlayground?: (scenario?: PlaygroundScenarioSpec | null) => void;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

const TRIGGER_OPTIONS = [
  { value: '', label: 'Auto-detect from rule description' },
  { value: 'REFUND_AFTER_SHIPMENT_APPROVAL', label: '1. Refund After Shipment Approval' },
  { value: 'BENEFICIARY_CHANGED_AFTER_PAYMENT_APPROVAL', label: '2. Beneficiary Changed After Payment Approval' },
  { value: 'INVENTORY_UNAVAILABLE_BEFORE_FULFILLMENT', label: '3. Inventory Unavailable Before Fulfillment' },
  { value: 'EVIDENCE_EXPIRES_BEFORE_COMMIT', label: '4. Evidence Expires Before Commit' },
  { value: 'AGENT_DELEGATION_REVOKED', label: '5. Agent Delegation Revoked' },
  { value: 'DUPLICATE_ACTION_REQUEST_IDEMPOTENCY', label: '6. Duplicate Action Requests (Idempotency)' },
  { value: 'DOWNSTREAM_TIMEOUT_UNKNOWN_OUTCOME', label: '7. Downstream Timeout (Unknown Outcome)' },
];

export const ActionPlaygroundView: React.FC<ActionPlaygroundViewProps> = ({
  isDark,
  isAuthenticated,
  apiFetch,
  initialShareToken,
  initialScenario,
  publicOnlyMode,
  onExitPublicMode,
  onConvertToLiveSuccess,
  onLaunchSandboxWithPlayground,
  onNotification,
}) => {
  const [scenarios, setScenarios] = useState<PlaygroundScenarioSpec[]>([]);
  const [selectedScenario, setSelectedScenario] = useState<PlaygroundScenarioSpec | null>(null);
  const [nlPrompt, setNlPrompt] = useState<string>(
    'Allow an AI agent to ship an order only when payment is confirmed and the shipping address is approved'
  );
  const [nlTrigger, setNlTrigger] = useState<string>('');
  const [evaluation, setEvaluation] = useState<PlaygroundEvaluationResult | null>(null);
  const [testPack, setTestPack] = useState<Record<string, any> | null>(null);
  const [shareUrl, setShareUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [converting, setConverting] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [sharedViewError, setSharedViewError] = useState<string | null>(null);

  const bgCard = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200 shadow-xs';
  const bgSubtle = isDark ? 'bg-slate-950/70 border-slate-800' : 'bg-slate-50 border-slate-200';
  const textMuted = isDark ? 'text-slate-400' : 'text-slate-500';
  const inputCls = isDark
    ? 'bg-slate-950 border-slate-700 text-slate-100 placeholder:text-slate-500'
    : 'bg-white border-slate-300 text-slate-900 placeholder:text-slate-400';

  const copyText = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(key);
      setTimeout(() => setCopiedId(null), 2000);
    } catch {
      onNotification('Unable to copy to clipboard', 'error');
    }
  };

  const runEvaluation = useCallback(
    async (scenarioToRun: PlaygroundScenarioSpec) => {
      setLoading(true);
      try {
        const res = await fetch('/api/v1/playground/evaluate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ scenario: scenarioToRun }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          onNotification(data.detail || data.error || 'Failed to evaluate playground scenario', 'error');
          return;
        }
        setEvaluation(data as PlaygroundEvaluationResult);
        setTestPack(null);
      } catch {
        onNotification('Playground service unreachable.', 'error');
      } finally {
        setLoading(false);
      }
    },
    [onNotification]
  );

  useEffect(() => {
    let active = true;
    const loadInitial = async () => {
      if (initialShareToken) {
        setLoading(true);
        try {
          const res = await fetch(`/api/v1/public/playground/shares/${encodeURIComponent(initialShareToken)}`);
          const data = await res.json().catch(() => ({}));
          if (!active) return;
          if (!res.ok) {
            setSharedViewError(data.detail || data.error || 'Playground share link not found or expired.');
          } else {
            setEvaluation(data.evaluation);
            setSelectedScenario(data.evaluation?.scenario || null);
            setTestPack(data.test_pack || null);
          }
        } catch {
          if (active) setSharedViewError('Unable to load shared Playground snapshot.');
        } finally {
          if (active) setLoading(false);
        }
      }

      try {
        const res = await fetch('/api/v1/playground/scenarios');
        const data = await res.json().catch(() => ({}));
        if (!active || !res.ok) return;
        const list = Array.isArray(data.scenarios) ? (data.scenarios as PlaygroundScenarioSpec[]) : [];
        setScenarios(list);
        if (!initialShareToken) {
          const seed = initialScenario || (list.length > 0 ? list[0] : null);
          if (seed) {
            setSelectedScenario(seed);
            if (seed.natural_language_prompt) {
              setNlPrompt(seed.natural_language_prompt);
            }
            void runEvaluation(seed);
          }
        }
      } catch {
        // ignore network hiccup
      }
    };
    void loadInitial();
    return () => {
      active = false;
    };
  }, [initialShareToken, initialScenario, runEvaluation]);

  const handleBuildFromNl = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!nlPrompt.trim()) {
      onNotification('Enter a business rule to build a test scenario.', 'error');
      return;
    }
    setLoading(true);
    try {
      const res = await fetch('/api/v1/playground/parse-nl', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          prompt: nlPrompt.trim(),
          ...(nlTrigger ? { trigger_type: nlTrigger } : {}),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.scenario) {
        onNotification(data.detail || data.error || 'Could not parse rule description.', 'error');
        return;
      }
      setSelectedScenario(data.scenario);
      await runEvaluation(data.scenario);
      onNotification('Built deterministic scenario and executed against CCK Causal Engine.', 'success');
    } catch {
      onNotification('Unable to reach Playground parser service.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleExportTestPack = async () => {
    if (!selectedScenario) return;
    setLoading(true);
    try {
      const res = await fetch('/api/v1/playground/test-pack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario: selectedScenario }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.test_pack) {
        onNotification(data.detail || data.error || 'Failed to generate Causal Test Pack.', 'error');
        return;
      }
      setTestPack(data.test_pack);
      if (data.evaluation) setEvaluation(data.evaluation);

      const blob = new Blob([JSON.stringify(data.test_pack, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${data.test_pack.pack_id || 'cck-test-pack'}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      onNotification(`Exported ${data.test_pack.pack_id}.json (cck.testpack.v1)`, 'success');
    } catch {
      onNotification('Unable to reach Causal Test Pack export service.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleShareLink = async () => {
    if (!selectedScenario) return;
    setLoading(true);
    try {
      const res = await fetch('/api/v1/playground/shares', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario: selectedScenario }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.share_url) {
        onNotification(data.detail || data.error || 'Failed to create sanitized share link.', 'error');
        return;
      }
      const fullUrl = `${window.location.origin}${data.share_url}`;
      setShareUrl(fullUrl);
      await copyText(fullUrl, 'playground-share');
      onNotification('Sanitized Playground report link copied to clipboard.', 'success');
    } catch {
      onNotification('Unable to generate sanitized Playground share link.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const handleConvertToLive = async () => {
    if (!selectedScenario) return;
    if (!isAuthenticated || !apiFetch) {
      if (onLaunchSandboxWithPlayground) {
        onLaunchSandboxWithPlayground(selectedScenario);
      } else {
        onNotification('Sign in or launch an isolated sandbox to provision live rules.', 'info');
      }
      return;
    }
    setConverting(true);
    try {
      const res = await apiFetch('/api/v1/playground/convert-to-integration', {
        method: 'POST',
        body: JSON.stringify({ scenario: selectedScenario, test_pack: testPack }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        onNotification(data.detail || data.error || 'Failed to convert scenario to live rules.', 'error');
        return;
      }
      onNotification(
        `Provisioned ${data.created_facts?.length || 0} live fact(s) and ${data.created_dependencies?.length || 0} dependency binding(s) in your workspace.`,
        'success'
      );
      if (onConvertToLiveSuccess) onConvertToLiveSuccess('dependencies');
    } catch {
      onNotification('Network error while provisioning scenario to live workspace.', 'error');
    } finally {
      setConverting(false);
    }
  };

  const verdictBadgeClass = (decision: string) => {
    const d = decision.toUpperCase();
    if (d === 'ALLOW') {
      return isDark
        ? 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10'
        : 'text-emerald-700 border-emerald-300 bg-emerald-50';
    }
    if (d === 'REVALIDATE' || d === 'REQUIRE_APPROVAL') {
      return isDark
        ? 'text-amber-400 border-amber-500/40 bg-amber-500/10'
        : 'text-amber-800 border-amber-300 bg-amber-50';
    }
    return isDark
      ? 'text-rose-400 border-rose-500/40 bg-rose-500/10'
      : 'text-rose-700 border-rose-300 bg-rose-50';
  };

  return (
    <div className="space-y-5">
      {/* Header Bar */}
      <div className={`rounded-2xl border p-5 ${bgCard}`}>
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <FlaskConical className="w-5 h-5 text-cyan-400 shrink-0" />
              <h1 className="text-xl font-bold tracking-tight">CCK Action Playground</h1>
              <span className="px-2 py-0.5 rounded border border-cyan-500/30 bg-cyan-500/10 text-cyan-400 font-mono text-[11px] font-semibold">
                ZERO-REGISTRATION SANDBOX
              </span>
            </div>
            <p className={`text-xs max-w-3xl leading-relaxed ${textMuted}`}>
              Describe a business action or test CCK&apos;s 7 reality-change triggers directly against the real Action Gate,
              Causal Impact Engine, and Commit Continuity Verifier — without creating an account.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {publicOnlyMode && onExitPublicMode && (
              <button
                type="button"
                onClick={onExitPublicMode}
                className={`px-3 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 ${
                  isDark ? 'border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700' : 'border-slate-300 bg-slate-100 text-slate-800'
                }`}
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Back</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleExportTestPack}
              disabled={!selectedScenario || loading}
              className="px-3.5 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Causal Test Pack</span>
            </button>
            <button
              type="button"
              onClick={handleShareLink}
              disabled={!selectedScenario || loading}
              className={`px-3.5 py-2 rounded-xl border text-xs font-semibold flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50 ${
                isDark ? 'border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700' : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
              }`}
            >
              {copiedId === 'playground-share' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Share2 className="w-3.5 h-3.5 text-cyan-400" />}
              <span>{copiedId === 'playground-share' ? 'Link Copied' : 'Share Sanitized Report'}</span>
            </button>
            <button
              type="button"
              onClick={handleConvertToLive}
              disabled={!selectedScenario || converting}
              className="px-3.5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs flex items-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <Sparkles className="w-3.5 h-3.5" />
              <span>{isAuthenticated ? (converting ? 'Provisioning...' : 'Add to Live Workspace') : 'Launch Live Workspace'}</span>
            </button>
          </div>
        </div>

        {sharedViewError && (
          <div className={`mt-4 p-3 rounded-xl border text-xs flex items-center gap-2 ${
            isDark ? 'border-rose-500/40 bg-rose-500/10 text-rose-300' : 'border-rose-300 bg-rose-50 text-rose-800'
          }`}>
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>{sharedViewError}</span>
          </div>
        )}

        {shareUrl && (
          <div className={`mt-3 p-2.5 rounded-xl border font-mono text-[11px] flex flex-wrap items-center justify-between gap-2 ${bgSubtle}`}>
            <span className="truncate text-cyan-400">Sanitized Share URL: {shareUrl}</span>
            <button
              type="button"
              onClick={() => copyText(shareUrl, 'playground-share')}
              className="text-xs font-semibold text-cyan-400 hover:underline flex items-center gap-1 shrink-0"
            >
              <Copy className="w-3 h-3" />
              <span>Copy</span>
            </button>
          </div>
        )}
      </div>

      {/* Natural Language Rule Builder + 7 Scenario Presets */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: Presets & NL Rule Builder */}
        <div className={`lg:col-span-5 rounded-2xl border p-5 space-y-4 ${bgCard}`}>
          <form onSubmit={handleBuildFromNl} className="space-y-3">
            <div className="flex items-center justify-between">
              <label className="text-xs font-bold uppercase tracking-wider font-mono text-cyan-400">
                Describe Protected Business Action
              </label>
              <span className={`text-[10px] font-mono ${textMuted}`}>Deterministic Parser</span>
            </div>
            <textarea
              rows={3}
              value={nlPrompt}
              onChange={(e) => setNlPrompt(e.target.value)}
              placeholder="e.g. Allow an AI agent to ship an order only when payment is confirmed and the shipping address is approved"
              className={`w-full px-3 py-2 rounded-xl border text-xs leading-relaxed ${inputCls}`}
            />
            <div className="flex flex-col sm:flex-row gap-2">
              <select
                value={nlTrigger}
                onChange={(e) => setNlTrigger(e.target.value)}
                className={`flex-1 px-3 py-2 rounded-xl border text-xs ${inputCls}`}
              >
                {TRIGGER_OPTIONS.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                disabled={loading}
                className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5 fill-slate-950" />
                <span>Generate &amp; Test</span>
              </button>
            </div>
          </form>

          <div className={`pt-3 border-t ${isDark ? 'border-slate-800' : 'border-slate-200'} space-y-2`}>
            <div className="text-xs font-bold font-mono uppercase tracking-wider">
              7 Real-World Failure Triggers
            </div>
            <div className="space-y-1.5 max-h-80 overflow-y-auto pr-1">
              {scenarios.map((scn) => {
                const isSelected = selectedScenario?.scenario_id === scn.scenario_id;
                return (
                  <button
                    key={scn.scenario_id}
                    type="button"
                    onClick={() => {
                      setSelectedScenario(scn);
                      void runEvaluation(scn);
                    }}
                    className={`w-full text-left p-2.5 rounded-xl border transition-colors ${
                      isSelected
                        ? 'border-cyan-500/60 bg-cyan-500/10'
                        : `${bgSubtle} hover:border-cyan-500/40`
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-xs">{scn.title}</span>
                      <span className="font-mono text-[10px] text-cyan-400 shrink-0">{scn.capability}</span>
                    </div>
                    <p className={`text-[11px] mt-0.5 line-clamp-2 ${textMuted}`}>{scn.description}</p>
                  </button>
                );
              })}
            </div>
          </div>

          {selectedScenario && (
            <div className={`pt-3 border-t ${isDark ? 'border-slate-800' : 'border-slate-200'} space-y-2.5 text-xs`}>
              <div className="flex items-center justify-between">
                <span className="font-bold font-mono uppercase text-[11px]">Editable Scenario Parameters</span>
                <button
                  type="button"
                  onClick={() => void runEvaluation(selectedScenario)}
                  disabled={loading}
                  className={`px-2.5 py-1 rounded-lg font-mono text-[11px] font-semibold flex items-center gap-1 ${
                    isDark
                      ? 'bg-slate-800 hover:bg-slate-700 text-cyan-300'
                      : 'border border-cyan-300 bg-cyan-50 hover:bg-cyan-100 text-cyan-800'
                  }`}
                >
                  <Play className="w-3 h-3" />
                  <span>Re-Run</span>
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <div>
                  <label className={`block text-[10px] font-mono mb-0.5 ${textMuted}`}>Capability</label>
                  <input
                    type="text"
                    value={selectedScenario.capability}
                    onChange={(e) =>
                      setSelectedScenario({
                        ...selectedScenario,
                        capability: e.target.value,
                        dependencies: selectedScenario.dependencies.map((d) => ({
                          ...d,
                          action_capability: e.target.value,
                        })),
                      })
                    }
                    className={`w-full px-2.5 py-1.5 rounded-lg border font-mono text-[11px] ${inputCls}`}
                  />
                </div>
                <div>
                  <label className={`block text-[10px] font-mono mb-0.5 ${textMuted}`}>Target Resource</label>
                  <input
                    type="text"
                    value={selectedScenario.target}
                    onChange={(e) => setSelectedScenario({ ...selectedScenario, target: e.target.value })}
                    className={`w-full px-2.5 py-1.5 rounded-lg border font-mono text-[11px] ${inputCls}`}
                  />
                </div>
              </div>
              <div>
                <label className={`block text-[10px] font-mono mb-0.5 ${textMuted}`}>Command</label>
                <input
                  type="text"
                  value={selectedScenario.command}
                  onChange={(e) => setSelectedScenario({ ...selectedScenario, command: e.target.value })}
                  className={`w-full px-2.5 py-1.5 rounded-lg border font-mono text-[11px] ${inputCls}`}
                />
              </div>
            </div>
          )}
        </div>

        {/* Right: Live Engine Verdict Delta & Causal Chain */}
        <div className="lg:col-span-7 space-y-4">
          {evaluation ? (
            <>
              {/* Execution Honesty Strip */}
              <div className={`rounded-2xl border p-4 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2 ${bgCard}`}>
                <div className="flex items-start gap-2">
                  <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-semibold flex flex-wrap items-center gap-2">
                      <span>Execution Mode:</span>
                      <span className="font-mono text-cyan-400">{evaluation.execution_mode}</span>
                      <span className="font-mono text-[11px] text-emerald-400">
                        Delta: {evaluation.verdict_delta}
                      </span>
                    </div>
                    <p className={`text-[11px] mt-0.5 ${textMuted}`}>{evaluation.execution_honesty_notice}</p>
                  </div>
                </div>
              </div>

              {/* Side-by-Side Before & After Reality Change */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className={`rounded-2xl border p-4 space-y-2.5 ${bgCard}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className={`text-xs font-bold uppercase font-mono ${textMuted}`}>
                      1. Initial Decision (Before Change)
                    </span>
                    <span className={`px-2 py-0.5 rounded border font-mono text-xs font-bold ${verdictBadgeClass(evaluation.baseline.decision)}`}>
                      {evaluation.baseline.decision}
                    </span>
                  </div>
                  <div className={`p-2.5 rounded-xl border font-mono text-[11px] space-y-1 ${bgSubtle}`}>
                    <div>
                      Lease: <span className="text-cyan-400">{evaluation.baseline.lease_id || 'NONE'}</span> ({evaluation.baseline.lease_status || 'N/A'})
                    </div>
                    <div className="truncate">
                      Receipt: <span className={textMuted}>{evaluation.baseline.receipt_id || 'ephemeral'}</span>
                    </div>
                  </div>
                  <p className={`text-xs leading-relaxed ${textMuted}`}>{evaluation.baseline.reason}</p>
                </div>

                <div className={`rounded-2xl border p-4 space-y-2.5 ${bgCard}`}>
                  <div className="flex items-center justify-between gap-2">
                    <span className={`text-xs font-bold uppercase font-mono ${textMuted}`}>
                      2. Commit-Time Gate (After Trigger)
                    </span>
                    <span className={`px-2 py-0.5 rounded border font-mono text-xs font-bold ${verdictBadgeClass(evaluation.after_trigger.decision)}`}>
                      {evaluation.after_trigger.decision}
                    </span>
                  </div>
                  <div className={`p-2.5 rounded-xl border font-mono text-[11px] space-y-1 ${bgSubtle}`}>
                    <div>
                      Lease Status: <span className="text-rose-400 font-bold">{evaluation.after_trigger.lease_status}</span>
                    </div>
                    <div>
                      Downstream Dispatched:{' '}
                      <span className={evaluation.after_trigger.downstream_dispatched ? 'text-rose-400' : 'text-emerald-400'}>
                        {String(evaluation.after_trigger.downstream_dispatched)}
                      </span>
                      {evaluation.after_trigger.causal_impact_id ? ` · ${evaluation.after_trigger.causal_impact_id}` : ''}
                    </div>
                  </div>
                  <p className={`text-xs leading-relaxed ${textMuted}`}>{evaluation.after_trigger.reason}</p>
                </div>
              </div>

              {/* Step-by-step Causal Chain */}
              <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
                <div className="flex items-center justify-between">
                  <h3 className="font-bold text-sm flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-cyan-400" />
                    <span>Causal Continuity Chain (Fact &rarr; Lease &rarr; Impact &rarr; Commit Check)</span>
                  </h3>
                  <span className="font-mono text-[11px] tabular-nums text-cyan-400">
                    {evaluation.causal_chain.length} steps
                  </span>
                </div>
                <div className="space-y-2">
                  {evaluation.causal_chain.map((node) => {
                    const isBad = ['INVALIDATED', 'EXPIRED', 'REVOKED', 'BLOCK', 'CONFLICT', 'UNKNOWN'].includes(node.status);
                    return (
                      <div key={node.step} className={`p-3 rounded-xl border flex items-start gap-3 ${bgSubtle}`}>
                        <div className="mt-0.5 shrink-0">
                          {isBad ? (
                            <XCircle className="w-4 h-4 text-rose-400" />
                          ) : node.status === 'REVALIDATE' ? (
                            <AlertTriangle className="w-4 h-4 text-amber-400" />
                          ) : (
                            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                          )}
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-semibold text-xs">
                              {node.step}. [{node.stage}] {node.label}
                            </span>
                            <span className={`font-mono text-[10px] font-bold px-1.5 py-0.5 rounded border ${
                              isDark ? 'border-slate-700 text-slate-300' : 'border-slate-300 bg-white text-slate-700'
                            }`}>
                              {node.status}
                            </span>
                          </div>
                          <p className={`text-[11px] mt-0.5 leading-relaxed ${textMuted}`}>{node.detail}</p>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Remediation & CLI Causal Test Pack */}
              <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
                <h3 className="font-bold text-sm flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-indigo-400" />
                  <span>CI Regression Test Pack &amp; Remediation</span>
                </h3>
                <ul className={`text-xs space-y-1 list-disc pl-5 ${textMuted}`}>
                  {evaluation.remediation_guidance.map((g, idx) => (
                    <li key={idx}>{g}</li>
                  ))}
                </ul>
                {testPack && (
                  <div className={`p-3 rounded-xl border font-mono text-[11px] space-y-1.5 ${bgSubtle}`}>
                    <div className="text-emerald-400 font-semibold">
                      Exported {testPack.pack_format} · {testPack.pack_id} (digest {testPack.sanitized_summary_digest})
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <code className="text-cyan-400 truncate">{testPack.cli_instructions?.run_live}</code>
                      <button
                        type="button"
                        onClick={() => copyText(String(testPack.cli_instructions?.run_live || ''), 'cli-cmd')}
                        className="text-xs text-cyan-400 hover:underline shrink-0 flex items-center gap-1"
                      >
                        <ArrowRight className="w-3 h-3" />
                        <span>{copiedId === 'cli-cmd' ? 'Copied' : 'Copy CLI'}</span>
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </>
          ) : (
            <div className={`rounded-2xl border p-8 text-center text-xs ${bgCard} ${textMuted}`}>
              {loading ? 'Executing scenario against CCK Action Gate & Causal Impact Engine...' : 'Select a scenario or enter a rule to test.'}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
