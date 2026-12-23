import React, { useEffect, useState } from 'react';
import {
  ShieldCheck,
  Play,
  RotateCcw,
  Search,
  Plus,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Clock,
  Layers,
  FileCheck,
  Package,
  FlaskConical,
  GitBranch,
  Globe,
} from 'lucide-react';
import type { ActionContractRecord, ContractExecutionRecord } from '../../assurance/types';

interface ContractTemplateItem {
  template_id: string;
  name: string;
  description: string;
  category: string;
  version: string;
  action_capability: string;
  target_resource: string;
  spending_ceiling: number;
  unknown_outcome_policy?: string;
}

interface ContractsViewProps {
  contracts: ActionContractRecord[];
  executions: ContractExecutionRecord[];
  onRefresh: () => void;
  tenantId?: string;
  apiFetch?: (url: string, init?: RequestInit) => Promise<Response>;
  isDark: boolean;
  bgCard: string;
  bgSubtle: string;
  textMuted: string;
  borderSubtle: string;
}

export const ContractsView: React.FC<ContractsViewProps> = ({
  contracts,
  executions,
  onRefresh,
  tenantId,
  apiFetch,
  isDark,
  bgCard,
  bgSubtle,
  textMuted,
  borderSubtle,
}) => {
  const [showNewModal, setShowNewModal] = useState(false);
  const [showExecuteModal, setShowExecuteModal] = useState(false);
  const [showCatalog, setShowCatalog] = useState(false);
  const [catalogTemplates, setCatalogTemplates] = useState<ContractTemplateItem[]>([]);
  const [installingTemplateId, setInstallingTemplateId] = useState<string | null>(null);
  const [testingConformanceId, setTestingConformanceId] = useState<string | null>(null);
  const [versioningId, setVersioningId] = useState<string | null>(null);
  const [publishingId, setPublishingId] = useState<string | null>(null);
  const [expandedConformanceId, setExpandedConformanceId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [probingId, setProbingId] = useState<string | null>(null);
  const [compensatingId, setCompensatingId] = useState<string | null>(null);
  const [actionResult, setActionResult] = useState<any | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  // New Contract Form
  const [newForm, setNewForm] = useState({
    agent_id: 'agt-console',
    permitted_action: 'payment.charge',
    target_resource: 'api.stripe.com',
    spending_ceiling: 500,
    currency: 'USD',
    required_evidence: 'fact:order:1099:status',
    applicable_invariants: 'INV_NEVER_CHARGE_TWICE, INV_NEVER_EXCEED_LIMIT',
    compensation_supported: true,
    unknown_outcome_policy: 'COMPENSATE',
  });

  // Execute Form
  const [execForm, setExecForm] = useState({
    contract_id: '',
    idempotency_key: `idemp-${Date.now()}`,
    order_id: 'order:1099',
    amount: 150,
    approval_id: '',
    downstream_url: '',
    simulate_unknown: false,
  });

  useEffect(() => {
    const fetcher = apiFetch || fetch;
    void (async () => {
      try {
        const res = await fetcher('/api/v1/contracts/catalog');
        if (res.ok) {
          const data = await res.json().catch(() => ({}));
          if (Array.isArray(data.templates)) {
            setCatalogTemplates(data.templates);
          }
        }
      } catch {
        // ignore
      }
    })();
  }, [apiFetch, tenantId]);

  const handleCreateContract = async (e: React.FormEvent) => {
    e.preventDefault();
    if (creating) return;
    setCreating(true);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher('/api/v1/contracts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...newForm,
          spending_ceiling: Number.isFinite(Number(newForm.spending_ceiling)) ? Number(newForm.spending_ceiling) : 0,
          tenant_id: tenantId,
          required_evidence: newForm.required_evidence.split(',').map((s) => s.trim()).filter(Boolean),
          applicable_invariants: newForm.applicable_invariants.split(',').map((s) => s.trim()).filter(Boolean),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || data.error || `Failed to create contract (${res.status})`);
      }
      setShowNewModal(false);
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Failed to create contract');
    } finally {
      setCreating(false);
    }
  };

  const handleInstallTemplate = async (templateId: string) => {
    if (installingTemplateId) return;
    setInstallingTemplateId(templateId);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher(`/api/v1/contracts/catalog/${encodeURIComponent(templateId)}/install`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ agent_id: 'agt-console' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to install contract template');
      setShowCatalog(false);
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Failed to install template');
    } finally {
      setInstallingTemplateId(null);
    }
  };

  const handleRunConformance = async (contractId: string) => {
    if (testingConformanceId) return;
    setTestingConformanceId(contractId);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher(`/api/v1/contracts/${encodeURIComponent(contractId)}/conformance-test`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to run conformance tests');
      setExpandedConformanceId(contractId);
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Conformance suite failed');
    } finally {
      setTestingConformanceId(null);
    }
  };

  const handleCreateVersion = async (contractId: string) => {
    if (versioningId) return;
    setVersioningId(contractId);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher(`/api/v1/contracts/${encodeURIComponent(contractId)}/versions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to bump contract version');
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Versioning failed');
    } finally {
      setVersioningId(null);
    }
  };

  const handlePublishContract = async (contractId: string) => {
    if (publishingId) return;
    setPublishingId(contractId);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher(`/api/v1/contracts/${encodeURIComponent(contractId)}/publish`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.detail || data.error || 'Failed to publish contract');
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Publish failed');
    } finally {
      setPublishingId(null);
    }
  };

  const handleExecuteContract = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!execForm.contract_id || executing) return;
    setExecuting(true);
    setActionResult(null);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const amountVal = Number(execForm.amount);
      const res = await fetcher(`/api/v1/contracts/${encodeURIComponent(execForm.contract_id)}/execute`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          idempotency_key: execForm.idempotency_key,
          simulate_unknown: execForm.simulate_unknown,
          ...(execForm.approval_id.trim() ? { approval_id: execForm.approval_id.trim() } : {}),
          ...(execForm.downstream_url.trim()
            ? {
                downstream_url: execForm.downstream_url.trim(),
                allow_loopback: /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/i.test(execForm.downstream_url.trim()),
              }
            : {}),
          parameters: {
            order_id: execForm.order_id,
            entity_id: execForm.order_id,
            amount: Number.isFinite(amountVal) ? amountVal : 0,
            currency: 'USD',
          },
        }),
      });
      const data = await res.json().catch(() => ({}));
      setActionResult({ status: res.status, data });
      onRefresh();
    } catch (err: any) {
      setActionResult({ status: 500, data: { error: err?.message || 'Execution failed' } });
    } finally {
      setExecuting(false);
    }
  };

  const handleProbeExternal = async (
    executionId: string,
    simulatedOutcome: 'SUCCEEDED' | 'FAILED' = 'SUCCEEDED'
  ) => {
    setProbingId(executionId);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher(`/api/v1/contracts/executions/${encodeURIComponent(executionId)}/probe-external`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ simulated_outcome: simulatedOutcome }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || data.error || `Failed to probe external status (${res.status})`);
      }
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Failed to probe external status');
    } finally {
      setProbingId(null);
    }
  };

  const handleCompensate = async (executionId: string) => {
    setCompensatingId(executionId);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher(`/api/v1/contracts/executions/${encodeURIComponent(executionId)}/compensate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Manual supervisor rollback via UI console' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || data.error || `Failed to compensate execution (${res.status})`);
      }
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Failed to compensate execution');
    } finally {
      setCompensatingId(null);
    }
  };

  const getStateBadge = (state: string) => {
    switch (state) {
      case 'SUCCEEDED':
        return <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-400 border border-emerald-500/30">SUCCEEDED</span>;
      case 'EXECUTING':
        return <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-cyan-500/20 text-cyan-400 border border-cyan-500/30 animate-pulse">EXECUTING</span>;
      case 'AUTHORIZED':
        return <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-blue-500/20 text-blue-400 border border-blue-500/30">AUTHORIZED</span>;
      case 'PREPARED':
        return <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-slate-500/20 text-slate-300 border border-slate-500/30">PREPARED</span>;
      case 'UNKNOWN':
        return <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-amber-500/20 text-amber-400 border border-amber-500/30">UNKNOWN (PROBE REQ)</span>;
      case 'COMPENSATED':
        return <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-purple-500/20 text-purple-400 border border-purple-500/30">COMPENSATED</span>;
      case 'FAILED':
      default:
        return <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[10px] font-bold bg-rose-500/20 text-rose-400 border border-rose-500/30">FAILED</span>;
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Card */}
      <div className={`rounded-2xl border p-6 ${bgCard}`}>
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-xs font-bold uppercase tracking-wider text-cyan-400 font-mono mb-1">
              <ShieldCheck className="w-4 h-4" />
              <span>Action Safety Contracts (EFFECT)</span>
            </div>
            <h2 className="text-xl sm:text-2xl font-bold">Verified Action Contracts</h2>
            <p className={`text-xs mt-1 ${textMuted}`}>
              Full lifecycle contracts with idempotency keys, spending ceilings, external UNKNOWN status verification probes, and compensation rollback.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={onRefresh}
              className={`p-2 rounded-xl border text-xs font-medium transition-colors ${borderSubtle} ${isDark ? 'hover:bg-slate-800' : 'hover:bg-slate-100'}`}
              title="Refresh Contracts"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => setShowCatalog((prev) => !prev)}
              className={`px-3.5 py-2 rounded-xl border text-xs font-bold flex items-center space-x-1.5 transition-all ${
                isDark ? 'bg-indigo-950/60 hover:bg-indigo-900/60 text-indigo-300 border-indigo-700/50' : 'bg-indigo-50 hover:bg-indigo-100 text-indigo-800 border-indigo-300'
              }`}
            >
              <Package className="w-3.5 h-3.5" />
              <span>{showCatalog ? 'Hide Catalog' : `Contract Catalog (${catalogTemplates.length})`}</span>
            </button>
            <button
              onClick={() => {
                setExecForm((prev) => ({
                  ...prev,
                  contract_id: contracts[0]?.contract_id || '',
                  idempotency_key: `idemp-${Date.now()}`,
                }));
                setShowExecuteModal(true);
              }}
              className="px-3.5 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-bold flex items-center space-x-1.5 transition-all shadow-xs"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Execute Action</span>
            </button>
            <button
              onClick={() => setShowNewModal(true)}
              className={`px-3.5 py-2 rounded-xl border text-xs font-bold flex items-center space-x-1.5 transition-all ${
                isDark ? 'bg-slate-800 hover:bg-slate-700 text-white border-slate-700' : 'bg-slate-100 hover:bg-slate-200 text-slate-900 border-slate-300'
              }`}
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New Contract</span>
            </button>
          </div>
        </div>

        {/* Lifecycle Explanation Ribbon */}
        <div className={`mt-4 pt-3 border-t ${borderSubtle} flex flex-wrap items-center gap-2 text-[11px] font-mono`}>
          <span className={`${textMuted} font-semibold`}>Lifecycle Flow:</span>
          <span className={`px-1.5 py-0.5 rounded ${isDark ? 'bg-slate-800 text-slate-300' : 'bg-slate-200 text-slate-700'}`}>PREPARED</span>
          <span className={textMuted}>→</span>
          <span className={`px-1.5 py-0.5 rounded ${isDark ? 'bg-blue-900/60 text-blue-300' : 'bg-blue-100 text-blue-800'}`}>AUTHORIZED</span>
          <span className={textMuted}>→</span>
          <span className={`px-1.5 py-0.5 rounded ${isDark ? 'bg-cyan-900/60 text-cyan-300' : 'bg-cyan-100 text-cyan-800'}`}>EXECUTING</span>
          <span className={textMuted}>→</span>
          <span className={`px-1.5 py-0.5 rounded ${isDark ? 'bg-emerald-900/60 text-emerald-300' : 'bg-emerald-100 text-emerald-800'}`}>SUCCEEDED</span>
          <span className={textMuted}>/</span>
          <span className={`px-1.5 py-0.5 rounded ${isDark ? 'bg-rose-900/60 text-rose-300' : 'bg-rose-100 text-rose-800'}`}>FAILED</span>
          <span className={textMuted}>/</span>
          <span className={`px-1.5 py-0.5 rounded ${isDark ? 'bg-amber-900/60 text-amber-300' : 'bg-amber-100 text-amber-800'}`}>UNKNOWN (Probe Required)</span>
          <span className={textMuted}>→</span>
          <span className={`px-1.5 py-0.5 rounded ${isDark ? 'bg-purple-900/60 text-purple-300' : 'bg-purple-100 text-purple-800'}`}>COMPENSATED</span>
        </div>
      </div>

      {actionError && (
        <div className="p-3.5 rounded-xl border border-rose-500/30 bg-rose-500/10 text-rose-400 text-xs flex items-center justify-between">
          <span>{actionError}</span>
          <button onClick={() => setActionError(null)} className="underline ml-3">Dismiss</button>
        </div>
      )}

      {showCatalog && (
        <div className={`rounded-2xl border p-5 space-y-3 ${bgCard}`}>
          <div className="flex items-center justify-between">
            <div>
              <h3 className="font-bold text-sm flex items-center gap-2">
                <Package className="w-4 h-4 text-indigo-400" />
                <span>Reusable Effect Contract Catalog</span>
              </h3>
              <p className={`text-[11px] ${textMuted}`}>
                Templates install with status UNVERIFIED. Run the live Conformance Test Runner against your tenant gate before relying on them in production.
              </p>
            </div>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {catalogTemplates.map((tpl) => (
              <div key={tpl.template_id} className={`p-3.5 rounded-xl border flex flex-col justify-between gap-2 text-xs ${bgSubtle} ${borderSubtle}`}>
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold">{tpl.name}</span>
                    <span className="px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-400 font-mono text-[10px]">v{tpl.version}</span>
                  </div>
                  <div className={`text-[11px] ${textMuted}`}>{tpl.description}</div>
                  <div className="text-[11px] font-mono text-cyan-400">
                    {tpl.action_capability} → {tpl.target_resource} (${tpl.spending_ceiling})
                  </div>
                </div>
                <button
                  type="button"
                  disabled={installingTemplateId === tpl.template_id}
                  onClick={() => void handleInstallTemplate(tpl.template_id)}
                  className="w-full py-1.5 px-3 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white font-semibold text-xs"
                >
                  {installingTemplateId === tpl.template_id ? 'Installing...' : 'Install Template'}
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Contracts Table */}
      <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
        <div className={`p-4 border-b ${borderSubtle} flex items-center justify-between`}>
          <h3 className="font-bold text-sm flex items-center space-x-2">
            <Layers className="w-4 h-4 text-cyan-500" />
            <span>Active Action Contracts ({contracts.length})</span>
          </h3>
          <span className={`text-[11px] font-mono ${textMuted}`}>Deterministic Enforcement</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className={`border-b ${borderSubtle} text-[10px] font-mono uppercase tracking-wider ${textMuted} ${bgSubtle}`}>
              <tr>
                <th className="py-2.5 px-4">Contract &amp; Version</th>
                <th className="py-2.5 px-4">Permitted Action</th>
                <th className="py-2.5 px-4">Target Resource</th>
                <th className="py-2.5 px-4">Ceiling &amp; Policy</th>
                <th className="py-2.5 px-4">Conformance</th>
                <th className="py-2.5 px-4">Status</th>
                <th className="py-2.5 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className={`divide-y ${borderSubtle} font-mono text-[11px]`}>
              {contracts.length === 0 ? (
                <tr>
                  <td colSpan={7} className={`py-8 text-center font-sans ${textMuted}`}>
                    No action contracts configured. Install from Catalog or click &ldquo;New Contract&rdquo; to define one.
                  </td>
                </tr>
              ) : (
                contracts.map((c) => {
                  const confStatus = c.conformance_status || 'UNVERIFIED';
                  const ceiling = c.spending_ceiling ?? c.auth_limit?.max_total_value ?? (c.auth_limit as any)?.spending_ceiling;
                  const isExpanded = expandedConformanceId === c.contract_id;
                  return (
                    <React.Fragment key={c.contract_id}>
                      <tr className={`${isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'} transition-colors`}>
                        <td className="py-3 px-4">
                          <div className="font-bold text-cyan-500">{c.contract_id}</div>
                          <div className={`text-[10px] ${textMuted}`}>
                            v{c.version || '1.0.0'}{c.published_to_catalog ? ' · Catalog Published' : ''}
                          </div>
                        </td>
                        <td className={`py-3 px-4 font-semibold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                          <div>{c.action_capability || c.permitted_action}</div>
                          {c.effect_footprint?.downstream_operation && (
                            <div className={`text-[10px] ${textMuted}`}>op: {c.effect_footprint.downstream_operation}</div>
                          )}
                        </td>
                        <td className={`py-3 px-4 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>{c.target_resource}</td>
                        <td className="py-3 px-4">
                          <div className="text-emerald-500 font-bold">
                            {ceiling !== undefined && ceiling !== null ? `$${ceiling}` : 'Unlimited'}
                          </div>
                          <div className={`text-[10px] ${textMuted}`}>
                            unknown: {c.unknown_outcome_policy || (c.compensation_supported ? 'COMPENSATE' : 'FAIL_CLOSED_PROBE')}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                                confStatus === 'VERIFIED'
                                  ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/30'
                                  : confStatus === 'FAILED'
                                  ? 'bg-rose-500/20 text-rose-400 border-rose-500/30'
                                  : 'bg-amber-500/20 text-amber-400 border-amber-500/30'
                              }`}
                            >
                              {confStatus}
                            </span>
                            {c.conformance_report && (
                              <button
                                type="button"
                                onClick={() => setExpandedConformanceId(isExpanded ? null : c.contract_id)}
                                className="text-[10px] underline text-cyan-400"
                              >
                                {isExpanded ? 'Hide' : `${c.conformance_report.passed_count}/${c.conformance_report.total_count}`}
                              </button>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/20 text-emerald-500 border border-emerald-500/30">
                            {c.status}
                          </span>
                        </td>
                        <td className="py-3 px-4 text-right">
                          <div className="inline-flex flex-wrap justify-end gap-1">
                            <button
                              type="button"
                              disabled={testingConformanceId === c.contract_id}
                              onClick={() => void handleRunConformance(c.contract_id)}
                              className={`px-2 py-1 rounded-lg border text-[10px] font-bold inline-flex items-center gap-1 ${isDark ? 'bg-emerald-950/50 hover:bg-emerald-900/50 text-emerald-300 border-emerald-700/50' : 'bg-emerald-50 hover:bg-emerald-100 text-emerald-800 border-emerald-300'}`}
                            >
                              <FlaskConical className="w-3 h-3" />
                              <span>{testingConformanceId === c.contract_id ? 'Testing...' : 'Conformance'}</span>
                            </button>
                            <button
                              type="button"
                              disabled={versioningId === c.contract_id}
                              onClick={() => void handleCreateVersion(c.contract_id)}
                              className={`px-2 py-1 rounded-lg border text-[10px] font-bold inline-flex items-center gap-1 ${borderSubtle}`}
                            >
                              <GitBranch className="w-3 h-3" />
                              <span>New Ver</span>
                            </button>
                            {!c.published_to_catalog && (
                              <button
                                type="button"
                                disabled={publishingId === c.contract_id}
                                onClick={() => void handlePublishContract(c.contract_id)}
                                className={`px-2 py-1 rounded-lg border text-[10px] font-bold inline-flex items-center gap-1 ${borderSubtle}`}
                              >
                                <Globe className="w-3 h-3" />
                                <span>Publish</span>
                              </button>
                            )}
                            <button
                              onClick={() => {
                                setExecForm((prev) => ({
                                  ...prev,
                                  contract_id: c.contract_id,
                                  idempotency_key: `idemp-${Date.now()}`,
                                }));
                                setShowExecuteModal(true);
                              }}
                              className={`px-2.5 py-1 rounded-lg border text-[10px] font-bold transition-colors ${isDark ? 'bg-cyan-900/40 hover:bg-cyan-800/60 text-cyan-300 border-cyan-700/50' : 'bg-cyan-50 hover:bg-cyan-100 text-cyan-800 border-cyan-300'}`}
                            >
                              Execute
                            </button>
                          </div>
                        </td>
                      </tr>
                      {isExpanded && c.conformance_report && (
                        <tr>
                          <td colSpan={7} className={`p-3 ${bgSubtle}`}>
                            <div className="space-y-1.5 text-[11px]">
                              <div className="font-bold">
                                Conformance Report ({c.conformance_report.passed_count}/{c.conformance_report.total_count} passed · {c.conformance_report.tested_at})
                              </div>
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                                {c.conformance_report.cases.map((tc) => (
                                  <div
                                    key={tc.case_id}
                                    className={`p-2 rounded border ${
                                      tc.passed
                                        ? isDark ? 'border-emerald-500/30 bg-emerald-950/15' : 'border-emerald-300 bg-emerald-50'
                                        : isDark ? 'border-rose-500/40 bg-rose-950/20' : 'border-rose-300 bg-rose-50'
                                    }`}
                                  >
                                    <div className="font-bold">
                                      [{tc.passed ? 'PASS' : 'FAIL'}] {tc.name}
                                    </div>
                                    <div className={textMuted}>
                                      Expected: {tc.expected} · Observed: {tc.observed}
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Execution Lifecycle Audit Table */}
      <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
        <div className={`p-4 border-b ${borderSubtle} flex items-center justify-between`}>
          <h3 className="font-bold text-sm flex items-center space-x-2">
            <Clock className="w-4 h-4 text-cyan-500" />
            <span>Contract Execution Ledger & Lifecycle State ({executions.length})</span>
          </h3>
          <span className={`text-[11px] font-mono ${textMuted}`}>Idempotency & External Verification Probes</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className={`border-b ${borderSubtle} text-[10px] font-mono uppercase tracking-wider ${textMuted} ${bgSubtle}`}>
              <tr>
                <th className="py-2.5 px-4">Execution ID</th>
                <th className="py-2.5 px-4">Contract</th>
                <th className="py-2.5 px-4">Idempotency Key</th>
                <th className="py-2.5 px-4">Lifecycle State</th>
                <th className="py-2.5 px-4">External Verification</th>
                <th className="py-2.5 px-4">Receipt</th>
                <th className="py-2.5 px-4 text-right">Recovery Actions</th>
              </tr>
            </thead>
            <tbody className={`divide-y ${borderSubtle} font-mono text-[11px]`}>
              {executions.length === 0 ? (
                <tr>
                  <td colSpan={7} className={`py-8 text-center font-sans ${textMuted}`}>
                    No executions recorded yet. Execute an action contract above to view real-time lifecycle transitions.
                  </td>
                </tr>
              ) : (
                executions.map((e) => (
                  <tr key={e.execution_id} className={`${isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'} transition-colors`}>
                    <td className={`py-3 px-4 font-bold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{e.execution_id}</td>
                    <td className="py-3 px-4 text-cyan-500">{e.contract_id}</td>
                    <td className={`py-3 px-4 truncate max-w-[150px] ${textMuted}`}>{e.idempotency_key}</td>
                    <td className="py-3 px-4">{getStateBadge(e.state)}</td>
                    <td className="py-3 px-4">
                      {e.state === 'UNKNOWN' ? (
                        <span className="text-amber-500 font-bold flex items-center space-x-1">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>Probe Required</span>
                        </span>
                      ) : e.external_status_verified ? (
                        <span className="text-emerald-500 flex items-center space-x-1">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Probed & Verified</span>
                        </span>
                      ) : (
                        <span className={`${textMuted} font-sans text-xs`}>Standard</span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      {e.receipt_id || e.receipt?.receipt_id ? (
                        <span className="text-cyan-500 font-bold flex items-center space-x-1">
                          <FileCheck className="w-3.5 h-3.5" />
                          <span>{e.receipt_id || e.receipt?.receipt_id}</span>
                        </span>
                      ) : (
                        <span className={`${textMuted} font-sans text-xs`}>None</span>
                      )}
                    </td>
                    <td className="py-3 px-4 text-right space-x-1.5">
                      {e.state === 'UNKNOWN' && (
                        <div className="inline-flex flex-wrap items-center justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => handleProbeExternal(e.execution_id, 'SUCCEEDED')}
                            disabled={probingId === e.execution_id}
                            title="Reconcile downstream outcome as confirmed settled (SUCCEEDED)"
                            className={`px-2 py-1 rounded border text-[10px] font-bold transition-colors inline-flex items-center space-x-1 ${isDark ? 'bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border-amber-500/40' : 'bg-amber-50 hover:bg-amber-100 text-amber-800 border-amber-300'}`}
                          >
                            <Search className="w-3 h-3" />
                            <span>{probingId === e.execution_id ? 'Probing...' : 'Probe External Status'}</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => handleProbeExternal(e.execution_id, 'FAILED')}
                            disabled={probingId === e.execution_id}
                            title="Reconcile downstream outcome as aborted or declined (FAILED)"
                            className={`px-2 py-1 rounded border text-[10px] font-bold transition-colors inline-flex items-center space-x-1 ${isDark ? 'bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border-rose-500/40' : 'bg-rose-50 hover:bg-rose-100 text-rose-800 border-rose-300'}`}
                          >
                            <span>Probe: Aborted</span>
                          </button>
                        </div>
                      )}
                      {(e.state === 'SUCCEEDED' || e.state === 'FAILED') && e.compensation_supported && (
                        <button
                          onClick={() => handleCompensate(e.execution_id)}
                          disabled={compensatingId === e.execution_id}
                          className={`px-2 py-1 rounded border text-[10px] font-bold transition-colors inline-flex items-center space-x-1 ${isDark ? 'bg-purple-500/20 hover:bg-purple-500/30 text-purple-300 border-purple-500/40' : 'bg-purple-50 hover:bg-purple-100 text-purple-800 border-purple-300'}`}
                        >
                          <RotateCcw className="w-3 h-3" />
                          <span>{compensatingId === e.execution_id ? 'Rolling back...' : 'Compensate'}</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Execution Modal */}
      {showExecuteModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className={`max-w-md w-full rounded-2xl border p-6 space-y-4 ${bgCard}`}>
            <h3 className="text-lg font-bold">Execute Verified Action Contract</h3>
            <p className={`text-xs ${textMuted}`}>
              Execute through CCK Action Gate with strict idempotency verification and invariant checks.
            </p>

            <form onSubmit={handleExecuteContract} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1 font-mono">Contract</label>
                <select
                  value={execForm.contract_id}
                  onChange={(e) => setExecForm({ ...execForm, contract_id: e.target.value })}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                >
                  <option value="">Select Contract</option>
                  {contracts.map((c) => (
                    <option key={c.contract_id} value={c.contract_id}>
                      {c.contract_id} ({c.action_capability || c.permitted_action} → {c.target_resource})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-slate-400 mb-1 font-mono">Idempotency Key</label>
                <div className="flex space-x-2">
                  <input
                    type="text"
                    value={execForm.idempotency_key}
                    onChange={(e) => setExecForm({ ...execForm, idempotency_key: e.target.value })}
                    className={`flex-1 px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                  <button
                    type="button"
                    onClick={() => setExecForm({ ...execForm, idempotency_key: `idemp-${Date.now()}` })}
                    className={`px-2 py-2 rounded-xl border text-[11px] ${borderSubtle}`}
                    title="Generate Fresh Key"
                  >
                    Fresh
                  </button>
                </div>
                <p className="text-[10px] text-slate-500 mt-0.5">
                  Reusing an idempotency key safely replays the previous verdict with zero duplicate mutation.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Entity / Order ID</label>
                  <input
                    type="text"
                    value={execForm.order_id}
                    onChange={(e) => setExecForm({ ...execForm, order_id: e.target.value })}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Amount ($ USD)</label>
                  <input
                    type="number"
                    value={execForm.amount}
                    onChange={(e) => {
                      const v = Number(e.target.value);
                      setExecForm({ ...execForm, amount: Number.isFinite(v) ? v : 0 });
                    }}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Approval ID (Optional)</label>
                  <input
                    type="text"
                    placeholder="appr-..."
                    value={execForm.approval_id}
                    onChange={(e) => setExecForm({ ...execForm, approval_id: e.target.value })}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Downstream URL (Optional)</label>
                  <input
                    type="text"
                    placeholder="http://127.0.0.1:..."
                    value={execForm.downstream_url}
                    onChange={(e) => setExecForm({ ...execForm, downstream_url: e.target.value })}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  />
                </div>
              </div>

              <div className={`pt-2 border-t ${borderSubtle}`}>
                <label className={`flex items-center space-x-2 cursor-pointer ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                  <input
                    type="checkbox"
                    checked={execForm.simulate_unknown}
                    onChange={(e) => setExecForm({ ...execForm, simulate_unknown: e.target.checked })}
                    className="rounded border-slate-700 text-cyan-500"
                  />
                  <span>Simulate network timeout (produce UNKNOWN state requiring external probe)</span>
                </label>
              </div>

              {actionResult && (
                <div
                  className={`p-3 rounded-xl border text-xs font-mono ${
                    actionResult.status === 200 || actionResult.status === 202
                      ? isDark ? 'bg-emerald-950/40 border-emerald-800/60 text-emerald-300' : 'bg-emerald-50 border-emerald-300 text-emerald-900'
                      : isDark ? 'bg-rose-950/40 border-rose-800/60 text-rose-300' : 'bg-rose-50 border-rose-300 text-rose-900'
                  }`}
                >
                  <div className="font-bold flex flex-wrap items-center justify-between gap-2">
                    <span>HTTP {actionResult.status} · Verdict: {actionResult.data.decision || 'PROCESSED'}</span>
                    <span>State: {actionResult.data.state || 'PROCESSED'}</span>
                  </div>
                  {actionResult.data.lease_id && (
                    <div className="text-[11px] mt-1">Causal Lease: {actionResult.data.lease_id}</div>
                  )}
                  {actionResult.data.approval_id && (
                    <div className="text-[11px] text-amber-400 mt-1">Pending Approval ID: {actionResult.data.approval_id}</div>
                  )}
                  {actionResult.data.effect_verification && (
                    <div className="text-[11px] mt-1">
                      Effect Verification: {actionResult.data.effect_verification.status} ({actionResult.data.effect_verification.actual_effect_summary})
                    </div>
                  )}
                  {actionResult.data.idempotency_replayed && (
                    <div className="text-amber-500 text-[11px] font-sans mt-1">
                      Idempotency matched! Replayed previous result without duplicate external execution.
                    </div>
                  )}
                  {(actionResult.data.reason || actionResult.data.error || actionResult.data.detail) && (
                    <div className={`text-[11px] font-sans mt-1 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                      {actionResult.data.reason || actionResult.data.detail || actionResult.data.error}
                    </div>
                  )}
                </div>
              )}

              <div className="flex justify-end space-x-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowExecuteModal(false)}
                  className={`px-3 py-2 rounded-xl border ${borderSubtle}`}
                >
                  Close
                </button>
                <button
                  type="submit"
                  disabled={executing}
                  className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold"
                >
                  {executing ? 'Executing...' : 'Dispatch Execution'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* New Contract Modal */}
      {showNewModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className={`max-w-md w-full rounded-2xl border p-6 space-y-4 ${bgCard}`}>
            <h3 className="text-lg font-bold">Create Action Safety Contract</h3>
            <form onSubmit={handleCreateContract} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-400 mb-1 font-mono">Agent ID</label>
                <input
                  type="text"
                  value={newForm.agent_id}
                  onChange={(e) => setNewForm({ ...newForm, agent_id: e.target.value })}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Permitted Action</label>
                  <input
                    type="text"
                    value={newForm.permitted_action}
                    onChange={(e) => setNewForm({ ...newForm, permitted_action: e.target.value })}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Target Resource</label>
                  <input
                    type="text"
                    value={newForm.target_resource}
                    onChange={(e) => setNewForm({ ...newForm, target_resource: e.target.value })}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                </div>
              </div>
              <div>
                <label className="block text-slate-400 mb-1 font-mono">Spending Ceiling ($)</label>
                <input
                  type="number"
                  value={newForm.spending_ceiling}
                  onChange={(e) => {
                    const v = Number(e.target.value);
                    setNewForm({ ...newForm, spending_ceiling: Number.isFinite(v) ? v : 0 });
                  }}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1 font-mono">Required Evidence (Comma-separated)</label>
                <input
                  type="text"
                  value={newForm.required_evidence}
                  onChange={(e) => setNewForm({ ...newForm, required_evidence: e.target.value })}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>
              <div>
                <label className="block text-slate-400 mb-1 font-mono">Applicable Invariants</label>
                <input
                  type="text"
                  value={newForm.applicable_invariants}
                  onChange={(e) => setNewForm({ ...newForm, applicable_invariants: e.target.value })}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>
              <div>
                <label className={`flex items-center space-x-2 cursor-pointer ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>
                  <input
                    type="checkbox"
                    checked={newForm.compensation_supported}
                    onChange={(e) => setNewForm({ ...newForm, compensation_supported: e.target.checked })}
                    className="rounded border-slate-700 text-cyan-500"
                  />
                  <span>Compensation / Rollback Supported by Target System</span>
                </label>
              </div>
              <div className="flex justify-end space-x-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowNewModal(false)}
                  className={`px-3 py-2 rounded-xl border ${borderSubtle}`}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white font-bold disabled:opacity-50"
                >
                  {creating ? 'Creating...' : 'Create Contract'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
