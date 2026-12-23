import React, { useEffect, useRef, useState } from 'react';
import { Shield, Plus, Trash2, GitPullRequest, Copy, CheckCircle2, AlertTriangle, Play, Upload } from 'lucide-react';
import type { CiGateCheckReport } from '../../assurance/unicorn_engine';
import { getRoleCapabilities } from '../../utils/rbac';

interface PolicyRuleItem {
  rule_id: string;
  tenant_id?: string;
  name: string;
  description: string;
  capability_pattern: string;
  target_pattern: string;
  action_effect: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';
  rollout_mode?: 'ENFORCE' | 'SHADOW';
  max_amount_usd?: number;
  blocked_keywords?: string[];
  risk_level: string;
  is_active: boolean;
  is_custom?: boolean;
}

interface Props {
  isDark: boolean;
  tenantId?: string;
  userRole?: string;
  apiFetch?: (url: string, init?: RequestInit) => Promise<Response>;
  agents: Array<{ agent_id: string; name: string }>;
  onNotification: (msg: string, type?: 'success' | 'error' | 'info') => void;
}

export const PolicyStudioCiView: React.FC<Props> = ({
  isDark,
  tenantId,
  userRole = 'supervisor',
  apiFetch,
  agents,
  onNotification,
}) => {
  const fetcher = apiFetch || fetch;
  const caps = getRoleCapabilities(userRole);
  const [policies, setPolicies] = useState<PolicyRuleItem[]>([]);
  const [ciReport, setCiReport] = useState<CiGateCheckReport | null>(null);
  const [selectedAgentId, setSelectedAgentId] = useState(agents[0]?.agent_id || '');
  const [runningCi, setRunningCi] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [confirmDeleteRuleId, setConfirmDeleteRuleId] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  // Create Rule Form
  const [name, setName] = useState('Block High-Value Vendor Payouts');
  const [description, setDescription] = useState('Require human approval or block unverified vendor transfers over $500');
  const [capPattern, setCapPattern] = useState('payments.*');
  const [targetPattern, setTargetPattern] = useState('*');
  const [effect, setEffect] = useState<'BLOCK' | 'REQUIRE_APPROVAL'>('BLOCK');
  const [rolloutMode, setRolloutMode] = useState<'ENFORCE' | 'SHADOW'>('ENFORCE');
  const [maxAmountUsd, setMaxAmountUsd] = useState('500');
  const [blockedKeywords, setBlockedKeywords] = useState('');

  // Quick Firewall Test
  const [testCap, setTestCap] = useState('payments.transfer');
  const [testTarget, setTestTarget] = useState('api.vendor.io');
  const [testAmount, setTestAmount] = useState('750');
  const [testResult, setTestResult] = useState<any>(null);

  const cardCls = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200 shadow-xs';
  const subCls = isDark ? 'bg-slate-950/70 border-slate-800' : 'bg-slate-50 border-slate-200';
  const inputCls = isDark
    ? 'bg-slate-950 border-slate-700 text-slate-100 focus:border-cyan-500'
    : 'bg-white border-slate-300 text-slate-900 focus:border-cyan-600';

  const loadData = async () => {
    try {
      const [polRes, ciRes] = await Promise.all([
        fetcher('/api/v1/policies'),
        fetcher('/api/v1/ci/reports'),
      ]);
      if (polRes.ok) {
        const p = await polRes.json().catch(() => []);
        if (Array.isArray(p)) setPolicies(p);
      }
      if (ciRes.ok) {
        const reports = await ciRes.json().catch(() => []);
        if (Array.isArray(reports)) {
          setCiReport(reports.length > 0 ? reports[0] : null);
        }
      }
    } catch {
      onNotification('Unable to load workspace policies and CI reports.', 'error');
    }
  };

  useEffect(() => {
    loadData();
  }, [tenantId]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!selectedAgentId && agents.length > 0) setSelectedAgentId(agents[0].agent_id);
  }, [agents, selectedAgentId]);

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const res = await fetcher('/api/v1/policies', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenant_id: tenantId,
          name,
          description,
          capability_pattern: capPattern,
          target_pattern: targetPattern,
          action_effect: effect,
          rollout_mode: rolloutMode,
          max_amount_usd: Number(maxAmountUsd) > 0 ? Number(maxAmountUsd) : undefined,
          blocked_keywords: blockedKeywords,
          risk_level: 'HIGH',
        }),
      });
      if (res.ok) {
        onNotification('Custom Firewall Policy created and synced with Action Gate.', 'success');
        loadData();
      } else {
        const err = await res.json().catch(() => ({}));
        onNotification(err.detail || err.error || 'Failed to create custom policy rule.', 'error');
      }
    } catch {
      onNotification('Error creating policy rule.', 'error');
    }
  };

  const handleImportPolicyFile = async (fileList: FileList | null) => {
    const file = fileList?.[0];
    if (!file) return;
    if (file.size > 250_000) {
      onNotification('Policy JSON file exceeds 250 KB limit.', 'error');
      return;
    }
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const ruleObj =
        Array.isArray(parsed?.policies) && parsed.policies[0] && typeof parsed.policies[0] === 'object'
          ? (parsed.policies[0] as Record<string, unknown>)
          : Array.isArray(parsed) && parsed[0] && typeof parsed[0] === 'object'
          ? (parsed[0] as Record<string, unknown>)
          : parsed;
      if (!ruleObj || typeof ruleObj !== 'object') {
        onNotification('Uploaded JSON does not contain a valid policy rule object.', 'error');
        return;
      }
      if (typeof ruleObj.name === 'string') setName(ruleObj.name);
      if (typeof ruleObj.description === 'string') setDescription(ruleObj.description);
      if (typeof ruleObj.capability_pattern === 'string') setCapPattern(ruleObj.capability_pattern);
      if (typeof ruleObj.target_pattern === 'string') setTargetPattern(ruleObj.target_pattern);
      if (ruleObj.action_effect === 'BLOCK' || ruleObj.action_effect === 'REQUIRE_APPROVAL') {
        setEffect(ruleObj.action_effect);
      }
      if (ruleObj.rollout_mode === 'ENFORCE' || ruleObj.rollout_mode === 'SHADOW') {
        setRolloutMode(ruleObj.rollout_mode);
      }
      if (ruleObj.max_amount_usd !== undefined && Number.isFinite(Number(ruleObj.max_amount_usd))) {
        setMaxAmountUsd(String(ruleObj.max_amount_usd));
      }
      if (Array.isArray(ruleObj.blocked_keywords)) {
        setBlockedKeywords(ruleObj.blocked_keywords.map(String).join(', '));
      } else if (typeof ruleObj.blocked_keywords === 'string') {
        setBlockedKeywords(ruleObj.blocked_keywords);
      }
      onNotification(`Loaded policy rule from "${file.name}". Review fields and click Add Policy Rule.`, 'success');
    } catch {
      onNotification('Could not parse uploaded policy JSON file.', 'error');
    }
  };

  const handleToggleRule = async (rule: PolicyRuleItem, patch: Partial<PolicyRuleItem>) => {
    try {
      const res = await fetcher(`/api/v1/policies/${encodeURIComponent(rule.rule_id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      });
      if (res.ok) {
        loadData();
      } else {
        const err = await res.json().catch(() => ({}));
        onNotification(err.detail || err.error || 'Failed to update policy rule.', 'error');
      }
    } catch {
      onNotification('Failed to update policy rule.', 'error');
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    try {
      const res = await fetcher(`/api/v1/policies/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
      if (res.ok) {
        onNotification('Custom policy deleted.', 'info');
        setConfirmDeleteRuleId(null);
        loadData();
      } else {
        const err = await res.json().catch(() => ({}));
        onNotification(err.detail || err.error || 'Failed to delete policy.', 'error');
      }
    } catch {
      onNotification('Failed to delete policy.', 'error');
    }
  };

  const handleTestFirewall = async () => {
    try {
      const parsedAmount = Number(testAmount);
      const res = await fetcher('/api/v1/gate/evaluate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          agent: selectedAgentId || agents[0]?.agent_id || 'agt-console',
          tenant_id: tenantId,
          capability: testCap,
          target: testTarget,
          amount_usd: Number.isFinite(parsedAmount) ? parsedAmount : 0,
          command: `execute ${testCap} $${testAmount} on ${testTarget}`,
          parameters: { amount_usd: Number.isFinite(parsedAmount) ? parsedAmount : 0 },
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok || res.status === 202 || ((res.status === 403 || res.status === 409) && data?.decision)) {
        setTestResult(data);
      } else {
        onNotification(data.detail || data.error || 'Firewall test failed.', 'error');
      }
    } catch {
      onNotification('Firewall test failed.', 'error');
    }
  };

  const handleRunCiGate = async () => {
    setRunningCi(true);
    try {
      const res = await fetcher('/api/v1/ci/gate-check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenant_id: tenantId,
          agent_id: selectedAgentId || agents[0]?.agent_id,
          origin: typeof window !== 'undefined' ? window.location.origin : '',
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        const report = data as CiGateCheckReport;
        setCiReport(report);
        onNotification(`CI/CD Release Gate completed: ${report.status}`, report.status === 'PASS' ? 'success' : 'error');
      } else {
        onNotification(data.detail || data.error || 'CI/CD Release Gate failed.', 'error');
      }
    } catch {
      onNotification('Error running CI/CD release gate.', 'error');
    } finally {
      setRunningCi(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Shield className="w-5 h-5 text-cyan-400" />
          <span>Programmable Policy Firewall &amp; CI/CD Release Gate</span>
        </h2>
        <p className="text-xs text-slate-400 mt-1">
          Create programmable firewall policies for your agents (with Shadow Canary rollout before enforcement) and integrate the CI Release Gate into GitHub Actions before deployment.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Rule Studio */}
        <form onSubmit={handleCreateRule} className={`lg:col-span-5 p-5 rounded-2xl border space-y-3 text-xs ${cardCls}`}>
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-bold">
              {caps.canManagePolicies ? 'Create New Firewall Policy Rule' : 'Policy Inspection & Firewall Test'}
            </h3>
            {caps.canManagePolicies && (
              <label className="px-2.5 py-1 rounded-lg border border-cyan-500/40 text-cyan-400 hover:bg-cyan-500/10 cursor-pointer font-medium inline-flex items-center gap-1 whitespace-nowrap">
                <Upload className="w-3 h-3" />
                <span>Import Policy JSON</span>
                <input
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={(e) => {
                    void handleImportPolicyFile(e.target.files);
                    e.target.value = '';
                  }}
                />
              </label>
            )}
          </div>

          {caps.canManagePolicies ? (
            <>
              <div>
                <label className="block text-slate-400 mb-1">Rule Name</label>
                <input type="text" required value={name} onChange={(e) => setName(e.target.value)} className={`w-full px-3 py-2 rounded-xl border ${inputCls}`} />
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Capability Pattern (Wildcard)</label>
                  <input type="text" required value={capPattern} onChange={(e) => setCapPattern(e.target.value)} className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`} />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Target Pattern</label>
                  <input type="text" value={targetPattern} onChange={(e) => setTargetPattern(e.target.value)} className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`} />
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block text-slate-400 mb-1">Effect</label>
                  <select value={effect} onChange={(e) => setEffect(e.target.value as any)} className={`w-full px-2.5 py-2 rounded-xl border font-mono ${inputCls}`}>
                    <option value="BLOCK">BLOCK</option>
                    <option value="REQUIRE_APPROVAL">APPROVAL</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Rollout Mode</label>
                  <select value={rolloutMode} onChange={(e) => setRolloutMode(e.target.value as any)} className={`w-full px-2.5 py-2 rounded-xl border font-mono ${inputCls}`}>
                    <option value="ENFORCE">ENFORCE</option>
                    <option value="SHADOW">SHADOW</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Ceiling ($ USD)</label>
                  <input type="number" min={0} value={maxAmountUsd} onChange={(e) => setMaxAmountUsd(e.target.value)} className={`w-full px-2.5 py-2 rounded-xl border font-mono ${inputCls}`} />
                </div>
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Blocked Keywords (optional, comma-separated)</label>
                <input type="text" value={blockedKeywords} onChange={(e) => setBlockedKeywords(e.target.value)} placeholder="drop table, offshore" className={`w-full px-3 py-2 rounded-xl border font-mono ${inputCls}`} />
              </div>

              <div>
                <label className="block text-slate-400 mb-1">Description</label>
                <input type="text" value={description} onChange={(e) => setDescription(e.target.value)} className={`w-full px-3 py-2 rounded-xl border ${inputCls}`} />
              </div>

              <button type="submit" className="w-full py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5">
                <Plus className="w-4 h-4" />
                <span>Add Policy Rule to Action Gate</span>
              </button>
            </>
          ) : (
            <div className={`p-3 rounded-xl border text-xs text-slate-400 ${subCls}`}>
              Read-only policy view for role <span className="font-mono font-semibold">{userRole}</span>. Rule creation and edits require a Policy Administrator or Owner.
            </div>
          )}

          {/* Live Firewall Sandbox Tester */}
          {caps.canOperateRuntime && (
            <div className={`p-3.5 rounded-xl border space-y-2.5 mt-3 ${subCls}`}>
              <div className={`font-semibold text-[11px] ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>Live Firewall Sandbox Check</div>
              <div className="grid grid-cols-3 gap-2">
                <input type="text" value={testCap} onChange={(e) => setTestCap(e.target.value)} className={`px-2 py-1.5 rounded-lg border font-mono text-[11px] ${inputCls}`} />
                <input type="text" value={testTarget} onChange={(e) => setTestTarget(e.target.value)} className={`px-2 py-1.5 rounded-lg border font-mono text-[11px] ${inputCls}`} />
                <input type="number" value={testAmount} onChange={(e) => setTestAmount(e.target.value)} className={`px-2 py-1.5 rounded-lg border font-mono text-[11px] ${inputCls}`} />
              </div>
              <button
                type="button"
                onClick={handleTestFirewall}
                className={`w-full py-1.5 rounded-lg border font-semibold text-xs ${
                  isDark
                    ? 'border-cyan-500/40 text-cyan-300 hover:bg-cyan-950/40'
                    : 'border-cyan-600/40 bg-cyan-50 text-cyan-800 hover:bg-cyan-100'
                }`}
              >
                Evaluate via Action Gate
              </button>
              {testResult && (
                <div className="text-[11px] font-mono pt-1">
                  <span
                    className={
                      testResult.decision === 'ALLOW'
                        ? isDark
                          ? 'text-emerald-400 font-bold'
                          : 'text-emerald-700 font-bold'
                        : isDark
                        ? 'text-rose-400 font-bold'
                        : 'text-rose-700 font-bold'
                    }
                  >
                    {testResult.decision}
                  </span>
                  <span className={`ml-2 ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>{testResult.reason}</span>
                </div>
              )}
            </div>
          )}
        </form>

        {/* Right: Active Rules List */}
        <div className={`lg:col-span-7 p-5 rounded-2xl border space-y-3 ${cardCls}`}>
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold">Active Policies in Your Workspace ({policies.length})</h3>
            <span className="text-[11px] font-mono text-slate-400">ENFORCE / SHADOW Canary</span>
          </div>

          <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
            {policies.map((rule) => (
              <div key={rule.rule_id} className={`p-3.5 rounded-xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${subCls}`}>
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className={`font-mono font-bold ${isDark ? 'text-cyan-300' : 'text-cyan-700'}`}>{rule.rule_id}</span>
                    <span className="font-bold">{rule.name}</span>
                    {rule.is_custom && (
                      <span className={`text-[10px] font-mono ${isDark ? 'text-indigo-300' : 'text-indigo-700'}`}>Custom Rule</span>
                    )}
                  </div>
                  <div className={`text-[11px] font-mono ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>
                    Capability: {rule.capability_pattern} · Target: {rule.target_pattern}
                    {rule.max_amount_usd ? ` · Max $${rule.max_amount_usd}` : ''}
                    {' · '}Effect: {rule.action_effect}
                  </div>
                  <div className={`text-xs ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>{rule.description}</div>
                </div>

                {caps.canManagePolicies ? (
                  <div className="flex items-center gap-2 shrink-0">
                    {rule.is_custom && (
                      <button
                        onClick={() =>
                          handleToggleRule(rule, {
                            rollout_mode: rule.rollout_mode === 'SHADOW' ? 'ENFORCE' : 'SHADOW',
                          })
                        }
                        className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono ${
                          rule.rollout_mode === 'SHADOW'
                            ? isDark
                              ? 'border-amber-500/40 text-amber-300'
                              : 'border-amber-400 bg-amber-50 text-amber-800'
                            : isDark
                            ? 'border-emerald-500/40 text-emerald-300'
                            : 'border-emerald-400 bg-emerald-50 text-emerald-800'
                        }`}
                      >
                        {rule.rollout_mode || 'ENFORCE'}
                      </button>
                    )}
                    <button
                      onClick={() => handleToggleRule(rule, { is_active: !rule.is_active })}
                      className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono ${
                        rule.is_active
                          ? isDark
                            ? 'border-cyan-500/40 text-cyan-300'
                            : 'border-cyan-500/40 bg-cyan-50 text-cyan-800'
                          : isDark
                          ? 'border-slate-700 text-slate-500'
                          : 'border-slate-300 text-slate-500'
                      }`}
                    >
                      {rule.is_active ? 'ACTIVE' : 'PAUSED'}
                    </button>
                    {rule.is_custom &&
                      (confirmDeleteRuleId === rule.rule_id ? (
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => handleDeleteRule(rule.rule_id)}
                            className="px-2 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white text-[10px] font-semibold"
                          >
                            Confirm
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteRuleId(null)}
                            className="px-2 py-1 rounded border border-slate-700 text-slate-400 text-[10px]"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteRuleId(rule.rule_id)}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400"
                          title="Delete rule"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      ))}
                  </div>
                ) : (
                  <span className="text-[11px] font-mono text-slate-400 shrink-0">
                    {rule.is_active ? 'ACTIVE' : 'PAUSED'} · {rule.rollout_mode || 'ENFORCE'}
                  </span>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* CI/CD Pre-Deploy Release Gate */}
      <div className={`p-5 rounded-2xl border space-y-4 ${cardCls}`}>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold flex items-center gap-2">
              <GitPullRequest className="w-4 h-4 text-emerald-400" />
              <span>CI/CD Agent Release Gate (GitHub Actions Integration)</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Prevent releasing any agent build when an active Kill Switch, unresolved critical incident, or unverified skill integrity check exists.
            </p>
          </div>
          <div className="flex flex-col sm:flex-row sm:items-center gap-2 w-full sm:w-auto">
            {agents.length > 0 && (
              <select
                value={selectedAgentId}
                onChange={(e) => setSelectedAgentId(e.target.value)}
                className={`px-3 py-2 rounded-xl border text-xs font-mono w-full sm:w-auto ${inputCls}`}
              >
                {agents.map((a) => (
                  <option key={a.agent_id} value={a.agent_id}>
                    {a.name}
                  </option>
                ))}
              </select>
            )}
            {(caps.canConfigureWorkspace || caps.canManagePolicies) && (
              <button
                onClick={handleRunCiGate}
                disabled={runningCi}
                className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-xs flex items-center justify-center gap-1.5 whitespace-nowrap w-full sm:w-auto"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{runningCi ? 'Running Check...' : 'Run CI Gate Check'}</span>
              </button>
            )}
          </div>
        </div>

        {ciReport && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
            <div className={`p-4 rounded-xl border space-y-2.5 ${subCls}`}>
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono text-slate-400">
                  Agent: {ciReport.agent_name} · {ciReport.report_id}
                </span>
                <span
                  className={`text-xs font-mono font-bold px-2.5 py-0.5 rounded-lg ${
                    ciReport.status === 'PASS'
                      ? isDark
                        ? 'bg-emerald-500/20 text-emerald-300'
                        : 'bg-emerald-100 text-emerald-800'
                      : isDark
                      ? 'bg-rose-500/20 text-rose-300'
                      : 'bg-rose-100 text-rose-800'
                  }`}
                >
                  CI STATUS: {ciReport.status}
                </span>
              </div>

              <div className="space-y-2">
                {ciReport.checks.map((c) => (
                  <div key={c.check_id} className="flex items-start gap-2 text-xs">
                    {c.status === 'PASS' ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                    )}
                    <div>
                      <div className="font-semibold">
                        {c.title} <span className={`font-mono text-[11px] ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>({c.status})</span>
                      </div>
                      <div className={`text-[11px] ${isDark ? 'text-slate-400' : 'text-slate-600'}`}>{c.details}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className={`p-4 rounded-xl border space-y-2 ${subCls}`}>
              <div className="flex items-center justify-between text-xs">
                <span className={`font-mono font-semibold ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>.github/workflows/cck-gate.yml</span>
                <button
                  onClick={async () => {
                    try {
                      if (!navigator.clipboard?.writeText) {
                        onNotification('Clipboard unavailable in this context.', 'error');
                        return;
                      }
                      await navigator.clipboard.writeText(ciReport.github_actions_yaml);
                      setCopiedYaml(true);
                      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
                      copyTimerRef.current = window.setTimeout(() => setCopiedYaml(false), 2000);
                    } catch {
                      onNotification('Failed to copy YAML to clipboard.', 'error');
                    }
                  }}
                  className={`px-2.5 py-1 rounded-lg border text-xs flex items-center gap-1 ${isDark ? 'border-slate-700 hover:bg-slate-800' : 'border-slate-300 bg-white hover:bg-slate-100 text-slate-800'}`}
                >
                  <Copy className="w-3 h-3" />
                  <span>{copiedYaml ? 'Copied!' : 'Copy YAML'}</span>
                </button>
              </div>
              <pre className={`text-[11px] font-mono overflow-x-auto leading-relaxed ${isDark ? 'text-cyan-200' : 'text-cyan-800'}`}>
                {ciReport.github_actions_yaml}
              </pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
