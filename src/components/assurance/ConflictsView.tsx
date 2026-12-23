import React, { useState } from 'react';
import {
  GitBranch,
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  ShieldAlert,
  History,
} from 'lucide-react';
import type {
  ConflictRecord,
  FactVersionHistoryRecord,
  RevalidationNoticeRecord,
} from '../../assurance/types';

interface ConflictsViewProps {
  conflicts: ConflictRecord[];
  factHistory: FactVersionHistoryRecord[];
  revalidations: RevalidationNoticeRecord[];
  onRefresh: () => void;
  tenantId?: string;
  apiFetch?: (url: string, init?: RequestInit) => Promise<Response>;
  isDark: boolean;
  bgCard: string;
  bgSubtle: string;
  textMuted: string;
  borderSubtle: string;
}

export const ConflictsView: React.FC<ConflictsViewProps> = ({
  conflicts,
  factHistory,
  revalidations,
  onRefresh,
  tenantId: _tenantId,
  apiFetch,
  isDark,
  bgCard,
  bgSubtle,
  textMuted,
  borderSubtle,
}) => {
  const [selectedConflict, setSelectedConflict] = useState<ConflictRecord | null>(null);
  const [resolving, setResolving] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [strategy, setStrategy] = useState<'AUTHORITATIVE_SOURCE' | 'LATEST_WINS' | 'MANUAL_SUPERVISOR'>('AUTHORITATIVE_SOURCE');
  const [overrideValue, setOverrideValue] = useState('');
  const [supervisorNotes, setSupervisorNotes] = useState('Adjudicated by production supervisor via console');

  const safeConflicts = Array.isArray(conflicts) ? conflicts : [];
  const safeFactHistory = Array.isArray(factHistory) ? factHistory : [];
  const safeRevalidations = Array.isArray(revalidations) ? revalidations : [];

  const activeConflicts = safeConflicts.filter((c) => c.status === 'ACTIVE_CONFLICT');

  const handleResolveConflict = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedConflict || resolving) return;
    setResolving(true);
    setActionError(null);
    try {
      const fetcher = apiFetch || fetch;
      const res = await fetcher(`/api/v1/conflicts/${encodeURIComponent(selectedConflict.conflict_id)}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          strategy,
          override_value: strategy === 'MANUAL_SUPERVISOR' ? overrideValue : undefined,
          supervisor_notes: supervisorNotes,
          note: supervisorNotes,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.detail || data.error || `Failed to resolve conflict (${res.status})`);
      }
      setSelectedConflict(null);
      onRefresh();
    } catch (err: any) {
      setActionError(err?.message || 'Failed to resolve conflict');
    } finally {
      setResolving(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Card */}
      <div className={`rounded-2xl border p-6 ${bgCard}`}>
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <div className="flex items-center space-x-2 text-xs font-bold uppercase tracking-wider text-cyan-400 font-mono mb-1">
              <GitBranch className="w-4 h-4" />
              <span>Source Conflict Resolution (CASCADE)</span>
            </div>
            <h2 className="text-xl sm:text-2xl font-bold">Evidence Change & Conflict Intelligence</h2>
            <p className={`text-xs mt-1 ${textMuted}`}>
              Multi-source observation provenance, zero silent overwrites, automated revalidation notices, and authoritative conflict adjudication.
            </p>
          </div>
          <div className="flex items-center space-x-2">
            <button
              onClick={onRefresh}
              className={`p-2 rounded-xl border text-xs font-medium transition-colors ${borderSubtle} ${isDark ? 'hover:bg-slate-800' : 'hover:bg-slate-100'}`}
              title="Refresh Conflicts"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Status Ribbon */}
        <div className={`mt-4 pt-3 border-t ${borderSubtle} flex flex-wrap items-center gap-4 text-xs font-mono`}>
          <div className="flex items-center space-x-1.5">
            <span className={textMuted}>Active Conflicts:</span>
            <span className={`px-2 py-0.5 rounded-full font-bold ${activeConflicts.length > 0 ? (isDark ? 'bg-amber-500/20 text-amber-400 border border-amber-500/30' : 'bg-amber-100 text-amber-800 border border-amber-300') : (isDark ? 'bg-slate-800 text-slate-300' : 'bg-slate-200 text-slate-700')}`}>
              {activeConflicts.length}
            </span>
          </div>
          <div className="flex items-center space-x-1.5">
            <span className={textMuted}>Pending Revalidations:</span>
            <span className={`px-2 py-0.5 rounded-full font-bold ${safeRevalidations.length > 0 ? (isDark ? 'bg-cyan-500/20 text-cyan-400 border border-cyan-500/30' : 'bg-cyan-100 text-cyan-800 border border-cyan-300') : (isDark ? 'bg-slate-800 text-slate-300' : 'bg-slate-200 text-slate-700')}`}>
              {safeRevalidations.length}
            </span>
          </div>
          <div className="flex items-center space-x-1.5">
            <span className={textMuted}>Tracked Version Snapshots:</span>
            <span className={`px-2 py-0.5 rounded-full font-bold font-mono ${isDark ? 'bg-slate-800 text-slate-300' : 'bg-slate-200 text-slate-700'}`}>
              {safeFactHistory.length}
            </span>
          </div>
        </div>
      </div>

      {actionError && !selectedConflict && (
        <div className={`rounded-xl border px-4 py-3 text-xs flex items-center justify-between gap-3 ${isDark ? 'border-rose-500/40 bg-rose-950/30 text-rose-200' : 'border-rose-300 bg-rose-50 text-rose-800'}`}>
          <span>{actionError}</span>
          <button
            type="button"
            onClick={() => setActionError(null)}
            className="underline font-semibold shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Active Conflicts Panel */}
      <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
        <div className={`p-4 border-b ${borderSubtle} flex items-center justify-between`}>
          <h3 className="font-bold text-sm flex items-center space-x-2">
            <ShieldAlert className="w-4 h-4 text-amber-500" />
            <span>Active Contradictions & Conflict Adjudication ({activeConflicts.length})</span>
          </h3>
          <span className={`text-[11px] font-mono ${textMuted}`}>Never Silently Overwrite</span>
        </div>

        {activeConflicts.length === 0 ? (
          <div className={`p-8 text-center text-xs font-sans ${textMuted}`}>
            <CheckCircle2 className="w-8 h-8 text-emerald-500 mx-auto mb-2 opacity-80" />
            <p className={`font-bold ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>All Observations in Consensual Alignment</p>
            <p className={`text-[11px] mt-1 ${textMuted}`}>
              Zero active contradictions across connected webhook, sensor, and ERP sources.
            </p>
          </div>
        ) : (
          <div className={`divide-y ${borderSubtle}`}>
            {activeConflicts.map((c) => (
              <div key={c.conflict_id} className={`p-4 transition-colors ${isDark ? 'hover:bg-slate-800/30' : 'hover:bg-slate-50'}`}>
                <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-3">
                  <div>
                    <span className={`font-mono text-xs font-bold ${isDark ? 'text-cyan-300' : 'text-cyan-700'}`}>{c.conflict_id}</span>
                    <h4 className={`font-bold text-sm mt-0.5 ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>
                      Contradiction on <span className={`font-mono ${isDark ? 'text-amber-300' : 'text-amber-700'}`}>{c.entity_id}.{c.field_name}</span>
                    </h4>
                  </div>
                  <button
                    onClick={() => {
                      setActionError(null);
                      setSelectedConflict(c);
                      setOverrideValue(
                        typeof c.conflicting_value === 'string'
                          ? c.conflicting_value
                          : c.conflicting_value !== undefined && c.conflicting_value !== null
                          ? JSON.stringify(c.conflicting_value)
                          : ''
                      );
                    }}
                    className="px-3 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs transition-colors self-start sm:self-auto"
                  >
                    Adjudicate Conflict
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                  <div className={`p-3 rounded-xl border ${borderSubtle} ${bgSubtle}`}>
                    <div className={`text-[10px] uppercase tracking-wider mb-1 ${textMuted}`}>Existing State</div>
                    <div className={`font-bold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>Value: {JSON.stringify(c.existing_value)}</div>
                    <div className={`text-[11px] mt-0.5 ${textMuted}`}>Source: {c.existing_source}</div>
                  </div>
                  <div className={`p-3 rounded-xl border ${isDark ? 'border-amber-500/30 bg-amber-950/20' : 'border-amber-300 bg-amber-50'}`}>
                    <div className={`text-[10px] uppercase tracking-wider mb-1 ${isDark ? 'text-amber-400' : 'text-amber-700'}`}>Conflicting Inbound Observation</div>
                    <div className={`font-bold ${isDark ? 'text-amber-200' : 'text-amber-900'}`}>Value: {JSON.stringify(c.conflicting_value)}</div>
                    <div className={`text-[11px] mt-0.5 ${isDark ? 'text-amber-400/80' : 'text-amber-700'}`}>Source: {c.conflicting_source}</div>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Pending Revalidation Notices */}
      {safeRevalidations.length > 0 && (
        <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
          <div className={`p-4 border-b ${borderSubtle} flex items-center justify-between`}>
            <h3 className="font-bold text-sm flex items-center space-x-2">
              <AlertTriangle className="w-4 h-4 text-cyan-500" />
              <span>Pending Revalidation Notices ({safeRevalidations.length})</span>
            </h3>
            <span className={`text-[11px] font-mono ${textMuted}`}>Automated Decision Invalidation</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className={`border-b ${borderSubtle} text-[10px] font-mono uppercase tracking-wider ${textMuted} ${bgSubtle}`}>
                <tr>
                  <th className="py-2.5 px-4">Notice ID</th>
                  <th className="py-2.5 px-4">Fact Key</th>
                  <th className="py-2.5 px-4">Reason</th>
                  <th className="py-2.5 px-4">Affected Decisions</th>
                  <th className="py-2.5 px-4">Status</th>
                </tr>
              </thead>
              <tbody className={`divide-y ${borderSubtle} font-mono text-[11px]`}>
                {safeRevalidations.map((r) => (
                  <tr key={r.revalidation_id} className={`${isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'} transition-colors`}>
                    <td className={`py-3 px-4 font-bold ${isDark ? 'text-cyan-300' : 'text-cyan-700'}`}>{r.revalidation_id}</td>
                    <td className={`py-3 px-4 ${isDark ? 'text-amber-300' : 'text-amber-700'}`}>{r.fact_key}</td>
                    <td className={`py-3 px-4 max-w-xs truncate ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>{r.reason}</td>
                    <td className={`py-3 px-4 ${textMuted}`}>{r.affected_receipt_ids?.length || 0} Receipts</td>
                    <td className="py-3 px-4">
                      <span className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${isDark ? 'bg-cyan-500/20 text-cyan-400 border-cyan-500/30' : 'bg-cyan-100 text-cyan-800 border-cyan-300'}`}>
                        {r.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Version History Table */}
      <div className={`rounded-2xl border overflow-hidden ${bgCard}`}>
        <div className={`p-4 border-b ${borderSubtle} flex items-center justify-between`}>
          <h3 className="font-bold text-sm flex items-center space-x-2">
            <History className="w-4 h-4 text-cyan-500" />
            <span>Fact Version History & Provenance Ledger ({safeFactHistory.length})</span>
          </h3>
          <span className={`text-[11px] font-mono ${textMuted}`}>Cryptographic Version Auditing</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className={`border-b ${borderSubtle} text-[10px] font-mono uppercase tracking-wider ${textMuted} ${bgSubtle}`}>
              <tr>
                <th className="py-2.5 px-4">Entity</th>
                <th className="py-2.5 px-4">Field</th>
                <th className="py-2.5 px-4">Version</th>
                <th className="py-2.5 px-4">Value</th>
                <th className="py-2.5 px-4">Source Provenance</th>
                <th className="py-2.5 px-4">Change Type</th>
                <th className="py-2.5 px-4">Payload Hash</th>
                <th className="py-2.5 px-4">Observed At</th>
              </tr>
            </thead>
            <tbody className={`divide-y ${borderSubtle} font-mono text-[11px]`}>
              {safeFactHistory.length === 0 ? (
                <tr>
                  <td colSpan={8} className={`py-8 text-center font-sans ${textMuted}`}>
                    No version snapshots recorded yet. Updates to facts create immutable version entries.
                  </td>
                </tr>
              ) : (
                safeFactHistory.map((h) => (
                  <tr key={h.history_id} className={`${isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'} transition-colors`}>
                    <td className={`py-3 px-4 font-bold ${isDark ? 'text-cyan-300' : 'text-cyan-700'}`}>{h.entity_id}</td>
                    <td className={`py-3 px-4 ${isDark ? 'text-slate-300' : 'text-slate-700'}`}>{h.field_name}</td>
                    <td className={`py-3 px-4 font-bold ${isDark ? 'text-emerald-400' : 'text-emerald-700'}`}>v{h.version}</td>
                    <td className={`py-3 px-4 font-semibold ${isDark ? 'text-slate-200' : 'text-slate-900'}`}>{JSON.stringify(h.value)}</td>
                    <td className={`py-3 px-4 ${textMuted}`}>{h.source}</td>
                    <td className="py-3 px-4">
                      <span className={`px-1.5 py-0.5 rounded text-[10px] ${isDark ? 'bg-slate-800 text-slate-300' : 'bg-slate-200 text-slate-700'}`}>
                        {h.change_type}
                      </span>
                    </td>
                    <td className={`py-3 px-4 truncate max-w-[120px] ${textMuted}`} title={h.provenance?.payload_hash}>
                      {h.provenance?.payload_hash ? `${h.provenance.payload_hash.slice(0, 12)}...` : 'n/a'}
                    </td>
                    <td className={`py-3 px-4 text-[10px] ${textMuted}`}>
                      {h.observed_at ? new Date(h.observed_at).toLocaleTimeString() : 'n/a'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Adjudication Modal */}
      {selectedConflict && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className={`max-w-md w-full rounded-2xl border p-6 space-y-4 ${bgCard}`}>
            <h3 className="text-lg font-bold">Adjudicate Contradiction</h3>
            <p className={`text-xs ${textMuted}`}>
              Resolve conflicting observations on <span className={`font-mono ${isDark ? 'text-cyan-400' : 'text-cyan-700'}`}>{selectedConflict.entity_id}.{selectedConflict.field_name}</span>.
            </p>
            {actionError && (
              <div className={`rounded-lg border px-3 py-2 text-xs ${isDark ? 'border-rose-500/40 bg-rose-950/30 text-rose-200' : 'border-rose-300 bg-rose-50 text-rose-800'}`}>
                {actionError}
              </div>
            )}

            <form onSubmit={handleResolveConflict} className="space-y-4 text-xs">
              <div>
                <label className={`block mb-2 font-mono ${textMuted}`}>Resolution Strategy</label>
                <div className="space-y-2">
                  <label className={`flex items-center space-x-2 cursor-pointer ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>
                    <input
                      type="radio"
                      name="strategy"
                      value="AUTHORITATIVE_SOURCE"
                      checked={strategy === 'AUTHORITATIVE_SOURCE'}
                      onChange={() => setStrategy('AUTHORITATIVE_SOURCE')}
                      className="text-cyan-500"
                    />
                    <div>
                      <span className="font-bold">Authoritative Source</span>
                      <p className={`text-[10px] ${textMuted}`}>Prefers designated primary source of truth (Stripe for payment, ERP for inventory).</p>
                    </div>
                  </label>
                  <label className={`flex items-center space-x-2 cursor-pointer ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>
                    <input
                      type="radio"
                      name="strategy"
                      value="LATEST_WINS"
                      checked={strategy === 'LATEST_WINS'}
                      onChange={() => setStrategy('LATEST_WINS')}
                      className="text-cyan-500"
                    />
                    <div>
                      <span className="font-bold">Latest Wins</span>
                      <p className={`text-[10px] ${textMuted}`}>Adopts the most recently observed timestamp observation.</p>
                    </div>
                  </label>
                  <label className={`flex items-center space-x-2 cursor-pointer ${isDark ? 'text-slate-300' : 'text-slate-800'}`}>
                    <input
                      type="radio"
                      name="strategy"
                      value="MANUAL_SUPERVISOR"
                      checked={strategy === 'MANUAL_SUPERVISOR'}
                      onChange={() => setStrategy('MANUAL_SUPERVISOR')}
                      className="text-cyan-500"
                    />
                    <div>
                      <span className="font-bold">Manual Supervisor Override</span>
                      <p className={`text-[10px] ${textMuted}`}>Explicitly specify the adjudicated value with audit sign-off.</p>
                    </div>
                  </label>
                </div>
              </div>

              {strategy === 'MANUAL_SUPERVISOR' && (
                <div>
                  <label className="block text-slate-400 mb-1 font-mono">Adjudicated Value</label>
                  <input
                    type="text"
                    value={overrideValue}
                    onChange={(e) => setOverrideValue(e.target.value)}
                    className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                    required
                  />
                </div>
              )}

              <div>
                <label className="block text-slate-400 mb-1 font-mono">Supervisor Notes / Audit Justification</label>
                <input
                  type="text"
                  value={supervisorNotes}
                  onChange={(e) => setSupervisorNotes(e.target.value)}
                  className={`w-full px-3 py-2 rounded-xl border font-mono ${bgSubtle} ${borderSubtle}`}
                  required
                />
              </div>

              <div className="flex justify-end space-x-2 pt-2">
                <button
                  type="button"
                  onClick={() => {
                    setActionError(null);
                    setSelectedConflict(null);
                  }}
                  className={`px-3 py-2 rounded-xl border ${borderSubtle}`}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={resolving}
                  className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold"
                >
                  {resolving ? 'Resolving...' : 'Commit Adjudication'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
