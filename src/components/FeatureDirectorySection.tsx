import React, { useEffect, useMemo, useState } from 'react';
import { ArrowRight, Search } from 'lucide-react';

export interface DirectoryGroup {
  id: string;
  label: string;
  description: string;
}

export interface DirectoryCapability {
  capability_key: string;
  group: string;
  name: string;
  section_id: string;
  what_it_does: string;
  why_it_matters: string;
  configure_first: string;
  plan_required: 'free' | 'pro';
  state:
    | 'available_and_ready'
    | 'available_not_configured'
    | 'disabled_by_admin'
    | 'role_restricted'
    | 'plan_restricted'
    | 'integration_unavailable'
    | 'blocked_by_policy';
  state_label: string;
  reason?: string;
  note?: string | null;
}

interface FeatureDirectorySectionProps {
  isDark: boolean;
  mode: 'public' | 'authenticated';
  onSelectSection: (sectionId: string) => void;
  title?: string;
  subtitle?: string;
}

export const FeatureDirectorySection: React.FC<FeatureDirectorySectionProps> = ({
  isDark,
  mode,
  onSelectSection,
  title = 'Discoverable Feature Directory',
  subtitle = 'Every module grouped by workflow with live configuration, plan, and availability status.',
}) => {
  const [groups, setGroups] = useState<DirectoryGroup[]>([]);
  const [capabilities, setCapabilities] = useState<DirectoryCapability[]>([]);
  const [activeGroup, setActiveGroup] = useState<string>('all');
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const url =
      mode === 'authenticated'
        ? '/api/v1/capabilities/directory'
        : '/api/v1/capabilities/public-directory';
    fetch(url, mode === 'authenticated' ? { credentials: 'include' } : undefined)
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error(`HTTP ${res.status}`))))
      .then((data) => {
        if (!active) return;
        setGroups(Array.isArray(data?.groups) ? data.groups : []);
        setCapabilities(Array.isArray(data?.capabilities) ? data.capabilities : []);
      })
      .catch(() => {
        if (!active) return;
        setError('Unable to load live capability directory right now.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [mode]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return capabilities.filter((item) => {
      if (activeGroup !== 'all' && item.group !== activeGroup) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.what_it_does.toLowerCase().includes(q) ||
        item.why_it_matters.toLowerCase().includes(q) ||
        item.state_label.toLowerCase().includes(q)
      );
    });
  }, [capabilities, activeGroup, query]);

  const border = isDark ? 'border-slate-800' : 'border-slate-200';
  const surface = isDark ? 'bg-slate-900 border-slate-800' : 'bg-white border-slate-200';
  const muted = isDark ? 'text-slate-400' : 'text-slate-600';
  const activeGroupMeta = groups.find((g) => g.id === activeGroup);

  const stateClass = (state: DirectoryCapability['state']) => {
    switch (state) {
      case 'available_and_ready':
        return isDark ? 'text-emerald-400' : 'text-emerald-700';
      case 'available_not_configured':
        return isDark ? 'text-amber-400' : 'text-amber-700';
      case 'plan_restricted':
        return isDark ? 'text-cyan-400' : 'text-cyan-700';
      case 'blocked_by_policy':
      case 'integration_unavailable':
        return isDark ? 'text-rose-400' : 'text-rose-700';
      default:
        return isDark ? 'text-slate-400' : 'text-slate-600';
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <div className={`font-mono text-xs font-semibold uppercase tracking-wider ${isDark ? 'text-cyan-400' : 'text-cyan-700'}`}>
            Capability Directory
          </div>
          <h2 className="text-2xl font-bold tracking-tight">{title}</h2>
          <p className={`text-sm max-w-2xl ${muted}`}>{subtitle}</p>
        </div>

        <label className="relative w-full md:w-64 shrink-0">
          <Search className={`w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 ${muted}`} />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter modules..."
            aria-label="Filter feature directory"
            className={`w-full pl-9 pr-3 py-2 rounded-lg border text-xs ${
              isDark
                ? 'bg-slate-900 border-slate-700 text-slate-100 placeholder:text-slate-500'
                : 'bg-white border-slate-300 text-slate-900 placeholder:text-slate-400'
            }`}
          />
        </label>
      </div>

      {/* Clean horizontal text tab filter (no pills) */}
      <div className={`flex flex-wrap gap-x-5 gap-y-2 border-b ${border} text-xs font-medium`}>
        <button
          type="button"
          onClick={() => setActiveGroup('all')}
          className={`pb-2.5 border-b-2 transition-colors whitespace-nowrap ${
            activeGroup === 'all'
              ? isDark
                ? 'border-cyan-400 text-cyan-300'
                : 'border-cyan-700 text-cyan-800'
              : `border-transparent ${muted}`
          }`}
        >
          All ({capabilities.length})
        </button>
        {groups.map((group) => {
          const count = capabilities.filter((c) => c.group === group.id).length;
          return (
            <button
              key={group.id}
              type="button"
              onClick={() => setActiveGroup(group.id)}
              className={`pb-2.5 border-b-2 transition-colors whitespace-nowrap ${
                activeGroup === group.id
                  ? isDark
                    ? 'border-cyan-400 text-cyan-300'
                    : 'border-cyan-700 text-cyan-800'
                  : `border-transparent ${muted}`
              }`}
            >
              {group.label} ({count})
            </button>
          );
        })}
      </div>

      {activeGroupMeta && (
        <p className={`text-xs ${muted}`}>{activeGroupMeta.description}</p>
      )}

      {loading ? (
        <div className={`rounded-xl border p-6 text-xs font-mono ${surface} ${muted}`}>
          Loading capability registry...
        </div>
      ) : error ? (
        <div className={`rounded-xl border p-6 text-xs ${surface} text-rose-500`}>
          {error}
        </div>
      ) : filtered.length === 0 ? (
        <div className={`rounded-xl border p-6 text-xs ${surface} ${muted}`}>
          No modules match your current filter.
        </div>
      ) : (
        <div className={`rounded-xl border overflow-x-auto ${surface}`}>
          <table className="w-full text-left border-collapse text-xs min-w-[680px]">
            <thead>
              <tr className={`border-b ${border} ${muted} font-medium`}>
                <th className="py-2.5 px-4">Module</th>
                <th className="py-2.5 px-4">Purpose</th>
                <th className="py-2.5 px-4">First step</th>
                <th className="py-2.5 px-4 whitespace-nowrap">Plan</th>
                <th className="py-2.5 px-4 whitespace-nowrap">Status</th>
                <th className="py-2.5 px-4 text-right whitespace-nowrap">Open</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((cap) => (
                <tr
                  key={cap.capability_key}
                  className={`border-b last:border-b-0 ${border} ${
                    isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'
                  }`}
                >
                  <td className="py-3 px-4 font-semibold align-top whitespace-nowrap">
                    {cap.name}
                  </td>
                  <td className={`py-3 px-4 align-top max-w-xs leading-relaxed ${muted}`}>
                    {cap.what_it_does}
                  </td>
                  <td className={`py-3 px-4 align-top max-w-[220px] leading-relaxed ${muted}`}>
                    {cap.note || cap.reason || cap.configure_first}
                  </td>
                  <td className="py-3 px-4 align-top font-mono whitespace-nowrap">
                    {cap.plan_required === 'pro' ? 'Pro' : 'Free'}
                  </td>
                  <td className={`py-3 px-4 align-top font-mono font-medium whitespace-nowrap ${stateClass(cap.state)}`}>
                    {cap.state_label}
                  </td>
                  <td className="py-3 px-4 align-top text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onSelectSection(cap.section_id)}
                      className={`inline-flex items-center gap-1 font-semibold ${
                        isDark ? 'text-cyan-400 hover:text-cyan-300' : 'text-cyan-700 hover:text-cyan-800'
                      }`}
                    >
                      <span>Explore</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
