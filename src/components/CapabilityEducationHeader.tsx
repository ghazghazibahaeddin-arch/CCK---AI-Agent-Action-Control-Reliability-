import React, { useState } from 'react';
import { ChevronDown, ChevronUp, Info, ArrowRight } from 'lucide-react';

export interface CapabilityEducationProps {
  isDark: boolean;
  title: string;
  whatItDoes: string;
  whyItMatters: string;
  configureFirst: string;
  whenActivated: string;
  dependencies: string[];
  howToVerify: string;
  stateLabel?: string;
  stateTone?: 'ready' | 'setup' | 'restricted' | 'blocked';
  actionLabel?: string;
  onAction?: () => void;
}

export const CapabilityEducationHeader: React.FC<CapabilityEducationProps> = ({
  isDark,
  title,
  whatItDoes,
  whyItMatters,
  configureFirst,
  whenActivated,
  dependencies,
  howToVerify,
  stateLabel,
  stateTone = 'ready',
  actionLabel,
  onAction,
}) => {
  const [expanded, setExpanded] = useState(false);

  const surface = isDark
    ? 'bg-slate-900/70 border-slate-800 text-slate-100'
    : 'bg-slate-50 border-slate-200 text-slate-900';
  const muted = isDark ? 'text-slate-400' : 'text-slate-600';
  const divider = isDark ? 'border-slate-800' : 'border-slate-200';
  const stateColor =
    stateTone === 'ready'
      ? isDark ? 'text-emerald-400' : 'text-emerald-700'
      : stateTone === 'setup'
        ? isDark ? 'text-amber-400' : 'text-amber-700'
        : stateTone === 'blocked'
          ? isDark ? 'text-rose-400' : 'text-rose-700'
          : isDark ? 'text-slate-400' : 'text-slate-600';

  return (
    <section
      aria-label={`${title} guide`}
      className={`rounded-xl border ${surface}`}
    >
      <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
            <h2 className="text-sm font-semibold tracking-tight flex items-center gap-1.5">
              <Info className={`w-4 h-4 shrink-0 ${isDark ? 'text-cyan-400' : 'text-cyan-700'}`} />
              <span>{title}</span>
            </h2>
            {stateLabel && (
              <span className={`text-xs font-mono font-medium ${stateColor}`}>
                {stateLabel}
              </span>
            )}
          </div>
          <p className={`text-xs leading-relaxed ${muted}`}>
            {whatItDoes} {whyItMatters}
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {actionLabel && onAction && (
            <button
              type="button"
              onClick={onAction}
              className={`text-xs font-semibold flex items-center gap-1 whitespace-nowrap ${
                isDark ? 'text-cyan-400 hover:text-cyan-300' : 'text-cyan-700 hover:text-cyan-800'
              }`}
            >
              <span>{actionLabel}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            aria-expanded={expanded}
            className={`text-xs font-medium flex items-center gap-1 whitespace-nowrap ${
              isDark ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'
            }`}
          >
            <span>{expanded ? 'Hide guide' : 'Setup guide'}</span>
            {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {expanded && (
        <div className={`px-4 py-3.5 border-t grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs ${divider}`}>
          <div className="space-y-1">
            <div className={`font-semibold ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>Configure first</div>
            <p className={`leading-relaxed ${muted}`}>{configureFirst}</p>
          </div>
          <div className="space-y-1">
            <div className={`font-semibold ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>When activated</div>
            <p className={`leading-relaxed ${muted}`}>{whenActivated}</p>
          </div>
          <div className="space-y-1">
            <div className={`font-semibold ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>Dependencies</div>
            <ul className={`space-y-0.5 ${muted}`}>
              {dependencies.map((dep) => (
                <li key={dep}>{dep}</li>
              ))}
            </ul>
          </div>
          <div className="space-y-1">
            <div className={`font-semibold ${isDark ? 'text-slate-200' : 'text-slate-800'}`}>How to verify</div>
            <p className={`leading-relaxed ${muted}`}>{howToVerify}</p>
          </div>
        </div>
      )}
    </section>
  );
};
