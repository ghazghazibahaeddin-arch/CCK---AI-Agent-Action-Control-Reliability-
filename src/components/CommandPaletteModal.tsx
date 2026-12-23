import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Search,
  X,
  ArrowRight,
  Zap,
  Bot,
  Database,
  ShieldCheck,
  FileCheck,
  Terminal,
} from 'lucide-react';

export interface CommandPaletteNavItem {
  id: string;
  label: string;
  groupLabel: string;
}

export interface CommandPaletteActionItem {
  id: string;
  label: string;
  description: string;
  category: string;
  onExecute: () => void;
}

export interface CommandPaletteEntityItem {
  id: string;
  kind: 'agent' | 'fact' | 'contract';
  title: string;
  subtitle: string;
  targetSection: string;
}

interface CommandPaletteModalProps {
  isOpen: boolean;
  onClose: () => void;
  isDark: boolean;
  navItems: CommandPaletteNavItem[];
  quickActions: CommandPaletteActionItem[];
  entities: CommandPaletteEntityItem[];
  onNavigateSection: (sectionId: string) => void;
}

interface FlattenedCommandEntry {
  key: string;
  category: string;
  title: string;
  subtitle?: string;
  kind: 'action' | 'nav' | 'agent' | 'fact' | 'contract';
  run: () => void;
}

export const CommandPaletteModal: React.FC<CommandPaletteModalProps> = ({
  isOpen,
  onClose,
  isDark,
  navItems,
  quickActions,
  entities,
  onNavigateSection,
}) => {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    setQuery('');
    setSelectedIndex(0);
    const id = window.setTimeout(() => {
      inputRef.current?.focus();
    }, 10);
    return () => window.clearTimeout(id);
  }, [isOpen]);

  const entries = useMemo<FlattenedCommandEntry[]>(() => {
    const q = query.trim().toLowerCase();
    const list: FlattenedCommandEntry[] = [];

    for (const act of quickActions) {
      if (
        !q ||
        act.label.toLowerCase().includes(q) ||
        act.description.toLowerCase().includes(q) ||
        act.category.toLowerCase().includes(q)
      ) {
        list.push({
          key: `action:${act.id}`,
          category: act.category,
          title: act.label,
          subtitle: act.description,
          kind: 'action',
          run: () => {
            onClose();
            act.onExecute();
          },
        });
      }
    }

    for (const nav of navItems) {
      if (!q || nav.label.toLowerCase().includes(q) || nav.groupLabel.toLowerCase().includes(q)) {
        list.push({
          key: `nav:${nav.id}`,
          category: nav.groupLabel,
          title: nav.label,
          subtitle: `Go to ${nav.groupLabel}`,
          kind: 'nav',
          run: () => {
            onClose();
            onNavigateSection(nav.id);
          },
        });
      }
    }

    const matchedEntities = entities
      .filter(
        (ent) =>
          !q ||
          ent.title.toLowerCase().includes(q) ||
          ent.subtitle.toLowerCase().includes(q) ||
          ent.kind.toLowerCase().includes(q)
      )
      .slice(0, q ? 12 : 6);

    for (const ent of matchedEntities) {
      list.push({
        key: `entity:${ent.kind}:${ent.id}`,
        category: ent.kind === 'agent' ? 'Agent' : ent.kind === 'fact' ? 'Fact' : 'Contract',
        title: ent.title,
        subtitle: ent.subtitle,
        kind: ent.kind,
        run: () => {
          onClose();
          onNavigateSection(ent.targetSection);
        },
      });
    }

    return list;
  }, [query, quickActions, navItems, entities, onClose, onNavigateSection]);

  useEffect(() => {
    setSelectedIndex((prev) => (entries.length === 0 ? 0 : Math.min(prev, entries.length - 1)));
  }, [entries.length]);

  if (!isOpen) return null;

  const surface = isDark ? 'bg-slate-900 border-slate-700 text-slate-100' : 'bg-white border-slate-200 text-slate-900';
  const subtleText = isDark ? 'text-slate-400' : 'text-slate-600';
  const borderSubtle = isDark ? 'border-slate-800' : 'border-slate-200';

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (entries.length > 0) setSelectedIndex((prev) => (prev + 1) % entries.length);
      return;
    }
    if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (entries.length > 0) setSelectedIndex((prev) => (prev - 1 + entries.length) % entries.length);
      return;
    }
    if (e.key === 'Enter' && entries[selectedIndex]) {
      e.preventDefault();
      entries[selectedIndex].run();
    }
  };

  const renderIcon = (kind: FlattenedCommandEntry['kind']) => {
    if (kind === 'action') return <Zap className="w-3.5 h-3.5 text-cyan-400 shrink-0" />;
    if (kind === 'agent') return <Bot className="w-3.5 h-3.5 text-emerald-400 shrink-0" />;
    if (kind === 'fact') return <Database className="w-3.5 h-3.5 text-amber-400 shrink-0" />;
    if (kind === 'contract') return <FileCheck className="w-3.5 h-3.5 text-indigo-400 shrink-0" />;
    return <Terminal className="w-3.5 h-3.5 text-slate-400 shrink-0" />;
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-16 sm:pt-24 px-4 pb-4 bg-slate-950/75 backdrop-blur-xs"
      onClick={onClose}
      onKeyDown={handleKeyDown}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Quick command palette"
        onClick={(e) => e.stopPropagation()}
        className={`w-full max-w-xl rounded-2xl border shadow-2xl overflow-hidden flex flex-col max-h-[75vh] ${surface}`}
      >
        {/* Search Bar */}
        <div className={`flex items-center gap-2.5 px-4 py-3 border-b ${borderSubtle}`}>
          <Search className={`w-4 h-4 shrink-0 ${subtleText}`} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder="Jump to a section, run an action, or search agents & facts..."
            aria-label="Command palette search"
            className="flex-1 min-w-0 bg-transparent text-sm focus:outline-hidden placeholder:text-slate-500"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className={`p-1 rounded-md transition-colors ${
              isDark ? 'text-slate-400 hover:text-white hover:bg-slate-800' : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100'
            }`}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Results */}
        <div className="flex-1 overflow-y-auto p-2 space-y-1">
          {entries.length === 0 ? (
            <div className={`py-10 text-center text-xs ${subtleText}`}>
              No matching views, actions, or workspace records for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            entries.map((entry, idx) => {
              const selected = idx === selectedIndex;
              return (
                <button
                  key={entry.key}
                  type="button"
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={entry.run}
                  className={`w-full text-left px-3 py-2.5 rounded-xl flex items-center justify-between gap-3 transition-colors ${
                    selected
                      ? isDark
                        ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/35'
                        : 'bg-cyan-50 text-cyan-950 border border-cyan-300'
                      : 'border border-transparent hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    {renderIcon(entry.kind)}
                    <div className="min-w-0">
                      <div className="text-xs font-semibold truncate">{entry.title}</div>
                      {entry.subtitle && (
                        <div className={`text-[11px] truncate ${subtleText}`}>{entry.subtitle}</div>
                      )}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className={`text-[10px] font-mono uppercase tracking-wider ${subtleText}`}>
                      {entry.category}
                    </span>
                    <ArrowRight className={`w-3.5 h-3.5 ${selected ? 'text-cyan-400' : subtleText}`} />
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Keyboard Hints Footer */}
        <div className={`px-4 py-2 border-t flex flex-wrap items-center justify-between gap-2 text-[11px] ${borderSubtle} ${subtleText}`}>
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-500" />
            <span>Role-scoped quick navigation</span>
          </div>
          <div className="flex items-center gap-3 font-mono text-[10px]">
            <span>↑↓ Select</span>
            <span>↵ Open</span>
            <span>Esc Close</span>
          </div>
        </div>
      </div>
    </div>
  );
};
