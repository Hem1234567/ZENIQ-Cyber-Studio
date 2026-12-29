import React, { useMemo, useState } from 'react';
import {
  LayoutDashboard, Workflow, GraduationCap, Wrench, Star, History, BookOpen, Info, Settings, ChevronDown, ChevronRight,
  Search, Terminal, PanelLeftClose, PanelLeftOpen, ShieldCheck,
} from 'lucide-react';
import { useApp, type PageId } from '../stores/app';
import { CATEGORIES, CATEGORIES as CATS, searchTools } from '../registry';
import { CATEGORY_BY_ID } from '../registry/categories';

const NAV: { page: PageId; label: string; icon: React.ReactNode }[] = [
  { page: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={16} /> },
  { page: 'recipes', label: 'Recipe Builder', icon: <Workflow size={16} /> },
  { page: 'practice', label: 'Practice Lab', icon: <GraduationCap size={16} /> },
  { page: 'tool-manager', label: 'Tool Manager', icon: <Wrench size={16} /> },
  { page: 'favorites', label: 'Favorites', icon: <Star size={16} /> },
  { page: 'history', label: 'History', icon: <History size={16} /> },
  { page: 'docs', label: 'Documentation', icon: <BookOpen size={16} /> },
  { page: 'about', label: 'About', icon: <Info size={16} /> },
];

export default function Sidebar() {
  const collapsed = useApp((s) => s.sidebarCollapsed);
  const toggle = useApp((s) => s.toggleSidebar);
  const openPage = useApp((s) => s.openPage);
  const openTool = useApp((s) => s.openTool);
  const disabled = useApp((s) => s.disabledTools);
  const activeTabId = useApp((s) => s.activeTabId);
  const favorites = useApp((s) => s.favorites);
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<string[]>(['favorites']);

  const results = useMemo(() => (query.trim() ? searchTools(query).filter((t) => !disabled.includes(t.id)).slice(0, 40) : []), [query, disabled]);
  const toggleCat = (id: string) => setExpanded((e) => (e.includes(id) ? e.filter((x) => x !== id) : [...e, id]));
  const favTools = favorites.filter((f) => !disabled.includes(f));

  if (collapsed) {
    return (
      <aside className="z-bg2 z-border border-r flex flex-col items-center py-2 gap-1 shrink-0" style={{ width: 48 }}>
        <button className="z-btn" style={{ padding: 6 }} title="Expand sidebar" onClick={toggle}><PanelLeftOpen size={16} /></button>
        {NAV.map((n) => (
          <button key={n.page} className="z-btn" style={{ padding: 6, borderColor: activeTabId === `page-${n.page}` ? 'var(--z-accent)' : undefined }} title={n.label} onClick={() => openPage(n.page)}>{n.icon}</button>
        ))}
        <div className="flex-1" />
        <button className="z-btn" style={{ padding: 6 }} title="Settings" onClick={() => openPage('settings')}><Settings size={16} /></button>
      </aside>
    );
  }

  return (
    <aside className="z-bg2 z-border border-r flex flex-col shrink-0 z-scroll" style={{ width: 260 }}>
      <div className="flex items-center gap-2 px-3 pt-3 pb-2">
        <ShieldCheck size={20} className="z-accent" />
        <div className="flex-1 min-w-0">
          <div className="font-semibold text-sm tracking-wide">ZENIQ CYBER STUDIO</div>
          <div className="z-muted" style={{ fontSize: '0.72em' }}>Offline security workstation</div>
        </div>
        <button className="z-btn" style={{ padding: 4 }} title="Collapse sidebar" onClick={toggle}><PanelLeftClose size={14} /></button>
      </div>

      <nav className="px-2 pb-2">
        {NAV.map((n) => (
          <button key={n.page} onClick={() => openPage(n.page)}
            className={`w-full flex items-center gap-2 px-2 py-1.5 rounded-md text-left ${activeTabId === `page-${n.page}` ? 'z-bg3 z-text' : 'z-muted hover:z-text'}`}
            style={{ border: '1px solid ' + (activeTabId === `page-${n.page}` ? 'var(--z-accent)' : 'transparent') }}>
            {n.icon}<span className="truncate">{n.label}</span>
          </button>
        ))}
      </nav>

      <div className="px-3 pb-2">
        <div className="relative">
          <Search size={13} className="absolute left-2 top-1/2 -translate-y-1/2 z-muted" />
          <input className="z-input" style={{ paddingLeft: 26 }} placeholder="Search tools..." value={query} onChange={(e) => setQuery(e.target.value)} aria-label="Search tools" />
        </div>
      </div>

      <div className="flex-1 px-2 pb-2">
        {query.trim() ? (
          <div>
            <div className="z-muted px-2 py-1" style={{ fontSize: '0.75em' }}>{results.length} result(s)</div>
            {results.map((t) => (
              <button key={t.id} className="w-full text-left px-2 py-1 rounded text-sm hover:z-bg3 flex items-center gap-2" onClick={() => openTool(t.id, { title: t.name })}>
                <Terminal size={12} className="z-accent shrink-0" /><span className="truncate">{t.name}</span>
              </button>
            ))}
          </div>
        ) : (
          <>
            {favTools.length > 0 && (
              <div className="mb-1">
                <button className="w-full flex items-center gap-1 px-2 py-1 z-muted" style={{ fontSize: '0.78em' }} onClick={() => toggleCat('favorites')}>
                  {expanded.includes('favorites') ? <ChevronDown size={12} /> : <ChevronRight size={12} />} Favorites ({favTools.length})
                </button>
                {expanded.includes('favorites') && favTools.map((id) => {
                  const t = searchTools('').find((x) => x.id === id);
                  return t ? <button key={id} className="w-full text-left px-3 py-1 rounded text-sm hover:z-bg3 block truncate" onClick={() => openTool(id, { title: t.name })}>{t.name}</button> : null;
                })}
              </div>
            )}
            {CATS.map((c) => {
              const tools = searchTools('', c.id).filter((t) => !disabled.includes(t.id));
              const open = expanded.includes(c.id);
              return (
                <div key={c.id}>
                  <button className="w-full flex items-center gap-1 px-2 py-1 z-muted hover:z-text" style={{ fontSize: '0.82em' }} onClick={() => toggleCat(c.id)} aria-expanded={open}>
                    {open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                    <span className="z-mono z-accent" style={{ fontSize: '0.85em' }}>{c.module}</span>
                    <span className="truncate flex-1 text-left">{c.name}</span>
                    <span style={{ fontSize: '0.85em' }}>{tools.length}</span>
                  </button>
                  {open && (
                    <div className="pl-3">
                      {tools.length === 0 && <div className="px-2 py-1 z-muted" style={{ fontSize: '0.8em' }}>All tools disabled</div>}
                      {tools.map((t) => (
                        <button key={t.id} className="w-full text-left px-2 py-1 rounded text-sm hover:z-bg3 block truncate" title={t.description} onClick={() => openTool(t.id, { title: t.name })}>
                          {t.name}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </>
        )}
      </div>

      <div className="z-border border-t p-2">
        <button onClick={() => openPage('settings')} className={`w-full flex items-center gap-2 px-2 py-1.5 rounded-md text-left ${activeTabId === 'page-settings' ? 'z-bg3 z-text' : 'z-muted hover:z-text'}`}>
          <Settings size={16} /><span>Settings</span>
        </button>
        <div className="px-2 pt-2 z-muted" style={{ fontSize: '0.7em' }}>
          {CATS.length} modules · {CATEGORY_BY_ID ? toolsLabel(disabled.length) : ''}
        </div>
      </div>
    </aside>
  );
}

function toolsLabel(disabledCount: number): string {
  return disabledCount ? `${disabledCount} disabled` : 'offline · no telemetry';
}
void CATEGORIES;
