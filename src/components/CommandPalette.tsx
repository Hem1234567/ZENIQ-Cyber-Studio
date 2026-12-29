import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Search, Terminal, FileText, CornerDownLeft } from 'lucide-react';
import { useApp, type PageId } from '../stores/app';
import { searchTools, CATEGORY_BY_ID } from '../registry';

const PAGES: { page: PageId; label: string; keywords: string }[] = [
  { page: 'dashboard', label: 'Dashboard', keywords: 'home stats overview' },
  { page: 'recipes', label: 'Recipe Builder', keywords: 'chain pipeline workflow' },
  { page: 'practice', label: 'Practice Lab', keywords: 'ctf challenges learn' },
  { page: 'tool-manager', label: 'Tool Manager', keywords: 'enable disable tools' },
  { page: 'favorites', label: 'Favorites', keywords: 'starred' },
  { page: 'history', label: 'History', keywords: 'recent runs' },
  { page: 'docs', label: 'Documentation', keywords: 'help guide docs' },
  { page: 'settings', label: 'Settings', keywords: 'theme accent font privacy' },
  { page: 'about', label: 'About', keywords: 'version license' },
];

export default function CommandPalette() {
  const [q, setQ] = useState('');
  const [index, setIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const openTool = useApp((s) => s.openTool);
  const openPage = useApp((s) => s.openPage);
  const setPaletteOpen = useApp((s) => s.setPaletteOpen);
  const disabled = useApp((s) => s.disabledTools);

  useEffect(() => { inputRef.current?.focus(); }, []);

  const items = useMemo(() => {
    const tools = searchTools(q).filter((t) => !disabled.includes(t.id)).slice(0, 30).map((t) => ({
      kind: 'tool' as const, id: t.id, label: t.name, sub: `${CATEGORY_BY_ID[t.category].name} — ${t.description}`,
      action: () => openTool(t.id, { title: t.name }),
    }));
    const ql = q.trim().toLowerCase();
    const pages = PAGES.filter((p) => !ql || p.label.toLowerCase().includes(ql) || p.keywords.includes(ql)).map((p) => ({
      kind: 'page' as const, id: p.page, label: p.label, sub: 'Page', action: () => openPage(p.page),
    }));
    return [...tools, ...pages].slice(0, 40);
  }, [q, disabled, openTool, openPage]);

  useEffect(() => { setIndex(0); }, [q]);

  const run = (i: number) => { const it = items[i]; if (it) { it.action(); setPaletteOpen(false); } };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-20" style={{ background: 'rgba(0,0,0,0.55)' }} onMouseDown={(e) => { if (e.target === e.currentTarget) setPaletteOpen(false); }} role="dialog" aria-label="Command palette">
      <div className="z-card w-full max-w-2xl mx-4 overflow-hidden" style={{ background: 'var(--z-bg-2)' }}>
        <div className="flex items-center gap-2 px-3 py-2 z-border border-b">
          <Search size={16} className="z-muted" />
          <input ref={inputRef} className="flex-1 bg-transparent outline-none z-text" placeholder="Search tools, pages, actions..." value={q} onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') { e.preventDefault(); setIndex((i) => Math.min(items.length - 1, i + 1)); }
              else if (e.key === 'ArrowUp') { e.preventDefault(); setIndex((i) => Math.max(0, i - 1)); }
              else if (e.key === 'Enter') { e.preventDefault(); run(index); }
              else if (e.key === 'Escape') { setPaletteOpen(false); }
            }} aria-label="Search query" />
          <span className="z-muted z-mono" style={{ fontSize: '0.75em' }}>Esc to close</span>
        </div>
        <div className="z-scroll" style={{ maxHeight: '55vh' }}>
          {items.length === 0 && <div className="p-4 z-muted">No results for "{q}".</div>}
          {items.map((it, i) => (
            <button key={`${it.kind}-${it.id}`} className="w-full text-left px-3 py-2 flex items-center gap-3" style={{ background: i === index ? 'var(--z-bg-3)' : 'transparent', borderLeft: '2px solid ' + (i === index ? 'var(--z-accent)' : 'transparent') }}
              onMouseEnter={() => setIndex(i)} onClick={() => run(i)}>
              {it.kind === 'tool' ? <Terminal size={14} className="z-accent shrink-0" /> : <FileText size={14} className="z-muted shrink-0" />}
              <div className="min-w-0 flex-1">
                <div className="truncate">{it.label}</div>
                <div className="truncate z-muted" style={{ fontSize: '0.78em' }}>{it.sub}</div>
              </div>
              {i === index && <CornerDownLeft size={12} className="z-muted" />}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
