import React, { useMemo, useState } from 'react';
import { Search, CheckCircle2, AlertTriangle, RotateCcw } from 'lucide-react';
import { useApp } from '../stores/app';
import { ALL_TOOLS, CATEGORIES, CATEGORY_BY_ID, searchTools, registryStats } from '../registry';

export default function ToolManager() {
  const disabled = useApp((s) => s.disabledTools);
  const toggle = useApp((s) => s.toggleToolEnabled);
  const enableAll = useApp((s) => s.enableAllTools);
  const openTool = useApp((s) => s.openTool);
  const [q, setQ] = useState('');
  const [category, setCategory] = useState('all');
  const [status, setStatus] = useState('all');
  const stats = useMemo(() => registryStats(), []);
  const statuses = useMemo(() => Array.from(new Set(ALL_TOOLS.map((t) => t.status))).sort(), []);

  const rows = useMemo(() => {
    let list = searchTools(q, category === 'all' ? 'all' : category as any);
    if (status !== 'all') list = list.filter((t) => t.status === status);
    return list;
  }, [q, category, status]);

  return (
    <div className="p-4 max-w-6xl mx-auto">
      <h1 className="text-xl font-semibold mb-1">Tool Manager</h1>
      <p className="z-muted mb-3">Registry overview: {stats.total} tools in {stats.categories} modules. {stats.verified} are verified by automated tests. Show or hide tools with the Enabled switch. Disabled tools stay installed; they are hidden from search and the sidebar.</p>

      <div className="flex items-center gap-2 flex-wrap mb-3">
        <div className="relative" style={{ minWidth: 220 }}>
          <Search size={13} className="absolute left-2 top-1/2 -translate-y-1/2 z-muted" />
          <input className="z-input" style={{ paddingLeft: 26 }} placeholder="Filter tools..." value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter tools" />
        </div>
        <select className="z-input" style={{ width: 'auto' }} value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Filter by module">
          <option value="all">All modules ({CATEGORIES.length})</option>
          {CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.module} {c.name}</option>)}
        </select>
        <select className="z-input" style={{ width: 'auto' }} value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status">
          <option value="all">All statuses</option>
          {statuses.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="z-muted text-xs">{rows.length} shown · {disabled.length} disabled</span>
        {disabled.length > 0 && <button className="z-btn" onClick={enableAll}><RotateCcw size={13} /> Enable all</button>}
      </div>

      <div className="z-card overflow-hidden">
        <div className="z-scroll" style={{ maxHeight: '65vh' }}>
          <table className="w-full text-sm" style={{ borderCollapse: 'collapse' }}>
            <thead className="z-bg3" style={{ position: 'sticky', top: 0 }}>
              <tr className="text-left">
                <th className="px-2 py-2 font-medium">Tool</th>
                <th className="px-2 py-2 font-medium">Module</th>
                <th className="px-2 py-2 font-medium">Engine</th>
                <th className="px-2 py-2 font-medium">Status</th>
                <th className="px-2 py-2 font-medium">Verified</th>
                <th className="px-2 py-2 font-medium">Offline</th>
                <th className="px-2 py-2 font-medium">Enabled</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((t) => {
                const off = disabled.includes(t.id);
                return (
                  <tr key={t.id} className="z-border border-t" style={{ opacity: off ? 0.55 : 1 }}>
                    <td className="px-2 py-1.5">
                      <button className="text-left hover:underline" onClick={() => openTool(t.id, { title: t.name })} title={t.description}>{t.name}</button>
                      <div className="z-muted z-mono" style={{ fontSize: '0.75em' }}>{t.id}</div>
                    </td>
                    <td className="px-2 py-1.5 text-xs">{CATEGORY_BY_ID[t.category].module} {CATEGORY_BY_ID[t.category].name}</td>
                    <td className="px-2 py-1.5 text-xs z-mono">{t.engine}</td>
                    <td className="px-2 py-1.5 text-xs">{t.status}</td>
                    <td className="px-2 py-1.5 text-xs">{t.verified ? <span className="z-accent inline-flex items-center gap-1"><CheckCircle2 size={12} /> yes</span> : <span className="z-muted inline-flex items-center gap-1"><AlertTriangle size={12} /> no</span>}</td>
                    <td className="px-2 py-1.5 text-xs">{t.offline ? 'yes' : 'no'}</td>
                    <td className="px-2 py-1.5">
                      <input type="checkbox" checked={!off} onChange={() => toggle(t.id)} aria-label={`Enable ${t.name}`} style={{ accentColor: 'var(--z-accent)' }} />
                    </td>
                  </tr>
                );
              })}
              {rows.length === 0 && <tr><td colSpan={7} className="px-3 py-4 z-muted">No tools match the filter.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
