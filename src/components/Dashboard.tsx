import React, { useMemo } from 'react';
import { ShieldCheck, Boxes, CheckCircle2, WifiOff, Clock, Star, ArrowRight, Layers, Lock } from 'lucide-react';
import { useApp } from '../stores/app';
import { CATEGORIES, CATEGORY_BY_ID, TOOLS_BY_CATEGORY, searchTools, registryStats, getTool } from '../registry';

export default function Dashboard() {
  const openTool = useApp((s) => s.openTool);
  const openPage = useApp((s) => s.openPage);
  const history = useApp((s) => s.history);
  const favorites = useApp((s) => s.favorites);
  const disabled = useApp((s) => s.disabledTools);
  const privacy = useApp((s) => s.settings.privacyMode);
  const solved = useApp((s) => s.solvedChallenges);
  const stats = useMemo(() => registryStats(), []);

  const recentTools = useMemo(() => {
    const ids: string[] = [];
    for (const h of history) if (!ids.includes(h.toolId) && getTool(h.toolId)) ids.push(h.toolId);
    return ids.slice(0, 6);
  }, [history]);

  return (
    <div className="p-4 max-w-6xl mx-auto">
      <div className="flex items-center gap-3 mb-1">
        <ShieldCheck size={26} className="z-accent" />
        <h1 className="text-2xl font-semibold">ZENIQ Cyber Studio</h1>
      </div>
      <p className="z-muted mb-4">Offline-first security toolkit. All tools run on this computer. No telemetry, no automatic file upload.</p>

      <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-3">
        <Stat icon={<Boxes size={16} />} label="Tools" value={String(stats.total)} sub={`${stats.categoriesWithTools}/${stats.categories} modules with tools`} />
        <Stat icon={<CheckCircle2 size={16} />} label="Verified" value={String(stats.verified)} sub="covered by automated tests" />
        <Stat icon={<WifiOff size={16} />} label="Offline" value={String(stats.offline)} sub="tools with no network use" />
        <Stat icon={<Star size={16} />} label="Favorites" value={String(favorites.length)} sub={`${disabled.length} disabled`} />
        <Stat icon={<Layers size={16} />} label="Practice solved" value={String(solved.length)} sub="local challenge progress" />
      </div>

      <div className="grid lg:grid-cols-3 gap-3 mt-4">
        <div className="z-card p-4 lg:col-span-2">
          <div className="flex items-center justify-between mb-2"><h2 className="font-semibold">Tool modules</h2><span className="z-muted text-xs">{CATEGORIES.length} modules</span></div>
          <div className="grid sm:grid-cols-2 gap-2">
            {CATEGORIES.map((c) => {
              const tools = TOOLS_BY_CATEGORY[c.id];
              const enabled = tools.filter((t) => !disabled.includes(t.id));
              return (
                <div key={c.id} className="p-2 rounded-md" style={{ border: '1px solid var(--z-border)', background: 'var(--z-bg-3)' }}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-sm font-medium truncate"><span className="z-mono z-accent mr-1">{c.module}</span>{c.name}</div>
                    <span className="z-badge z-mono">{tools.length}</span>
                  </div>
                  <div className="z-muted text-xs mt-1 line-clamp-2" style={{ display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}>{c.description}</div>
                  <div className="flex flex-wrap gap-1 mt-2">
                    {enabled.slice(0, 3).map((t) => (
                      <button key={t.id} className="z-btn" style={{ padding: '1px 6px', fontSize: '0.78em' }} onClick={() => openTool(t.id, { title: t.name })}>{t.name}</button>
                    ))}
                    {enabled.length > 3 && <span className="z-muted text-xs self-center">+{enabled.length - 3} more</span>}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="flex flex-col gap-3">
          <div className="z-card p-4">
            <h2 className="font-semibold mb-2">Quick actions</h2>
            <div className="flex flex-col gap-2">
              <button className="z-btn z-btn-primary justify-center" onClick={() => openPage('recipes')}><Layers size={14} /> Recipe Builder</button>
              <button className="z-btn justify-center" onClick={() => openPage('practice')}>Practice Lab</button>
              <button className="z-btn justify-center" onClick={() => openPage('tool-manager')}>Tool Manager</button>
              <button className="z-btn justify-center" onClick={() => openPage('docs')}>Documentation</button>
            </div>
          </div>
          <div className="z-card p-4">
            <h2 className="font-semibold mb-2 flex items-center gap-2"><Clock size={14} /> Recent tools</h2>
            {privacy && <div className="z-muted text-xs mb-2 flex items-center gap-1"><Lock size={11} /> Privacy mode is on. History is off.</div>}
            {recentTools.length === 0 && <div className="z-muted text-sm">No runs yet. Open a tool and press Run.</div>}
            <div className="flex flex-col gap-1">
              {recentTools.map((id) => {
                const t = getTool(id)!;
                const last = history.find((h) => h.toolId === id);
                return (
                  <button key={id} className="text-left px-2 py-1.5 rounded hover:z-bg3 flex items-center gap-2" onClick={() => openTool(id, { title: t.name })}>
                    <span className="flex-1 truncate text-sm">{t.name}</span>
                    <span className="z-muted text-xs shrink-0">{last ? (last.status === 'ok' ? 'ok' : 'error') : ''}</span>
                    <ArrowRight size={12} className="z-muted shrink-0" />
                  </button>
                );
              })}
            </div>
          </div>
          <div className="z-card p-4">
            <h2 className="font-semibold mb-1">Status legend</h2>
            <div className="z-muted text-xs space-y-1">
              <div><span className="z-accent">Verified</span>: an automated test covers the tool.</div>
              <div>Implemented, not verified: the tool runs, but needs manual or browser-only checks (for example canvas image tools).</div>
              <div>External, online and hardware statuses are not used by native tools here. See Tool Manager for the full list.</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function Stat({ icon, label, value, sub }: { icon: React.ReactNode; label: string; value: string; sub: string }) {
  return (
    <div className="z-card p-3">
      <div className="flex items-center gap-2 z-muted text-xs uppercase tracking-wide">{icon}{label}</div>
      <div className="text-2xl font-semibold mt-1">{value}</div>
      <div className="z-muted text-xs">{sub}</div>
    </div>
  );
}

void searchTools; void CATEGORY_BY_ID;
