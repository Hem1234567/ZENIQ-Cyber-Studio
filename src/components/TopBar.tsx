import React from 'react';
import { Command, Plus, X, PanelLeft, Lock } from 'lucide-react';
import { useApp } from '../stores/app';
import { getTool } from '../registry';

export default function TopBar() {
  const tabs = useApp((s) => s.tabs);
  const activeTabId = useApp((s) => s.activeTabId);
  const setActiveTab = useApp((s) => s.setActiveTab);
  const closeTab = useApp((s) => s.closeTab);
  const toggleSidebar = useApp((s) => s.toggleSidebar);
  const setPaletteOpen = useApp((s) => s.setPaletteOpen);
  const openPage = useApp((s) => s.openPage);
  const privacy = useApp((s) => s.settings.privacyMode);

  return (
    <header className="z-bg2 z-border border-b flex items-center gap-2 px-2 shrink-0" style={{ height: 42 }}>
      <button className="z-btn" style={{ padding: 5 }} onClick={toggleSidebar} title="Toggle sidebar"><PanelLeft size={15} /></button>
      <div className="flex items-end gap-1 flex-1 min-w-0 z-scroll" style={{ overflowY: 'hidden', height: 36, paddingTop: 6 }} role="tablist">
        {tabs.map((t) => {
          const title = t.kind === 'tool' && t.toolId ? (getTool(t.toolId)?.name ?? t.title) : t.title;
          return (
            <div key={t.id} role="tab" aria-selected={t.id === activeTabId} className={`z-tab ${t.id === activeTabId ? 'z-tab-active' : ''}`} onClick={() => setActiveTab(t.id)} title={title}>
              <span className="truncate">{title}</span>
              {t.id !== 'page-dashboard' && (
                <button className="hover:z-text shrink-0" title="Close tab" onClick={(e) => { e.stopPropagation(); closeTab(t.id); }}><X size={12} /></button>
              )}
            </div>
          );
        })}
        <button className="z-btn shrink-0" style={{ padding: '3px 6px', marginBottom: 2 }} title="New tool tab" onClick={() => setPaletteOpen(true)}><Plus size={13} /></button>
      </div>
      {privacy && (
        <span className="z-badge" style={{ borderColor: 'var(--z-warn)', color: 'var(--z-warn)' }} title="Privacy mode: history is off and data is not saved in history"><Lock size={11} /> Privacy mode</span>
      )}
      <button className="z-btn" onClick={() => setPaletteOpen(true)} title="Command palette (Ctrl+K)">
        <Command size={13} /> <span className="hidden sm:inline">Search</span> <span className="z-muted z-mono" style={{ fontSize: '0.8em' }}>Ctrl+K</span>
      </button>
      <button className="z-btn" onClick={() => openPage('settings')} title="Open settings">Settings</button>
    </header>
  );
}
