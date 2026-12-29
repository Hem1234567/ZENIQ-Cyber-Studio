import React, { useEffect } from 'react';
import { useApp } from './stores/app';
import { getTool, CATEGORY_BY_ID } from './registry';
import Sidebar from './components/Sidebar';
import TopBar from './components/TopBar';
import CommandPalette from './components/CommandPalette';
import ToolPage from './components/ToolPage';
import Dashboard from './components/Dashboard';
import SettingsPage from './components/SettingsPage';
import ToolManager from './components/ToolManager';
import RecipesPage from './components/RecipesPage';
import PracticePage from './components/PracticePage';
import DocsPage from './components/DocsPage';
import AboutPage from './components/AboutPage';
import HistoryPage from './components/HistoryPage';
import FavoritesPage from './components/FavoritesPage';

function applyTheme(theme: 'dark' | 'light' | 'system', accent: string, fontSize: number, density: number, reducedMotion: boolean, highContrast: boolean) {
  const html = document.documentElement;
  const resolved = theme === 'system' ? (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark') : theme;
  html.setAttribute('data-theme', resolved);
  html.setAttribute('data-contrast', highContrast ? 'high' : 'normal');
  html.setAttribute('data-reduced-motion', String(reducedMotion));
  html.style.setProperty('--z-accent', accent);
  const accentForeground = ['#f59e0b', '#22d3ee', '#10b981'].includes(accent) ? '#000000' : '#ffffff';
  html.style.setProperty('--z-accent-fg', accentForeground);
  html.style.setProperty('--z-font-size', `${fontSize}px`);
  html.style.setProperty('--z-density', String(density));
}

export default function App() {
  const settings = useApp((s) => s.settings);
  const tabs = useApp((s) => s.tabs);
  const activeTabId = useApp((s) => s.activeTabId);
  const paletteOpen = useApp((s) => s.paletteOpen);
  const setPaletteOpen = useApp((s) => s.setPaletteOpen);
  const openTool = useApp((s) => s.openTool);
  const openPage = useApp((s) => s.openPage);

  useEffect(() => {
    applyTheme(settings.theme, settings.accent, settings.fontSize, settings.density, settings.reducedMotion, settings.highContrast);
    if (settings.theme !== 'system' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-color-scheme: light)');
    const onChange = () => applyTheme('system', settings.accent, settings.fontSize, settings.density, settings.reducedMotion, settings.highContrast);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, [settings]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); setPaletteOpen(!useApp.getState().paletteOpen); }
      if (e.key === 'Escape' && useApp.getState().paletteOpen) setPaletteOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [setPaletteOpen]);

  // Command-line style deep link: #tool=<id> or #page=<page>
  useEffect(() => {
    const apply = () => {
      const h = window.location.hash.replace(/^#/, '');
      const m = /^(tool|page)=(.+)$/.exec(h);
      if (!m) return;
      if (m[1] === 'tool' && getTool(m[2])) { const t = getTool(m[2])!; openTool(m[2], { title: t.name }); }
      else if (m[1] === 'page') openPage(m[2] as any);
    };
    apply();
    window.addEventListener('hashchange', apply);
    return () => window.removeEventListener('hashchange', apply);
  }, [openTool, openPage]);

  const active = tabs.find((t) => t.id === activeTabId) ?? tabs[0];

  return (
    <div className="h-full flex flex-col z-bg z-text" style={{ minWidth: 0 }}>
      <TopBar />
      <div className="flex flex-1 min-h-0">
        <Sidebar />
        <main className="flex-1 min-w-0 z-scroll">
          {active.kind === 'tool' && active.toolId ? <ToolPage key={active.id} tab={active} /> : <Page tab={active} />}
        </main>
      </div>
      {paletteOpen && <CommandPalette />}
    </div>
  );
}

function Page({ tab }: { tab: ReturnType<typeof useApp.getState>['tabs'][number] }) {
  switch (tab.page) {
    case 'settings': return <SettingsPage />;
    case 'tool-manager': return <ToolManager />;
    case 'recipes': return <RecipesPage />;
    case 'practice': return <PracticePage />;
    case 'docs': return <DocsPage />;
    case 'about': return <AboutPage />;
    case 'history': return <HistoryPage />;
    case 'favorites': return <FavoritesPage />;
    default: return <Dashboard />;
  }
}

export function ToolTitle({ toolId }: { toolId: string }) {
  const t = getTool(toolId);
  return <span>{t ? t.name : toolId}</span>;
}

export function toolCategoryLabel(toolId: string): string {
  const t = getTool(toolId);
  return t ? CATEGORY_BY_ID[t.category].name : '';
}
