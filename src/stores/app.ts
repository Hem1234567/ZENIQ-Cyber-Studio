import { create } from 'zustand';
import { persist } from 'zustand/middleware';

export type Theme = 'dark' | 'light' | 'system';
export interface Settings {
  theme: Theme;
  accent: string;
  fontSize: number;
  density: number;
  reducedMotion: boolean;
  highContrast: boolean;
  privacyMode: boolean;
  historyLimit: number;
}

export type PageId = 'dashboard' | 'settings' | 'tool-manager' | 'recipes' | 'practice' | 'docs' | 'about' | 'history' | 'favorites';

export interface Tab {
  id: string;
  kind: 'tool' | 'page';
  toolId?: string;
  page?: PageId;
  title: string;
  inputText: string;
  params: Record<string, any>;
  fileName?: string;
  outputText: string;
  outputMeta?: Record<string, string>;
  error?: string;
}

export interface HistoryItem {
  id: string;
  toolId: string;
  at: number;
  inputPreview: string;
  outputPreview: string;
  status: 'ok' | 'error';
}

export interface RecipeStep { toolId: string; params: Record<string, any>; }
export interface Recipe { id: string; name: string; steps: RecipeStep[]; createdAt: number; }

export const ACCENTS: { name: string; value: string; fg: string }[] = [
  { name: 'Emerald', value: '#10b981', fg: '#000000' },
  { name: 'Cyan', value: '#22d3ee', fg: '#000000' },
  { name: 'Blue', value: '#3b82f6', fg: '#ffffff' },
  { name: 'Violet', value: '#8b5cf6', fg: '#ffffff' },
  { name: 'Amber', value: '#f59e0b', fg: '#000000' },
  { name: 'Rose', value: '#f43f5e', fg: '#ffffff' },
];

const DEFAULT_SETTINGS: Settings = {
  theme: 'dark', accent: '#10b981', fontSize: 14, density: 1, reducedMotion: false, highContrast: false, privacyMode: false, historyLimit: 100,
};

interface AppState {
  settings: Settings;
  sidebarCollapsed: boolean;
  tabs: Tab[];
  activeTabId: string;
  history: HistoryItem[];
  favorites: string[];
  disabledTools: string[];
  recipes: Recipe[];
  solvedChallenges: string[];
  paletteOpen: boolean;
  setSettings: (patch: Partial<Settings>) => void;
  resetSettings: () => void;
  toggleSidebar: () => void;
  openTool: (toolId: string, opts?: { newTab?: boolean; title?: string }) => void;
  openPage: (page: PageId) => void;
  closeTab: (id: string) => void;
  setActiveTab: (id: string) => void;
  updateTab: (id: string, patch: Partial<Tab>) => void;
  addHistory: (item: Omit<HistoryItem, 'id' | 'at'>) => void;
  clearHistory: () => void;
  toggleFavorite: (toolId: string) => void;
  toggleToolEnabled: (toolId: string) => void;
  enableAllTools: () => void;
  saveRecipe: (recipe: Recipe) => void;
  deleteRecipe: (id: string) => void;
  markChallengeSolved: (id: string) => void;
  setPaletteOpen: (open: boolean) => void;
}

let tabSeq = 0;
const newTabId = () => `tab-${Date.now().toString(36)}-${++tabSeq}`;

const dashboardTab: Tab = { id: 'page-dashboard', kind: 'page', page: 'dashboard', title: 'Dashboard', inputText: '', params: {}, outputText: '' };

export const useApp = create<AppState>()(
  persist(
    (set, get) => ({
      settings: DEFAULT_SETTINGS,
      sidebarCollapsed: false,
      tabs: [dashboardTab],
      activeTabId: 'page-dashboard',
      history: [],
      favorites: [],
      disabledTools: [],
      recipes: [],
      solvedChallenges: [],
      paletteOpen: false,
      setSettings: (patch) => set((s) => ({ settings: { ...s.settings, ...patch } })),
      resetSettings: () => set({ settings: DEFAULT_SETTINGS }),
      toggleSidebar: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
      openTool: (toolId, opts) => {
        const s = get();
        const tool = s.disabledTools.includes(toolId) ? undefined : toolId;
        if (!tool) return;
        const existing = s.tabs.find((t) => t.kind === 'tool' && t.toolId === toolId);
        if (existing && !opts?.newTab) { set({ activeTabId: existing.id, paletteOpen: false }); return; }
        const tab: Tab = { id: newTabId(), kind: 'tool', toolId, title: opts?.title ?? toolId, inputText: '', params: {}, outputText: '' };
        set((st) => ({ tabs: [...st.tabs, tab], activeTabId: tab.id, paletteOpen: false }));
      },
      openPage: (page) => {
        const s = get();
        const id = `page-${page}`;
        const existing = s.tabs.find((t) => t.id === id);
        if (existing) { set({ activeTabId: id, paletteOpen: false }); return; }
        const titles: Record<PageId, string> = { dashboard: 'Dashboard', settings: 'Settings', 'tool-manager': 'Tool Manager', recipes: 'Recipe Builder', practice: 'Practice Lab', docs: 'Documentation', about: 'About', history: 'History', favorites: 'Favorites' };
        const tab: Tab = { id, kind: 'page', page, title: titles[page], inputText: '', params: {}, outputText: '' };
        set((st) => ({ tabs: [...st.tabs, tab], activeTabId: id, paletteOpen: false }));
      },
      closeTab: (id) => {
        if (id === 'page-dashboard') return;
        set((s) => {
          const idx = s.tabs.findIndex((t) => t.id === id);
          const tabs = s.tabs.filter((t) => t.id !== id);
          let active = s.activeTabId;
          if (active === id) active = (tabs[Math.max(0, idx - 1)] ?? tabs[0]).id;
          return { tabs, activeTabId: active };
        });
      },
      setActiveTab: (id) => set({ activeTabId: id }),
      updateTab: (id, patch) => set((s) => ({ tabs: s.tabs.map((t) => (t.id === id ? { ...t, ...patch } : t)) })),
      addHistory: (item) => {
        const s = get();
        if (s.settings.privacyMode) return;
        const entry: HistoryItem = { ...item, id: `h-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`, at: Date.now() };
        set({ history: [entry, ...s.history].slice(0, Math.max(10, s.settings.historyLimit)) });
      },
      clearHistory: () => set({ history: [] }),
      toggleFavorite: (toolId) => set((s) => ({ favorites: s.favorites.includes(toolId) ? s.favorites.filter((x) => x !== toolId) : [...s.favorites, toolId] })),
      toggleToolEnabled: (toolId) => set((s) => ({ disabledTools: s.disabledTools.includes(toolId) ? s.disabledTools.filter((x) => x !== toolId) : [...s.disabledTools, toolId] })),
      enableAllTools: () => set({ disabledTools: [] }),
      saveRecipe: (recipe) => set((s) => ({ recipes: s.recipes.some((r) => r.id === recipe.id) ? s.recipes.map((r) => (r.id === recipe.id ? recipe : r)) : [...s.recipes, recipe] })),
      deleteRecipe: (id) => set((s) => ({ recipes: s.recipes.filter((r) => r.id !== id) })),
      markChallengeSolved: (id) => set((s) => ({ solvedChallenges: s.solvedChallenges.includes(id) ? s.solvedChallenges : [...s.solvedChallenges, id] })),
      setPaletteOpen: (open) => set({ paletteOpen: open }),
    }),
    {
      name: 'zeniq-cyber-studio-v1',
      partialize: (s) => ({
        settings: s.settings, sidebarCollapsed: s.sidebarCollapsed,
        tabs: s.tabs.map((t) => ({ ...t, outputMeta: t.outputMeta })), activeTabId: s.activeTabId,
        history: s.history, favorites: s.favorites, disabledTools: s.disabledTools, recipes: s.recipes, solvedChallenges: s.solvedChallenges,
      }),
    },
  ),
);

/** File bytes for open tabs are kept in memory only (never persisted). */
const tabBytes = new Map<string, { bytes: Uint8Array; name: string }>();
export function setTabBytes(tabId: string, bytes: Uint8Array | undefined, name?: string): void {
  if (bytes) tabBytes.set(tabId, { bytes, name: name ?? 'file' }); else tabBytes.delete(tabId);
}
export function getTabBytes(tabId: string): { bytes: Uint8Array; name: string } | undefined { return tabBytes.get(tabId); }
