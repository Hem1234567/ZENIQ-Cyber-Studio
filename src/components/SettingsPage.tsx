import React from 'react';
import { RotateCcw, Trash2, Lock } from 'lucide-react';
import { useApp, ACCENTS } from '../stores/app';

export default function SettingsPage() {
  const settings = useApp((s) => s.settings);
  const setSettings = useApp((s) => s.setSettings);
  const resetSettings = useApp((s) => s.resetSettings);
  const clearHistory = useApp((s) => s.clearHistory);
  const enableAll = useApp((s) => s.enableAllTools);

  return (
    <div className="p-4 max-w-3xl mx-auto">
      <h1 className="text-xl font-semibold mb-1">Settings</h1>
      <p className="z-muted mb-4">These settings are saved in this browser profile only. Nothing leaves this computer.</p>

      <div className="z-card p-4 flex flex-col gap-4">
        <Field label="Theme" help="Dark is the default. System follows the operating system setting.">
          <select className="z-input" value={settings.theme} onChange={(e) => setSettings({ theme: e.target.value as any })}>
            <option value="dark">Dark (default)</option>
            <option value="light">Light</option>
            <option value="system">System</option>
          </select>
        </Field>

        <Field label="Accent color">
          <div className="flex items-center gap-2 flex-wrap">
            {ACCENTS.map((a) => (
              <button key={a.value} className="z-btn" style={{ borderColor: settings.accent === a.value ? 'var(--z-accent)' : undefined }} onClick={() => setSettings({ accent: a.value })} title={a.name}>
                <span style={{ width: 14, height: 14, borderRadius: 4, background: a.value, display: 'inline-block' }} /> {a.name}
              </button>
            ))}
            <input type="color" value={settings.accent} onChange={(e) => setSettings({ accent: e.target.value })} title="Custom accent color" style={{ width: 36, height: 28, background: 'transparent', border: '1px solid var(--z-border)', borderRadius: 6 }} />
          </div>
        </Field>

        <Field label={`Font size: ${settings.fontSize}px`} help="Base text size for the whole app (11-20 px).">
          <input type="range" min={11} max={20} step={1} value={settings.fontSize} onChange={(e) => setSettings({ fontSize: Number(e.target.value) })} style={{ accentColor: 'var(--z-accent)' }} />
        </Field>

        <Field label={`Density: ${settings.density.toFixed(2)}x`} help="Padding scale for buttons and inputs.">
          <input type="range" min={0.75} max={1.4} step={0.05} value={settings.density} onChange={(e) => setSettings({ density: Number(e.target.value) })} style={{ accentColor: 'var(--z-accent)' }} />
        </Field>

        <Toggle label="Reduced motion" help="Disables transitions and animations." checked={settings.reducedMotion} onChange={(v) => setSettings({ reducedMotion: v })} />
        <Toggle label="High contrast" help="Stronger borders and muted text for readability." checked={settings.highContrast} onChange={(v) => setSettings({ highContrast: v })} />

        <Field label="Privacy mode" help="When on, tool runs are not written to the local history. Inputs and outputs are still kept in open tabs until you close them.">
          <label className="flex items-center gap-2 cursor-pointer">
            <input type="checkbox" checked={settings.privacyMode} onChange={(e) => setSettings({ privacyMode: e.target.checked })} style={{ accentColor: 'var(--z-accent)' }} />
            <span className="flex items-center gap-1"><Lock size={13} /> {settings.privacyMode ? 'Privacy mode is ON' : 'Privacy mode is OFF'}</span>
          </label>
        </Field>

        <Field label={`History limit: ${settings.historyLimit}`}>
          <input type="range" min={10} max={500} step={10} value={settings.historyLimit} onChange={(e) => setSettings({ historyLimit: Number(e.target.value) })} style={{ accentColor: 'var(--z-accent)' }} />
        </Field>

        <div className="flex items-center gap-2 flex-wrap pt-2 z-border border-t">
          <button className="z-btn" onClick={() => clearHistory()}><Trash2 size={14} /> Clear history</button>
          <button className="z-btn" onClick={() => enableAll()}><RotateCcw size={14} /> Enable all tools</button>
          <button className="z-btn" onClick={() => { resetSettings(); }}><RotateCcw size={14} /> Reset settings to defaults</button>
        </div>
      </div>
    </div>
  );
}

function Field({ label, help, children }: { label: string; help?: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-sm font-medium mb-1">{label}</div>
      {children}
      {help && <div className="z-muted text-xs mt-1">{help}</div>}
    </div>
  );
}

function Toggle({ label, help, checked, onChange }: { label: string; help?: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-start gap-2 cursor-pointer">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="mt-1" style={{ accentColor: 'var(--z-accent)' }} />
      <span><span className="text-sm font-medium">{label}</span>{help && <span className="block z-muted text-xs">{help}</span>}</span>
    </label>
  );
}
