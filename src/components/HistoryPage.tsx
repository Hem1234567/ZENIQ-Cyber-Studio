import React from 'react';
import { History, Trash2, Lock } from 'lucide-react';
import { useApp } from '../stores/app';
import { getTool } from '../registry';

export default function HistoryPage() {
  const history = useApp((s) => s.history);
  const clear = useApp((s) => s.clearHistory);
  const openTool = useApp((s) => s.openTool);
  const privacy = useApp((s) => s.settings.privacyMode);

  return (
    <div className="p-4 max-w-4xl mx-auto">
      <div className="flex items-center justify-between mb-3 flex-wrap gap-2">
        <h1 className="text-xl font-semibold flex items-center gap-2"><History size={20} className="z-accent" /> History</h1>
        <button className="z-btn" onClick={clear} disabled={!history.length}><Trash2 size={14} /> Clear history</button>
      </div>
      {privacy && <div className="z-card p-3 mb-3 text-sm flex items-center gap-2"><Lock size={14} style={{ color: 'var(--z-warn)' }} /> Privacy mode is ON: new runs are not recorded. Existing entries stay until you clear them.</div>}
      <p className="z-muted text-sm mb-3">Input and output previews of your recent runs ({history.length}). Stored locally in this browser profile only.</p>
      {history.length === 0 && <div className="z-card p-4 z-muted text-sm">No history entries. Runs appear here when privacy mode is off.</div>}
      <div className="flex flex-col gap-2">
        {history.map((h) => {
          const t = getTool(h.toolId);
          return (
            <div key={h.id} className="z-card p-3">
              <div className="flex items-center gap-2 flex-wrap">
                <button className="font-medium hover:underline" onClick={() => t && openTool(h.toolId, { title: t.name })}>{t?.name ?? h.toolId}</button>
                <span className="z-badge" style={{ borderColor: h.status === 'ok' ? 'var(--z-accent)' : 'var(--z-danger)', color: h.status === 'ok' ? 'var(--z-accent)' : 'var(--z-danger)' }}>{h.status}</span>
                <span className="z-muted text-xs">{new Date(h.at).toLocaleString()}</span>
              </div>
              <div className="z-mono text-xs mt-2 whitespace-pre-wrap break-words"><span className="z-muted">in:</span> {h.inputPreview.slice(0, 200) || '(empty)'}</div>
              <div className="z-mono text-xs whitespace-pre-wrap break-words"><span className="z-muted">out:</span> {h.outputPreview.slice(0, 240)}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
