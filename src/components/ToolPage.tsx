import React, { useMemo, useRef, useState } from 'react';
import { Play, Square, Copy, Download, RotateCcw, FileText, Star, BookOpen, Upload, Eraser, CheckCircle2, AlertTriangle } from 'lucide-react';
import { useApp, type Tab, setTabBytes, getTabBytes } from '../stores/app';
import { getTool, CATEGORY_BY_ID, ToolError, type ToolParam, type ToolOutput } from '../registry';
import { setResultBytes, getResultBytes } from '../lib/resultStore';

const STATUS_LABEL: Record<string, string> = {
  native: 'Native', embedded: 'Embedded library', 'external-integration': 'External integration', 'external-launcher': 'External launcher',
  'online-reference': 'Online reference', 'hardware-required': 'Hardware required', 'unsupported-platform': 'Unsupported platform',
  'commercial-license': 'Commercial license', legacy: 'Legacy', 'under-development': 'Under development',
};

export default function ToolPage({ tab }: { tab: Tab }) {
  const tool = tab.toolId ? getTool(tab.toolId) : undefined;
  const updateTab = useApp((s) => s.updateTab);
  const addHistory = useApp((s) => s.addHistory);
  const openTool = useApp((s) => s.openTool);
  const favorites = useApp((s) => s.favorites);
  const toggleFavorite = useApp((s) => s.toggleFavorite);
  const [running, setRunning] = useState(false);
  const [showDocs, setShowDocs] = useState(false);
  const [copied, setCopied] = useState(false);
  const [hint, setHint] = useState<string | undefined>(undefined);
  const runSeq = useRef(0);
  const fileRef = useRef<HTMLInputElement>(null);

  const defaults = useMemo(() => {
    const p: Record<string, any> = {};
    for (const prm of tool?.params ?? []) p[prm.id] = prm.default;
    return p;
  }, [tool]);

  if (!tool) {
    return <div className="p-6"><div className="z-card p-4">Tool not found. It may be disabled in Tool Manager or removed.</div></div>;
  }

  const params = { ...defaults, ...tab.params };
  const bytesInfo = getTabBytes(tab.id);
  const isFile = tool.input === 'file';
  const isFav = favorites.includes(tool.id);
  const cat = CATEGORY_BY_ID[tool.category];

  const setParam = (id: string, value: any) => updateTab(tab.id, { params: { ...params, [id]: value } });

  const loadFile = async (file: File) => {
    if (file.size > 200 * 1024 * 1024) { updateTab(tab.id, { error: `File "${file.name}" is larger than 200 MB and was not loaded.` }); return; }
    const buf = new Uint8Array(await file.arrayBuffer());
    setTabBytes(tab.id, buf, file.name);
    updateTab(tab.id, { fileName: file.name, error: undefined, outputText: '', outputMeta: undefined });
  };

  const clearFile = () => { setTabBytes(tab.id, undefined); updateTab(tab.id, { fileName: undefined, error: undefined, outputText: '', outputMeta: undefined }); };

  const run = async () => {
    if (running) return;
    const seq = ++runSeq.current;
    setRunning(true); setHint(undefined);
    updateTab(tab.id, { error: undefined });
    setResultBytes(tab.id, undefined);
    const started = performance.now();
    try {
      if (isFile && !bytesInfo) throw new ToolError('No file selected.', 'Missing file', 'Press "Choose file" in the Input panel first.');
      const ctx = { text: tab.inputText, bytes: bytesInfo?.bytes, fileName: bytesInfo?.name ?? tab.fileName, params, signal: undefined };
      const res: ToolOutput = await tool.run(ctx);
      if (seq !== runSeq.current) return;
      const ms = Math.round(performance.now() - started);
      updateTab(tab.id, { outputText: res.output ?? '', outputMeta: res.meta, error: undefined });
      if (res.bytes) setResultBytes(tab.id, res.bytes);
      const previewOut = res.output ? res.output.slice(0, 200) : res.bytes ? `[${res.bytes.length} binary bytes]` : '';
      addHistory({ toolId: tool.id, status: 'ok', inputPreview: isFile ? (bytesInfo?.name ?? '(file)') : tab.inputText.slice(0, 200), outputPreview: `${previewOut}${res.meta ? ' ' + JSON.stringify(res.meta) : ''} (${ms} ms)` });
    } catch (e) {
      if (seq !== runSeq.current) return;
      const err = e instanceof ToolError ? e : new Error(e instanceof Error ? e.message : String(e));
      const msg = e instanceof ToolError ? `${e.category}: ${e.message}` : `Unexpected error: ${(e as Error).message}`;
      const h = e instanceof ToolError ? e.hint : 'Check the input and parameters, then try again.';
      updateTab(tab.id, { error: msg, outputText: '', outputMeta: undefined });
      setHint(h);
      addHistory({ toolId: tool.id, status: 'error', inputPreview: isFile ? (bytesInfo?.name ?? '(file)') : tab.inputText.slice(0, 200), outputPreview: msg.slice(0, 200) });
    } finally {
      if (seq === runSeq.current) setRunning(false);
    }
  };

  const cancel = () => {
    runSeq.current++;
    setRunning(false);
    updateTab(tab.id, { error: 'Run cancelled. The result was ignored. (Heavy computations already in progress finish in the background.)' });
  };

  const copyOutput = async () => {
    try {
      await navigator.clipboard.writeText(tab.outputText);
      setCopied(true); setTimeout(() => setCopied(false), 1500);
    } catch {
      const ta = document.createElement('textarea'); ta.value = tab.outputText; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* ignore */ }
      ta.remove();
    }
  };

  const exportOutput = () => {
    const resBytes = getResultBytes(tab.id);
    let blob: Blob; let name: string;
    if (resBytes) { blob = new Blob([resBytes as unknown as BlobPart], { type: 'application/octet-stream' }); name = `${tool.id}-output.bin`; }
    else { blob = new Blob([tab.outputText], { type: 'text/plain;charset=utf-8' }); name = `${tool.id}-output.txt`; }
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const loadExample = () => {
    if (isFile) { updateTab(tab.id, { error: 'File tools need a real file. Choose a sample file of that type in the Input panel.' }); return; }
    const p: Record<string, any> = { ...params };
    updateTab(tab.id, { inputText: tool.docs.exampleInput, params: p, error: undefined });
  };

  const resetAll = () => {
    runSeq.current++;
    setRunning(false);
    setResultBytes(tab.id, undefined);
    setTabBytes(tab.id, undefined);
    updateTab(tab.id, { inputText: '', params: {}, fileName: undefined, outputText: '', outputMeta: undefined, error: undefined });
    setHint(undefined);
  };

  const hasBytesResult = !!getResultBytes(tab.id);

  return (
    <div className="p-4 max-w-6xl mx-auto">
      <div className="flex items-start gap-3 flex-wrap">
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <h1 className="text-xl font-semibold">{tool.name}</h1>
            <span className="z-badge z-mono" title={cat.description}>{cat.module} · {cat.name}</span>
            <span className="z-badge" style={{ borderColor: tool.verified ? 'var(--z-accent)' : 'var(--z-border)', color: tool.verified ? 'var(--z-accent)' : 'var(--z-muted)' }} title={tool.verified ? 'Covered by an automated test' : 'Implemented, but not yet covered by an automated test'}>
              {tool.verified ? <CheckCircle2 size={11} /> : <AlertTriangle size={11} />} {tool.verified ? 'Verified' : 'Implemented, not verified'}
            </span>
            <span className="z-badge" title="Engine and status">{(tool.engine)} · {STATUS_LABEL[tool.status] ?? tool.status}</span>
            <span className="z-badge" title="Offline behaviour">{tool.offline ? 'Offline' : 'Needs network'}</span>
          </div>
          <p className="z-muted mt-1 max-w-3xl">{tool.description}</p>
        </div>
        <div className="flex items-center gap-2">
          <button className="z-btn" onClick={() => toggleFavorite(tool.id)} title={isFav ? 'Remove from favorites' : 'Add to favorites'}>
            <Star size={14} style={{ fill: isFav ? 'var(--z-accent)' : 'transparent', color: isFav ? 'var(--z-accent)' : undefined }} /> {isFav ? 'Favorited' : 'Favorite'}
          </button>
          <button className="z-btn" onClick={() => setShowDocs((v) => !v)} title="Show or hide documentation"><BookOpen size={14} /> Docs</button>
        </div>
      </div>

      {showDocs && (
        <div className="z-card p-4 mt-3" style={{ lineHeight: 1.55 }}>
          <DocRow label="What it does" value={tool.docs.what} />
          <DocRow label="When to use it" value={tool.docs.when} />
          <DocRow label="Input" value={tool.docs.input} />
          {tool.params && tool.params.length > 0 && <DocRow label="Parameters" value={tool.params.map((p) => `${p.label} (${p.type}, default: ${String(p.default)})${p.help ? ' — ' + p.help : ''}`).join('\n')} />}
          <div className="mb-2"><div className="z-muted text-xs uppercase tracking-wide mb-1">Steps</div><ol className="list-decimal pl-5">{tool.docs.steps.map((s, i) => <li key={i}>{s}</li>)}</ol></div>
          <div className="grid md:grid-cols-2 gap-3 mb-2">
            <div><div className="z-muted text-xs uppercase tracking-wide mb-1">Example input</div><pre className="z-bg3 p-2 rounded z-mono text-xs whitespace-pre-wrap break-all" style={{ maxHeight: 160, overflow: 'auto' }}>{tool.docs.exampleInput || '(none)'}</pre></div>
            <div><div className="z-muted text-xs uppercase tracking-wide mb-1">Example output</div><pre className="z-bg3 p-2 rounded z-mono text-xs whitespace-pre-wrap break-all" style={{ maxHeight: 160, overflow: 'auto' }}>{tool.docs.exampleOutput || '(none)'}</pre></div>
          </div>
          {tool.docs.errors && <DocRow label="Errors" value={tool.docs.errors} />}
          {tool.docs.limitations && <DocRow label="Limitations" value={tool.docs.limitations} />}
          {tool.resourceLimits && <DocRow label="Resource limits" value={tool.resourceLimits} />}
          {tool.docs.related && tool.docs.related.length > 0 && (
            <div className="flex items-center gap-2 flex-wrap text-sm"><span className="z-muted text-xs uppercase tracking-wide">Related:</span>
              {tool.docs.related.map((r) => getTool(r) ? <button key={r} className="z-btn" style={{ padding: '2px 6px' }} onClick={() => openTool(r, { title: getTool(r)!.name })}>{getTool(r)!.name}</button> : null)}
            </div>
          )}
        </div>
      )}

      <div className="grid lg:grid-cols-2 gap-3 mt-4">
        {/* Input */}
        <section className="z-card flex flex-col min-h-[220px]">
          <div className="flex items-center justify-between px-3 py-2 z-border border-b">
            <h2 className="font-semibold text-sm flex items-center gap-2"><FileText size={14} className="z-accent" /> Input</h2>
            <div className="flex items-center gap-1">
              {!isFile && tool.input === 'text' && tool.docs.exampleInput !== '' && <button className="z-btn" style={{ padding: '2px 6px' }} onClick={loadExample} title="Load the example input">Example</button>}
              <button className="z-btn" style={{ padding: '2px 6px' }} onClick={resetAll} title="Clear input, parameters and output"><Eraser size={12} /> Reset</button>
            </div>
          </div>
          <div className="p-3 flex-1 flex flex-col gap-2">
            {isFile && (
              <div>
                <input ref={fileRef} type="file" className="hidden" accept={(tool.accept ?? []).filter(Boolean).join(',') || undefined} onChange={(e) => { const f = e.target.files?.[0]; if (f) void loadFile(f); e.target.value = ''; }} aria-label="Choose file" />
                <div className="flex items-center gap-2 flex-wrap">
                  <button className="z-btn z-btn-primary" onClick={() => fileRef.current?.click()}><Upload size={14} /> Choose file</button>
                  {bytesInfo && <span className="z-mono text-xs truncate" style={{ maxWidth: '60%' }} title={bytesInfo.name}>{bytesInfo.name} ({bytesInfo.bytes.length.toLocaleString()} bytes)</span>}
                  {bytesInfo && <button className="z-btn" onClick={clearFile} title="Remove file">Remove</button>}
                </div>
                {tool.accept && tool.accept.length > 0 && <div className="z-muted text-xs mt-1">Suggested file types: {tool.accept.filter(Boolean).join(', ')}{tool.accept.includes('') ? ' or any' : ''}</div>}
                {!bytesInfo && <div className="z-muted text-xs mt-2">No file loaded. This tool reads the file locally. Nothing is uploaded.</div>}
                {tab.error && !bytesInfo && <div className="z-muted text-xs mt-1">Tip: attach a sample file of the correct type to use this tool.</div>}
              </div>
            )}
            {!isFile && tool.input === 'text' && (
              <textarea className="z-input z-mono flex-1" style={{ minHeight: 180, resize: 'vertical' }} spellCheck={false}
                placeholder="Paste or type input here, or load a text file below..."
                value={tab.inputText} onChange={(e) => updateTab(tab.id, { inputText: e.target.value })}
                onKeyDown={(e) => { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); void run(); } }}
                aria-label="Tool input" />
            )}
            {!isFile && (
              <div className="flex items-center gap-2">
                <label className="z-btn" style={{ cursor: 'pointer' }}>
                  <Upload size={13} /> Load text file
                  <input type="file" className="hidden" accept=".txt,.log,.json,.csv,.md,.xml,.yml,.yaml,.ini,.conf,.cfg,.eml,.ps1,.js,.py" onChange={async (e) => {
                    const f = e.target.files?.[0]; if (!f) return; e.target.value = '';
                    if (f.size > 50 * 1024 * 1024) { updateTab(tab.id, { error: 'Text file is larger than 50 MB and was not loaded.' }); return; }
                    const txt = await f.text(); updateTab(tab.id, { inputText: txt, fileName: f.name, error: undefined });
                  }} />
                </label>
                <span className="z-muted text-xs">{tab.inputText.length.toLocaleString()} characters</span>
              </div>
            )}
            {tool.input === 'none' && !isFile && <div className="z-muted text-xs">No input is needed for this tool.</div>}
          </div>
        </section>

        {/* Configuration */}
        <section className="z-card flex flex-col min-h-[220px]">
          <div className="px-3 py-2 z-border border-b"><h2 className="font-semibold text-sm">Configuration</h2></div>
          <div className="p-3 flex-1 z-scroll" style={{ maxHeight: 420 }}>
            {(!tool.params || tool.params.length === 0) && <div className="z-muted text-sm">No parameters. The tool uses its default behaviour.</div>}
            <div className="flex flex-col gap-3">
              {(tool.params ?? []).map((p) => <ParamField key={p.id} param={p} value={params[p.id]} onChange={(v) => setParam(p.id, v)} />)}
            </div>
          </div>
        </section>
      </div>

      <div className="flex items-center gap-2 mt-3 flex-wrap">
        {running
          ? <button className="z-btn z-btn-danger" onClick={cancel}><Square size={14} /> Cancel run</button>
          : <button className="z-btn z-btn-primary" onClick={() => void run()}><Play size={14} /> Run <span className="z-mono" style={{ fontSize: '0.8em', opacity: 0.75 }}>Ctrl+Enter</span></button>}
        <span className="z-muted text-xs">{running ? 'Working...' : 'Runs locally on this computer.'}</span>
      </div>

      {/* Output */}
      <section className="z-card mt-3">
        <div className="flex items-center justify-between px-3 py-2 z-border border-b flex-wrap gap-2">
          <h2 className="font-semibold text-sm">Output</h2>
          <div className="flex items-center gap-1">
            <button className="z-btn" style={{ padding: '2px 6px' }} disabled={!tab.outputText} onClick={() => void copyOutput()}><Copy size={12} /> {copied ? 'Copied' : 'Copy'}</button>
            <button className="z-btn" style={{ padding: '2px 6px' }} disabled={!tab.outputText && !hasBytesResult} onClick={exportOutput}><Download size={12} /> Export{hasBytesResult ? ' bytes' : ' text'}</button>
            <button className="z-btn" style={{ padding: '2px 6px' }} disabled={!tab.outputText && !tab.error} onClick={() => { setResultBytes(tab.id, undefined); updateTab(tab.id, { outputText: '', outputMeta: undefined, error: undefined }); setHint(undefined); }}><RotateCcw size={12} /> Clear output</button>
          </div>
        </div>
        <div className="p-3">
          {tab.error && (
            <div className="p-3 rounded-md mb-2" style={{ border: '1px solid var(--z-danger)', background: 'color-mix(in srgb, var(--z-danger) 10%, transparent)' }} role="alert">
              <div className="font-semibold" style={{ color: 'var(--z-danger)' }}>Error</div>
              <div className="mt-1">{tab.error}</div>
              {hint && <div className="z-muted mt-1 text-sm">How to fix: {hint}</div>}
            </div>
          )}
          {tab.outputText
            ? <pre className="z-bg3 p-3 rounded z-mono text-sm whitespace-pre-wrap break-words" style={{ maxHeight: 520, overflow: 'auto', margin: 0 }} aria-label="Tool output">{tab.outputText}</pre>
            : !tab.error && <div className="z-muted text-sm">The result appears here after you press Run.</div>}
          {tab.outputMeta && Object.keys(tab.outputMeta).length > 0 && (
            <div className="flex items-center gap-2 flex-wrap mt-2">
              {Object.entries(tab.outputMeta).map(([k, v]) => <span key={k} className="z-badge z-mono">{k}: {String(v)}</span>)}
            </div>
          )}
          {hasBytesResult && <div className="z-muted text-xs mt-2">This result includes binary bytes ({getResultBytes(tab.id)!.length.toLocaleString()} bytes). Use "Export bytes" to save them.</div>}
        </div>
      </section>
    </div>
  );
}

function DocRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="mb-2">
      <div className="z-muted text-xs uppercase tracking-wide mb-1">{label}</div>
      <div className="text-sm whitespace-pre-wrap">{value}</div>
    </div>
  );
}

function ParamField({ param, value, onChange }: { param: ToolParam; value: any; onChange: (v: any) => void }) {
  const id = `param-${param.id}`;
  if (param.type === 'checkbox') {
    return (
      <label htmlFor={id} className="flex items-start gap-2 cursor-pointer">
        <input id={id} type="checkbox" checked={!!value} onChange={(e) => onChange(e.target.checked)} className="mt-1" style={{ accentColor: 'var(--z-accent)' }} />
        <span><span className="text-sm">{param.label}</span>{param.help && <span className="block z-muted text-xs">{param.help}</span>}</span>
      </label>
    );
  }
  return (
    <div>
      <label htmlFor={id} className="block text-sm mb-1">{param.label}</label>
      {param.type === 'select' ? (
        <select id={id} className="z-input" value={String(value)} onChange={(e) => onChange(e.target.value)}>
          {(param.options ?? []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
      ) : param.type === 'textarea' ? (
        <textarea id={id} className="z-input z-mono" style={{ minHeight: 110, resize: 'vertical' }} value={String(value ?? '')} placeholder={param.placeholder} onChange={(e) => onChange(e.target.value)} />
      ) : (
        <input id={id} className="z-input" type={param.type === 'number' ? 'number' : 'text'} value={String(value ?? '')} placeholder={param.placeholder} onChange={(e) => onChange(param.type === 'number' ? (e.target.value === '' ? 0 : Number(e.target.value)) : e.target.value)} />
      )}
      {param.help && <div className="z-muted text-xs mt-1">{param.help}</div>}
    </div>
  );
}
