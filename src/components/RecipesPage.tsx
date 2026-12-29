import React, { useMemo, useState } from 'react';
import { Play, Plus, Trash2, Save, ArrowUp, ArrowDown, Workflow } from 'lucide-react';
import { useApp, type Recipe, type RecipeStep } from '../stores/app';
import { ALL_TOOLS, getTool, searchTools, CATEGORY_BY_ID } from '../registry';

const OUTPUT_LIMIT = 2_000_000;

function runRecipe(steps: RecipeStep[], input: string): { output: string; log: string[] } {
  let text = input;
  const log: string[] = [];
  for (let i = 0; i < steps.length; i++) {
    const st = steps[i];
    const tool = getTool(st.toolId);
    if (!tool) throw new Error(`Step ${i + 1}: tool "${st.toolId}" does not exist.`);
    if (tool.input === 'file') throw new Error(`Step ${i + 1}: "${tool.name}" needs a file and cannot run inside a recipe.`);
    if (tool.output === 'bytes') throw new Error(`Step ${i + 1}: "${tool.name}" returns binary bytes and cannot feed the next text step.`);
    const params: Record<string, any> = {};
    for (const p of tool.params ?? []) params[p.id] = st.params?.[p.id] ?? p.default;
    const res = tool.run({ text, params });
    if (res && typeof (res as any).then === 'function') throw new Error(`Step ${i + 1}: "${tool.name}" is asynchronous and is not supported inside a recipe.`);
    const out = (res as { output: string }).output ?? '';
    log.push(`${i + 1}. ${tool.name}: ${text.length} -> ${out.length} chars`);
    text = out;
    if (text.length > OUTPUT_LIMIT) throw new Error(`Step ${i + 1}: output is larger than ${OUTPUT_LIMIT} characters.`);
  }
  return { output: text, log };
}

export default function RecipesPage() {
  const recipes = useApp((s) => s.recipes);
  const saveRecipe = useApp((s) => s.saveRecipe);
  const deleteRecipe = useApp((s) => s.deleteRecipe);
  const [name, setName] = useState('New recipe');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [steps, setSteps] = useState<RecipeStep[]>([]);
  const [toolPick, setToolPick] = useState('base64-decode');
  const [input, setInput] = useState('');
  const [output, setOutput] = useState('');
  const [log, setLog] = useState<string[]>([]);
  const [error, setError] = useState('');

  const recipeTools = useMemo(() => searchTools('').filter((t) => t.input !== 'file' && t.output !== 'bytes'), []);
  const selectedTool = getTool(toolPick);

  const addStep = () => {
    const t = getTool(toolPick);
    if (!t) return;
    const params: Record<string, any> = {};
    for (const p of t.params ?? []) params[p.id] = p.default;
    setSteps((s) => [...s, { toolId: t.id, params }]);
  };

  const move = (i: number, dir: -1 | 1) => setSteps((s) => {
    const j = i + dir; if (j < 0 || j >= s.length) return s;
    const copy = [...s]; [copy[i], copy[j]] = [copy[j], copy[i]]; return copy;
  });

  const setStepParam = (i: number, pid: string, value: any) => setSteps((s) => s.map((st, idx) => idx === i ? { ...st, params: { ...st.params, [pid]: value } } : st));

  const run = () => {
    setError(''); setOutput('');
    try {
      if (!steps.length) throw new Error('Add at least one step.');
      const r = runRecipe(steps, input);
      setOutput(r.output); setLog(r.log);
    } catch (e) { setLog([]); setError((e as Error).message); }
  };

  const save = () => {
    if (!steps.length) { setError('Add at least one step before saving.'); return; }
    const recipe: Recipe = { id: editingId ?? `r-${Date.now().toString(36)}`, name: name.trim() || 'Untitled recipe', steps, createdAt: editingId ? (recipes.find((r) => r.id === editingId)?.createdAt ?? Date.now()) : Date.now() };
    saveRecipe(recipe); setEditingId(recipe.id); setError('');
  };

  const loadRecipe = (r: Recipe) => { setEditingId(r.id); setName(r.name); setSteps(r.steps.map((s) => ({ toolId: s.toolId, params: { ...s.params } }))); setOutput(''); setError(''); setLog([]); };

  const newRecipe = () => { setEditingId(null); setName('New recipe'); setSteps([]); setOutput(''); setError(''); setLog([]); };

  return (
    <div className="p-4 max-w-6xl mx-auto">
      <h1 className="text-xl font-semibold mb-1">Recipe Builder</h1>
      <p className="z-muted mb-3">Chain text tools into a saved pipeline. The output of each step becomes the input of the next step. Recipes run locally and are saved on this computer.</p>

      <div className="grid lg:grid-cols-3 gap-3">
        <div className="z-card p-3">
          <div className="flex items-center justify-between mb-2"><h2 className="font-semibold text-sm">Saved recipes ({recipes.length})</h2><button className="z-btn" style={{ padding: '2px 6px' }} onClick={newRecipe}><Plus size={12} /> New</button></div>
          {recipes.length === 0 && <div className="z-muted text-sm">No recipes yet. Build one on the right and press Save.</div>}
          <div className="flex flex-col gap-1">
            {recipes.map((r) => (
              <div key={r.id} className="flex items-center gap-1">
                <button className={`flex-1 text-left px-2 py-1.5 rounded text-sm hover:z-bg3 ${editingId === r.id ? 'z-bg3' : ''}`} onClick={() => loadRecipe(r)}>
                  <div className="truncate">{r.name}</div><div className="z-muted text-xs">{r.steps.length} step(s)</div>
                </button>
                <button className="z-btn" style={{ padding: 4 }} title="Delete recipe" onClick={() => { if (editingId === r.id) newRecipe(); deleteRecipe(r.id); }}><Trash2 size={12} /></button>
              </div>
            ))}
          </div>
        </div>

        <div className="z-card p-3 lg:col-span-2">
          <div className="flex items-center gap-2 mb-3 flex-wrap">
            <input className="z-input" style={{ maxWidth: 280 }} value={name} onChange={(e) => setName(e.target.value)} placeholder="Recipe name" aria-label="Recipe name" />
            <button className="z-btn" onClick={save}><Save size={14} /> Save recipe</button>
          </div>

          <div className="flex items-center gap-2 mb-2 flex-wrap">
            <select className="z-input" style={{ maxWidth: 360 }} value={toolPick} onChange={(e) => setToolPick(e.target.value)} aria-label="Step tool">
              {recipeTools.map((t) => <option key={t.id} value={t.id}>{CATEGORY_BY_ID[t.category].module} · {t.name}</option>)}
            </select>
            <button className="z-btn" onClick={addStep}><Plus size={14} /> Add step</button>
            {selectedTool && <span className="z-muted text-xs">{selectedTool.description}</span>}
          </div>

          {steps.length === 0 && <div className="z-muted text-sm mb-3">No steps yet. Pick a tool and press Add step. Example chain: base64-decode, then rot13.</div>}
          <div className="flex flex-col gap-2 mb-3">
            {steps.map((st, i) => {
              const t = getTool(st.toolId);
              if (!t) return <div key={i} className="z-card p-2 text-sm">Missing tool: {st.toolId}</div>;
              return (
                <div key={i} className="p-2 rounded-md" style={{ border: '1px solid var(--z-border)', background: 'var(--z-bg-3)' }}>
                  <div className="flex items-center gap-2">
                    <span className="z-badge z-mono">{i + 1}</span>
                    <span className="flex-1 text-sm font-medium truncate">{t.name}</span>
                    <button className="z-btn" style={{ padding: 3 }} onClick={() => move(i, -1)} disabled={i === 0} title="Move up"><ArrowUp size={12} /></button>
                    <button className="z-btn" style={{ padding: 3 }} onClick={() => move(i, 1)} disabled={i === steps.length - 1} title="Move down"><ArrowDown size={12} /></button>
                    <button className="z-btn z-btn-danger" style={{ padding: 3 }} onClick={() => setSteps((s) => s.filter((_, idx) => idx !== i))} title="Remove step"><Trash2 size={12} /></button>
                  </div>
                  {(t.params ?? []).length > 0 && (
                    <div className="grid sm:grid-cols-2 gap-2 mt-2">
                      {(t.params ?? []).map((p) => (
                        <div key={p.id}>
                          <label className="block z-muted text-xs mb-1">{p.label}</label>
                          {p.type === 'select' ? (
                            <select className="z-input" value={String(st.params?.[p.id] ?? p.default)} onChange={(e) => setStepParam(i, p.id, e.target.value)}>
                              {(p.options ?? []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                            </select>
                          ) : p.type === 'checkbox' ? (
                            <input type="checkbox" checked={!!st.params?.[p.id]} onChange={(e) => setStepParam(i, p.id, e.target.checked)} style={{ accentColor: 'var(--z-accent)' }} />
                          ) : (
                            <input className="z-input" type={p.type === 'number' ? 'number' : 'text'} value={String(st.params?.[p.id] ?? p.default)} onChange={(e) => setStepParam(i, p.id, p.type === 'number' ? Number(e.target.value) : e.target.value)} />
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <label className="block text-sm mb-1">Input text</label>
          <textarea className="z-input z-mono" style={{ minHeight: 100, resize: 'vertical' }} value={input} onChange={(e) => setInput(e.target.value)} placeholder="Text to process through the recipe..." />
          <div className="flex items-center gap-2 mt-2">
            <button className="z-btn z-btn-primary" onClick={run}><Play size={14} /> Run recipe</button>
            <span className="z-muted text-xs">{steps.length} step(s) · {ALL_TOOLS.length} tools available</span>
          </div>
          {error && <div className="mt-2 p-2 rounded" style={{ border: '1px solid var(--z-danger)', color: 'var(--z-danger)' }} role="alert">{error}</div>}
          {log.length > 0 && <div className="mt-2 z-muted text-xs z-mono">{log.map((l, i) => <div key={i}>{l}</div>)}</div>}
          {output && (
            <div className="mt-2">
              <div className="text-sm mb-1 flex items-center gap-2"><Workflow size={13} className="z-accent" /> Result</div>
              <pre className="z-bg3 p-3 rounded z-mono text-sm whitespace-pre-wrap break-words" style={{ maxHeight: 300, overflow: 'auto', margin: 0 }}>{output}</pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
