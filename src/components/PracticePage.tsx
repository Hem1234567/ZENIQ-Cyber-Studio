import React, { useState } from 'react';
import { GraduationCap, CheckCircle2, Lightbulb, ArrowRight } from 'lucide-react';
import { CHALLENGES } from '../modules/ctf-practice';
import { useApp } from '../stores/app';

export default function PracticePage() {
  const solved = useApp((s) => s.solvedChallenges);
  const markSolved = useApp((s) => s.markChallengeSolved);
  const openTool = useApp((s) => s.openTool);
  const [answers, setAnswers] = useState<Record<string, string>>({});
  const [results, setResults] = useState<Record<string, 'ok' | 'no'>>({});
  const [hints, setHints] = useState<string[]>([]);

  const check = (id: string, answer: string) => {
    const ok = (answers[id] ?? '').trim() === answer;
    setResults((r) => ({ ...r, [id]: ok ? 'ok' : 'no' }));
    if (ok) markSolved(id);
  };

  return (
    <div className="p-4 max-w-5xl mx-auto">
      <h1 className="text-xl font-semibold mb-1 flex items-center gap-2"><GraduationCap size={20} className="z-accent" /> Practice Lab</h1>
      <p className="z-muted mb-3">Built-in offline challenges. Progress: {solved.length}/{CHALLENGES.length} solved. Answers are checked locally; progress is stored on this computer.</p>

      <div className="grid gap-3">
        {CHALLENGES.map((c) => {
          const done = solved.includes(c.id) || results[c.id] === 'ok';
          const showHint = hints.includes(c.id);
          return (
            <div key={c.id} className="z-card p-4">
              <div className="flex items-center gap-2 flex-wrap">
                <h2 className="font-semibold">{c.title}</h2>
                <span className="z-badge">{c.difficulty}</span>
                <span className="z-badge">{c.topic}</span>
                {done && <span className="z-badge z-accent" style={{ borderColor: 'var(--z-accent)' }}><CheckCircle2 size={11} /> Solved</span>}
              </div>
              <p className="mt-2 text-sm whitespace-pre-wrap">{c.prompt}</p>
              <div className="flex items-center gap-2 mt-3 flex-wrap">
                <input className="z-input z-mono" style={{ maxWidth: 340 }} placeholder="flag{...}" value={answers[c.id] ?? ''} onChange={(e) => setAnswers((a) => ({ ...a, [c.id]: e.target.value }))}
                  onKeyDown={(e) => { if (e.key === 'Enter') check(c.id, c.answer); }} aria-label={`Answer for ${c.title}`} />
                <button className="z-btn z-btn-primary" onClick={() => check(c.id, c.answer)}>Check answer</button>
                <button className="z-btn" onClick={() => setHints((h) => h.includes(c.id) ? h : [...h, c.id])}><Lightbulb size={13} /> Hint</button>
                {results[c.id] === 'no' && !done && <span style={{ color: 'var(--z-danger)' }}>Incorrect. Try again.</span>}
              </div>
              {showHint && <div className="z-muted text-sm mt-2">Hint: {c.hint}</div>}
              {done && results[c.id] === 'ok' && <div className="z-accent text-sm mt-2">Correct! Answer: {c.answer}</div>}
              <div className="z-muted text-xs mt-2">Related tools: <button className="underline" onClick={() => openTool('ctf-challenge', { title: 'CTF Challenge Runner' })}>CTF Challenge Runner</button> · <button className="underline" onClick={() => openTool('multi-decoder', { title: 'Multi Decoder (Auto Try)' })}>Multi Decoder</button> · <button className="underline" onClick={() => openTool('recipe-builder', { title: 'Recipe Builder' })}>Recipe Builder <ArrowRight size={10} className="inline" /></button></div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
