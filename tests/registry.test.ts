import { describe, it, expect } from 'vitest';
import { writeFileSync } from 'node:fs';
import { ALL_TOOLS, getTool, searchTools, registryStats, CATEGORIES, TOOLS_BY_CATEGORY, CATEGORY_BY_ID } from '../src/registry';
import { ToolError, type ToolDef } from '../src/registry/types';

export function shouldCheckExample(t: ToolDef): boolean {
  if (t.input === 'file') return false;
  if (!t.docs.exampleOutput || t.docs.exampleOutput.startsWith('(')) return false;
  return true;
}

if (process.env.DUMP_EXAMPLES === '1') {
  it('dumps actual example outputs', async () => {
    const out: Record<string, string> = {};
    for (const t of ALL_TOOLS) {
      if (!shouldCheckExample(t)) continue;
      const params: Record<string, any> = {};
      for (const p of t.params ?? []) params[p.id] = p.default;
      try {
        const r = await t.run({ text: t.docs.exampleInput, params });
        out[t.id] = r.output;
      } catch (e) {
        out[t.id] = `!!ERROR!! ${(e as Error).message}`;
      }
    }
    writeFileSync('tests/.examples.json', JSON.stringify(out, null, 2));
    expect(Object.keys(out).length).toBeGreaterThan(10);
  });
} else {
  describe('registry integrity', () => {
    it('has 28 categories and every category has at least one tool', () => {
      expect(CATEGORIES.length).toBe(28);
      for (const c of CATEGORIES) expect(TOOLS_BY_CATEGORY[c.id].length, `category ${c.id}`).toBeGreaterThan(0);
    });
    it('has unique tool ids and consistent category', () => {
      const ids = new Set<string>();
      for (const t of ALL_TOOLS) {
        expect(ids.has(t.id), `duplicate id ${t.id}`).toBe(false);
        ids.add(t.id);
        expect(t.category in CATEGORY_BY_ID).toBe(true);
        expect(TOOLS_BY_CATEGORY[t.category]).toContain(t);
      }
    });
    it('every tool has complete documentation and metadata', () => {
      for (const t of ALL_TOOLS) {
        expect(t.name.length, t.id).toBeGreaterThan(2);
        expect(t.description.length, t.id).toBeGreaterThan(10);
        expect(t.keywords.length, t.id).toBeGreaterThan(0);
        expect(t.docs.what.length, t.id).toBeGreaterThan(5);
        expect(t.docs.when.length, t.id).toBeGreaterThan(5);
        expect(t.docs.input.length, t.id).toBeGreaterThan(3);
        expect(t.docs.steps.length, t.id).toBeGreaterThan(0);
        expect(t.offline, t.id).toBe(true);
        expect(typeof t.run, t.id).toBe('function');
        if (t.params) {
          const pids = new Set(t.params.map((p) => p.id));
          expect(pids.size, `duplicate param ids in ${t.id}`).toBe(t.params.length);
        }
      }
    });
    it('has no fake or external-only tools: every tool runs locally', () => {
      const stats = registryStats();
      expect(stats.total).toBe(ALL_TOOLS.length);
      expect(stats.offline).toBe(stats.total);
      expect(getTool('base64-encode')?.name).toBe('Base64 Encode');
      expect(getTool('does-not-exist')).toBeUndefined();
    });
    it('search finds tools by name, keyword and alt name', () => {
      expect(searchTools('base64').some((t) => t.id === 'base64-encode')).toBe(true);
      expect(searchTools('yara').some((t) => t.id === 'yara-lite')).toBe(true);
      expect(searchTools('b64encode').some((t) => t.id === 'base64-encode')).toBe(true);
      expect(searchTools('').length).toBe(ALL_TOOLS.length);
      expect(searchTools('', 'encoding').every((t) => t.category === 'encoding')).toBe(true);
    });
    it('reference and tools documentation examples are present where expected', () => {
      for (const t of ALL_TOOLS) {
        if (t.input === 'none') expect(t.docs.exampleOutput, t.id).toBe('');
      }
    });
  });

  describe('documented examples', () => {
    for (const t of ALL_TOOLS.filter(shouldCheckExample)) {
      it(`${t.id}: example input gives example output`, async () => {
        const params: Record<string, any> = {};
        for (const p of t.params ?? []) params[p.id] = p.default;
        let r;
        try {
          r = await t.run({ text: t.docs.exampleInput, params });
        } catch (e) {
          const msg = e instanceof ToolError ? e.message : String(e);
          throw new Error(`Tool ${t.id} threw on its example: ${msg}`);
        }
        expect(r.output).toBe(t.docs.exampleOutput);
      });
    }
  });
}
