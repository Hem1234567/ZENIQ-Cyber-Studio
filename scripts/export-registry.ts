/* Exports the tool registry and coverage data to docs/. Run: npx vite-node scripts/export-registry.ts */
import { mkdirSync, writeFileSync } from 'node:fs';
import { ALL_TOOLS, CATEGORIES, CATEGORY_BY_ID, registryStats } from '../src/registry';

mkdirSync('docs', { recursive: true });
const stats = registryStats();

const registry = {
  name: 'ZENIQ Cyber Studio',
  version: '1.0.0',
  summary: {
    totalTools: stats.total,
    modules: stats.categories,
    modulesWithTools: stats.categoriesWithTools,
    verifiedTools: stats.verified,
    offlineTools: stats.offline,
    fileTools: stats.fileTools,
    statuses: stats.statuses,
    engines: stats.engines,
  },
  modules: CATEGORIES.map((c) => ({
    id: c.id, module: c.module, name: c.name, description: c.description, toolCount: stats.counts[c.id],
  })),
  tools: ALL_TOOLS.map((t) => ({
    id: t.id, name: t.name, altNames: t.altNames ?? [], module: CATEGORY_BY_ID[t.category].module, category: t.category, subcategory: t.subcategory ?? null,
    description: t.description, keywords: t.keywords, input: t.input, output: t.output, accept: t.accept ?? [], params: t.params ?? [],
    engine: t.engine, status: t.status, offline: t.offline, verified: t.verified, resourceLimits: t.resourceLimits ?? null, docs: t.docs,
  })),
};

const unverified = ALL_TOOLS.filter((t) => !t.verified).map((t) => ({
  id: t.id, name: t.name, category: t.category,
  reason: t.input === 'file'
    ? 'File-based tool. The parser library is tested, or the tool needs a real sample file for a browser run; no automated tool-level file test yet.'
    : t.docs.exampleOutput.startsWith('(') || t.docs.exampleOutput === ''
      ? 'Random or non-deterministic output (or no fixed example), so the example equality test does not apply.'
      : 'Not covered by an automated test yet.',
}));

const coverage = {
  summary: {
    total: stats.total, verified: stats.verified, unverified: unverified.length,
    verifiedPercent: Number(((stats.verified / stats.total) * 100).toFixed(1)),
  },
  byModule: CATEGORIES.map((c) => {
    const tools = ALL_TOOLS.filter((t) => t.category === c.id);
    return { module: c.module, id: c.id, name: c.name, total: tools.length, verified: tools.filter((t) => t.verified).length, unverified: tools.filter((t) => !t.verified).map((t) => t.id) };
  }),
  unverifiedTools: unverified,
  testSuites: ['tests/registry.test.ts', 'tests/core.test.ts', 'tests/ui.test.tsx'],
  notes: [
    'verified = the documented-example test runs the tool example and compares the output, or a dedicated automated test covers the tool.',
    'Browser-only tools (image canvas, QR) are marked implemented, not verified because jsdom has no canvas.',
    'Tauri native build and Windows installers were not built in this environment (no Rust toolchain).',
  ],
};

writeFileSync('docs/TOOL_REGISTRY.json', JSON.stringify(registry, null, 2));
writeFileSync('docs/TOOL_COVERAGE.json', JSON.stringify(coverage, null, 2));
console.log(`Exported ${stats.total} tools. Verified: ${stats.verified}/${stats.total} (${coverage.summary.verifiedPercent}%). Modules with tools: ${stats.categoriesWithTools}/${stats.categories}.`);
console.log('Statuses:', JSON.stringify(stats.statuses));
console.log('Engines:', JSON.stringify(stats.engines));
console.log('Unverified:', unverified.length, unverified.map((u) => u.id).join(', '));
