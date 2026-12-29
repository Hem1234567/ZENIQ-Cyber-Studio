import type { CategoryId, ToolDef } from './types';
import { CATEGORIES, CATEGORY_BY_ID } from './categories';
import { universalTools } from '../modules/universal-toolkit';
import { esolangTools } from '../modules/esolangs';
import { encodingTools } from '../modules/encoding';
import { classicalCryptoTools } from '../modules/classical-crypto';
import { modernCryptoTools } from '../modules/modern-crypto';
import { imageStegoTools } from '../modules/image-stego';
import { audioStegoTools } from '../modules/audio-stego';
import { videoAnalysisTools } from '../modules/video-analysis';
import { digitalForensicsTools } from '../modules/digital-forensics';
import { documentForensicsTools } from '../modules/document-forensics';
import { archiveTools } from '../modules/archives';
import { networkAnalysisTools } from '../modules/network-analysis';
import { webSecurityTools } from '../modules/web-security';
import { reverseEngineeringTools } from '../modules/reverse-engineering';
import { decompilerTools } from '../modules/decompilers';
import { mobileAnalysisTools } from '../modules/mobile-analysis';
import { osintTools } from '../modules/osint';
import { malwareAnalysisTools } from '../modules/malware-analysis';
import { osForensicsTools } from '../modules/os-forensics';
import { linuxUtilityTools } from '../modules/linux-utilities';
import { wirelessHardwareTools } from '../modules/wireless-hardware';
import { mathematicsTools } from '../modules/mathematics';
import { programmingTools } from '../modules/programming';
import { passwordTools } from '../modules/password-security';
import { devsecopsTools } from '../modules/devsecops';
import { securityOperationsTools } from '../modules/security-operations';
import { blockchainTools } from '../modules/blockchain';
import { ctfPracticeTools } from '../modules/ctf-practice';

const RAW_BY_CATEGORY: Record<CategoryId, ToolDef[]> = {
  'universal-toolkit': universalTools,
  'esolangs': esolangTools,
  'encoding': encodingTools,
  'classical-crypto': classicalCryptoTools,
  'modern-crypto': modernCryptoTools,
  'image-stego': imageStegoTools,
  'audio-stego': audioStegoTools,
  'video-analysis': videoAnalysisTools,
  'digital-forensics': digitalForensicsTools,
  'document-forensics': documentForensicsTools,
  'archives': archiveTools,
  'network-analysis': networkAnalysisTools,
  'web-security': webSecurityTools,
  'reverse-engineering': reverseEngineeringTools,
  'decompilers': decompilerTools,
  'mobile-analysis': mobileAnalysisTools,
  'osint': osintTools,
  'malware-analysis': malwareAnalysisTools,
  'os-forensics': osForensicsTools,
  'linux-utilities': linuxUtilityTools,
  'wireless-hardware': wirelessHardwareTools,
  'mathematics': mathematicsTools,
  'programming': programmingTools,
  'password-security': passwordTools,
  'devsecops': devsecopsTools,
  'security-operations': securityOperationsTools,
  'blockchain': blockchainTools,
  'ctf-practice': ctfPracticeTools,
};

/**
 * Verification is derived from automated test coverage:
 * - a tool is "verified" when the documented-example test runs its example and compares the output, or
 * - when a dedicated automated test covers it (listed here).
 * Random-output tools and file tools without a dedicated test stay "implemented, not verified".
 */
const EXTRA_TESTED = new Set([
  'bcrypt-hash', 'aes-encrypt',
  'file-identify', 'strings-extract', 'file-hash', 'png-chunks', 'image-info', 'zip-list', 'zip-extract', 'gzip-inspect', 'archive-format-identify',
  'pcap-analyze', 'pe-analyze', 'pe-security-report', 'yara-lite', 'wav-info', 'wav-lsb-extract', 'dtmf-decode', 'pdf-analyzer', 'pdf-metadata',
  'ooxml-inspect', 'ooxml-text-extract', 'mp4-inspect', 'video-container-identify', 'pyc-inspect', 'firmware-identify', 'evtx-strings', 'suspicious-strings', 'mobile-package-identify',
]);
const exampleTested = (t: ToolDef) => t.input !== 'file' && t.docs.exampleOutput !== '' && !t.docs.exampleOutput.startsWith('(');
const enhance = (t: ToolDef): ToolDef => ({ ...t, verified: t.verified || EXTRA_TESTED.has(t.id) || exampleTested(t) });

export const TOOLS_BY_CATEGORY: Record<CategoryId, ToolDef[]> = Object.fromEntries(
  CATEGORIES.map((c) => [c.id, RAW_BY_CATEGORY[c.id].map(enhance)]),
) as Record<CategoryId, ToolDef[]>;

export const ALL_TOOLS: ToolDef[] = CATEGORIES.flatMap((c) => TOOLS_BY_CATEGORY[c.id]);

const byId = new Map<string, ToolDef>();
for (const t of ALL_TOOLS) {
  if (byId.has(t.id)) throw new Error(`Duplicate tool id: ${t.id}`);
  if (t.category !== t.category) throw new Error(`Bad category for ${t.id}`);
  byId.set(t.id, t);
}

export const TOOL_BY_ID: Record<string, ToolDef> = Object.fromEntries(byId);

export function getTool(id: string): ToolDef | undefined { return byId.get(id); }

export interface SearchResult { tool: ToolDef; score: number; }

export function searchTools(query: string, category?: CategoryId | 'all'): ToolDef[] {
  const q = query.trim().toLowerCase();
  const pool = category && category !== 'all' ? TOOLS_BY_CATEGORY[category] : ALL_TOOLS;
  if (!q) return pool;
  const terms = q.split(/\s+/);
  const scored: SearchResult[] = [];
  for (const t of pool) {
    const name = t.name.toLowerCase();
    const alt = (t.altNames ?? []).join(' ').toLowerCase();
    const cat = CATEGORY_BY_ID[t.category].name.toLowerCase();
    const id = t.id.toLowerCase();
    const desc = t.description.toLowerCase();
    const kw = t.keywords.join(' ').toLowerCase();
    const hay = `${name} ${alt} ${id} ${desc} ${kw} ${cat}`;
    if (!terms.every((term) => hay.includes(term))) continue;
    let score = 0;
    for (const term of terms) {
      if (name === term) score += 100;
      else if (name.startsWith(term)) score += 60;
      else if (name.includes(term)) score += 40;
      else if (alt.includes(term)) score += 30;
      else if (id.includes(term)) score += 25;
      else if (t.keywords.some((k) => k.toLowerCase() === term)) score += 20;
      else if (desc.includes(term)) score += 8;
      else score += 1;
    }
    scored.push({ tool: t, score });
  }
  return scored.sort((a, b) => b.score - a.score || a.tool.name.localeCompare(b.tool.name)).map((s) => s.tool);
}

export function categoryCounts(): Record<CategoryId, number> {
  return Object.fromEntries(CATEGORIES.map((c) => [c.id, TOOLS_BY_CATEGORY[c.id].length])) as Record<CategoryId, number>;
}

export function registryStats() {
  const counts = categoryCounts();
  const statuses: Record<string, number> = {};
  const engines: Record<string, number> = {};
  for (const t of ALL_TOOLS) { statuses[t.status] = (statuses[t.status] || 0) + 1; engines[t.engine] = (engines[t.engine] || 0) + 1; }
  return {
    total: ALL_TOOLS.length,
    categories: CATEGORIES.length,
    categoriesWithTools: CATEGORIES.filter((c) => counts[c.id] > 0).length,
    verified: ALL_TOOLS.filter((t) => t.verified).length,
    offline: ALL_TOOLS.filter((t) => t.offline).length,
    fileTools: ALL_TOOLS.filter((t) => t.input === 'file').length,
    statuses,
    engines,
    counts,
  };
}

export { CATEGORIES, CATEGORY_BY_ID };
export * from './types';
