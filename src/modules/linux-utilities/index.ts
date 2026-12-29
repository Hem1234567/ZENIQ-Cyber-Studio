import { textTool, pText, pNum, pBool } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';

function lines(s: string): string[] { return s === '' ? [] : s.split(/\r?\n/); }

export const linuxUtilityTools: ToolDef[] = [
  textTool({
    id: 'regex-grep', name: 'Grep (Regex Line Filter)', category: 'linux-utilities', subcategory: 'Text filters',
    keywords: ['grep', 'filter', 'regex', 'search', 'lines', 'linux'],
    description: 'Keep lines that match a regular expression. Options: ignore case, invert match, line numbers, fixed text.',
    params: [pText('pattern', 'Pattern', 'error', 'Regular expression (or fixed text).'), pBool('ignoreCase', 'Ignore case (-i)', true), pBool('invert', 'Invert match (-v)', false), pBool('lineNumbers', 'Show line numbers (-n)', false), pBool('fixed', 'Fixed string (-F)', false)],
    run: (ctx) => {
      const pat = String(ctx.params.pattern ?? '');
      let re: RegExp;
      try { re = new RegExp(ctx.params.fixed ? pat.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') : pat, ctx.params.ignoreCase ? 'i' : ''); }
      catch (e) { throw new ToolError(`Invalid regex: ${(e as Error).message}`, 'Invalid parameter'); }
      const out: string[] = [];
      lines(ctx.text ?? '').forEach((l, i) => {
        const hit = re.test(l);
        if (hit !== !!ctx.params.invert) out.push(ctx.params.lineNumbers ? `${i + 1}:${l}` : l);
      });
      return { output: out.join('\n'), meta: { Matches: String(out.length) } };
    },
    what: 'Filters text lines with a regular expression, like grep.',
    when: 'You find errors, IPs or keywords in a log without a terminal.',
    exampleInput: 'INFO ok\nERROR disk full\nINFO done\nWARN error retry',
    exampleOutput: 'ERROR disk full\nWARN error retry',
    related: ['sed-lite', 'line-sort', 'regex-tester'],
  }),
  textTool({
    id: 'sed-lite', name: 'Sed-like Substitution', category: 'linux-utilities', subcategory: 'Text filters',
    keywords: ['sed', 'replace', 'substitute', 'regex', 'linux'],
    description: 'Replace regex matches with a replacement string: global or first match per line, optional on matching lines only.',
    params: [pText('pattern', 'Find (regex)', '\\d+'), pText('replacement', 'Replace with', 'N', 'Use $1, $2 for capture groups.'), pBool('global', 'All matches in a line (g)', true), pBool('ignoreCase', 'Ignore case (i)', false)],
    run: (ctx) => {
      const pat = String(ctx.params.pattern ?? '');
      if (!pat) throw new ToolError('Find pattern is empty.', 'Invalid parameter');
      let re: RegExp;
      try { re = new RegExp(pat, (ctx.params.global ? 'g' : '') + (ctx.params.ignoreCase ? 'i' : '')); }
      catch (e) { throw new ToolError(`Invalid regex: ${(e as Error).message}`, 'Invalid parameter'); }
      const rep = String(ctx.params.replacement ?? '');
      return { output: lines(ctx.text ?? '').map((l) => l.replace(re, rep)).join('\n') };
    },
    what: 'Applies a regular expression replacement to each line, like sed s/pat/rep/g.',
    when: 'You redact values or rewrite fields in a log or config.',
    exampleInput: 'host1 10.0.0.1\nhost2 10.0.0.2', exampleOutput: 'hostN N.N.N.N\nhostN N.N.N.N',
    related: ['regex-grep', 'regex-tester'],
  }),
  textTool({
    id: 'line-sort', name: 'Sort & Unique Lines', category: 'linux-utilities', subcategory: 'Text filters',
    keywords: ['sort', 'uniq', 'unique', 'lines', 'linux', 'count'],
    description: 'Sort lines alphabetically or numerically, reverse the order, remove duplicate lines and optionally count duplicates (like sort | uniq -c).',
    params: [pBool('numeric', 'Numeric sort (-n)', false), pBool('reverse', 'Reverse order (-r)', false), pBool('unique', 'Remove duplicates (-u)', false), pBool('count', 'Count duplicates (uniq -c)', false), pBool('ignoreCase', 'Ignore case (-f)', false)],
    run: (ctx) => {
      let arr = lines(ctx.text ?? '');
      const key = (s: string) => (ctx.params.ignoreCase ? s.toLowerCase() : s);
      if (ctx.params.count) {
        const m = new Map<string, { s: string; n: number }>();
        for (const l of arr) { const k = key(l); const e = m.get(k); if (e) e.n++; else m.set(k, { s: l, n: 1 }); }
        const rows = [...m.values()].sort((a, b) => b.n - a.n || key(a.s).localeCompare(key(b.s)));
        return { output: rows.map((r) => `${String(r.n).padStart(6)} ${r.s}`).join('\n') };
      }
      if (ctx.params.unique) {
        const seen = new Set<string>();
        arr = arr.filter((l) => { const k = key(l); if (seen.has(k)) return false; seen.add(k); return true; });
      }
      if (ctx.params.numeric) arr.sort((a, b) => (parseFloat(a) || 0) - (parseFloat(b) || 0));
      else arr.sort((a, b) => key(a).localeCompare(key(b)));
      if (ctx.params.reverse) arr.reverse();
      return { output: arr.join('\n') };
    },
    what: 'Sorts, deduplicates and counts lines.',
    when: 'You summarize lists, IPs or tokens from a log file.',
    exampleInput: 'b\napple\nc\napple', exampleOutput: 'apple\napple\nb\nc',
    related: ['line-dedupe-count', 'regex-grep'],
  }),
  textTool({
    id: 'cut-columns', name: 'Cut Columns', category: 'linux-utilities', subcategory: 'Text filters',
    keywords: ['cut', 'columns', 'fields', 'delimiter', 'csv', 'linux'],
    description: 'Split each line by a delimiter and keep selected fields (like cut -d -f).',
    params: [pText('delimiter', 'Delimiter', ' '), pText('fields', 'Fields (for example 1,3 or 2-4)', '1,3')],
    run: (ctx) => {
      const delim = String(ctx.params.delimiter ?? ' ');
      const spec = String(ctx.params.fields ?? '1');
      const cols: number[] = [];
      for (const part of spec.split(',')) {
        const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
        if (!m) throw new ToolError(`Invalid field list "${spec}".`, 'Invalid parameter', 'Use numbers or ranges: 1,3,2-4');
        const a = parseInt(m[1], 10), b = m[2] ? parseInt(m[2], 10) : a;
        if (a < 1 || b < a || b > 1000) throw new ToolError('Field numbers must be 1 or more (max 1000).', 'Invalid parameter');
        for (let i = a; i <= b; i++) cols.push(i);
      }
      const out = lines(ctx.text ?? '').map((l) => {
        const parts = delim === ' ' ? l.trim().split(/\s+/) : l.split(delim);
        return cols.map((c) => parts[c - 1] ?? '').join(delim === ' ' ? ' ' : delim);
      });
      return { output: out.join('\n') };
    },
    what: 'Extracts chosen fields from delimited lines, like cut.',
    when: 'You pull one column from CSV, auth logs or command output.',
    exampleInput: 'alice 10.0.0.1 ok\nbob 10.0.0.2 fail', exampleOutput: 'alice ok\nbob fail',
    related: ['csv-json', 'awk-lite'],
  }),
  textTool({
    id: 'awk-lite', name: 'Awk-like Field Processor', category: 'linux-utilities', subcategory: 'Text filters',
    keywords: ['awk', 'fields', 'sum', 'average', 'filter', 'linux'],
    description: 'Simple awk-style actions: print a field, filter by a field value, sum or average a numeric field (whitespace delimiter).',
    params: [pText('field', 'Field number', '2'), pText('action', 'Action (print, filter, sum, avg, count)', 'print'), pText('value', 'Filter value (for filter action)', '')],
    run: (ctx) => {
      const f = Math.max(1, Math.trunc(Number(ctx.params.field)) || 1) - 1;
      const rows = lines(ctx.text ?? '').filter((l) => l.trim() !== '').map((l) => l.trim().split(/\s+/));
      const action = String(ctx.params.action);
      if (action === 'filter') {
        const v = String(ctx.params.value ?? '');
        return { output: rows.filter((r) => r[f] === v).map((r) => r.join(' ')).join('\n') };
      }
      if (action === 'sum' || action === 'avg') {
        const nums = rows.map((r) => Number(r[f])).filter((n) => Number.isFinite(n));
        if (!nums.length) return { output: action === 'sum' ? '0' : 'No numeric values in that field.' };
        const sum = nums.reduce((a, b) => a + b, 0);
        return { output: action === 'sum' ? String(sum) : `${(sum / nums.length).toFixed(4)} (${nums.length} values, sum ${sum})` };
      }
      if (action === 'count') return { output: String(rows.length) };
      return { output: rows.map((r) => r[f] ?? '').join('\n') };
    },
    what: 'Prints, filters or aggregates fields of whitespace-separated text.',
    when: 'You sum a column of numbers or filter log lines by field value.',
    exampleInput: 'a 10\nb 20\nc 30', exampleOutput: '10\n20\n30',
    related: ['cut-columns', 'line-sort'],
  }),
  textTool({
    id: 'word-count', name: 'Word & Line Count (wc)', category: 'linux-utilities', subcategory: 'Text filters',
    keywords: ['wc', 'count', 'lines', 'words', 'bytes', 'linux'],
    description: 'Count lines, words, characters, bytes and the longest line length (like wc -lwcL).',
    run: (ctx) => {
      const s = ctx.text ?? '';
      const bytes = new TextEncoder().encode(s).length;
      const ln = s === '' ? 0 : s.split(/\r?\n/).length;
      const words = (s.trim().match(/\S+/g) || []).length;
      const chars = Array.from(s).length;
      const longest = Math.max(0, ...s.split(/\r?\n/).map((l) => l.length));
      return { output: `Lines: ${ln}\nWords: ${words}\nCharacters: ${chars}\nBytes: ${bytes}\nLongest line: ${longest} characters` };
    },
    what: 'Counts text size metrics.',
    when: 'You need a quick size check of text.',
    exampleInput: 'Hello world\nSecond line', exampleOutput: 'Lines: 2\nWords: 4\nCharacters: 23\nBytes: 23\nLongest line: 11 characters',
  }),
];
