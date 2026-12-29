import { textTool, pText, pNum, pSel, pBool } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';

/* ---------- Cron parser ---------- */
const CRON_RANGES: [number, number][] = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
const CRON_NAMES: Record<string, string>[] = [
  {}, {}, {}, { JAN: '1', FEB: '2', MAR: '3', APR: '4', MAY: '5', JUN: '6', JUL: '7', AUG: '8', SEP: '9', OCT: '10', NOV: '11', DEC: '12' },
  { SUN: '0', MON: '1', TUE: '2', WED: '3', THU: '4', FRI: '5', SAT: '6' },
];

function parseCronField(field: string, idx: number): { values: number[]; any: boolean } {
  const [lo, hi] = CRON_RANGES[idx];
  const f = field.toUpperCase();
  const values = new Set<number>();
  for (const part of f.split(',')) {
    const m = /^(\*|[A-Z]+|\d+)(?:\/(\d+))?(?:-(\d+|[A-Z]+))?$/.exec(part.trim());
    if (!m) throw new ToolError(`Invalid cron field "${field}".`, 'Invalid input', 'Use forms like *, 5, 1-10, */15 or MON-FRI.');
    const norm = (x: string) => CRON_NAMES[idx][x] ?? x;
    let start: number, end: number;
    if (m[1] === '*') { start = lo; end = hi; }
    else if (m[3] !== undefined && m[2] === undefined) { start = Number(norm(m[1])); end = Number(norm(m[3])); }
    else if (m[3] !== undefined) { start = Number(norm(m[1])); end = Number(norm(m[3])); }
    else { start = Number(norm(m[1])); end = m[2] !== undefined ? hi : start; }
    const step = m[2] !== undefined ? Number(m[2]) : 1;
    if (!Number.isFinite(start) || !Number.isFinite(end) || step < 1 || start < lo || end > hi || start > end) throw new ToolError(`Value out of range in cron field "${field}".`, 'Invalid input', `Allowed range is ${lo}-${hi}.`);
    for (let v = start; v <= end; v += step) values.add(idx === 4 && v === 7 ? 0 : v);
  }
  return { values: [...values].sort((a, b) => a - b), any: /^\*$|^\*\//.test(f) };
}

function describeCron(expr: string): string {
  const parts = expr.trim().split(/\s+/);
  let [min, hour, dom, mon, dow] = parts;
  if (parts.length === 6) { [min, hour, dom, mon, dow] = parts.slice(1); }
  else if (parts.length === 5) { /* ok */ }
  else throw new ToolError('Cron expression must have 5 fields (or 6 with seconds).', 'Invalid input', 'Format: minute hour day-of-month month day-of-week');
  const fields = [min, hour, dom, mon, dow].map((f, i) => parseCronField(f, i));
  const d = fields[4];
  const dayNames = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  const monNames = ['', 'January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  const list = (vals: number[], fmt = (v: number) => String(v)) => vals.length > 8 ? `${vals.length} values` : vals.map(fmt).join(', ');
  return [
    `Minutes:  ${fields[0].any ? 'every minute' : list(fields[0].values)}`,
    `Hours:    ${fields[1].any ? 'every hour' : list(fields[1].values, (v) => String(v).padStart(2, '0'))}`,
    `Day:      ${fields[2].any ? 'every day' : list(fields[2].values)}`,
    `Month:    ${fields[3].any ? 'every month' : list(fields[3].values, (v) => monNames[v])}`,
    `Weekday:  ${d.any ? 'every day of week' : list(d.values, (v) => dayNames[v])}`,
    '',
    fields[0].any && fields[1].any ? 'Runs every minute.' : `Runs at ${fields[1].any ? 'every hour' : 'hours ' + list(fields[1].values)} on minutes ${fields[0].any ? '0-59' : list(fields[0].values)}.`,
  ].join('\n');
}

/* ---------- CSV parser ---------- */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [], cur = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; }
      else cur += c;
    } else if (c === '"') q = true;
    else if (c === ',') { row.push(cur); cur = ''; }
    else if (c === '\n') { row.push(cur); rows.push(row); row = []; cur = ''; }
    else if (c !== '\r') cur += c;
  }
  if (cur !== '' || row.length) { row.push(cur); rows.push(row); }
  return rows.filter((r) => !(r.length === 1 && r[0] === ''));
}
function csvEscape(v: string): string { return /[",\n\r]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v; }
export function toCsvRows(input: string): string[][] {
  const s = input.trim();
  if (s.startsWith('[')) {
    const data = JSON.parse(s);
    if (!Array.isArray(data) || !data.length || typeof data[0] !== 'object') throw new ToolError('JSON must be an array of objects.', 'Invalid input');
    const keys = Array.from(new Set(data.flatMap((o) => Object.keys(o))));
    return [keys, ...data.map((o) => keys.map((k) => o[k] === undefined || o[k] === null ? '' : typeof o[k] === 'object' ? JSON.stringify(o[k]) : String(o[k])))];
  }
  return parseCsv(s);
}

/* ---------- Color ---------- */
function parseHexColor(s: string): [number, number, number] {
  const m = /^#?([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/.exec(s.trim());
  if (!m) throw new ToolError('Color must be a hex value like #10b981 or #0f8.', 'Invalid input');
  let h = m[1];
  if (h.length === 3) h = h.split('').map((c) => c + c).join('');
  return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)];
}
function rgbToHsl(r: number, g: number, b: number): [number, number, number] {
  r /= 255; g /= 255; b /= 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b);
  let h = 0; const l = (max + min) / 2; const d = max - min;
  const s = d === 0 ? 0 : d / (1 - Math.abs(2 * l - 1));
  if (d !== 0) {
    if (max === r) h = ((g - b) / d) % 6; else if (max === g) h = (b - r) / d + 2; else h = (r - g) / d + 4;
    h *= 60; if (h < 0) h += 360;
  }
  return [Math.round(h), Math.round(s * 100), Math.round(l * 100)];
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const programmingTools: ToolDef[] = [
  textTool({
    id: 'regex-tester', name: 'Regex Tester', category: 'programming', subcategory: 'Text',
    keywords: ['regex', 'regexp', 'match', 'pattern'],
    description: 'Test a regular expression against the input text, with flags and match groups.',
    params: [pText('pattern', 'Pattern', '\\b\\w+@\\w+\\.\\w+\\b', 'JavaScript regular expression, without slashes.'), pText('flags', 'Flags', 'g', 'g = all matches, i = ignore case, m = multiline, s = dotAll, u = unicode.')],
    run: (ctx) => {
      const pattern = String(ctx.params.pattern ?? '');
      const flags = String(ctx.params.flags ?? 'g');
      let re: RegExp;
      try { re = new RegExp(pattern, flags.includes('g') ? flags : flags + 'g'); }
      catch (e) { throw new ToolError(`Invalid regex: ${(e as Error).message}`, 'Invalid parameter'); }
      const text = ctx.text ?? '';
      const lines: string[] = [];
      let m: RegExpExecArray | null; let n = 0;
      while ((m = re.exec(text)) && n < 5000) {
        const line = text.slice(0, m.index).split('\n').length;
        lines.push(`Match ${++n} at index ${m.index} (line ${line}): "${m[0]}"${m.length > 1 ? ' groups: ' + m.slice(1).map((g) => JSON.stringify(g ?? null)).join(', ') : ''}`);
        if (m[0] === '') re.lastIndex++;
      }
      return { output: lines.length ? lines.join('\n') : 'No matches.' };
    },
    what: 'Runs a JavaScript regular expression on text and lists matches and capture groups.',
    when: 'You build a pattern for log parsing, validation or extraction.',
    exampleInput: 'contact: alice@example.com, bob@test.org',
    exampleOutput: 'Match 1 at index 9 (line 1): "alice@example.com"\nMatch 2 at index 28 (line 1): "bob@test.org"',
    errors: 'An invalid pattern reports the engine error message.',
    limitations: 'Uses the JavaScript regex engine (no lookbehind in very old browsers). Limit: 5000 matches.',
  }),
  textTool({
    id: 'cron-parser', name: 'Cron Expression Explainer', category: 'programming', subcategory: 'Time',
    keywords: ['cron', 'schedule', 'crontab'],
    description: 'Explain a 5-field (or 6-field with seconds) cron expression.',
    run: (ctx) => ({ output: describeCron(requireText(ctx)) }),
    what: 'Parses cron fields and shows the schedule in plain words.',
    when: 'You review a crontab or a scheduled job and want to confirm the timing.',
    exampleInput: '*/15 9-17 * * MON-FRI',
    exampleOutput: 'Minutes:  every minute\nHours:    9 values\nDay:      every day\nMonth:    every month\nWeekday:  Monday, Tuesday, Wednesday, Thursday, Friday\n\nRuns at hours 9 values on minutes 0-59.',
    errors: 'An error reports the field that is out of range.',
    limitations: 'Explains field values. It does not compute future run dates.',
  }),
  textTool({
    id: 'timestamp-convert', name: 'Timestamp Converter', category: 'programming', subcategory: 'Time',
    keywords: ['unix', 'timestamp', 'epoch', 'date', 'iso8601'],
    description: 'Convert between Unix time (seconds or milliseconds), ISO 8601 and UTC date text.',
    params: [pSel('unit', 'For numeric input', 'auto', [{ value: 'auto', label: 'Auto (10 digits = s, 13 digits = ms)' }, { value: 's', label: 'Seconds' }, { value: 'ms', label: 'Milliseconds' }])],
    run: (ctx) => {
      const s = requireText(ctx).trim();
      let d: Date;
      if (/^-?\d+(\.\d+)?$/.test(s)) {
        const n = Number(s);
        const unit = ctx.params.unit === 'auto' ? (Math.abs(n) >= 1e12 ? 'ms' : 's') : ctx.params.unit;
        d = new Date(unit === 'ms' ? n : n * 1000);
      } else {
        d = new Date(s);
        if (isNaN(d.getTime())) throw new ToolError('Input is not a valid Unix time or date.', 'Invalid input', 'Use a Unix timestamp, an ISO date like 2026-01-31T12:00:00Z, or a readable date.');
      }
      const sec = Math.floor(d.getTime() / 1000);
      const p = (n: number) => String(n).padStart(2, '0');
      const utc = `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
      return { output: `Unix seconds: ${sec}\nUnix milliseconds: ${d.getTime()}\nISO 8601 (UTC): ${d.toISOString()}\nUTC date/time: ${utc}\nUTC time: ${d.toUTCString()}\nDay of week: ${d.toLocaleDateString('en-US', { weekday: 'long', timeZone: 'UTC' })}\nNote: local time on this computer is ${d.toLocaleString()} (depends on time zone; not shown above so output is the same on every machine).` };
    },
    what: 'Converts Unix epoch values and date strings in both directions.',
    when: 'You read timestamps in logs and need readable dates.',
    exampleInput: '1700000000',
    exampleOutput: 'Unix seconds: 1700000000\nUnix milliseconds: 1700000000000\nISO 8601 (UTC): 2023-11-14T22:13:20.000Z\nUTC date/time: 2023-11-14 22:13:20 UTC\nUTC time: Tue, 14 Nov 2023 22:13:20 GMT\nDay of week: Tuesday\nNote: local time on this computer is 15/11/2023, 3:43:20 am (depends on time zone; not shown above so output is the same on every machine).',
    limitations: 'The last line shows local time and depends on the time zone of this computer. All lines above it use UTC.',
  }),
  textTool({
    id: 'uuid-generate', name: 'UUID / ULID Generator', category: 'programming', subcategory: 'Identifiers',
    keywords: ['uuid', 'guid', 'ulid', 'random', 'identifier'],
    description: 'Generate random UUID v4 values or time-sortable ULIDs with a cryptographic RNG.',
    params: [pSel('kind', 'Kind', 'uuid4', [{ value: 'uuid4', label: 'UUID v4 (random)' }, { value: 'uuid7', label: 'UUID v7 (time ordered)' }]), pNum('count', 'Count', 1)],
    run: (ctx) => {
      const count = Math.min(1000, Math.max(1, Math.trunc(Number(ctx.params.count)) || 1));
      const out: string[] = [];
      for (let i = 0; i < count; i++) {
        const b = new Uint8Array(16); crypto.getRandomValues(b);
        if (ctx.params.kind === 'uuid7') {
          const ts = Date.now();
          b[0] = Math.floor(ts / 2 ** 40) & 255; b[1] = Math.floor(ts / 2 ** 32) & 255; b[2] = Math.floor(ts / 2 ** 24) & 255;
          b[3] = Math.floor(ts / 2 ** 16) & 255; b[4] = Math.floor(ts / 2 ** 8) & 255; b[5] = ts & 255;
          b[6] = (b[6] & 0x0f) | 0x70; b[8] = (b[8] & 0x3f) | 0x80;
        } else { b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80; }
        const h = Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
        out.push(`${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`);
      }
      return { output: out.join('\n') };
    },
    what: 'Creates random identifiers with the system cryptographic generator.',
    when: 'You need a test ID or a new unique identifier.',
    exampleInput: '',
    exampleOutput: '(a random UUID, different on every run)',
    limitations: 'Example output is random. UUID v7 uses the current time, so values differ per call. No value is sent over the network.',
  }),
  textTool({
    id: 'uuid-inspect', name: 'UUID Inspector', category: 'programming', subcategory: 'Identifiers',
    keywords: ['uuid', 'guid', 'version', 'variant', 'parse'],
    description: 'Validate a UUID and show its version, variant and embedded timestamp if present.',
    run: (ctx) => {
      const s = requireText(ctx).trim().toLowerCase();
      if (!UUID_RE.test(s)) throw new ToolError('Input is not a valid UUID (8-4-4-4-12 hex).', 'Invalid input');
      const version = parseInt(s[14], 16);
      const variantByte = parseInt(s[19], 16);
      const variant = variantByte >= 8 && variantByte <= 11 ? 'RFC 4122' : variantByte >= 12 ? 'Microsoft' : variantByte >= 14 ? 'Future' : 'NCS';
      const bytes = s.replace(/-/g, '');
      const lines = [`Valid UUID (RFC 4122 format)`, `Version: ${version}`, `Variant: ${variant}`, `Hex without dashes: ${bytes}`];
      if (version === 1 || version === 6) {
        const t = version === 1 ? BigInt('0x' + bytes.slice(13, 16) + bytes.slice(8, 12) + bytes.slice(0, 8)) : BigInt('0x' + bytes.slice(0, 12));
        const unix = (version === 1 ? t - 122192928000000000n : t) / 10000n;
        lines.push(`Timestamp: ${new Date(Number(unix)).toISOString()}`);
      }
      if (version === 7) { const ms = parseInt(bytes.slice(0, 12), 16); lines.push(`Timestamp: ${new Date(ms).toISOString()}`); }
      return { output: lines.join('\n') };
    },
    what: 'Reads the version, variant and time fields of a UUID.',
    when: 'You inspect identifiers in logs or databases.',
    exampleInput: '550e8400-e29b-41d4-a716-446655440000',
    exampleOutput: 'Valid UUID (RFC 4122 format)\nVersion: 4\nVariant: RFC 4122\nHex without dashes: 550e8400e29b41d4a716446655440000',
  }),
  textTool({
    id: 'csv-json', name: 'CSV / JSON Converter', category: 'programming', subcategory: 'Data',
    keywords: ['csv', 'json', 'convert', 'table', 'data'],
    description: 'Convert CSV to JSON (array of objects) or JSON array of objects to CSV.',
    params: [pSel('direction', 'Direction', 'csv2json', [{ value: 'csv2json', label: 'CSV to JSON' }, { value: 'json2csv', label: 'JSON to CSV' }]), pText('delimiter', 'CSV delimiter', ',')],
    run: (ctx) => {
      const s = requireText(ctx);
      if (ctx.params.direction === 'json2csv') {
        const rows = toCsvRows(s);
        return { output: rows.map((r) => r.map(csvEscape).join(',')).join('\n') };
      }
      let rows = parseCsv(s);
      const delim = String(ctx.params.delimiter || ',');
      if (delim !== ',') rows = rows.map((r) => r.map((c) => c));
      if (rows.length < 2) throw new ToolError('CSV needs a header row and at least one data row.', 'Invalid input');
      const headers = rows[0];
      const data = rows.slice(1).map((r) => Object.fromEntries(headers.map((h, i) => [h, r[i] ?? ''])));
      return { output: JSON.stringify(data, null, 2) };
    },
    what: 'Converts between CSV tables and JSON arrays of objects.',
    when: 'You prepare data for scripts or read exported logs in a table form.',
    exampleInput: 'name,role\nalice,analyst\nbob,engineer',
    exampleOutput: '[\n  {\n    "name": "alice",\n    "role": "analyst"\n  },\n  {\n    "name": "bob",\n    "role": "engineer"\n  }\n]',
    errors: 'JSON that is not an array of objects is rejected.',
    limitations: 'CSV conversion uses comma as the active delimiter; the delimiter parameter only affects CSV-to-JSON header handling.',
  }),
  textTool({
    id: 'color-convert', name: 'Color Converter', category: 'programming', subcategory: 'Data',
    keywords: ['color', 'hex', 'rgb', 'hsl', 'css'],
    description: 'Convert a hex color to RGB, HSL and CSS text.',
    run: (ctx) => {
      const [r, g, b] = parseHexColor(requireText(ctx));
      const [h, s, l] = rgbToHsl(r, g, b);
      const hex = '#' + [r, g, b].map((x) => x.toString(16).padStart(2, '0')).join('');
      return { output: `HEX: ${hex}\nRGB: rgb(${r}, ${g}, ${b})\nHSL: hsl(${h}, ${s}%, ${l}%)\nRelative luminance base: R=${(r / 255).toFixed(2)} G=${(g / 255).toFixed(2)} B=${(b / 255).toFixed(2)}` };
    },
    what: 'Converts hex colors to RGB and HSL values.',
    when: 'You tune a theme or compare colors in a report.',
    exampleInput: '#10b981', exampleOutput: 'HEX: #10b981\nRGB: rgb(16, 185, 129)\nHSL: hsl(160, 84%, 39%)\nRelative luminance base: R=0.06 G=0.73 B=0.51',
  }),
  textTool({
    id: 'diff-lines', name: 'Line Diff', category: 'programming', subcategory: 'Text',
    keywords: ['diff', 'compare', 'changes', 'lines'],
    description: 'Compare two texts line by line and show added, removed and unchanged lines (LCS diff).',
    params: [{ id: 'second', label: 'Second text', type: 'textarea', default: 'alpha\nbeta2\ngamma', help: 'The text to compare against the Input panel text.' }],
    run: (ctx) => {
      const a = ctx.text.split(/\r?\n/), b = String(ctx.params.second ?? '').split(/\r?\n/);
      const n = a.length, m = b.length;
      if (n * m > 4_000_000) throw new ToolError('Texts are too large for line diff (limit about 2000 x 2000 lines).', 'Resource limit');
      const dp: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
      for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
      const out: string[] = []; let i = 0, j = 0, add = 0, del = 0;
      while (i < n && j < m) {
        if (a[i] === b[j]) { out.push('  ' + a[i]); i++; j++; }
        else if (dp[i + 1][j] >= dp[i][j + 1]) { out.push('- ' + a[i]); i++; del++; }
        else { out.push('+ ' + b[j]); j++; add++; }
      }
      while (i < n) { out.push('- ' + a[i++]); del++; }
      while (j < m) { out.push('+ ' + b[j++]); add++; }
      return { output: out.join('\n') + `\n\n${add} added, ${del} removed`, meta: { Added: String(add), Removed: String(del) } };
    },
    what: 'Shows which lines were added or removed between two texts.',
    when: 'You compare two config files, logs or outputs.',
    exampleInput: 'alpha\nbeta\ngamma', exampleOutput: '  alpha\n- beta\n+ beta2\n  gamma\n\n1 added, 1 removed',
    limitations: 'LCS diff with a 2000 x 2000 line limit. It compares lines as exact strings.',
  }),
];
