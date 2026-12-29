import { textTool, pArea } from '../../registry/helpers';
import { type ToolDef } from '../../registry/types';

const MONTHS: Record<string, number> = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

/** Try to find a timestamp in a log line. Returns UTC ms and match index or null. */
export function findTimestamp(line: string, year = new Date().getUTCFullYear()): { ms: number; text: string } | null {
  // ISO 8601: 2026-01-05T10:00:00(.123)?(Z|+hh:mm)
  let m = /(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/.exec(line);
  if (m) { const t = Date.parse(m[1].includes(' ') && !/[TZ]|[+-]\d{2}:?\d{2}$/.test(m[1]) ? m[1].replace(' ', 'T') + 'Z' : m[1]); if (!isNaN(t)) return { ms: t, text: m[1] }; }
  // Apache / nginx: [10/Oct/2000:13:55:36 -0700]
  m = /\[(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-]\d{4}))?\]/.exec(line);
  if (m) {
    const mon = MONTHS[m[2].toLowerCase()];
    if (mon !== undefined) {
      const base = Date.UTC(+m[3], mon, +m[1], +m[4], +m[5], +m[6]);
      let off = 0;
      if (m[7]) { const sign = m[7][0] === '-' ? -1 : 1; off = sign * (parseInt(m[7].slice(1, 3), 10) * 60 + parseInt(m[7].slice(3, 5), 10)) * 60000; }
      return { ms: base - off, text: m[0] };
    }
  }
  // Syslog: Jan  5 10:00:01
  m = /\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\b/.exec(line);
  if (m) {
    const mon = MONTHS[m[1].toLowerCase()];
    return { ms: Date.UTC(year, mon, +m[2], +m[3], +m[4], +m[5]), text: m[0] };
  }
  // Unix epoch seconds/milliseconds
  m = /\b(1[5-9]\d{8}|2[0-2]\d{8}|1[5-9]\d{11}|2[0-2]\d{11})\b/.exec(line);
  if (m) { const n = Number(m[1]); return { ms: n > 1e11 ? n : n * 1000, text: m[1] }; }
  return null;
}

const SEVERITY_NAMES: Record<number, string> = { 0: 'emerg', 1: 'alert', 2: 'crit', 3: 'err', 4: 'warning', 5: 'notice', 6: 'info', 7: 'debug' };

export const securityOperationsTools: ToolDef[] = [
  textTool({
    id: 'syslog-analyzer', name: 'Syslog Analyzer', category: 'security-operations', subcategory: 'Logs',
    keywords: ['syslog', 'log', 'parse', 'severity', 'facility', 'triage'],
    description: 'Parse RFC 3164/5424 style syslog lines: host, program, message and priority. Summarize by program, severity and host.',
    run: (ctx) => {
      const s = ctx.text ?? '';
      if (!s.trim()) return { output: 'Paste syslog lines in the Input panel.' };
      const lines = s.split(/\r?\n/).filter((l) => l.trim());
      const progs = new Map<string, number>(), hosts = new Map<string, number>(), sevs = new Map<string, number>();
      const samples: { sev: string; text: string }[] = [];
      const bad: number[] = [];
      let epoch = 0;
      for (const l of lines) {
        // RFC 5424: <PRI>1 2026-01-05T10:00:00Z host app pid msgid - msg
        let m = /^<(\d{1,3})>(\d)\s+\S+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(?:-|\[[^\]]*\])\s*(.*)$/.exec(l);
        let pri: number, host: string, prog: string, msg: string;
        if (m) { pri = +m[1]; host = m[3]; prog = m[4]; msg = m[7]; epoch++; }
        else {
          // RFC 3164: <PRI>Jan  5 10:00:01 host prog[pid]: msg
          m = /^<(\d{1,3})>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:[]+)(?:\[\d+\])?:\s*(.*)$/.exec(l);
          if (!m) { bad.push(lines.indexOf(l) + 1); continue; }
          pri = +m[1]; host = m[2]; prog = m[3]; msg = m[4]; epoch++;
        }
        const sev = SEVERITY_NAMES[pri & 7] ?? String(pri & 7);
        const fac = pri >> 3;
        progs.set(prog, (progs.get(prog) || 0) + 1);
        hosts.set(host, (hosts.get(host) || 0) + 1);
        sevs.set(sev, (sevs.get(sev) || 0) + 1);
        if (sev === 'err' || sev === 'crit' || sev === 'alert' || sev === 'emerg') samples.push({ sev, text: `${host} ${prog}: ${msg}`.slice(0, 240) });
        void fac;
      }
      const top = (m: Map<string, number>, n: number) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
      const lines2 = [`Syslog Analyzer`, `Lines: ${lines.length}   Parsed: ${epoch}${bad.length ? `   Unparsed: ${bad.length}` : ''}`, '', 'Programs (top 15):', ...top(progs, 15).map(([k, v]) => `  ${String(v).padStart(5)}  ${k}`), '', 'Severity counts:', ...[...sevs.entries()].sort().map(([k, v]) => `  ${k.padEnd(8)} ${v}`), '', 'Hosts (top 10):', ...top(hosts, 10).map(([k, v]) => `  ${String(v).padStart(5)}  ${k}`), ''];
      if (samples.length) lines2.push(`Error and higher severity samples (${samples.length}):`, ...samples.slice(0, 25).map((x) => `  [${x.sev}] ${x.text}`));
      else lines2.push('No err/crit/alert/emerg severity lines found.');
      if (bad.length) lines2.push('', `Unparsed line numbers (first 20): ${bad.slice(0, 20).join(', ')}`);
      return { output: lines2.join('\n') };
    },
    what: 'Parses syslog text and builds a quick triage summary.',
    when: 'You review Linux or network device logs.',
    input: 'Syslog text (RFC 3164 or RFC 5424 style) in the Input panel.',
    exampleInput: '<34>Jan  5 10:00:01 host sshd[123]: Failed password for root from 203.0.113.9\n<34>Jan  5 10:00:02 host sudo: alice : COMMAND=/bin/ls\n<27>Jan  5 10:00:03 host kernel: error in module x',
    exampleOutput: 'Syslog Analyzer\nLines: 3   Parsed: 3\n\nPrograms (top 15):\n      1  sshd\n      1  sudo\n      1  kernel\n\nSeverity counts:\n  crit     2\n  err      1\n\nHosts (top 10):\n      3  host\n\nError and higher severity samples (3):\n  [crit] host sshd: Failed password for root from 203.0.113.9\n  [crit] host sudo: alice : COMMAND=/bin/ls\n  [err] host kernel: error in module x',
    limitations: 'Parses common BSD and RFC 5424 formats. Journald JSON, Windows EVTX and proprietary formats are not parsed.',
  }),
  textTool({
    id: 'nginx-log-analyzer', name: 'Web Access Log Analyzer', category: 'security-operations', subcategory: 'Logs',
    keywords: ['nginx', 'apache', 'access.log', 'http', 'log', 'web', '404', 'scanner'],
    description: 'Analyze combined-format web access logs: top client IPs, status classes, top paths, user agents, 4xx/5xx errors and scanner-like requests.',
    run: (ctx) => {
      const s = ctx.text ?? '';
      if (!s.trim()) return { output: 'Paste combined-format access log lines in the Input panel.' };
      const lines = s.split(/\r?\n/).filter((l) => l.trim());
      const re = /^(\S+) \S+ \S+ \[[^\]]+\] "(\S+) (\S+)(?: [^"]*)?" (\d{3}) (\S+)(?: "[^"]*" "([^"]*)")?/;
      const ips = new Map<string, number>(), paths = new Map<string, number>(), uas = new Map<string, number>(), status = new Map<string, number>(), methods = new Map<string, number>();
      const scanners: string[] = [];
      const errors: string[] = [];
      let parsed = 0;
      for (const l of lines) {
        const m = re.exec(l);
        if (!m) continue;
        parsed++;
        const [, ip, method, path, code, , ua] = m;
        paths.set(path, (paths.get(path) || 0) + 1);
        status.set(code, (status.get(code) || 0) + 1);
        methods.set(method, (methods.get(method) || 0) + 1);
        if (ua) uas.set(ua, (uas.get(ua) || 0) + 1);
        ips.set(ip, (ips.get(ip) || 0) + 1);
        if (/\.\.\/|%2e%2e|\/etc\/passwd|wp-login|wp-admin|\/\.env|\/\.git|\/phpmyadmin|\/xmlrpc\.php|eval\(|union\+select|<script/i.test(path)) scanners.push(`${ip} ${method} ${path} -> ${code}`);
        if (code.startsWith('5')) errors.push(`${ip} ${method} ${path} -> ${code}`);
      }
      if (!parsed) return { output: 'No lines matched the combined log format. Expected: IP - - [date] "GET /path HTTP/1.1" 200 123 "referer" "user-agent"' };
      const top = (m: Map<string, number>, n: number) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
      const out = [`Web Access Log Analyzer`, `Lines: ${lines.length}   Parsed: ${parsed}   Unique client IPs: ${ips.size}`, '', 'Status codes:', ...top(status, 12).map(([k, v]) => `  ${k}  ${v}`), '', 'Methods:', ...top(methods, 8).map(([k, v]) => `  ${k}  ${v}`), '', 'Top client IPs:', ...top(ips, 10).map(([k, v]) => `  ${String(v).padStart(5)}  ${k}`), '', 'Top paths:', ...top(paths, 10).map(([k, v]) => `  ${String(v).padStart(5)}  ${k.slice(0, 100)}`), '', 'Top user agents:', ...top(uas, 8).map(([k, v]) => `  ${String(v).padStart(5)}  ${k.slice(0, 100)}`)];
      const findings: string[] = [];
      for (const [ip, n] of ips) if (n >= 50) findings.push(`${ip} made ${n} requests (high volume).`);
      const c404 = status.get('404') || 0;
      if (c404 >= 20) findings.push(`${c404} responses with status 404 (possible content discovery or broken links).`);
      if (scanners.length) findings.push(`${scanners.length} scanner-like requests (examples: ${scanners.slice(0, 3).join(' | ')}).`);
      if (errors.length) findings.push(`${errors.length} server errors (5xx).`);
      out.push('', 'Findings:', ...(findings.length ? findings.map((f) => '  - ' + f) : ['  - no obvious scanning pattern found']), '', `Examples of scanner requests (${scanners.length}):`, ...scanners.slice(0, 20).map((x) => '  ' + x));
      return { output: out.join('\n') };
    },
    what: 'Summarizes web server access logs and finds scanning behavior.',
    when: 'You triage a web server log from a lab or an incident.',
    input: 'Combined log format lines in the Input panel.',
    exampleInput: '203.0.113.9 - - [05/Jan/2026:10:00:01 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.0"\n203.0.113.10 - - [05/Jan/2026:10:00:02 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
    exampleOutput: 'Web Access Log Analyzer\nLines: 2   Parsed: 2   Unique client IPs: 2\n\nStatus codes:\n  404  1\n  200  1\n\nMethods:\n  GET  2\n\nTop client IPs:\n      1  203.0.113.9\n      1  203.0.113.10\n\nTop paths:\n      1  /.env\n      1  /index.html\n\nTop user agents:\n      1  curl/8.0\n      1  Mozilla/5.0\n\nFindings:\n  - 1 scanner-like requests (examples: 203.0.113.9 GET /.env -> 404).\n\nExamples of scanner requests (1):\n  203.0.113.9 GET /.env -> 404',
    limitations: 'Combined log format only (common log format without referer/user-agent still parses for IP/path/status). It does not resolve geographic location.',
  }),
  textTool({
    id: 'ioc-match', name: 'IOC Matcher on Logs', category: 'security-operations', subcategory: 'Detection',
    keywords: ['ioc', 'match', 'log', 'detect', 'watchlist', 'indicator'],
    description: 'Search text (logs) for a list of indicators (IPs, domains, hashes, file names) and report line numbers and counts. Case-insensitive; ignores list lines starting with #.',
    params: [pArea('iocs', 'Indicators (one per line)', '203.0.113.9\nevil.example\nd41d8cd98f00b204e9800998ecf8427e', 'One indicator per line.')],
    run: (ctx) => {
      const s = ctx.text ?? '';
      const indicators = String(ctx.params.iocs ?? '').split(/\r?\n/).map((x) => x.trim().toLowerCase()).filter((x) => x && !x.startsWith('#'));
      if (!indicators.length) return { output: 'No indicators given. Add indicators in the Configuration panel.' };
      const lines = s.split(/\r?\n/);
      const hits: { ind: string; line: number; text: string }[] = [];
      const counts = new Map<string, number>();
      lines.forEach((l, i) => {
        const low = l.toLowerCase();
        for (const ind of indicators) {
          if (low.includes(ind)) { counts.set(ind, (counts.get(ind) || 0) + 1); if (hits.length < 500) hits.push({ ind, line: i + 1, text: l.trim().slice(0, 240) }); }
        }
      });
      if (!hits.length) return { output: `No matches for ${indicators.length} indicator(s) in ${lines.length} line(s).` };
      const out = [`Matched lines: ${new Set(hits.map((h) => h.line)).size}   Total matches: ${[...counts.values()].reduce((a, b) => a + b, 0)}`, '', 'Indicator counts:', ...indicators.map((i2) => `  ${i2}: ${counts.get(i2) || 0}`), '', 'Matches:'];
      for (const h of hits) out.push(`  line ${h.line} [${h.ind}] ${h.text}`);
      if (hits.length >= 500) out.push('  ... match list cut at 500 (counts above include all lines)');
      return { output: out.join('\n'), meta: { MatchedLines: String(new Set(hits.map((h) => h.line)).size) } };
    },
    what: 'Finds indicators from a watchlist inside log text.',
    when: 'You check logs against IOCs from a report.',
    input: 'Log text in the Input panel. Indicators go in the Configuration panel.',
    exampleInput: 'Jan 5 10:00:01 host sshd: Failed password for root from 203.0.113.9\nJan 5 10:00:05 host curl: GET http://evil.example/gate',
    exampleOutput: 'Matched lines: 2   Total matches: 2\n\nIndicator counts:\n  203.0.113.9: 1\n  evil.example: 1\n  d41d8cd98f00b204e9800998ecf8427e: 0\n\nMatches:\n  line 1 [203.0.113.9] Jan 5 10:00:01 host sshd: Failed password for root from 203.0.113.9\n  line 2 [evil.example] Jan 5 10:00:05 host curl: GET http://evil.example/gate',
    limitations: 'Plain substring match (case-insensitive). It does not normalize defanged indicators or decode obfuscation.',
  }),
  textTool({
    id: 'timeline-builder', name: 'Timeline Builder', category: 'security-operations', subcategory: 'Timeline',
    keywords: ['timeline', 'sort', 'time', 'events', 'log', 'incident'],
    description: 'Extract timestamps from log lines (ISO 8601, Apache/nginx, syslog, Unix epoch) and sort the lines in time order with UTC times.',
    run: (ctx) => {
      const s = ctx.text ?? '';
      if (!s.trim()) return { output: 'Paste log lines with timestamps in the Input panel.' };
      const lines = s.split(/\r?\n/).filter((l) => l.trim());
      const events: { ms: number; line: string; text: string; idx: number }[] = [];
      let noTs = 0;
      lines.forEach((l, i) => {
        const t = findTimestamp(l);
        if (t) events.push({ ms: t.ms, line: l.trim(), text: t.text, idx: i + 1 });
        else noTs++;
      });
      if (!events.length) return { output: 'No recognizable timestamps found (supported: ISO 8601, [dd/Mon/yyyy:hh:mm:ss +zzzz], syslog "Jan 5 10:00:00", Unix epoch 10 or 13 digits).' };
      events.sort((a, b) => a.ms - b.ms || a.idx - b.idx);
      const fmt = (ms: number) => new Date(ms).toISOString().replace('T', ' ').replace('Z', ' UTC');
      const out = [`Timeline: ${events.length} event(s)${noTs ? `, ${noTs} line(s) without a timestamp skipped` : ''}`, `Span: ${fmt(events[0].ms)} -> ${fmt(events[events.length - 1].ms)} (${((events[events.length - 1].ms - events[0].ms) / 1000).toFixed(1)} s)`, ''];
      const base = events[0].ms;
      for (const e of events.slice(0, 1000)) out.push(`+${((e.ms - base) / 1000).toFixed(3).padStart(10)}s  ${fmt(e.ms)}  (line ${e.idx})  ${e.line.slice(0, 200)}`);
      if (events.length > 1000) out.push(`... ${events.length - 1000} more events`);
      return { output: out.join('\n'), meta: { Events: String(events.length) } };
    },
    what: 'Builds a sorted UTC timeline from mixed log lines.',
    when: 'You reconstruct the order of events in an incident.',
    input: 'Log lines in the Input panel.',
    exampleInput: '2026-01-05T10:00:05Z host sshd: Accepted password for alice\n[05/Jan/2026:10:00:01 +0000] GET /login 200\nJan  5 10:00:03 host sudo: alice COMMAND=/bin/ls',
    exampleOutput: 'Timeline: 3 event(s)\nSpan: 2026-01-05 10:00:01.000 UTC -> 2026-01-05 10:00:05.000 UTC (4.0 s)\n\n+     0.000s  2026-01-05 10:00:01.000 UTC  (line 2)  [05/Jan/2026:10:00:01 +0000] GET /login 200\n+     2.000s  2026-01-05 10:00:03.000 UTC  (line 3)  Jan  5 10:00:03 host sudo: alice COMMAND=/bin/ls\n+     4.000s  2026-01-05 10:00:05.000 UTC  (line 1)  2026-01-05T10:00:05Z host sshd: Accepted password for alice',
    limitations: 'Syslog timestamps have no year (current UTC year is used) and no time zone (treated as UTC). Lines without a timestamp are skipped.',
  }),
];
