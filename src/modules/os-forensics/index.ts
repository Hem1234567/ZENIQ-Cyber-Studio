import { textTool } from '../../registry/helpers';
import { requireFile, type ToolDef } from '../../registry/types';
import { extractStrings } from '../../lib/analysis';
import { utf8Encode, utf8Decode } from '../../lib/codecs';

function parseXmlEvents(xml: string): { id: string; time: string; computer: string; provider: string; data: string }[] {
  const events: { id: string; time: string; computer: string; provider: string; data: string }[] = [];
  const blocks = xml.split(/<Event[\s>]/).slice(1);
  for (const blk of blocks.slice(0, 5000)) {
    const id = /<EventID[^>]*>\s*(\d+)\s*<\/EventID>/.exec(blk)?.[1] ?? '?';
    const time = /<TimeCreated[^>]*SystemTime=["']([^"']+)["']/.exec(blk)?.[1] ?? '';
    const computer = /<Computer>([^<]*)<\/Computer>/.exec(blk)?.[1] ?? '';
    const provider = /<Provider[^>]*Name=["']([^"']+)["']/.exec(blk)?.[1] ?? '';
    const data = Array.from(blk.matchAll(/<Data Name=["']([^"']+)["']>([^<]*)<\/Data>/g), (m) => `${m[1]}=${m[2]}`).join(' ');
    events.push({ id, time, computer, provider, data });
  }
  return events;
}

const EVENT_NAMES: Record<string, string> = { '4624': 'Successful logon', '4625': 'Failed logon', '4634': 'Logoff', '4648': 'Logon with explicit credentials', '4672': 'Special privileges assigned', '4688': 'Process creation', '4689': 'Process exit', '4720': 'User account created', '4726': 'User account deleted', '4728': 'User added to global security group', '4740': 'Account locked out', '4768': 'Kerberos TGT requested', '4769': 'Kerberos service ticket requested', '4771': 'Kerberos pre-auth failed', '4776': 'NTLM credential validation', '104': 'System log cleared', '1102': 'Security audit log cleared', '7045': 'Service installed', '7036': 'Service state change', '1': 'Sysmon process creation' };

export const osForensicsTools: ToolDef[] = [
  textTool({
    id: 'evtx-strings', name: 'EVTX Event Log String Extractor', category: 'os-forensics', subcategory: 'Windows',
    keywords: ['evtx', 'event log', 'windows', 'strings', 'forensics', 'artifact'],
    description: 'Extract readable ASCII and UTF-16LE strings from a Windows .evtx event log (provider names, paths, users, event text hints).',
    fileInput: true, accept: ['.evtx'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      if (!(bytes[0] === 0x45 && bytes[1] === 0x6c && bytes[2] === 0x66 && bytes[3] === 0x46)) {
        if (!(bytes.length > 8 && bytes[0] === 0x45 && bytes[1] === 0x6c && bytes[2] === 0x66)) throw new Error('');
      }
      const s = extractStrings(bytes.subarray(0, 16 * 1024 * 1024), 6, 'both');
      const interesting = s.filter((x) => /\\\\|\.exe|\.dll|\.ps1|svc|user|system|microsoft|windows|logon|service|powershell|cmd|\.evtx|\\[A-Za-z]+\\/i.test(x));
      const out = [`File: ${ctx.fileName ?? '(unnamed)'}  size=${bytes.length} bytes`, `Strings found: ${s.length}  interesting: ${interesting.length}`, '', 'Interesting strings:', ...interesting.slice(0, 300), '', `(${s.length} total strings; first 16 MB scanned. Use Strings Extractor for the full list.)`];
      return { output: out.join('\n') };
    },
    what: 'Pulls readable strings out of a Windows event log file without decoding every record.',
    when: 'You need quick artifact hints from an EVTX file.',
    input: 'A Windows .evtx file.',
    exampleInput: '', exampleOutput: '(attach an .evtx file)',
    limitations: 'Does not decode binary XML event records or reconstruct event IDs. For full record parsing use a dedicated EVTX tool offline.',
  }),
  textTool({
    id: 'auth-log-analyzer', name: 'Linux Auth Log Analyzer', category: 'os-forensics', subcategory: 'Linux',
    keywords: ['auth.log', 'ssh', 'sshd', 'sudo', 'linux', 'log', 'failed login', 'forensics'],
    description: 'Parse an auth.log style text: count SSH accepted/failed logins, top source IPs and users, sudo commands, invalid users and session opens.',
    run: (ctx) => {
      const text = ctx.text ?? '';
      if (!text.trim()) return { output: 'Paste auth.log lines in the Input panel.' };
      const lines = text.split(/\r?\n/);
      const accepted: { user: string; ip: string; line: string }[] = [];
      const failed: { user: string; ip: string; line: string }[] = [];
      const sudo: string[] = [];
      const invalidUsers = new Map<string, number>();
      const sessionOpens = new Map<string, number>();
      const su: string[] = [];
      for (const l of lines) {
        let m = /sshd\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port/.exec(l);
        if (m) { accepted.push({ user: m[2], ip: m[3], line: l.trim() }); continue; }
        m = /sshd\[\d+\]: Failed (\S+) for (invalid user )?(\S+) from (\S+) port/.exec(l);
        if (m) {
          const user = m[3], ip = m[4];
          if (m[2]) invalidUsers.set(user, (invalidUsers.get(user) || 0) + 1);
          else failed.push({ user, ip, line: l.trim() });
          continue;
        }
        if (/sshd\[\d+\]: Invalid user (\S+) from (\S+)/.test(l)) {
          const mm = /sshd\[\d+\]: Invalid user (\S+) from (\S+)/.exec(l)!;
          invalidUsers.set(mm[1], (invalidUsers.get(mm[1]) || 0) + 1);
          continue;
        }
        if (/sudo:/.test(l) && /COMMAND=/.test(l)) { sudo.push(l.trim().slice(0, 220)); continue; }
        m = /sudo: (\S+) : .*COMMAND=(.+)/.exec(l);
        if (m) { sudo.push(`${m[1]}: ${m[2]}`.slice(0, 220)); continue; }
        if (/session opened for user/.test(l)) { const mm = /session opened for user (\S+)/.exec(l); if (mm) sessionOpens.set(mm[1], (sessionOpens.get(mm[1]) || 0) + 1); continue; }
        if (/\bsu(\[\d+\])?: \(to /.test(l) || /\bsu: /.test(l)) su.push(l.trim().slice(0, 200));
      }
      const byIp = new Map<string, number>(); const byUser = new Map<string, number>();
      for (const f of failed) { byIp.set(f.ip, (byIp.get(f.ip) || 0) + 1); byUser.set(f.user, (byUser.get(f.user) || 0) + 1); }
      const top = (m: Map<string, number>, n: number) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
      const out: string[] = [`Auth Log Analyzer`, `Lines: ${lines.length}`, '', `Accepted logins: ${accepted.length}`, ...accepted.slice(0, 30).map((a) => `  - ${a.user} from ${a.ip}`), '', `Failed logins: ${failed.length}`, ...failed.slice(0, 20).map((f) => `  - ${f.user} from ${f.ip}`)];
      out.push('', `Failed logins per source IP (top 10):`, ...(byIp.size ? top(byIp, 10).map(([k, v]) => `  ${String(v).padStart(4)}  ${k}`) : ['  (none)']));
      out.push('', `Failed usernames (top 10):`, ...(byUser.size ? top(byUser, 10).map(([k, v]) => `  ${String(v).padStart(4)}  ${k}`) : ['  (none)']));
      out.push('', `Invalid usernames tried (top 10):`, ...(invalidUsers.size ? top(invalidUsers, 10).map(([k, v]) => `  ${String(v).padStart(4)}  ${k}`) : ['  (none)']));
      out.push('', `Sudo commands: ${sudo.length}`, ...sudo.slice(0, 30).map((s) => '  - ' + s));
      out.push('', `su entries: ${su.length}`, ...su.slice(0, 15).map((s) => '  - ' + s));
      out.push('', `Users with opened sessions: ${sessionOpens.size ? top(sessionOpens, 10).map(([k, v]) => `${k}(${v})`).join(', ') : '(none)'}`);
      const findings: string[] = [];
      for (const [ip, n] of byIp) if (n >= 10) findings.push(`${ip} has ${n} failed logins (possible brute force).`);
      if (invalidUsers.size >= 5) findings.push(`${invalidUsers.size} different invalid usernames tried (username enumeration).`);
      if (accepted.length && byIp.size > 0) {
        const failIps = new Set(byIp.keys());
        for (const a of accepted) if (failIps.has(a.ip)) findings.push(`Successful login for ${a.user} from ${a.ip}, which also has failed logins.`);
      }
      out.push('', 'Findings:', ...(findings.length ? findings.map((f) => '  - ' + f) : ['  - no obvious brute-force pattern found']));
      void utf8Decode; void utf8Encode;
      return { output: out.join('\n') };
    },
    what: 'Summarizes SSH, sudo and su activity from Linux authentication logs.',
    when: 'You review a Linux server auth.log from a lab or copy.',
    input: 'Paste the auth.log text in the Input panel, or load it as text.',
    exampleInput: 'Jan  5 10:00:01 host sshd[100]: Failed password for admin from 203.0.113.9 port 51000 ssh2\nJan  5 10:00:05 host sshd[101]: Accepted publickey for alice from 203.0.113.9 port 51001 ssh2\nJan  5 10:01:00 host sudo: alice : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/cat /var/log/auth.log',
    exampleOutput: 'Auth Log Analyzer\nLines: 3\n\nAccepted logins: 1\n  - alice from 203.0.113.9\n\nFailed logins: 1\n  - admin from 203.0.113.9\n\nFailed logins per source IP (top 10):\n     1  203.0.113.9\n\nFailed usernames (top 10):\n     1  admin\n\nInvalid usernames tried (top 10):\n  (none)\n\nSudo commands: 1\n  - Jan  5 10:01:00 host sudo: alice : TTY=pts/0 ; PWD=/home ; USER=root ; COMMAND=/bin/cat /var/log/auth.log\n\nsu entries: 0\n\nUsers with opened sessions: (none)\n\nFindings:\n  - Successful login for alice from 203.0.113.9, which also has failed logins.',
    limitations: 'Supports common OpenSSH, sudo and su formats. Other syslog formats (journald JSON, auditd) need their own parser.',
  }),
  textTool({
    id: 'windows-event-xml', name: 'Windows Event XML Analyzer', category: 'os-forensics', subcategory: 'Windows',
    keywords: ['windows', 'event', 'xml', '4624', '4625', '4688', '1102', '7045', 'log'],
    description: 'Parse Windows Event XML text (multiple <Event> blocks) and list event ID, time, computer, provider and event data. Flag high-value event IDs.',
    run: (ctx) => {
      const xml = ctx.text ?? '';
      if (!/<Event[\s>]/.test(xml)) return { output: 'Paste Windows Event XML (with <Event> ... </Event> blocks) in the Input panel.' };
      const events = parseXmlEvents(xml);
      if (!events.length) return { output: 'No Event blocks found.' };
      const counts = new Map<string, number>();
      for (const e of events) counts.set(e.id, (counts.get(e.id) || 0) + 1);
      const lines = [`Events parsed: ${events.length}`, '', 'Event ID counts:'];
      for (const [id, n] of [...counts.entries()].sort((a, b) => b[1] - a[1])) lines.push(`  ${id.padStart(5)}  ${String(n).padStart(4)}  ${EVENT_NAMES[id] ?? ''}`);
      lines.push('', 'Events:');
      const flagged = ['1102', '104', '7045', '4688', '4720', '4740', '4648', '4672'];
      for (const e of events.slice(0, 200)) {
        lines.push(`  [${e.id}${flagged.includes(e.id) ? '!' : ''}] ${e.time} ${e.computer} ${e.provider}${EVENT_NAMES[e.id] ? ' (' + EVENT_NAMES[e.id] + ')' : ''}${e.data ? '\n      ' + e.data.slice(0, 300) : ''}`);
      }
      if (events.length > 200) lines.push(`  ... ${events.length - 200} more events`);
      const findings: string[] = [];
      if (counts.has('1102') || counts.has('104')) findings.push('Event log was cleared (1102/104) - check who and when.');
      if (counts.has('4720')) findings.push('User account creation events found (4720).');
      if ((counts.get('4625') || 0) >= 5) findings.push(`Many failed logons (${counts.get('4625')}) - possible password guessing.`);
      if (counts.has('7045')) findings.push('New service installed (7045) - common persistence step.');
      lines.push('', 'Findings:', ...(findings.length ? findings.map((f) => '  - ' + f) : ['  - no high-risk event ID patterns found']));
      return { output: lines.join('\n') };
    },
    what: 'Reads exported Windows event XML and explains the event IDs present.',
    when: 'You review exported events from Event Viewer or a SIEM.',
    input: 'Event XML text in the Input panel.',
    exampleInput: '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4625</EventID><TimeCreated SystemTime="2026-01-05T10:00:00.000Z"/><Computer>DC01</Computer></System><EventData><Data Name="TargetUserName">admin</Data><Data Name="IpAddress">203.0.113.9</Data></EventData></Event>',
    exampleOutput: 'Events parsed: 1\n\nEvent ID counts:\n   4625     1  Failed logon\n\nEvents:\n  [4625] 2026-01-05T10:00:00.000Z DC01 Microsoft-Windows-Security-Auditing (Failed logon)\n      TargetUserName=admin IpAddress=203.0.113.9\n\nFindings:\n  - no high-risk event ID patterns found',
    limitations: 'Parses XML text only (not binary EVTX). Limited to the first 5000 events, first 200 shown.',
  }),
];
