import { textTool, pBool, pSel } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';

const RE = {
  url: /\b(?:https?|ftp):\/\/[^\s"'<>)\]]+/gi,
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|gov|edu|mil|info|biz|dev|app|example|test|ru|cn|de|uk|fr|jp|br|in|xyz|top|online|site|club|tech|me|co|us|ca|au|nl|eu|ch|se|no|pl|it|es|tk|ml|ga|cf|gq|onion)\b/gi,
  md5: /\b[a-fA-F0-9]{32}\b/g,
  sha1: /\b[a-fA-F0-9]{40}\b/g,
  sha256: /\b[a-fA-F0-9]{64}\b/g,
  cve: /\bCVE-\d{4}-\d{4,7}\b/g,
  btc: /\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
  eth: /\b0x[a-fA-F0-9]{40}\b/g,
  registry: /\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|SOFTWARE)\\[^\s"']+/gi,
  winpath: /\b[A-Za-z]:\\[^\s"'<>|]+/g,
  mitre: /\bT\d{4}(?:\.\d{3})?\b/g,
};

export function extractIocs(input: string): Record<string, string[]> {
  const res: Record<string, string[]> = {};
  for (const [k, re] of Object.entries(RE)) {
    const found = input.match(re);
    if (found) res[k] = Array.from(new Set(found.map((x) => (k === 'md5' || k === 'sha1' || k === 'sha256' ? x.toLowerCase() : x))));
  }
  // Remove values that are parts of other IOCs (for example domains from URLs and emails).
  if (res.url && res.domain) {
    const urlHosts = new Set<string>();
    for (const u of res.url) { try { const h = new URL(u).hostname.toLowerCase(); urlHosts.add(h); res.domain = res.domain.filter((d) => d.toLowerCase() !== h); } catch { /* skip */ } }
    void urlHosts;
  }
  if (res.email && res.domain) {
    const emailHosts = new Set(res.email.map((e) => e.split('@')[1].toLowerCase()));
    res.domain = res.domain.filter((d) => !emailHosts.has(d.toLowerCase()));
  }
  if (res.sha256 && res.sha1) res.sha1 = res.sha1.filter((h) => !res.sha256.some((s) => s.includes(h)));
  if (res.sha1 && res.md5) res.md5 = res.md5.filter((h) => !res.sha1.some((s) => s.includes(h)));
  if (res.domain) res.domain = res.domain.filter((d, i, a) => !a.some((o, j) => j !== i && o.toLowerCase().endsWith('.' + d.toLowerCase())));
  return res;
}

export const osintTools: ToolDef[] = [
  textTool({
    id: 'ioc-extract', name: 'IOC Extractor', category: 'osint', subcategory: 'Extraction',
    keywords: ['ioc', 'extract', 'indicator', 'ip', 'domain', 'hash', 'url', 'email', 'cve', 'mitre'],
    description: 'Extract indicators from text: URLs, emails, IPv4, domains, MD5/SHA-1/SHA-256, CVE IDs, MITRE ATT&CK IDs, crypto addresses and Windows paths.',
    run: (ctx) => {
      const s = requireText(ctx);
      const iocs = extractIocs(s);
      const names: Record<string, string> = { url: 'URLs', email: 'Email addresses', ipv4: 'IPv4 addresses', domain: 'Domains', md5: 'MD5 hashes', sha1: 'SHA-1 hashes', sha256: 'SHA-256 hashes', cve: 'CVE IDs', mitre: 'MITRE ATT&CK IDs', btc: 'Bitcoin addresses', eth: 'Ethereum addresses', registry: 'Registry keys', winpath: 'Windows paths' };
      const entries = Object.entries(iocs).filter(([, v]) => v.length);
      if (!entries.length) return { output: 'No indicators found.' };
      const lines: string[] = [];
      for (const [k, v] of entries) {
        lines.push(`[${names[k] ?? k}] (${v.length})`, ...v.map((x) => '  ' + x), '');
      }
      return { output: lines.join('\n').trimEnd() };
    },
    what: 'Finds and groups indicators of compromise in any text.',
    when: 'You turn a report, email or log into an indicator list.',
    exampleInput: 'C2 at http://evil.example/gate connects to 203.0.113.5. Contact bad@evil.example. Hash: d41d8cd98f00b204e9800998ecf8427e',
    exampleOutput: '[URLs] (1)\n  http://evil.example/gate\n\n[Email addresses] (1)\n  bad@evil.example\n\n[IPv4 addresses] (1)\n  203.0.113.5\n\n[MD5 hashes] (1)\n  d41d8cd98f00b204e9800998ecf8427e',
    limitations: 'Pattern based. Defanged indicators (hxxp, [.]) must be refanged first. Regex matches can include false positives; review every item.',
    related: ['ioc-defang', 'ioc-refang', 'ioc-match'],
  }),
  textTool({
    id: 'ioc-defang', name: 'Defang IOCs / URLs', category: 'osint', subcategory: 'Sharing',
    keywords: ['defang', 'ioc', 'safe', 'share', 'url'],
    description: 'Make URLs, domains, IP addresses and email addresses safe to share in chat or reports.',
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: s.replace(/\bhttps?:\/\//gi, (m) => m.replace(/^http/i, 'hxxp')).replace(/\./g, '[.]').replace(/@/g, '[@]').replace(/\bftp:\/\//gi, 'fxp://') };
    },
    what: 'Replaces dots and scheme text so links are not clickable.',
    when: 'You put indicators into a ticket or a report without creating live links.',
    exampleInput: 'http://evil.example/malware.exe', exampleOutput: 'hxxp://evil[.]example/malware[.]exe',
    related: ['ioc-refang', 'ioc-extract'],
  }),
  textTool({
    id: 'ioc-refang', name: 'Refang IOCs / URLs', category: 'osint', subcategory: 'Sharing',
    keywords: ['refang', 'ioc', 'restore', 'url', 'hxxp'],
    description: 'Restore defanged indicators: hxxp -> http, [.] -> ., [@] -> @, [:] -> : and fxp -> ftp.',
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: s.replace(/\bhxxps/gi, 'https').replace(/\bhxxp/gi, 'http').replace(/\bfxp/gi, 'ftp').replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.').replace(/\{\.\}/g, '.').replace(/\[dot\]/gi, '.').replace(/\[@\]/g, '@').replace(/[@]/g, '@').replace(/\[:\]/g, ':').replace(/h\[tt\]p/gi, 'http') };
    },
    what: 'Turns defanged text back into real indicators.',
    when: 'You copy indicators from a threat report and need them usable.',
    exampleInput: 'hxxp://evil[.]example/malware[.]exe', exampleOutput: 'http://evil.example/malware.exe',
    related: ['ioc-defang', 'ioc-extract'],
  }),
  textTool({
    id: 'refang', name: 'Alias: Refang', category: 'osint', subcategory: 'Sharing',
    keywords: ['refang alias'], altNames: ['un-defang'],
    description: 'Alias of Refang IOCs / URLs (same function).',
    run: (ctx) => ({ output: requireText(ctx).replace(/\bhxxps/gi, 'https').replace(/\bhxxp/gi, 'http').replace(/\bfxp/gi, 'ftp').replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.').replace(/\{\.\}/g, '.').replace(/\[dot\]/gi, '.').replace(/\[@\]/g, '@').replace(/\[:\]/g, ':') }),
    what: 'Restores defanged indicators.', when: 'You look for the refang function by another name.',
    exampleInput: 'hxxp://evil[.]example', exampleOutput: 'http://evil.example',
  }),
  textTool({
    id: 'email-analyze', name: 'Email Address Analyzer', category: 'osint', subcategory: 'Verification',
    keywords: ['email', 'validate', 'domain', 'phishing', 'lookalike'],
    description: 'Validate an email address and break it into local part and domain. Flag free mail providers, punycode, IP literals and lookalike characters.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      const m = /^"?([^"@\s]+)"?@([A-Za-z0-9.-]+)$/.exec(s);
      if (!m) throw new ToolError('Input is not a valid email address.', 'Invalid input');
      const local = m[1], domain = m[2].toLowerCase();
      if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) throw new ToolError('Email domain has empty labels.', 'Invalid input');
      const free = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'live.com', 'icloud.com', 'protonmail.com', 'proton.me', 'aol.com', 'mail.ru', 'yandex.ru', 'gmx.com', 'qq.com', '163.com'];
      const lines = [`Email: ${s}`, `Local part: ${local}`, `Domain: ${domain}`, `TLD: ${domain.split('.').pop()}`];
      const flags: string[] = [];
      if (free.includes(domain)) flags.push('Free webmail provider (common in phishing, also common for normal users).');
      if (/\d/.test(local)) flags.push('Local part contains digits.');
      if (/[._-]{2,}|^[._-]|[._-]$/.test(local)) flags.push('Local part has unusual dot/underscore placement.');
      if (domain.startsWith('xn--') || domain.includes('.xn--')) flags.push('Punycode domain (possible lookalike). Decode with Punycode tool.');
      if (/^\[?\d{1,3}(\.\d{1,3}){3}\]?$/.test(domain)) flags.push('Domain is an IP address.');
      if (/gmail\.com$/.test(domain) === false && /gmail|paypal|microsoft|apple|amazon|bank/i.test(domain)) flags.push('Domain contains a well-known brand name (lookalike check needed).');
      if (local.length > 64) flags.push('Local part is longer than 64 characters (not valid for most servers).');
      lines.push('', 'Notes:', ...(flags.length ? flags.map((f) => '  - ' + f) : ['  - no common risk indicators']), '', 'This check is syntax-only. It does not contact any mail server or check if the mailbox exists.');
      return { output: lines.join('\n') };
    },
    what: 'Checks email syntax and gives risk hints about the domain.',
    when: 'You verify an address from an email header or a form.',
    exampleInput: 'analyst@example.com', exampleOutput: 'Email: analyst@example.com\nLocal part: analyst\nDomain: example.com\nTLD: com\n\nNotes:\n  - no common risk indicators\n\nThis check is syntax-only. It does not contact any mail server or check if the mailbox exists.',
  }),
  textTool({
    id: 'ip-validate', name: 'IP Address Validator & Classifier', category: 'osint', subcategory: 'Verification',
    keywords: ['ip', 'ipv4', 'ipv6', 'validate', 'private', 'public', 'classify'],
    description: 'Validate an IPv4/IPv6 address and classify it (private, loopback, link-local, multicast, documentation, public and more).',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      if (s.includes(':')) {
        const zone = s.includes('%') ? s.slice(s.indexOf('%') + 1) : '';
        const clean = s.split('%')[0];
        if (!/^[0-9a-fA-F:]+$/.test(clean) || (clean.match(/::/g) || []).length > 1) throw new ToolError('Not a valid IPv6 address.', 'Invalid input');
        const groups = clean.split('::');
        const left = groups[0] ? groups[0].split(':') : [];
        const right = groups[1] ? groups[1].split(':') : [];
        if (groups.length === 1 && left.length !== 8) throw new ToolError('IPv6 needs 8 groups (or :: compression).', 'Invalid input');
        if (groups.length === 2 && left.length + right.length >= 8) throw new ToolError('Too many IPv6 groups.', 'Invalid input');
        if ([...left, ...right].some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) throw new ToolError('IPv6 group must be 1-4 hex digits.', 'Invalid input');
        const full = groups.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
        const n = full.reduce((a, g) => (a << 16n) | BigInt(parseInt(g, 16)), 0n);
        let kind = 'Global unicast';
        if (clean === '::1') kind = 'Loopback';
        else if (clean === '::') kind = 'Unspecified';
        else if ((n & 0xfe000000000000000000000000000000n) === 0xfc000000000000000000000000000000n) kind = 'Unique local (private, fc00::/7)';
        else if ((n & 0xff000000000000000000000000000000n) === 0xfe000000000000000000000000000000n) kind = 'Link-local (fe80::/10)';
        else if ((n & 0xff000000000000000000000000000000n) === 0xff000000000000000000000000000000n) kind = 'Multicast (ff00::/8)';
        else if ((n & 0xffffffff000000000000000000000000n) === 0x20010db8000000000000000000000000n) kind = 'Documentation (2001:db8::/32)';
        else if ((n & 0xfe000000000000000000000000000000n) === 0x20000000000000000000000000000000n) kind = 'Global unicast (2000::/3)';
        return { output: [`Address: ${s}`, 'Version: 6', `Expanded: ${full.map((g) => g.toLowerCase().padStart(4, '0')).join(':')}`, `Type: ${kind}`, `Zone: ${zone || '(none)'}`].join('\n') };
      }
      const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
      if (!m) throw new ToolError('Not a valid IPv4 or IPv6 address.', 'Invalid input', 'Example: 192.168.1.10 or 2001:db8::1');
      const p = m.slice(1).map(Number);
      if (p.some((x) => x > 255)) throw new ToolError('IPv4 octet is greater than 255.', 'Invalid input');
      const [a, b, c] = p;
      let kind = 'Public (global unicast)';
      if (a === 10) kind = 'Private (RFC 1918, 10.0.0.0/8)';
      else if (a === 172 && b >= 16 && b <= 31) kind = 'Private (RFC 1918, 172.16.0.0/12)';
      else if (a === 192 && b === 168) kind = 'Private (RFC 1918, 192.168.0.0/16)';
      else if (a === 127) kind = 'Loopback (127.0.0.0/8)';
      else if (a === 169 && b === 254) kind = 'Link-local (169.254.0.0/16)';
      else if (a === 100 && b >= 64 && b <= 127) kind = 'Shared address space / CGNAT (100.64.0.0/10)';
      else if (a === 0) kind = 'This network (0.0.0.0/8)';
      else if (a === 192 && b === 0 && c === 2) kind = 'Documentation (TEST-NET-1)';
      else if (a === 198 && b === 51 && c === 100) kind = 'Documentation (TEST-NET-2)';
      else if (a === 203 && b === 0 && c === 113) kind = 'Documentation (TEST-NET-3)';
      else if (a >= 224 && a <= 239) kind = 'Multicast (224.0.0.0/4)';
      else if (a >= 240) kind = 'Reserved (240.0.0.0/4)';
      else if (a === 198 && (b === 18 || b === 19)) kind = 'Benchmarking (198.18.0.0/15)';
      const cls = a < 128 ? 'A' : a < 192 ? 'B' : a < 224 ? 'C' : a < 240 ? 'D' : 'E';
      const binary = p.map((x) => x.toString(2).padStart(8, '0')).join('.');
      return { output: [`Address: ${s}`, 'Version: 4', `Class: ${cls}`, `Type: ${kind}`, `Binary: ${binary}`, `Is private: ${/Private|Loopback|Link-local/.test(kind) ? 'yes' : 'no'}`].join('\n') };
    },
    what: 'Checks IP syntax and reports the address range it belongs to.',
    when: 'You triage an IP indicator and need context.',
    exampleInput: '203.0.113.5', exampleOutput: 'Address: 203.0.113.5\nVersion: 4\nClass: C\nType: Documentation (TEST-NET-3)\nBinary: 11001011.00000000.01110001.00000101\nIs private: no',
    limitations: 'Range classification only. It does not do geo-location, ASN lookup or reputation checks (those need online services).',
  }),
  {
    id: 'osint-sources', name: 'OSINT Public Source Reference', category: 'osint', subcategory: 'Reference',
    description: 'Offline reference of public-source categories, safe search habits and which lookups need the internet.',
    keywords: ['osint', 'reference', 'whois', 'dns', 'certificate', 'shodan', 'sources'],
    input: 'none', output: 'text', engine: 'reference', status: 'native', offline: true, verified: true,
    docs: {
      what: 'Explains the local OSINT helpers and which checks need outside services.', when: 'You plan an OSINT lookup.',
      input: 'None.', steps: ['Open this tool to read the notes.'], exampleInput: '', exampleOutput: '',
    },
    run: () => ({ output: [
      'Local OSINT helpers in this app (offline):',
      '- IOC Extractor, Defang / Refang, Email Analyzer, IP Validator',
      '- URL Analyzer (Web Security), JWT Decoder, Punycode, DNS Message Decoder',
      '',
      'Checks that need the internet (not included; use a browser or CLI):',
      '- WHOIS / RDAP, DNS lookups, passive DNS, certificate transparency',
      '- Threat intelligence and reputation (VirusTotal and similar)',
      '- Search engines, social media, image reverse search',
      '',
      'Safe habits:',
      '- Never open a suspicious link directly; defang it first.',
      '- Do not upload private files to online scanners unless policy allows.',
      '- Record the source and time of every finding.',
      '- Test only systems you own or have written permission to test.',
    ].join('\n') }),
  },
];
