import { textTool, pSel, pBool } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';
import { base64ToBytes, utf8Decode, utf8Encode, base64ToBytes as b64 } from '../../lib/codecs';
import { parse as parseYaml, stringify as stringifyYaml } from 'yaml';

function decodeJwtPart(part: string): any {
  const json = utf8Decode(base64ToBytes(part));
  try { return JSON.parse(json); } catch { throw new ToolError('JWT part is not valid JSON.', 'Invalid input', 'The token may be truncated or not a JWT.'); }
}

const SECURITY_HEADERS: Record<string, string> = {
  'content-security-policy': 'Restricts which scripts and resources can load.',
  'strict-transport-security': 'Forces HTTPS for future visits (HSTS).',
  'x-content-type-options': 'Should be "nosniff" to stop MIME sniffing.',
  'x-frame-options': 'Blocks framing. Prefer CSP frame-ancestors today.',
  'referrer-policy': 'Limits URL data sent to other sites.',
  'permissions-policy': 'Disables browser features (camera, geolocation...).',
  'cross-origin-opener-policy': 'Isolates the browsing context.',
  'cross-origin-embedder-policy': 'Requires CORP for cross-origin resources.',
  'cross-origin-resource-policy': 'Controls who can embed the resource.',
};

export const webSecurityTools: ToolDef[] = [
  textTool({
    id: 'jwt-decode', name: 'JWT Decoder & Inspector', category: 'web-security', subcategory: 'Tokens',
    keywords: ['jwt', 'token', 'json web token', 'claims', 'decode', 'auth'],
    description: 'Decode a JWT header and payload, explain claims and timestamps, and flag risky settings such as alg "none". The signature is NOT verified.',
    run: (ctx) => {
      const token = requireText(ctx).trim().replace(/^Bearer\s+/i, '');
      const parts = token.split('.');
      if (parts.length !== 3) throw new ToolError('A JWT must have 3 parts separated by dots.', 'Invalid input');
      const header = decodeJwtPart(parts[0]);
      const payload = decodeJwtPart(parts[1]);
      const lines = ['Header:', JSON.stringify(header, null, 2), '', 'Payload:', JSON.stringify(payload, null, 2), ''];
      const flags: string[] = [];
      if (String(header.alg).toLowerCase() === 'none') flags.push('CRITICAL: alg is "none". Accepting this token without verification lets anyone forge tokens.');
      if (!header.alg) flags.push('No "alg" field in the header.');
      const now = Math.floor(Date.now() / 1000);
      const ts = (name: string) => {
        const v = payload[name];
        if (typeof v !== 'number') return;
        const d = new Date(v * 1000);
        lines.push(`${name}: ${d.toISOString()}`);
      };
      ts('iat'); ts('nbf'); ts('exp');
      if (typeof payload.exp === 'number') {
        if (payload.exp * 1000 < Date.now()) flags.push('Token is EXPIRED (exp is in the past).');
        else if (payload.exp - now > 86400) flags.push(`Token lifetime is long (${Math.round((payload.exp - now) / 3600)} hours left).`);
      } else flags.push('No exp claim: the token does not expire.');
      if (String(header.alg).toUpperCase() === 'HS256' && typeof header.alg === 'string' && parts.length === 3) flags.push('HMAC token: check for weak secrets offline with your own tools.');
      flags.push('Signature was not verified. This tool only shows the claims.');
      lines.push('', 'Findings:', ...flags.map((f) => '  - ' + f));
      void b64;
      return { output: lines.join('\n') };
    },
    what: 'Shows the JSON content of a JWT and explains time claims.',
    when: 'You debug login tokens or check a token from a web challenge.',
    input: 'A JWT (with or without the "Bearer " prefix).',
    exampleInput: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    exampleOutput: 'Header:\n{\n  "alg": "HS256",\n  "typ": "JWT"\n}\n\nPayload:\n{\n  "sub": "1234567890",\n  "name": "John Doe",\n  "iat": 1516239022\n}\n\niat: 2018-01-18T01:30:22.000Z\n\nFindings:\n  - No exp claim: the token does not expire.\n  - HMAC token: check for weak secrets offline with your own tools.\n  - Signature was not verified. This tool only shows the claims.',
    limitations: 'No signature verification and no secret cracking (use the HMAC tool with a known key). Does not support JWE (encrypted tokens).',
    related: ['hmac', 'url-analyze', 'json-format'],
  }),
  textTool({
    id: 'json-format', name: 'JSON Formatter / Minifier', category: 'web-security', subcategory: 'Data',
    keywords: ['json', 'format', 'pretty', 'minify', 'validate', 'beautify'],
    description: 'Validate and format JSON with 2-space indent, or minify it.',
    params: [pSel('mode', 'Mode', 'pretty', [{ value: 'pretty', label: 'Pretty print (2 spaces)' }, { value: 'minify', label: 'Minify' }, { value: 'sort', label: 'Pretty print with sorted keys' }]), pBool('escapeHtml', 'Escape < > & for HTML embedding', false)],
    run: (ctx) => {
      const s = requireText(ctx);
      let v: unknown;
      try { v = JSON.parse(s); } catch (e) { throw new ToolError(`Invalid JSON: ${(e as Error).message}`, 'Invalid input', 'Check quotes, commas and brackets.'); }
      const sortKeys = (x: unknown): unknown => Array.isArray(x) ? x.map(sortKeys) : x && typeof x === 'object' ? Object.fromEntries(Object.keys(x as object).sort().map((k) => [k, sortKeys((x as any)[k])])) : x;
      let out = ctx.params.mode === 'minify' ? JSON.stringify(v) : JSON.stringify(ctx.params.mode === 'sort' ? sortKeys(v) : v, null, 2);
      if (ctx.params.escapeHtml) out = out.replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
      return { output: out };
    },
    what: 'Checks JSON syntax and reshapes it for reading or embedding.',
    when: 'You review an API response, a config or a challenge file.',
    exampleInput: '{"b":1,"a":[2,3]}',
    exampleOutput: '{\n  "b": 1,\n  "a": [\n    2,\n    3\n  ]\n}',
    errors: 'Invalid JSON reports the parser error message.',
  }),
  textTool({
    id: 'json-yaml', name: 'JSON / YAML Converter', category: 'web-security', subcategory: 'Data',
    keywords: ['json', 'yaml', 'yml', 'convert'],
    description: 'Convert JSON to YAML or YAML to JSON.',
    params: [pSel('direction', 'Direction', 'json2yaml', [{ value: 'json2yaml', label: 'JSON to YAML' }, { value: 'yaml2json', label: 'YAML to JSON' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      try {
        if (ctx.params.direction === 'yaml2json') {
          const v: unknown = parseYaml(s);
          return { output: JSON.stringify(v, null, 2) };
        }
        return { output: stringifyYaml(JSON.parse(s)) };
      } catch (e) { throw new ToolError(`Conversion failed: ${(e as Error).message}`, 'Invalid input'); }
    },
    what: 'Converts between JSON and YAML text.',
    when: 'You edit Kubernetes or CI configs and need the other form.',
    exampleInput: '{"name":"zeniq","ports":[80,443]}', exampleOutput: 'name: zeniq\nports:\n  - 80\n  - 443\n',
    limitations: 'YAML anchors, custom tags and multiple documents are reduced to one document by the JSON/YAML libraries.',
  }),
  textTool({
    id: 'http-security-headers', name: 'HTTP Security Headers Analyzer', category: 'web-security', subcategory: 'HTTP',
    keywords: ['http', 'headers', 'security', 'hsts', 'csp', 'cors', 'cookie', 'audit'],
    description: 'Paste HTTP response headers and get a security review: missing headers, weak CORS, server banners and cookie flags.',
    run: (ctx) => {
      const raw = ctx.text ?? '';
      if (!raw.trim()) return { output: 'Paste HTTP response headers (one per line) in the Input panel.' };
      const lines = raw.split(/\r?\n/);
      const headers = new Map<string, string[]>();
      for (const l of lines) {
        const m = /^([A-Za-z0-9-]+):\s*(.*)$/.exec(l.trim());
        if (!m) continue;
        const k = m[1].toLowerCase();
        headers.set(k, [...(headers.get(k) || []), m[2]]);
      }
      if (!headers.size) throw new ToolError('No header lines found. Use lines like "Strict-Transport-Security: max-age=31536000".', 'Invalid input');
      const get = (k: string) => headers.get(k)?.join('; ') ?? '';
      const out: string[] = ['Present headers: ' + [...headers.keys()].join(', '), ''];
      const missing: string[] = [];
      for (const [h, why] of Object.entries(SECURITY_HEADERS)) if (!headers.has(h)) missing.push(`${h}: ${why}`);
      out.push('Missing security headers:', ...(missing.length ? missing.map((x) => '  - ' + x) : ['  - none']));
      const findings: string[] = [];
      const hsts = get('strict-transport-security');
      if (hsts) {
        const max = /max-age=(\d+)/i.exec(hsts);
        if (!max) findings.push('HSTS has no max-age.');
        else if (Number(max[1]) < 15552000) findings.push(`HSTS max-age is short (${max[1]} s; 15552000 s = 180 days is common).`);
        if (!/includesubdomains/i.test(hsts)) findings.push('HSTS does not include subdomains.');
      }
      const xcto = get('x-content-type-options');
      if (xcto && xcto.toLowerCase() !== 'nosniff') findings.push(`X-Content-Type-Options is "${xcto}", expected "nosniff".`);
      const xfo = get('x-frame-options');
      if (xfo && !/^(deny|sameorigin)$/i.test(xfo.trim())) findings.push(`X-Frame-Options has weak value "${xfo}".`);
      const acao = get('access-control-allow-origin');
      if (acao === '*' && get('access-control-allow-credentials').toLowerCase() === 'true') findings.push('CORS allows any origin WITH credentials: serious misconfiguration.');
      else if (acao === '*') findings.push('CORS allows any origin (*). Fine only for public data.');
      const server = get('server') + ' ' + get('x-powered-by');
      if (get('server') || get('x-powered-by')) findings.push(`Server technology disclosed: ${server.trim()}`);
      for (const c of headers.get('set-cookie') || []) {
        const name = c.split('=')[0];
        const f: string[] = [];
        if (!/;\s*secure/i.test(c)) f.push('no Secure');
        if (!/;\s*httponly/i.test(c)) f.push('no HttpOnly');
        if (!/;\s*samesite=/i.test(c)) f.push('no SameSite');
        if (f.length) findings.push(`Cookie "${name}": ${f.join(', ')}`);
      }
      out.push('', 'Findings:', ...(findings.length ? findings.map((x) => '  - ' + x) : ['  - no weak header values found by this check']));
      return { output: out.join('\n') };
    },
    what: 'Checks common browser security headers and cookie attributes.',
    when: 'You review a site or API response headers from a lab.',
    exampleInput: 'HTTP/1.1 200 OK\nServer: nginx/1.18\nContent-Type: text/html\nSet-Cookie: session=abc; Path=/',
    exampleOutput: 'Present headers: server, content-type, set-cookie\n\nMissing security headers:\n  - content-security-policy: Restricts which scripts and resources can load.\n  - strict-transport-security: Forces HTTPS for future visits (HSTS).\n  - x-content-type-options: Should be "nosniff" to stop MIME sniffing.\n  - x-frame-options: Blocks framing. Prefer CSP frame-ancestors today.\n  - referrer-policy: Limits URL data sent to other sites.\n  - permissions-policy: Disables browser features (camera, geolocation...).\n  - cross-origin-opener-policy: Isolates the browsing context.\n  - cross-origin-embedder-policy: Requires CORP for cross-origin resources.\n  - cross-origin-resource-policy: Controls who can embed the resource.\n\nFindings:\n  - Server technology disclosed: nginx/1.18\n  - Cookie "session": no Secure, no HttpOnly, no SameSite',
    limitations: 'Header text analysis only. It does not send requests. A missing header may be set by a proxy or CDN.',
  }),
  textTool({
    id: 'csp-analyzer', name: 'Content-Security-Policy Analyzer', category: 'web-security', subcategory: 'HTTP',
    keywords: ['csp', 'content security policy', 'xss', 'headers'],
    description: 'Parse a CSP policy and flag unsafe-inline, unsafe-eval, wildcards, insecure schemes and missing directives.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      const directives = new Map<string, string[]>();
      for (const part of s.split(';')) {
        const toks = part.trim().split(/\s+/).filter(Boolean);
        if (!toks.length) continue;
        directives.set(toks[0].toLowerCase(), toks.slice(1));
      }
      const findings: string[] = [];
      for (const [name, vals] of directives) {
        const v = vals.map((x) => x.toLowerCase());
        if (v.includes("'unsafe-inline'")) findings.push(`${name}: allows 'unsafe-inline' (weakens XSS protection).`);
        if (v.includes("'unsafe-eval'")) findings.push(`${name}: allows 'unsafe-eval' (runs string code).`);
        if (v.includes('*')) findings.push(`${name}: wildcard * allows any host.`);
        if (v.includes('http:')) findings.push(`${name}: allows plain http: sources.`);
        if (v.includes('data:')) findings.push(`${name}: allows data: URLs.`);
        if (name === 'script-src' && v.includes("'unsafe-inline'") && v.includes("'strict-dynamic'")) findings.push('strict-dynamic is present: unsafe-inline is ignored by modern browsers, but old browsers still allow it.');
      }
      if (!directives.has('default-src')) findings.push('No default-src directive: sources are unrestricted unless listed.');
      if (!directives.has('object-src') && !directives.has('default-src')) findings.push('No object-src and no default-src.');
      if (!directives.has('base-uri')) findings.push('No base-uri directive.');
      if (!directives.has('frame-ancestors')) findings.push('No frame-ancestors directive (clickjacking protection).');
      if (!directives.has('script-src') && !directives.has('default-src')) findings.push('No script-src or default-src: scripts are not restricted.');
      const lines = [`Directives (${directives.size}):`];
      for (const [k, v] of directives) lines.push(`  ${k}${v.length ? ' ' + v.join(' ') : ''}`);
      lines.push('', 'Findings:', ...(findings.length ? findings.map((f) => '  - ' + f) : ['  - no common CSP weaknesses found by this check']));
      return { output: lines.join('\n') };
    },
    what: 'Evaluates the directives of a CSP header value.',
    when: 'You assess XSS defenses of a web application.',
    exampleInput: "default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'",
    exampleOutput: 'Directives (3):\n  default-src \'self\'\n  script-src \'self\' \'unsafe-inline\'\n  object-src \'none\'\n\nFindings:\n  - script-src: allows \'unsafe-inline\' (weakens XSS protection).\n  - No base-uri directive.\n  - No frame-ancestors directive (clickjacking protection).',
    limitations: 'A static policy review. Some bypasses depend on the application code and browser behavior.',
  }),
  textTool({
    id: 'cookie-analyze', name: 'Cookie Flag Analyzer', category: 'web-security', subcategory: 'HTTP',
    keywords: ['cookie', 'set-cookie', 'samesite', 'httponly', 'secure', 'session'],
    description: 'Analyze Set-Cookie header values: attributes, expiry, domain, prefix rules and risks.',
    params: [pBool('https', 'Site uses HTTPS', true)],
    run: (ctx) => {
      const s = requireText(ctx).trim();
      const parts = s.split(';').map((p) => p.trim());
      const name = parts[0].split('=')[0] || '(no name)';
      const attrs = parts.slice(1).map((p) => p.toLowerCase());
      const get = (k: string) => parts.slice(1).find((p) => p.toLowerCase().startsWith(k + '='))?.slice(k.length + 1);
      const out = [`Cookie name: ${name}`];
      const findings: string[] = [];
      const secure = attrs.includes('secure'), httpOnly = attrs.includes('httponly');
      if (!secure) findings.push('Missing Secure flag' + (ctx.params.https ? ' (site uses HTTPS).' : '.'));
      if (!httpOnly) findings.push('Missing HttpOnly flag: JavaScript can read this cookie (XSS theft risk).');
      const sameSite = get('samesite');
      if (!sameSite) findings.push('Missing SameSite attribute (browsers default to Lax now).');
      else if (/^none$/i.test(sameSite) && !secure) findings.push('SameSite=None without Secure is rejected by browsers.');
      const maxAge = get('maxage'), expires = get('expires');
      out.push(`Secure: ${secure ? 'yes' : 'no'}   HttpOnly: ${httpOnly ? 'yes' : 'no'}   SameSite: ${sameSite ?? '(not set)'}`);
      if (maxAge !== undefined) out.push(`Max-Age: ${maxAge} s${Number(maxAge) > 31536000 ? ' (more than 1 year)' : ''}`);
      if (expires) out.push(`Expires: ${expires}`);
      if (maxAge === undefined && !expires) out.push('Session cookie (removed when the browser closes).');
      if (/^__(Host|Secure)-/i.test(name)) {
        const prefix = name.startsWith('__Host-') ? '__Host-' : '__Secure-';
        if (!secure) findings.push(`${prefix} cookie without Secure is rejected by browsers.`);
        if (prefix === '__Host-' && (get('domain') || parts[0].split('=')[1] !== '' && get('path') !== '/')) findings.push('__Host- cookie must have Path=/ and no Domain attribute.');
      }
      const domain = get('domain');
      if (domain && domain.startsWith('.')) findings.push(`Domain "${domain}" is shared with all subdomains.`);
      out.push('', 'Findings:', ...(findings.length ? findings.map((f) => '  - ' + f) : ['  - cookie attributes look good']));
      return { output: out.join('\n') };
    },
    what: 'Checks a Set-Cookie header for the main protection flags.',
    when: 'You review session cookie settings during a web test.',
    exampleInput: 'session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax',
    exampleOutput: 'Cookie name: session\nSecure: yes   HttpOnly: yes   SameSite: Lax\nSession cookie (removed when the browser closes).\n\nFindings:\n  - cookie attributes look good',
  }),
  textTool({
    id: 'url-analyze', name: 'URL Analyzer & Parser', category: 'web-security', subcategory: 'URLs',
    keywords: ['url', 'uri', 'parse', 'phishing', 'query', 'host', 'decode'],
    description: 'Break a URL into scheme, credentials, host, port, path, query and fragment. Flag IP hosts, punycode, userinfo tricks, non-standard ports and short links.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      let u: URL;
      try { u = new URL(s.includes('://') ? s : 'http://' + s); } catch { throw new ToolError('Input is not a valid URL.', 'Invalid input', 'Example: https://example.com:8443/path?x=1#top'); }
      const flags: string[] = [];
      const host = u.hostname;
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) flags.push('Host is an IP address.');
      if (/^\[/.test(host)) flags.push('Host is an IPv6 address.');
      if (host.startsWith('xn--') || host.includes('.xn--')) flags.push('Host uses Punycode (possible lookalike domain). Decode with Punycode tool.');
      if (u.username || u.password) flags.push('URL contains userinfo (user:pass@host) - a common phishing trick.');
      if (u.port && u.port !== '80' && u.port !== '443') flags.push(`Non-standard port ${u.port}.`);
      if (u.protocol === 'http:') flags.push('Uses plain HTTP (not encrypted).');
      if (/^(bit\.ly|t\.co|tinyurl\.com|goo\.gl|is\.gd|ow\.ly)$/i.test(host)) flags.push('Known link shortener: the real target is hidden.');
      if (host.split('.').length > 5) flags.push('Many subdomains (used to hide the real domain).');
      if (s.length > 200) flags.push('Very long URL.');
      if (/@/.test(s.slice(0, s.indexOf(host) > 0 ? s.indexOf(host) : s.length)) === false && s.includes('@') && u.username === '' && s.split('/')[2]?.includes('@')) flags.push('An "@" appears before the host.');
      const params = [...u.searchParams.entries()];
      const lines = [`Full (normalized): ${u.href}`, `Scheme: ${u.protocol.replace(':', '')}`, `Username: ${u.username || '(none)'}   Password: ${u.password ? '(present)' : '(none)'}`, `Host: ${u.hostname}   Port: ${u.port || '(default)'}`, `Path: ${u.pathname}`, `Query parameters (${params.length}):${params.length ? '\n' + params.map(([k, v]) => `  ${decodeURIComponentSafe(k)} = ${v}`).join('\n') : ' (none)'}`, `Fragment: ${u.hash || '(none)'}`, '', 'Findings:', ...(flags.length ? flags.map((f) => '  - ' + f) : ['  - no common URL red flags found'])];
      return { output: lines.join('\n') };
    },
    what: 'Parses a URL and points out suspicious parts.',
    when: 'You check a link before opening it.',
    exampleInput: 'https://user@paypal-secure-login.example:8443/account?next=https%3A%2F%2Fevil.example',
    exampleOutput: 'Full (normalized): https://user@paypal-secure-login.example:8443/account?next=https%3A%2F%2Fevil.example\nScheme: https\nUsername: user   Password: (none)\nHost: paypal-secure-login.example   Port: 8443\nPath: /account\nQuery parameters (1):\n  next = https://evil.example\nFragment: (none)\n\nFindings:\n  - URL contains userinfo (user:pass@host) - a common phishing trick.\n  - Non-standard port 8443.',
    limitations: 'Syntax analysis only. It does not open the URL or check domain age or reputation.',
  }),
];

function decodeURIComponentSafe(s: string): string { try { return decodeURIComponent(s); } catch { return s; } }
