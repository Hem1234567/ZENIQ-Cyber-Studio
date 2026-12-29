import { textTool, pBool } from '../../registry/helpers';
import { type ToolDef } from '../../registry/types';
import { parse as parseYaml } from 'yaml';

interface SecretPattern { name: string; re: RegExp; severity: 'high' | 'medium' | 'low'; }

const SECRET_PATTERNS: SecretPattern[] = [
  { name: 'AWS access key ID', re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b/g, severity: 'high' },
  { name: 'AWS secret access key assignment', re: /aws_secret_access_key\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}["']?/gi, severity: 'high' },
  { name: 'Private key block', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, severity: 'high' },
  { name: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g, severity: 'high' },
  { name: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{60,}\b/g, severity: 'high' },
  { name: 'Slack token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, severity: 'high' },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g, severity: 'high' },
  { name: 'Stripe live secret key', re: /\bsk_live_[0-9A-Za-z]{16,}\b/g, severity: 'high' },
  { name: 'Stripe live publishable key', re: /\bpk_live_[0-9A-Za-z]{16,}\b/g, severity: 'medium' },
  { name: 'Twilio API key', re: /\bSK[0-9a-fA-F]{32}\b/g, severity: 'medium' },
  { name: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, severity: 'high' },
  { name: 'npm access token', re: /\bnpm_[A-Za-z0-9]{36}\b/g, severity: 'high' },
  { name: 'JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, severity: 'medium' },
  { name: 'Basic auth in URL', re: /\b(?:https?|ftp):\/\/[^/\s:@]+:[^/\s@]+@[^\s/]+/g, severity: 'high' },
  { name: 'Generic secret assignment', re: /\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b\s*[=:]\s*["']?([^\s"'#;]{6,})["']?/gi, severity: 'medium' },
  { name: 'Connection string with password', re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^:\s]+:[^@\s]+@/gi, severity: 'high' },
];

function mask(v: string): string {
  if (v.length <= 8) return v[0] + '***';
  return v.slice(0, 4) + '...' + v.slice(-3) + ` (${v.length} chars)`;
}

export const devsecopsTools: ToolDef[] = [
  textTool({
    id: 'secret-scanner', name: 'Secret Scanner', category: 'devsecops', subcategory: 'Secrets',
    keywords: ['secret', 'leak', 'api key', 'token', 'aws', 'password', 'gitleaks', 'scan'],
    description: 'Scan text (source code, config, logs) for hard-coded secrets: AWS keys, private keys, GitHub/Slack/Stripe/Google tokens, JWTs, connection strings and generic password assignments.',
    run: (ctx) => {
      const text = ctx.text ?? '';
      if (!text.trim()) return { output: 'Paste code, config or log text in the Input panel.' };
      const lines = text.split(/\r?\n/);
      const findings: string[] = [];
      const seen = new Set<string>();
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (line.length > 5000) continue;
        for (const p of SECRET_PATTERNS) {
          p.re.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = p.re.exec(line))) {
            const value = m[1] || m[0];
            const key = `${p.name}:${value}`;
            if (seen.has(key)) continue;
            seen.add(key);
            if (/^(true|false|null|none|undefined|example|changeme\*?|placeholder|xxxx+|\$\{.*\}|<.*>|\*+|0+)$/i.test(value.trim()) && p.name === 'Generic secret assignment') continue;
            findings.push(`line ${i + 1}  [${p.severity.toUpperCase()}]  ${p.name}: ${mask(value)}`);
            if (findings.length >= 200) break;
          }
        }
        if (findings.length >= 200) break;
      }
      if (!findings.length) return { output: 'No secrets matched the built-in patterns.' };
      const high = findings.filter((f) => f.includes('[HIGH]')).length;
      return { output: `Potential secrets found: ${findings.length} (high severity: ${high})\n\n${findings.join('\n')}\n\nValues are masked. Rotate any real credential that appears here. Patterns can produce false positives.`, meta: { Findings: String(findings.length) } };
    },
    what: 'Finds common credential patterns in text and masks the values.',
    when: 'You do a pre-commit review or inspect a config file for leaked secrets.',
    input: 'Source code, config or log text in the Input panel.',
    exampleInput: 'AWS_KEY=AKIAIOSFODNN7EXAMPLE\nDB_URL=postgres://admin:secret123@db.internal:5432/app',
    exampleOutput: 'Potential secrets found: 2 (high severity: 2)\n\nline 1  [HIGH]  AWS access key ID: AKIA...PLE (20 chars)\nline 2  [HIGH]  Connection string with password: post...23@ (27 chars)\n\nValues are masked. Rotate any real credential that appears here. Patterns can produce false positives.',
    limitations: 'Regex patterns only. It cannot find every secret format, and generic matches can be false positives. It does not check git history (feed it the diff text).',
    related: ['env-audit', 'ioc-extract', 'hash-identify'],
  }),
  textTool({
    id: 'dockerfile-lint', name: 'Dockerfile Linter', category: 'devsecops', subcategory: 'Containers',
    keywords: ['docker', 'dockerfile', 'container', 'lint', 'security', 'root'],
    description: 'Review a Dockerfile for common security and quality issues: root user, latest tags, secrets in ENV/ARG, curl | sh, ADD, missing HEALTHCHECK and version pinning.',
    run: (ctx) => {
      const s = ctx.text ?? '';
      if (!/^\s*(FROM|RUN|CMD|ENTRYPOINT|COPY|ADD|ENV|ARG|EXPOSE|WORKDIR|USER)\b/im.test(s)) return { output: 'Paste a Dockerfile in the Input panel.' };
      const lines = s.split(/\r?\n/);
      const logical: { text: string; line: number }[] = [];
      let buf = '', start = 0;
      lines.forEach((l, i) => {
        const t = l.trim();
        if (!t || t.startsWith('#')) return;
        if (!buf) start = i + 1;
        if (t.endsWith('\\')) { buf += t.slice(0, -1) + ' '; return; }
        logical.push({ text: buf + t, line: start }); buf = '';
      });
      if (buf) logical.push({ text: buf, line: start });
      const findings: { line: number; sev: string; msg: string }[] = [];
      const stages = logical.filter((l) => /^FROM\s/i.test(l.text));
      if (!stages.length) findings.push({ line: 1, sev: 'HIGH', msg: 'No FROM instruction found.' });
      const finalStage = stages.length ? stages[stages.length - 1] : null;
      for (const st of stages) {
        if (/FROM\s+\S+:latest\b/i.test(st.text)) findings.push({ line: st.line, sev: 'LOW', msg: 'Base image uses the mutable :latest tag.' });
        if (/FROM\s+\S+(?<!@sha256:[0-9a-f]+)$/i.test(st.text) && !/@sha256:/.test(st.text)) findings.push({ line: st.line, sev: 'LOW', msg: 'Base image is not pinned by digest (@sha256:...).' });
        if (/FROM\s+scratch/i.test(st.text)) continue;
      }
      const hasUser = logical.some((l) => /^USER\s+(?!root\b|0\b)/i.test(l.text));
      if (finalStage && !hasUser) findings.push({ line: finalStage.line, sev: 'HIGH', msg: 'Final stage has no non-root USER instruction (container runs as root).' });
      let finalUserLine = 0;
      for (const l of logical) {
        const t = l.text;
        if (/^USER\s+(root|0)\b/i.test(t)) findings.push({ line: l.line, sev: 'HIGH', msg: 'USER is set to root.' });
        if (/^USER\s+/i.test(t)) finalUserLine = l.line;
        if (/^ADD\s+/i.test(t) && !/\.(tar|gz|tgz|bz2|xz|zip)\b/i.test(t)) findings.push({ line: l.line, sev: 'MEDIUM', msg: 'ADD is used for local files. Use COPY (ADD can fetch URLs and auto-extract).' });
        if (/(curl|wget)[^|]*\|\s*(sh|bash)\b/i.test(t)) findings.push({ line: l.line, sev: 'HIGH', msg: 'Downloads a script and pipes it to a shell (curl | sh).' });
        if (/^(ENV|ARG)\s+.*(PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)\s*[= ]/i.test(t)) findings.push({ line: l.line, sev: 'HIGH', msg: 'Possible secret in ENV/ARG (baked into image layers). Use build secrets or runtime injection.' });
        if (/^(RUN|ENV|WORKDIR|USER).*\s\/\/[^/]*:[^/@]+@/i.test(t)) findings.push({ line: l.line, sev: 'HIGH', msg: 'Credentials in a URL inside the Dockerfile.' });
        if (/^RUN\s+.*apt-get\s+install(?![^\n]*--no-install-recommends)/i.test(t)) findings.push({ line: l.line, sev: 'LOW', msg: 'apt-get install without --no-install-recommends.' });
        if (/^RUN\s+.*apt-get\s+(update|install)(?![^\n]*rm\s+-rf\s+\/var\/lib\/apt\/lists)/i.test(t)) findings.push({ line: l.line, sev: 'LOW', msg: 'apt lists are not cleaned in the same RUN layer.' });
        if (/^EXPOSE\s+.*\b22\b/.test(t)) findings.push({ line: l.line, sev: 'MEDIUM', msg: 'SSH port 22 is exposed.' });
        if (/^RUN\s+(sudo\s+)?chmod\s+(777|666|a\+w)/i.test(t)) findings.push({ line: l.line, sev: 'MEDIUM', msg: 'World-writeable permissions (chmod 777/666).' });
        if (/^RUN\s+.*--no-check-certificate|^RUN\s+.*verify_ssl\s*=\s*false|^RUN\s+.*pip\s+install.*--trusted-host/i.test(t)) findings.push({ line: l.line, sev: 'HIGH', msg: 'TLS certificate verification is disabled.' });
      }
      if (finalStage && !logical.some((l) => /^HEALTHCHECK\s/i.test(l.text))) findings.push({ line: finalStage.line, sev: 'LOW', msg: 'No HEALTHCHECK instruction.' });
      if (logical.some((l) => /^COPY\s+\.\s+\./.test(l.text)) && !logical.some((l) => /^\.dockerignore$/i.test(l.text))) findings.push({ line: 1, sev: 'LOW', msg: 'COPY . . used: make sure a .dockerignore file exists so .git and .env are not copied.' });
      findings.sort((a, b) => a.line - b.line);
      const score = findings.reduce((s2, f) => s2 + (f.sev === 'HIGH' ? 3 : f.sev === 'MEDIUM' ? 2 : 1), 0);
      return { output: [`Dockerfile Linter`, `Instructions: ${logical.length}   Stages: ${stages.length}`, '', findings.length ? `Findings (${findings.length}):` : 'No common issues found.', ...findings.map((f) => `  line ${f.line}  [${f.sev}]  ${f.msg}`), '', `Risk score: ${score} (${score >= 9 ? 'HIGH' : score >= 4 ? 'MEDIUM' : score > 0 ? 'LOW' : 'NONE'})`].join('\n') };
    },
    what: 'Checks a Dockerfile against common container security rules.',
    when: 'You review a container build before you commit or deploy it.',
    input: 'Dockerfile text in the Input panel.',
    exampleInput: 'FROM ubuntu:latest\nRUN apt-get update && apt-get install -y curl\nENV API_KEY=supersecret123\nCOPY . .\nCMD ["node","app.js"]',
    exampleOutput: 'Dockerfile Linter\nInstructions: 5   Stages: 1\n\nFindings (8):\n  line 1  [LOW]  Base image uses the mutable :latest tag.\n  line 1  [LOW]  Base image is not pinned by digest (@sha256:...).\n  line 1  [HIGH]  Final stage has no non-root USER instruction (container runs as root).\n  line 1  [LOW]  No HEALTHCHECK instruction.\n  line 1  [LOW]  COPY . . used: make sure a .dockerignore file exists so .git and .env are not copied.\n  line 2  [LOW]  apt-get install without --no-install-recommends.\n  line 2  [LOW]  apt lists are not cleaned in the same RUN layer.\n  line 3  [HIGH]  Possible secret in ENV/ARG (baked into image layers). Use build secrets or runtime injection.\n\nRisk score: 12 (HIGH)',
    limitations: 'Static text checks only. It does not build the image or scan packages for vulnerabilities.',
  }),
  textTool({
    id: 'k8s-yaml-check', name: 'Kubernetes YAML Security Check', category: 'devsecops', subcategory: 'Kubernetes',
    keywords: ['kubernetes', 'k8s', 'yaml', 'pod', 'securityContext', 'privileged', 'manifest'],
    description: 'Parse Kubernetes manifests (multi-document YAML) and check Pod/Deployment/StatefulSet/DaemonSet/Job specs for risky settings.',
    run: (ctx) => {
      const s = ctx.text ?? '';
      if (!s.trim()) return { output: 'Paste Kubernetes YAML in the Input panel.' };
      let docs: any[];
      try { docs = s.split(/^---\s*$/m).map((d) => parseYaml(d)).filter(Boolean); }
      catch (e) { return { output: `YAML parse error: ${(e as Error).message}` }; }
      const lines: string[] = [`Documents: ${docs.length}`];
      const findings: string[] = [];
      let workloadCount = 0;
      docs.forEach((d, di) => {
        const kind = d.kind ?? '?';
        const name = d.metadata?.name ?? `doc ${di + 1}`;
        const podSpec = d.spec?.template?.spec ?? (kind === 'Pod' ? d.spec : d.spec?.jobTemplate?.spec?.template?.spec);
        lines.push(`- ${kind}/${name}`);
        if (!podSpec) return;
        workloadCount++;
        const tag = `${kind}/${name}`;
        const psc = podSpec.securityContext || {};
        const add = (sev: string, msg: string) => findings.push(`  [${sev}] ${tag}: ${msg}`);
        if (psc.hostNetwork) add('HIGH', 'hostNetwork is true (pod shares the node network).');
        if (psc.hostPID) add('HIGH', 'hostPID is true (pod can see host processes).');
        if (psc.hostIPC) add('HIGH', 'hostIPC is true (pod shares host IPC).');
        if (podSpec.hostAliases?.length) add('LOW', 'hostAliases override host names.');
        const volumes = podSpec.volumes || [];
        for (const v of volumes) {
          if (v.hostPath) add('HIGH', `hostPath volume "${v.name}" mounts ${v.hostPath.path} from the node.`);
          if (v.secret) add('LOW', `secret volume "${v.name}" (check file permissions).`);
        }
        for (const c of [...(podSpec.containers || []), ...(podSpec.initContainers || [])]) {
          const cname = c.name ?? 'container';
          const sc = c.securityContext || {};
          if (sc.privileged) add('HIGH', `container ${cname} is privileged.`);
          if (sc.allowPrivilegeEscalation !== false) add('MEDIUM', `container ${cname} does not set allowPrivilegeEscalation: false.`);
          if (sc.runAsUser === 0 || psc.runAsUser === 0) add('HIGH', `runs as UID 0 (root).`);
          if (sc.readOnlyRootFilesystem !== true) add('LOW', `container ${cname} has a writeable root filesystem.`);
          if (c.capabilities?.add?.some((x: string) => ['ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE', 'SYS_MODULE'].includes(String(x).toUpperCase()))) add('HIGH', `container ${cname} adds dangerous capabilities: ${c.capabilities.add.join(', ')}.`);
          if (!c.resources?.limits && !c.resources?.requests) add('LOW', `container ${cname} has no resource requests/limits.`);
          if (sc.seccompProfile?.type !== 'RuntimeDefault' && sc.seccompProfile?.type !== 'Localhost' && psc.seccompProfile?.type !== 'RuntimeDefault') add('LOW', `container ${cname} does not set seccompProfile RuntimeDefault.`);
          const image = String(c.image ?? '');
          if (/:latest$/.test(image) || (image && !/:/.test(image.split('/').pop() || '') && !image.includes('@sha256:'))) add('MEDIUM', `image "${image}" uses a mutable tag (latest or no tag).`);
          if (/@sha256:/.test(image)) lines.push(`    (${cname}: image pinned by digest)`);
          for (const env of c.env || []) if (/PASSWORD|SECRET|TOKEN|KEY/i.test(env.name || '') && env.value && !env.valueFrom) add('MEDIUM', `secret-like env ${env.name} is hard-coded in the manifest.`);
          for (const port of c.ports || []) if (port.hostPort) add('MEDIUM', `container ${cname} binds hostPort ${port.hostPort}.`);
        }
        if (d.spec?.hostNetwork && kind !== 'Pod') add('HIGH', 'hostNetwork is true.');
      });
      lines.push('', `Workloads checked: ${workloadCount}`);
      if (!workloadCount) lines.push('No Pod template found. Supported: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob.');
      lines.push('', findings.length ? `Findings (${findings.length}):\n${findings.join('\n')}` : 'No common risky settings found.');
      return { output: lines.join('\n') };
    },
    what: 'Checks pod specs in Kubernetes YAML for common hardening gaps.',
    when: 'You review manifests before you apply them to a cluster.',
    input: 'Kubernetes YAML text (multiple documents separated by ---).',
    exampleInput: 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: web\nspec:\n  containers:\n    - name: nginx\n      image: nginx:latest\n      securityContext:\n        privileged: true',
    exampleOutput: 'Documents: 1\n- Pod/web\n\nWorkloads checked: 1\n\nFindings (6):\n  [HIGH] Pod/web: container nginx is privileged.\n  [MEDIUM] Pod/web: container nginx does not set allowPrivilegeEscalation: false.\n  [LOW] Pod/web: container nginx has a writeable root filesystem.\n  [LOW] Pod/web: container nginx has no resource requests/limits.\n  [LOW] Pod/web: container nginx does not set seccompProfile RuntimeDefault.\n  [MEDIUM] Pod/web: image "nginx:latest" uses a mutable tag (latest or no tag).',
    limitations: 'Heuristic checks on a subset of Kubernetes fields. It does not validate the schema against a cluster or check RBAC, NetworkPolicy or admission controllers.',
  }),
  textTool({
    id: 'env-audit', name: '.env File Auditor', category: 'devsecops', subcategory: 'Secrets',
    keywords: ['env', 'dotenv', 'config', 'secrets', 'audit'],
    description: 'Audit a .env file: list key names (values masked), flag secrets, empty values, debug modes and localhost endpoints.',
    params: [pBool('showValues', 'Show values (off by default)', false)],
    run: (ctx) => {
      const s = ctx.text ?? '';
      if (!s.trim()) return { output: 'Paste .env content in the Input panel.' };
      const lines = s.split(/\r?\n/);
      const out: string[] = [];
      const findings: string[] = [];
      let count = 0;
      lines.forEach((l, i) => {
        const t = l.trim();
        if (!t || t.startsWith('#')) return;
        const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(t);
        if (!m) { findings.push(`line ${i + 1}: not a KEY=VALUE line`); return; }
        count++;
        const key = m[1]; const raw = m[2].trim();
        const value = raw.replace(/^(['"])(.*)\1$/, '$2');
        const sensitive = /(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY|AUTH)/i.test(key);
        const placeholder = /^(|changeme|change-me|todo|xxx+|your[_-].*|example.*|placeholder|none|null|false|true|\*+)$/i.test(value);
        out.push(`${key.padEnd(32)} = ${ctx.params.showValues ? value : (value ? value.slice(0, 2) + '***' : '(empty)')}${sensitive && !placeholder ? '  [secret]' : ''}`);
        if (sensitive && !placeholder && value.length < 12) findings.push(`line ${i + 1}: ${key} looks short for a secret (${value.length} chars).`);
        if (sensitive && placeholder && value !== '') findings.push(`line ${i + 1}: ${key} still has a placeholder value "${value}".`);
        if (value === '' && sensitive) findings.push(`line ${i + 1}: ${key} is empty.`);
        if (/^(true|1)$/i.test(value) && /(DEBUG|VERBOSE|TRACE)/i.test(key)) findings.push(`line ${i + 1}: ${key}=${value} enables debug output.`);
        if (/(DB|DATABASE|REDIS|MONGO).*(HOST|URL|URI)/i.test(key) && /(localhost|127\.0\.0\.1)/i.test(value)) findings.push(`line ${i + 1}: ${key} points to localhost.`);
        if (/(NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)\s*=\s*0/.test(t) || /(TLS_VERIFY|SSL_VERIFY)\s*=\s*(false|0)/i.test(t)) findings.push(`line ${i + 1}: ${key} disables TLS verification.`);
      });
      return { output: [`Variables: ${count}`, '', ...out, '', 'Findings:', ...(findings.length ? findings.map((f) => '  - ' + f) : ['  - no issues found'])].join('\n') };
    },
    what: 'Lists .env keys and flags weak or risky configuration values.',
    when: 'You review local configuration before a release or a commit.',
    input: '.env file text in the Input panel. Values are masked unless you enable Show values.',
    exampleInput: 'DEBUG=true\nDB_HOST=localhost\nAPI_KEY=changeme\nJWT_SECRET=short',
    exampleOutput: 'Variables: 4\n\nDEBUG                            = tr***\nDB_HOST                          = lo***\nAPI_KEY                          = ch***\nJWT_SECRET                       = sh***  [secret]\n\nFindings:\n  - line 1: DEBUG=true enables debug output.\n  - line 2: DB_HOST points to localhost.\n  - line 3: API_KEY still has a placeholder value "changeme".\n  - line 4: JWT_SECRET looks short for a secret (5 chars).',
    limitations: 'Structure checks only. It cannot tell if a secret value is valid or already leaked.',
  }),
  textTool({
    id: 'lockfile-audit', name: 'package-lock Dependency Audit (offline)', category: 'devsecops', subcategory: 'Supply chain',
    keywords: ['sbom', 'package-lock', 'npm', 'dependencies', 'supply chain', 'audit'],
    description: 'Summarize a package-lock.json v2/v3 file: package count, direct vs transitive, license summary and packages with no integrity hash or non-registry sources. No network calls.',
    run: (ctx) => {
      let lock: any;
      try { lock = JSON.parse(ctx.text ?? ''); } catch (e) { return { output: `Invalid JSON: ${(e as Error).message}` }; }
      const pkgs: Record<string, any> = lock.packages;
      if (!pkgs || typeof pkgs !== 'object') return { output: 'Not a lockfileVersion 2/3 package-lock.json (no "packages" object).' };
      const entries = Object.entries(pkgs).filter(([k]) => k !== '');
      const direct = new Set<string>();
      const root = pkgs[''] || {};
      for (const d of Object.keys(root.dependencies || {})) direct.add(d);
      for (const d of Object.keys(root.devDependencies || {})) direct.add(d);
      for (const d of Object.keys(root.optionalDependencies || {})) direct.add(d);
      const licenses = new Map<string, number>();
      const noIntegrity: string[] = [];
      const nonRegistry: string[] = [];
      const gitOrFile: string[] = [];
      for (const [k, v] of entries) {
        const name = v.name || k.replace(/^node_modules\//, '').split('node_modules/').pop() || k;
        const lic = v.license ? String(v.license) : '(none)';
        licenses.set(lic, (licenses.get(lic) || 0) + 1);
        if (v.resolved && !/^https:\/\/registry\.npmjs\.org\//.test(v.resolved)) nonRegistry.push(`${name}: ${v.resolved}`);
        if (v.resolved && /^(git\+|git:|file:|link:)/.test(v.resolved)) gitOrFile.push(`${name}: ${v.resolved}`);
        if (!v.link && !v.integrity) noIntegrity.push(`${name}@${v.version ?? '?'}`);
      }
      const lines = [
        'Offline lockfile audit (no vulnerability database lookup)',
        `Lockfile version: ${lock.lockfileVersion}   Name: ${lock.name ?? '?'}   Version: ${lock.version ?? '?'}`,
        `Packages in lock: ${entries.length}   Direct dependencies: ${direct.size}`,
        '', 'License summary:',
        ...[...licenses.entries()].sort((a, b) => b[1] - a[1]).map(([l, n]) => `  ${String(n).padStart(5)}  ${l}`),
      ];
      const flags: string[] = [];
      if (noIntegrity.length) flags.push(`Packages without integrity hash: ${noIntegrity.length} (example: ${noIntegrity.slice(0, 5).join(', ')})`);
      if (nonRegistry.length) flags.push(`Packages from non-default registry/resolved URL: ${nonRegistry.length} (${nonRegistry.slice(0, 5).join('; ')})`);
      if (gitOrFile.length) flags.push(`Packages from git/file sources: ${gitOrFile.length} (${gitOrFile.slice(0, 5).join('; ')})`);
      const copyleft = [...licenses.entries()].filter(([l]) => /GPL|AGPL|SSPL|EUPL|CPAL/i.test(l)).reduce((s, [, n]) => s + n, 0);
      if (copyleft) flags.push(`${copyleft} package(s) with copyleft-type licenses (GPL/AGPL/SSPL...) - review license policy.`);
      if ((licenses.get('(none)') || 0) > 0) flags.push(`${licenses.get('(none)')} package(s) without a license field in the lockfile.`);
      lines.push('', 'Flagged items:', ...(flags.length ? flags.map((f) => '  - ' + f) : ['  - no integrity or source anomalies found']), '', 'Note: this does not check for known vulnerabilities. Use "npm audit" or an SCA tool with a vulnerability database for that.');
      return { output: lines.join('\n') };
    },
    what: 'Analyzes package-lock.json content for dependency facts and supply-chain anomalies.',
    when: 'You need an offline SBOM-like summary of an npm project.',
    input: 'The text of package-lock.json in the Input panel.',
    exampleInput: '{"name":"demo","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"demo","version":"1.0.0","dependencies":{"left-pad":"^1.3.0"}},"node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz","integrity":"sha512-x","license":"WTFPL"}}}',
    exampleOutput: 'Offline lockfile audit (no vulnerability database lookup)\nLockfile version: 3   Name: demo   Version: 1.0.0\nPackages in lock: 1   Direct dependencies: 1\n\nLicense summary:\n      1  WTFPL\n\nFlagged items:\n  - no integrity or source anomalies found\n\nNote: this does not check for known vulnerabilities. Use "npm audit" or an SCA tool with a vulnerability database for that.',
    limitations: 'No vulnerability data (offline). Supports lockfileVersion 2/3 "packages" format only.',
  }),
];
