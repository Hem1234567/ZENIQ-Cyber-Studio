import { textTool } from '../../registry/helpers';
import { ToolError, requireFile, type ToolDef } from '../../registry/types';
import { parseZipDirectory, zipList, isUnsafePath } from '../../lib/archive';
import { utf8Decode } from '../../lib/codecs';
import { shannonEntropy } from '../../lib/analysis';

async function extractParts(bytes: Uint8Array, names: string[]): Promise<Record<string, Uint8Array>> {
  const { unzipSync } = await import('fflate');
  try {
    return unzipSync(bytes, { filter: (f) => names.some((n) => f.name === n || (n.endsWith('/') && f.name.startsWith(n))) && f.originalSize < 64 * 1024 * 1024 });
  } catch { return {}; }
}

function bytecodeStrings(b: Uint8Array): string[] {
  const out: string[] = [];
  let cur = '';
  for (let i = 0; i < b.length && i < 4 * 1024 * 1024; i++) {
    const c = b[i];
    if (c >= 0x20 && c < 0x7f) cur += String.fromCharCode(c);
    else { if (cur.length >= 4) out.push(cur); cur = ''; }
  }
  if (cur.length >= 4) out.push(cur);
  return out;
}

export const mobileAnalysisTools: ToolDef[] = [
  textTool({
    id: 'apk-inspect', name: 'APK Package Inspector', category: 'mobile-analysis', subcategory: 'Android',
    keywords: ['apk', 'android', 'manifest', 'dex', 'permissions', 'mobile'],
    description: 'Inspect an Android APK: entries, DEX files, native libraries, signature files, manifest strings, permissions and risky indicators.',
    fileInput: true, accept: ['.apk'],
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const entries = parseZipDirectory(bytes);
      const names = entries.map((e) => e.name);
      if (!names.includes('AndroidManifest.xml') && !names.some((n) => n.endsWith('.dex'))) throw new ToolError('This ZIP does not look like an APK (no AndroidManifest.xml or classes.dex).', 'Invalid file');
      const lines: string[] = ['APK Package Inspector', `File: ${ctx.fileName ?? '(unnamed)'}  size=${bytes.length} bytes  entropy=${shannonEntropy(bytes.subarray(0, 65536)).toFixed(3)}`, `Entries: ${entries.length}`];
      const dex = names.filter((n) => /^classes\d*\.dex$/.test(n));
      const libs = names.filter((n) => n.startsWith('lib/'));
      const meta = names.filter((n) => n.startsWith('META-INF/') && /\.(RSA|DSA|EC|SF|MF)$/i.test(n));
      const assets = names.filter((n) => n.startsWith('assets/'));
      const unsafe = names.filter(isUnsafePath);
      lines.push('', `DEX files: ${dex.length ? dex.join(', ') : 'none'}`, `Native libraries: ${libs.length ? libs.join(', ') : 'none'}`, `Assets: ${assets.length ? assets.slice(0, 20).join(', ') + (assets.length > 20 ? ' ...' : '') : 'none'}`, `Signature files: ${meta.length ? meta.join(', ') : 'none (unsigned or v2+ only)'}`);
      const dexNames = new Set<string>();
      if (dex.length) {
        const parts = await extractParts(bytes, dex);
        for (const n of dex) for (const s of bytecodeStrings(parts[n] ?? new Uint8Array())) if (/^L[\w/$]+;$/.test(s)) dexNames.add(s);
      }
      const commonPerms = ['SEND_SMS', 'READ_SMS', 'RECEIVE_SMS', 'READ_CONTACTS', 'READ_CALL_LOG', 'CAMERA', 'RECORD_AUDIO', 'ACCESS_FINE_LOCATION', 'ACCESS_BACKGROUND_LOCATION', 'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE', 'MANAGE_EXTERNAL_STORAGE', 'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES', 'QUERY_ALL_PACKAGES', 'READ_PHONE_STATE', 'BIND_ACCESSIBILITY_SERVICE', 'BIND_DEVICE_ADMIN', 'RECEIVE_BOOT_COMPLETED', 'INTERNET', 'USE_BIOMETRIC'];
      const allStrings = [...dexNames, ...names];
      const found: string[] = [];
      for (const n of dex.length ? Object.values(await extractParts(bytes, dex)) : []) {
        const txt = new TextDecoder('latin1').decode(n.subarray(0, Math.min(n.length, 4 * 1024 * 1024)));
        for (const p of commonPerms) if (txt.includes('android.permission.' + p) && !found.includes(p)) found.push(p);
      }
      const risky = new Set(['SEND_SMS', 'READ_SMS', 'RECEIVE_SMS', 'REQUEST_INSTALL_PACKAGES', 'SYSTEM_ALERT_WINDOW', 'BIND_ACCESSIBILITY_SERVICE', 'BIND_DEVICE_ADMIN', 'MANAGE_EXTERNAL_STORAGE', 'RECORD_AUDIO', 'ACCESS_BACKGROUND_LOCATION']);
      if (found.length) {
        lines.push('', 'Permissions found in DEX strings:');
        for (const p of found) lines.push(`  - ${p}${risky.has(p) ? '  [high impact]' : ''}`);
      } else lines.push('', 'No permission strings found in plain DEX text. Binary AndroidManifest.xml permissions are not decoded here.');
      lines.push('', `Classes referenced in DEX (sample): ${dexNames.size}`);
      [...dexNames].slice(0, 40).forEach((c) => lines.push('  ' + c.slice(0, 120)));
      const flags: string[] = [];
      if (unsafe.length) flags.push(`UNSAFE entry paths: ${unsafe.join(', ')}`);
      if (allStrings.some((s) => /https?:\/\//.test(s))) flags.push('URLs are present in plain strings (use Strings Extractor on DEX for details).');
      if (names.some((n) => /^assets\/.*\.(apk|dex|jar|so)$/i.test(n))) flags.push('Embedded executable files found in assets/.');
      if (!meta.length) flags.push('No v1 signature files (JAR signing). APK may use only v2/v3 signing or be unsigned.');
      lines.push('', 'Findings:', ...(flags.length ? flags.map((f) => '  - ' + f) : ['  - no package-level red flags found']));
      return { output: lines.join('\n') };
    },
    what: 'Summarizes the structure of an Android package and finds permissions in DEX strings.',
    when: 'You triage an APK statically before you install or run it.',
    input: 'An .apk file.',
    exampleInput: '', exampleOutput: '(attach an APK file)',
    errors: 'ZIP files without AndroidManifest.xml or classes.dex are rejected.',
    limitations: 'Permissions are found by searching DEX text; binary AndroidManifest.xml (AXML) is not decoded. Code is not decompiled and no app is executed. Certificate details are not verified.',
  }),
  textTool({
    id: 'ipa-inspect', name: 'IPA Package Inspector', category: 'mobile-analysis', subcategory: 'iOS',
    keywords: ['ipa', 'ios', 'iphone', 'app', 'plist', 'mobile', 'provision'],
    description: 'Inspect an iOS IPA: app bundle name, Info.plist values (plain XML), frameworks, extensions, provisioning profile presence and risky keys.',
    fileInput: true, accept: ['.ipa'],
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const entries = parseZipDirectory(bytes);
      const names = entries.map((e) => e.name);
      const appInfo = names.find((n) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(n));
      if (!names.some((n) => n.startsWith('Payload/')) || !appInfo) throw new ToolError('This ZIP is not a valid IPA: Payload/<name>.app/Info.plist not found.', 'Invalid file');
      const appName = appInfo.split('/')[1];
      const lines = ['IPA Package Inspector', `File: ${ctx.fileName ?? '(unnamed)'}  size=${bytes.length} bytes`, `App bundle: ${appName}`, `Entries: ${entries.length}`];
      const frameworks = names.filter((n) => /^Payload\/[^/]+\.app\/Frameworks\/[^/]+\/$/.test(n));
      const extensions = names.filter((n) => /^Payload\/[^/]+\.app\/PlugIns\/[^/]+\.appex\/$/.test(n));
      const profile = names.find((n) => n.endsWith('.mobileprovision'));
      const parts = await extractParts(bytes, [appInfo]);
      const xml = utf8Decode(parts[appInfo] ?? new Uint8Array());
      let plist: Record<string, any> = {};
      if (xml.startsWith('bplist')) lines.push('', 'Info.plist is binary format (bplist). Showing package facts only.');
      else {
        const grab = (key: string) => { const m = new RegExp(`<key>${key}</key>\\s*<string>([^<]*)</string>`).exec(xml); return m ? m[1] : ''; };
        plist = { bundleId: grab('CFBundleIdentifier'), version: grab('CFBundleShortVersionString'), build: grab('CFBundleVersion'), minOS: grab('MinimumOSVersion'), exec: grab('CFBundleExecutable') };
        lines.push('', `Bundle ID: ${plist.bundleId || '(not found)'}`, `Version: ${plist.version || '?'} (build ${plist.build || '?'})`, `Minimum iOS: ${plist.minOS || '?'}`, `Executable: ${plist.exec || '?'}`);
        const ats = /NSAppTransportSecurity/.test(xml);
        const allowArbitrary = /NSAllowsArbitraryLoads<\/key>\s*<true\/>/.test(xml);
        const schemes = Array.from(new Set(xml.match(/<key>CFBundleURLSchemes<\/key>[\s\S]*?<\/array>/g)?.flatMap((b) => Array.from(b.matchAll(/<string>([^<]+)<\/string>/g), (m) => m[1])) || []));
        if (schemes.length) lines.push(`URL schemes: ${schemes.join(', ')}`);
        lines.push('', 'Findings:');
        if (allowArbitrary) lines.push('  - NSAllowsArbitraryLoads is true: App Transport Security is disabled (cleartext HTTP allowed).');
        else if (ats) lines.push('  - Custom App Transport Security settings present.');
        if (/UIFileSharingEnabled<\/key>\s*<true\/>/.test(xml)) lines.push('  - UIFileSharingEnabled is true.');
        if (/get-task-allow<\/key>\s*<true\/>/.test(xml)) lines.push('  - get-task-allow is true (debug build / debuggable).');
        if (!allowArbitrary && !/UIFileSharingEnabled<\/key>\s*<true\/>/.test(xml)) lines.push('  - no common Info.plist risk flags found');
      }
      lines.push('', `Frameworks: ${frameworks.length ? frameworks.map((f) => f.split('/').slice(-2, -1)[0]).join(', ') : 'none'}`, `App extensions: ${extensions.length ? extensions.map((f) => f.split('/').slice(-2, -1)[0]).join(', ') : 'none'}`, `Provisioning profile in archive: ${profile ?? 'not found (embedded.mobileprovision inside the .app is checked separately)'}`);
      const binary = names.find((n) => /^Payload\/[^/]+\.app\/[^/]+$/.test(n) && !n.endsWith('/'));
      if (binary) {
        const e = entries.find((x) => x.name === binary);
        lines.push(`Main binary entry: ${binary} (${e?.uncompSize ?? '?'} bytes)`);
        const bParts = await extractParts(bytes, [binary]);
        const bin = bParts[binary];
        if (bin && bin.length >= 4) {
          const magic = (bin[0] << 24 | bin[1] << 16 | bin[2] << 8 | bin[3]) >>> 0;
          lines.push(`Main binary magic: 0x${magic.toString(16).padStart(8, '0')}${magic === 0xcafebabe || magic === 0xbebafeca ? ' (fat/universal binary)' : magic === 0xfeedfacf || magic === 0xcffaedfe ? ' (64-bit Mach-O)' : ''}`);
        }
      }
      void plist; void utf8Decode;
      return { output: lines.join('\n') };
    },
    what: 'Reads IPA package entries and the app Info.plist.',
    when: 'You inspect an iOS app package without a Mac.',
    input: 'An .ipa file.',
    exampleInput: '', exampleOutput: '(attach an .ipa file)',
    errors: 'ZIP files without Payload/*.app/Info.plist are rejected.',
    limitations: 'Binary Info.plist (bplist) values and binary entitlements are not decoded. Code signing and provisioning profiles are not verified. No code execution.',
  }),
  textTool({
    id: 'mobile-package-identify', name: 'Mobile Package Identifier', category: 'mobile-analysis', subcategory: 'Identification',
    keywords: ['apk', 'ipa', 'mobile', 'identify', 'package'],
    description: 'Identify whether a file is an APK, IPA, JAR, AAB or plain ZIP and list the key markers that prove it.',
    fileInput: true,
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      let entries;
      try { entries = parseZipDirectory(bytes); } catch { throw new ToolError('File is not a ZIP-based mobile package.', 'Invalid file'); }
      const names = entries.map((e) => e.name);
      const lines: string[] = [`File: ${ctx.fileName ?? '(unnamed)'}  entries=${entries.length}`];
      if (names.includes('AndroidManifest.xml') && names.some((n) => n.endsWith('.dex'))) lines.push('Detected: Android APK (AndroidManifest.xml + DEX)');
      else if (names.some((n) => n.startsWith('base/manifest/') || n === 'BundleConfig.pb')) lines.push('Detected: Android App Bundle (AAB)');
      else if (names.some((n) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(n))) lines.push('Detected: iOS IPA (Payload/*.app/Info.plist)');
      else if (names.includes('META-INF/MANIFEST.MF') && names.some((n) => n.endsWith('.class'))) lines.push('Detected: Java JAR (META-INF/MANIFEST.MF + .class files)');
      else lines.push('Detected: generic ZIP (no mobile package markers)');
      lines.push('', zipList(entries));
      return { output: lines.join('\n') };
    },
    what: 'Checks package markers to tell APK, AAB, IPA and JAR apart.',
    when: 'You get a ZIP-like file and need to know what it is.',
    input: 'A ZIP-based package file.',
    exampleInput: '', exampleOutput: '(attach a package file)',
    limitations: 'File markers only. It does not validate signatures.',
  }),
];
