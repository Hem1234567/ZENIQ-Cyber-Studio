import { textTool, pBool } from '../../registry/helpers';
import { ToolError, requireFile, type ToolDef } from '../../registry/types';
import { parseZipDirectory, zipList, isUnsafePath } from '../../lib/archive';
import { shannonEntropy } from '../../lib/analysis';
import { utf8Decode } from '../../lib/codecs';

function latin1(b: Uint8Array): string {
  let out = '';
  const chunk = 0x8000;
  for (let i = 0; i < b.length; i += chunk) out += String.fromCharCode(...b.subarray(i, i + chunk));
  return out;
}

function count(hay: string, needle: string): number {
  let n = 0, i = 0;
  while ((i = hay.indexOf(needle, i)) >= 0) { n++; i += needle.length; }
  return n;
}

export function analyzePdf(bytes: Uint8Array): string {
  const s = latin1(bytes);
  const header = s.slice(0, 16).match(/%PDF-(\d\.\d)/);
  const version = header ? header[1] : 'unknown';
  const objs = count(s, ' obj');
  const streams = count(s, 'stream');
  const pages = (s.match(/\/Type\s*\/Page[^s]/g) || []).length;
  const images = (s.match(/\/Subtype\s*\/Image/g) || []).length;
  const fonts = (s.match(/\/Type\s*\/Font/g) || []).length;
  const encrypted = /\/Encrypt\s/.test(s);
  const jsCount = (s.match(/\/JavaScript\b|\/JS\b/g) || []).length;
  const openAction = (s.match(/\/OpenAction\b/g) || []).length;
  const aa = (s.match(/\/AA\b/g) || []).length;
  const launch = (s.match(/\/Launch\b/g) || []).length;
  const embedded = (s.match(/\/EmbeddedFile\b/g) || []).length;
  const uris = Array.from(new Set(s.match(/\/URI\s*\(([^)]{0,300})\)/g) || [])).slice(0, 30);
  const xfa = /\/XFA\b/.test(s);
  const producer = /\/Producer\s*\(([^)]{0,200})\)/.exec(s)?.[1] ?? '';
  const creator = /\/Creator\s*\(([^)]{0,200})\)/.exec(s)?.[1] ?? '';
  const created = /\/CreationDate\s*\(([^)]{0,80})\)/.exec(s)?.[1] ?? '';
  const modified = /\/ModDate\s*\(([^)]{0,80})\)/.exec(s)?.[1] ?? '';
  const eofCount = count(s, '%%EOF');
  const incrementalUpdates = Math.max(0, eofCount - 1);
  const trailing = bytes.length - (s.lastIndexOf('%%EOF') + 5);
  const flags: string[] = [];
  if (jsCount) flags.push(`JavaScript actions found (${jsCount}) - review carefully`);
  if (openAction) flags.push('Automatic action on open (/OpenAction)');
  if (aa) flags.push('Additional actions (/AA) - can trigger on page events');
  if (launch) flags.push('Launch action found - can start external programs');
  if (embedded) flags.push(`Embedded files found (${embedded})`);
  if (xfa) flags.push('XFA form data present (often used in malicious forms)');
  if (encrypted) flags.push('Encrypted document');
  if (trailing > 8) flags.push(`${trailing} bytes of data after %%EOF (possible appended data)`);
  if (incrementalUpdates) flags.push(`${incrementalUpdates} incremental update(s) after the first %%EOF`);
  const lines = [
    `PDF version: ${version}`, `File size: ${bytes.length} bytes   Entropy: ${shannonEntropy(bytes.subarray(0, 65536)).toFixed(3)} bits/byte`,
    `Objects: ${objs}   Streams: ${streams}   Pages: ${pages}   Images: ${images}   Fonts: ${fonts}`,
    `Producer: ${producer || '(not found)'}`, `Creator: ${creator || '(not found)'}`,
    `CreationDate: ${created || '(not found)'}   ModDate: ${modified || '(not found)'}`,
    `Encrypted: ${encrypted ? 'yes' : 'no'}   XFA: ${xfa ? 'yes' : 'no'}`,
    '', flags.length ? 'Findings:' : 'Findings: no risky features found by this static scan.',
    ...flags.map((f) => '  - ' + f),
  ];
  if (uris.length) {
    lines.push('', 'URI actions:');
    for (const u of uris) lines.push('  ' + u.replace(/^\/URI\s*\(/, '').replace(/\)$/, ''));
  }
  if (jsCount) {
    const idx = s.search(/\/JS\b|\/JavaScript\b/);
    const chunk = s.slice(Math.max(0, idx - 40), idx + 260).replace(/[^\x20-\x7e\n]/g, '.');
    lines.push('', 'JavaScript context (excerpt):', '  ' + chunk.replace(/\s+/g, ' '));
  }
  return lines.join('\n');
}

export function parseDocxEntries(bytes: Uint8Array): { entries: ReturnType<typeof parseZipDirectory>; text: string } {
  const entries = parseZipDirectory(bytes);
  const text = zipList(entries);
  return { entries, text };
}

export const documentForensicsTools: ToolDef[] = [
  textTool({
    id: 'pdf-analyzer', name: 'PDF Security Analyzer', category: 'document-forensics', subcategory: 'PDF',
    keywords: ['pdf', 'analyze', 'javascript', 'malware', 'document', 'metadata', 'forensics'],
    description: 'Static scan of a PDF: version, object and page counts, metadata, JavaScript, OpenAction, Launch, embedded files, URIs, encryption, incremental updates and trailing data.',
    fileInput: true, accept: ['.pdf'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      if (bytes.length < 8 || !latin1(bytes.subarray(0, 5)).startsWith('%PDF-')) {
        if (!latin1(bytes).slice(0, 1024).includes('%PDF-')) throw new ToolError('Not a PDF file: %PDF- header not found in the first 1024 bytes.', 'Invalid file');
      }
      return { output: analyzePdf(bytes) };
    },
    what: 'Inspects PDF structure and reports features that attackers often use.',
    when: 'You receive a PDF and want to check it before you open it in a reader.',
    input: 'A PDF file. It is parsed locally, the content streams are not executed.',
    exampleInput: '', exampleOutput: '(attach a PDF file)',
    limitations: 'Static pattern scan only. It does not render the PDF, decompress every stream or prove that a file is safe. Encrypted and compressed object streams may hide content.',
    related: ['pdf-metadata', 'ooxml-inspect', 'file-identify'],
  }),
  textTool({
    id: 'pdf-metadata', name: 'PDF Metadata & Strings', category: 'document-forensics', subcategory: 'PDF',
    keywords: ['pdf', 'metadata', 'title', 'author', 'producer', 'strings'],
    description: 'Extract common PDF information dictionary values and URIs in a plain list.',
    fileInput: true, accept: ['.pdf'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const s = latin1(bytes);
      if (!s.includes('%PDF-')) throw new ToolError('Not a PDF file.', 'Invalid file');
      const keys = ['Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer', 'CreationDate', 'ModDate'];
      const lines: string[] = [];
      for (const k of keys) {
        const m = new RegExp(`/${k}\\s*\\(([^)]{0,300})\\)`).exec(s);
        lines.push(`${k.padEnd(13)}: ${m ? m[1].replace(/\\([()\\])/g, '$1') : '(not found)'}`);
      }
      const uris = Array.from(new Set(s.match(/\/URI\s*\(([^)]{0,300})\)/g) || []));
      lines.push('', `URI count: ${uris.length}`);
      for (const u of uris.slice(0, 50)) lines.push('  ' + u.replace(/^\/URI\s*\(/, '').replace(/\)$/, ''));
      const xmp = s.indexOf('<x:xmpmeta');
      if (xmp >= 0) lines.push('', 'XMP metadata block found at offset ' + xmp);
      return { output: lines.join('\n') };
    },
    what: 'Lists document properties stored as plain PDF strings.',
    when: 'You need author, tool names or timestamps from a document.',
    input: 'A PDF file.',
    exampleInput: '', exampleOutput: '(attach a PDF file)',
    limitations: 'Strings stored in compressed object streams, hex strings or UTF-16 are not decoded here.',
  }),
  textTool({
    id: 'ooxml-inspect', name: 'Office (OOXML) Inspector', category: 'document-forensics', subcategory: 'Office',
    keywords: ['docx', 'xlsx', 'pptx', 'office', 'macro', 'zip', 'ooxml', 'vba'],
    description: 'Inspect a .docx/.xlsx/.pptx package: entry list, macros (vbaProject), external links, embedded objects, unsafe paths and main XML parts.',
    fileInput: true, accept: ['.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const entries = parseZipDirectory(bytes);
      const names = entries.map((e) => e.name);
      const lines: string[] = [];
      if (names.includes('word/document.xml')) lines.push('Type: Word document');
      else if (names.some((n) => n.startsWith('xl/'))) lines.push('Type: Excel workbook');
      else if (names.some((n) => n.startsWith('ppt/'))) lines.push('Type: PowerPoint presentation');
      else lines.push('Type: unknown OOXML/zip package');
      lines.push('', zipList(entries), '', 'Findings:');
      const macros = names.filter((n) => /vbaProject\.bin$/i.test(n) || /\.vba$/i.test(n));
      const external = names.filter((n) => /externalLinks\//i.test(n) || /\.rels$/i.test(n) && false);
      const oleObjects = names.filter((n) => /embeddings\//i.test(n) || /\.bin$/i.test(n) && !/vbaProject/i.test(n));
      const unsafe = names.filter(isUnsafePath);
      const hidden = names.filter((n) => /^customUi\//i.test(n));
      if (macros.length) lines.push(`  - MACROS present: ${macros.join(', ')} (high risk if you did not expect macros)`);
      if (external.length) lines.push(`  - External links: ${external.join(', ')}`);
      if (oleObjects.length) lines.push(`  - Embedded objects: ${oleObjects.join(', ')}`);
      if (hidden.length) lines.push(`  - Custom UI parts: ${hidden.join(', ')}`);
      if (unsafe.length) lines.push(`  - UNSAFE entry paths: ${unsafe.join(', ')}`);
      if (!macros.length && !external.length && !oleObjects.length && !unsafe.length) lines.push('  - No macros, external links, embedded objects or unsafe paths found.');
      return { output: lines.join('\n') };
    },
    what: 'Reads the package parts of modern Office files to find macros and external content.',
    when: 'You check an Office document for active content before opening it.',
    input: 'A .docx, .xlsx, .pptx (or macro-enabled variant).',
    exampleInput: '', exampleOutput: '(attach an Office file)',
    limitations: 'Reads the ZIP package only. It does not parse VBA macro code or render the document. Legacy .doc/.xls (OLE2) are not supported.',
  }),
  textTool({
    id: 'ooxml-text-extract', name: 'DOCX Text Extractor', category: 'document-forensics', subcategory: 'Office',
    keywords: ['docx', 'text', 'extract', 'word', 'office'],
    description: 'Extract visible text from word/document.xml of a .docx file (paragraphs and table cells).',
    fileInput: true, accept: ['.docx'],
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const entries = parseZipDirectory(bytes);
      if (!entries.some((e) => e.name === 'word/document.xml')) throw new ToolError('This file has no word/document.xml part. It is not a DOCX file.', 'Invalid file');
      const { unzipSync } = await import('fflate');
      const files = unzipSync(bytes, { filter: (f) => f.name === 'word/document.xml' });
      const xml = utf8Decode(files['word/document.xml'] ?? new Uint8Array());
      if (xml.length > 20 * 1024 * 1024) throw new ToolError('Document XML is too large (20 MB limit).', 'Resource limit');
      const paragraphs = xml.split(/<\/w:p>/).map((p) => {
        const texts = Array.from(p.matchAll(/<w:t[^>]*>([\s\S]*?)<\/w:t>|<w:tab\/>|<w:br\/>/g), (m) => m[1] !== undefined ? m[1] : m[0] === '<w:tab/>' ? '\t' : '\n');
        return texts.join('').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
      }).filter((p) => p.trim() !== '');
      return { output: paragraphs.join('\n') || '(no text found)' };
    },
    what: 'Pulls the text runs out of a Word document XML part.',
    when: 'You need the text of a .docx without opening Word.',
    input: 'A .docx file.',
    exampleInput: '', exampleOutput: '(attach a .docx file)',
    limitations: 'Paragraph and table text only. Headers, footers, comments and tracked deletions are not extracted.',
  }),
  textTool({
    id: 'eml-analyzer', name: 'Email (.eml) Header Analyzer', category: 'document-forensics', subcategory: 'Email',
    keywords: ['email', 'eml', 'header', 'phishing', 'spf', 'dkim', 'dmarc', 'received'],
    description: 'Parse email headers from pasted .eml text: From, Reply-To mismatch, Received chain, SPF/DKIM/DMARC results, links, attachments and suspicious keywords.',
    run: (ctx) => {
      const raw = ctx.text ?? '';
      if (!raw.trim()) return { output: 'Paste the full raw email (headers and body) in the Input panel.' };
      const split = raw.search(/\r?\n\r?\n/);
      const headerBlock = split >= 0 ? raw.slice(0, split) : raw;
      const body = split >= 0 ? raw.slice(split) : '';
      const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, ' ');
      const headers: Record<string, string[]> = {};
      for (const line of unfolded.split(/\r?\n/)) {
        const i = line.indexOf(':');
        if (i <= 0) continue;
        const k = line.slice(0, i).trim().toLowerCase();
        (headers[k] ||= []).push(line.slice(i + 1).trim());
      }
      const from = headers['from']?.[0] ?? '(missing)';
      const replyTo = headers['reply-to']?.[0] ?? '';
      const fromDom = /@([\w.-]+)/.exec(from)?.[1]?.toLowerCase() ?? '';
      const replyDom = /@([\w.-]+)/.exec(replyTo)?.[1]?.toLowerCase() ?? '';
      const lines = [`From: ${from}`, `Reply-To: ${replyTo || '(none)'}`, `Return-Path: ${headers['return-path']?.[0] ?? '(none)'}`, `Subject: ${headers['subject']?.[0] ?? '(none)'}`, `Date: ${headers['date']?.[0] ?? '(none)'}`, `Message-ID: ${headers['message-id']?.[0] ?? '(none)'}`, `Authentication-Results: ${headers['authentication-results']?.[0] ?? '(none)'}`, ''];
      const findings: string[] = [];
      if (replyDom && fromDom && replyDom !== fromDom) findings.push(`Reply-To domain (${replyDom}) differs from From domain (${fromDom})`);
      const auth = (headers['authentication-results'] || []).join(' ').toLowerCase();
      if (auth) {
        for (const s of ['spf', 'dkim', 'dmarc']) {
          const m = new RegExp(`${s}=(\\w+)`).exec(auth);
          if (m) findings.push(`${s.toUpperCase()}: ${m[1]}`);
        }
      }
      const received = headers['received'] || [];
      lines.push(`Received hops: ${received.length}`);
      received.slice(-4).forEach((r, i) => lines.push(`  ${i + 1}. ${r.slice(0, 160)}`));
      const urls = Array.from(new Set(body.match(/https?:\/\/[^\s"'<>)\]]+/g) || []));
      if (urls.length) { lines.push('', `Links in body (${urls.length}):`); urls.slice(0, 30).forEach((u) => lines.push('  ' + u.slice(0, 200))); }
      const attach = (headers['content-disposition'] || []).filter((v) => /attachment/i.test(v));
      const names = Array.from(body.matchAll(/filename="?([^"\r\n;]+)/g), (m) => m[1]);
      const ctype = headers['content-type']?.[0] ?? '';
      if (attach.length || names.length) { lines.push('', 'Attachments:'); findings.push(`Attachments referenced: ${Math.max(attach.length, names.length)}`); names.slice(0, 20).forEach((n) => lines.push('  ' + n)); }
      if (/\b(urgent|verify your account|password expires|suspended|wire transfer|gift card|click here)\b/i.test(body)) findings.push('Phishing-style language in body');
      if (/xn--/.test(from + body)) findings.push('Punycode domain found (possible lookalike domain)');
      lines.push('', 'Findings:', ...(findings.length ? findings.map((f) => '  - ' + f) : ['  - No common phishing indicators found by this check.']));
      void ctype;
      return { output: lines.join('\n') };
    },
    what: 'Reads raw email headers and lists authentication results, mismatches and links.',
    when: 'You check a suspicious email and need the main indicators fast.',
    input: 'The raw email text (with headers) in the Input panel.',
    exampleInput: 'From: "PayPal" <alert@paypa1-secure.example>\nReply-To: help@other-domain.example\nSubject: Verify your account\nAuthentication-Results: mx.example; spf=fail dkim=none dmarc=fail\n\nPlease click here: http://paypa1-secure.example/login',
    exampleOutput: 'From: "PayPal" <alert@paypa1-secure.example>\nReply-To: help@other-domain.example\nReturn-Path: (none)\nSubject: Verify your account\nDate: (none)\nMessage-ID: (none)\nAuthentication-Results: mx.example; spf=fail dkim=none dmarc=fail\n\nReceived hops: 0\n\nLinks in body (1):\n  http://paypa1-secure.example/login\n\nFindings:\n  - Reply-To domain (other-domain.example) differs from From domain (paypa1-secure.example)\n  - SPF: fail\n  - DKIM: none\n  - DMARC: fail\n  - Phishing-style language in body',
    limitations: 'Text analysis only. It does not fetch remote content (no tracking pixels are loaded) and it does not verify DKIM signatures cryptographically.',
  }),
  textTool({
    id: 'pdf-link-extract', name: 'PDF / Text Link Extractor', category: 'document-forensics', subcategory: 'Links',
    keywords: ['links', 'urls', 'extract', 'pdf', 'text'],
    description: 'List all URLs in text and show domains, schemes and short links.',
    params: [pBool('defang', 'Defang URLs for safe sharing', false)],
    run: (ctx) => {
      const s = ctx.text ?? '';
      const urls = Array.from(new Set(s.match(/(?:https?|ftp|hxxps?):\/\/[^\s"'<>)\]]+/g) || []));
      if (!urls.length) return { output: 'No URLs found.' };
      const out = urls.map((u) => {
        let d = ''; try { d = new URL(u.replace(/^hxxp/i, 'http').replace(/^hxxps/i, 'https')).hostname; } catch { /* malformed */ }
        const short = /^(bit\.ly|t\.co|tinyurl\.com|goo\.gl|is\.gd|urlz\.fr)$/i.test(d) ? '  [short link]' : '';
        const ipHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(d) ? '  [IP address host]' : '';
        const safe = ctx.params.defang ? u.replace(/^http/i, 'hxxp').replace(/\./g, '[.]') : u;
        return `${safe}${short}${ipHost}`;
      });
      return { output: `${urls.length} unique URL(s):\n` + out.join('\n') };
    },
    what: 'Finds URLs and marks short links and IP-address hosts.',
    when: 'You extract links from an email, document text or chat log before you visit them.',
    exampleInput: 'See http://example.com/a and http://192.168.1.10/admin',
    exampleOutput: '2 unique URL(s):\nhttp://example.com/a\nhttp://192.168.1.10/admin  [IP address host]',
    related: ['url-analyze', 'eml-analyzer', 'ioc-extract'],
  }),
];
