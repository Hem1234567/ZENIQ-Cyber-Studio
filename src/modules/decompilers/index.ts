import { textTool } from '../../registry/helpers';
import { ToolError, requireFile, type ToolDef } from '../../registry/types';
import { u16be, u32be, u32le, readCString } from '../../lib/binary';

function parseJavaClass(b: Uint8Array): string {
  if (!(b[0] === 0xca && b[1] === 0xfe && b[2] === 0xba && b[3] === 0xbe)) throw new ToolError('Not a Java class file (missing CA FE BA BE).', 'Invalid file');
  const minor = u16be(b, 4), major = u16be(b, 6);
  const cpCount = u16be(b, 8);
  if (cpCount > 65535) throw new ToolError('Invalid constant pool count.', 'Invalid file');
  let off = 10;
  const utf8: Record<number, string> = {};
  const classRefs: Record<number, number> = {};
  const entries: string[] = [];
  for (let i = 1; i < cpCount; i++) {
    if (off >= b.length) break;
    const tag = b[off++];
    switch (tag) {
      case 1: { const len = u16be(b, off); off += 2; const s = new TextDecoder('utf-8', { fatal: false }).decode(b.subarray(off, off + len)); off += len; utf8[i] = s; entries.push(`#${i} Utf8 "${s.slice(0, 80)}"`); break; }
      case 3: entries.push(`#${i} Integer ${u32be(b, off) | 0}`); off += 4; break;
      case 4: { const dv = new DataView(b.buffer, b.byteOffset + off, 4); entries.push(`#${i} Float ${dv.getFloat32(0)}`); off += 4; break; }
      case 5: { const dv = new DataView(b.buffer, b.byteOffset + off, 8); entries.push(`#${i} Long ${dv.getBigInt64(0)}`); off += 8; i++; break; }
      case 6: { const dv = new DataView(b.buffer, b.byteOffset + off, 8); entries.push(`#${i} Double ${dv.getFloat64(0)}`); off += 8; i++; break; }
      case 7: classRefs[i] = u16be(b, off); entries.push(`#${i} Class #${classRefs[i]}`); off += 2; break;
      case 8: entries.push(`#${i} String #${u16be(b, off)}`); off += 2; break;
      case 9: case 10: case 11: off += 4; break;
      case 12: off += 4; break;
      case 15: off += 3; break;
      case 16: off += 2; break;
      case 17: case 18: off += 4; break;
      case 19: case 20: off += 2; break;
      default: throw new ToolError(`Unknown constant pool tag ${tag} at entry ${i}.`, 'Invalid file');
    }
  }
  const access = u16be(b, off), thisC = u16be(b, off + 2), superC = u16be(b, off + 4);
  const ifaceCount = u16be(b, off + 6);
  off += 8 + ifaceCount * 2;
  const cpClassName = (idx: number) => { const n = classRefs[idx]; return n !== undefined ? (utf8[n] ?? `#${idx}`) : idx === 0 ? '(none)' : `#${idx}`; };
  const lines = [
    'Format: Java class file',
    `Version: ${major}.${minor} (class file major ${major}${major >= 61 ? ', Java 17+' : major >= 55 ? ', Java 11+' : major >= 52 ? ', Java 8+' : ''})`,
    `Constant pool entries: ${cpCount - 1}`,
    `Access flags: 0x${access.toString(16)}${access & 0x0001 ? ' public' : ''}${access & 0x0010 ? ' final' : ''}${access & 0x0200 ? ' interface' : ''}${access & 0x0400 ? ' abstract' : ''}`,
    `This class: ${cpClassName(thisC)}`,
    `Super class: ${cpClassName(superC)}`,
    `Interfaces: ${ifaceCount}`,
  ];
  if (off + 2 <= b.length) {
    const fields = u16be(b, off); off += 2;
    const names: string[] = [];
    for (let i = 0; i < fields && off + 8 <= b.length; i++) {
      const fa = u16be(b, off), fn = u16be(b, off + 2), fd = u16be(b, off + 4), ac = u16be(b, off + 6);
      if (fa & 0x0001) names.push(`${utf8[fn] ?? '?'}: ${utf8[fd] ?? '?'}`);
      off += 8;
      for (let a = 0; a < ac && off + 6 <= b.length; a++) { const alen = u32be(b, off + 2); off += 6 + alen; }
    }
    void names;
    if (off + 2 <= b.length) {
      const methods = u16be(b, off); off += 2;
      const ms: string[] = [];
      for (let i = 0; i < methods && off + 8 <= b.length; i++) {
        const ma = u16be(b, off), mn = u16be(b, off + 2), md = u16be(b, off + 4), ac = u16be(b, off + 6);
        const nm = utf8[mn] ?? '?';
        if (!nm.startsWith('<') || nm === '<init>' || nm === '<clinit>') ms.push(`${ma & 0x0008 ? 'static ' : ''}${ma & 0x0001 ? 'public ' : ''}${nm}${utf8[md] ?? ''}`);
        off += 8;
        for (let a = 0; a < ac && off + 6 <= b.length; a++) { const alen = u32be(b, off + 2); off += 6 + alen; }
      }
      lines.push('', `Methods (${methods}):`, ...ms.slice(0, 60).map((m) => '  ' + m));
      if (ms.length > 60) lines.push(`  ... ${methods - 60} more`);
    }
  }
  lines.push('', 'Constant pool (strings and classes):', ...entries.filter((e) => /Utf8|Class/.test(e)).slice(0, 80).map((e) => '  ' + e).slice(0, 120));
  return lines.join('\n');
}

const PYC_MAGIC: Record<string, string> = {
  '0d0d0a': 'Python 3.0', '3b0d0d0a': 'Python 3.1', '4c0d0d0a': 'Python 3.2', '6c0d0d0a': 'Python 3.3', 'ee0c0d0a': 'Python 3.4', '160d0d0a': 'Python 3.5', '330d0d0a': 'Python 3.6', '420d0d0a': 'Python 3.7', '550d0d0a': 'Python 3.8', '610d0d0a': 'Python 3.9', '6f0d0d0a': 'Python 3.10', 'a70d0d0a': 'Python 3.11', 'cb0d0d0a': 'Python 3.12', 'f30d0d0a': 'Python 3.13',
};

export const decompilerTools: ToolDef[] = [
  textTool({
    id: 'java-class-inspect', name: 'Java Class File Inspector', category: 'decompilers', subcategory: 'Java',
    keywords: ['java', 'class', 'bytecode', 'jvm', 'constant pool', 'decompile'],
    description: 'Inspect a .class file: version, access flags, class and super class, methods and constant pool strings.',
    fileInput: true, accept: ['.class'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: parseJavaClass(bytes) };
    },
    what: 'Reads the class file structure (a first step before decompilation).',
    when: 'You inspect Java bytecode from a jar, CTF or sample.',
    input: 'A Java .class file.',
    exampleInput: '', exampleOutput: '(attach a .class file)',
    limitations: 'Structure and method names only. It does not decompile method bodies to Java source. Use a dedicated decompiler (for example a local JD-GUI or CFR) for full source.',
  }),
  textTool({
    id: 'pyc-inspect', name: 'Python Bytecode (.pyc) Header Inspector', category: 'decompilers', subcategory: 'Python',
    keywords: ['pyc', 'python', 'bytecode', 'magic', 'marshal'],
    description: 'Read the header of a .pyc file: Python magic version, flags, timestamp or source hash and marshalled code size.',
    fileInput: true, accept: ['.pyc'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      if (bytes.length < 16) throw new ToolError('File is too short for a .pyc header.', 'Invalid file');
      const magic = Array.from(bytes.subarray(0, 4), (x) => x.toString(16).padStart(2, '0')).join('');
      const version = PYC_MAGIC[magic] ?? 'unknown Python version';
      const flags = u32le(bytes, 4);
      const lines = [`Magic: ${magic} (${version})`, `Flags: 0x${flags.toString(16)} (${flags & 1 ? 'hash-based, check_source=' + !!(flags & 2) : 'timestamp-based'})`];
      if (flags & 1) lines.push(`Source hash (PEP 552): ${Array.from(bytes.subarray(8, 16), (x) => x.toString(16).padStart(2, '0')).join('')}`);
      else { const ts = u32le(bytes, 8), sz = u32le(bytes, 12); lines.push(`Source timestamp: ${ts} (${ts ? new Date(ts * 1000).toISOString() : 'zero'})`, `Source size: ${sz} bytes`); }
      lines.push(`Code payload: ${bytes.length - 16} bytes`);
      lines.push('', 'Note: the code object is marshalled CPython data. This tool reads the header only and does not unmarshal or decompile code.');
      return { output: lines.join('\n') };
    },
    what: 'Shows version and metadata of compiled Python files.',
    when: 'You check which Python version made a .pyc and whether the source changed.',
    input: 'A .pyc file.',
    exampleInput: '', exampleOutput: '(attach a .pyc file)',
    limitations: 'Header only. To decompile, use a dedicated tool that matches the Python version (for example decompyle3 or pycdc) offline.',
  }),
  textTool({
    id: 'disassembler-text', name: 'Class / Binary Strings Preview', category: 'decompilers', subcategory: 'Helpers',
    keywords: ['strings', 'class', 'binary', 'preview', 'decompile', 'helper'],
    description: 'Show readable UTF-8 strings from a binary with a quick filter for code-like keywords (class names, URLs, error messages).',
    fileInput: true,
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const s = new TextDecoder('latin1').decode(bytes.subarray(0, 2 * 1024 * 1024));
      const found = Array.from(new Set(s.match(/[A-Za-z_][A-Za-z0-9_./$<>:;-]{5,}/g) || []));
      const interesting = found.filter((x) => /class|Exception|Error|http|flag|pass|key|token|admin|secret|main|\$|\.java|\.py/i.test(x)).slice(0, 200);
      const lines = [`ASCII runs found: ${found.length} (first 2 MB scanned)`, '', 'Interesting candidates:'];
      if (interesting.length) interesting.forEach((x) => lines.push('  ' + x.slice(0, 160)));
      else lines.push('  (none matched the keyword filter)');
      void readCString;
      return { output: lines.join('\n') };
    },
    what: 'Finds readable identifiers and messages in a binary or class file.',
    when: 'You want quick hints before you decompile.',
    input: 'Any binary file.',
    exampleInput: '', exampleOutput: '(attach a binary file)',
    limitations: 'Scans the first 2 MB and applies a keyword filter. Non-ASCII strings need the Strings Extractor.',
  }),
  {
    id: 'decompiler-guide', name: 'Decompiler Reference & Status', category: 'decompilers', subcategory: 'Reference',
    description: 'Which decompilation features this app includes, and which need external offline tools.',
    keywords: ['decompiler', 'java', 'python', 'reference', 'status'],
    input: 'none', output: 'text', engine: 'reference', status: 'native', offline: true, verified: true,
    docs: {
      what: 'Honest list of decompiler functions in ZENIQ Cyber Studio.', when: 'You look for a full decompiler.',
      input: 'None.', steps: ['Open this tool to read the notes.'],
      exampleInput: '', exampleOutput: '',
    },
    run: () => ({ output: [
      'Included (native, local):',
      '- Java Class File Inspector: class version, flags, methods, constant pool',
      '- Python .pyc Header Inspector: magic/version, timestamp/size, hash flags',
      '- WebAssembly Module Inspector (Reverse Engineering): section layout',
      '- Class / Binary Strings Preview: identifier hints',
      '',
      'Not included:',
      '- Full Java source decompilation',
      '- Full Python bytecode decompilation (version dependent)',
      '- Native x86/x64/ARM disassembly and decompilation',
      '- .NET / C# decompilation',
      '',
      'Use offline tools such as CFR/JD-GUI (Java), pycdc or decompyle3 (Python), Ghidra, radare2 or objdump (native) on your machine for full decompilation.',
    ].join('\n') }),
  },
];
