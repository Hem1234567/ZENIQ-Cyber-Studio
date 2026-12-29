import { textTool } from '../../registry/helpers';
import { requireFile, type ToolDef } from '../../registry/types';
import { parsePE, formatPE, SUSPICIOUS_IMPORTS } from '../../lib/pe';
import { parseELF, parseMachO, parseWasm } from '../../lib/pe';
import { shannonEntropy } from '../../lib/analysis';
import { utf8Encode } from '../../lib/codecs';

export const reverseEngineeringTools: ToolDef[] = [
  textTool({
    id: 'pe-analyze', name: 'PE Analyzer (Windows EXE/DLL)', category: 'reverse-engineering', subcategory: 'Portable Executable',
    keywords: ['pe', 'exe', 'dll', 'windows', 'sections', 'imports', 'static analysis'],
    description: 'Static PE parse: header fields, sections with entropy and permissions, imports, overlay data and suspicious API names.',
    fileInput: true, accept: ['.exe', '.dll', '.sys', '.scr', '.cpl', '.ocx'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const pe = parsePE(bytes);
      const out = [formatPE(pe), '', 'Bytes after last section (overlay): ' + (pe.fileSize - pe.overlayStart)];
      return { output: out.join('\n') };
    },
    what: 'Reads PE headers, sections and imports without running the file.',
    when: 'You do a first static review of a Windows binary.',
    input: 'A Windows PE file (.exe, .dll, .sys). It is never executed.',
    exampleInput: '', exampleOutput: '(attach a PE file)',
    errors: 'Non-PE files and truncated headers are rejected with a message.',
    limitations: 'Does not disassemble code, resolve delay-loaded imports or parse .NET metadata. Bound imports and import by ordinal are shown as ordinals.',
    related: ['pe-security-report', 'strings-extract', 'file-identify'],
  }),
  textTool({
    id: 'pe-security-report', name: 'PE Security Check', category: 'reverse-engineering', subcategory: 'Portable Executable',
    keywords: ['pe', 'packed', 'suspicious', 'imports', 'rwx', 'malware', 'security'],
    description: 'Point out PE risk indicators: high-entropy sections (packing), writeable+executable sections, suspicious imports, overlay data and missing security flags.',
    fileInput: true, accept: ['.exe', '.dll', '.sys'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const pe = parsePE(bytes);
      const lines: string[] = ['PE Security Check', `File: ${ctx.fileName ?? '(unnamed)'} (${bytes.length} bytes)`, '', 'Findings:'];
      const add = (s: string) => lines.push('  - ' + s);
      let count = 0;
      for (const s of pe.sections) {
        if (s.entropy > 7.2 && s.rawSize > 0) { add(`Section ${s.name} has high entropy ${s.entropy} (packed or encrypted data).`); count++; }
        const w = !!(s.characteristics & 0x80000000), x = !!(s.characteristics & 0x20000000);
        if (w && x && s.rawSize > 0) { add(`Section ${s.name} is writeable and executable (W+X).`); count++; }
      }
      const allImports = pe.imports.flatMap((i) => i.functions.map((f) => ({ dll: i.dll, f })));
      const sus = allImports.filter((i) => SUSPICIOUS_IMPORTS.some((s) => i.f.toLowerCase() === s.toLowerCase() || i.dll.toLowerCase() === s.toLowerCase()));
      if (sus.length) { add(`Suspicious imports (${sus.length}): ` + sus.slice(0, 25).map((i) => `${i.dll}!${i.f}`).join(', ')); count++; }
      const overlay = pe.fileSize - pe.overlayStart;
      if (overlay > 0) { add(`Overlay data after last section: ${overlay} bytes (could hold embedded files or config).`); count++; }
      if (!(pe.dllCharacteristics & 0x40)) { add('DYNAMIC_BASE (ASLR) flag is not set.'); count++; }
      if (!(pe.dllCharacteristics & 0x100)) { add('NX_COMPAT flag is not set.'); count++; }
      if (pe.imports.length === 0) { add('No imports parsed: packed binary or no import table.'); count++; }
      if (!pe.timestamp) { add('Timestamp is zero (stripped or reproducible build).'); count++; }
      else if (pe.timestamp > 1800000000) add('Timestamp is in the future (clock or fake timestamp).');
      const dll = (pe.characteristics & 0x2000) !== 0;
      lines.push('', `Summary: ${count} indicator(s) found. ${count === 0 ? 'No common indicators.' : 'Indicators are hints, not proof of malware.'}`, dll ? 'Kind: DLL' : 'Kind: EXE');
      return { output: lines.join('\n') };
    },
    what: 'Runs simple heuristic checks for packing, RWX sections and dangerous API use.',
    when: 'You triage a Windows sample before deeper analysis.',
    input: 'A PE file.',
    exampleInput: '', exampleOutput: '(attach a PE file)',
    limitations: 'Heuristics only. They can flag legitimate software and miss advanced malware.',
    related: ['pe-analyze', 'suspicious-strings', 'file-identify'],
  }),
  textTool({
    id: 'elf-analyze', name: 'ELF Analyzer (Linux binaries)', category: 'reverse-engineering', subcategory: 'ELF',
    keywords: ['elf', 'linux', 'binary', 'shared object', 'sections', 'segments'],
    description: 'Parse ELF headers, program headers and section headers (32/64-bit, little/big endian).',
    fileInput: true, accept: ['.elf', '.so', '.o', '.bin', ''],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: parseELF(bytes) };
    },
    what: 'Shows ELF type, machine, entry point, segments and sections.',
    when: 'You inspect a Linux executable, shared library or object file.',
    input: 'An ELF file.',
    exampleInput: '', exampleOutput: '(attach an ELF file)',
    limitations: 'No disassembly, symbol table decoding, dynamic linking or DWARF debug info.',
  }),
  textTool({
    id: 'macho-analyze', name: 'Mach-O Analyzer (macOS)', category: 'reverse-engineering', subcategory: 'Mach-O',
    keywords: ['macho', 'mac', 'macos', 'dylib', 'binary', 'ios'],
    description: 'Parse Mach-O headers, segments and linked libraries (64-bit and 32-bit, thin binaries).',
    fileInput: true, accept: ['.dylib', '.macho', '.bundle'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: parseMachO(bytes) };
    },
    what: 'Shows Mach-O CPU type, file type, segments and dylibs.',
    when: 'You inspect a macOS or iOS binary slice.',
    input: 'A thin Mach-O file.',
    exampleInput: '', exampleOutput: '(attach a Mach-O file)',
    limitations: 'Universal (fat) binaries are rejected with a message. No disassembly or code signing analysis.',
  }),
  textTool({
    id: 'wasm-analyze', name: 'WebAssembly Module Inspector', category: 'reverse-engineering', subcategory: 'WASM',
    keywords: ['wasm', 'webassembly', 'module', 'sections', 'binary'],
    description: 'List WebAssembly binary sections, sizes, offsets and custom section names.',
    fileInput: true, accept: ['.wasm'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: parseWasm(bytes) };
    },
    what: 'Shows the section layout of a .wasm module.',
    when: 'You inspect a WebAssembly payload or challenge file.',
    input: 'A .wasm file.',
    exampleInput: '', exampleOutput: '(attach a .wasm file)',
    limitations: 'Section layout only. No decompilation of function bodies.',
  }),
  textTool({
    id: 'binary-entropy-map', name: 'File Entropy Map', category: 'reverse-engineering', subcategory: 'Analysis',
    keywords: ['entropy', 'packed', 'encrypted', 'block', 'map', 'binary'],
    description: 'Compute Shannon entropy in 1024-byte blocks and show a compact map to spot packed or encrypted regions.',
    fileInput: true,
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const block = 1024;
      const blocks = Math.min(4096, Math.ceil(bytes.length / block));
      const rows: string[] = [];
      let high = 0;
      for (let i = 0; i < blocks; i++) {
        const e = shannonEntropy(bytes.subarray(i * block, (i + 1) * block));
        if (e > 7.2) high++;
      }
      rows.push(`File: ${ctx.fileName ?? '(unnamed)'}  size=${bytes.length} bytes  1024-byte blocks shown=${blocks}`);
      rows.push(`High-entropy blocks (>7.2): ${high} of ${blocks}`);
      rows.push('', 'Offset      Entropy  Bar');
      for (let i = 0; i < Math.min(blocks, 64); i++) {
        const e = shannonEntropy(bytes.subarray(i * block, (i + 1) * block));
        rows.push(`${(i * block).toString(16).padStart(8, '0')}  ${e.toFixed(3)}   ${'#'.repeat(Math.round(e * 5))}`);
      }
      if (blocks > 64) rows.push(`... ${blocks - 64} more blocks`);
      void utf8Encode;
      return { output: rows.join('\n') };
    },
    what: 'Draws an entropy profile over the file to find compressed or encrypted regions.',
    when: 'You look for packed code, embedded archives or encrypted blobs in a binary.',
    exampleInput: '', exampleOutput: '(attach a file)',
    limitations: 'Shows the first 64 blocks and summarizes up to 4096 blocks (4 MB).',
  }),
];
