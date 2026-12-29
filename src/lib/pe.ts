/* Minimal PE/COFF, ELF, Mach-O and WebAssembly static parsers. Read-only, bounds checked. */
import { u8, u16le, u32le, u64le, asciiAt, readCString, hex, requireBytes } from './binary';
import { shannonEntropy } from './analysis';
import { ToolError } from '../registry/types';

const MACHINE: Record<number, string> = { 0x14c: 'x86 (i386)', 0x8664: 'x64 (AMD64)', 0x1c0: 'ARM', 0xaa64: 'ARM64', 0x200: 'IA64', 0x1c4: 'ARMv7 (Thumb-2)' };
const SUBSYSTEM: Record<number, string> = { 1: 'Native', 2: 'Windows GUI', 3: 'Windows Console (CUI)', 7: 'POSIX CUI', 9: 'Windows CE', 10: 'EFI Application', 11: 'EFI Boot Service Driver', 12: 'EFI Runtime Driver', 14: 'Xbox' };
export const SUSPICIOUS_IMPORTS = ['VirtualAlloc', 'VirtualAllocEx', 'VirtualProtect', 'WriteProcessMemory', 'ReadProcessMemory', 'CreateRemoteThread', 'OpenProcess', 'LoadLibraryA', 'LoadLibraryW', 'GetProcAddress', 'URLDownloadToFileA', 'URLDownloadToFileW', 'WinExec', 'ShellExecuteA', 'ShellExecuteW', 'CreateProcessA', 'CreateProcessW', 'RegSetValueExA', 'RegSetValueExW', 'RegCreateKeyExA', 'IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'GetAsyncKeyState', 'SetWindowsHookExA', 'CryptEncrypt', 'CryptDecrypt', 'InternetOpenA', 'InternetOpenUrlA', 'WinHttpSendRequest', 'NtUnmapViewOfSection', 'QueueUserAPC', 'SetThreadContext', 'AdjustTokenPrivileges', 'LookupPrivilegeValueA', 'ws2_32.dll'];

export interface PESection { name: string; virtualAddress: number; virtualSize: number; rawPointer: number; rawSize: number; characteristics: number; entropy: number; }
export interface PEInfo {
  machine: string; machineRaw: number; sectionsCount: number; timestamp: number; characteristics: number;
  magic: string; entryPoint: number; imageBase: number; subsystem: string; dllCharacteristics: number;
  sections: PESection[]; imports: { dll: string; functions: string[] }[]; is64: boolean; overlayStart: number; fileSize: number;
}

export function parsePE(data: Uint8Array): PEInfo {
  requireBytes(data, 'file', 64);
  if (!asciiAt(data, 0, 'MZ')) throw new ToolError('Not a PE file: missing MZ signature.', 'Invalid file');
  const peOff = u32le(data, 0x3c);
  if (peOff + 24 > data.length || !asciiAt(data, peOff, 'PE\0\0')) throw new ToolError('Not a PE file: PE header signature not found.', 'Invalid file');
  const coff = peOff + 4;
  const machineRaw = u16le(data, coff);
  const sectionsCount = u16le(data, coff + 2);
  const timestamp = u32le(data, coff + 4);
  const optSize = u16le(data, coff + 16);
  const characteristics = u16le(data, coff + 18);
  const opt = coff + 20;
  if (sectionsCount > 256) throw new ToolError('PE has an unrealistic section count.', 'Invalid file');
  if (opt + optSize > data.length) throw new ToolError('PE optional header is truncated.', 'Invalid file');
  const magic = u16le(data, opt);
  const is64 = magic === 0x20b;
  if (magic !== 0x10b && !is64) throw new ToolError(`Unknown optional header magic ${hex(magic, 4)}.`, 'Invalid file');
  const entryPoint = u32le(data, opt + 16);
  const imageBase = is64 ? Number(u64le(data, opt + 24)) : u32le(data, opt + 28);
  const subsystem = u16le(data, opt + (is64 ? 68 : 68));
  const dllCharacteristics = u16le(data, opt + (is64 ? 70 : 70));
  const ddCountOff = opt + (is64 ? 108 : 92);
  const ddOff = ddCountOff + 4;
  const secOff = opt + optSize;
  const sections: PESection[] = [];
  for (let i = 0; i < sectionsCount; i++) {
    const o = secOff + i * 40;
    if (o + 40 > data.length) break;
    const name = readCString(data, o, 8).padEnd(0);
    const virtualSize = u32le(data, o + 8), virtualAddress = u32le(data, o + 12), rawSize = u32le(data, o + 16), rawPointer = u32le(data, o + 20), ch = u32le(data, o + 36);
    const raw = rawPointer < data.length ? data.subarray(rawPointer, Math.min(data.length, rawPointer + rawSize)) : new Uint8Array();
    sections.push({ name, virtualAddress, virtualSize, rawPointer, rawSize, characteristics: ch, entropy: Number(shannonEntropy(raw).toFixed(3)) });
  }
  const rvaToOff = (rva: number): number => {
    for (const s of sections) if (rva >= s.virtualAddress && rva < s.virtualAddress + Math.max(s.virtualSize, s.rawSize)) return s.rawPointer + (rva - s.virtualAddress);
    return -1;
  };
  const imports: { dll: string; functions: string[] }[] = [];
  if (ddOff + 8 <= opt + optSize) {
    const importRva = u32le(data, ddOff + 8);
    if (importRva) {
      let off = rvaToOff(importRva);
      for (let guard = 0; off > 0 && off + 20 <= data.length && guard < 256; guard++) {
        const origThunk = u32le(data, off), nameRva = u32le(data, off + 12), firstThunk = u32le(data, off + 16);
        if (!origThunk && !nameRva && !firstThunk) break;
        const nameOff = rvaToOff(nameRva);
        const dll = nameOff >= 0 ? readCString(data, nameOff, 128) : '';
        const functions: string[] = [];
        const thunkRva = origThunk || firstThunk;
        let toff = rvaToOff(thunkRva);
        for (let j = 0; toff > 0 && j < 2048; j++) {
          const val = is64 ? u64le(data, toff + j * 8) : BigInt(u32le(data, toff + j * 4));
          const adv = is64 ? toff + j * 8 + 8 > data.length : toff + j * 4 + 4 > data.length;
          if (adv) break;
          if (val === 0n) break;
          const high = is64 ? 0x8000000000000000n : 0x80000000n;
          if (val & high) { functions.push(`#${Number(val & 0xffffn)} (ordinal)`); continue; }
          const nOff = rvaToOff(Number(val & 0x7fffffffn));
          if (nOff >= 0) functions.push(readCString(data, nOff + 2, 128));
        }
        imports.push({ dll, functions });
        off += 20;
      }
    }
  }
  const last = sections.reduce((m, s) => Math.max(m, s.rawPointer + s.rawSize), 0);
  return {
    machine: MACHINE[machineRaw] ?? hex(machineRaw, 4), machineRaw, sectionsCount, timestamp, characteristics,
    magic: is64 ? 'PE32+ (64-bit)' : 'PE32 (32-bit)', entryPoint, imageBase, subsystem: SUBSYSTEM[subsystem] ?? `Unknown (${subsystem})`, dllCharacteristics,
    sections, imports, is64, overlayStart: Math.min(last, data.length), fileSize: data.length,
  };
}

export function formatPE(pe: PEInfo): string {
  const lines: string[] = [];
  lines.push(`Format: ${pe.magic}   Machine: ${pe.machine}`);
  lines.push(`Sections: ${pe.sectionsCount}   Timestamp: ${pe.timestamp} (${pe.timestamp ? new Date(pe.timestamp * 1000).toISOString() : 'zero'})`);
  lines.push(`Entry point: ${hex(pe.entryPoint)}   Image base: ${hex(pe.imageBase)}   Subsystem: ${pe.subsystem}`);
  lines.push(`DLL characteristics: ${hex(pe.dllCharacteristics, 4)}${pe.dllCharacteristics & 0x40 ? ' (DYNAMIC_BASE)' : ''}${pe.dllCharacteristics & 0x20 ? ' (HIGH_ENTROPY_VA)' : ''}${pe.dllCharacteristics & 0x100 ? ' (NX_COMPAT)' : ''}${pe.dllCharacteristics & 0x400 ? ' (NO_SEH)' : ''}`);
  lines.push(`File size: ${pe.fileSize} bytes   Data after last section: ${pe.fileSize - pe.overlayStart} bytes`);
  lines.push('', 'Sections:');
  lines.push('Name      VirtAddr  VirtSize  RawPtr    RawSize   Entropy  Flags');
  for (const s of pe.sections) {
    const flags = [s.characteristics & 0x20000000 ? 'X' : '-', s.characteristics & 0x40000000 ? 'R' : '-', s.characteristics & 0x80000000 ? 'W' : '-'].join('');
    lines.push(`${s.name.padEnd(9)} ${hex(s.virtualAddress).padEnd(9)} ${hex(s.virtualSize).padEnd(9)} ${hex(s.rawPointer).padEnd(9)} ${hex(s.rawSize).padEnd(9)} ${s.entropy.toFixed(3).padEnd(8)} ${flags}${s.characteristics & 0x40000000 && s.characteristics & 0x80000000 ? ' (writeable code/data)' : ''}`);
  }
  if (pe.imports.length) {
    lines.push('', `Imports (${pe.imports.length} DLLs):`);
    for (const imp of pe.imports) lines.push(`  ${imp.dll || '(no name)'}: ${imp.functions.length ? imp.functions.slice(0, 40).join(', ') + (imp.functions.length > 40 ? ` ... (+${imp.functions.length - 40})` : '') : '(no named imports)'}`);
  } else lines.push('', 'Imports: none parsed');
  return lines.join('\n');
}

/* ---------- ELF ---------- */
const ELF_TYPES: Record<number, string> = { 1: 'REL (relocatable)', 2: 'EXEC (executable)', 3: 'DYN (shared object / PIE)', 4: 'CORE (core dump)' };
const ELF_MACH: Record<number, string> = { 3: 'x86', 62: 'x86-64', 40: 'ARM', 183: 'AArch64', 8: 'MIPS', 20: 'PowerPC', 243: 'RISC-V' };
export function parseELF(data: Uint8Array): string {
  requireBytes(data, 'file', 52);
  if (!(data[0] === 0x7f && asciiAt(data, 1, 'ELF'))) throw new ToolError('Not an ELF file: missing 7F 45 4C 46 signature.', 'Invalid file');
  const is64 = data[4] === 2;
  const le = data[5] !== 2;
  if (data[4] !== 1 && data[4] !== 2) throw new ToolError('Unknown ELF class.', 'Invalid file');
  if (data[5] !== 1 && data[5] !== 2) throw new ToolError('Unknown ELF data encoding.', 'Invalid file');
  const u16 = (o: number) => (le ? u8(data, o) | (u8(data, o + 1) << 8) : (u8(data, o) << 8) | u8(data, o + 1));
  const u32 = (o: number) => (le ? (u8(data, o) | (u8(data, o + 1) << 8) | (u8(data, o + 2) << 16) | (u8(data, o + 3) << 24)) >>> 0 : ((u8(data, o) << 24) | (u8(data, o + 1) << 16) | (u8(data, o + 2) << 8) | u8(data, o + 3)) >>> 0);
  const u64 = (o: number) => { const lo = u32(o), hi = u32(o + 4); return le ? BigInt(lo) | (BigInt(hi) << 32n) : (BigInt(lo) << 32n) | BigInt(hi); };
  const eType = u16(16), eMachine = u16(18);
  const entry = is64 ? u64(24) : BigInt(u32(24));
  const shoff = is64 ? Number(u64(40)) : u32(32);
  const shentsize = u16(is64 ? 58 : 46), shnum = u16(is64 ? 60 : 48), shstrndx = u16(is64 ? 62 : 50);
  const phoff = is64 ? Number(u64(32)) : u32(28);
  const phentsize = u16(is64 ? 54 : 42), phnum = u16(is64 ? 56 : 44);
  const lines: string[] = [];
  lines.push('Format: ELF', `Class: ${is64 ? '64-bit' : '32-bit'}   Endianness: ${le ? 'little' : 'big'}`);
  lines.push(`Type: ${ELF_TYPES[eType] ?? eType}   Machine: ${ELF_MACH[eMachine] ?? eMachine}`);
  lines.push(`Entry point: 0x${entry.toString(16)}   Program headers: ${phnum} @ 0x${phoff.toString(16)}   Section headers: ${shnum} @ 0x${shoff.toString(16)}`);
  if (phnum > 0 && phnum < 512 && phoff + phnum * phentsize <= data.length) {
    lines.push('', 'Program headers:');
    for (let i = 0; i < Math.min(phnum, 40); i++) {
      const o = phoff + i * phentsize;
      const pType = u32(o);
      if (is64) { const flags = u32(o + 4), off = u64(o + 8), va = u64(o + 16), filesz = u64(o + 32), memsz = u64(o + 40); lines.push(`  #${i} type=0x${pType.toString(16)} flags=${(flags & 4 ? 'R' : '-') + (flags & 2 ? 'W' : '-') + (flags & 1 ? 'X' : '-')} offset=0x${off.toString(16)} vaddr=0x${va.toString(16)} filesz=0x${filesz.toString(16)} memsz=0x${memsz.toString(16)}`); }
      else { const off = u32(o + 4), va = u32(o + 8), filesz = u32(o + 16), memsz = u32(o + 20), flags = u32(o + 24); lines.push(`  #${i} type=0x${pType.toString(16)} flags=${(flags & 4 ? 'R' : '-') + (flags & 2 ? 'W' : '-') + (flags & 1 ? 'X' : '-')} offset=0x${off.toString(16)} vaddr=0x${va.toString(16)} filesz=0x${filesz.toString(16)} memsz=0x${memsz.toString(16)}`); }
    }
  }
  if (shnum > 0 && shnum < 4096 && shoff + shnum * shentsize <= data.length) {
    const readSection = (i: number) => {
      const o = shoff + i * shentsize;
      const type = u32(o + 4);
      if (is64) return { nameOff: u32(o), type, flags: u64(o + 8), addr: u64(o + 16), offset: Number(u64(o + 24)), size: Number(u64(o + 32)), link: u32(o + 40) };
      return { nameOff: u32(o), type, flags: BigInt(u32(o + 8)), addr: BigInt(u32(o + 12)), offset: u32(o + 16), size: u32(o + 20), link: u32(o + 24) };
    };
    const strSec = shstrndx < shnum ? readSection(shstrndx) : null;
    const strTab = strSec && strSec.offset + strSec.size <= data.length ? data.subarray(strSec.offset, strSec.offset + strSec.size) : null;
    lines.push('', 'Sections:');
    for (let i = 0; i < Math.min(shnum, 64); i++) {
      const s = readSection(i);
      const name = strTab ? readCString(strTab, s.nameOff, 64) : `#${i}`;
      lines.push(`  ${name.padEnd(18)} type=0x${s.type.toString(16).padEnd(4)} addr=0x${s.addr.toString(16).padEnd(10)} offset=0x${s.offset.toString(16).padEnd(8)} size=0x${s.size.toString(16)}`);
    }
    if (shnum > 64) lines.push(`  ... ${shnum - 64} more sections`);
  }
  return lines.join('\n');
}

/* ---------- Mach-O ---------- */
export function parseMachO(data: Uint8Array): string {
  requireBytes(data, 'file', 32);
  const be = data[0] === 0xfe && data[1] === 0xed && data[2] === 0xfa;
  const magic = ((data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3]) >>> 0;
  if (data[0] === 0xca && data[1] === 0xfe && data[2] === 0xba && data[3] === 0xbe) throw new ToolError('This is a universal (fat) Mach-O binary. Each slice has its own header.', 'Unsupported variant', 'Extract a slice with a Mach-O tool first.');
  if (magic !== 0xfeedface && magic !== 0xfeedfacf) throw new ToolError('Not a Mach-O file.', 'Invalid file');
  const r32 = (o: number) => (be ? ((u8(data, o) << 24) | (u8(data, o + 1) << 16) | (u8(data, o + 2) << 8) | u8(data, o + 3)) >>> 0 : u32le(data, o));
  const is64 = magic === 0xfeedfacf;
  const cputype = r32(4), filetype = r32(12), ncmds = r32(16), sizeofcmds = r32(20), flags = r32(24);
  const cpu = ({ 7: 'x86', 0x01000007: 'x86-64', 12: 'ARM', 0x0100000c: 'ARM64' } as Record<number, string>)[cputype] ?? `0x${cputype.toString(16)}`;
  const ftypes: Record<number, string> = { 1: 'OBJECT', 2: 'EXECUTE', 3: 'FIXED_VM_LIBRARY', 4: 'CORE', 5: 'PRELOAD', 6: 'DYLIB', 7: 'DYLINKER', 8: 'BUNDLE', 9: 'DYLIB_STUB', 10: 'DSYM', 11: 'KEXT_BUNDLE' };
  const lines = ['Format: Mach-O', `Magic: 0x${magic.toString(16)}   CPU: ${cpu}   File type: ${ftypes[filetype] ?? filetype}`, `Load commands: ${ncmds} (${sizeofcmds} bytes)   Flags: 0x${flags.toString(16)}`];
  let off = is64 ? 32 : 28;
  lines.push('', 'Segments and libraries:');
  for (let i = 0; i < ncmds && off + 8 <= data.length; i++) {
    const cmd = r32(off), size = r32(off + 4);
    if (size < 8 || off + size > data.length) { lines.push('  (truncated load command)'); break; }
    const nameAt = (o: number, max = 16) => readCString(data, off + o, max);
    if (cmd === 0x19 && is64) {
      lines.push(`  SEGMENT_64 ${nameAt(8)} vmaddr=0x${u64le(data, off + 24).toString(16)} vmsize=0x${u64le(data, off + 32).toString(16)} fileoff=0x${u64le(data, off + 40).toString(16)} filesize=0x${u64le(data, off + 48).toString(16)} prot=${r32(off + 60)}/${r32(off + 64)} nsects=${r32(off + 64)}`);
    } else if (cmd === 0x1 && !is64) {
      lines.push(`  SEGMENT ${nameAt(8)} vmaddr=0x${r32(off + 24).toString(16)} vmsize=0x${r32(off + 28).toString(16)} fileoff=0x${r32(off + 32).toString(16)} filesize=0x${r32(off + 36).toString(16)}`);
    } else if (cmd === 0xc || cmd === 0x80000018) {
      lines.push(`  ${cmd === 0xc ? 'LOAD_DYLIB' : 'LOAD_WEAK_DYLIB'} ${nameAt(24, 256)}`);
    } else if (cmd === 0x0d) {
      lines.push(`  IDENT_DYLIB ${nameAt(8, 256)}`);
    } else if (cmd === 0x32) {
      lines.push('  BUILD_VERSION');
    }
    off += size;
  }
  return lines.join('\n');
}

/* ---------- WebAssembly ---------- */
const WASM_SECTIONS: Record<number, string> = { 0: 'custom', 1: 'type', 2: 'import', 3: 'function', 4: 'table', 5: 'memory', 6: 'global', 7: 'export', 8: 'start', 9: 'element', 10: 'code', 11: 'data', 12: 'data count' };
function leb(data: Uint8Array, off: number): { value: number; next: number } {
  let value = 0, shift = 0, pos = off;
  while (pos < data.length && pos < off + 10) {
    const b = data[pos++];
    value |= (b & 0x7f) << shift; shift += 7;
    if (!(b & 0x80)) break;
  }
  return { value, next: pos };
}
export function parseWasm(data: Uint8Array): string {
  requireBytes(data, 'file', 8);
  if (!(data[0] === 0 && asciiAt(data, 1, 'asm'))) throw new ToolError('Not a WebAssembly binary.', 'Invalid file');
  const version = u32le(data, 4);
  const lines = ['Format: WebAssembly binary', `Version: ${version}`, '', 'Sections:'];
  let off = 8;
  while (off < data.length) {
    const id = data[off++];
    const sz = leb(data, off); off = sz.next;
    const end = Math.min(data.length, off + sz.value);
    let extra = '';
    if (id === 0) { const n = leb(data, off); extra = ` name="${readCString(data, n.next, 128)}"`; }
    lines.push(`  ${String(id).padStart(2)} ${(WASM_SECTIONS[id] ?? 'unknown').padEnd(12)} offset=0x${off.toString(16)} size=${sz.value}${extra}`);
    off = end;
  }
  return lines.join('\n');
}
