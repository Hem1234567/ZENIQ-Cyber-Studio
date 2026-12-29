/* ZIP central directory reader (no decompression), guarded extraction and GZIP helpers. */
import { u16le, u32le, requireBytes } from './binary';
import { ToolError } from '../registry/types';

export interface ZipEntry {
  name: string; method: number; methodName: string; crc32: number; compSize: number; uncompSize: number; flags: number; encrypted: boolean; localOffset: number; isDir: boolean; unsafePath: boolean;
}

const METHODS: Record<number, string> = { 0: 'Stored', 8: 'Deflate', 9: 'Deflate64', 12: 'BZIP2', 14: 'LZMA', 93: 'Zstandard', 99: 'AES encrypted' };

export function isUnsafePath(name: string): boolean {
  if (name.includes('\0')) return true;
  const norm = name.replace(/\\/g, '/');
  if (norm.startsWith('/') || /^[a-zA-Z]:/.test(norm)) return true;
  return norm.split('/').includes('..');
}

export function parseZipDirectory(data: Uint8Array): ZipEntry[] {
  requireBytes(data, 'file', 22);
  // Find End Of Central Directory record (signature 50 4B 05 06) in the last 65557 bytes.
  let eocd = -1;
  const start = Math.max(0, data.length - 65557);
  for (let i = data.length - 22; i >= start; i--) {
    if (data[i] === 0x50 && data[i + 1] === 0x4b && data[i + 2] === 0x05 && data[i + 3] === 0x06) { eocd = i; break; }
  }
  if (eocd < 0) throw new ToolError('Not a ZIP archive: end-of-central-directory record not found.', 'Invalid file');
  const total = u16le(data, eocd + 10), cdSize = u32le(data, eocd + 12), cdOff = u32le(data, eocd + 16);
  if (total === 0xffff || cdOff === 0xffffffff) throw new ToolError('ZIP64 archives are not supported by this reader.', 'Unsupported variant');
  if (cdOff + cdSize > data.length) throw new ToolError('ZIP central directory is outside the file (truncated archive).', 'Invalid file');
  if (total > 100000) throw new ToolError('ZIP has too many entries (limit 100,000).', 'Resource limit');
  const entries: ZipEntry[] = [];
  let p = cdOff;
  for (let i = 0; i < total; i++) {
    if (p + 46 > data.length || u32le(data, p) !== 0x02014b50) throw new ToolError(`Invalid central directory entry at ${p}.`, 'Invalid file');
    const flags = u16le(data, p + 8), method = u16le(data, p + 10), crc = u32le(data, p + 16), compSize = u32le(data, p + 20), uncompSize = u32le(data, p + 24);
    const nameLen = u16le(data, p + 28), extraLen = u16le(data, p + 30), commentLen = u16le(data, p + 32), localOffset = u32le(data, p + 42);
    if (p + 46 + nameLen + extraLen + commentLen > data.length) throw new ToolError('ZIP entry header is truncated.', 'Invalid file');
    const nameBytes = data.subarray(p + 46, p + 46 + nameLen);
    const name = new TextDecoder('utf-8', { fatal: false }).decode(nameBytes);
    entries.push({ name, method, methodName: METHODS[method] ?? `Method ${method}`, crc32: crc, compSize, uncompSize, flags, encrypted: !!(flags & 1), localOffset, isDir: name.endsWith('/'), unsafePath: isUnsafePath(name) });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

export function zipList(entries: ZipEntry[]): string {
  const totalU = entries.reduce((s, e) => s + e.uncompSize, 0), totalC = entries.reduce((s, e) => s + e.compSize, 0);
  const lines = [`Entries: ${entries.length}   Uncompressed: ${totalU} bytes   Compressed: ${totalC} bytes`];
  const unsafe = entries.filter((e) => e.unsafePath);
  if (unsafe.length) lines.push(`WARNING: ${unsafe.length} entry name(s) contain path traversal or absolute paths (marked UNSAFE).`);
  const enc = entries.filter((e) => e.encrypted);
  if (enc.length) lines.push(`Note: ${enc.length} entry(s) are encrypted.`);
  lines.push('', 'Size        Comp        Method      CRC32     Name');
  for (const e of entries.slice(0, 2000)) {
    lines.push(`${String(e.uncompSize).padStart(10)}  ${String(e.compSize).padStart(10)}  ${e.methodName.padEnd(10)}  ${e.crc32.toString(16).padStart(8, '0')}  ${e.encrypted ? '[ENC] ' : ''}${e.unsafePath ? '[UNSAFE] ' : ''}${e.name}`);
  }
  if (entries.length > 2000) lines.push(`... ${entries.length - 2000} more entries not shown`);
  return lines.join('\n');
}
