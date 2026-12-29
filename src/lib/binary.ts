/* Binary readers shared by file analysis tools. */
import { ToolError } from '../registry/types';

export const u8 = (b: Uint8Array, o: number) => (o >= 0 && o < b.length ? b[o] : 0);
export const u16le = (b: Uint8Array, o: number) => u8(b, o) | (u8(b, o + 1) << 8);
export const u16be = (b: Uint8Array, o: number) => (u8(b, o) << 8) | u8(b, o + 1);
export const u32le = (b: Uint8Array, o: number) => (u8(b, o) | (u8(b, o + 1) << 8) | (u8(b, o + 2) << 16) | (u8(b, o + 3) << 24)) >>> 0;
export const u32be = (b: Uint8Array, o: number) => ((u8(b, o) << 24) | (u8(b, o + 1) << 16) | (u8(b, o + 2) << 8) | u8(b, o + 3)) >>> 0;
export const u64le = (b: Uint8Array, o: number) => BigInt(u32le(b, o)) | (BigInt(u32le(b, o + 4)) << 32n);
export const u64be = (b: Uint8Array, o: number) => (BigInt(u32be(b, o)) << 32n) | BigInt(u32be(b, o + 4));

export function asciiAt(b: Uint8Array, o: number, s: string): boolean {
  if (o < 0 || b.length < o + s.length) return false;
  for (let i = 0; i < s.length; i++) if (b[o + i] !== s.charCodeAt(i)) return false;
  return true;
}

export function readCString(b: Uint8Array, o: number, max = 512): string {
  let s = '';
  for (let i = o; i < b.length && i < o + max; i++) {
    if (b[i] === 0) break;
    s += b[i] >= 32 && b[i] < 127 ? String.fromCharCode(b[i]) : '.';
  }
  return s;
}

export function hex(n: number, width = 8): string {
  return '0x' + (n >>> 0).toString(16).padStart(width, '0');
}

export function hexDump(bytes: Uint8Array, baseOffset = 0, maxBytes = 4096): string {
  const len = Math.min(bytes.length, maxBytes);
  const lines: string[] = [];
  for (let off = 0; off < len; off += 16) {
    const row = bytes.subarray(off, Math.min(off + 16, len));
    let hx = '';
    for (let i = 0; i < 16; i++) {
      hx += i < row.length ? row[i].toString(16).padStart(2, '0') + ' ' : '   ';
      if (i === 7) hx += ' ';
    }
    const asc = Array.from(row, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
    lines.push(`${(off + baseOffset).toString(16).padStart(8, '0')}  ${hx} |${asc}|`);
  }
  if (bytes.length > maxBytes) lines.push(`... ${bytes.length - maxBytes} more bytes not shown`);
  return lines.join('\n');
}

export function requireBytes(bytes: Uint8Array | undefined, fileName: string | undefined, min = 4): { bytes: Uint8Array; name: string } {
  if (!bytes || bytes.length === 0) throw new ToolError('File is missing or empty.', 'Missing file', 'Choose a file in the Input panel.');
  if (bytes.length < min) throw new ToolError(`File is too short (${bytes.length} bytes) for this format.`, 'Invalid file');
  return { bytes, name: fileName || 'unnamed' };
}

export function printable(s: string): string {
  return s.replace(/[^\x20-\x7e]/g, '.');
}
