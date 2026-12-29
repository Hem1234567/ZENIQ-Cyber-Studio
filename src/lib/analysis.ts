/* Analysis helpers: entropy, magic bytes, strings, frequency. */
export function shannonEntropy(data: Uint8Array): number {
  if (data.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (const b of data) counts[b]++;
  let h = 0;
  for (const c of counts) {
    if (c === 0) continue;
    const p = c / data.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export interface MagicSig { name: string; ext: string; mime: string; test: (b: Uint8Array) => boolean; ascii?: string; }

const asciiAt = (b: Uint8Array, off: number, s: string) => {
  if (b.length < off + s.length) return false;
  for (let i = 0; i < s.length; i++) if (b[off + i] !== s.charCodeAt(i)) return false;
  return true;
};

export const MAGIC_SIGNATURES: MagicSig[] = [
  { name: 'PNG image', ext: 'png', mime: 'image/png', ascii: '89 50 4E 47 0D 0A 1A 0A', test: (b) => b[0] === 0x89 && asciiAt(b, 1, 'PNG') },
  { name: 'JPEG image', ext: 'jpg', mime: 'image/jpeg', ascii: 'FF D8 FF', test: (b) => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  { name: 'GIF image', ext: 'gif', mime: 'image/gif', ascii: '47 49 46 38', test: (b) => asciiAt(b, 0, 'GIF8') },
  { name: 'BMP image', ext: 'bmp', mime: 'image/bmp', ascii: '42 4D', test: (b) => asciiAt(b, 0, 'BM') },
  { name: 'TIFF image', ext: 'tiff', mime: 'image/tiff', ascii: '49 49 2A 00 / 4D 4D 00 2A', test: (b) => (b[0] === 0x49 && b[1] === 0x49 && b[2] === 0x2a && b[3] === 0) || (b[0] === 0x4d && b[1] === 0x4d && b[2] === 0 && b[3] === 0x2a) },
  { name: 'WEBP image', ext: 'webp', mime: 'image/webp', ascii: 'RIFF....WEBP', test: (b) => asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'WEBP') },
  { name: 'WAV audio', ext: 'wav', mime: 'audio/wav', ascii: 'RIFF....WAVE', test: (b) => asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'WAVE') },
  { name: 'AVI video', ext: 'avi', mime: 'video/x-msvideo', ascii: 'RIFF....AVI ', test: (b) => asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'AVI ') },
  { name: 'PDF document', ext: 'pdf', mime: 'application/pdf', ascii: '25 50 44 46 2D', test: (b) => asciiAt(b, 0, '%PDF-') },
  { name: 'ZIP archive', ext: 'zip', mime: 'application/zip', ascii: '50 4B 03 04', test: (b) => asciiAt(b, 0, 'PK\x03\x04') || asciiAt(b, 0, 'PK\x05\x06') },
  { name: 'GZIP compressed', ext: 'gz', mime: 'application/gzip', ascii: '1F 8B', test: (b) => b[0] === 0x1f && b[1] === 0x8b },
  { name: 'BZIP2 compressed', ext: 'bz2', mime: 'application/x-bzip2', ascii: '42 5A 68', test: (b) => asciiAt(b, 0, 'BZh') },
  { name: 'XZ compressed', ext: 'xz', mime: 'application/x-xz', ascii: 'FD 37 7A 58 5A 00', test: (b) => b[0] === 0xfd && asciiAt(b, 1, '7zXZ\0') },
  { name: 'Zstandard compressed', ext: 'zst', mime: 'application/zstd', ascii: '28 B5 2F FD', test: (b) => b[0] === 0x28 && b[1] === 0xb5 && b[2] === 0x2f && b[3] === 0xfd },
  { name: '7-Zip archive', ext: '7z', mime: 'application/x-7z-compressed', ascii: '37 7A BC AF 27 1C', test: (b) => b[0] === 0x37 && b[1] === 0x7a && b[2] === 0xbc && b[3] === 0xaf },
  { name: 'RAR archive', ext: 'rar', mime: 'application/vnd.rar', ascii: '52 61 72 21 1A 07', test: (b) => asciiAt(b, 0, 'Rar!\x1a\x07') },
  { name: 'ELF executable', ext: 'elf', mime: 'application/x-executable', ascii: '7F 45 4C 46', test: (b) => b[0] === 0x7f && asciiAt(b, 1, 'ELF') },
  { name: 'PE / Windows executable', ext: 'exe', mime: 'application/vnd.microsoft.portable-executable', ascii: '4D 5A', test: (b) => asciiAt(b, 0, 'MZ') },
  { name: 'Mach-O executable', ext: 'macho', mime: 'application/x-mach-binary', ascii: 'FE ED FA CE / CF FA ED FE', test: (b) => (b[0] === 0xfe && b[1] === 0xed && b[2] === 0xfa && (b[3] === 0xce || b[3] === 0xcf)) || (b[0] === 0xcf && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe) },
  { name: 'SQLite database', ext: 'sqlite', mime: 'application/vnd.sqlite3', ascii: '53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00', test: (b) => asciiAt(b, 0, 'SQLite format 3\0') },
  { name: 'Java class file', ext: 'class', mime: 'application/java-vm', ascii: 'CA FE BA BE', test: (b) => b[0] === 0xca && b[1] === 0xfe && b[2] === 0xba && b[3] === 0xbe },
  { name: 'WebAssembly binary', ext: 'wasm', mime: 'application/wasm', ascii: '00 61 73 6D', test: (b) => b[0] === 0 && asciiAt(b, 1, 'asm') },
  { name: 'PCAP capture (classic)', ext: 'pcap', mime: 'application/vnd.tcpdump.pcap', ascii: 'D4 C3 B2 A1 / A1 B2 C3 D4', test: (b) => (b[0] === 0xd4 && b[1] === 0xc3 && b[2] === 0xb2 && b[3] === 0xa1) || (b[0] === 0xa1 && b[1] === 0xb2 && b[2] === 0xc3 && b[3] === 0xd4) },
  { name: 'PCAPNG capture', ext: 'pcapng', mime: 'application/x-pcapng', ascii: '0A 0D 0D 0A', test: (b) => b[0] === 0x0a && b[1] === 0x0d && b[2] === 0x0d && b[3] === 0x0a },
  { name: 'OLE2 / MS Office legacy', ext: 'doc', mime: 'application/x-ole-storage', ascii: 'D0 CF 11 E0 A1 B1 1A E1', test: (b) => b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0 },
  { name: 'RIFF (generic)', ext: 'riff', mime: 'application/octet-stream', ascii: '52 49 46 46', test: (b) => asciiAt(b, 0, 'RIFF') },
  { name: 'OGG container', ext: 'ogg', mime: 'application/ogg', ascii: '4F 67 67 53', test: (b) => asciiAt(b, 0, 'OggS') },
  { name: 'FLAC audio', ext: 'flac', mime: 'audio/flac', ascii: '66 4C 61 43', test: (b) => asciiAt(b, 0, 'fLaC') },
  { name: 'MP3 audio (ID3)', ext: 'mp3', mime: 'audio/mpeg', ascii: '49 44 33', test: (b) => asciiAt(b, 0, 'ID3') },
  { name: 'MP4 / ISO BMFF', ext: 'mp4', mime: 'video/mp4', test: (b) => asciiAt(b, 4, 'ftyp') },
  { name: 'Windows EVTX log', ext: 'evtx', mime: 'application/x-evtx', ascii: '45 6C 66 46 69 6C 65 00', test: (b) => asciiAt(b, 0, 'ElfFile\0') },
  { name: 'Windows registry hive', ext: 'hive', mime: 'application/octet-stream', ascii: '72 65 67 66', test: (b) => asciiAt(b, 0, 'regf') },
  { name: 'Python bytecode (PYC)', ext: 'pyc', mime: 'application/x-python-code', test: (b) => b.length > 4 && b[0] === 0x6f && b[1] === 0x0d && b[2] === 0x0d && b[3] === 0x0a },
  { name: 'DEX (Android)', ext: 'dex', mime: 'application/x-dex', ascii: '64 65 78 0A', test: (b) => asciiAt(b, 0, 'dex\n') },
  { name: 'SWF (Flash)', ext: 'swf', mime: 'application/x-shockwave-flash', test: (b) => asciiAt(b, 0, 'FWS') || asciiAt(b, 0, 'CWS') || asciiAt(b, 0, 'ZWS') },
];

export function identifyMagic(b: Uint8Array): MagicSig | null {
  for (const sig of MAGIC_SIGNATURES) if (sig.test(b)) return sig;
  return null;
}

/** Extract printable strings from bytes. */
export function extractStrings(data: Uint8Array, minLen: number, encoding: 'ascii' | 'utf16le' | 'both' = 'ascii'): string[] {
  const results: string[] = [];
  if (encoding === 'ascii' || encoding === 'both') {
    let cur = '';
    let start = 0;
    for (let i = 0; i <= data.length; i++) {
      const c = data[i];
      if (i < data.length && c >= 0x20 && c <= 0x7e) { if (!cur) start = i; cur += String.fromCharCode(c); }
      else {
        if (cur.length >= minLen) results.push(`${start.toString(16).padStart(8, '0')}  ${cur}`);
        cur = '';
      }
    }
  }
  if (encoding === 'utf16le' || encoding === 'both') {
    let cur = '';
    let start = 0;
    for (let i = 0; i + 1 < data.length;) {
      const c = data[i], z = data[i + 1];
      if (z === 0 && c >= 0x20 && c <= 0x7e) { if (!cur) start = i; cur += String.fromCharCode(c); i += 2; }
      else {
        if (cur.length >= minLen) results.push(`${start.toString(16).padStart(8, '0')}  [UTF-16LE] ${cur}`);
        cur = '';
        i += 1;
      }
    }
    if (cur.length >= minLen) results.push(`${start.toString(16).padStart(8, '0')}  [UTF-16LE] ${cur}`);
  }
  return results;
}
