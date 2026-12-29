import { textTool, pNum, pSel } from '../../registry/helpers';
import { ToolError, requireFile, type ToolDef } from '../../registry/types';
import { u16be, u32be, u32le, u16le, asciiAt } from '../../lib/binary';
import { shannonEntropy } from '../../lib/analysis';
import { utf8Decode } from '../../lib/codecs';

export interface PngChunk { type: string; length: number; offset: number; crcOk: boolean; data: Uint8Array; }

export function parsePngChunks(b: Uint8Array): PngChunk[] {
  if (!(b[0] === 0x89 && asciiAt(b, 1, 'PNG') && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a)) throw new ToolError('Not a PNG file (bad signature).', 'Invalid file');
  const chunks: PngChunk[] = [];
  let off = 8;
  while (off + 12 <= b.length) {
    const len = u32be(b, off);
    const type = String.fromCharCode(b[off + 4], b[off + 5], b[off + 6], b[off + 7]);
    if (len > b.length - off - 12) { chunks.push({ type: type + ' (truncated)', length: len, offset: off, crcOk: false, data: b.subarray(off + 8, b.length) }); break; }
    const data = b.subarray(off + 8, off + 8 + len);
    const crc = u32be(b, off + 8 + len);
    const calc = crc32(b.subarray(off + 4, off + 8 + len));
    chunks.push({ type, length: len, offset: off, crcOk: crc === calc, data });
    off += 12 + len;
    if (chunks.length > 10000) break;
  }
  return chunks;
}

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (const b of bytes) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

const PNG_COLORTYPE: Record<number, string> = { 0: 'Grayscale', 2: 'RGB (truecolor)', 3: 'Palette (indexed)', 4: 'Grayscale + alpha', 6: 'RGBA (truecolor + alpha)' };

function jpegSize(b: Uint8Array): { width: number; height: number; components: number; bits: number } | null {
  if (!(b[0] === 0xff && b[1] === 0xd8)) return null;
  let off = 2;
  while (off + 4 <= b.length) {
    if (b[off] !== 0xff) { off++; continue; }
    while (off < b.length && b[off] === 0xff) off++;
    const marker = b[off++];
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (marker === 0xda || marker === 0xd9) break;
    if (off + 2 > b.length) break;
    const len = u16be(b, off);
    if ((marker >= 0xc0 && marker <= 0xc3) || (marker >= 0xc5 && marker <= 0xc7) || (marker >= 0xc9 && marker <= 0xcb) || (marker >= 0xcd && marker <= 0xcf)) {
      if (off + 9 <= b.length) return { bits: b[off + 2], height: u16be(b, off + 3), width: u16be(b, off + 5), components: b[off + 7] };
    }
    off += len;
  }
  return null;
}

/** Parse common image headers (PNG, JPEG, GIF, BMP, WEBP). */
export function imageInfo(b: Uint8Array): string[] {
  const lines: string[] = [];
  if (b[0] === 0x89 && asciiAt(b, 1, 'PNG')) {
    const chunks = parsePngChunks(b);
    const ihdr = chunks.find((c) => c.type === 'IHDR');
    lines.push('Format: PNG');
    if (ihdr && ihdr.data.length >= 13) {
      lines.push(`Dimensions: ${u32be(ihdr.data, 0)} x ${u32be(ihdr.data, 4)} pixels`);
      lines.push(`Bit depth: ${ihdr.data[8]}   Color type: ${ihdr.data[9]} (${PNG_COLORTYPE[ihdr.data[9]] ?? 'unknown'})   Interlace: ${ihdr.data[12]}`);
    }
    lines.push(`Chunks: ${chunks.map((c) => c.type + '(' + c.length + ')').join(' ')}`);
    const bad = chunks.filter((c) => !c.crcOk);
    if (bad.length) lines.push(`WARNING: ${bad.length} chunk(s) have a bad CRC: ${bad.map((c) => c.type).join(', ')}`);
    const iend = chunks.findIndex((c) => c.type === 'IEND');
    if (iend >= 0) {
      const endOff = chunks[iend].offset + 12 + chunks[iend].length;
      if (b.length > endOff) lines.push(`Trailing data after IEND: ${b.length - endOff} bytes (possible appended payload)`);
    }
  } else if (b[0] === 0xff && b[1] === 0xd8) {
    const j = jpegSize(b);
    lines.push('Format: JPEG');
    if (j) { lines.push(`Dimensions: ${j.width} x ${j.height} pixels   Components: ${j.components}   Precision: ${j.bits} bits`); }
    else lines.push('Dimensions: could not find a SOF marker (truncated JPEG?)');
    const eoi = b.lastIndexOf(0xff) - 1;
    const lastEoi = lastIndexOfPair(b, 0xff, 0xd9);
    if (lastEoi >= 0 && lastEoi + 2 < b.length) lines.push(`Trailing data after EOI marker: ${b.length - lastEoi - 2} bytes`);
    void eoi;
  } else if (asciiAt(b, 0, 'GIF8')) {
    lines.push('Format: GIF');
    lines.push(`Dimensions: ${u16le(b, 6)} x ${u16le(b, 8)} pixels`);
    lines.push(`Version: ${String.fromCharCode(b[3], b[4], b[5])}   Global color table: ${b[10] & 0x80 ? 'yes' : 'no'}   Colors: ${2 ** ((b[10] & 7) + 1)}`);
  } else if (asciiAt(b, 0, 'BM')) {
    lines.push('Format: BMP');
    if (b.length >= 30) {
      lines.push(`Dimensions: ${u32le(b, 18)} x ${Math.abs(u32le(b, 22) | 0)} pixels   Bits per pixel: ${u16le(b, 28)}   Pixel offset: ${u32le(b, 10)}`);
    }
  } else if (asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'WEBP')) {
    lines.push('Format: WEBP');
    const fourcc = String.fromCharCode(b[12], b[13], b[14], b[15]);
    lines.push(`Chunk: ${fourcc}`);
    if (fourcc === 'VP8X' && b.length >= 30) lines.push(`Dimensions: ${1 + (b[24] | (b[25] << 8) | (b[26] << 16))} x ${1 + (b[27] | (b[28] << 8) | (b[29] << 16))} pixels`);
    if (fourcc === 'VP8 ' && b.length >= 30) lines.push(`Dimensions: ${u16le(b, 26) & 0x3fff} x ${u16le(b, 28) & 0x3fff} pixels`);
    if (fourcc === 'VP8L' && b.length >= 25) {
      const bits = u32le(b, 21);
      lines.push(`Dimensions: ${(bits & 0x3fff) + 1} x ${((bits >> 14) & 0x3fff) + 1} pixels`);
    }
  } else {
    throw new ToolError('Unsupported image format. Supported: PNG, JPEG, GIF, BMP, WEBP.', 'Unsupported variant', 'Convert the image, or inspect it with File Identifier.');
  }
  lines.push(`File size: ${b.length} bytes   Entropy: ${shannonEntropy(b.subarray(0, 65536)).toFixed(3)} bits/byte`);
  return lines;
}

function lastIndexOfPair(b: Uint8Array, a: number, c: number): number {
  for (let i = b.length - 2; i >= 0; i--) if (b[i] === a && b[i + 1] === c) return i;
  return -1;
}

/** Decode image bytes to RGBA pixels using the browser canvas (available in the app, not in Node tests). */
async function decodePixels(bytes: Uint8Array, mime: string): Promise<{ data: Uint8ClampedArray; width: number; height: number }> {
  if (typeof document === 'undefined' || typeof createImageBitmap === 'undefined' && typeof Image === 'undefined') throw new ToolError('Image pixel decoding needs the browser canvas (not available in this test environment).', 'Unsupported here');
  const blob = new Blob([bytes as unknown as BlobPart], { type: mime });
  const url = URL.createObjectURL(blob);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    if (img.naturalWidth * img.naturalHeight > 40_000_000) throw new ToolError('Image has more than 40 megapixels (limit).', 'Resource limit');
    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
    const g = canvas.getContext('2d', { willReadFrequently: true });
    if (!g) throw new ToolError('Could not create a 2D canvas context.', 'Environment error');
    g.drawImage(img, 0, 0);
    const id = g.getImageData(0, 0, canvas.width, canvas.height);
    return { data: id.data, width: canvas.width, height: canvas.height };
  } catch (e) {
    if (e instanceof ToolError) throw e;
    throw new ToolError('The image could not be decoded by this browser.', 'Invalid file', 'Check that the file is a valid image.');
  } finally { URL.revokeObjectURL(url); }
}

export const imageStegoTools: ToolDef[] = [
  textTool({
    id: 'png-chunks', name: 'PNG Chunk Inspector', category: 'image-stego', subcategory: 'PNG',
    keywords: ['png', 'chunks', 'ihdr', 'text', 'metadata', 'stego', 'crc'],
    description: 'List PNG chunks with lengths, CRC status, text chunks (tEXt/iTXt/zTXt metadata) and trailing data after IEND.',
    fileInput: true, accept: ['.png'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const chunks = parsePngChunks(bytes);
      const out: string[] = [];
      const ihdr = chunks.find((c) => c.type === 'IHDR');
      if (ihdr && ihdr.data.length >= 13) out.push(`IHDR: ${u32be(ihdr.data, 0)}x${u32be(ihdr.data, 4)}, bit depth ${ihdr.data[8]}, color type ${ihdr.data[9]} (${PNG_COLORTYPE[ihdr.data[9]] ?? '?'}), interlace ${ihdr.data[12]}`);
      out.push('', 'Chunks:');
      out.push('Offset    Length  CRC   Type   Details');
      for (const c of chunks) {
        let extra = '';
        if (c.type === 'tEXt') { const z = c.data.indexOf(0); extra = z >= 0 ? `${utf8Decode(c.data.subarray(0, z))} = ${utf8Decode(c.data.subarray(z + 1)).slice(0, 200)}` : utf8Decode(c.data).slice(0, 200); }
        if (c.type === 'iTXt' || c.type === 'zTXt') { const z = c.data.indexOf(0); extra = `keyword "${z >= 0 ? utf8Decode(c.data.subarray(0, z)) : '?'}" (${c.type === 'zTXt' ? 'zlib compressed text' : 'international text'})`; }
        if (c.type === 'IHDR' || c.type === 'PLTE' || c.type === 'IDAT' || c.type === 'IEND' || c.type === 'pHYs' || c.type === 'gAMA' || c.type === 'tRNS' || c.type === 'iCCP' || c.type === 'eXIf') extra = c.type === 'PLTE' ? `${c.length / 3} palette colors` : c.type === 'pHYs' && c.length >= 9 ? `${u32be(c.data, 0)} x ${u32be(c.data, 4)} ${c.data[8] === 1 ? 'pixels/m' : 'aspect'}` : '';
        const unknown = !['IHDR', 'PLTE', 'IDAT', 'IEND', 'tEXt', 'iTXt', 'zTXt', 'pHYs', 'gAMA', 'cHRM', 'sRGB', 'iCCP', 'tRNS', 'bKGD', 'sBIT', 'tIME', 'eXIf', 'acTL', 'fcTL', 'fdAT'].includes(c.type) && !c.type.startsWith('IDAT');
        out.push(`${c.offset.toString(16).padStart(8, '0')}  ${String(c.length).padStart(6)}  ${c.crcOk ? 'ok  ' : 'BAD '}  ${c.type.padEnd(5)}  ${unknown ? '[unknown chunk] ' : ''}${extra}`);
      }
      const iend = chunks.findIndex((c) => c.type === 'IEND');
      const endOff = iend >= 0 ? chunks[iend].offset + 12 + chunks[iend].length : -1;
      if (iend >= 0 && bytes.length > endOff) out.push('', `Trailing data after IEND: ${bytes.length - endOff} bytes. Possible appended payload.`);
      const idat = chunks.filter((c) => c.type === 'IDAT').reduce((s, c) => s + c.length, 0);
      out.push('', `Total IDAT data: ${idat} bytes`);
      return { output: out.join('\n') };
    },
    what: 'Shows the internal structure of a PNG file, including hidden text metadata and appended data.',
    when: 'You check a PNG for text chunks, unknown chunks or data appended after the image.',
    input: 'A PNG file.',
    exampleInput: '', exampleOutput: '(attach a PNG file)',
    limitations: 'Shows chunk metadata only. It does not decode zTXt/iTXt compressed text or image pixels.',
    related: ['image-info', 'image-lsb-extract', 'file-identify'],
  }),
  textTool({
    id: 'image-info', name: 'Image Info & Dimensions', category: 'image-stego', subcategory: 'Inspection',
    keywords: ['image', 'dimensions', 'png', 'jpeg', 'gif', 'bmp', 'webp', 'info'],
    description: 'Read format and dimensions of PNG, JPEG, GIF, BMP and WEBP files, plus entropy and format-specific hints.',
    fileInput: true, accept: ['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: imageInfo(bytes).join('\n') };
    },
    what: 'Reads image headers without loading the full image.',
    when: 'You need dimensions and format facts for a report or a puzzle.',
    input: 'An image file (PNG, JPEG, GIF, BMP, WEBP).',
    exampleInput: '', exampleOutput: '(attach an image file)',
    limitations: 'Reads headers only. EXIF uses the EXIF Reader tool.',
  }),
  textTool({
    id: 'exif-read', name: 'EXIF Metadata Reader', category: 'image-stego', subcategory: 'Metadata',
    keywords: ['exif', 'gps', 'metadata', 'camera', 'photo', 'jpeg', 'png', 'heic'],
    description: 'Read EXIF, XMP, IPTC and GPS metadata from JPEG, PNG, WEBP, HEIC, TIFF and AVIF images with the exifr library.',
    fileInput: true, accept: ['.jpg', '.jpeg', '.png', '.webp', '.heic', '.tif', '.tiff', '.avif'],
    engine: 'embedded',
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const exifr = await import('exifr');
      let data: Record<string, any> | undefined;
      try { data = await exifr.parse(bytes, { gps: true, tiff: true, exif: true, icc: false, iptc: true, xmp: true, mergeOutput: true }); }
      catch (e) { throw new ToolError(`EXIF parse failed: ${(e as Error).message}`, 'Invalid file'); }
      if (!data || !Object.keys(data).length) return { output: 'No EXIF/XMP/IPTC metadata found in this file.' };
      const lines: string[] = [];
      if (data.latitude !== undefined && data.longitude !== undefined) lines.push(`GPS: ${Number(data.latitude).toFixed(6)}, ${Number(data.longitude).toFixed(6)}`);
      if (data.Model || data.Make) lines.push(`Camera: ${[data.Make, data.Model].filter(Boolean).join(' ')}`);
      if (data.DateTimeOriginal || data.CreateDate || data.ModifyDate) lines.push(`Dates: ${[data.DateTimeOriginal, data.CreateDate, data.ModifyDate].filter(Boolean).map((d: any) => d instanceof Date ? d.toISOString() : String(d)).join(' | ')}`);
      if (data.Software) lines.push(`Software: ${data.Software}`);
      if (data.lensModel || data.FocalLength) lines.push(`Lens: ${[data.lensModel, data.FocalLength ? data.FocalLength + 'mm' : ''].filter(Boolean).join(' ')}`);
      lines.push('', 'All fields:');
      for (const [k, v] of Object.entries(data).slice(0, 200)) {
        if (v === undefined || v === null) continue;
        let s: string;
        if (v instanceof Date) s = v.toISOString(); else if (v instanceof Uint8Array) s = `[${v.length} bytes]`; else if (typeof v === 'object') s = JSON.stringify(v).slice(0, 200); else s = String(v).slice(0, 300);
        lines.push(`  ${k}: ${s}`);
      }
      return { output: lines.join('\n') };
    },
    what: 'Extracts camera, date, software and GPS metadata that can reveal how and where a photo was made.',
    when: 'You check what a photo reveals before you share it.',
    input: 'An image file with EXIF data (usually JPEG or HEIC).',
    exampleInput: '', exampleOutput: '(attach an image with EXIF metadata)',
    limitations: 'Only reads metadata present in the file. Stripped metadata cannot be recovered.',
  }),
  textTool({
    id: 'qr-decode', name: 'QR Code Decoder', category: 'image-stego', subcategory: 'Barcodes',
    keywords: ['qr', 'qrcode', 'barcode', 'decode', 'scan', 'image'],
    description: 'Decode a QR code from an image file, locally with jsQR (no network).',
    fileInput: true, accept: ['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp'],
    engine: 'embedded',
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const { default: jsQR } = await import('jsqr');
      const { data, width, height } = await decodePixels(bytes, 'image/png');
      const res = jsQR(data, width, height, { inversionAttempts: 'attemptBoth' });
      if (!res) return { output: 'No QR code was found in this image.' };
      const lines = [`Decoded text (${res.data.length} characters):`, res.data, '', `QR version: ${res.version}   Position: ${res.location.topLeftCorner.x},${res.location.topLeftCorner.y}`];
      if (/^https?:\/\//i.test(res.data)) lines.push('', 'Warning: this QR code contains a URL. Check it carefully before opening.');
      if (/^otpauth:\/\//i.test(res.data)) lines.push('', 'This looks like a 2FA secret. Keep it private.');
      return { output: lines.join('\n') };
    },
    what: 'Finds and decodes a QR code in an image.',
    when: 'You get a QR code screenshot and cannot scan it with a phone.',
    input: 'An image file with a QR code.',
    exampleInput: '', exampleOutput: '(attach an image with a QR code)',
    limitations: 'Needs the browser canvas to decode pixels. Very small, blurry or damaged codes may not decode.',
  }),
  textTool({
    id: 'image-lsb-extract', name: 'Image LSB Extractor', category: 'image-stego', subcategory: 'LSB',
    keywords: ['lsb', 'steganography', 'hidden', 'pixel', 'bits', 'extract', 'image'],
    description: 'Read a length-prefixed payload (32-bit big-endian length, then bytes) from the least significant bits of one RGBA channel.',
    fileInput: true, accept: ['.png', '.bmp', '.gif'],
    params: [pSel('channel', 'Channel', 'r', [{ value: 'r', label: 'Red' }, { value: 'g', label: 'Green' }, { value: 'b', label: 'Blue' }, { value: 'a', label: 'Alpha' }]), pNum('maxBytes', 'Maximum payload bytes', 1000000)],
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const { data, width, height } = await decodePixels(bytes, 'image/png');
      const idx = ({ r: 0, g: 1, b: 2, a: 3 } as Record<string, number>)[String(ctx.params.channel)] ?? 0;
      const total = width * height;
      const maxBytes = Math.min(10_000_000, Math.max(1, Number(ctx.params.maxBytes) || 1_000_000));
      const bit = (i: number) => data[i * 4 + idx] & 1;
      if (total < 32) throw new ToolError('Image is too small to hold an LSB header.', 'Invalid file');
      let declared = 0;
      for (let i = 0; i < 32; i++) declared = ((declared << 1) | bit(i)) >>> 0;
      if (declared === 0 || declared > maxBytes || 32 + declared * 8 > total) {
        const previewBits: number[] = [];
        for (let i = 0; i < Math.min(total, 232); i++) previewBits.push(bit(i));
        let preview = '';
        for (let i = 0; i + 8 <= previewBits.length; i += 8) { let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | previewBits[i + j]; preview += v >= 32 && v < 127 ? String.fromCharCode(v) : '.'; }
        throw new ToolError(`No valid LSB header found (declared length ${declared} bytes, image capacity ${Math.floor(total / 8)} bytes). First raw LSB bytes: ${preview}`, 'No payload', 'Try another channel, or the payload may not use a 32-bit length prefix.');
      }
      const out = new Uint8Array(declared);
      for (let n = 0; n < declared; n++) { let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | bit(32 + n * 8 + j); out[n] = v; }
      const isText = !out.subarray(0, 1024).some((b) => b === 0);
      const text = utf8Decode(out.subarray(0, 200000));
      const printable = text.replace(/[^\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]/g, '.');
      return { output: `Extracted ${declared} bytes from channel ${String(ctx.params.channel).toUpperCase()}\n\n${isText ? printable : 'Binary payload. Use Export to save the bytes.'}`, bytes: out, meta: { Bytes: String(declared), Image: `${width}x${height}` } };
    },
    what: 'Reads hidden bytes stored in the lowest bit of image color values.',
    when: 'You solve an image steganography challenge that uses a length-prefixed LSB payload.',
    input: 'A lossless image (PNG, BMP or GIF). JPEG compression destroys LSB data.',
    exampleInput: '', exampleOutput: '(attach an image with an LSB payload)',
    errors: 'Without a valid 32-bit length header, the tool shows the first raw LSB bytes to help you identify a different scheme.',
    limitations: 'Uses the browser canvas (RGBA pixels). Channel order is RGBA. Payloads without a length prefix, or with a different bit order, are not decoded.',
  }),
];
