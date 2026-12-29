import { textTool } from '../../registry/helpers';
import { ToolError, requireFile, type ToolDef } from '../../registry/types';
import { u32be, u16be, u32le, asciiAt, readCString } from '../../lib/binary';
import { shannonEntropy } from '../../lib/analysis';
import { identifyMagic } from '../../lib/analysis';

interface Box { type: string; size: number; offset: number; headerSize: number; children: Box[]; }

const CONTAINERS = new Set(['moov', 'trak', 'mdia', 'minf', 'stbl', 'edts', 'dinf', 'udta', 'mvex', 'moof', 'traf', 'mfra', 'meta', 'ilst', 'stsd']);

function parseBoxes(b: Uint8Array, start: number, end: number, depth: number): Box[] {
  const boxes: Box[] = [];
  let off = start;
  while (off + 8 <= end && boxes.length < 500) {
    let size = u32be(b, off);
    const type = String.fromCharCode(b[off + 4], b[off + 5], b[off + 6], b[off + 7]).replace(/[^\x20-\x7e]/g, '.');
    let headerSize = 8;
    if (size === 1 && off + 16 <= end) { size = Number((BigInt(u32be(b, off + 8)) << 32n) | BigInt(u32be(b, off + 12))); headerSize = 16; }
    else if (size === 0) size = end - off;
    if (size < headerSize || off + size > end) { boxes.push({ type: type + ' (invalid size)', size: Math.max(0, end - off), offset: off, headerSize, children: [] }); break; }
    const box: Box = { type, size, offset: off, headerSize, children: [] };
    if (depth < 4 && CONTAINERS.has(type)) box.children = parseBoxes(b, off + headerSize, off + size, depth + 1);
    boxes.push(box);
    off += size;
  }
  return boxes;
}

const BRANDS: Record<string, string> = { isom: 'ISO Base Media', mp41: 'MP4 v1', mp42: 'MP4 v2', avc1: 'H.264/AVC', hvc1: 'H.265/HEVC', hev1: 'H.265/HEVC', av01: 'AV1', vp09: 'VP9', mp4a: 'AAC audio', qt: 'QuickTime', M4V: 'MP4 video', '3gp4': '3GPP', dash: 'DASH', msdh: 'Microsoft' };

function printBoxes(boxes: Box[], out: string[], b: Uint8Array, depth = 0): void {
  for (const box of boxes) {
    let extra = '';
    if (box.type === 'ftyp' && box.size >= 12) {
      const major = readCString(b, box.offset + 8, 4);
      const brands: string[] = [];
      for (let o = box.offset + 16; o + 4 <= box.offset + box.size; o += 4) brands.push(readCString(b, o, 4));
      extra = ` major=${major} (${BRANDS[major] ?? 'brand'}) compatible=${brands.join(',')}`;
    }
    if (box.type === 'mvhd') {
      const v = b[box.offset + 8];
      const timescale = v === 1 ? u32be(b, box.offset + 28) : u32be(b, box.offset + 20);
      const duration = v === 1 ? Number((BigInt(u32be(b, box.offset + 32)) << 32n) | BigInt(u32be(b, box.offset + 36))) : u32be(b, box.offset + 24);
      extra = ` timescale=${timescale} duration=${(duration / (timescale || 1)).toFixed(3)}s`;
    }
    if (box.type === 'tkhd') {
      const w = u32be(b, box.offset + box.size - 8) / 65536, h = u32be(b, box.offset + box.size - 4) / 65536;
      extra = ` width=${w} height=${h}`;
    }
    if (box.type === 'stsd') {
      if (box.offset + 24 <= b.length) extra = ` entry=${readCString(b, box.offset + 20, 4)}`;
    }
    if (box.type === 'hdlr' && box.offset + 20 <= b.length) extra = ` handler=${readCString(b, box.offset + 16, 4)}`;
    out.push(`${'  '.repeat(depth)}${box.type}  size=${box.size}  offset=${box.offset}${extra}`);
    if (box.children.length) printBoxes(box.children, out, b, depth + 1);
  }
}

export function inspectMp4(b: Uint8Array): string {
  if (!(b.length >= 12 && asciiAt(b, 4, 'ftyp'))) throw new ToolError('Not an MP4/ISO BMFF file: no ftyp box at offset 4.', 'Invalid file');
  const boxes = parseBoxes(b, 0, b.length, 0);
  const out = ['Format: ISO Base Media (MP4)', `File size: ${b.length} bytes   Entropy: ${shannonEntropy(b.subarray(0, 65536)).toFixed(3)} bits/byte`, '', 'Box tree (depth 4):'];
  printBoxes(boxes, out, b);
  const types = new Set<string>();
  const walk = (bs: Box[]) => bs.forEach((x) => { types.add(x.type); walk(x.children); });
  walk(boxes);
  if (types.has('mdat')) out.push('', 'Note: mdat holds media data. Data appended inside mdat can hide payloads; check with Strings Extractor or hex tools.');
  return out.join('\n');
}

export function inspectAvi(b: Uint8Array): string {
  if (!(asciiAt(b, 0, 'RIFF') && asciiAt(b, 8, 'AVI '))) throw new ToolError('Not an AVI file: missing RIFF/AVI header.', 'Invalid file');
  const out = ['Format: AVI (RIFF)', `RIFF size: ${u32le(b, 4)}   File size: ${b.length} bytes`];
  let off = 12;
  const chunks: string[] = [];
  while (off + 8 <= b.length && chunks.length < 100) {
    const id = readCString(b, off, 4), size = u32le(b, off + 4);
    chunks.push(`${id}(${size})`);
    if (id === 'LIST' && off + 12 <= b.length) {
      const ltype = readCString(b, off + 8, 4);
      chunks[chunks.length - 1] = `LIST[${ltype}](${size})`;
      if (ltype === 'hdrl') {
        let p = off + 12;
        while (p + 8 <= Math.min(b.length, off + 8 + size)) {
          const cid = readCString(b, p, 4), csize = u32le(b, p + 4);
          if (cid === 'avih' && p + 40 <= b.length) {
            out.push(`avih: microseconds/frame=${u32le(b, p + 8)} maxBytesPerSec=${u32le(b, p + 12)} flags=${u32le(b, p + 20)} totalFrames=${u32le(b, p + 24)} streams=${u32le(b, p + 32)} width=${u32le(b, p + 36)} height=${u32le(b, p + 40)}`.replace('height=' + u32le(b, p + 40), ''));
            out.push(`Video: ${u32le(b, p + 36)} x ${u32le(b, p + 40)}   Total frames: ${u32le(b, p + 24)}   Streams: ${u32le(b, p + 32)}   Flags: 0x${u32le(b, p + 20).toString(16)}`);
          }
          if (cid === 'strh' && p + 56 <= b.length) {
            const fccType = readCString(b, p + 8, 4), handler = readCString(b, p + 12, 4);
            out.push(`Stream: type=${fccType} handler=${handler} scale=${u32le(b, p + 28)} rate=${u32le(b, p + 32)} length=${u32le(b, p + 40)}`);
          }
          if (cid === 'strf' && p + 48 <= b.length && size >= 48) {
            const biWidth = u32le(b, p + 12), biHeight = u32le(b, p + 16);
            if (biWidth && biHeight && biWidth < 100000) out.push(`Stream format: ${biWidth} x ${Math.abs(biHeight | 0)}   Bit count: ${u16be(b, p + 22)}   Compression: ${readCString(b, p + 24, 4)}`);
          }
          p += 8 + csize + (csize % 2);
        }
      }
    }
    off += 8 + size + (size % 2);
  }
  out.push('', 'Top-level chunks: ' + chunks.join(' '));
  return out.join('\n');
}

export const videoAnalysisTools: ToolDef[] = [
  textTool({
    id: 'mp4-inspect', name: 'MP4 / ISO BMFF Box Inspector', category: 'video-analysis', subcategory: 'Containers',
    keywords: ['mp4', 'm4v', 'mov', 'isobmff', 'box', 'atom', 'video', 'metadata'],
    description: 'Parse MP4/MOV boxes: ftyp brands, mvhd timing, track dimensions, handlers, sample descriptions and media data notes.',
    fileInput: true, accept: ['.mp4', '.m4v', '.mov', '.3gp', '.m4a'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: inspectMp4(bytes) };
    },
    what: 'Walks the MP4 box tree (the container structure) and shows key fields.',
    when: 'You inspect a video container for metadata, codecs or appended data.',
    input: 'An MP4/MOV/M4V file.',
    exampleInput: '', exampleOutput: '(attach an MP4 file)',
    limitations: 'Box tree is shown to depth 4. It does not decode frames or run codecs. mdat content is not extracted here.',
    related: ['avi-inspect', 'video-container-identify', 'strings-extract'],
  }),
  textTool({
    id: 'avi-inspect', name: 'AVI Inspector', category: 'video-analysis', subcategory: 'Containers',
    keywords: ['avi', 'riff', 'video', 'metadata', 'frames'],
    description: 'Read AVI RIFF header fields: dimensions, frame count, streams and stream format.',
    fileInput: true, accept: ['.avi'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: inspectAvi(bytes) };
    },
    what: 'Parses the main AVI header chunks (avih, strh, strf).',
    when: 'You need video facts from an AVI file without a media player.',
    input: 'An AVI file.',
    exampleInput: '', exampleOutput: '(attach an AVI file)',
    limitations: 'Reads header chunks only. OpenDML AVI > 1 GB and exotic codecs are only partly summarized.',
  }),
  textTool({
    id: 'video-container-identify', name: 'Video Container Identifier', category: 'video-analysis', subcategory: 'Identification',
    keywords: ['video', 'container', 'mkv', 'webm', 'flv', 'mpeg', 'ts', 'identify'],
    description: 'Identify common video containers from signatures: MP4/MOV, AVI, MKV/WebM, FLV, MPEG-TS, OGG, MPEG-PS.',
    fileInput: true,
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const lines: string[] = [];
      const sig = identifyMagic(bytes);
      if (bytes.length >= 4 && bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
        const docType = readCString(bytes.subarray(0, Math.min(bytes.length, 256)), 0, 256);
        const hasWebm = new TextDecoder('latin1').decode(bytes.subarray(0, Math.min(bytes.length, 4096))).includes('webm');
        lines.push(`Detected: ${hasWebm || /webm/i.test(ctx.fileName ?? '') ? 'WebM' : 'Matroska (MKV)'} (EBML header)`);
        void docType;
      } else if (bytes.length >= 4 && bytes[0] === 0x46 && bytes[1] === 0x4c && bytes[2] === 0x56 && bytes[3] === 0x01) lines.push('Detected: FLV (Flash Video)');
      else if (asciiAt(bytes, 4, 'ftyp')) lines.push('Detected: ISO Base Media (MP4/MOV/M4V) - use MP4 Box Inspector');
      else if (asciiAt(bytes, 0, 'RIFF') && asciiAt(bytes, 8, 'AVI ')) lines.push('Detected: AVI - use AVI Inspector');
      else if (asciiAt(bytes, 0, 'OggS')) lines.push('Detected: OGG container');
      else if (bytes.length > 188 && bytes[0] === 0x47 && bytes[188] === 0x47) lines.push('Detected: MPEG Transport Stream (sync byte 0x47 every 188 bytes)');
      else if (bytes.length >= 4 && bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 1 && bytes[3] === 0xba) lines.push('Detected: MPEG Program Stream');
      else if (sig) lines.push(`Signature match: ${sig.name} (.${sig.ext}) - not a known video container`);
      else lines.push('Unknown container. No known video signature matched.');
      lines.push(`File size: ${bytes.length} bytes   Entropy: ${shannonEntropy(bytes.subarray(0, 65536)).toFixed(3)} bits/byte`);
      return { output: lines.join('\n') };
    },
    what: 'Matches the first bytes of a file against video container signatures.',
    when: 'You do not know which media container a file uses.',
    input: 'Any video file.',
    exampleInput: '', exampleOutput: '(attach a video file)',
    limitations: 'Container detection only. Codec and stream details need the MP4 or AVI inspector.',
  }),
];
