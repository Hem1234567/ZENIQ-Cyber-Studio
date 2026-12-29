import { textTool, pText, pNum } from '../../registry/helpers';
import { ToolError, requireFile, type ToolDef } from '../../registry/types';
import { parseZipDirectory, zipList } from '../../lib/archive';
import { identifyMagic } from '../../lib/analysis';
import { hexDump } from '../../lib/binary';
import { utf8Decode } from '../../lib/codecs';

const MAX_UNZIP = 128 * 1024 * 1024; // 128 MB hard limit on decompressed entry size

export const archiveTools: ToolDef[] = [
  textTool({
    id: 'zip-list', name: 'ZIP Archive Inspector', category: 'archives', subcategory: 'ZIP',
    keywords: ['zip', 'archive', 'list', 'inspect', 'entries', 'docx', 'jar', 'apk'],
    description: 'List ZIP entries with sizes, compression method and CRC32. Flags encrypted entries and unsafe paths (path traversal, absolute paths).',
    fileInput: true, accept: ['.zip', '.docx', '.xlsx', '.pptx', '.jar', '.apk', '.war', '.odt'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const entries = parseZipDirectory(bytes);
      return { output: zipList(entries), meta: { Entries: String(entries.length) } };
    },
    what: 'Reads the ZIP central directory without extracting anything.',
    when: 'You inspect an archive, Office document or APK before you open it.',
    input: 'A ZIP-based file (.zip, .docx, .apk, .jar and similar).',
    exampleInput: '', exampleOutput: '(attach a ZIP file)',
    errors: 'An error appears for non-ZIP files, truncated archives and ZIP64 files.',
    limitations: 'ZIP64 and data descriptors are handled only when the central directory is valid. Listing does not decompress data.',
    related: ['zip-extract', 'gzip-inspect', 'apk-inspect'],
  }),
  textTool({
    id: 'zip-extract', name: 'ZIP Safe Extract (one entry)', category: 'archives', subcategory: 'ZIP',
    keywords: ['zip', 'extract', 'unzip', 'safe', 'entry'],
    description: 'Extract one entry from a ZIP to memory. Blocks path traversal names, encrypted entries, unsupported methods and entries over 128 MB. Output can be exported.',
    fileInput: true, accept: ['.zip', '.docx', '.xlsx', '.jar', '.apk'], outputType: 'bytes',
    params: [pText('entry', 'Entry name', '', 'Exact entry name from the ZIP listing.'), pNum('maxSize', 'Maximum size in MB', 32)],
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const name = String(ctx.params.entry ?? '');
      if (!name) throw new ToolError('No entry name given.', 'Missing parameter', 'Copy an entry name from ZIP Archive Inspector into the Entry name field.');
      const entries = parseZipDirectory(bytes);
      const e = entries.find((x) => x.name === name);
      if (!e) throw new ToolError(`Entry "${name}" was not found in the archive.`, 'Invalid input', 'Use the exact name from the ZIP listing.');
      if (e.unsafePath) throw new ToolError(`Entry "${name}" has an unsafe path and is blocked.`, 'Security block', 'The name contains "..", an absolute path or a drive letter.');
      if (e.encrypted) throw new ToolError('Entry is encrypted and cannot be extracted here.', 'Unsupported variant', 'Decrypt the archive with its password first.');
      if (e.isDir) throw new ToolError('Entry is a directory, not a file.', 'Invalid input');
      const maxMB = Math.min(128, Math.max(1, Math.trunc(Number(ctx.params.maxSize)) || 32));
      if (e.uncompSize > maxMB * 1024 * 1024) throw new ToolError(`Entry is larger than the ${maxMB} MB limit.`, 'Resource limit');
      if (e.method !== 0 && e.method !== 8) throw new ToolError(`Compression method ${e.methodName} is not supported (Stored and Deflate only).`, 'Unsupported variant');
      const { unzipSync } = await import('fflate');
      let out: Uint8Array;
      try {
        // Extract only the selected entry by filtering after decompression of the stream.
        const all = unzipSync(bytes, { filter: (f) => f.name === e.name });
        out = all[e.name];
      } catch { throw new ToolError('Decompression failed: the archive data is corrupt.', 'Invalid file'); }
      if (!out) throw new ToolError('Entry could not be decompressed.', 'Invalid file');
      if (out.length > maxMB * 1024 * 1024) throw new ToolError('Decompressed entry exceeds the size limit (possible zip bomb).', 'Resource limit');
      const isText = /\.(txt|md|json|xml|csv|log|html?|js|ts|py|ps1|yml|yaml|ini|conf)$/i.test(e.name) || (out.length < 4096 && !out.some((b) => b === 0));
      return {
        output: isText ? utf8Decode(out.subarray(0, 200000)) : hexDump(out.subarray(0, 512)),
        bytes: out,
        meta: { Entry: e.name, Size: String(out.length), CRC32: e.crc32.toString(16) },
      };
    },
    what: 'Decompresses a single safe entry to memory for viewing or export.',
    when: 'You want to read one file inside an archive without writing files to disk automatically.',
    input: 'A ZIP-based file. Set the entry name in Configuration.',
    exampleInput: '', exampleOutput: '(attach a ZIP file and enter an entry name)',
    errors: 'Unsafe paths, encryption, unknown compression and large entries are refused with a clear message.',
    limitations: 'Stored and Deflate only. Max 128 MB. Nothing is written to disk unless you press Export.',
  }),
  textTool({
    id: 'gzip-inspect', name: 'GZIP Decompress & Inspect', category: 'archives', subcategory: 'GZIP',
    keywords: ['gzip', 'gz', 'decompress', 'gunzip', 'inspect'],
    description: 'Decompress a .gz file in memory (limit 128 MB), show the size, a text/hex preview and allow export.',
    fileInput: true, accept: ['.gz', '.gzip'], outputType: 'bytes',
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      if (!(bytes[0] === 0x1f && bytes[1] === 0x8b)) throw new ToolError('Not a GZIP file (missing 1F 8B header).', 'Invalid file');
      const { gunzipSync } = await import('fflate');
      let out: Uint8Array;
      try { out = gunzipSync(bytes, { out: new Uint8Array(MAX_UNZIP) }); }
      catch (e) { throw new ToolError(`GZIP decompression failed: ${(e as Error).message}. The file may be corrupt or larger than 128 MB.`, 'Invalid file'); }
      out = out.slice();
      const isText = out.length > 0 && !out.subarray(0, 4096).some((b) => b === 0);
      return {
        output: `Decompressed size: ${out.length} bytes\n\n${isText ? utf8Decode(out.subarray(0, 200000)) : hexDump(out.subarray(0, 512))}`,
        bytes: out,
        meta: { Size: String(out.length) },
      };
    },
    what: 'Inflates a GZIP stream and previews the content.',
    when: 'You inspect a compressed log or payload.',
    input: 'A .gz file.',
    exampleInput: '', exampleOutput: '(attach a .gz file)',
    limitations: 'Output is capped at 128 MB and previews at 200 KB. Corrupt streams give an error.',
  }),
  textTool({
    id: 'archive-format-identify', name: 'Archive Format Identifier', category: 'archives', subcategory: 'Identification',
    keywords: ['archive', 'format', 'identify', 'zip', 'rar', '7z', 'tar', 'gzip'],
    description: 'Identify an archive format from magic bytes and list ZIP entries if it is a ZIP.',
    fileInput: true,
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const sig = identifyMagic(bytes);
      const lines: string[] = [];
      if (sig) lines.push(`Detected: ${sig.name} (.${sig.ext}, ${sig.mime})`);
      else if (bytes.length >= 262 && bytes[257] === 0x75 && bytes[258] === 0x73 && bytes[259] === 0x74 && bytes[260] === 0x61 && bytes[261] === 0x72) lines.push('Detected: TAR archive (ustar header)');
      else lines.push('No known archive signature matched.');
      if (sig?.ext === 'tar') lines.push('Note: TAR has no compression and no index. Use tar tools on the command line to extract.');
      if (/\.(tar\.gz|tgz)$/i.test(ctx.fileName ?? '') && sig?.ext === 'gz') lines.push('Note: file name suggests a gzip-compressed TAR.');
      if (sig?.ext === 'gzip') lines.push('Decompress with GZIP Decompress & Inspect to see the inner content.');
      if (bytes.length >= 265 && String.fromCharCode(...bytes.subarray(257, 262)) === 'ustar') lines.push('TAR header found at offset 257.');
      return { output: lines.join('\n') };
    },
    what: 'Checks archive signatures and gives a next step.',
    when: 'You get an unknown archive and want to know its container format.',
    input: 'Any archive file.',
    exampleInput: '', exampleOutput: '(attach an archive file)',
    limitations: 'Detects container format only. It does not unpack RAR, 7z or TAR archives.',
  }),
];
