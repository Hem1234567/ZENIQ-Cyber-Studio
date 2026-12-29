import { textTool, pNum, pSel } from '../../registry/helpers';
import { type ToolDef } from '../../registry/types';
import { requireFile } from '../../registry/types';
import { identifyMagic, extractStrings, shannonEntropy, MAGIC_SIGNATURES } from '../../lib/analysis';
import { utf8Encode, utf8Decode, bytesToHex } from '../../lib/codecs';
import { hexDump } from '../../lib/binary';
import { computeHash, HASH_ALGOS, type HashAlgo } from '../modern-crypto';

export const digitalForensicsTools: ToolDef[] = [
  textTool({
    id: 'file-identify', name: 'File Identifier (Magic Bytes)', category: 'digital-forensics', subcategory: 'Identification',
    keywords: ['file', 'type', 'magic', 'signature', 'mime', 'extension', 'identify'],
    description: 'Identify a file type from its magic bytes, with size, entropy, SHA-256 and a hex preview. The file extension is not trusted.',
    fileInput: true,
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const sig = identifyMagic(bytes);
      const sig2 = identifyMagic(bytes.subarray(0, 16));
      const ent = shannonEntropy(bytes.subarray(0, 65536));
      const sha = await computeHash('sha256', bytes);
      const lines = [
        `Detected type: ${sig ? `${sig.name} (${sig.mime})` : 'Unknown / no signature match'}`,
        `Suggested extension: ${sig ? '.' + sig.ext : 'unknown'}`,
        `File name supplied: ${ctx.fileName ?? '(none)'}`,
        `Size: ${bytes.length} bytes`,
        `Entropy (first 64 KB): ${ent.toFixed(3)} bits/byte`,
        `SHA-256: ${sha}`,
        sig ? `Signature: ${sig.ascii ?? '(binary)'}` : '',
        '', 'First bytes:',
        hexDump(bytes.subarray(0, 64)),
      ];
      if (sig && sig.ext === 'zip' && bytes.length > 0) lines.push('', 'Note: ZIP-based container (could be .docx, .xlsx, .apk, .jar or .zip). Use the archive tools to list entries.');
      if (sig && sig.ext === 'ole') lines.push('', 'Note: OLE2 compound file (legacy .doc/.xls/.ppt or .msg).');
      void sig2;
      return { output: lines.join('\n') };
    },
    what: 'Reads the first bytes of a file and matches them against known format signatures.',
    when: 'A file has a wrong or missing extension and you need its real type.',
    input: 'Any file. It is read locally and never uploaded.',
    exampleInput: '', exampleOutput: '(attach a file, for example a PNG or PDF)',
    limitations: 'Encrypted or compressed containers hide their inner type. Signature detection cannot prove the file is safe.',
    related: ['hex-dump', 'strings-extract', 'magic-signatures-list', 'file-hash'],
  }),
  textTool({
    id: 'hex-dump', name: 'Hex Dump', category: 'digital-forensics', subcategory: 'Hex editor',
    keywords: ['hex', 'hexdump', 'bytes', 'dump', 'view'],
    description: 'Show text bytes in a classic hex dump with offsets and ASCII column.',
    params: [pNum('maxBytes', 'Maximum bytes to show', 4096)],
    run: (ctx) => ({ output: hexDump(utf8Encode(ctx.text ?? ''), 0, Math.min(1_000_000, Math.max(16, Number(ctx.params.maxBytes) || 4096))) }),
    what: 'Displays bytes as hex and printable characters, 16 bytes per row.',
    when: 'You inspect text or small payloads at byte level.',
    exampleInput: 'Hi', exampleOutput: '00000000  48 69                                             |Hi|',
    limitations: 'Works on the UTF-8 bytes of the Input text. For binary files use File Identifier or Strings.',
    related: ['hex-encode', 'hex-decode', 'file-identify'],
  }),
  textTool({
    id: 'strings-extract', name: 'Strings Extractor', category: 'digital-forensics', subcategory: 'Hex editor',
    keywords: ['strings', 'ascii', 'utf16', 'extract', 'binary', 'text'],
    description: 'Extract printable ASCII and UTF-16LE strings from any file with offsets.',
    fileInput: true,
    params: [pNum('minLen', 'Minimum string length', 4), pSel('encoding', 'Encoding', 'both', [{ value: 'ascii', label: 'ASCII' }, { value: 'utf16le', label: 'UTF-16LE' }, { value: 'both', label: 'Both' }])],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const minLen = Math.min(64, Math.max(3, Math.trunc(Number(ctx.params.minLen)) || 4));
      const found = extractStrings(bytes.subarray(0, 8 * 1024 * 1024), minLen, ctx.params.encoding);
      if (bytes.length > 8 * 1024 * 1024) found.push(`... input limited to the first 8 MB of ${bytes.length} bytes`);
      if (!found.length) return { output: `No strings of length ${minLen} or more were found.` };
      return { output: found.slice(0, 5000).join('\n') + (found.length > 5000 ? `\n... ${found.length - 5000} more strings not shown` : ''), meta: { Strings: String(found.length) } };
    },
    what: 'Finds readable character sequences (like the Unix "strings" command) with file offsets.',
    when: 'You do a first pass over a binary, capture or malware sample.',
    input: 'Any file. Up to 8 MB are scanned.',
    exampleInput: '', exampleOutput: '(attach a file)',
    limitations: 'Scans the first 8 MB and shows at most 5000 strings. Encoded or compressed strings are not found until you unpack them.',
    related: ['file-identify', 'suspicious-strings', 'entropy-analyze'],
  }),
  textTool({
    id: 'entropy-analyze', name: 'Entropy Analyzer', category: 'digital-forensics', subcategory: 'Analysis',
    keywords: ['entropy', 'shannon', 'random', 'packed', 'encrypted'],
    description: 'Compute Shannon entropy of text and show what the value suggests.',
    run: (ctx) => {
      const b = utf8Encode(ctx.text ?? '');
      if (!b.length) return { output: 'Empty input.' };
      const e = shannonEntropy(b);
      let hint = 'Low entropy: repetitive or structured data.';
      if (e > 4.5) hint = 'Medium entropy: text-like or structured data.';
      if (e > 6.2) hint = 'High entropy: compressed, encrypted or random data.';
      if (e > 7.5) hint = 'Very high entropy: likely compressed or encrypted.';
      return { output: `Bytes: ${b.length}\nEntropy: ${e.toFixed(4)} bits per byte (max 8.0)\nAssessment: ${hint}` };
    },
    what: 'Measures how random the bytes are (0 = constant, 8 = fully random).',
    when: 'You check whether a file or section is packed or encrypted.',
    exampleInput: 'Hello', exampleOutput: 'Bytes: 5\nEntropy: 1.9219 bits per byte (max 8.0)\nAssessment: Low entropy: repetitive or structured data.',
    limitations: 'Entropy uses the UTF-8 bytes of the input text. For binary files, the File Identifier and section entropy values help more.',
  }),
  textTool({
    id: 'file-hash', name: 'File Hash', category: 'digital-forensics', subcategory: 'Integrity',
    keywords: ['hash', 'sha256', 'md5', 'sha1', 'checksum', 'file', 'integrity'],
    description: 'Compute MD5, SHA-1, SHA-256, SHA-512, SHA3, BLAKE2b, BLAKE3, RIPEMD-160, CRC32 or Adler-32 of a file.',
    fileInput: true,
    params: [pSel('algo', 'Algorithm', 'sha256', HASH_ALGOS.map((a) => ({ value: a, label: a.toUpperCase() })))],
    engine: 'wasm',
    run: async (ctx) => {
      const { bytes } = requireFile(ctx);
      const algo = ctx.params.algo as HashAlgo;
      const hex = await computeHash(algo, bytes);
      return { output: `${algo.toUpperCase()}: ${hex}\nFile: ${ctx.fileName ?? '(unnamed)'}\nBytes: ${bytes.length}` };
    },
    what: 'Calculates a digest of a whole file for integrity checks.',
    when: 'You verify a download, compare evidence copies or build an IOC value.',
    input: 'Any file. It stays on this computer.',
    exampleInput: '', exampleOutput: '(attach a file)',
    limitations: 'MD5 and SHA-1 are weak against collisions. Use SHA-256 for integrity records.',
  }),
  {
    id: 'magic-signatures-list', name: 'Magic Signature Database', category: 'digital-forensics', subcategory: 'Reference',
    description: 'List all file format signatures used by the File Identifier.',
    keywords: ['magic', 'signatures', 'reference', 'file formats'], input: 'none', output: 'text',
    engine: 'reference', status: 'native', offline: true, verified: true,
    docs: {
      what: 'Shows the signature table of the offline file identifier.', when: 'You want to see which formats the identifier knows.',
      input: 'None.', steps: ['Open this tool to read the table.'],
      exampleInput: '',
      exampleOutput: '',
    },
    run: () => ({ output: `${MAGIC_SIGNATURES.length} signatures:\n\n` + MAGIC_SIGNATURES.map((s) => `${s.name.padEnd(32)} .${s.ext.padEnd(8)} ${s.mime.padEnd(40)} ${s.ascii ?? ''}`).join('\n') }),
  },
  textTool({
    id: 'hash-compare', name: 'Hash Compare', category: 'digital-forensics', subcategory: 'Integrity',
    keywords: ['hash', 'compare', 'verify', 'match', 'ioc'],
    description: 'Compare an expected hash with computed hashes of text; ignores case and spaces.',
    params: [{ id: 'expected', label: 'Expected hash', type: 'text', default: '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824', help: 'Paste the known hash value. The default is the SHA-256 of "hello" for the example.' }],
    run: async (ctx) => {
      const expected = String(ctx.params.expected ?? '').replace(/\s/g, '').toLowerCase();
      if (!expected) return { output: 'Enter an expected hash in the Configuration panel to compare.' };
      const data = utf8Encode(ctx.text ?? '');
      const cands: HashAlgo[] = expected.length === 32 ? ['md5'] : expected.length === 40 ? ['sha1', 'ripemd160'] : expected.length === 64 ? ['sha256', 'sha3-256', 'keccak-256', 'blake2b-512', 'blake3'] : expected.length === 128 ? ['sha512', 'blake2b-512'] : expected.length === 96 ? ['sha3-512'] : ['sha256'];
      const lines: string[] = [];
      let match = false;
      for (const algo of cands) {
        if (algo === ('ntlm' as HashAlgo)) continue;
        const v = await computeHash(algo, data);
        const ok = v.toLowerCase() === expected;
        if (ok) match = true;
        const label: Record<string, string> = { sha1: 'SHA-1', sha256: 'SHA-256', sha512: 'SHA-512', 'sha3-256': 'SHA3-256', 'sha3-512': 'SHA3-512', 'keccak-256': 'Keccak-256', 'blake2b-512': 'BLAKE2b-512', ripemd160: 'RIPEMD-160' };
        lines.push(`${label[algo] ?? algo.toUpperCase()}: ${v}${ok ? '  <-- MATCH' : ''}`);
      }
      lines.unshift(match ? 'RESULT: MATCH' : 'RESULT: NO MATCH', '');
      void bytesToHex; void utf8Decode;
      return { output: lines.join('\n') };
    },
    what: 'Computes hashes of the input text and checks them against an expected value.',
    when: 'You have a known hash and want to confirm the text produces it.',
    exampleInput: 'hello',
    exampleOutput: 'RESULT: MATCH\n\nSHA-256: 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824  <-- MATCH\nSHA3-256: 3338be694f50c5f338814986cdf0686453a888b84f424d792af4b9202398f392\nKeccak-256: 1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8\nBLAKE2b-512: e4cfa39a3d37be31c59609e807970799caa68a19bfaa15135f165085e01d41a65ba1e1b146aeb6bd0092b49eac214c103ccfa3a365954bbbe52f74a2b3620c94\nBLAKE3: ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f',
    limitations: 'Compares text bytes only, not files. Candidate algorithms are picked by the expected hash length.',
  }),
];
