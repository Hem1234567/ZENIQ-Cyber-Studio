import { textTool, pText, pNum, pSel, pBool } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';
import {
  utf8Encode, utf8Decode, bytesToHex, hexToBytes, bytesToBinary, binaryToBytes,
  bytesToBase64, base64ToBytes, base32Encode, base32Decode, base32HexEncode, base32HexDecode,
  base16Encode, base16Decode, base58Encode, base58Decode, base58EncodeCheck, base58DecodeCheck,
  base62Encode, base62Decode, base36Encode, base36Decode, base45Encode, base45Decode,
  ascii85Encode, ascii85Decode, base85Encode, base85Decode, base91Encode, base91Decode,
  punycodeEncode, punycodeDecode, baseToBigInt, bigIntToBase,
} from '../../lib/codecs';

export const encodingTools: ToolDef[] = [
  textTool({
    id: 'base64-encode', name: 'Base64 Encode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base64', 'b64', 'encode'], altNames: ['b64encode'],
    description: 'Encode UTF-8 text to standard Base64 (RFC 4648).',
    params: [pSel('mode', 'Alphabet', 'std', [{ value: 'std', label: 'Standard (+/)' }, { value: 'url', label: 'URL safe (-_) without padding' }])],
    run: (ctx) => {
      const b = utf8Encode(requireText(ctx));
      if (ctx.params.mode === 'url') return { output: bytesToBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') };
      return { output: bytesToBase64(b) };
    },
    what: 'Converts text to Base64, a text-safe encoding of binary data.',
    when: 'You need to move binary or text data through a text-only channel or inspect encoded payloads.',
    exampleInput: 'Hello, ZENIQ!', exampleOutput: 'SGVsbG8sIFpFTklRIQ==',
    related: ['base64-decode', 'base32-encode'],
  }),
  textTool({
    id: 'base64-decode', name: 'Base64 Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base64', 'b64', 'decode'], altNames: ['b64decode'],
    description: 'Decode standard or URL-safe Base64 to UTF-8 text.',
    run: (ctx) => {
      let s = requireText(ctx).trim();
      if (!/[+/=]/.test(s) && /[-_]/.test(s)) s = s.replace(/-/g, '+').replace(/_/g, '/');
      return { output: utf8Decode(base64ToBytes(s)) };
    },
    what: 'Decodes Base64 text back to the original text.',
    when: 'You see a Base64 string and want its readable content.',
    exampleInput: 'SGVsbG8sIFpFTklRIQ==', exampleOutput: 'Hello, ZENIQ!',
    errors: 'An error appears when the input contains characters outside the Base64 alphabet.',
    related: ['base64-encode'],
  }),
  textTool({
    id: 'base32-encode', name: 'Base32 Encode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base32', 'rfc4648', 'encode'],
    description: 'Encode text to Base32 (RFC 4648) with padding.',
    run: (ctx) => ({ output: base32Encode(utf8Encode(requireText(ctx))) }),
    what: 'Converts text to Base32, an encoding that uses only A-Z and 2-7.',
    when: 'You work with TOTP secrets, DNS labels or case-insensitive encoded data.',
    exampleInput: 'Hello', exampleOutput: 'JBSWY3DP',
    related: ['base32-decode', 'base32hex-encode'],
  }),
  textTool({
    id: 'base32-decode', name: 'Base32 Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base32', 'rfc4648', 'decode'],
    description: 'Decode RFC 4648 Base32 text to UTF-8 text.',
    run: (ctx) => ({ output: utf8Decode(base32Decode(requireText(ctx))) }),
    what: 'Decodes Base32 text to the original text.',
    when: 'You have Base32 data and want the original content.',
    exampleInput: 'JBSWY3DP', exampleOutput: 'Hello',
    errors: 'An error appears when the input contains a character outside the Base32 alphabet.',
  }),
  textTool({
    id: 'base32hex-encode', name: 'Base32hex Encode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base32hex', 'base32', 'encode'],
    description: 'Encode text with the extended hex Base32 alphabet.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? utf8Decode(base32HexDecode(s)) : base32HexEncode(utf8Encode(s)) };
    },
    what: 'Encodes or decodes Base32hex (0-9, A-V), which keeps alphabetical order.',
    when: 'You work with identifiers that use the Base32hex alphabet.',
    exampleInput: 'Hello', exampleOutput: '91IMOR3F',
  }),
  textTool({
    id: 'base16-encode', name: 'Base16 (Hex) Encode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base16', 'hex', 'encode'],
    description: 'Encode text to uppercase hexadecimal (Base16).',
    run: (ctx) => ({ output: base16Encode(utf8Encode(requireText(ctx))) }),
    what: 'Converts each UTF-8 byte to two hexadecimal digits.',
    when: 'You need a simple byte dump of text.',
    exampleInput: 'Hi', exampleOutput: '4869',
    related: ['base16-decode', 'hex-decode'],
  }),
  textTool({
    id: 'base16-decode', name: 'Base16 (Hex) Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base16', 'hex', 'decode'],
    description: 'Decode hexadecimal (Base16) text to UTF-8 text.',
    run: (ctx) => ({ output: utf8Decode(base16Decode(requireText(ctx))) }),
    what: 'Turns hexadecimal digits back into text.',
    when: 'You have a hex string and want its text form.',
    exampleInput: '48656C6C6F', exampleOutput: 'Hello',
  }),
  textTool({
    id: 'base58-encode', name: 'Base58 Encode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base58', 'bitcoin', 'encode'],
    description: 'Encode text to Base58 (Bitcoin alphabet, no checksum).',
    run: (ctx) => ({ output: base58Encode(utf8Encode(requireText(ctx))) }),
    what: 'Encodes bytes in Base58, which omits similar-looking characters.',
    when: 'You inspect Base58 data or short identifiers.',
    exampleInput: 'Hello', exampleOutput: '9Ajdvzr',
    related: ['base58-decode', 'base58check-encode'],
  }),
  textTool({
    id: 'base58-decode', name: 'Base58 Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base58', 'bitcoin', 'decode'],
    description: 'Decode Base58 text to UTF-8 text.',
    run: (ctx) => ({ output: utf8Decode(base58Decode(requireText(ctx))) }),
    what: 'Decodes Base58 text to bytes and shows them as UTF-8.',
    when: 'You have Base58 data and want the original bytes.',
    exampleInput: '9Ajdvzr', exampleOutput: 'Hello',
    errors: 'An error appears when the input has a character outside the Base58 alphabet (0, O, I and l are not used).',
  }),
  textTool({
    id: 'base58check-encode', name: 'Base58Check Encode/Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base58check', 'bitcoin', 'checksum'],
    description: 'Encode text with a 4-byte double-SHA-256 checksum, or decode and verify it.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }]),
      pBool('header', 'Add version byte 0x00 (Bitcoin mainnet payload)', false)],
    run: (ctx) => {
      const s = requireText(ctx);
      if (ctx.params.direction === 'decode') return { output: bytesToHex(base58DecodeCheck(s, true)) };
      const data = utf8Encode(s);
      const payload = ctx.params.header ? new Uint8Array([0, ...data]) : data;
      return { output: base58EncodeCheck(payload, true) };
    },
    what: 'Adds or verifies the 4-byte Base58Check checksum used by Bitcoin-style addresses.',
    when: 'You check a Base58Check payload or build one for learning.',
    exampleInput: 'Hello', exampleOutput: 'vSxRbq6XzDhP',
    errors: 'Decoding fails if the checksum does not match.',
  }),
  textTool({
    id: 'base62-encode', name: 'Base62 Encode/Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base62', 'encode', 'decode'],
    description: 'Encode text bytes to Base62, or decode Base62 back to text.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? utf8Decode(base62Decode(s.trim())) : base62Encode(utf8Encode(s)) };
    },
    what: 'Converts byte data to a compact alphanumeric (0-9, A-Z, a-z) number.',
    when: 'You work with short URLs or IDs that use Base62.',
    exampleInput: 'Hello', exampleOutput: '5TP3P3v',
  }),
  textTool({
    id: 'base36-encode', name: 'Base36 Encode/Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base36', 'encode', 'decode'],
    description: 'Encode text bytes to Base36 (0-9, A-Z) or decode Base36 to text.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? utf8Decode(base36Decode(s.trim())) : base36Encode(utf8Encode(s)) };
    },
    what: 'Converts byte data to a case-insensitive alphanumeric number.',
    when: 'You inspect IDs or data encoded in Base36.',
    exampleInput: 'Hello', exampleOutput: '3YUD78MN',
  }),
  textTool({
    id: 'base45-encode', name: 'Base45 Encode/Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base45', 'rfc9285', 'qr', 'encode'],
    description: 'Encode or decode Base45 (RFC 9285), used in EU digital COVID certificates.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? utf8Decode(base45Decode(s)) : base45Encode(utf8Encode(s)) };
    },
    what: 'Converts bytes to Base45 text, an alphabet made for QR codes.',
    when: 'You decode QR payloads that use Base45.',
    exampleInput: 'Hello!!', exampleOutput: '%69 VD92EX0',
  }),
  textTool({
    id: 'base85-encode', name: 'Base85 (RFC 1924) Encode/Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base85', 'rfc1924', 'encode'],
    description: 'Encode or decode the RFC 1924 Base85 alphabet.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? utf8Decode(base85Decode(s)) : base85Encode(utf8Encode(s)) };
    },
    what: 'Converts bytes to a compact Base85 form.',
    when: 'You work with Git-style or RFC 1924 Base85 data.',
    exampleInput: 'Hello', exampleOutput: 'NM&qnZv',
  }),
  textTool({
    id: 'ascii85-encode', name: 'Ascii85 (Adobe) Encode/Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['ascii85', 'a85', 'adobe', 'encode'],
    description: 'Encode or decode Adobe Ascii85, used in PostScript and PDF files.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? utf8Decode(ascii85Decode(s)) : ascii85Encode(utf8Encode(s)) };
    },
    what: 'Converts bytes to Ascii85 text and back.',
    when: 'You inspect PDF streams that use ASCII85Decode.',
    exampleInput: 'Hello', exampleOutput: '87cURDZ',
  }),
  textTool({
    id: 'base91-encode', name: 'Base91 Encode/Decode', category: 'encoding', subcategory: 'Base encodings',
    keywords: ['base91', 'b91', 'encode'],
    description: 'Encode or decode basE91.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? utf8Decode(base91Decode(s)) : base91Encode(utf8Encode(s)) };
    },
    what: 'Converts bytes to basE91 text and back.',
    when: 'You see basE91 data in a challenge or sample.',
    exampleInput: 'Hello', exampleOutput: '>OwJh>A',
  }),
  textTool({
    id: 'hex-encode', name: 'Text to Hex/Binary', category: 'encoding', subcategory: 'Bytes',
    keywords: ['hex', 'binary', 'bits', 'encode'],
    description: 'Show text as hex bytes or as 8-bit binary.',
    params: [pSel('format', 'Output format', 'hex', [{ value: 'hex', label: 'Hex (space separated)' }, { value: 'hex-upper', label: 'Hex uppercase' }, { value: 'binary', label: 'Binary' }, { value: 'c-escape', label: 'C string \\xHH escape' }])],
    run: (ctx) => {
      const b = utf8Encode(requireText(ctx));
      const f = ctx.params.format;
      if (f === 'binary') return { output: bytesToBinary(b, ' ') };
      if (f === 'c-escape') return { output: Array.from(b, (x) => '\\x' + x.toString(16).padStart(2, '0')).join('') };
      if (f === 'hex-upper') return { output: bytesToHex(b, ' ').toUpperCase() };
      return { output: bytesToHex(b, ' ') };
    },
    what: 'Shows the bytes behind text in hex or binary.',
    when: 'You need exact byte values for a protocol, file or cipher.',
    exampleInput: 'Hi', exampleOutput: '48 69',
    related: ['hex-decode', 'hex-dump'],
  }),
  textTool({
    id: 'hex-decode', name: 'Hex to Text', category: 'encoding', subcategory: 'Bytes',
    keywords: ['hex', 'decode', 'bytes'],
    description: 'Decode hex, binary or \\x escapes to text.',
    params: [pSel('format', 'Input format', 'auto', [{ value: 'auto', label: 'Auto detect' }, { value: 'hex', label: 'Hex' }, { value: 'binary', label: 'Binary' }, { value: 'c-escape', label: '\\xHH escapes' }])],
    run: (ctx) => {
      let s = requireText(ctx);
      const f = ctx.params.format;
      if (f === 'binary' || (f === 'auto' && /^[01\s]+$/.test(s.trim()))) return { output: utf8Decode(binaryToBytes(s)) };
      if (f === 'c-escape' || (f === 'auto' && /\\x[0-9a-fA-F]{2}/.test(s))) {
        const out: number[] = [];
        const re = /\\x([0-9a-fA-F]{2})/g; let m: RegExpExecArray | null;
        while ((m = re.exec(s))) out.push(parseInt(m[1], 16));
        return { output: utf8Decode(new Uint8Array(out)) };
      }
      if (f === 'auto') s = s.replace(/\\x/gi, '');
      return { output: utf8Decode(hexToBytes(s)) };
    },
    what: 'Turns hex, binary or escaped bytes back into text.',
    when: 'You have bytes from a log, packet or file and want the text.',
    exampleInput: '48 65 6c 6c 6f', exampleOutput: 'Hello',
    errors: 'An error appears for invalid hex digits or an odd count of hex digits.',
  }),
  textTool({
    id: 'url-encode', name: 'URL Encode', category: 'encoding', subcategory: 'URL & Unicode',
    keywords: ['url', 'percent', 'uri', 'encode'],
    description: 'Percent-encode text for URLs (UTF-8).',
    params: [pSel('mode', 'Mode', 'component', [{ value: 'component', label: 'Component (encodeURIComponent)' }, { value: 'full', label: 'Full URL (encodeURI)' }])],
    run: (ctx) => {
      const s = ctx.text ?? '';
      return { output: ctx.params.mode === 'full' ? encodeURI(s) : encodeURIComponent(s) };
    },
    what: 'Replaces unsafe characters with %HH escapes.',
    when: 'You build a URL or test for encoding issues in a web request.',
    exampleInput: 'a b&c=d', exampleOutput: 'a%20b%26c%3Dd',
    related: ['url-decode', 'url-analyze'],
  }),
  textTool({
    id: 'url-decode', name: 'URL Decode', category: 'encoding', subcategory: 'URL & Unicode',
    keywords: ['url', 'percent', 'uri', 'decode'],
    description: 'Decode %HH escapes in text.',
    params: [pBool('plus', 'Treat + as space', false)],
    run: (ctx) => {
      let s = ctx.text ?? '';
      if (ctx.params.plus) s = s.replace(/\+/g, ' ');
      try { return { output: decodeURIComponent(s) }; }
      catch { throw new ToolError('URL input has a malformed % escape.', 'Invalid input', 'Check that each % is followed by two hex digits.'); }
    },
    what: 'Turns percent-encoded text back to readable text.',
    when: 'You read a URL, cookie or form body with % escapes.',
    exampleInput: 'a%20b%26c%3Dd', exampleOutput: 'a b&c=d',
  }),
  textTool({
    id: 'punycode-encode', name: 'Punycode Encode/Decode', category: 'encoding', subcategory: 'URL & Unicode',
    keywords: ['punycode', 'idn', 'domain', 'unicode'],
    description: 'Convert international domain names to or from Punycode (xn--).',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode (Unicode to xn--)' }, { value: 'decode', label: 'Decode (xn-- to Unicode)' }])],
    run: (ctx) => {
      const s = requireText(ctx).trim();
      try { return { output: ctx.params.direction === 'decode' ? punycodeDecode(s) : punycodeEncode(s) }; }
      catch (e) { if (e instanceof ToolError) throw e; throw new ToolError('Punycode conversion failed.', 'Invalid input'); }
    },
    what: 'Converts Unicode domain labels to ASCII (xn--) labels and back.',
    when: 'You check internationalized domain names for lookalike or homograph issues.',
    exampleInput: 'münchen.de', exampleOutput: 'xn--mnchen-3ya.de',
  }),
  textTool({
    id: 'unicode-escape', name: 'Unicode Escape/Unescape', category: 'encoding', subcategory: 'URL & Unicode',
    keywords: ['unicode', 'escape', '\\u', 'codepoint'],
    description: 'Convert text to \\uXXXX escapes, or decode escapes back to text.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }]),
      pBool('asciiOnly', 'Escape ASCII characters too', false)],
    run: (ctx) => {
      const s = ctx.text ?? '';
      if (ctx.params.direction === 'decode') {
        const out = s.replace(/\\u\{([0-9a-fA-F]+)\}|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})/g, (_m, a, b, c) => {
          const hex = a || b || c; return String.fromCodePoint(parseInt(hex, 16));
        });
        return { output: out };
      }
      let out = '';
      for (const ch of s) {
        const cp = ch.codePointAt(0)!;
        if (cp < 128 && !ctx.params.asciiOnly) out += ch;
        else if (cp <= 0xffff) out += '\\u' + cp.toString(16).padStart(4, '0');
        else out += '\\u{' + cp.toString(16) + '}';
      }
      return { output: out };
    },
    what: 'Shows or reads JavaScript-style Unicode escapes.',
    when: 'You analyze source code or logs with \\uXXXX escapes.',
    exampleInput: 'café', exampleOutput: 'caf\\u00e9',
  }),
  textTool({
    id: 'html-entities', name: 'HTML Entity Encode/Decode', category: 'encoding', subcategory: 'Text encodings',
    keywords: ['html', 'entities', 'escape', 'xss'],
    description: 'Escape special HTML characters, or decode named and numeric entities.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }]), pBool('all', 'Encode all non-ASCII characters', false)],
    run: (ctx) => {
      const s = ctx.text ?? '';
      const basic: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
      if (ctx.params.direction === 'encode') {
        let out = s.replace(/[&<>"']/g, (c) => basic[c]);
        if (ctx.params.all) out = out.replace(/[^\x00-\x7f]/g, (c) => `&#${c.codePointAt(0)};`);
        return { output: out };
      }
      const named: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0', copy: '©', reg: '®', trade: '™', mdash: '—', ndash: '–', hellip: '…', euro: '€', pound: '£', yen: '¥', laquo: '«', raquo: '»' };
      return { output: s.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (m, e) => {
        if (e[0] === '#') { const cp = e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return Number.isFinite(cp) ? String.fromCodePoint(cp) : m; }
        return named[e] ?? named[e.toLowerCase()] ?? m;
      }) };
    },
    what: 'Encodes or decodes HTML entities such as &lt; and &#39;.',
    when: 'You check output encoding for XSS or read encoded HTML.',
    exampleInput: '<b>&"', exampleOutput: '&lt;b&gt;&amp;&quot;',
  }),
  textTool({
    id: 'number-base-convert', name: 'Number Base Converter', category: 'encoding', subcategory: 'Numbers',
    keywords: ['base', 'radix', 'binary', 'hex', 'decimal', 'convert'],
    description: 'Convert a number between bases 2 and 36, with 0x/0b/0o prefix detection.',
    params: [pNum('from', 'From base (0 = detect prefix)', 10), pNum('to', 'To base', 16)],
    run: (ctx) => {
      let s = requireText(ctx).trim().replace(/[_\s]/g, '');
      let from = Math.trunc(Number(ctx.params.from));
      const to = Math.trunc(Number(ctx.params.to));
      if (to < 2 || to > 36) throw new ToolError('Target base must be between 2 and 36.', 'Invalid parameter');
      if (from === 0) {
        if (/^0x/i.test(s)) { from = 16; s = s.slice(2); }
        else if (/^0b/i.test(s)) { from = 2; s = s.slice(2); }
        else if (/^0o/i.test(s)) { from = 8; s = s.slice(2); }
        else from = 10;
      }
      if (from < 2 || from > 36) throw new ToolError('Source base must be 2 to 36, or 0 to detect.', 'Invalid parameter');
      let neg = false;
      if (s.startsWith('-')) { neg = true; s = s.slice(1); }
      const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'.slice(0, from);
      const up = s.toUpperCase();
      for (const ch of up) if (!alphabet.includes(ch)) throw new ToolError(`Character "${ch}" is not valid in base ${from}.`, 'Invalid input');
      const n = baseToBigInt(up || '0', alphabet);
      return { output: (neg && n !== 0n ? '-' : '') + bigIntToBase(n, '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'.slice(0, to)) };
    },
    what: 'Converts an integer to another positional base.',
    when: 'You decode hex or binary values, or convert to Base36/Base32 numbers.',
    exampleInput: '255', exampleOutput: 'FF',
  }),
  textTool({
    id: 'morse-encode', name: 'Morse Code Encode/Decode', category: 'encoding', subcategory: 'Text encodings',
    keywords: ['morse', 'encode', 'decode', 'signal'],
    description: 'Convert text to International Morse code or decode it.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }]),
      pSel('sep', 'Symbol separator', 'space', [{ value: 'space', label: 'Space' }, { value: 'slash', label: 'Slash' }, { value: 'none', label: 'None' }])],
    run: (ctx) => {
      const s = requireText(ctx).trim();
      if (ctx.params.direction === 'decode') {
        const rev: Record<string, string> = {};
        Object.entries(MORSE).forEach(([k, v]) => { rev[v] = k; });
        const words = s.split(/\s*\/\s*|\s{3,}| {2,}/).filter(Boolean);
        return { output: words.map((w) => w.trim().split(/\s+/).map((c) => rev[c] ?? '?').join('')).join(' ') };
      }
      const dot = ctx.params.sep === 'slash' ? '/' : '.';
      const dash = ctx.params.sep === 'slash' ? '\\' : '-';
      const gap = ctx.params.sep === 'none' ? '' : ' ';
      const words = s.toUpperCase().split(/\s+/).map((w) => Array.from(w).map((c) => {
        const code = MORSE[c]; if (!code) throw new ToolError(`Character "${c}" has no Morse code.`, 'Invalid input', 'Morse code covers A-Z, 0-9 and a few punctuation marks only.');
        return code.replace(/\./g, dot).replace(/-/g, dash);
      }).join(gap));
      return { output: words.join(ctx.params.sep === 'none' ? '' : ' / ') };
    },
    what: 'Converts letters to Morse symbols and back.',
    when: 'You solve a puzzle or read a signal capture.',
    exampleInput: 'SOS', exampleOutput: '... --- ...',
    related: ['a1z26-cipher', 'nato-alphabet'],
  }),
  textTool({
    id: 'a1z26-cipher', name: 'A1Z26 Cipher', category: 'encoding', subcategory: 'Text encodings',
    keywords: ['a1z26', 'numbers', 'cipher', 'puzzle'],
    description: 'Convert letters to their positions (A=1 .. Z=26) and back.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx).trim();
      if (ctx.params.direction === 'decode') {
        return { output: s.split(/\s+/).map((tok) => tok.split(/[-,]/).filter(Boolean).map((n) => {
          const v = parseInt(n, 10);
          if (!(v >= 1 && v <= 26)) throw new ToolError(`Number ${n} is outside 1-26.`, 'Invalid input');
          return String.fromCharCode(64 + v);
        }).join('')).join(' ') };
      }
      const words = s.toUpperCase().split(/\s+/).map((w) => Array.from(w).map((c) => {
        const v = c.charCodeAt(0) - 64; if (v < 1 || v > 26) throw new ToolError(`Character "${c}" is not A-Z.`, 'Invalid input');
        return String(v);
      }).join('-'));
      return { output: words.join(' ') };
    },
    what: 'Replaces each letter by its alphabet position.',
    when: 'You solve simple number substitution puzzles.',
    exampleInput: 'HI', exampleOutput: '8-9',
  }),
  textTool({
    id: 'nato-alphabet', name: 'NATO Phonetic Alphabet', category: 'encoding', subcategory: 'Text encodings',
    keywords: ['nato', 'phonetic', 'alphabet', 'spelling'],
    description: 'Convert text to the NATO/ICAO phonetic alphabet and back.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx).trim();
      const words: Record<string, string> = { A: 'Alfa', B: 'Bravo', C: 'Charlie', D: 'Delta', E: 'Echo', F: 'Foxtrot', G: 'Golf', H: 'Hotel', I: 'India', J: 'Juliett', K: 'Kilo', L: 'Lima', M: 'Mike', N: 'November', O: 'Oscar', P: 'Papa', Q: 'Quebec', R: 'Romeo', S: 'Sierra', T: 'Tango', U: 'Uniform', V: 'Victor', W: 'Whiskey', X: 'Xray', Y: 'Yankee', Z: 'Zulu', '0': 'Zero', '1': 'One', '2': 'Two', '3': 'Three', '4': 'Four', '5': 'Five', '6': 'Six', '7': 'Seven', '8': 'Eight', '9': 'Nine' };
      if (ctx.params.direction === 'decode') {
        const rev: Record<string, string> = {}; Object.entries(words).forEach(([k, v]) => { rev[v.toLowerCase()] = k; });
        return { output: s.split(/\s+/).map((w) => rev[w.toLowerCase()] ?? (/^[a-z0-9]$/i.test(w) ? w.toUpperCase() : '?')).join('') };
      }
      return { output: Array.from(s.toUpperCase()).map((c) => c === ' ' ? '/' : words[c] ?? c).join(' ') };
    },
    what: 'Spells text with standard phonetic words.',
    when: 'You read or make radio-style spelling.',
    exampleInput: 'HI', exampleOutput: 'Hotel India',
  }),
  textTool({
    id: 'braille-encode', name: 'Braille (Unicode) Encode', category: 'encoding', subcategory: 'Text encodings',
    keywords: ['braille', 'unicode', 'encode', 'decode'],
    description: 'Convert letters to Unicode Braille patterns (grade 1).',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      if (ctx.params.direction === 'decode') {
        return { output: Array.from(s).map((c) => BRAILLE.indexOf(c) >= 0 ? String.fromCharCode(97 + BRAILLE.indexOf(c)) : c).join('') };
      }
      return { output: Array.from(s.toLowerCase()).map((c) => BRAILLE[c.charCodeAt(0) - 97] ?? c).join('') };
    },
    what: 'Maps a-z to Unicode Braille characters U+2800..U+283F.',
    when: 'You decode Braille text in a puzzle.',
    exampleInput: 'hi', exampleOutput: '⠓⠊',
  }),
  textTool({
    id: 'text-transform', name: 'Text Transform Toolkit', category: 'encoding', subcategory: 'Text tools',
    keywords: ['case', 'upper', 'lower', 'reverse', 'sort', 'dedupe', 'trim'],
    description: 'Apply common text case and line operations.',
    params: [pSel('op', 'Operation', 'upper', [
      { value: 'upper', label: 'UPPERCASE' }, { value: 'lower', label: 'lowercase' }, { value: 'title', label: 'Title Case' },
      { value: 'reverse', label: 'Reverse characters' }, { value: 'sort-lines', label: 'Sort lines' }, { value: 'dedupe-lines', label: 'Remove duplicate lines' },
      { value: 'trim-lines', label: 'Trim each line' }, { value: 'remove-empty', label: 'Remove empty lines' }, { value: 'reverse-lines', label: 'Reverse line order' },
    ])],
    run: (ctx) => {
      const s = ctx.text ?? '';
      switch (ctx.params.op) {
        case 'lower': return { output: s.toLowerCase() };
        case 'title': return { output: s.toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase()) };
        case 'reverse': return { output: Array.from(s).reverse().join('') };
        case 'sort-lines': return { output: s.split(/\r?\n/).sort().join('\n') };
        case 'dedupe-lines': return { output: Array.from(new Set(s.split(/\r?\n/))).join('\n') };
        case 'trim-lines': return { output: s.split(/\r?\n/).map((l) => l.trim()).join('\n') };
        case 'remove-empty': return { output: s.split(/\r?\n/).filter((l) => l.trim() !== '').join('\n') };
        case 'reverse-lines': return { output: s.split(/\r?\n/).reverse().join('\n') };
        default: return { output: s.toUpperCase() };
      }
    },
    what: 'Runs simple text operations without a terminal.',
    when: 'You clean or reshape text quickly.',
    exampleInput: 'hello', exampleOutput: 'HELLO',
    related: ['line-sort', 'regex-grep'],
  }),
  textTool({
    id: 'text-stats', name: 'Text Statistics', category: 'encoding', subcategory: 'Text tools',
    keywords: ['stats', 'count', 'words', 'characters', 'lines', 'frequency'],
    description: 'Count characters, words, lines, bytes and show the most frequent letters.',
    run: (ctx) => {
      const s = ctx.text ?? '';
      const chars = Array.from(s).length;
      const noSpace = Array.from(s.replace(/\s/g, '')).length;
      const words = (s.trim().match(/\S+/g) || []).length;
      const lines = s === '' ? 0 : s.split(/\r?\n/).length;
      const bytes = utf8Encode(s).length;
      const freq = new Map<string, number>();
      for (const ch of s.toLowerCase()) if (/[a-z0-9]/.test(ch)) freq.set(ch, (freq.get(ch) || 0) + 1);
      const top = [...freq.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 5).map(([c, n]) => `${c}:${n}`).join(' ');
      return { output: `Characters: ${chars}\nCharacters (no whitespace): ${noSpace}\nWords: ${words}\nLines: ${lines}\nUTF-8 bytes: ${bytes}\nTop characters: ${top || '(none)'}` };
    },
    what: 'Gives basic text metrics and letter frequency.',
    when: 'You start a classical cipher analysis or a quick count.',
    exampleInput: 'Hello world', exampleOutput: 'Characters: 11\nCharacters (no whitespace): 10\nWords: 2\nLines: 1\nUTF-8 bytes: 11\nTop characters: l:3 o:2 d:1 e:1 h:1',
  }),
];

const MORSE: Record<string, string> = {
  A: '.-', B: '-...', C: '-.-.', D: '-..', E: '.', F: '..-.', G: '--.', H: '....', I: '..', J: '.---', K: '-.-', L: '.-..', M: '--', N: '-.', O: '---', P: '.--.', Q: '--.-', R: '.-.', S: '...', T: '-', U: '..-', V: '...-', W: '.--', X: '-..-', Y: '-.--', Z: '--..',
  '0': '-----', '1': '.----', '2': '..---', '3': '...--', '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..', '9': '----.',
  '.': '.-.-.-', ',': '--..--', '?': '..--..', "'": '.----.', '!': '-.-.--', '/': '-..-.', '(': '-.--.', ')': '-.--.-', '&': '.-...', ':': '---...', ';': '-.-.-.', '=': '-...-', '+': '.-.-.', '-': '-....-', '_': '..--.-', '"': '.-..-.', '$': '...-..-', '@': '.--.-.',
};

const BRAILLE = '⠁⠃⠉⠙⠑⠋⠛⠓⠊⠚⠅⠇⠍⠝⠕⠏⠟⠗⠎⠞⠥⠧⠺⠭⠽⠵';
