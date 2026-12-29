import { textTool, pArea } from '../../registry/helpers';
import { type ToolDef } from '../../registry/types';
import { utf8Encode, utf8Decode, bytesToHex, hexToBytes, bytesToBase64, base64ToBytes, base32Decode, base58Decode } from '../../lib/codecs';
import { identifyMagic } from '../../lib/analysis';
import { caesar } from '../classical-crypto';

const MORSE_REV: Record<string, string> = { '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y', '--..': 'Z', '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9' };

function printableRatio(s: string): number {
  if (!s.length) return 0;
  let ok = 0;
  for (const ch of s) { const c = ch.codePointAt(0)!; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c > 160) ok++; }
  return ok / Array.from(s).length;
}

/** Try common decodings and return readable candidates. */
export function multiDecode(input: string): string {
  const s = input.trim();
  const results: { name: string; value: string }[] = [];
  const add = (name: string, value: string) => { if (value && value !== s && printableRatio(value) > 0.85) results.push({ name, value }); };
  if (/^[A-Za-z0-9+/=\s]+$/.test(s) && s.length % 4 !== 1) { try { add('Base64', utf8Decode(base64ToBytes(s))); } catch { /* ignore */ } }
  if (/^[A-Z2-7=\s]+$/i.test(s) && s.length >= 8) { try { add('Base32', utf8Decode(base32Decode(s))); } catch { /* ignore */ } }
  if (/^[1-9A-HJ-NP-Za-km-z]+$/.test(s) && s.length >= 6) { try { add('Base58', utf8Decode(base58Decode(s))); } catch { /* ignore */ } }
  if (/^[0-9a-fA-F\s:]+$/.test(s) && s.replace(/[\s:]/g, '').length % 2 === 0 && s.replace(/[\s:]/g, '').length >= 4) { try { add('Hex', utf8Decode(hexToBytes(s))); } catch { /* ignore */ } }
  if (/^[01\s]+$/.test(s) && s.replace(/\s/g, '').length % 8 === 0) {
    const bits = s.replace(/\s/g, '');
    let out = ''; for (let i = 0; i < bits.length; i += 8) out += String.fromCharCode(parseInt(bits.slice(i, i + 8), 2));
    add('Binary', out);
  }
  if (/%[0-9a-fA-F]{2}/.test(s)) { try { add('URL', decodeURIComponent(s)); } catch { /* ignore */ } }
  add('ROT13', caesar(s, 13));
  if (/^[.\-\s/]+$/.test(s) && /[.-]/.test(s)) {
    const m = s.split(/\s*\/\s*|\s{2,}/).map((w) => w.trim().split(/\s+/).map((c) => MORSE_REV[c] ?? '?').join('')).join(' ');
    add('Morse', m);
  }
  if (!results.length) return 'No readable decoding found with Base64, Base32, Base58, hex, binary, URL, ROT13 or Morse.';
  return results.map((r) => `--- ${r.name} ---\n${r.value}`).join('\n\n');
}

export const universalTools: ToolDef[] = [
  textTool({
    id: 'multi-decoder', name: 'Multi Decoder (Auto Try)', category: 'universal-toolkit', subcategory: 'Detection',
    keywords: ['auto', 'decode', 'detect', 'magic', 'multi', 'smart'],
    description: 'Try common decodings (Base64, Base32, Base58, hex, binary, URL, ROT13, Morse) and show readable results.',
    run: (ctx) => ({ output: multiDecode(ctx.text ?? '') }),
    what: 'Attempts many decodings at once and lists the results that look like text.',
    when: 'You get an unknown encoded string and want a quick first look.',
    exampleInput: 'SGVsbG8sIFpFTklRIQ==', exampleOutput: '--- Base64 ---\nHello, ZENIQ!\n\n--- ROT13 ---\nFTIfoT8fVScSGxyEVD==',
    limitations: 'It does not chain encodings. Use the Recipe Builder for multi-step chains.',
    related: ['format-identifier', 'base64-decode', 'recipe-builder'],
  }),
  textTool({
    id: 'format-identifier', name: 'Text Format Identifier', category: 'universal-toolkit', subcategory: 'Detection',
    keywords: ['identify', 'detect', 'format', 'json', 'jwt', 'hash', 'ioc'],
    description: 'Guess the format of a text sample: JSON, JWT, hashes, Base64, hex, IP, URL, email, PEM, XML and more.',
    run: (ctx) => {
      const s = (ctx.text ?? '').trim();
      if (!s) return { output: 'Empty input.' };
      const hits: string[] = [];
      const tryJson = () => { try { JSON.parse(s); hits.push('JSON'); } catch { /* not json */ } };
      if (/^[\[{]/.test(s)) tryJson();
      if (/^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/.test(s)) hits.push('JWT');
      if (/^-----BEGIN [A-Z ]+-----/.test(s)) hits.push('PEM / armored key or certificate');
      if (/^<(\?xml|svg|html|!DOCTYPE)/i.test(s)) hits.push('XML / HTML / SVG');
      if (/^[0-9a-fA-F]{32}$/.test(s)) hits.push('Hash-like: 32 hex (MD5 / NTLM / MD4)');
      if (/^[0-9a-fA-F]{40}$/.test(s)) hits.push('Hash-like: 40 hex (SHA-1)');
      if (/^[0-9a-fA-F]{64}$/.test(s)) hits.push('Hash-like: 64 hex (SHA-256 / SHA3-256 / BLAKE2s)');
      if (/^[0-9a-fA-F]{96}$/.test(s)) hits.push('Hash-like: 96 hex (SHA-384)');
      if (/^[0-9a-fA-F]{128}$/.test(s)) hits.push('Hash-like: 128 hex (SHA-512 / BLAKE2b-512)');
      if (/^[0-9a-fA-F\s:]+$/.test(s) && s.replace(/[\s:]/g, '').length % 2 === 0 && /[a-fA-F]/.test(s)) hits.push(`Hex bytes (${s.replace(/[\s:]/g, '').length / 2} bytes)`);
      if (/^[01\s]+$/.test(s) && s.replace(/\s/g, '').length % 8 === 0) hits.push('Binary bytes');
      if (/^[A-Za-z0-9+/]+={0,2}$/.test(s) && s.length % 4 === 0 && s.length >= 8) hits.push('Base64-like');
      if (/^(https?|ftp):\/\/\S+$/i.test(s)) hits.push('URL');
      if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s)) hits.push('Email address');
      if (/^(\d{1,3}\.){3}\d{1,3}$/.test(s)) hits.push('IPv4 address');
      if (/^[0-9a-fA-F:]{2,39}$/.test(s) && (s.match(/:/g) || []).length >= 2) hits.push('IPv6-like');
      if (/^[0-9]{10}$/.test(s)) hits.push('Unix timestamp (seconds)');
      if (/^[0-9]{13}$/.test(s)) hits.push('Unix timestamp (milliseconds)');
      if (/^[0-9]{4}-[0-9]{2}-[0-9]{2}/.test(s)) hits.push('ISO 8601 date/time');
      if (/^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(s)) hits.push('Bitcoin legacy address-like (Base58Check)');
      if (/^bc1[a-z0-9]{25,62}$/i.test(s)) hits.push('Bitcoin Bech32 address-like');
      if (/^0x[0-9a-fA-F]{40}$/.test(s)) hits.push('Ethereum address');
      if (/^0x[0-9a-fA-F]{64}$/.test(s)) hits.push('32-byte hex (Ethereum transaction hash or storage word)');
      if (/^[a-zA-Z0-9_-]{16,}$/.test(s) && !hits.length) hits.push('Opaque token / API key-like string');
      const magic = identifyMagic(utf8Encode(s));
      if (magic) hits.push(`Content starts like: ${magic.name}`);
      return { output: hits.length ? hits.map((h) => '- ' + h).join('\n') : 'Unknown format. No known pattern matched.' };
    },
    what: 'Matches text against common data formats and indicators.',
    when: 'You paste unknown data and need a starting point.',
    exampleInput: 'SGVsbG8sIFpFTklRIQ==', exampleOutput: '- Base64-like',
    limitations: 'Heuristics only. A match is a hint, not proof. Use the specific tool to confirm.',
  }),
  textTool({
    id: 'byte-inspector', name: 'Byte Inspector', category: 'universal-toolkit', subcategory: 'Bytes',
    keywords: ['bytes', 'hex', 'inspect', 'file', 'magic', 'base64'],
    description: 'Show hex, Base64 and printable view of text bytes.',
    run: (ctx) => {
      const b = utf8Encode(ctx.text ?? '');
      const preview = b.subarray(0, 256);
      const printable = Array.from(preview, (x) => (x >= 32 && x < 127 ? String.fromCharCode(x) : '.')).join('');
      return { output: `Length: ${b.length} bytes\nHex: ${bytesToHex(preview, ' ')}${b.length > 256 ? ' ...' : ''}\nBase64: ${bytesToBase64(preview)}${b.length > 256 ? ' ...' : ''}\nText: ${printable}${b.length > 256 ? ' ...' : ''}` };
    },
    what: 'Shows the bytes of text in three views.',
    when: 'You need a quick byte-level look at short text.',
    exampleInput: 'Hi', exampleOutput: 'Length: 2 bytes\nHex: 48 69\nBase64: SGk=\nText: Hi',
    related: ['hex-dump', 'hex-encode'],
  }),
  {
    id: 'recipe-builder', name: 'Recipe Builder', category: 'universal-toolkit', subcategory: 'Chains',
    description: 'Chain several tools into a saved recipe and run them in order.',
    keywords: ['recipe', 'chain', 'pipeline', 'workflow', 'multi-step'],
    input: 'text', output: 'text', engine: 'typescript', status: 'native', offline: true, verified: true,
    docs: {
      what: 'Builds a chain of tools. The output of one step goes into the next step.',
      when: 'A task has more than one step, for example Base64 decode then ROT13 then hex decode.',
      input: 'Text in the Input panel. Each step uses its own saved parameters.',
      steps: ['Open Recipe Builder from the sidebar or the command palette.', 'Add steps with the tool selector and set parameters.', 'Press Run Recipe.', 'Save the recipe with a name to reuse it later.'],
      exampleInput: 'SGVsbG8sIFpFTklRIQ==',
      exampleOutput: 'SGVsbG8sIFpFTklRIQ==',
      limitations: 'Recipes run text-to-text tools and a few byte-output tools. Steps stop at the first error.',
    },
    run: (ctx) => ({ output: ctx.text ?? '', meta: { Note: 'Use the Recipe Builder screen to configure steps.' } }),
  },
  {
    id: 'universal-hash-all', name: 'Hash All', category: 'universal-toolkit', subcategory: 'Hashing',
    description: 'Compute many hashes of the input at once (MD5, SHA-1, SHA-256, SHA-512, BLAKE3, CRC32).',
    keywords: ['hash', 'all', 'md5', 'sha1', 'sha256', 'sha512', 'blake3', 'crc32'],
    input: 'text', output: 'text', engine: 'wasm', status: 'native', offline: true, verified: false,
    docs: {
      what: 'Computes several common hashes for the same input.',
      when: 'You compare a value against a hash list or check file integrity quickly.',
      input: 'Text in the Input panel (UTF-8).',
      steps: ['Paste text.', 'Press Run.', 'Compare the hash values.'],
      exampleInput: 'hello',
      exampleOutput: 'MD5:     5d41402abc4b2a76b9719d911017c592\nSHA-1:   aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d\nSHA-256: 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\nSHA-512: 9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043\nBLAKE3:  ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f',
      limitations: 'Runs on text bytes (UTF-8). Use File Hash tools for files.',
    },
    run: async (ctx) => {
      const h = await import('hash-wasm');
      const d = ctx.text ?? '';
      const [m5, s1, s256, s512, b3] = await Promise.all([h.md5(d), h.sha1(d), h.sha256(d), h.sha512(d), h.blake3(d)]);
      return { output: `MD5:     ${m5}\nSHA-1:   ${s1}\nSHA-256: ${s256}\nSHA-512: ${s512}\nBLAKE3:  ${b3}` };
    },
  },
];
