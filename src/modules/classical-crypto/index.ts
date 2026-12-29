import { textTool, pNum, pText, pSel } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';

const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

export function caesar(text: string, shift: number, decode = false): string {
  const s = ((decode ? -shift : shift) % 26 + 26) % 26;
  return text.replace(/[a-z]/g, (c) => String.fromCharCode(97 + (c.charCodeAt(0) - 97 + s) % 26))
    .replace(/[A-Z]/g, (c) => String.fromCharCode(65 + (c.charCodeAt(0) - 65 + s) % 26));
}

export function vigenere(text: string, key: string, decode = false): string {
  const k = Array.from(key.toUpperCase()).filter((c) => A.includes(c)).map((c) => c.charCodeAt(0) - 65);
  if (!k.length) throw new ToolError('Key must contain at least one letter A-Z.', 'Invalid parameter');
  let j = 0;
  return Array.from(text).map((c) => {
    const up = c >= 'A' && c <= 'Z', lo = c >= 'a' && c <= 'z';
    if (!up && !lo) return c;
    const base = up ? 65 : 97;
    const shift = k[j++ % k.length] * (decode ? -1 : 1);
    return String.fromCharCode(base + ((c.charCodeAt(0) - base + shift) % 26 + 26) % 26);
  }).join('');
}

export function affine(text: string, a: number, b: number, decode = false): string {
  a = ((a % 26) + 26) % 26;
  let inv = -1;
  for (let i = 1; i < 26; i++) if ((a * i) % 26 === 1) inv = i;
  if (inv < 0) throw new ToolError('Multiplier "a" must be coprime with 26 (1,3,5,7,9,11,15,17,19,21,23,25).', 'Invalid parameter');
  return Array.from(text).map((c) => {
    const up = c >= 'A' && c <= 'Z', lo = c >= 'a' && c <= 'z';
    if (!up && !lo) return c;
    const base = up ? 65 : 97;
    const x = c.charCodeAt(0) - base;
    const y = decode ? (inv * (x - b + 26 * 10)) % 26 : (a * x + b) % 26;
    return String.fromCharCode(base + ((y % 26) + 26) % 26);
  }).join('');
}

export function railFence(text: string, rails: number, decode = false): string {
  if (rails < 2) throw new ToolError('Rail count must be 2 or more.', 'Invalid parameter');
  const s = Array.from(text);
  const pattern: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const period = 2 * rails - 2;
    const pos = i % period;
    pattern.push(pos < rails ? pos : period - pos);
  }
  if (decode) {
    const order = pattern.map((r, i) => ({ r, i })).sort((x, y) => x.r - y.r || x.i - y.i);
    const out = new Array<string>(s.length);
    order.forEach((o, idx) => { out[o.i] = s[idx]; });
    return out.join('');
  }
  let res = '';
  for (let r = 0; r < rails; r++) for (let i = 0; i < s.length; i++) if (pattern[i] === r) res += s[i];
  return res;
}

export function baconDecode(text: string): string {
  const map: Record<string, string> = {};
  'ABCDEFGHIKLMNOPQRSTUWXYZ'.split('').forEach((ch, i) => {
    // Standard 24-letter Bacon: I/J and U/V share codes; use 26-letter variant below instead.
    void ch; void i;
  });
  const ab = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  let bits = '';
  for (const c of text.toUpperCase()) if (c === 'A' || c === 'B') bits += c === 'A' ? '0' : '1';
  let out = '';
  for (let i = 0; i + 5 <= bits.length; i += 5) {
    const n = parseInt(bits.slice(i, i + 5), 2);
    out += n < 26 ? ab[n] : '?';
  }
  void map;
  return out;
}
export function baconEncode(text: string): string {
  return Array.from(text.toUpperCase()).filter((c) => c >= 'A' && c <= 'Z').map((c) => (c.charCodeAt(0) - 65).toString(2).padStart(5, '0').replace(/0/g, 'A').replace(/1/g, 'B')).join(' ');
}

export function frequencyAnalysis(text: string): string {
  const clean = text.toUpperCase().replace(/[^A-Z]/g, '');
  if (!clean) return 'No letters found.';
  const counts = new Map<string, number>();
  for (const c of clean) counts.set(c, (counts.get(c) || 0) + 1);
  const rows = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const total = clean.length;
  const ic = [...counts.values()].reduce((s, n) => s + n * (n - 1), 0) / (total * (total - 1) || 1);
  return rows.map(([c, n]) => `${c}  ${String(n).padStart(4)}  ${(100 * n / total).toFixed(2)}%  ${'#'.repeat(Math.max(1, Math.round(40 * n / rows[0][1])))}`).join('\n') + `\n\nIndex of coincidence: ${ic.toFixed(4)} (English is about 0.0667)`;
}

export const classicalCryptoTools: ToolDef[] = [
  textTool({
    id: 'caesar-cipher', name: 'Caesar Cipher', category: 'classical-crypto', subcategory: 'Substitution',
    keywords: ['caesar', 'rot', 'shift', 'cipher'], altNames: ['ROT-n'],
    description: 'Encrypt or decrypt text with a Caesar shift (letters only).',
    params: [pNum('shift', 'Shift', 3), pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encrypt' }, { value: 'decode', label: 'Decrypt' }])],
    run: (ctx) => ({ output: caesar(requireText(ctx), Math.trunc(Number(ctx.params.shift)) || 0, ctx.params.direction === 'decode') }),
    what: 'Moves each letter forward or back by a fixed number of places.',
    when: 'You solve a Caesar or ROT-n puzzle, or you teach basic cryptography.',
    exampleInput: 'Hello, World!', exampleOutput: 'Khoor, Zruog!',
    related: ['caesar-bruteforce', 'vigenere-cipher', 'rot13'],
  }),
  textTool({
    id: 'rot13', name: 'ROT13', category: 'classical-crypto', subcategory: 'Substitution',
    keywords: ['rot13', 'caesar', 'rot'],
    description: 'Apply ROT13 (Caesar shift of 13).',
    run: (ctx) => ({ output: caesar(ctx.text ?? '', 13) }),
    what: 'Replaces each letter with the letter 13 places away.',
    when: 'You decode ROT13 text used in forums and jokes.',
    exampleInput: 'Hello', exampleOutput: 'Uryyb',
  }),
  textTool({
    id: 'caesar-bruteforce', name: 'Caesar Brute Force', category: 'classical-crypto', subcategory: 'Analysis',
    keywords: ['caesar', 'bruteforce', 'rot', 'all shifts'],
    description: 'Show all 26 Caesar shifts and test classic ROT variants.',
    run: (ctx) => {
      const s = requireText(ctx);
      const lines = Array.from({ length: 26 }, (_, i) => `Shift ${String(i).padStart(2)}: ${caesar(s, i)}`);
      return { output: lines.join('\n') };
    },
    what: 'Shows every possible Caesar shift of the input.',
    when: 'You do not know the shift and want to read all candidates.',
    exampleInput: 'Khoor', exampleOutput: 'Shift  0: Khoor\nShift  1: Lipps\nShift  2: Mjqqt\nShift  3: Nkrru\nShift  4: Olssv\nShift  5: Pmttw\nShift  6: Qnuux\nShift  7: Rovvy\nShift  8: Spwwz\nShift  9: Tqxxa\nShift 10: Uryyb\nShift 11: Vszzc\nShift 12: Wtaad\nShift 13: Xubbe\nShift 14: Yvccf\nShift 15: Zwddg\nShift 16: Axeeh\nShift 17: Byffi\nShift 18: Czggj\nShift 19: Dahhk\nShift 20: Ebiil\nShift 21: Fcjjm\nShift 22: Gdkkn\nShift 23: Hello\nShift 24: Ifmmp\nShift 25: Jgnnq',
  }),
  textTool({
    id: 'vigenere-cipher', name: 'Vigenère Cipher', category: 'classical-crypto', subcategory: 'Polyalphabetic',
    keywords: ['vigenere', 'cipher', 'key', 'polyalphabetic'],
    description: 'Encrypt or decrypt text with a Vigenère key (non-letters are kept).',
    params: [pText('key', 'Key', 'ZENIQ', 'Letters A-Z only; they are used.'), pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encrypt' }, { value: 'decode', label: 'Decrypt' }])],
    run: (ctx) => ({ output: vigenere(requireText(ctx), String(ctx.params.key || ''), ctx.params.direction === 'decode') }),
    what: 'Shifts each letter by a key letter that repeats.',
    when: 'You solve a classical Vigenère challenge or encode a message.',
    exampleInput: 'ATTACKATDAWN', exampleOutput: 'ZXGISJEGLQVR',
    related: ['caesar-cipher', 'frequency-analysis', 'kasiski-test'],
  }),
  textTool({
    id: 'kasiski-test', name: 'Kasiski / IC Key-Length Estimator', category: 'classical-crypto', subcategory: 'Analysis',
    keywords: ['kasiski', 'vigenere', 'index of coincidence', 'key length'],
    description: 'Estimate the Vigenère key length with repeated sequences and index of coincidence.',
    params: [pNum('maxLen', 'Maximum key length to test', 12)],
    run: (ctx) => {
      const s = requireText(ctx).toUpperCase().replace(/[^A-Z]/g, '');
      if (s.length < 8) throw new ToolError('Need at least 8 letters for analysis.', 'Input too short');
      const maxLen = Math.min(40, Math.max(2, Math.trunc(Number(ctx.params.maxLen)) || 12));
      const ic = (t: string) => { const c = new Map<string, number>(); for (const x of t) c.set(x, (c.get(x) || 0) + 1); const n = t.length; return [...c.values()].reduce((a, v) => a + v * (v - 1), 0) / (n * (n - 1) || 1); };
      const score = (len: number) => { let sum = 0; for (let i = 0; i < len; i++) { let col = ''; for (let j = i; j < s.length; j += len) col += s[j]; sum += ic(col); } return sum / len; };
      const rows = Array.from({ length: maxLen - 1 }, (_, i) => ({ len: i + 2, v: score(i + 2) })).sort((a, b) => Math.abs(b.v - 0.0667) - Math.abs(a.v - 0.0667)).slice(0, 5);
      return { output: `Index of coincidence: ${ic(s).toFixed(4)}\nLikely key lengths:\n` + rows.map((r) => `${r.len}: ${r.v.toFixed(4)}`).join('\n') };
    },
    what: 'Computes average index of coincidence per key length to estimate a Vigenère key length.',
    when: 'You attack a Vigenère cipher and need a candidate key length.',
    exampleInput: 'ZNMZPSTNGMIF',
    exampleOutput: 'Index of coincidence: 0.0455\nLikely key lengths:\n6: 0.1667\n7: 0.1429\n4: 0.0000\n5: 0.0000\n8: 0.0000',
    limitations: 'Short texts give weak statistics. This is an estimate, not a full solver.',
  }),
  textTool({
    id: 'affine-cipher', name: 'Affine Cipher', category: 'classical-crypto', subcategory: 'Substitution',
    keywords: ['affine', 'cipher', 'linear'],
    description: 'Encrypt or decrypt with an affine cipher y = a*x + b (mod 26).',
    params: [pNum('a', 'Multiplier a', 5), pNum('b', 'Offset b', 8), pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encrypt' }, { value: 'decode', label: 'Decrypt' }])],
    run: (ctx) => ({ output: affine(requireText(ctx), Math.trunc(Number(ctx.params.a)), Math.trunc(Number(ctx.params.b)), ctx.params.direction === 'decode') }),
    what: 'Maps each letter with a linear formula and supports decryption.',
    when: 'You solve an affine cipher puzzle.',
    exampleInput: 'AFFINE', exampleOutput: 'IHHWVC',
    errors: 'Decryption requires "a" to be coprime with 26.',
  }),
  textTool({
    id: 'rail-fence', name: 'Rail Fence Cipher', category: 'classical-crypto', subcategory: 'Transposition',
    keywords: ['rail fence', 'zigzag', 'transposition'],
    description: 'Encrypt or decrypt a zigzag rail fence transposition.',
    params: [pNum('rails', 'Number of rails', 3), pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encrypt' }, { value: 'decode', label: 'Decrypt' }])],
    run: (ctx) => ({ output: railFence(requireText(ctx), Math.trunc(Number(ctx.params.rails)), ctx.params.direction === 'decode') }),
    what: 'Writes text in a zigzag over N rails and reads it row by row.',
    when: 'You solve a rail fence transposition puzzle.',
    exampleInput: 'WEAREDISCOVEREDFLEEATONCE', exampleOutput: 'WECRLTEERDSOEEFEAOCAIVDEN',
  }),
  textTool({
    id: 'bacon-cipher', name: 'Bacon Cipher', category: 'classical-crypto', subcategory: 'Substitution',
    keywords: ['bacon', 'bilateral', 'cipher'],
    description: 'Encode A-Z as 5-bit A/B groups or decode them.',
    params: [pSel('direction', 'Direction', 'encode', [{ value: 'encode', label: 'Encode' }, { value: 'decode', label: 'Decode' }])],
    run: (ctx) => {
      const s = requireText(ctx);
      return { output: ctx.params.direction === 'decode' ? baconDecode(s) : baconEncode(s) };
    },
    what: 'Represents each letter as five A/B symbols (26-letter variant).',
    when: 'You decode text hidden in two typefaces or fonts.',
    exampleInput: 'HI', exampleOutput: 'AABBB ABAAA',
    limitations: 'Uses the 26-letter variant, so I/J and U/V are separate.',
  }),
  textTool({
    id: 'frequency-analysis', name: 'Frequency Analysis', category: 'classical-crypto', subcategory: 'Analysis',
    keywords: ['frequency', 'letter count', 'cryptanalysis', 'index of coincidence'],
    description: 'Count letters, show percentages and the index of coincidence.',
    run: (ctx) => ({ output: frequencyAnalysis(requireText(ctx)) }),
    what: 'Counts letter frequencies to help break substitution ciphers.',
    when: 'You analyze ciphertext statistics.',
    exampleInput: 'HELLO',
    exampleOutput: 'L     2  40.00%  ########################################\nE     1  20.00%  ####################\nH     1  20.00%  ####################\nO     1  20.00%  ####################\n\nIndex of coincidence: 0.1000 (English is about 0.0667)',
  }),
];
