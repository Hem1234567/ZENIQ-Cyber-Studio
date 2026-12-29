/* Core byte and encoding helpers. Pure TypeScript, no network. */
import { ToolError } from '../registry/types';

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: false });

export const utf8Encode = (s: string): Uint8Array => te.encode(s);
export const utf8Decode = (b: Uint8Array): string => td.decode(b);

export function bytesToHex(b: Uint8Array, sep = ''): string {
  let out = '';
  for (let i = 0; i < b.length; i++) {
    if (i && sep) out += sep;
    out += b[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(s: string): Uint8Array {
  const clean = s.replace(/\s|0x|,|:|\\x/gi, '');
  if (clean.length === 0) return new Uint8Array();
  if (/[^0-9a-fA-F]/.test(clean)) throw new ToolError('Hex input contains invalid characters.', 'Invalid input', 'Use only 0-9 and a-f. Whitespace and 0x prefixes are ignored.');
  if (clean.length % 2 !== 0) throw new ToolError('Hex input has an odd number of digits.', 'Invalid input', 'Provide an even number of hex digits.');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}

export function bytesToBinary(b: Uint8Array, sep = ' '): string {
  return Array.from(b, (x) => x.toString(2).padStart(8, '0')).join(sep);
}

export function binaryToBytes(s: string): Uint8Array {
  const clean = s.replace(/[^01]/g, '');
  if (clean.length === 0) throw new ToolError('No binary digits found.', 'Invalid input');
  if (clean.length % 8 !== 0) throw new ToolError('Binary length must be a multiple of 8 bits.', 'Invalid input', 'Pad the last byte with leading zeros.');
  const out = new Uint8Array(clean.length / 8);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 8, 8), 2);
  return out;
}

export function bytesToBase64(b: Uint8Array): string {
  let s = '';
  const chunk = 0x8000;
  for (let i = 0; i < b.length; i += chunk) s += String.fromCharCode(...b.subarray(i, i + chunk));
  return btoa(s);
}

export function base64ToBytes(s: string): Uint8Array {
  const clean = s.replace(/\s/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (clean.length === 0) return new Uint8Array();
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) throw new ToolError('Input is not valid Base64.', 'Invalid input', 'Base64 uses A-Z, a-z, 0-9, + and /.');
  const pad = clean.length % 4 === 0 ? clean : clean + '='.repeat(4 - (clean.length % 4));
  let bin: string;
  try { bin = atob(pad); } catch { throw new ToolError('Base64 decoding failed.', 'Invalid input'); }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* ---------- Base32 (RFC 4648) ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const B32HEX = '0123456789ABCDEFGHIJKLMNOPQRSTUV';

export function base32Encode(b: Uint8Array, alphabet = B32, pad = true): string {
  let bits = 0, value = 0, out = '';
  for (const byte of b) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += alphabet[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  if (pad) while (out.length % 8 !== 0) out += '=';
  return out;
}

export function base32Decode(s: string, alphabet = B32): Uint8Array {
  const clean = s.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new ToolError(`Invalid Base32 character "${ch}".`, 'Invalid input');
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}

export const base32HexEncode = (b: Uint8Array) => base32Encode(b, B32HEX);
export const base32HexDecode = (s: string) => base32Decode(s, B32HEX);

/* ---------- Base16 ---------- */
export const base16Encode = (b: Uint8Array) => bytesToHex(b).toUpperCase();
export const base16Decode = (s: string) => hexToBytes(s);

/* ---------- BigInt radix (base10, base36, base58, base62, base45) ---------- */
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const B45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';

export function bigIntToBase(n: bigint, alphabet: string): string {
  if (n < 0n) throw new ToolError('Value must be non-negative.', 'Invalid input');
  if (n === 0n) return alphabet[0];
  const base = BigInt(alphabet.length);
  let out = '';
  while (n > 0n) { out = alphabet[Number(n % base)] + out; n /= base; }
  return out;
}

export function baseToBigInt(s: string, alphabet: string): bigint {
  const base = BigInt(alphabet.length);
  let n = 0n;
  for (const ch of s) {
    const idx = alphabet.indexOf(ch);
    if (idx < 0) throw new ToolError(`Invalid character "${ch}" for this alphabet.`, 'Invalid input');
    n = n * base + BigInt(idx);
  }
  return n;
}

export function baseXEncodeBytes(bytes: Uint8Array, alphabet: string): string {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return bigIntToBase(n, alphabet);
}
export function baseXDecodeBytes(s: string, alphabet: string): Uint8Array {
  let n = baseToBigInt(s, alphabet);
  const out: number[] = [];
  while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; }
  return new Uint8Array(out);
}

export const base58Encode = (b: Uint8Array) => base58EncodeCheck(b, false);
export const base58Decode = (s: string) => base58DecodeCheck(s, false);
export const base62Encode = (b: Uint8Array) => baseXEncodeBytes(b, B62);
export const base62Decode = (s: string) => baseXDecodeBytes(s, B62);
export const base36Encode = (b: Uint8Array) => baseXEncodeBytes(b, '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ');
export const base36Decode = (s: string) => baseXDecodeBytes(s.toUpperCase(), '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ');

export function base58EncodeCheck(b: Uint8Array, withCheck: boolean): string {
  let data = b;
  if (withCheck) {
    const check = sha256Sync(sha256Sync(b)).subarray(0, 4);
    data = new Uint8Array([...b, ...check]);
  }
  let zeros = 0;
  while (zeros < data.length && data[zeros] === 0) zeros++;
  const body = baseXEncodeBytes(data, B58);
  return '1'.repeat(zeros) + (data.length ? body : '');
}

export function base58DecodeCheck(s: string, withCheck: boolean): Uint8Array {
  const clean = s.trim();
  let zeros = 0;
  while (zeros < clean.length && clean[zeros] === '1') zeros++;
  const body = baseXDecodeBytes(clean, B58);
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  if (withCheck) {
    if (out.length < 5) throw new ToolError('Base58Check data is too short.', 'Invalid input');
    const payload = out.subarray(0, out.length - 4);
    const check = out.subarray(out.length - 4);
    const expect = sha256Sync(sha256Sync(payload)).subarray(0, 4);
    if (!check.every((v, i) => v === expect[i])) throw new ToolError('Base58Check checksum does not match.', 'Invalid input');
    return payload;
  }
  return out;
}

/* Base45 (RFC 9285) */
export function base45Encode(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.length; i += 2) {
    if (i + 1 < b.length) {
      const n = b[i] * 256 + b[i + 1];
      out += B45[n % 45] + B45[Math.floor(n / 45) % 45] + B45[Math.floor(n / 2025)];
    } else {
      const n = b[i];
      out += B45[n % 45] + B45[Math.floor(n / 45)];
    }
  }
  return out;
}
export function base45Decode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/\s/g, '');
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 3) {
    const chunk = clean.slice(i, i + 3);
    if (chunk.length === 1) throw new ToolError('Invalid Base45 chunk length.', 'Invalid input');
    const a = B45.indexOf(chunk[0]), b = B45.indexOf(chunk[1]);
    if (a < 0 || b < 0) throw new ToolError('Invalid Base45 character.', 'Invalid input');
    const c = chunk.length === 3 ? B45.indexOf(chunk[2]) : 0;
    if (chunk.length === 3 && c < 0) throw new ToolError('Invalid Base45 character.', 'Invalid input');
    const n = a + b * 45 + c * 2025;
    if (chunk.length === 3) { out.push(n >> 8, n & 255); }
    else { if (n > 255) throw new ToolError('Base45 value out of range.', 'Invalid input'); out.push(n); }
  }
  return new Uint8Array(out);
}

/* ---------- Ascii85 (Adobe) & Base85 (RFC 1924) ---------- */
export function ascii85Encode(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.length; i += 4) {
    const chunk = b.subarray(i, i + 4);
    if (chunk.length === 4 && chunk.every((x) => x === 0)) { out += 'z'; continue; }
    let n = 0;
    for (let j = 0; j < 4; j++) n = n * 256 + (chunk[j] ?? 0);
    const chars: string[] = [];
    for (let j = 0; j < 5; j++) { chars.unshift(String.fromCharCode((n % 85) + 33)); n = Math.floor(n / 85); }
    out += chars.slice(0, chunk.length + 1).join('');
  }
  return out;
}
export function ascii85Decode(s: string): Uint8Array {
  const clean = s.replace(/\s/g, '').replace(/^<~|~>$/g, '');
  const out: number[] = [];
  let group: number[] = [];
  for (const ch of clean) {
    if (ch === 'z' && group.length === 0) { out.push(0, 0, 0, 0); continue; }
    const v = ch.charCodeAt(0) - 33;
    if (v < 0 || v > 84) throw new ToolError(`Invalid Ascii85 character "${ch}".`, 'Invalid input');
    group.push(v);
    if (group.length === 5) {
      let n = 0; for (const g of group) n = n * 85 + g;
      out.push((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
      group = [];
    }
  }
  if (group.length > 1) {
    const len = group.length;
    while (group.length < 5) group.push(84);
    let n = 0; for (const g of group) n = n * 85 + g;
    const bytes = [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
    out.push(...bytes.slice(0, len - 1));
  } else if (group.length === 1) throw new ToolError('Invalid Ascii85 tail.', 'Invalid input');
  return new Uint8Array(out);
}

const B85 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~';
export function base85Encode(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.length; i += 4) {
    const chunk = b.subarray(i, i + 4);
    const len = chunk.length;
    let n = 0;
    for (let j = 0; j < 4; j++) n = n * 256 + (chunk[j] ?? 0);
    const chars: string[] = [];
    for (let j = 0; j < 5; j++) { chars.unshift(B85[n % 85]); n = Math.floor(n / 85); }
    out += chars.slice(0, len + 1).join('');
  }
  return out;
}
export function base85Decode(s: string): Uint8Array {
  const clean = s.replace(/\s/g, '');
  const out: number[] = [];
  let group: number[] = [];
  for (const ch of clean) {
    const v = B85.indexOf(ch);
    if (v < 0) throw new ToolError(`Invalid Base85 character "${ch}".`, 'Invalid input');
    group.push(v);
    if (group.length === 5) {
      let n = 0; for (const g of group) n = n * 85 + g;
      if (n > 0xffffffff) throw new ToolError('Base85 group overflow.', 'Invalid input');
      out.push((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
      group = [];
    }
  }
  if (group.length > 1) {
    const len = group.length;
    while (group.length < 5) group.push(84);
    let n = 0; for (const g of group) n = n * 85 + g;
    const bytes = [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
    out.push(...bytes.slice(0, len - 1));
  }
  return new Uint8Array(out);
}

/* ---------- Base91 (basE91) ---------- */
const B91_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~"';
export function base91Encode(b: Uint8Array): string {
  let out = '', queue = 0, nbits = 0;
  for (const byte of b) {
    queue |= byte << nbits; nbits += 8;
    if (nbits > 13) {
      let v = queue & 8191;
      if (v > 88) { queue >>= 13; nbits -= 13; } else { v = queue & 16383; queue >>= 14; nbits -= 14; }
      out += B91_CHARS[v % 91] + B91_CHARS[Math.floor(v / 91)];
    }
  }
  if (nbits > 0) {
    out += B91_CHARS[queue % 91];
    if (nbits > 7 || queue > 90) out += B91_CHARS[Math.floor(queue / 91)];
  }
  return out;
}
export function base91Decode(s: string): Uint8Array {
  const out: number[] = [];
  let queue = 0, nbits = 0, v = -1, b = 0;
  for (const ch of s.replace(/\s/g, '')) {
    const c = B91_CHARS.indexOf(ch);
    if (c < 0) throw new ToolError(`Invalid Base91 character "${ch}".`, 'Invalid input');
    if (v < 0) { v = c; continue; }
    v += c * 91;
    queue |= v << nbits; nbits += v & 8191 ? 13 : 14;
    do { if (nbits > 7) { out.push(queue & 255); queue >>= 8; nbits -= 8; } } while (nbits > 7 && out.length < 10_000_000);
    v = -1;
  }
  if (v + 1 > 0) out.push((queue | (v << nbits)) & 255);
  void b;
  return new Uint8Array(out);
}

/* ---------- Punycode (RFC 3492) ---------- */
export function punycodeEncode(input: string): string {
  const labels = input.split('.').map((label) => {
    if (/^[\x00-\x7f]*$/.test(label)) return label;
    return 'xn--' + punycodeLabel(label.normalize('NFC'));
  });
  return labels.join('.');
}
export function punycodeDecode(input: string): string {
  return input.split('.').map((label) => label.toLowerCase().startsWith('xn--') ? punycodeLabelDecode(label.slice(4)) : label).join('.');
}
function punycodeLabel(s: string): string {
  const base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
  const adapt = (delta: number, numpoints: number, first: boolean) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numpoints);
    let k = 0;
    while (delta > ((base - tmin) * tmax) >> 1) { delta = Math.floor(delta / (base - tmin)); k += base; }
    return k + Math.floor(((base - tmin + 1) * delta) / (delta + skew));
  };
  const digit = (d: number) => String.fromCharCode(d + 22 + (d < 26 ? 75 : 0));
  const points = Array.from(s).map((c) => c.codePointAt(0)!);
  let n = 128, delta = 0, bias = 72, out = '';
  for (const p of points) if (p < 128) out += String.fromCharCode(p);
  const b = out.length;
  let h = b;
  if (b > 0) out += '-';
  while (h < points.length) {
    let m = Infinity;
    for (const p of points) if (p >= n && p < m) m = p;
    delta += (m - n) * (h + 1); n = m;
    for (const p of points) {
      if (p < n) delta++;
      if (p === n) {
        let q = delta;
        for (let k = base; ; k += base) {
          const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
          if (q < t) break;
          out += digit(t + ((q - t) % (base - t)));
          q = Math.floor((q - t) / (base - t));
        }
        out += digit(q);
        bias = adapt(delta, h + 1, h === b);
        delta = 0; h++;
      }
    }
    delta++; n++;
  }
  return out;
}
function punycodeLabelDecode(s: string): string {
  const base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
  const adapt = (delta: number, numpoints: number, first: boolean) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numpoints);
    let k = 0;
    while (delta > ((base - tmin) * tmax) >> 1) { delta = Math.floor(delta / (base - tmin)); k += base; }
    return k + Math.floor(((base - tmin + 1) * delta) / (delta + skew));
  };
  const digit = (ch: string) => { const c = ch.charCodeAt(0); return c >= 48 && c <= 57 ? c - 22 : c >= 65 && c <= 90 ? c - 65 : c >= 97 && c <= 122 ? c - 97 : base; };
  let n = 128, i = 0, bias = 72;
  const output: number[] = [];
  const delim = s.lastIndexOf('-');
  const basic = delim >= 0 ? s.slice(0, delim) : '';
  for (const c of basic) output.push(c.charCodeAt(0));
  let idx = delim >= 0 ? delim + 1 : 0;
  while (idx < s.length) {
    const oldi = i; let w = 1;
    for (let k = base; ; k += base) {
      if (idx >= s.length) throw new ToolError('Invalid punycode label.', 'Invalid input');
      const d = digit(s[idx++]);
      i += d * w;
      const t = k <= bias ? tmin : k >= bias + tmax ? tmax : k - bias;
      if (d < t) break;
      w *= base - t;
    }
    bias = adapt(i - oldi, output.length + 1, oldi === 0);
    n += Math.floor(i / (output.length + 1));
    i %= output.length + 1;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}

/* ---------- Synchronous SHA-256 (tiny, used only for Base58Check) ---------- */
const K256 = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
export function sha256Sync(data: Uint8Array): Uint8Array {
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const len = data.length;
  const bitLen = len * 8;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const msg = new Uint8Array(paddedLen);
  msg.set(data); msg[len] = 0x80;
  const dv = new DataView(msg.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000));
  dv.setUint32(paddedLen - 4, bitLen >>> 0);
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K256[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  h.forEach((v, i) => odv.setUint32(i * 4, v));
  return out;
}
