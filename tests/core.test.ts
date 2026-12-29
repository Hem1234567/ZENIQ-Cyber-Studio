import { describe, it, expect } from 'vitest';
import { webcrypto } from 'node:crypto';
import { zipSync, strToU8, gzipSync } from 'fflate';
import {
  utf8Encode, utf8Decode, bytesToHex, hexToBytes, bytesToBase64, base64ToBytes, base32Encode, base32Decode,
  base58Encode, base58Decode, base58EncodeCheck, base58DecodeCheck, base45Encode, base45Decode, ascii85Encode, ascii85Decode,
  base85Encode, base85Decode, base91Encode, base91Decode, punycodeEncode, punycodeDecode, sha256Sync,
} from '../src/lib/codecs';
import { shannonEntropy, identifyMagic, extractStrings } from '../src/lib/analysis';
import { getTool } from '../src/registry';
import { ToolError } from '../src/registry/types';
import { caesar, vigenere, affine, railFence } from '../src/modules/classical-crypto';
import { evalExpression, toRoman, fromRoman } from '../src/modules/mathematics';
import { runBrainfuck, ookToBrainfuck, runDeadfish } from '../src/modules/esolangs';
import { parseWav, embedWavLsb, extractWavLsb, decodeDtmf } from '../src/lib/audio';
import { parsePcap, summarizePcap } from '../src/lib/pcap';
import { parsePE, formatPE } from '../src/lib/pe';
import { parseZipDirectory, isUnsafePath, zipList } from '../src/lib/archive';
import { parsePngChunks, imageInfo } from '../src/modules/image-stego';
import { findTimestamp } from '../src/modules/security-operations';
import { matchYara } from '../src/modules/malware-analysis';
import { CHALLENGES } from '../src/modules/ctf-practice';
import { extractIocs } from '../src/modules/osint';
import { generatePassword, passwordStrength } from '../src/modules/password-security';
import { validateBtcAddress } from '../src/modules/blockchain';
import { registryStats, ALL_TOOLS } from '../src/registry';

if (!globalThis.crypto?.subtle) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

async function runTool(id: string, text: string, params: Record<string, any> = {}, bytes?: Uint8Array) {
  const t = getTool(id);
  if (!t) throw new Error(`missing tool ${id}`);
  const merged: Record<string, any> = {};
  for (const p of t.params ?? []) merged[p.id] = p.default;
  Object.assign(merged, params);
  return t.run({ text, params: merged, bytes, fileName: bytes ? 'test.bin' : undefined });
}

describe('codecs', () => {
  it('hex, base64 and base32 round trip', () => {
    expect(bytesToHex(utf8Encode('Hi'))).toBe('4869');
    expect(utf8Decode(hexToBytes('48 69'))).toBe('Hi');
    expect(bytesToBase64(utf8Encode('Hello, ZENIQ!'))).toBe('SGVsbG8sIFpFTklRIQ==');
    expect(utf8Decode(base64ToBytes('SGVsbG8sIFpFTklRIQ=='))).toBe('Hello, ZENIQ!');
    expect(base32Encode(utf8Encode('Hello'))).toBe('JBSWY3DP');
    expect(utf8Decode(base32Decode('JBSWY3DP'))).toBe('Hello');
    expect(() => hexToBytes('abc')).toThrow(ToolError);
  });
  it('base58, base45, ascii85, base85, base91 round trip', () => {
    const data = utf8Encode('The quick brown fox jumps over the lazy dog');
    expect(base58Encode(utf8Encode('Hello'))).toBe('9Ajdvzr');
    expect(utf8Decode(base58Decode('9Ajdvzr'))).toBe('Hello');
    expect(utf8Decode(base58Decode(base58Encode(data)))).toBe(utf8Decode(data));
    expect(utf8Decode(base45Decode(base45Encode(data)))).toBe(utf8Decode(data));
    expect(base45Encode(utf8Encode('Hello!!'))).toBe('%69 VD92EX0');
    expect(utf8Decode(ascii85Decode(ascii85Encode(data)))).toBe(utf8Decode(data));
    expect(utf8Decode(base85Decode(base85Encode(data)))).toBe(utf8Decode(data));
    expect(utf8Decode(base91Decode(base91Encode(data)))).toBe(utf8Decode(data));
  });
  it('base58check checksum and punycode', () => {
    const enc = base58EncodeCheck(utf8Encode('Hello'), true);
    expect(utf8Decode(base58DecodeCheck(enc, true))).toBe('Hello');
    expect(() => base58DecodeCheck(enc.slice(0, -1) + (enc.endsWith('1') ? '2' : '1'), true)).toThrow(ToolError);
    expect(punycodeEncode('münchen.de')).toBe('xn--mnchen-3ya.de');
    expect(punycodeDecode('xn--mnchen-3ya.de')).toBe('münchen.de');
  });
  it('sha256Sync matches known vector', () => {
    expect(bytesToHex(sha256Sync(utf8Encode('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});

describe('analysis helpers', () => {
  it('entropy and magic detection', () => {
    expect(shannonEntropy(new Uint8Array(100))).toBe(0);
    expect(shannonEntropy(new Uint8Array([0, 1, 2, 3]))).toBe(2);
    expect(identifyMagic(utf8Encode('%PDF-1.7'))?.ext).toBe('pdf');
    expect(identifyMagic(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))?.ext).toBe('png');
    expect(identifyMagic(new Uint8Array([1, 2, 3, 4]))).toBeNull();
  });
  it('extracts ascii and utf16le strings', () => {
    const b = new Uint8Array([65, 66, 67, 68, 0, 88, 0, 89, 0, 90, 0]);
    const s = extractStrings(b, 3, 'both');
    expect(s.some((x) => x.includes('ABCD'))).toBe(true);
    expect(s.some((x) => x.includes('XYZ'))).toBe(true);
  });
});

describe('classical ciphers', () => {
  it('caesar, vigenere, affine, rail fence', () => {
    expect(caesar('Hello, World!', 3)).toBe('Khoor, Zruog!');
    expect(caesar(caesar('Attack at dawn', 7), 7, true)).toBe('Attack at dawn');
    expect(vigenere('ATTACKATDAWN', 'LEMON')).toBe('LXFOPVEFRNHR');
    expect(vigenere(vigenere('Attack at dawn!', 'ZENIQ'), 'ZENIQ', true)).toBe('Attack at dawn!');
    expect(affine('AFFINE', 5, 8)).toBe('IHHWVC');
    expect(affine(affine('Hello', 5, 8), 5, 8, true)).toBe('Hello');
    expect(() => affine('x', 2, 0)).toThrow(ToolError);
    expect(railFence('WEAREDISCOVEREDFLEEATONCE', 3)).toBe('WECRLTEERDSOEEFEAOCAIVDEN');
    expect(railFence(railFence('WEAREDISCOVEREDFLEEATONCE', 3), 3, true)).toBe('WEAREDISCOVEREDFLEEATONCE');
  });
});

describe('esolangs', () => {
  it('brainfuck hello world', () => {
    const r = runBrainfuck('++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.');
    expect(r.output).toBe('Hello World!\n');
  });
  it('brainfuck syntax errors, step limit, input', () => {
    expect(() => runBrainfuck('[')).toThrow(ToolError);
    expect(() => runBrainfuck('+[]', '', 1000)).toThrow(/Step limit/);
    expect(runBrainfuck(',.', '', 1000, 10)).toBeDefined();
    expect(runBrainfuck(',.', 'Z').output).toBe('Z');
  });
  it('ook and deadfish', () => {
    expect(ookToBrainfuck('Ook. Ook?')).toBe('>');
    expect(runDeadfish('iisdo')).toBe('3\n');
  });
});

describe('modern crypto tools', () => {
  it('hash text known vectors', async () => {
    expect((await runTool('hash-text', 'abc')).output).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect((await runTool('hash-text', '', { algo: 'md5' })).output).toBe('d41d8cd98f00b204e9800998ecf8427e');
    expect((await runTool('hash-text', 'abc', { algo: 'sha3-256' })).output).toBe('3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532');
    expect((await runTool('hash-text', '', { algo: 'crc32' })).output).toBe('00000000');
  });
  it('hmac known vector', async () => {
    const r = await runTool('hmac', 'The quick brown fox jumps over the lazy dog', { key: 'key' });
    expect(r.output).toBe('f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8');
  });
  it('pbkdf2 known vector and bcrypt verify', async () => {
    const r = await runTool('kdf-derive', 'password', { mode: 'pbkdf2', salt: 'salt', iterations: 1 });
    expect(r.output).toBe('120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
    const h = await runTool('bcrypt-hash', 'secret', { cost: 4 });
    expect(h.output).toMatch(/^\$2[ab]\$04\$/);
    const v = await runTool('bcrypt-hash', 'secret', { mode: 'verify', hash: h.output });
    expect(v.output).toMatch(/^MATCH/);
    const bad = await runTool('bcrypt-hash', 'wrong', { mode: 'verify', hash: h.output });
    expect(bad.output).toMatch(/^NO MATCH/);
  });
  it('totp RFC 6238 vector', async () => {
    const r = await runTool('totp-generate', '', { secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', at: 59, digits: 8, period: 30 });
    expect(r.output.split('\n')[0]).toBe('94287082');
  });
  it('aes gcm encrypt then decrypt round trip and wrong password', async () => {
    const enc = await runTool('aes-encrypt', 'Top secret note', { password: 'pw-12345', iterations: 1000 });
    expect(enc.output.startsWith('ZCS-AESGCM1:1000:')).toBe(true);
    const dec = await runTool('aes-decrypt', enc.output, { password: 'pw-12345' });
    expect(dec.output).toBe('Top secret note');
    await expect(runTool('aes-decrypt', enc.output, { password: 'wrong' })).rejects.toThrow(ToolError);
  });
});

describe('mathematics', () => {
  it('evaluates expressions safely', () => {
    expect(evalExpression('sqrt(2^10) + 5! / 4')).toBe(62);
    expect(evalExpression('2(3+4)')).toBe(14);
    expect(evalExpression('-3 + 2 * (1 + 4)')).toBe(7);
    expect(evalExpression('10 % 3')).toBe(1);
    expect(() => evalExpression('1/0')).toThrow(ToolError);
    expect(() => evalExpression('process.exit(1)')).toThrow(ToolError);
    expect(() => evalExpression('2 +')).toThrow(ToolError);
  });
  it('roman numerals', () => {
    expect(toRoman(1994)).toBe('MCMXCIV');
    expect(fromRoman('MCMXCIV')).toBe(1994);
    expect(() => fromRoman('IIII')).toThrow(ToolError);
  });
  it('number theory, gcd and modular tools', async () => {
    const nt = await runTool('number-theory', '60');
    expect(nt.output).toContain('Prime factorization: 2^2 * 3 * 5');
    expect(nt.output).toContain('Euler totient phi(n): 16');
    const gcd = await runTool('gcd-lcm', '240 46');
    expect(gcd.output).toContain('GCD(a, b) = 2');
    expect(gcd.output).toContain('LCM(a, b) = 5520');
    const mod = await runTool('modular-arithmetic', '7 13 100');
    expect(mod.output).toContain('a^b mod n = 7');
    expect(mod.output).toContain('Modular inverse of a mod n: 43');
    const mod2 = await runTool('modular-arithmetic', '3 4 11');
    expect(mod2.output).toContain('a^b mod n = 4');
    expect(mod2.output).toContain('Modular inverse of a mod n: 4');
    const stats = await runTool('statistics', '2 4 4 4 5 5 7 9');
    expect(stats.output).toContain('Mean: 5');
    expect(stats.output).toContain('Median: 4.5');
  });
});

describe('web security tools', () => {
  it('jwt decoder', async () => {
    const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const r = await runTool('jwt-decode', token);
    expect(r.output).toContain('"name": "John Doe"');
    const none = await runTool('jwt-decode', 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.');
    expect(none.output).toContain('CRITICAL');
  });
  it('json format, minify and yaml conversion', async () => {
    expect((await runTool('json-format', '{"a":1}', { mode: 'minify' })).output).toBe('{"a":1}');
    const y = await runTool('json-yaml', '{"name":"zeniq","ports":[80,443]}');
    expect(y.output).toContain('name: zeniq');
    const j = await runTool('json-yaml', 'name: zeniq\nports:\n  - 80\n', { direction: 'yaml2json' });
    expect(JSON.parse(j.output)).toEqual({ name: 'zeniq', ports: [80] });
    await expect(runTool('json-format', '{bad')).rejects.toThrow(ToolError);
  });
  it('csp, headers and cookie analyzers', async () => {
    const csp = await runTool('csp-analyzer', "default-src 'self'; script-src 'self' 'unsafe-inline'");
    expect(csp.output).toContain("allows 'unsafe-inline'");
    expect(csp.output).toContain('No frame-ancestors');
    const h = await runTool('http-security-headers', 'Server: nginx\nSet-Cookie: s=1; Path=/');
    expect(h.output).toContain('Cookie "s": no Secure');
    expect(h.output).toContain('Server technology disclosed');
    const c = await runTool('cookie-analyze', 'sid=abc; Path=/; HttpOnly; Secure; SameSite=None');
    expect(c.output).toContain('SameSite: None');
    const u = await runTool('url-analyze', 'https://user@example.com:8443/a?x=1');
    expect(u.output).toContain('userinfo');
    expect(u.output).toContain('Non-standard port 8443');
  });
});

describe('network tools', () => {
  it('ipv4, tcp and dns header decode', async () => {
    const ip = await runTool('ipv4-header-decode', '4500003c1c4640004006b1e6c0a80101c0a80102');
    expect(ip.output).toContain('Source IP: 192.168.1.1');
    expect(ip.output).toContain('TTL: 64');
    const tcp = await runTool('tcp-udp-header-decode', '01bbc35000000001000000005018ffff00000000');
    expect(tcp.output).toContain('Source port: 443');
    expect(tcp.output).toContain('PSH, ACK');
    const dns = await runTool('dns-packet-decode', '12340100000100000000000003777777076578616d706c6503636f6d0000010001');
    expect(dns.output).toContain('www.example.com');
    expect(dns.output).toContain('type=A');
  });
  it('cidr calculator and port lookup', async () => {
    const r = await runTool('cidr-calculator', '192.168.1.10/24');
    expect(r.output).toContain('Network: 192.168.1.0');
    expect(r.output).toContain('Broadcast: 192.168.1.255');
    expect(r.output).toContain('Usable hosts: 254');
    expect(r.output).toContain('RFC 1918 private');
    const p = await runTool('port-lookup', '443\n22\n99999');
    expect(p.output).toContain('443: HTTPS');
    expect(p.output).toContain('not a valid port');
  });
  it('parses a synthetic PCAP with TCP and DNS packets', () => {
    // Build a minimal classic PCAP: Ethernet + IPv4 + UDP DNS query for example.com
    const dns = hexToBytes('123401000001000000000000076578616d706c6503636f6d0000010001');
    const udp = new Uint8Array(8 + dns.length);
    udp[0] = 0x30; udp[1] = 0x39; udp[2] = 0x00; udp[3] = 0x35; udp[4] = 0; udp[5] = 8 + dns.length; udp.set(dns, 8);
    const ip = new Uint8Array(20 + udp.length);
    ip[0] = 0x45; ip[2] = 0; ip[3] = 20 + udp.length; ip[8] = 64; ip[9] = 17; ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1; ip[16] = 8; ip[17] = 8; ip[18] = 8; ip[19] = 8; ip.set(udp, 20);
    const eth = new Uint8Array(14 + ip.length);
    eth[12] = 0x08; eth[0] = 0xff; eth.set(ip, 14);
    const pcap = new Uint8Array(24 + 16 + eth.length);
    const dv = new DataView(pcap.buffer);
    // Write little-endian magic d4 c3 b2 a1 explicitly
    pcap.set([0xd4, 0xc3, 0xb2, 0xa1], 0);
    pcap[4] = 2; pcap[5] = 0; pcap[6] = 4; pcap[7] = 0;
    dv.setUint32(16, 65535, true); dv.setUint32(20, 1, true);
    dv.setUint32(24, 1700000000, true); dv.setUint32(32, eth.length, true); dv.setUint32(36, eth.length, true);
    pcap.set(eth, 40);
    const cap = parsePcap(pcap);
    expect(cap.packets.length).toBe(1);
    expect(cap.packets[0].protocol).toBe('UDP');
    expect(cap.packets[0].info).toContain('example.com');
    expect(summarizePcap(cap)).toContain('Packets: 1');
  });
});

describe('binary parsers', () => {
  it('parses a minimal PE file', () => {
    const b = new Uint8Array(0x200);
    const dv = new DataView(b.buffer);
    b[0] = 0x4d; b[1] = 0x5a;
    dv.setUint32(0x3c, 0x80, true);
    b.set([0x50, 0x45, 0, 0], 0x80);
    dv.setUint16(0x84, 0x8664, true); // machine AMD64
    dv.setUint16(0x86, 1, true); // sections
    dv.setUint16(0x94, 0xf0, true); // optional header size
    dv.setUint16(0x96, 0x0022, true); // characteristics (DLL)
    dv.setUint16(0x80 + 24, 0x20b, true); // PE32+
    dv.setUint32(0x80 + 24 + 16, 0x1000, true); // entry point
    dv.setUint16(0x80 + 24 + 68, 3, true); // subsystem CUI
    const sec = 0x80 + 24 + 0xf0;
    b.set(utf8Encode('.text'), sec);
    dv.setUint32(sec + 8, 0x100, true); dv.setUint32(sec + 12, 0x1000, true); dv.setUint32(sec + 16, 0x100, true); dv.setUint32(sec + 20, 0x200, true); dv.setUint32(sec + 36, 0x60000020, true);
    const pe = parsePE(b);
    expect(pe.is64).toBe(true);
    expect(pe.machine).toContain('x64');
    expect(pe.sections.length).toBe(1);
    expect(pe.sections[0].name).toBe('.text');
    expect(pe.subsystem).toBe('Windows Console (CUI)');
    expect(formatPE(pe)).toContain('PE32+');
    expect(() => parsePE(utf8Encode('not a pe'))).toThrow(ToolError);
  });
  it('zip directory, unsafe path detection and listing', () => {
    const zip = zipSync({ 'hello.txt': strToU8('Hello ZIP'), 'dir/inner.txt': strToU8('Inner') });
    const entries = parseZipDirectory(zip);
    expect(entries.map((e) => e.name).sort()).toEqual(['dir/inner.txt', 'hello.txt']);
    expect(entries.find((e) => e.name === 'hello.txt')?.uncompSize).toBe(9);
    expect(zipList(entries)).toContain('hello.txt');
    expect(isUnsafePath('../evil.txt')).toBe(true);
    expect(isUnsafePath('/etc/passwd')).toBe(true);
    expect(isUnsafePath('C:\\Windows\\x')).toBe(true);
    expect(isUnsafePath('safe/file.txt')).toBe(false);
  });
  it('png chunks and image info', () => {
    const png = new Uint8Array(8 + 25 + 12);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    const dv = new DataView(png.buffer);
    dv.setUint32(8, 13); png.set(utf8Encode('IHDR'), 12);
    dv.setUint32(16, 640); dv.setUint32(20, 480); png[24] = 8; png[25] = 6;
    dv.setUint32(8 + 8 + 13, 0);
    const chunks = parsePngChunks(png);
    expect(chunks[0].type).toBe('IHDR');
    expect(chunks[0].length).toBe(13);
    const info = imageInfo(png).join('\n');
    expect(info).toContain('640 x 480');
    expect(info).toContain('RGBA');
    expect(() => parsePngChunks(utf8Encode('nope'))).toThrow(ToolError);
  });
});

describe('audio', () => {
  function makeWav(samples: Int16Array, rate = 8000, channels = 1): Uint8Array {
    const dataSize = samples.length * 2;
    const out = new Uint8Array(44 + dataSize);
    const dv = new DataView(out.buffer);
    out.set(utf8Encode('RIFF'), 0); dv.setUint32(4, 36 + dataSize, true); out.set(utf8Encode('WAVE'), 8);
    out.set(utf8Encode('fmt '), 12); dv.setUint32(16, 16, true); dv.setUint16(20, 1, true); dv.setUint16(22, channels, true);
    dv.setUint32(24, rate, true); dv.setUint32(28, rate * channels * 2, true); dv.setUint16(32, channels * 2, true); dv.setUint16(34, 16, true);
    out.set(utf8Encode('data'), 36); dv.setUint32(40, dataSize, true);
    for (let i = 0; i < samples.length; i++) dv.setInt16(44 + i * 2, samples[i], true);
    return out;
  }
  it('parses WAV header', () => {
    const wav = makeWav(new Int16Array(8000));
    const w = parseWav(wav);
    expect(w.format).toBe(1); expect(w.channels).toBe(1); expect(w.sampleRate).toBe(8000); expect(w.frames).toBe(8000);
    expect(w.duration).toBeCloseTo(1, 5);
  });
  it('embeds and extracts a length-prefixed LSB payload, preserves audio', () => {
    const samples = new Int16Array(4000);
    for (let i = 0; i < samples.length; i++) samples[i] = Math.round(8000 * Math.sin(i / 7));
    const wav = makeWav(samples);
    const payload = utf8Encode('Hidden LSB message!');
    const stego = embedWavLsb(wav, payload, 0);
    const w = parseWav(stego);
    expect(extractWavLsb(w, 1, 0).text).toBe('Hidden LSB message!');
    const orig = parseWav(wav);
    let maxDiff = 0;
    for (let i = 0; i < orig.samples.length; i++) maxDiff = Math.max(maxDiff, Math.abs(orig.samples[i] - w.samples[i]));
    expect(maxDiff).toBeLessThan(4 / 32768);
    const clean = parseWav(makeWav(new Int16Array(400).fill(100)));
    expect(() => extractWavLsb(clean, 1, 0)).toThrow(ToolError);
  });
  it('decodes DTMF tones', () => {
    const rate = 8000;
    const parts: number[] = [];
    const toneFor = (low: number, high: number, dur = 0.08) => {
      const n = Math.floor(rate * dur);
      for (let i = 0; i < n; i++) parts.push(0.4 * Math.sin(2 * Math.PI * low * i / rate) + 0.4 * Math.sin(2 * Math.PI * high * i / rate));
      for (let i = 0; i < Math.floor(rate * 0.06); i++) parts.push(0);
    };
    toneFor(697, 1209); // 1
    toneFor(770, 1336); // 5
    toneFor(852, 1477); // 9
    const samples = new Int16Array(parts.length);
    for (let i = 0; i < parts.length; i++) samples[i] = Math.max(-32767, Math.min(32767, Math.round(parts[i] * 32767)));
    const w = parseWav(makeWav(samples, rate));
    const decoded = decodeDtmf(w).replace(/[^0-9*#A-D]/g, '');
    expect(decoded).toBe('159');
  });
});

describe('forensics and detection helpers', () => {
  it('finds timestamps in ISO, apache, syslog and unix formats', () => {
    expect(findTimestamp('2026-01-05T10:00:00Z event')?.ms).toBe(Date.parse('2026-01-05T10:00:00Z'));
    expect(findTimestamp('[05/Jan/2026:10:00:01 +0000] GET /')?.ms).toBe(Date.parse('2026-01-05T10:00:01Z'));
    expect(findTimestamp('Jan  5 10:00:03 host sshd: x', 2026)?.ms).toBe(Date.parse('2026-01-05T10:00:03Z'));
    expect(findTimestamp('ts=1700000000 ok')?.ms).toBe(1700000000000);
    expect(findTimestamp('no time here')).toBeNull();
  });
  it('YARA subset matching', () => {
    const data = utf8Encode('MZ....PE\0\0 hello evil-token');
    const rules = 'rule test_rule {\n strings:\n  $mz = { 4D 5A }\n  $pe = "PE"\n  $tok = "evil-token" nocase\n condition:\n  all of them\n}\nrule second {\n strings:\n  $x = "missing-string"\n condition:\n  any of them\n}';
    const hits = matchYara(rules, data);
    expect(hits.length).toBe(1);
    expect(hits[0].rule).toBe('test_rule');
    expect(hits[0].matched).toEqual(['$mz', '$pe', '$tok']);
    expect(() => matchYara('rule bad { strings: $a = { 4? 5A } condition: $a }', data)).toThrow(ToolError);
  });
  it('extracts IOCs and removes duplicates / nested domains', () => {
    const iocs = extractIocs('Visit https://evil.example/path from 203.0.113.5 mail bad@evil.example hash d41d8cd98f00b204e9800998ecf8427e CVE-2026-12345');
    expect(iocs.url).toContain('https://evil.example/path');
    expect(iocs.ipv4).toContain('203.0.113.5');
    expect(iocs.email).toContain('bad@evil.example');
    expect(iocs.md5).toContain('d41d8cd98f00b204e9800998ecf8427e');
    expect(iocs.cve).toContain('CVE-2026-12345');
    expect(iocs.domain ?? []).not.toContain('example');
  });
  it('password generator and strength estimator', () => {
    const pw = generatePassword({ length: 24, lower: true, upper: true, digits: true, symbols: true, noAmbiguous: false });
    expect(pw.length).toBe(24);
    expect(/[a-z]/.test(pw) && /[A-Z]/.test(pw) && /\d/.test(pw)).toBe(true);
    expect(passwordStrength('password')).toMatch(/Very weak|Weak/);
    expect(passwordStrength('correct horse battery staple')).toMatch(/Strong|Very strong/);
  });
  it('bitcoin address validation (bech32 and base58check)', () => {
    expect(validateBtcAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4').type).toContain('P2WPKH');
    expect(validateBtcAddress('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2').type).toContain('P2PKH');
    expect(() => validateBtcAddress('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3')).toThrow(ToolError);
    expect(() => validateBtcAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080')).toThrow(ToolError);
  });
});

describe('tool runs (text tools without docs example coverage)', () => {
  it('multi decoder, format identifier, text transforms', async () => {
    const m = await runTool('multi-decoder', 'SGVsbG8sIFpFTklRIQ==');
    expect(m.output).toContain('Hello, ZENIQ!');
    const f = await runTool('format-identifier', 'eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.abc');
    expect(f.output).toContain('JWT');
    const t = await runTool('text-transform', 'b\na\nb', { op: 'dedupe-lines' });
    expect(t.output).toBe('b\na');
    const n = await runTool('number-base-convert', '255');
    expect(n.output).toBe('FF');
    await expect(runTool('caesar-cipher', '   ', { shift: 3 })).rejects.toThrow(ToolError);
  });
  it('linux utilities: grep, sed, sort/uniq, cut, awk, wc', async () => {
    expect((await runTool('regex-grep', 'INFO ok\nERROR x\nwarn error', { pattern: 'error', ignoreCase: true })).output).toBe('ERROR x\nwarn error');
    expect((await runTool('sed-lite', 'host1 10.0.0.1', { pattern: '\\d+', replacement: 'N' })).output).toBe('hostN N.N.N.N');
    expect((await runTool('sed-lite', 'a1b2', { pattern: '\\d', replacement: '#', global: false })).output).toBe('a#b2');
    expect((await runTool('line-sort', 'b\na\nb', { count: true })).output).toBe('     2 b\n     1 a');
    expect((await runTool('cut-columns', 'a 1 x\nb 2 y', { fields: '1,3' })).output).toBe('a x\nb y');
    expect((await runTool('awk-lite', 'a 10\nb 20', { field: '2', action: 'sum' })).output).toBe('30');
    expect((await runTool('word-count', 'one two\nthree')).output).toContain('Lines: 2');
  });
  it('security operations and logs', async () => {
    const r = await runTool('ioc-match', 'bad 203.0.113.9 here\nclean line', { iocs: '203.0.113.9' });
    expect(r.output).toContain('Matched lines: 1');
    const t = await runTool('timeline-builder', '2026-01-05T10:00:05Z b\n2026-01-05T10:00:01Z a');
    expect(t.output.indexOf('a') < t.output.indexOf('b')).toBe(true);
    const sys = await runTool('syslog-analyzer', '<34>Jan  5 10:00:01 host sshd[123]: Failed password for root');
    expect(sys.output).toContain('sshd');
  });
  it('ctf challenge answer checking', async () => {
    for (const c of CHALLENGES) {
      const ok = await runTool('ctf-challenge', c.answer, { challenge: c.id });
      expect(ok.output, c.id).toContain('CORRECT');
      const bad = await runTool('ctf-challenge', 'flag{nope}', { challenge: c.id });
      expect(bad.output, c.id).toContain('INCORRECT');
    }
  });
  it('registry stats are consistent', () => {
    const s = registryStats();
    expect(s.total).toBe(ALL_TOOLS.length);
    expect(s.verified).toBeGreaterThan(60);
    expect(s.categoriesWithTools).toBe(28);
  });
});

describe('file-based tool runs with synthetic samples', () => {
  function pngFile(): Uint8Array {
    const png = new Uint8Array(8 + 25 + 12);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 0);
    const dv = new DataView(png.buffer);
    dv.setUint32(8, 13); png.set(utf8Encode('IHDR'), 12); dv.setUint32(16, 64); dv.setUint32(20, 32); png[24] = 8; png[25] = 2;
    dv.setUint32(8 + 8 + 13, 0);
    return png;
  }
  function peFile(): Uint8Array {
    const b = new Uint8Array(0x200);
    const dv = new DataView(b.buffer);
    b[0] = 0x4d; b[1] = 0x5a; dv.setUint32(0x3c, 0x80, true);
    b.set([0x50, 0x45, 0, 0], 0x80);
    dv.setUint16(0x84, 0x8664, true); dv.setUint16(0x86, 1, true); dv.setUint16(0x94, 0xf0, true); dv.setUint16(0x96, 0x0022, true);
    dv.setUint16(0x80 + 24, 0x20b, true); dv.setUint32(0x80 + 24 + 16, 0x1000, true); dv.setUint16(0x80 + 24 + 68, 3, true);
    const sec = 0x80 + 24 + 0xf0;
    b.set(utf8Encode('.text'), sec);
    dv.setUint32(sec + 8, 0x100, true); dv.setUint32(sec + 12, 0x1000, true); dv.setUint32(sec + 16, 0x100, true); dv.setUint32(sec + 20, 0x200, true); dv.setUint32(sec + 36, 0x60000020, true);
    return b;
  }
  function wavFile(samples: Int16Array, rate = 8000): Uint8Array {
    const dataSize = samples.length * 2;
    const out = new Uint8Array(44 + dataSize);
    const dv = new DataView(out.buffer);
    out.set(utf8Encode('RIFF'), 0); dv.setUint32(4, 36 + dataSize, true); out.set(utf8Encode('WAVE'), 8);
    out.set(utf8Encode('fmt '), 12); dv.setUint32(16, 16, true); dv.setUint16(20, 1, true); dv.setUint16(22, 1, true);
    dv.setUint32(24, rate, true); dv.setUint32(28, rate * 2, true); dv.setUint16(32, 2, true); dv.setUint16(34, 16, true);
    out.set(utf8Encode('data'), 36); dv.setUint32(40, dataSize, true);
    for (let i = 0; i < samples.length; i++) dv.setInt16(44 + i * 2, samples[i], true);
    return out;
  }
  function pcapFile(): Uint8Array {
    const dns = hexToBytes('123401000001000000000000076578616d706c6503636f6d0000010001');
    const udp = new Uint8Array(8 + dns.length);
    udp[0] = 0x30; udp[1] = 0x39; udp[2] = 0x00; udp[3] = 0x35; udp[4] = 0; udp[5] = 8 + dns.length; udp.set(dns, 8);
    const ip = new Uint8Array(20 + udp.length);
    ip[0] = 0x45; ip[3] = 20 + udp.length; ip[8] = 64; ip[9] = 17; ip[12] = 10; ip[15] = 1; ip[16] = 8; ip[17] = 8; ip[18] = 8; ip[19] = 8; ip.set(udp, 20);
    const eth = new Uint8Array(14 + ip.length); eth[12] = 0x08; eth[0] = 0xff; eth.set(ip, 14);
    const pcap = new Uint8Array(24 + 16 + eth.length);
    const dv = new DataView(pcap.buffer);
    pcap.set([0xd4, 0xc3, 0xb2, 0xa1], 0);
    dv.setUint32(16, 65535, true); dv.setUint32(20, 1, true);
    dv.setUint32(24, 1700000000, true); dv.setUint32(32, eth.length, true); dv.setUint32(36, eth.length, true);
    pcap.set(eth, 40);
    return pcap;
  }

  it('identifies and hashes files', async () => {
    const png = pngFile();
    const id = await runTool('file-identify', '', {}, png);
    expect(id.output).toContain('PNG image');
    const h = await runTool('file-hash', '', { algo: 'sha256' }, utf8Encode('abc'));
    expect(h.output).toContain('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    const s = await runTool('strings-extract', '', { minLen: 4, encoding: 'ascii' }, utf8Encode('\x00hello-world\x00'));
    expect(s.output).toContain('hello-world');
  });
  it('png chunk inspector and image info', async () => {
    const r = await runTool('png-chunks', '', {}, pngFile());
    expect(r.output).toContain('IHDR');
    const i = await runTool('image-info', '', {}, pngFile());
    expect(i.output).toContain('64 x 32');
  });
  it('zip list, safe extract, gzip inspect, archive identify', async () => {
    const zip = zipSync({ 'hello.txt': strToU8('Hello ZIP'), '../evil.txt': strToU8('bad') });
    const list = await runTool('zip-list', '', {}, zip);
    expect(list.output).toContain('hello.txt');
    expect(list.output).toContain('[UNSAFE] ../evil.txt');
    const ex = await runTool('zip-extract', '', { entry: 'hello.txt' }, zip);
    expect(utf8Decode(ex.bytes as Uint8Array)).toBe('Hello ZIP');
    await expect(runTool('zip-extract', '', { entry: '../evil.txt' }, zip)).rejects.toThrow(ToolError);
    const gz = gzipSync(strToU8('gzip content here'));
    const g = await runTool('gzip-inspect', '', {}, gz);
    expect(g.output).toContain('gzip content here');
    const ai = await runTool('archive-format-identify', '', {}, zip);
    expect(ai.output).toContain('ZIP');
  });
  it('pcap analyzer tool', async () => {
    const r = await runTool('pcap-analyze', '', {}, pcapFile());
    expect(r.output).toContain('example.com');
    expect(r.output).toContain('UDP');
  });
  it('pe analyze, security check and yara-lite', async () => {
    const pe = peFile();
    const a = await runTool('pe-analyze', '', {}, pe);
    expect(a.output).toContain('PE32+');
    expect(a.output).toContain('.text');
    const s = await runTool('pe-security-report', '', {}, pe);
    expect(s.output).toContain('PE Security Check');
    const y = await runTool('yara-lite', '', {}, utf8Encode('MZ....PE\0\0'));
    expect(y.output).toContain('MATCH MZ_And_PE');
  });
  it('wav info, wav lsb extract and dtmf tool', async () => {
    const samples = new Int16Array(4000);
    for (let i = 0; i < samples.length; i++) samples[i] = Math.round(8000 * Math.sin(i / 7));
    const stego = embedWavLsb(wavFile(samples), utf8Encode('tool payload!'), 0);
    const info = await runTool('wav-info', '', {}, stego);
    expect(info.output).toContain('8000 Hz');
    const lsb = await runTool('wav-lsb-extract', '', { channel: 0, bits: 1 }, stego);
    expect(lsb.output).toContain('tool payload!');
    const rate = 8000; const parts: number[] = [];
    for (const [low, high] of [[697, 1209], [852, 1477]]) {
      for (let i = 0; i < rate * 0.08; i++) parts.push(0.4 * Math.sin(2 * Math.PI * low * i / rate) + 0.4 * Math.sin(2 * Math.PI * high * i / rate));
      for (let i = 0; i < rate * 0.06; i++) parts.push(0);
    }
    const s2 = new Int16Array(parts.length); for (let i = 0; i < parts.length; i++) s2[i] = Math.round(parts[i] * 32767);
    const d = await runTool('dtmf-decode', '', {}, wavFile(s2, rate));
    expect(d.output).toContain('19');
  });
  it('pdf, ooxml, mp4, video container, pyc, firmware, evtx, suspicious strings, mobile package', async () => {
    const pdf = utf8Encode('%PDF-1.4\n1 0 obj\n<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> /Producer (Test) >>\nendobj\n/Type /Page\n%%EOF');
    const pa = await runTool('pdf-analyzer', '', {}, pdf);
    expect(pa.output).toContain('JavaScript actions found');
    expect(pa.output).toContain('Producer: Test');
    const pm = await runTool('pdf-metadata', '', {}, pdf);
    expect(pm.output).toContain('Producer');
    const docx = zipSync({ 'word/document.xml': strToU8('<w:document><w:body><w:p><w:r><w:t>Hello DOCX</w:t></w:r></w:p><w:p><w:r><w:t>Line &amp; two</w:t></w:r></w:p></w:body></w:document>'), 'word/vbaProject.bin': strToU8('macro') });
    const oi = await runTool('ooxml-inspect', '', {}, docx);
    expect(oi.output).toContain('MACROS present');
    const ot = await runTool('ooxml-text-extract', '', {}, docx);
    expect(ot.output).toContain('Hello DOCX');
    expect(ot.output).toContain('Line & two');
    const mp4 = new Uint8Array(20); const dv = new DataView(mp4.buffer);
    dv.setUint32(0, 20); mp4.set(utf8Encode('ftypisom'), 4); dv.setUint32(12, 0); mp4.set(utf8Encode('mp42'), 16);
    const mi = await runTool('mp4-inspect', '', {}, mp4);
    expect(mi.output).toContain('ftyp');
    expect(mi.output).toContain('isom');
    const vi = await runTool('video-container-identify', '', {}, mp4);
    expect(vi.output).toContain('ISO Base Media');
    const pyc = new Uint8Array(16); pyc.set([0x6f, 0x0d, 0x0d, 0x0a], 0); const pdv = new DataView(pyc.buffer); pdv.setUint32(8, 1700000000, true); pdv.setUint32(12, 321, true);
    const py = await runTool('pyc-inspect', '', {}, pyc);
    expect(py.output).toContain('Python 3.10');
    expect(py.output).toContain('Source size: 321');
    const fw = new Uint8Array(64); fw.set(utf8Encode('hsqs'), 16);
    const fi = await runTool('firmware-identify', '', {}, fw);
    expect(fi.output).toContain('SquashFS');
    const evtx = new Uint8Array(64); evtx.set(utf8Encode('ElfFile\0'), 0); evtx.set(utf8Encode('powershell.exe'), 16);
    const ev = await runTool('evtx-strings', '', {}, evtx);
    expect(ev.output).toContain('powershell.exe');
    const sus = await runTool('suspicious-strings', '', {}, utf8Encode('powershell -enc abc http://evil.example/gate CreateRemoteThread'));
    expect(sus.output).toContain('PowerShell reference');
    expect(sus.output).toContain('http://evil.example/gate');
    const jar = zipSync({ 'META-INF/MANIFEST.MF': strToU8('Manifest-Version: 1.0'), 'A.class': new Uint8Array([0xca, 0xfe, 0xba, 0xbe]) });
    const mp = await runTool('mobile-package-identify', '', {}, jar);
    expect(mp.output).toContain('Java JAR');
  });
});
