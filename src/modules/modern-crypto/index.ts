import { textTool, pText, pNum, pSel, pBool } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';
import { utf8Encode, utf8Decode, bytesToHex, hexToBytes, base32Decode, bytesToBase64, base64ToBytes } from '../../lib/codecs';

export const HASH_ALGOS = ['md5', 'sha1', 'sha256', 'sha512', 'sha3-256', 'sha3-512', 'keccak-256', 'ripemd160', 'blake2b-512', 'blake3', 'crc32', 'adler32'] as const;
export type HashAlgo = typeof HASH_ALGOS[number];

export async function computeHash(algo: HashAlgo, data: Uint8Array | string): Promise<string> {
  const h = await import('hash-wasm');
  switch (algo) {
    case 'md5': return h.md5(data);
    case 'sha1': return h.sha1(data);
    case 'sha256': return h.sha256(data);
    case 'sha512': return h.sha512(data);
    case 'sha3-256': return h.sha3(data, 256);
    case 'sha3-512': return h.sha3(data, 512);
    case 'keccak-256': return h.keccak(data, 256);
    case 'ripemd160': return h.ripemd160(data);
    case 'blake2b-512': return h.blake2b(data, 512);
    case 'blake3': return h.blake3(data);
    case 'crc32': return h.crc32(data);
    case 'adler32': return h.adler32(data);
    default: throw new ToolError(`Unknown hash algorithm "${algo}".`, 'Invalid parameter');
  }
}

export function hashCandidates(hex: string): string[] {
  const n = hex.replace(/\s/g, '').length;
  const map: Record<number, string[]> = {
    8: ['CRC32', 'Adler-32'], 32: ['MD5', 'MD4', 'NTLM', 'LM (half)'],
    40: ['SHA-1', 'RIPEMD-160', 'MySQL5'], 48: ['SHA-384'], 56: ['SHA-224', 'SHA3-224'],
    64: ['SHA-256', 'SHA3-256', 'Keccak-256', 'BLAKE2s-256', 'BLAKE3-256'],
    80: ['RIPEMD-320'], 96: ['SHA-384', 'SHA3-384'], 128: ['SHA-512', 'SHA3-512', 'BLAKE2b-512', 'Whirlpool'],
  };
  return map[n] ?? [];
}

const ALGO_OPTIONS = HASH_ALGOS.map((a) => ({ value: a, label: a.toUpperCase() }));
const sb = (b: Uint8Array): BufferSource => b as unknown as BufferSource;

export const modernCryptoTools: ToolDef[] = [
  textTool({
    id: 'hash-text', name: 'Hash Text', category: 'modern-crypto', subcategory: 'Hashing',
    keywords: ['hash', 'sha256', 'md5', 'sha1', 'sha512', 'sha3', 'keccak', 'blake2', 'blake3', 'ripemd160', 'crc32', 'adler32'],
    description: 'Compute a cryptographic or checksum hash of UTF-8 text. WASM hash implementations run locally.',
    params: [pSel('algo', 'Algorithm', 'sha256', ALGO_OPTIONS)],
    engine: 'wasm',
    run: async (ctx) => ({ output: await computeHash(ctx.params.algo as HashAlgo, utf8Encode(ctx.text ?? '')) }),
    what: 'Calculates a message digest (hash) of the input text.',
    when: 'You verify integrity, compare values with hash lists, or check known test vectors.',
    input: 'Text in the Input panel. It is hashed as UTF-8 bytes.',
    exampleInput: 'hello', exampleOutput: '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
    limitations: 'MD5, SHA-1 and CRC32 are not collision resistant. Use SHA-256 or stronger for security.',
    related: ['hmac', 'file-hash', 'hash-identify'],
  }),
  textTool({
    id: 'hmac', name: 'HMAC', category: 'modern-crypto', subcategory: 'Hashing',
    keywords: ['hmac', 'mac', 'keyed hash', 'signature'],
    description: 'Compute a keyed HMAC over text with SHA-1, SHA-256 or SHA-512.',
    params: [pText('key', 'Key', 'key', 'Shared secret key as text.'), pSel('algo', 'Hash', 'sha256', [{ value: 'sha1', label: 'SHA-1' }, { value: 'sha256', label: 'SHA-256' }, { value: 'sha512', label: 'SHA-512' }])],
    engine: 'wasm',
    run: async (ctx) => {
      const h = await import('hash-wasm');
      const inner = ctx.params.algo === 'sha1' ? h.createSHA1() : ctx.params.algo === 'sha512' ? h.createSHA512() : h.createSHA256();
      const hm = await h.createHMAC(inner, utf8Encode(String(ctx.params.key ?? '')));
      hm.update(utf8Encode(ctx.text ?? ''));
      return { output: hm.digest('hex') };
    },
    what: 'Calculates a message authentication code with a secret key.',
    when: 'You verify webhook signatures or test keyed integrity values.',
    input: 'Message text in the Input panel. The key is set in the Configuration panel.',
    exampleInput: 'The quick brown fox jumps over the lazy dog',
    exampleOutput: 'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8',
    errors: 'An empty key is allowed but weak. Use a key of at least 16 random bytes.',
  }),
  textTool({
    id: 'kdf-derive', name: 'Password KDF (PBKDF2 / bcrypt / scrypt / Argon2id)', category: 'modern-crypto', subcategory: 'Key derivation',
    keywords: ['pbkdf2', 'bcrypt', 'scrypt', 'argon2', 'kdf', 'salt', 'password hash'],
    description: 'Derive a key or password hash with PBKDF2-HMAC-SHA256, bcrypt, scrypt or Argon2id.',
    params: [
      pSel('mode', 'Function', 'pbkdf2', [{ value: 'pbkdf2', label: 'PBKDF2-HMAC-SHA256' }, { value: 'bcrypt', label: 'bcrypt' }, { value: 'scrypt', label: 'scrypt' }, { value: 'argon2id', label: 'Argon2id' }]),
      pText('salt', 'Salt (text)', 'salt'),
      pNum('iterations', 'PBKDF2 iterations', 10000),
      pNum('cost', 'bcrypt cost (4-14)', 10),
    ],
    engine: 'wasm',
    run: async (ctx) => {
      const h = await import('hash-wasm');
      const pw = requireText(ctx, 'Password');
      const salt = utf8Encode(String(ctx.params.salt ?? ''));
      const mode = ctx.params.mode;
      if (mode === 'bcrypt') {
        const cost = Math.min(14, Math.max(4, Math.trunc(Number(ctx.params.cost)) || 10));
        // bcrypt uses the first 16 salt bytes (zero padded if shorter).
        const s16 = new Uint8Array(16); s16.set(salt.subarray(0, 16));
        return { output: await h.bcrypt({ password: pw, salt: s16, costFactor: cost }) };
      }
      if (mode === 'scrypt') {
        return { output: await h.scrypt({ password: pw, salt, costFactor: 1024, blockSize: 8, parallelism: 1, hashLength: 32 }) };
      }
      if (mode === 'argon2id') {
        return { output: await h.argon2id({ password: pw, salt, iterations: 2, parallelism: 1, memorySize: 4096, hashLength: 32 }) };
      }
      const it = Math.min(2_000_000, Math.max(1, Math.trunc(Number(ctx.params.iterations)) || 10000));
      return { output: await h.pbkdf2({ password: pw, salt, iterations: it, hashLength: 32, hashFunction: h.createSHA256() }) };
    },
    what: 'Turns a password into a slow, salted key or hash.',
    when: 'You store passwords, derive keys, or compare KDF settings.',
    input: 'Password text in the Input panel. Salt and cost are set in the Configuration panel.',
    exampleInput: 'password', exampleOutput: '5ec02b91a4b59c6f59dd5fbe4ca649ece4fa8568cdb8ba36cf41426e8805522b',
    errors: 'Cost limits are capped to keep the application responsive.',
    limitations: 'PBKDF2 example uses 10,000 iterations by default; real use needs a unique random salt and a higher cost.',
  }),
  textTool({
    id: 'aes-encrypt', name: 'AES-256-GCM Encrypt (password based)', category: 'modern-crypto', subcategory: 'Symmetric encryption',
    keywords: ['aes', 'gcm', 'encrypt', 'password', 'authenticated'],
    description: 'Encrypt text with AES-256-GCM using a key derived from a password (PBKDF2-SHA256). Output is a portable Base64 bundle.',
    params: [pText('password', 'Password', 'change-me', 'Used to derive the AES key.'), pNum('iterations', 'PBKDF2 iterations', 100000)],
    engine: 'wasm',
    run: async (ctx) => {
      const pw = String(ctx.params.password ?? '');
      if (!pw) throw new ToolError('Password is empty.', 'Invalid parameter', 'Enter a password in the Configuration panel.');
      const it = Math.min(2_000_000, Math.max(1000, Math.trunc(Number(ctx.params.iterations)) || 100000));
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const base = await crypto.subtle.importKey('raw', sb(utf8Encode(pw)), 'PBKDF2', false, ['deriveKey']);
      const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: sb(salt), iterations: it, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: sb(iv) }, key, sb(utf8Encode(ctx.text ?? ''))));
      return { output: `ZCS-AESGCM1:${it}:${bytesToBase64(salt)}:${bytesToBase64(iv)}:${bytesToBase64(ct)}`, meta: { Format: 'ZCS-AESGCM1:iterations:salt:iv:ciphertext' } };
    },
    what: 'Encrypts text with a password using AES-256-GCM (authenticated encryption).',
    when: 'You protect a note or text file locally with a passphrase.',
    input: 'Plaintext in the Input panel. The password is set in the Configuration panel.',
    exampleInput: 'Secret message', exampleOutput: '(random output in the form ZCS-AESGCM1:iterations:salt:iv:ciphertext)',
    errors: 'Wrong passwords fail authentication during decryption and give no plaintext.',
    limitations: 'Output is random each time. The security depends on the strength of the password.',
    related: ['aes-decrypt', 'kdf-derive'],
  }),
  textTool({
    id: 'aes-decrypt', name: 'AES-256-GCM Decrypt (password based)', category: 'modern-crypto', subcategory: 'Symmetric encryption',
    keywords: ['aes', 'gcm', 'decrypt', 'password'],
    description: 'Decrypt a bundle made by the AES-256-GCM Encrypt tool.',
    params: [pText('password', 'Password', 'change-me')],
    run: async (ctx) => {
      const s = requireText(ctx).trim();
      const parts = s.split(':');
      if (parts.length !== 5 || parts[0] !== 'ZCS-AESGCM1') throw new ToolError('Input is not a ZCS-AESGCM1 bundle.', 'Invalid input', 'Use the full output line from the Encrypt tool.');
      const it = parseInt(parts[1], 10);
      const salt = base64ToBytes(parts[2]), iv = base64ToBytes(parts[3]), ct = base64ToBytes(parts[4]);
      if (iv.length !== 12 || !(it >= 1)) throw new ToolError('Bundle header values are invalid.', 'Invalid input');
      try {
        const base = await crypto.subtle.importKey('raw', sb(utf8Encode(String(ctx.params.password ?? ''))), 'PBKDF2', false, ['deriveKey']);
        const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: sb(salt), iterations: it, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
        const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: sb(iv) }, key, sb(ct));
        return { output: utf8Decode(new Uint8Array(pt)) };
      } catch {
        throw new ToolError('Decryption failed: wrong password or changed data.', 'Authentication failed', 'Check the password and that the bundle was not edited.');
      }
    },
    what: 'Decrypts and authenticates a bundle from the AES Encrypt tool.',
    when: 'You recover text that you encrypted earlier.',
    input: 'The bundle text in the Input panel. The password is set in the Configuration panel.',
    exampleInput: 'ZCS-AESGCM1:100000:AQEBAQEBAQEBAQEBAQEBAQ==:AgICAgICAgICAgIC:jmlA3Kk1YVZXBKxFeabyCmiZ6sBETrR+rQS7luJM', exampleOutput: 'Secret message',
    errors: 'Wrong password or modified data gives an authentication error, not garbage text.',
  }),
  textTool({
    id: 'totp-generate', name: 'TOTP Code Generator (RFC 6238)', category: 'modern-crypto', subcategory: 'One-time passwords',
    keywords: ['totp', 'otp', '2fa', 'authenticator', 'rfc6238'],
    description: 'Generate a TOTP code from a Base32 secret for a given time. Runs fully offline.',
    params: [pNum('at', 'Unix time in seconds (0 = now)', 59), pNum('digits', 'Digits (6 or 8)', 8), pNum('period', 'Period in seconds', 30), pText('secret', 'Base32 secret (alternative to input)', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')],
    engine: 'wasm',
    run: async (ctx) => {
      const secret = ctx.text.trim() || String(ctx.params.secret ?? '').trim();
      if (!secret) throw new ToolError('TOTP secret is empty.', 'Empty input', 'Enter a Base32 secret in the Input panel.');
      const key = base32Decode(secret);
      if (!key.length) throw new ToolError('TOTP secret decoded to zero bytes.', 'Invalid input');
      const h = await import('hash-wasm');
      const digits = ctx.params.digits === 6 ? 6 : 8;
      const period = Math.max(1, Math.trunc(Number(ctx.params.period)) || 30);
      const at = Number(ctx.params.at) || Math.floor(Date.now() / 1000);
      const counter = Math.floor(at / period);
      const msg = new Uint8Array(8);
      let c = counter;
      for (let i = 7; i >= 0; i--) { msg[i] = c & 255; c = Math.floor(c / 256); }
      const hm = await h.createHMAC(h.createSHA1(), key);
      hm.update(msg);
      const mac = hm.digest('binary');
      const off = mac[mac.length - 1] & 0x0f;
      const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
      const code = String(bin % 10 ** digits).padStart(digits, '0');
      const remain = period - (at % period);
      return { output: `${code}\n(valid for ${remain} more seconds)` };
    },
    what: 'Computes a time-based one-time password from a shared secret.',
    when: 'You test TOTP setups or recover access with your own secret while offline.',
    input: 'Base32 TOTP secret in the Input panel. If the input is empty, the secret field in Configuration is used.',
    exampleInput: '', exampleOutput: '94287082\n(valid for 1 more seconds)',
    limitations: 'Does not read QR codes of otpauth:// links here. Use the QR Decode tool and copy the secret. Do not use online TOTP sites for real secrets.',
  }),
  textTool({
    id: 'hash-identify', name: 'Hash Identifier', category: 'modern-crypto', subcategory: 'Analysis',
    keywords: ['hash', 'identify', 'length', 'md5', 'sha1', 'sha256', 'bcrypt'],
    description: 'Suggest likely hash types from the string format and length.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      if (/^\$2[aby]?\$\d\d\$/.test(s)) return { output: 'bcrypt hash (prefix $2a$/$2b$/$2y$, 60 characters)' };
      if (/^\$argon2(id|i|d)\$/.test(s)) return { output: 'Argon2 encoded hash' };
      if (/^\$6\$/.test(s)) return { output: 'SHA-512 crypt (Unix) hash' };
      if (/^\$5\$/.test(s)) return { output: 'SHA-256 crypt (Unix) hash' };
      if (/^\$1\$/.test(s)) return { output: 'MD5 crypt (Unix) hash' };
      if (/^[0-9a-fA-F]+$/.test(s)) {
        const c = hashCandidates(s);
        return { output: c.length ? `Length ${s.length} hex characters. Possible types: ${c.join(', ')}` : `Length ${s.length} hex characters. Not a common fixed hash length.` };
      }
      if (/^[A-Za-z0-9+/]+={0,2}$/.test(s)) {
        const b = base64ToBytes(s);
        const c = hashCandidates(bytesToHex(b));
        if (c.length) return { output: `Base64 of ${b.length} bytes. Possible types: ${c.join(', ')}` };
      }
      return { output: 'No common hash format matched.' };
    },
    what: 'Guesses hash algorithm families from length and prefix.',
    when: 'You see a hash in a report and want candidate algorithms.',
    exampleInput: '5d41402abc4b2a76b9719d911017c592', exampleOutput: 'Length 32 hex characters. Possible types: MD5, MD4, NTLM, LM (half)',
    limitations: 'Hash length only narrows the list. It cannot prove which algorithm made a hash.',
  }),
  textTool({
    id: 'hex-key-decode', name: 'Key / Nonce Decoder', category: 'modern-crypto', subcategory: 'Utilities',
    keywords: ['key', 'nonce', 'hex', 'base64', 'decode', 'bytes'],
    description: 'Decode a hex or Base64 key or nonce and show its byte length in bits.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      let b: Uint8Array;
      try { b = /^[0-9a-fA-F\s:]+$/.test(s) ? hexToBytes(s) : base64ToBytes(s); }
      catch { throw new ToolError('Input is not valid hex or Base64.', 'Invalid input'); }
      const kind = b.length === 16 ? 'AES-128 key / MD5-sized block' : b.length === 32 ? 'AES-256 key / SHA-256-sized digest' : b.length === 12 ? 'GCM nonce (96 bit)' : b.length === 24 ? 'AES-192 key / XChaCha nonce' : 'unknown';
      return { output: `Decoded length: ${b.length} bytes (${b.length * 8} bits)\nCommon role: ${kind}\nHex: ${bytesToHex(b)}` };
    },
    what: 'Shows the size and hex value of a key-like value.',
    when: 'You check that a key or nonce has the correct size for an algorithm.',
    exampleInput: '00112233445566778899aabbccddeeff', exampleOutput: 'Decoded length: 16 bytes (128 bits)\nCommon role: AES-128 key / MD5-sized block\nHex: 00112233445566778899aabbccddeeff',
  }),
];
