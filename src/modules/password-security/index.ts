import { textTool, pText, pNum, pSel, pBool } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';

const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?';
const AMBIGUOUS = /[0O1lI|`'"]/g;
const WORDS = ('acorn amber anchor apple arrow atlas autumn badge bamboo beacon berry bison blaze bloom bolt breeze bridge brook cabin cactus camel candle canyon cedar cipher circuit cliff cloud cobalt comet copper coral cosmos crane crystal cypress dawn delta desert ember emerald falcon fern field flame forest fossil galaxy garden glacier granite harbor hazel heron hollow horizon island ivory jade jasper jungle kettle lagoon lantern larch lava lemon lilac linen lotus lunar magnet maple marble meadow mesa meteor mirror moss nectar nickel north oasis ocean olive onyx opal orbit orchid otter palm pebble pepper pine planet plum polar pond puma quartz quill quartz raven reef ridge river robin saffron sage sand savanna scale shadow shell sierra silver sky slate snow solar spark spruce star steam stone storm summit sunset thistle thunder tide timber topaz trail tulip tundra umber valley vapor velvet violet walnut wave willow winter wolf wood zephyr zinc').split(' ');
void WORDS;

function randomInt(max: number): number {
  if (max <= 0) return 0;
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let v: number;
  do { crypto.getRandomValues(buf); v = buf[0]; } while (v >= limit);
  return v % max;
}
function pick<T>(arr: T[]): T { return arr[randomInt(arr.length)]; }

export function generatePassword(opts: { length: number; lower: boolean; upper: boolean; digits: boolean; symbols: boolean; noAmbiguous: boolean }): string {
  let sets: string[] = [];
  if (opts.lower) sets.push(LOWER);
  if (opts.upper) sets.push(UPPER);
  if (opts.digits) sets.push(DIGITS);
  if (opts.symbols) sets.push(SYMBOLS);
  if (opts.noAmbiguous) sets = sets.map((s) => s.replace(AMBIGUOUS, ''));
  if (!sets.length) throw new ToolError('Select at least one character set.', 'Invalid parameter');
  const length = Math.min(256, Math.max(sets.length, opts.length));
  const all = sets.join('');
  const chars: string[] = sets.map((s) => pick(Array.from(s)));
  while (chars.length < length) chars.push(pick(Array.from(all)));
  for (let i = chars.length - 1; i > 0; i--) { const j = randomInt(i + 1); [chars[i], chars[j]] = [chars[j], chars[i]]; }
  return chars.join('');
}

export function passwordStrength(pw: string): string {
  if (!pw) return 'Empty password.';
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const rawBits = pw.length * Math.log2(pool || 1);
  let bits = rawBits;
  const notes: string[] = [];
  const common = ['password', '123456', 'qwerty', '111111', 'letmein', 'admin', 'welcome', 'monkey', 'dragon', 'football', 'iloveyou', 'abc123', 'password1', 'sunshine', 'princess', '12345678', '123456789', 'qwerty123'];
  if (common.some((c) => pw.toLowerCase().includes(c))) { bits = Math.min(bits, 10); notes.push('Contains a very common password or sequence.'); }
  if (/^(.)\1+$/.test(pw)) { bits = Math.min(bits, 3); notes.push('Uses only one repeated character.'); }
  if (/^(?:0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf|zxcv)/i.test(pw)) { bits *= 0.5; notes.push('Starts with a keyboard or alphabet walk.'); }
  if (/^\d+$/.test(pw)) { bits = Math.min(bits, pw.length * 3.32 * 0.6); notes.push('Digits only: an attacker can try all numbers quickly.'); }
  if (/(.)\1\1/.test(pw)) { bits *= 0.8; notes.push('Has three repeated characters.'); }
  if (/\d{4}$/.test(pw) && pw.length < 12) { bits *= 0.85; notes.push('Short password ending in four digits (often a year).'); }
  bits = Math.max(0, Math.min(200, bits));
  const guesses = 2 ** Math.min(60, bits);
  const perSec = 1e11; // offline GPU attack on a fast hash
  const seconds = guesses / perSec;
  const time = (s: number) => s < 1 ? 'less than 1 second' : s < 60 ? `${Math.round(s)} seconds` : s < 3600 ? `${Math.round(s / 60)} minutes` : s < 86400 ? `${Math.round(s / 3600)} hours` : s < 31536000 ? `${Math.round(s / 86400)} days` : `${(s / 31536000).toExponential(1)} years`;
  const score = bits < 28 ? 0 : bits < 36 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const label = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'][score];
  return [
    `Strength: ${label} (${score}/4)`,
    `Estimated entropy: ${bits.toFixed(1)} bits`,
    `Offline crack estimate: ${time(seconds)} (at 1e11 guesses/second against a fast hash)`,
    `Length: ${Array.from(pw).length} characters, character pool: ${pool}`,
    ...(notes.length ? ['', 'Notes:', ...notes.map((n) => '- ' + n)] : []),
    '', 'Tip: a long random passphrase or a password manager beats complex short passwords.',
  ].join('\n');
}

export const passwordTools: ToolDef[] = [
  textTool({
    id: 'password-generate', name: 'Password Generator', category: 'password-security', subcategory: 'Generation',
    keywords: ['password', 'generate', 'random', 'secure', 'entropy'],
    description: 'Generate cryptographically random passwords with selectable character sets.',
    params: [
      pNum('length', 'Length', 20), pNum('count', 'How many', 1),
      pBool('lower', 'Lowercase letters', true), pBool('upper', 'Uppercase letters', true),
      pBool('digits', 'Digits', true), pBool('symbols', 'Symbols', true), pBool('noAmbiguous', 'Avoid look-alike characters (0 O 1 l I)', false),
    ],
    run: (ctx) => {
      const count = Math.min(100, Math.max(1, Math.trunc(Number(ctx.params.count)) || 1));
      const opts = { length: Math.trunc(Number(ctx.params.length)) || 20, lower: !!ctx.params.lower, upper: !!ctx.params.upper, digits: !!ctx.params.digits, symbols: !!ctx.params.symbols, noAmbiguous: !!ctx.params.noAmbiguous };
      const out: string[] = [];
      for (let i = 0; i < count; i++) out.push(generatePassword(opts));
      return { output: out.join('\n'), meta: { Entropy: `about ${(Math.max(1, opts.length) * Math.log2(Math.max(2, (opts.lower ? 24 : 0) + (opts.upper ? 24 : 0) + (opts.digits ? 8 : 0) + (opts.symbols ? 24 : 0)))).toFixed(0)} bits` } };
    },
    what: 'Creates random passwords with the browser cryptographic random generator.',
    when: 'You need a new strong password or test values.',
    input: 'No text input is needed. Set length and character sets in Configuration.',
    exampleInput: '', exampleOutput: '(random passwords, different on every run)',
    limitations: 'The output is random. Example output cannot be fixed. Copy the password into your password manager; it is not saved by this tool.',
  }),
  textTool({
    id: 'passphrase-generate', name: 'Passphrase Generator', category: 'password-security', subcategory: 'Generation',
    keywords: ['passphrase', 'diceware', 'words', 'random'],
    description: 'Generate a random multi-word passphrase from a built-in word list.',
    params: [pNum('words', 'Word count', 5), pText('separator', 'Separator', '-'), pBool('capitalize', 'Capitalize words', false), pBool('addNumber', 'Add a random two-digit number', false)],
    run: (ctx) => {
      const n = Math.min(20, Math.max(3, Math.trunc(Number(ctx.params.words)) || 5));
      const sep = String(ctx.params.separator ?? '-');
      const parts: string[] = [];
      for (let i = 0; i < n; i++) { const w = pick(WORDS); parts.push(ctx.params.capitalize ? w[0].toUpperCase() + w.slice(1) : w); }
      if (ctx.params.addNumber) parts.push(String(randomInt(90) + 10));
      return { output: parts.join(sep), meta: { Wordlist: `${WORDS.length} words`, Entropy: `about ${(n * Math.log2(WORDS.length)).toFixed(0)} bits` } };
    },
    what: 'Chooses random words from a small built-in list and joins them.',
    when: 'You want a passphrase that is easy to type and remember.',
    input: 'No text input is needed. Set the options in Configuration.',
    exampleInput: '', exampleOutput: '(random passphrase, different on every run)',
    limitations: `Word list has ${WORDS.length} words, so each word adds about ${Math.log2(WORDS.length).toFixed(1)} bits. Use at least 5 words (and a unique passphrase).`,
  }),
  textTool({
    id: 'password-strength', name: 'Password Strength Analyzer', category: 'password-security', subcategory: 'Analysis',
    keywords: ['password', 'strength', 'entropy', 'crack time', 'estimate'],
    description: 'Estimate password entropy, a strength score and an offline crack time. Local only; nothing is stored.',
    run: (ctx) => ({ output: passwordStrength(ctx.text ?? '') }),
    what: 'Uses character pool size, length and simple pattern penalties to estimate strength.',
    when: 'You review password rules or teach password security.',
    input: 'Password in the Input panel. It stays in memory; privacy mode also keeps it out of history.',
    exampleInput: 'correct horse battery staple', exampleOutput: 'Strength: Very strong (4/4)\nEstimated entropy: 164.7 bits\nOffline crack estimate: 133 days (at 1e11 guesses/second against a fast hash)\nLength: 28 characters, character pool: 59\n\nTip: a long random passphrase or a password manager beats complex short passwords.',
    limitations: 'A simple estimator, not a full dictionary attack model. It can overestimate unusual passwords and underestimate leaked passwords.',
  }),
  textTool({
    id: 'pin-generate', name: 'PIN Generator', category: 'password-security', subcategory: 'Generation',
    keywords: ['pin', 'numeric', 'code', 'otp'],
    description: 'Generate random numeric PIN codes (4 to 12 digits).',
    params: [pNum('digits', 'Digits', 6), pNum('count', 'How many', 5)],
    run: (ctx) => {
      const d = Math.min(12, Math.max(4, Math.trunc(Number(ctx.params.digits)) || 6));
      const count = Math.min(100, Math.max(1, Math.trunc(Number(ctx.params.count)) || 5));
      const out: string[] = [];
      for (let i = 0; i < count; i++) { let s = ''; for (let j = 0; j < d; j++) s += String(randomInt(10)); out.push(s); }
      return { output: out.join('\n') };
    },
    what: 'Creates random numeric codes.',
    when: 'You need test PIN values.',
    input: 'No text input is needed.',
    exampleInput: '', exampleOutput: '(random PIN codes, different on every run)',
    limitations: 'A 6-digit PIN has only 20 bits of entropy. It is not a replacement for a password.',
  }),
  textTool({
    id: 'bcrypt-hash', name: 'bcrypt Password Hash', category: 'password-security', subcategory: 'Hashing',
    keywords: ['bcrypt', 'password', 'hash', 'salt'],
    description: 'Hash a password with bcrypt and a random salt (or verify a hash in Verify mode).',
    params: [pNum('cost', 'Cost factor (4-14)', 10), pSel('mode', 'Mode', 'hash', [{ value: 'hash', label: 'Hash password' }, { value: 'verify', label: 'Verify against hash' }]), pText('hash', 'Hash to verify (verify mode)', '')],
    engine: 'wasm',
    run: async (ctx) => {
      const h = await import('hash-wasm');
      const pw = requireText(ctx, 'Password');
      if (ctx.params.mode === 'verify') {
        const hash = String(ctx.params.hash ?? '').trim();
        if (!/^\$2[aby]?\$\d\d\$/.test(hash)) throw new ToolError('Verify mode needs a bcrypt hash in the "Hash to verify" field.', 'Invalid input');
        const ok = await h.bcryptVerify({ password: pw, hash });
        return { output: ok ? 'MATCH: the password matches this bcrypt hash.' : 'NO MATCH: the password does not match this bcrypt hash.' };
      }
      const cost = Math.min(14, Math.max(4, Math.trunc(Number(ctx.params.cost)) || 10));
      const salt = crypto.getRandomValues(new Uint8Array(16));
      return { output: await h.bcrypt({ password: pw, salt, costFactor: cost }) };
    },
    what: 'Creates or verifies a bcrypt hash, a slow password hash with a built-in salt.',
    when: 'You test password storage or check a bcrypt record.',
    input: 'Password text in the Input panel.',
    exampleInput: 'correct horse battery staple', exampleOutput: '(random bcrypt hash starting with $2b$10$)',
    limitations: 'Cost is capped at 14 to keep the app responsive. bcrypt ignores input after 72 bytes.',
  }),
];
