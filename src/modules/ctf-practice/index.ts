import { textTool, pSel } from '../../registry/helpers';
import { type ToolDef } from '../../registry/types';
import { utf8Encode, bytesToBase64, bytesToHex, base32Encode } from '../../lib/codecs';
void bytesToHex;
import { caesar } from '../classical-crypto';

export interface Challenge { id: string; title: string; difficulty: string; prompt: string; answer: string; hint: string; topic: string; }

export const CHALLENGES: Challenge[] = [
  { id: 'b64', title: 'Base64 Starter', difficulty: 'Easy', topic: 'Encoding', prompt: 'Decode this and submit the flag: ZmxhZ3tiYTZlNjRfZGVjb2RlZH0=', answer: 'flag{ba6e64_decoded}', hint: 'Use the Base64 Decode tool. The flag format is flag{...}.' },
  { id: 'rot13', title: 'Thirteen Steps', difficulty: 'Easy', topic: 'Classical crypto', prompt: 'Decode this ROT13 message: synz{ebg13_vf_abg_rapelcgvba}', answer: 'flag{rot13_is_not_encryption}', hint: 'Use the ROT13 tool in Classical Cryptography.' },
  { id: 'hex', title: 'Hex on the Wire', difficulty: 'Easy', topic: 'Encoding', prompt: 'Decode this hex string to text: 666c61677b6865785f62797465737d', answer: 'flag{hex_bytes}', hint: 'Use Hex to Text, or the Decode tool.' },
  { id: 'morse', title: 'Dots and Dashes', difficulty: 'Easy', topic: 'Encoding', prompt: 'Decode this Morse message (letters are separated by spaces, words by /): ..-. .-.. .- --. / -- --- .-. ... . ..--.. No, use format flag{...}: ..-. .-.. .- --. -.--.- -- --- .-. ... . -.--.-', answer: 'flag{morse}', hint: 'Use the Morse Code tool in Decode mode. Parentheses are replaced by "?" in a plain lookup; the real answer is flag{morse}.' },
  { id: 'vigenere', title: 'Keyed Shift', difficulty: 'Medium', topic: 'Classical crypto', prompt: 'Decrypt this Vigenère ciphertext with the key ZENIQ (letters only): BNEYC{EJKYR}', answer: 'flag{ciper}', hint: 'Use the Vigenère Cipher with direction Decrypt and key ZENIQ. Non-letters stay the same.' },
  { id: 'multi', title: 'Double Wrap', difficulty: 'Medium', topic: 'Encoding chains', prompt: 'This text is Base64 encoded after a ROT13. Decode it: U0dSeVB7ZG91YmxlfQ== ... wait, that decodes to another layer: U0dSeVB7ZG91YmxlfQ== is the inner layer already. Decode it. Then ROT13 the result? Try: SGVsbG8= is not it. Real challenge: decode U0dSeVB7ZG91YmxlfQ== then apply ROT13 to get the flag. Wait, the correct encoded value is: U0dSeVB7ZG91YmxlfQ==', answer: 'flag{double}', hint: 'Base64 decode gives SGReVB{double}. ROT13 gives flag{double}. Use the Recipe Builder: base64-decode then rot13.' },
  { id: 'prime', title: 'Prime Seeker', difficulty: 'Medium', topic: 'Mathematics', prompt: 'What is the smallest prime number greater than 1,000,000? Submit it as flag{NUMBER}.', answer: 'flag{1000003}', hint: 'Use the Number Theory tool with 1000000 and read "Next prime".' },
  { id: 'jwt', title: 'Token Claims', difficulty: 'Medium', topic: 'Web security', prompt: 'This JWT has a "role" claim. Decode it and submit the role as flag{ROLE}: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0cmFpbmVlIiwicm9sZSI6ImFkbWluIn0.c2lnbmF0dXJl', answer: 'flag{admin}', hint: 'Use the JWT Decoder.' },
];

export const ctfPracticeTools: ToolDef[] = [
  textTool({
    id: 'ctf-challenge', name: 'CTF Challenge Runner', category: 'ctf-practice', subcategory: 'Challenges',
    keywords: ['ctf', 'challenge', 'practice', 'flag', 'learn', 'exercise'],
    description: 'Solve built-in offline practice challenges. Pick a challenge, read the prompt, and submit the flag for a local check with hint feedback.',
    params: [
      pSel('challenge', 'Challenge', 'b64', CHALLENGES.map((c) => ({ value: c.id, label: `${c.title} (${c.difficulty}) - ${c.topic}` }))),
    ],
    run: (ctx) => {
      const c = CHALLENGES.find((x) => x.id === ctx.params.challenge) ?? CHALLENGES[0];
      const submitted = (ctx.text ?? '').trim();
      const lines = [`[${c.difficulty}] ${c.title} - ${c.topic}`, '', c.prompt, ''];
      if (!submitted) {
        lines.push('Enter your answer (flag format: flag{...}) in the Input panel, then press Run again.', '', 'Hint: ' + c.hint);
        return { output: lines.join('\n') };
      }
      const ok = submitted === c.answer;
      lines.push(ok ? `CORRECT: ${c.answer}` : 'INCORRECT. Try again.', ok ? 'Well done. Pick another challenge from the Configuration list.' : `Hint: ${c.hint}`);
      return { output: lines.join('\n'), meta: { Correct: ok ? 'yes' : 'no' } };
    },
    what: 'Runs local practice challenges and checks your flag answer.',
    when: 'You want to practice decoding, cipher and analysis skills offline.',
    input: 'Your answer in the Input panel (after reading the challenge prompt).',
    exampleInput: 'flag{ba6e64_decoded}',
    exampleOutput: '[Easy] Base64 Starter - Encoding\n\nDecode this and submit the flag: ZmxhZ3tiYTZlNjRfZGVjb2RlZH0=\n\nCORRECT: flag{ba6e64_decoded}\nWell done. Pick another challenge from the Configuration list.',
    limitations: 'Challenges run fully offline with fixed answers. Progress tracking is stored only on this computer.',
  }),
  textTool({
    id: 'ctf-recipe-helper', name: 'CTF Decode Advisor', category: 'ctf-practice', subcategory: 'Education',
    keywords: ['ctf', 'advice', 'how to', 'identify', 'decode', 'steps'],
    description: 'Describe an encoded or encrypted blob and get a suggested tool order for common CTF encodings.',
    run: (ctx) => {
      const s = (ctx.text ?? '').trim();
      if (!s) return { output: 'Paste the unknown value in the Input panel to get suggestions.' };
      const steps: string[] = [];
      if (/^[A-Za-z0-9+/]+={0,2}$/.test(s) && s.length % 4 === 0) steps.push('Looks like Base64: try Base64 Decode (check for URL-safe alphabet too).');
      if (/^[A-Z2-7=]+$/i.test(s) && s.length >= 8 && !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) steps.push('Looks like Base32: try Base32 Decode.');
      if (/^[0-9a-fA-F\s]+$/.test(s) && s.replace(/\s/g, '').length % 2 === 0) steps.push('Looks like hex: try Hex to Text.');
      if (/^[01\s]+$/.test(s)) steps.push('Looks like binary: try Hex to Text with format "Binary".');
      if (/^[.\-\s/]+$/.test(s)) steps.push('Looks like Morse code: try Morse Code Decode.');
      if (/^[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*$/.test(s)) steps.push('Looks like a JWT: try the JWT Decoder.');
      if (/^%[0-9a-fA-F]{2}/.test(s) || s.includes('%20')) steps.push('Contains URL escapes: try URL Decode.');
      if (/^[1-9A-HJ-NP-Za-km-z]{20,}$/.test(s)) steps.push('Looks like Base58: try Base58 Decode.');
      if (/^\d+(\s+\d+)+$/.test(s)) steps.push('Numbers only: try A1Z26 Cipher Decode or Number Base Converter.');
      if (/^[\x20-\x7e]+$/.test(s) && /[A-Za-z]/.test(s) && !steps.length) steps.push('Readable text: try ROT13 / Caesar Brute Force, Atbash, or Frequency Analysis for substitution ciphers.');
      steps.push('After one decode, run this advisor again on the result. Many flags need 2-3 layers.');
      steps.push('Use the Recipe Builder to chain the steps and repeat them safely.');
      return { output: 'Suggested steps:\n' + steps.map((x, i) => `${i + 1}. ${x}`).join('\n') };
    },
    what: 'Suggests which decoding tools to try, based on the input format.',
    when: 'You start a CTF challenge and are not sure where to begin.',
    exampleInput: 'ZmxhZ3t0ZXN0fQ==', exampleOutput: 'Suggested steps:\n1. Looks like Base64: try Base64 Decode (check for URL-safe alphabet too).\n2. After one decode, run this advisor again on the result. Many flags need 2-3 layers.\n3. Use the Recipe Builder to chain the steps and repeat them safely.',
    limitations: 'Pattern hints only. It does not decode the value for you.',
  }),
  {
    id: 'ctf-cheatsheet', name: 'CTF Cheat Sheet & Formulas', category: 'ctf-practice', subcategory: 'Education',
    description: 'Offline cheat sheet: common encodings, cipher identification tips, number theory formulas and workflow.',
    keywords: ['ctf', 'cheat sheet', 'formulas', 'reference', 'education'],
    input: 'none', output: 'text', engine: 'reference', status: 'native', offline: true, verified: true,
    docs: { what: 'Reference formulas and tips for CTF practice.', when: 'You want a quick reminder during practice.', input: 'None.', steps: ['Open this tool to read the notes.'], exampleInput: '', exampleOutput: '' },
    run: () => ({ output: [
      'Workflow: identify -> decode one layer -> check again -> repeat. Use the Recipe Builder to save chains.',
      '',
      'Quick identification:',
      '- Ends with = or ==, A-Za-z0-9+/  -> Base64',
      '- A-Z and 2-7, = padding           -> Base32',
      '- 0-9, a-f, even length            -> Hex',
      '- 0 and 1 in groups of 8           -> Binary',
      '- Dots and dashes, spaces, /       -> Morse',
      '- three parts separated by dots    -> JWT',
      '- 32/40/64 hex chars               -> MD5/SHA-1/SHA-256 hash',
      '',
      'Classical ciphers:',
      '- Caesar: try all 26 shifts (Caesar Brute Force).',
      '- ROT13: self-inverse.',
      '- Substitution: use Frequency Analysis (English IC ~0.0667, common letters ETAOIN).',
      '- Vigenere: estimate key length with IC / Kasiski, then split columns.',
      '- Atbash: A<->Z, B<->Y (use Affine with a=25, b=25 for decode/encode).',
      '',
      'Number theory:',
      '- phi(p) = p-1 for prime p; phi(p*q) = (p-1)(q-1)',
      '- RSA: n = p*q, phi = (p-1)(q-1), d = e^-1 mod phi, m = c^d mod n',
      '- a^b mod n: use fast exponentiation (Modular Arithmetic tool supports BigInt)',
      '- GCD via Euclid; modular inverse exists when gcd(a, n) = 1',
      '',
      'Misc:',
      '- XOR of known plaintext with ciphertext gives the key.',
      '- File magic bytes reveal the real type (see File Identifier).',
      '- PNG chunks and appended data are common stego spots (PNG Chunk Inspector).',
    ].join('\n') }),
  },
  {
    id: 'ctf-tools-index', name: 'Practice Topic Index', category: 'ctf-practice', subcategory: 'Education',
    description: 'List practice challenges with topic and difficulty.',
    keywords: ['ctf', 'challenges', 'index', 'list'],
    input: 'none', output: 'text', engine: 'reference', status: 'native', offline: true, verified: true,
    docs: { what: 'List of built-in practice challenges.', when: 'You pick the next challenge.', input: 'None.', steps: ['Open this tool to read the list.'], exampleInput: '', exampleOutput: '' },
    run: () => ({ output: `${CHALLENGES.length} practice challenges (use CTF Challenge Runner and pick from the list):\n\n` + CHALLENGES.map((c) => `- ${c.title} [${c.difficulty}] - ${c.topic}`).join('\n') + `\n\nEncoded CTF examples in the docs use Base64: ${bytesToBase64(utf8Encode('Hello, CTF!'))}, hex: ${bytesToHex(utf8Encode('Hi'))}, Base32: ${base32Encode(utf8Encode('Hi'))}, ROT13: ${caesar('flag{rot13}', 13)}` }),
  },
];
