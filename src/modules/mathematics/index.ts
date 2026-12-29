import { textTool } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';

/* ---------- Safe expression evaluator (recursive descent, no eval) ---------- */
export function evalExpression(src: string): number {
  let pos = 0;
  const s = src.replace(/\s+/g, '').replace(/×/g, '*').replace(/÷/g, '/').replace(/−/g, '-').replace(/\^/g, '^');
  const peek = () => s[pos];
  const eat = (ch: string) => { if (s[pos] === ch) { pos++; return true; } return false; };
  function parseExpr(): number {
    let v = parseTerm();
    for (;;) {
      if (eat('+')) v += parseTerm();
      else if (eat('-')) v -= parseTerm();
      else return v;
    }
  }
  function parseTerm(): number {
    let v = parseUnary();
    for (;;) {
      if (eat('*')) v *= parseUnary();
      else if (eat('/')) { const d = parseUnary(); if (d === 0) throw new ToolError('Division by zero.', 'Math error'); v /= d; }
      else if (eat('%')) { const d = parseUnary(); if (d === 0) throw new ToolError('Modulo by zero.', 'Math error'); v %= d; }
      else if (peek() === '(' ) { // implicit multiplication 2(3+4)
        v *= parseUnary();
      } else return v;
    }
  }
  function parseUnary(): number {
    if (eat('-')) return -parseUnary();
    if (eat('+')) return parseUnary();
    return parsePower();
  }
  function parsePower(): number {
    const base = parsePrimary();
    if (eat('^')) return base ** parseUnary();
    return base;
  }
  function parsePrimary(): number {
    if (eat('(')) { const v = parseExpr(); if (!eat(')')) throw new ToolError('Missing closing parenthesis.', 'Syntax error'); return v; }
    if (/[0-9.]/.test(peek() ?? '')) {
      if (s.slice(pos, pos + 2).toLowerCase() === '0x') { const m = /^0x[0-9a-f]+/i.exec(s.slice(pos)); if (m) { pos += m[0].length; let v = parseInt(m[0], 16); if (eat('!')) v = factorial(v); return v; } }
      if (s.slice(pos, pos + 2).toLowerCase() === '0b') { const m = /^0b[01]+/i.exec(s.slice(pos)); if (m) { pos += m[0].length; return parseInt(m[0].slice(2), 2); } }
      const m = /^\d+(?:\.\d+)?(?:e[+-]?\d+)?/i.exec(s.slice(pos));
      if (!m) throw new ToolError('Invalid number.', 'Syntax error');
      pos += m[0].length;
      let v = Number(m[0]);
      if (peek() === '!') { pos++; v = factorial(v); }
      return v;
    }
    const id = /^[a-z_][a-z0-9_]*/i.exec(s.slice(pos));
    if (!id) throw new ToolError(`Unexpected character "${peek() ?? 'end of input'}".`, 'Syntax error');
    pos += id[0].length;
    const name = id[0].toLowerCase();
    const consts: Record<string, number> = { pi: Math.PI, e: Math.E, tau: Math.PI * 2, phi: (1 + Math.sqrt(5)) / 2 };
    if (name in consts) return consts[name];
    if (!eat('(')) throw new ToolError(`Unknown name "${id[0]}". Did you mean a function like sqrt(...)?`, 'Syntax error');
    const arg = parseExpr();
    if (!eat(')')) throw new ToolError('Missing closing parenthesis.', 'Syntax error');
    const fns: Record<string, (x: number) => number> = {
      sqrt: Math.sqrt, sin: Math.sin, cos: Math.cos, tan: Math.tan, asin: Math.asin, acos: Math.acos, atan: Math.atan,
      log: Math.log10, ln: Math.log, log2: Math.log2, abs: Math.abs, floor: Math.floor, ceil: Math.ceil, round: Math.round, exp: Math.exp, deg: (x) => (x * 180) / Math.PI, rad: (x) => (x * Math.PI) / 180,
    };
    if (!(name in fns)) throw new ToolError(`Unknown function "${id[0]}".`, 'Syntax error', 'Available: sqrt, sin, cos, tan, log, ln, log2, abs, floor, ceil, round, exp, deg, rad');
    const r = fns[name](arg);
    if (Number.isNaN(r)) throw new ToolError(`Function ${name} returned NaN for that input.`, 'Math error');
    return r;
  }
  function factorial(n: number): number {
    if (!Number.isInteger(n) || n < 0 || n > 170) throw new ToolError('Factorial needs an integer from 0 to 170.', 'Math error');
    let r = 1; for (let i = 2; i <= n; i++) r *= i; return r;
  }
  const v = parseExpr();
  if (pos < s.length) throw new ToolError(`Unexpected "${s.slice(pos)}" at position ${pos}.`, 'Syntax error');
  if (!Number.isFinite(v)) throw new ToolError('Result is not a finite number (overflow or invalid operation).', 'Math error');
  return v;
}

function bigFactorize(n: bigint): string {
  const factors: [bigint, number][] = [];
  let x = n;
  for (let p = 2n; p * p <= x && p < 2_000_000n; p += p === 2n ? 1n : 2n) {
    if (x % p === 0n) { let c = 0; while (x % p === 0n) { x /= p; c++; } factors.push([p, c]); }
  }
  if (x > 1n) factors.push([x, 1]);
  return factors.map(([p, c]) => c > 1 ? `${p}^${c}` : `${p}`).join(' * ');
}

const ROMAN: [number, string][] = [[1000, 'M'], [900, 'CM'], [500, 'D'], [400, 'CD'], [100, 'C'], [90, 'XC'], [50, 'L'], [40, 'XL'], [10, 'X'], [9, 'IX'], [5, 'V'], [4, 'IV'], [1, 'I']];
export function toRoman(n: number): string {
  if (!Number.isInteger(n) || n < 1 || n > 3999) throw new ToolError('Roman numerals here cover 1 to 3999.', 'Invalid input');
  let out = ''; let x = n;
  for (const [v, r] of ROMAN) while (x >= v) { out += r; x -= v; }
  return out;
}
export function fromRoman(s: string): number {
  const t = s.toUpperCase();
  if (!/^[IVXLCDM]+$/.test(t)) throw new ToolError('Use Roman numeral letters I, V, X, L, C, D, M only.', 'Invalid input');
  const val: Record<string, number> = { I: 1, V: 5, X: 10, L: 50, C: 100, D: 500, M: 1000 };
  let total = 0;
  for (let i = 0; i < t.length; i++) { const v = val[t[i]], nx = val[t[i + 1]] ?? 0; total += v < nx ? -v : v; }
  if (toRoman(total) !== t) throw new ToolError(`"${t}" is not a standard Roman numeral.`, 'Invalid input');
  return total;
}

function parseNumbers(s: string): number[] {
  const nums = (s.match(/-?\d+(?:\.\d+)?/g) || []).map(Number);
  if (!nums.length) throw new ToolError('No numbers found in the input.', 'Invalid input', 'Separate numbers by spaces, commas or new lines.');
  return nums;
}

function gcd(a: bigint, b: bigint): bigint { a = a < 0n ? -a : a; b = b < 0n ? -b : b; while (b) [a, b] = [b, a % b]; return a; }

export const mathematicsTools: ToolDef[] = [
  textTool({
    id: 'calculator', name: 'Expression Calculator', category: 'mathematics', subcategory: 'Calculators',
    keywords: ['calculator', 'math', 'expression', 'sqrt', 'sin', 'cos', 'log'],
    description: 'Evaluate arithmetic expressions with parentheses, ^, %, ! and functions (sqrt, sin, cos, tan, log, ln, abs, floor, ceil, round). Safe parser, no code execution.',
    run: (ctx) => {
      const s = requireText(ctx);
      const v = evalExpression(s);
      return { output: `${s.trim()} = ${Number.isInteger(v) ? v.toString() : Number(v.toPrecision(12)).toString()}`, meta: { Value: String(v) } };
    },
    what: 'Evaluates a math expression with a built-in parser.',
    when: 'You need a calculation without leaving the app.',
    exampleInput: 'sqrt(2^10) + 5! / 4', exampleOutput: 'sqrt(2^10) + 5! / 4 = 62',
    errors: 'Syntax errors report the position. Division by zero and domain errors give a math error.',
    limitations: 'Angles use radians (use deg() to convert). Functions take one argument. Factorial works for integers 0-170.',
  }),
  textTool({
    id: 'number-theory', name: 'Number Theory: Primality, Factors, Totient', category: 'mathematics', subcategory: 'Number theory',
    keywords: ['prime', 'factor', 'factorize', 'totient', 'divisors', 'number theory', 'rsa math'],
    description: 'Test primality, factorize an integer, list divisors and compute Euler totient and next/previous primes. Uses BigInt.',
    run: (ctx) => {
      const s = requireText(ctx).trim().replace(/[_,\s]/g, '');
      if (!/^-?\d+$/.test(s)) throw new ToolError('Enter an integer.', 'Invalid input');
      const n = BigInt(s);
      if (n > 10n ** 18n) throw new ToolError('Number is larger than 10^18 (limit).', 'Resource limit');
      const abs = n < 0n ? -n : n;
      const isPrime = (x: bigint) => { if (x < 2n) return false; if (x % 2n === 0n) return x === 2n; for (let p = 3n; p * p <= x && p < 5_000_000n; p += 2n) if (x % p === 0n) return false; return true; };
      const lines = [`Number: ${n}`];
      if (abs > 1n) {
        const prime = isPrime(abs);
        lines.push(`Absolute value: ${abs}`, `Prime: ${prime ? 'yes' : 'no'}`);
        // Full factorization only for moderate numbers; trial division beyond 10^12 is slow.
        if (abs <= 10n ** 12n) {
          lines.push(`Prime factorization: ${abs === 1n ? '1' : bigFactorize(abs)}`);
          const fac = new Map<bigint, number>();
          let x = abs;
          for (let p = 2n; p * p <= x; p += p === 2n ? 1n : 2n) while (x % p === 0n) { fac.set(p, (fac.get(p) || 0) + 1); x /= p; }
          if (x > 1n) fac.set(x, (fac.get(x) || 0) + 1);
          let phi = abs; for (const p of fac.keys()) phi = (phi / p) * (p - 1n);
          lines.push(`Euler totient phi(n): ${phi}`);
          let divisors = 1n; for (const c of fac.values()) divisors *= BigInt(c + 1);
          lines.push(`Number of divisors: ${divisors}`);
        } else lines.push('Factorization skipped: number is above 10^12 (trial division limit).');
        let next = abs + 1n; while (!isPrime(next) && next - abs < 100000n) next++;
        let prev = abs - 1n; while (prev > 1n && !isPrime(prev)) prev--;
        lines.push(`Next prime: ${isPrime(next) ? next : '(none within 100000)'}`, `Previous prime: ${prev > 1n ? prev : '(none)'}`);
      } else lines.push('0 and 1 are neither prime nor composite.');
      return { output: lines.join('\n') };
    },
    what: 'Computes common number theory facts for an integer.',
    when: 'You solve RSA-style challenges or check divisibility.',
    exampleInput: '60',
    exampleOutput: 'Number: 60\nAbsolute value: 60\nPrime: no\nPrime factorization: 2^2 * 3 * 5\nEuler totient phi(n): 16\nNumber of divisors: 12\nNext prime: 61\nPrevious prime: 59',
    limitations: 'Trial division: exact results up to 10^12; primality tested up to about 10^18. Not a tool for large semiprime factoring.',
    related: ['gcd-lcm', 'calculator', 'modular-arithmetic'],
  }),
  textTool({
    id: 'gcd-lcm', name: 'GCD / LCM / Modular Inverse', category: 'mathematics', subcategory: 'Number theory',
    keywords: ['gcd', 'lcm', 'euclid', 'modular inverse', 'extended euclid'],
    description: 'Enter two integers (space or comma separated): get GCD, LCM, extended Euclid coefficients and the modular inverse when it exists.',
    run: (ctx) => {
      const m = /(-?\d+)[\s,;]+(-?\d+)/.exec(requireText(ctx));
      if (!m) throw new ToolError('Enter two integers, for example: 240 46', 'Invalid input');
      let a = BigInt(m[1]), b = BigInt(m[2]);
      const A = a, B = b;
      const g = gcd(a, b);
      if (g === 0n) throw new ToolError('Both numbers are zero.', 'Invalid input');
      const lcm = (A / g) * B;
      let oldR = A < 0n ? -A : A, r = B < 0n ? -B : B, oldS = 1n, s = 0n, oldT = 0n, t = 1n;
      while (r !== 0n) { const q = oldR / r; [oldR, r] = [r, oldR - q * r]; [oldS, s] = [s, oldS - q * s]; [oldT, t] = [t, oldT - q * t]; }
      const lines = [`a = ${A}, b = ${B}`, `GCD(a, b) = ${g}`, `LCM(a, b) = ${lcm < 0n ? -lcm : lcm}`, `Extended Euclid: ${oldS} * ${A < 0n ? -A : A} + ${oldT} * ${B < 0n ? -B : B} = ${oldR}`];
      if (g === 1n) lines.push(`a is coprime with b. Modular inverse of a mod |b|: ${((oldS % (B < 0n ? -B : B)) + (B < 0n ? -B : B)) % (B < 0n ? -B : B)}`);
      else lines.push('No modular inverse: a and b are not coprime.');
      void a; void b;
      return { output: lines.join('\n') };
    },
    what: 'Computes greatest common divisor, least common multiple and Bezout coefficients.',
    when: 'You solve modular arithmetic and crypto math problems.',
    exampleInput: '240 46',
    exampleOutput: 'a = 240, b = 46\nGCD(a, b) = 2\nLCM(a, b) = 5520\nExtended Euclid: -9 * 240 + 47 * 46 = 2\nNo modular inverse: a and b are not coprime.',
    limitations: 'Extended Euclid uses absolute values; signs are shown in the equation line.',
  }),
  textTool({
    id: 'modular-arithmetic', name: 'Modular Arithmetic Calculator', category: 'mathematics', subcategory: 'Number theory',
    keywords: ['mod', 'modular', 'pow', 'exponent', 'inverse', 'rsa'],
    description: 'BigInt modular operations: a^b mod n, (a * b) mod n and modular inverse of a mod n. Input: "a b n".',
    run: (ctx) => {
      const nums = requireText(ctx).trim().split(/[\s,;]+/).map((x) => x.trim());
      if (nums.length < 2 || nums.some((x) => !/^-?\d+$/.test(x))) throw new ToolError('Enter two or three integers: a b [n].', 'Invalid input', 'Example: 7 13 100');
      const a = BigInt(nums[0]), b = BigInt(nums[1]), n = nums[2] !== undefined ? BigInt(nums[2]) : 0n;
      if (n <= 0n && nums[2] !== undefined) throw new ToolError('Modulus n must be positive.', 'Invalid input');
      const mod = (x: bigint) => ((x % n) + n) % n;
      const out: string[] = [];
      if (nums[2] !== undefined) {
        out.push(`a = ${a}, b = ${b}, n = ${n}`);
        let result = 1n, base = mod(a), exp = b;
        if (exp < 0n) { // inverse for negative exponent
          let oldR = base, r = n, oldT = 1n, t = 0n;
          while (r !== 0n) { const q = oldR / r; [oldR, r] = [r, oldR - q * r]; [oldT, t] = [t, oldT - q * t]; }
          if (oldR !== 1n) throw new ToolError('Modular inverse does not exist (a and n are not coprime).', 'Math error');
          base = ((oldT % n) + n) % n; exp = -exp;
          out.push(`Inverse of a mod n = ${base}`);
        }
        let e = exp, bb = base, rr = 1n;
        while (e > 0n) { if (e & 1n) rr = (rr * bb) % n; bb = (bb * bb) % n; e >>= 1n; }
        result = rr;
        out.push(`a^b mod n = ${result}`);
        try {
          const inv = (() => { let oldR = mod(a), r = n, oldT = 1n, t = 0n; while (r !== 0n) { const q = oldR / r; [oldR, r] = [r, oldR - q * r]; [oldT, t] = [t, oldT - q * t]; } return oldR === 1n ? ((oldT % n) + n) % n : null; })();
          out.push(`Modular inverse of a mod n: ${inv === null ? 'does not exist' : inv}`);
        } catch { /* ignore */ }
        out.push(`a + b mod n = ${mod(a + b)}`, `a - b mod n = ${mod(a - b)}`, `a * b mod n = ${mod(a * b)}`);
      } else out.push('Add a third number n to use modular operations.');
      return { output: out.join('\n') };
    },
    what: 'Does modular exponentiation and inverses with arbitrary-size integers.',
    when: 'You check RSA math or solve modular arithmetic puzzles.',
    exampleInput: '7 13 100',
    exampleOutput: 'a = 7, b = 13, n = 100\na^b mod n = 7\nModular inverse of a mod n: 43\na + b mod n = 20\na - b mod n = 94\na * b mod n = 91',
    limitations: 'Modular inverse requires gcd(a, n) = 1.',
  }),
  textTool({
    id: 'statistics', name: 'Statistics Calculator', category: 'mathematics', subcategory: 'Statistics',
    keywords: ['statistics', 'mean', 'median', 'stddev', 'variance', 'mode'],
    description: 'Compute count, sum, mean, median, mode, variance, standard deviation, min, max and range for a list of numbers.',
    run: (ctx) => {
      const nums = parseNumbers(requireText(ctx)).slice(0, 1_000_000);
      const n = nums.length;
      const sum = nums.reduce((a, b) => a + b, 0);
      const mean = sum / n;
      const sorted = [...nums].sort((a, b) => a - b);
      const median = n % 2 ? sorted[(n - 1) / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
      const freq = new Map<number, number>();
      for (const x of nums) freq.set(x, (freq.get(x) || 0) + 1);
      const maxF = Math.max(...freq.values());
      const modes = [...freq.entries()].filter(([, c]) => c === maxF).map(([v]) => v);
      const varPop = nums.reduce((a, b) => a + (b - mean) ** 2, 0) / n;
      const varSample = n > 1 ? nums.reduce((a, b) => a + (b - mean) ** 2, 0) / (n - 1) : 0;
      const f = (x: number) => Number(x.toPrecision(10)).toString();
      return { output: [`Count: ${n}`, `Sum: ${f(sum)}`, `Mean: ${f(mean)}`, `Median: ${f(median)}`, `Mode: ${maxF === 1 ? '(no repeated value)' : modes.slice(0, 10).join(', ')}`, `Variance (population): ${f(varPop)}`, `Variance (sample): ${f(varSample)}`, `Std deviation (population): ${f(Math.sqrt(varPop))}`, `Std deviation (sample): ${f(Math.sqrt(varSample))}`, `Min: ${f(sorted[0])}   Max: ${f(sorted[n - 1])}   Range: ${f(sorted[n - 1] - sorted[0])}`].join('\n') };
    },
    what: 'Computes summary statistics for numeric input.',
    when: 'You analyze measurements, scores or log values.',
    exampleInput: '2 4 4 4 5 5 7 9', exampleOutput: 'Count: 8\nSum: 40\nMean: 5\nMedian: 4.5\nMode: 4\nVariance (population): 4\nVariance (sample): 4.571428571\nStd deviation (population): 2\nStd deviation (sample): 2.138089935\nMin: 2   Max: 9   Range: 7',
  }),
  textTool({
    id: 'roman-numerals', name: 'Roman Numeral Converter', category: 'mathematics', subcategory: 'Numbers',
    keywords: ['roman', 'numeral', 'convert', 'latin'],
    description: 'Convert between integers (1-3999) and standard Roman numerals. Direction is auto-detected.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      if (/^\d+$/.test(s)) return { output: `${s} = ${toRoman(parseInt(s, 10))}` };
      if (/^[ivxlcdm]+$/i.test(s)) return { output: `${s.toUpperCase()} = ${fromRoman(s)}` };
      throw new ToolError('Enter a number 1-3999 or a Roman numeral.', 'Invalid input');
    },
    what: 'Converts numbers and Roman numerals.',
    when: 'You read dates on documents, monuments or puzzles.',
    exampleInput: 'MCMXCIV', exampleOutput: 'MCMXCIV = 1994',
    errors: 'Non-standard numerals such as IIII or VV are rejected.',
  }),
];
