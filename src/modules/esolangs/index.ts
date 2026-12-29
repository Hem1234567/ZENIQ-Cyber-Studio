import { textTool, pNum } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';

/** Brainfuck interpreter with a step limit and output cap. */
export function runBrainfuck(code: string, input = '', maxSteps = 2_000_000, maxOut = 1_000_000): { output: string; steps: number } {
  const clean = code.replace(/[^+\-<>.,\[\]]/g, '');
  const stack: number[] = [];
  const jump: Record<number, number> = {};
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === '[') stack.push(i);
    else if (clean[i] === ']') { const j = stack.pop(); if (j === undefined) throw new ToolError('Unmatched "]" in Brainfuck program.', 'Syntax error'); jump[j] = i; jump[i] = j; }
  }
  if (stack.length) throw new ToolError('Unmatched "[" in Brainfuck program.', 'Syntax error');
  const tape = new Uint8Array(30000);
  let ptr = 0, ip = 0, steps = 0, inp = 0, out = '';
  while (ip < clean.length) {
    if (++steps > maxSteps) throw new ToolError(`Step limit reached (${maxSteps} steps).`, 'Resource limit', 'The program may loop forever. Check its loop conditions.');
    const c = clean[ip];
    switch (c) {
      case '>': ptr = (ptr + 1) % tape.length; break;
      case '<': ptr = (ptr - 1 + tape.length) % tape.length; break;
      case '+': tape[ptr] = (tape[ptr] + 1) & 255; break;
      case '-': tape[ptr] = (tape[ptr] - 1) & 255; break;
      case '.': if (out.length < maxOut) out += String.fromCharCode(tape[ptr]); break;
      case ',': tape[ptr] = inp < input.length ? input.charCodeAt(inp++) & 255 : 0; break;
      case '[': if (tape[ptr] === 0) ip = jump[ip]; break;
      case ']': if (tape[ptr] !== 0) ip = jump[ip]; break;
    }
    ip++;
  }
  return { output: out, steps };
}

export function ookToBrainfuck(code: string): string {
  const toks = code.replace(/\s+/g, ' ').trim().split(' ');
  const map: Record<string, string> = {
    'Ook. Ook?': '>', 'Ook? Ook.': '<', 'Ook. Ook.': '+', 'Ook! Ook!': '-',
    'Ook! Ook.': '.', 'Ook. Ook!': ',', 'Ook! Ook?': '[', 'Ook? Ook!': ']',
  };
  let out = '';
  for (let i = 0; i < toks.length; i += 2) {
    const pair = `${toks[i]} ${toks[i + 1]}`;
    if (map[pair] === undefined) throw new ToolError(`Unknown Ook! pair "${pair}" at token ${i}.`, 'Syntax error', 'Ook! words must come in pairs such as "Ook. Ook?".');
    out += map[pair];
  }
  return out;
}

export function runDeadfish(code: string): string {
  let acc = 0, out = '';
  for (const c of code) {
    if (c === 'i') acc++;
    else if (c === 'd') acc--;
    else if (c === 's') acc = acc * acc;
    else if (c === 'o') out += acc + '\n';
  }
  return out;
}

const HELLO_BF = '++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.';

export const esolangTools: ToolDef[] = [
  textTool({
    id: 'brainfuck-run', name: 'Brainfuck Interpreter', category: 'esolangs', subcategory: 'Interpreters',
    keywords: ['brainfuck', 'bf', 'esolang', 'interpreter'],
    description: 'Run a Brainfuck program with a 30,000-cell tape, step limit and optional input.',
    params: [pNum('maxSteps', 'Step limit', 2000000, 'The program stops with an error after this many steps.')],
    run: (ctx) => {
      const r = runBrainfuck(requireText(ctx, 'Program'), '', Math.max(1000, Number(ctx.params.maxSteps) || 2000000));
      return { output: r.output, meta: { Steps: String(r.steps) } };
    },
    what: 'Interprets Brainfuck code (characters + - < > . , [ ]).',
    when: 'You test a Brainfuck program or decode a coding challenge output.',
    input: 'Brainfuck source code in the Input panel. Characters other than the eight commands are ignored as comments.',
    exampleInput: HELLO_BF, exampleOutput: 'Hello World!\n',
    errors: 'Syntax errors report unmatched brackets. Infinite loops stop at the step limit.',
    limitations: 'Tape is 30,000 byte cells. Input (",") is not used by this tool; use the Ook! tool or a Brainfuck build for interactive input.',
    related: ['ook-run', 'deadfish-run'],
  }),
  textTool({
    id: 'ook-run', name: 'Ook! Interpreter', category: 'esolangs', subcategory: 'Interpreters',
    keywords: ['ook', 'brainfuck', 'esolang', 'interpreter'],
    description: 'Translate and run Ook! programs (pairs of "Ook." and "Ook?" map to Brainfuck).',
    run: (ctx) => ({ output: runBrainfuck(ookToBrainfuck(requireText(ctx, 'Program'))).output }),
    what: 'Runs Ook!, a language for orangutans built on Brainfuck.',
    when: 'You see Ook! text and want its output.',
    input: 'Ook! source text in the Input panel.',
    exampleInput: 'Ook. Ook? Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook! Ook? Ook? Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook? Ook! Ook! Ook? Ook! Ook? Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook. Ook! Ook.',
    exampleOutput: 'A',
    limitations: 'Same limits as the Brainfuck interpreter.',
  }),
  textTool({
    id: 'deadfish-run', name: 'Deadfish Interpreter', category: 'esolangs', subcategory: 'Interpreters',
    keywords: ['deadfish', 'esolang', 'interpreter'],
    description: 'Run Deadfish programs: i increments, d decrements, s squares, o outputs.',
    run: (ctx) => ({ output: runDeadfish(requireText(ctx, 'Program')) }),
    what: 'Runs Deadfish, a language with four commands and one integer accumulator.',
    when: 'You check Deadfish output for a challenge.',
    input: 'Deadfish source in the Input panel. Other characters are ignored.',
    exampleInput: 'iisdo', exampleOutput: '3\n',
    limitations: 'Accumulator is a JavaScript number; very large results lose precision.',
  }),
  {
    id: 'esolang-reference', name: 'Esoteric Language Reference', category: 'esolangs', subcategory: 'Reference',
    description: 'Reference list of esoteric languages and their status in this application.',
    keywords: ['esolang', 'reference', 'befunge', 'malbolge', 'whitespace', 'cow'],
    input: 'none', output: 'text', engine: 'reference', status: 'native', offline: true, verified: true,
    docs: {
      what: 'Shows which esoteric languages have working local interpreters here and where to find others.',
      when: 'You want to know which languages you can run offline.',
      input: 'None. This is a reference page.',
      steps: ['Open this tool to read the list.'],
      exampleInput: '',
      exampleOutput: '',
      limitations: 'Interpreters that are not listed as available are not included.',
    },
    run: () => ({ output: [
      'Available interpreters in ZENIQ Cyber Studio:',
      '- Brainfuck: brainfuck-run (30,000 byte tape, step limit)',
      '- Ook!: ook-run (compiles to Brainfuck)',
      '- Deadfish: deadfish-run',
      '',
      'Not included (unsupported here):',
      '- Malbolge, Befunge, Whitespace, Cow, INTERCAL',
      '',
      'For these, use a dedicated offline interpreter on your machine. ZENIQ Cyber Studio does not download or run external code.',
    ].join('\n') }),
  },
];
