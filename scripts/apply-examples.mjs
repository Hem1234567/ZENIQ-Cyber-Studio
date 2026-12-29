/* One-off helper: syncs docs.exampleOutput values in tool sources with actual tool output.
 * Usage: node scripts/apply-examples.mjs  (reads tests/.examples.json written by DUMP_EXAMPLES=1 vitest run)
 */
import { readFileSync, writeFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const actual = JSON.parse(readFileSync('tests/.examples.json', 'utf8'));
try { Object.assign(actual, JSON.parse(readFileSync('tests/.fill.json', 'utf8'))); } catch { /* no fill file */ }
const files = [];
(function walk(dir) {
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) walk(p);
    else if (p.endsWith('.ts') || p.endsWith('.tsx')) files.push(p);
  }
})('src/modules');

function toTsString(s) {
  return "'" + s.replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\r/g, '\\r').replace(/\n/g, '\\n').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029') + "'";
}

function findClosingQuote(src, start) {
  // start points at the opening quote character
  const q = src[start];
  let i = start + 1;
  while (i < src.length) {
    if (src[i] === '\\') { i += 2; continue; }
    if (src[i] === q) return i;
    i++;
  }
  return -1;
}

let changed = 0;
for (const file of files) {
  let src = readFileSync(file, 'utf8');
  let fileChanged = false;
  for (const [id, out] of Object.entries(actual)) {
    if (typeof out !== 'string' || out.startsWith('!!ERROR!!')) continue;
    const idMarker = `id: '${id}'`;
    const idPos = src.indexOf(idMarker);
    if (idPos < 0) continue;
    const exPos = src.indexOf('exampleOutput:', idPos);
    if (exPos < 0) continue;
    const nextTool = src.indexOf("\n    id: '", idPos + idMarker.length);
    if (nextTool >= 0 && nextTool < exPos) continue; // exampleOutput belongs to another tool
    let i = exPos + 'exampleOutput:'.length;
    while (i < src.length && /\s/.test(src[i])) i++;
    const q = src[i];
    if (q !== "'" && q !== '"') continue;
    const end = findClosingQuote(src, i);
    if (end < 0) continue;
    const current = src.slice(i, end + 1);
    const next = q === "'" ? toTsString(out) : JSON.stringify(out);
    if (current !== next) {
      src = src.slice(0, i) + next + src.slice(end + 1);
      fileChanged = true;
      changed++;
    }
  }
  if (fileChanged) writeFileSync(file, src);
}
console.log(`Updated ${changed} example output(s).`);
