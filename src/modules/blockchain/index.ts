import { textTool, pSel } from '../../registry/helpers';
import { ToolError, requireText, type ToolDef } from '../../registry/types';
import { base58DecodeCheck } from '../../lib/codecs';

/* ---------- Bech32 / Bech32m (BIP 173 / BIP 350) ---------- */
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  }
  return chk >>> 0;
}
function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}
function convertBits(data: number[], from: number, to: number, pad: boolean): number[] | null {
  let acc = 0, bits = 0; const ret: number[] = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >>> from) return null;
    acc = (acc << from) | value; bits += from;
    while (bits >= to) { bits -= to; ret.push((acc >>> bits) & maxv); }
  }
  if (pad) { if (bits > 0) ret.push((acc << (to - bits)) & maxv); }
  else if (bits >= from || ((acc << (to - bits)) & maxv)) return null;
  return ret;
}
export function decodeBech32(addr: string): { hrp: string; words: number[]; encoding: 'bech32' | 'bech32m' } {
  const lower = addr.toLowerCase();
  if (addr !== lower && addr !== addr.toUpperCase()) throw new ToolError('Bech32 address has mixed case.', 'Invalid input');
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) throw new ToolError('Bech32 separator "1" is in a bad position.', 'Invalid input');
  const hrp = lower.slice(0, pos);
  const data: number[] = [];
  for (const c of lower.slice(pos + 1)) { const v = CHARSET.indexOf(c); if (v < 0) throw new ToolError(`Invalid Bech32 character "${c}".`, 'Invalid input'); data.push(v); }
  const check = polymod([...hrpExpand(hrp), ...data]);
  const encoding = check === 1 ? 'bech32' : check === 0x2bc830a3 ? 'bech32m' : null;
  if (!encoding) throw new ToolError('Bech32 checksum mismatch.', 'Invalid input', 'The address was mistyped or changed.');
  return { hrp, words: data.slice(0, -6), encoding };
}
function encodeBech32(hrp: string, words: number[], encoding: 'bech32' | 'bech32m'): string {
  const c = encoding === 'bech32' ? 1 : 0x2bc830a3;
  const values = [...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0];
  const pm = polymod(values) ^ c;
  const checksum: number[] = [];
  for (let i = 0; i < 6; i++) checksum.push((pm >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...words, ...checksum].map((x) => CHARSET[x]).join('');
}
export function segmentBech32(hrp: string, data: Uint8Array, version: number, encoding: 'bech32' | 'bech32m'): string {
  const words = convertBits(Array.from(data), 8, 5, true)!;
  return encodeBech32(hrp, [version, ...words], encoding);
}

export function validateBtcAddress(addr: string): { valid: boolean; type: string } {
  const a = addr.trim();
  if (/^(bc1|tb1|bcrt1)/i.test(a)) {
    const d = decodeBech32(a);
    const version = d.words[0];
    const prog = convertBits(d.words.slice(1), 5, 8, false);
    if (!prog || prog.length < 2 || prog.length > 40) throw new ToolError('Bech32 witness program length is invalid.', 'Invalid input');
    if (version === 0 && d.encoding !== 'bech32') throw new ToolError('Witness v0 needs Bech32, not Bech32m.', 'Invalid input');
    if (version > 0 && d.encoding !== 'bech32m') throw new ToolError('Witness v1+ needs Bech32m, not Bech32.', 'Invalid input');
    if (version === 0 && prog.length !== 20 && prog.length !== 32) throw new ToolError('Witness v0 program must be 20 or 32 bytes.', 'Invalid input');
    const net = d.hrp === 'bc' ? 'mainnet' : d.hrp === 'tb' ? 'testnet' : 'regtest';
    const type = version === 0 ? (prog.length === 20 ? 'P2WPKH (SegWit v0)' : 'P2WSH (SegWit v0)') : version === 1 && prog.length === 32 ? 'P2TR (Taproot)' : `Witness v${version}`;
    return { valid: true, type: `${type}, ${net}, ${d.encoding}` };
  }
  const raw = base58DecodeCheck(a, true);
  if (raw.length !== 21) throw new ToolError(`Base58Check payload is ${raw.length} bytes, expected 21 for a Bitcoin address.`, 'Invalid input');
  const version = raw[0];
  const map: Record<number, string> = { 0x00: 'P2PKH (legacy, mainnet)', 0x05: 'P2SH (script hash, mainnet)', 0x6f: 'P2PKH (testnet)', 0xc4: 'P2SH (testnet)' };
  if (!(version in map)) throw new ToolError(`Version byte 0x${version.toString(16)} is not a common Bitcoin address version.`, 'Invalid input');
  return { valid: true, type: `${map[version]}${version === 0x00 || version === 0x05 ? '' : ''}` };
}

function toChecksumAddress(addrLower: string, hashHex: string): string {
  const a = addrLower.replace(/^0x/, '');
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(hashHex[i], 16) >= 8 ? a[i].toUpperCase() : a[i];
  return out;
}

function weiToEth(wei: bigint): string {
  const neg = wei < 0n; const a = neg ? -wei : wei;
  const whole = a / 10n ** 18n; const frac = (a % 10n ** 18n).toString().padStart(18, '0').replace(/0+$/, '');
  return (neg ? '-' : '') + whole.toString() + (frac ? '.' + frac : '');
}

export const blockchainTools: ToolDef[] = [
  textTool({
    id: 'btc-address-validate', name: 'Bitcoin Address Validator', category: 'blockchain', subcategory: 'Addresses',
    keywords: ['bitcoin', 'btc', 'address', 'base58', 'bech32', 'segwit', 'taproot', 'validate'],
    description: 'Validate a Bitcoin address: Base58Check P2PKH/P2SH (with checksum) and Bech32/Bech32m SegWit/Taproot (with checksum and witness rules).',
    run: (ctx) => {
      const r = validateBtcAddress(requireText(ctx));
      return { output: `Valid: ${r.valid}\nType: ${r.type}` };
    },
    what: 'Checks Bitcoin address syntax, checksum and witness version rules.',
    when: 'You verify an address from a report, invoice or challenge before you use it.',
    input: 'A Bitcoin address in the Input panel.',
    exampleInput: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    exampleOutput: 'Valid: true\nType: P2WPKH (SegWit v0), mainnet, bech32',
    errors: 'Checksum, mixed-case and witness-program errors are reported with a reason.',
    limitations: 'Offline syntax and checksum validation only. It does not check whether the address exists on-chain or who owns it. Other coin networks are not covered here.',
  }),
  textTool({
    id: 'eth-address-inspect', name: 'Ethereum Address Inspector (EIP-55)', category: 'blockchain', subcategory: 'Addresses',
    keywords: ['ethereum', 'eth', 'address', 'eip55', 'checksum', 'keccak'],
    description: 'Validate an Ethereum address and verify or compute its EIP-55 mixed-case checksum with Keccak-256.',
    engine: 'wasm',
    run: async (ctx) => {
      const s = requireText(ctx).trim();
      const m = /^(0x)?([0-9a-fA-F]{40})$/.exec(s);
      if (!m) throw new ToolError('Ethereum address must be 0x followed by 40 hex characters.', 'Invalid input');
      const body = m[2];
      const h = await import('hash-wasm');
      const hash = await h.keccak(body.toLowerCase(), 256);
      const checksummed = toChecksumAddress(body.toLowerCase(), hash);
      let status: string;
      if (body === body.toLowerCase() || body === body.toUpperCase()) status = 'Valid format (no mixed-case checksum present)';
      else if ('0x' + body === checksummed) status = 'Valid EIP-55 checksum';
      else status = 'INVALID EIP-55 checksum (address has a typo or wrong case)';
      return { output: [`Input: ${s}`, `Normalized: 0x${body.toLowerCase()}`, `EIP-55 checksummed: ${checksummed}`, `Status: ${status}`, '', 'Note: an address can be valid but unused or a contract. This tool does not query the blockchain.'].join('\n') };
    },
    what: 'Checks Ethereum address format and EIP-55 checksum.',
    when: 'You verify an address before a transaction or in an investigation.',
    input: 'An Ethereum address in the Input panel.',
    exampleInput: '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
    exampleOutput: 'Input: 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\nNormalized: 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed\nEIP-55 checksummed: 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\nStatus: Valid EIP-55 checksum\n\nNote: an address can be valid but unused or a contract. This tool does not query the blockchain.',
    limitations: 'Format and checksum only. No balance, transaction history or ENS lookup (those need a node or indexer).',
  }),
  textTool({
    id: 'wei-converter', name: 'Ether / Wei Unit Converter', category: 'blockchain', subcategory: 'Units',
    keywords: ['wei', 'gwei', 'ether', 'eth', 'converter', 'unit'],
    description: 'Convert between wei, gwei and ether (and kwei, mwei) with exact BigInt decimal math.',
    params: [pSel('unit', 'Input unit', 'eth', [{ value: 'wei', label: 'Wei' }, { value: 'kwei', label: 'Kwei (10^3 wei)' }, { value: 'mwei', label: 'Mwei (10^6 wei)' }, { value: 'gwei', label: 'Gwei (10^9 wei)' }, { value: 'eth', label: 'Ether (10^18 wei)' }])],
    run: (ctx) => {
      const s = requireText(ctx).trim().replace(/,/g, '');
      if (!/^\d+(\.\d+)?$/.test(s)) throw new ToolError('Enter a non-negative decimal number.', 'Invalid input');
      const decimals: Record<string, number> = { wei: 0, kwei: 3, mwei: 6, gwei: 9, eth: 18 };
      const unit = String(ctx.params.unit);
      const d = decimals[unit];
      const [whole, frac = ''] = s.split('.');
      if (frac.length > d) throw new ToolError(`Too many decimal places for ${unit} (max ${d}).`, 'Invalid input');
      const wei = BigInt(whole) * 10n ** BigInt(d) + BigInt((frac.padEnd(d, '0') || '0'));
      const fmt = (dec: number) => { const w = wei / 10n ** BigInt(dec); const f = (wei % 10n ** BigInt(dec)).toString().padStart(dec, '0').replace(/0+$/, ''); return w.toString() + (f ? '.' + f : ''); };
      return { output: [`Input: ${s} ${unit}`, `Wei: ${wei}`, `Kwei: ${fmt(3)}`, `Mwei: ${fmt(6)}`, `Gwei: ${fmt(9)}`, `Ether: ${fmt(18)}`, '', `In ether (decimal): ${weiToEth(wei)}`].join('\n') };
    },
    what: 'Converts Ether denominations with exact integer math (no floating point errors).',
    when: 'You read gas prices in gwei or transaction values in wei.',
    exampleInput: '1.5', exampleOutput: 'Input: 1.5 eth\nWei: 1500000000000000000\nKwei: 1500000000000000\nMwei: 1500000000000\nGwei: 1500000000\nEther: 1.5\n\nIn ether (decimal): 1.5',
    limitations: 'Ether units only. Very large inputs are limited by BigInt memory.',
  }),
  textTool({
    id: 'crypto-address-identify', name: 'Crypto Address Format Identifier', category: 'blockchain', subcategory: 'Addresses',
    keywords: ['bitcoin', 'ethereum', 'litecoin', 'dogecoin', 'tron', 'address', 'identify'],
    description: 'Guess which crypto asset an address belongs to by prefix, length and checksum rules. Reports all candidates.',
    run: async (ctx) => {
      const s = requireText(ctx).trim();
      const candidates: string[] = [];
      if (/^0x[0-9a-fA-F]{40}$/.test(s)) candidates.push('Ethereum / EVM-compatible (EIP-55 check available in Ethereum Address Inspector)');
      if (/^0x[0-9a-fA-F]{64}$/.test(s)) candidates.push('32-byte hex value (transaction hash, storage slot or private key - do not share private keys)');
      if (/^(bc1|tb1|bcrt1)/i.test(s)) { try { candidates.push('Bitcoin: ' + validateBtcAddress(s).type); } catch (e) { candidates.push('Bitcoin-like Bech32 address, INVALID: ' + (e as Error).message); } }
      if (/^[13mn2][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s)) {
        try { const v = validateBtcAddress(s); if (/Bitcoin|P2PKH|P2SH/.test(v.type)) candidates.push('Bitcoin: ' + v.type); } catch { /* not btc */ }
      }
      if (/^[LM][1-9A-HJ-NP-Za-km-z]{26,33}$/.test(s)) candidates.push('Litecoin legacy address-like (not checksum-verified here)');
      if (/^[DA9][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s)) candidates.push('Dogecoin legacy address-like (not checksum-verified here)');
      if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(s)) candidates.push('TRON address-like (not checksum-verified here)');
      if (/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(s)) candidates.push('XRP ledger address-like (not checksum-verified here)');
      if (/^(cosmos|osmo|juno)1[a-z0-9]{38,}$/.test(s)) candidates.push('Cosmos ecosystem Bech32 address-like');
      if (/^[0-9a-fA-F]{40}$/.test(s)) candidates.push('40 hex characters (could be an address without 0x, or a SHA-1 hash)');
      void encodeBech32;
      return { output: candidates.length ? candidates.map((c) => '- ' + c).join('\n') : 'No known crypto address format matched.' };
    },
    what: 'Identifies likely crypto address formats from the string.',
    when: 'You find an address in a report or a chat and need to know the asset.',
    exampleInput: 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4',
    exampleOutput: '- Bitcoin: P2WPKH (SegWit v0), mainnet, bech32',
    limitations: 'Only Bitcoin is checksum-verified here. Other candidates are format guesses. No blockchain lookups.',
  }),
  {
    id: 'blockchain-scope', name: 'Blockchain Tools Scope & Safety', category: 'blockchain', subcategory: 'Reference',
    description: 'What blockchain functions are included and which are intentionally not included.',
    keywords: ['blockchain', 'reference', 'wallet', 'scope'],
    input: 'none', output: 'text', engine: 'reference', status: 'native', offline: true, verified: true,
    docs: { what: 'Scope notes for blockchain analysis tools.', when: 'You check the limits of the blockchain module.', input: 'None.', steps: ['Open this tool to read the notes.'], exampleInput: '', exampleOutput: '' },
    run: () => ({ output: [
      'Included (offline, read-only):',
      '- Bitcoin address validation (Base58Check, Bech32, Bech32m rules)',
      '- Ethereum address format and EIP-55 checksum (Keccak-256)',
      '- Wei / Gwei / Ether exact unit conversion',
      '- Address format identification',
      '',
      'Not included:',
      '- Wallet creation, key storage or signing (never store real keys in a tool like this)',
      '- RPC calls to nodes, blockchain explorers, balances, transactions',
      '- DeFi, NFT or exchange integrations',
      '- Mnemonic phrase generation or import',
      '',
      'Safety: this app never asks for and should never receive a real private key or seed phrase. Use a hardware wallet for real funds.',
    ].join('\n') }),
  },
];
