/* Classic PCAP parser with Ethernet/IPv4/IPv6/TCP/UDP/ICMP/DNS/HTTP summarization. */
import { u16be, u32be, requireBytes } from './binary';
import { ToolError } from '../registry/types';

export interface PcapPacket {
  index: number; time: number; origLen: number; capLen: number; link: string;
  src: string; dst: string; protocol: string; sport?: number; dport?: number; flags?: string; info: string; payload?: Uint8Array;
}

export interface PcapSummary { magic: string; endian: 'le' | 'be'; linkType: number; linkName: string; snaplen: number; packets: PcapPacket[]; truncated: boolean; }

const linkNames: Record<number, string> = { 1: 'Ethernet', 101: 'Raw IP', 113: 'Linux cooked (SLL)', 276: 'Linux cooked v2 (SLL2)', 105: 'IEEE 802.11', 0: 'BSD loopback' };

function ipStr(b: Uint8Array, o: number): string { return `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`; }
function ip6Str(b: Uint8Array, o: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 8; i++) parts.push(((b[o + i * 2] << 8) | b[o + i * 2 + 1]).toString(16));
  return parts.join(':').replace(/\b0+(?=[0-9a-f])/g, '');
}

function parseDns(payload: Uint8Array, off: number, info: { label: string }): boolean {
  if (payload.length < off + 12) return false;
  const flags = u16be(payload, off + 2), qd = u16be(payload, off + 4), an = u16be(payload, off + 6);
  let p = off + 12;
  const labels: string[] = [];
  for (let q = 0; q < qd && p < payload.length; q++) {
    let name = '';
    let guard = 0;
    while (p < payload.length && guard++ < 128) {
      const len = payload[p++];
      if (len === 0) break;
      if (len & 0xc0) { p++; break; }
      name += String.fromCharCode(...payload.subarray(p, Math.min(payload.length, p + len))) + '.';
      p += len;
    }
    if (p + 4 <= payload.length) { const qtype = u16be(payload, p), qclass = u16be(payload, p + 2); p += 4; if (qtype === 1 && qclass === 1) labels.push(name.slice(0, -1)); }
  }
  if (labels.length) info.label = `DNS ${(flags & 0x8000) ? 'response' : 'query'} ${labels.join(', ')} (answers: ${an})`;
  return labels.length > 0;
}

function parseTcpFlags(b: Uint8Array, o: number): string {
  const f = b[o];
  return [f & 1 ? 'FIN' : '', f & 2 ? 'SYN' : '', f & 4 ? 'RST' : '', f & 8 ? 'PSH' : '', f & 16 ? 'ACK' : '', f & 32 ? 'URG' : ''].filter(Boolean).join(',');
}

function httpInfo(payload: Uint8Array, off: number): string | null {
  if (off + 4 > payload.length) return null;
  const text = String.fromCharCode(...payload.subarray(off, Math.min(payload.length, off + 200)));
  const m = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|HTTP\/1\.[01]) /.exec(text);
  if (!m) return null;
  const line = text.split(/\r?\n/)[0].slice(0, 120).replace(/[^\x20-\x7e]/g, '.');
  return `HTTP: ${line}`;
}

export function parsePcap(data: Uint8Array, maxPackets = 5000): PcapSummary {
  requireBytes(data, 'file', 24);
  const m = u32be(data, 0);
  let endian: 'le' | 'be'; let magic: string;
  if (m === 0xa1b2c3d4) { endian = 'be'; magic = 'a1b2c3d4'; }
  else if (m === 0xd4c3b2a1) { endian = 'le'; magic = 'd4c3b2a1'; }
  else if (m === 0xa1b23c4d) { endian = 'be'; magic = 'a1b23c4d (nanosecond)'; }
  else if (m === 0x4d3cb2a1) { endian = 'le'; magic = '4d3cb2a1 (nanosecond)'; }
  else if (m === 0x0a0d0d0a) throw new ToolError('This is a PCAPNG file. This parser handles classic PCAP only.', 'Unsupported variant', 'Convert to classic PCAP with editcap or Wireshark, then retry.');
  else throw new ToolError(`Unknown capture magic 0x${m.toString(16)}.`, 'Invalid file');
  const r16 = (o: number) => (endian === 'le' ? data[o] | (data[o + 1] << 8) : u16be(data, o));
  const r32 = (o: number) => (endian === 'le' ? (data[o] | (data[o + 1] << 8) | (data[o + 2] << 16) | (data[o + 3] << 24)) >>> 0 : u32be(data, o));
  const linkType = r32(20), snaplen = r32(16);
  const packets: PcapPacket[] = [];
  let off = 24, truncated = false, index = 0;
  while (off + 16 <= data.length) {
    if (packets.length >= maxPackets) { truncated = true; break; }
    const ts = r32(off), usec = r32(off + 4), incl = r32(off + 12), orig = r32(off + 8);
    off += 16;
    if (incl > data.length - off || incl > 262144) { truncated = true; break; }
    const frame = data.subarray(off, off + incl);
    off += incl;
    index++;
    const pkt: PcapPacket = { index, time: ts + usec / 1e6, origLen: orig, capLen: incl, link: linkNames[linkType] ?? `Link type ${linkType}`, src: '', dst: '', protocol: 'Unknown', info: '' };
    let l2 = 0, ethType = 0;
    if (linkType === 1 && frame.length >= 14) {
      pkt.src = Array.from(frame.subarray(6, 12), (x) => x.toString(16).padStart(2, '0')).join(':');
      pkt.dst = Array.from(frame.subarray(0, 6), (x) => x.toString(16).padStart(2, '0')).join(':');
      ethType = (frame[12] << 8) | frame[13]; l2 = 14;
      while (ethType === 0x8100 && frame.length >= l2 + 4) { ethType = (frame[l2 + 2] << 8) | frame[l2 + 3]; l2 += 4; }
      if (ethType === 0x0806) pkt.protocol = 'ARP';
    } else if (linkType === 101) { l2 = 0; ethType = frame.length && (frame[0] >> 4) === 6 ? 0x86dd : 0x0800; }
    else if (linkType === 113 && frame.length >= 16) { ethType = (frame[14] << 8) | frame[15]; l2 = 16; if (ethType === 0x0806) pkt.protocol = 'ARP'; }
    else if (linkType === 0 && frame.length >= 4) { ethType = (frame[2] << 8) | frame[3]; if (frame[2] === 2) ethType = 0x0800; l2 = 4; }
    if (ethType === 0x0800 && frame.length >= l2 + 20) {
      const ip = frame.subarray(l2);
      const ihl = (ip[0] & 0x0f) * 4;
      const proto = ip[9];
      pkt.src = ipStr(ip, 12); pkt.dst = ipStr(ip, 16);
      const totalLen = (ip[2] << 8) | ip[3];
      const l4 = ip.subarray(ihl, Math.min(ip.length, totalLen || ip.length));
      if (proto === 6 && l4.length >= 20) {
        pkt.protocol = 'TCP'; pkt.sport = u16be(l4, 0); pkt.dport = u16be(l4, 2);
        const dataOff = (l4[12] >> 4) * 4;
        pkt.flags = parseTcpFlags(l4, 13);
        const pay = l4.subarray(dataOff);
        pkt.info = `${pkt.sport} -> ${pkt.dport} [${pkt.flags}] len=${pay.length}`;
        if (pay.length) {
          const http = pkt.sport === 80 || pkt.dport === 80 || pkt.sport === 8080 || pkt.dport === 8080 || pkt.sport === 443 ? httpInfo(pay, 0) : null;
          if (http) pkt.info += ' ' + http;
        }
        if (pay.length) pkt.payload = pay;
      } else if (proto === 17 && l4.length >= 8) {
        pkt.protocol = 'UDP'; pkt.sport = u16be(l4, 0); pkt.dport = u16be(l4, 2);
        const pay = l4.subarray(8);
        pkt.info = `${pkt.sport} -> ${pkt.dport} len=${pay.length}`;
        if (pkt.sport === 53 || pkt.dport === 53 || pkt.sport === 5353 || pkt.dport === 5353) {
          const info = { label: '' };
          try { if (parseDns(l4, 8, info)) pkt.info = info.label; } catch { /* malformed dns */ }
        }
        if (pay.length) pkt.payload = pay;
      } else if (proto === 1 && l4.length >= 4) {
        pkt.protocol = 'ICMP';
        const names: Record<number, string> = { 0: 'echo reply', 3: 'destination unreachable', 8: 'echo request', 11: 'time exceeded' };
        pkt.info = `ICMP ${names[l4[0]] ?? `type ${l4[0]}`} code=${l4[1]}`;
      } else { pkt.protocol = `IP proto ${proto}`; pkt.info = `len=${totalLen}`; }
    } else if (ethType === 0x86dd && frame.length >= l2 + 40) {
      const ip6 = frame.subarray(l2);
      pkt.src = ip6Str(ip6, 8); pkt.dst = ip6Str(ip6, 24);
      const nh = ip6[6];
      const l4 = ip6.subarray(40);
      if (nh === 6 && l4.length >= 20) { pkt.protocol = 'TCP'; pkt.sport = u16be(l4, 0); pkt.dport = u16be(l4, 2); pkt.flags = parseTcpFlags(l4, 13); pkt.info = `${pkt.sport} -> ${pkt.dport} [${pkt.flags}]`; }
      else if (nh === 17 && l4.length >= 8) { pkt.protocol = 'UDP'; pkt.sport = u16be(l4, 0); pkt.dport = u16be(l4, 2); pkt.info = `${pkt.sport} -> ${pkt.dport}`; }
      else { pkt.protocol = 'IPv6'; pkt.info = `next header ${nh}`; }
    } else if (!pkt.protocol || pkt.protocol === 'Unknown') {
      if (pkt.protocol !== 'ARP') {
        const ether = ({ 0x0800: 'IPv4', 0x86dd: 'IPv6', 0x0806: 'ARP', 0x8100: 'VLAN' } as Record<number, string>)[ethType];
        pkt.protocol = ether ? `EtherType 0x${ethType.toString(16)}` : 'Other';
        pkt.info = pkt.link;
      }
    }
    packets.push(pkt);
  }
  return { magic, endian, linkType, linkName: linkNames[linkType] ?? `Link type ${linkType}`, snaplen, packets, truncated };
}

export function summarizePcap(s: PcapSummary): string {
  const proto = new Map<string, number>(), talkers = new Map<string, number>(), ports = new Map<number, number>();
  for (const p of s.packets) {
    proto.set(p.protocol, (proto.get(p.protocol) || 0) + 1);
    const key = [p.src, p.dst].sort().join(' <-> ');
    talkers.set(key, (talkers.get(key) || 0) + 1);
    if (p.dport !== undefined) ports.set(p.dport, (ports.get(p.dport) || 0) + 1);
  }
  const sorted = (m: Map<string, number>, n: number) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
  const lines: string[] = [];
  lines.push(`Capture: classic PCAP (${s.magic}, ${s.endian === 'le' ? 'little endian' : 'big endian'})   Link: ${s.linkName}   Snaplen: ${s.snaplen}`);
  lines.push(`Packets: ${s.packets.length}${s.truncated ? ' (truncated by parser limit)' : ''}`);
  lines.push('', 'Protocols:');
  for (const [k, v] of sorted(proto, 12)) lines.push(`  ${k.padEnd(14)} ${v}`);
  lines.push('', 'Top conversations:');
  for (const [k, v] of sorted(talkers, 8)) lines.push(`  ${String(v).padStart(5)}  ${k}`);
  lines.push('', 'Top destination ports:');
  for (const [k, v] of sorted(new Map([...ports.entries()].map(([p, c]) => [String(p), c])), 10)) lines.push(`  ${k.padEnd(8)} ${v}`);
  lines.push('', 'First packets:');
  const base = s.packets.length ? s.packets[0].time : 0;
  for (const p of s.packets.slice(0, 60)) {
    const t = (p.time - base).toFixed(6).padStart(12);
    lines.push(`  #${String(p.index).padStart(4)} ${t}s ${p.protocol.padEnd(5)} ${(p.src + (p.sport !== undefined ? ':' + p.sport : '') + ' -> ' + p.dst + (p.dport !== undefined ? ':' + p.dport : '')).padEnd(48)} ${p.info}`);
  }
  if (s.packets.length > 60) lines.push(`  ... ${s.packets.length - 60} more packets`);
  return lines.join('\n');
}
