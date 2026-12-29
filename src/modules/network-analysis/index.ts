import { textTool, pText, pSel } from '../../registry/helpers';
import { ToolError, requireText, requireFile, type ToolDef } from '../../registry/types';
import { parsePcap, summarizePcap } from '../../lib/pcap';
import { hexToBytes } from '../../lib/codecs';
import { u16be, u32be } from '../../lib/binary';

function parseIPv4(b: Uint8Array): string {
  if (b.length < 20) throw new ToolError('IPv4 header needs at least 20 bytes.', 'Input too short');
  const ver = b[0] >> 4, ihl = (b[0] & 0x0f) * 4;
  if (ver !== 4) throw new ToolError(`IP version is ${ver}, not 4.`, 'Invalid input');
  if (ihl < 20 || ihl > b.length) throw new ToolError('IPv4 IHL field is invalid.', 'Invalid input');
  const flagsFrag = u16be(b, 6);
  const proto: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 51: 'AH', 89: 'OSPF', 132: 'SCTP' };
  const totalLen = u16be(b, 2);
  const lines = [
    `Version: ${ver}   Header length: ${ihl} bytes (IHL ${ihl / 4})`,
    `DSCP/ECN: 0x${b[1].toString(16).padStart(2, '0')}   Total length: ${totalLen} bytes`,
    `Identification: 0x${u16be(b, 4).toString(16).padStart(4, '0')}   Flags: ${flagsFrag & 0x4000 ? 'DF ' : ''}${flagsFrag & 0x2000 ? 'MF ' : ''}   Fragment offset: ${(flagsFrag & 0x1fff) * 8} bytes`,
    `TTL: ${b[8]}   Protocol: ${b[9]} (${proto[b[9]] ?? 'unknown'})`,
    `Header checksum: 0x${u16be(b, 10).toString(16).padStart(4, '0')}`,
    `Source IP: ${b[12]}.${b[13]}.${b[14]}.${b[15]}`,
    `Destination IP: ${b[16]}.${b[17]}.${b[18]}.${b[19]}`,
  ];
  if (ihl > 20) lines.push(`Options: ${Array.from(b.subarray(20, ihl), (x) => x.toString(16).padStart(2, '0')).join(' ')}`);
  if (b.length > ihl) lines.push(`Payload: ${b.length - ihl} bytes`);
  return lines.join('\n');
}

function parseL4(b: Uint8Array, proto: string): string {
  if (proto === 'udp') {
    if (b.length < 8) throw new ToolError('UDP header needs at least 8 bytes.', 'Input too short');
    const len = u16be(b, 4);
    return [`Protocol: UDP`, `Source port: ${u16be(b, 0)}   Destination port: ${u16be(b, 2)}`, `Length: ${len} bytes   Checksum: 0x${u16be(b, 6).toString(16).padStart(4, '0')}`, `Payload: ${Math.max(0, b.length - 8)} bytes of ${Math.max(0, len - 8)} declared`].join('\n');
  }
  if (b.length < 20) throw new ToolError('TCP header needs at least 20 bytes.', 'Input too short');
  const off = (b[12] >> 4) * 4;
  const f = b[13];
  const flags = [f & 1 ? 'FIN' : '', f & 2 ? 'SYN' : '', f & 4 ? 'RST' : '', f & 8 ? 'PSH' : '', f & 16 ? 'ACK' : '', f & 32 ? 'URG' : ''].filter(Boolean).join(', ') || 'none';
  return [
    'Protocol: TCP',
    `Source port: ${u16be(b, 0)}   Destination port: ${u16be(b, 2)}`,
    `Sequence number: ${u32be(b, 4)}   Acknowledgment: ${u32be(b, 8)}`,
    `Header length: ${off} bytes   Flags: ${flags} (0x${f.toString(16).padStart(2, '0')})`,
    `Window: ${u16be(b, 14)}   Checksum: 0x${u16be(b, 16).toString(16).padStart(4, '0')}   Urgent pointer: ${u16be(b, 18)}`,
    `Payload: ${Math.max(0, b.length - off)} bytes`,
  ].join('\n');
}

function ipToInt(ip: string): number | null {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}
function intToIp(n: number): string { return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.'); }

function readDnsName(b: Uint8Array, off: number, depth = 0): { name: string; next: number } {
  if (depth > 10) throw new ToolError('DNS name compression loop.', 'Invalid input');
  const labels: string[] = [];
  let p = off, next = -1, guard = 0;
  while (p < b.length && guard++ < 128) {
    const len = b[p];
    if (len === 0) { p++; break; }
    if (len & 0xc0) {
      if (p + 1 >= b.length) break;
      const ptr = ((len & 0x3f) << 8) | b[p + 1];
      if (next < 0) next = p + 2;
      const sub = readDnsName(b, ptr, depth + 1);
      labels.push(sub.name);
      p += 2;
      return { name: labels.join('.'), next };
    }
    p++;
    if (p + len > b.length) throw new ToolError('DNS label runs past the end of the packet.', 'Invalid input');
    labels.push(String.fromCharCode(...b.subarray(p, p + len)).replace(/[^\x20-\x7e]/g, '.'));
    p += len;
  }
  return { name: labels.join('.'), next: next < 0 ? p : next };
}

const DNS_TYPES: Record<number, string> = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' };

function parseDns(b: Uint8Array): string {
  if (b.length < 12) throw new ToolError('DNS message needs at least 12 bytes.', 'Input too short');
  const id = u16be(b, 0), flags = u16be(b, 2), qd = u16be(b, 4), an = u16be(b, 6), ns = u16be(b, 8), ar = u16be(b, 10);
  const lines = [
    `Transaction ID: 0x${id.toString(16).padStart(4, '0')}`,
    `Type: ${flags & 0x8000 ? 'Response' : 'Query'}   Opcode: ${(flags >> 11) & 0xf}   AA: ${!!(flags & 0x0400)}   TC: ${!!(flags & 0x0200)}   RD: ${!!(flags & 0x0100)}   RA: ${!!(flags & 0x0080)}   RCODE: ${flags & 0xf}`,
    `Questions: ${qd}   Answers: ${an}   Authority: ${ns}   Additional: ${ar}`,
  ];
  let p = 12;
  for (let i = 0; i < qd && p < b.length; i++) {
    const q = readDnsName(b, p); p = q.next;
    if (p + 4 > b.length) break;
    const qtype = u16be(b, p), qclass = u16be(b, p + 2); p += 4;
    lines.push(`Question ${i + 1}: ${q.name}  type=${DNS_TYPES[qtype] ?? qtype}  class=${qclass}`);
  }
  for (let i = 0; i < an && p + 10 <= b.length; i++) {
    const r = readDnsName(b, p); p = r.next;
    if (p + 10 > b.length) break;
    const type = u16be(b, p), cls = u16be(b, p + 2), ttl = u32be(b, p + 4), rdlen = u16be(b, p + 8); p += 10;
    if (p + rdlen > b.length) { lines.push(`Answer ${i + 1}: ${r.name} type=${DNS_TYPES[type] ?? type} TTL=${ttl} (truncated rdata)`); break; }
    let data = '';
    if (type === 1 && rdlen === 4) data = Array.from(b.subarray(p, p + 4)).join('.');
    else if (type === 28 && rdlen === 16) data = Array.from({ length: 8 }, (_, k) => u16be(b, p + k * 2).toString(16)).join(':');
    else if (type === 5 || type === 2 || type === 12) data = readDnsName(b, p).name;
    else if (type === 15 && rdlen >= 3) data = `${u16be(b, p)} ${readDnsName(b, p + 2).name}`;
    else if (type === 16 || type === 33) data = String.fromCharCode(...b.subarray(p, Math.min(p + rdlen, p + 200))).replace(/[^\x20-\x7e]/g, '.');
    else data = Array.from(b.subarray(p, p + Math.min(rdlen, 32)), (x) => x.toString(16).padStart(2, '0')).join(' ') + (rdlen > 32 ? ' ...' : '');
    lines.push(`Answer ${i + 1}: ${r.name}  type=${DNS_TYPES[type] ?? type}  class=${cls}  TTL=${ttl}  data=${data}`);
    p += rdlen;
  }
  return lines.join('\n');
}

const PORTS: Record<number, string> = { 20: 'FTP data', 21: 'FTP control', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 67: 'DHCP server', 68: 'DHCP client', 69: 'TFTP', 80: 'HTTP', 88: 'Kerberos', 110: 'POP3', 123: 'NTP', 135: 'MS RPC', 137: 'NetBIOS name', 138: 'NetBIOS datagram', 139: 'NetBIOS session', 143: 'IMAP', 161: 'SNMP', 162: 'SNMP trap', 389: 'LDAP', 443: 'HTTPS', 445: 'SMB', 465: 'SMTPS', 514: 'Syslog', 587: 'SMTP submission', 636: 'LDAPS', 993: 'IMAPS', 995: 'POP3S', 1433: 'MS SQL', 1521: 'Oracle DB', 2049: 'NFS', 3128: 'HTTP proxy', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 8080: 'HTTP alternate', 8443: 'HTTPS alternate', 9200: 'Elasticsearch', 27017: 'MongoDB' };

export const networkAnalysisTools: ToolDef[] = [
  textTool({
    id: 'pcap-analyze', name: 'PCAP Analyzer', category: 'network-analysis', subcategory: 'Packet capture',
    keywords: ['pcap', 'wireshark', 'packet', 'capture', 'network', 'tcp', 'udp', 'dns', 'http'],
    description: 'Parse classic PCAP captures: protocol counts, top conversations, destination ports and a packet list (Ethernet/IPv4/IPv6/TCP/UDP/ICMP/DNS/HTTP).',
    fileInput: true, accept: ['.pcap', '.cap'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      return { output: summarizePcap(parsePcap(bytes)) };
    },
    what: 'Reads a PCAP file and builds a protocol and conversation summary.',
    when: 'You review a network capture from a challenge or a lab.',
    input: 'A classic PCAP file. PCAPNG is not supported.',
    exampleInput: '', exampleOutput: '(attach a .pcap file)',
    errors: 'PCAPNG files get a message with a next step. Truncated or malformed packets are listed in the summary limits.',
    limitations: 'Up to 5000 packets. Supported links: Ethernet, raw IP, Linux SLL, BSD loopback. ICMPv6, reassembly and TLS decryption are not included.',
    related: ['pcap-http-extract', 'dns-packet-decode', 'cidr-calculator'],
  }),
  textTool({
    id: 'pcap-http-extract', name: 'PCAP HTTP Extractor', category: 'network-analysis', subcategory: 'Packet capture',
    keywords: ['pcap', 'http', 'request', 'host', 'uri', 'payload', 'extract'],
    description: 'Find plain HTTP requests in a PCAP and list method, host, path, user agent and payload hints.',
    fileInput: true, accept: ['.pcap'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const cap = parsePcap(bytes);
      const lines: string[] = [];
      const hosts = new Set<string>();
      for (const p of cap.packets) {
        if (!p.payload || p.protocol !== 'TCP') continue;
        const s = String.fromCharCode(...p.payload.subarray(0, 8192));
        const m = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP\/1\.[01]\r?\n([\s\S]*?)\r?\n\r?\n/.exec(s);
        if (!m) continue;
        const host = /^host:\s*(.+)$/im.exec(m[3])?.[1]?.trim() ?? '';
        const ua = /^user-agent:\s*(.+)$/im.exec(m[3])?.[1]?.trim() ?? '';
        const ct = /^content-type:\s*(.+)$/im.exec(m[3])?.[1]?.trim() ?? '';
        const body = s.slice(m[0].length);
        if (host) hosts.add(host);
        lines.push(`#${p.index} ${p.src}:${p.sport} -> ${p.dst}:${p.dport}  ${m[1]} http://${host}${m[2]}${ua ? `\n    User-Agent: ${ua}` : ''}${ct ? `\n    Content-Type: ${ct}` : ''}${body ? `\n    Body (${body.length} chars): ${body.slice(0, 200).replace(/[^\x20-\x7e\n]/g, '.').replace(/\n/g, ' ')}` : ''}`);
      }
      if (!lines.length) return { output: 'No plain HTTP requests were found in the capture.' };
      return {
        output: `HTTP requests: ${lines.length}   Unique hosts: ${hosts.size}\n\n${lines.join('\n')}\n\nHosts:\n${[...hosts].map((h) => '  ' + h).join('\n')}`,
        meta: { Requests: String(lines.length) },
      };
    },
    what: 'Extracts HTTP request lines and headers from unencrypted TCP streams in a PCAP.',
    when: 'You look for downloaded URLs, hosts or POST bodies in a capture.',
    input: 'A classic PCAP file with plain HTTP traffic.',
    exampleInput: '', exampleOutput: '(attach a .pcap file with HTTP traffic)',
    limitations: 'Plain HTTP only (ports 80/8080 not required; any TCP stream is checked). No IPv4 fragment reassembly and no HTTPS decryption. Request bodies are cut to 200 characters.',
  }),
  textTool({
    id: 'ipv4-header-decode', name: 'IPv4 Header Decoder', category: 'network-analysis', subcategory: 'Protocol decode',
    keywords: ['ipv4', 'header', 'decode', 'ttl', 'protocol', 'hex'],
    description: 'Decode a hex IPv4 header: version, IHL, TTL, protocol, flags, addresses and payload size.',
    run: (ctx) => ({ output: parseIPv4(hexToBytes(requireText(ctx))) }),
    what: 'Parses a raw IPv4 header from hex.',
    when: 'You decode a packet dump from a challenge or a firewall log.',
    exampleInput: '4500003c1c4640004006b1e6c0a80101c0a80102',
    exampleOutput: 'Version: 4   Header length: 20 bytes (IHL 5)\nDSCP/ECN: 0x00   Total length: 60 bytes\nIdentification: 0x1c46   Flags: DF    Fragment offset: 0 bytes\nTTL: 64   Protocol: 6 (TCP)\nHeader checksum: 0xb1e6\nSource IP: 192.168.1.1\nDestination IP: 192.168.1.2',
    errors: 'An error appears for odd hex, non-IPv4 versions or headers shorter than 20 bytes.',
    limitations: 'Reads the header bytes you supply. It does not verify the checksum.',
  }),
  textTool({
    id: 'tcp-udp-header-decode', name: 'TCP / UDP Header Decoder', category: 'network-analysis', subcategory: 'Protocol decode',
    keywords: ['tcp', 'udp', 'header', 'ports', 'flags', 'hex', 'decode'],
    description: 'Decode a hex TCP or UDP header: ports, sequence numbers, flags and payload size.',
    params: [pSel('proto', 'Protocol', 'tcp', [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }])],
    run: (ctx) => ({ output: parseL4(hexToBytes(requireText(ctx)), String(ctx.params.proto)) }),
    what: 'Parses raw TCP or UDP header fields from hex.',
    when: 'You read a transport header in a lab or a CTF challenge.',
    exampleInput: '01bbc35000000001000000005018ffff00000000',
    exampleOutput: 'Protocol: TCP\nSource port: 443   Destination port: 50000\nSequence number: 1   Acknowledgment: 0\nHeader length: 20 bytes   Flags: PSH, ACK (0x18)\nWindow: 65535   Checksum: 0x0000   Urgent pointer: 0\nPayload: 0 bytes',
  }),
  textTool({
    id: 'dns-packet-decode', name: 'DNS Message Decoder', category: 'network-analysis', subcategory: 'Protocol decode',
    keywords: ['dns', 'packet', 'decode', 'query', 'answer', 'hex'],
    description: 'Decode a raw DNS message from hex: header flags, questions and answers (A, AAAA, CNAME, MX, TXT, NS, PTR).',
    run: (ctx) => ({ output: parseDns(hexToBytes(requireText(ctx))) }),
    what: 'Parses DNS wire format and follows name compression pointers.',
    when: 'You decode a DNS payload from a capture or a log.',
    exampleInput: '12340100000100000000000003777777076578616d706c6503636f6d0000010001',
    exampleOutput: 'Transaction ID: 0x1234\nType: Query   Opcode: 0   AA: false   TC: false   RD: true   RA: false   RCODE: 0\nQuestions: 1   Answers: 0   Authority: 0   Additional: 0\nQuestion 1: www.example.com  type=A  class=1',
  }),
  textTool({
    id: 'cidr-calculator', name: 'IPv4 CIDR / Subnet Calculator', category: 'network-analysis', subcategory: 'Calculators',
    keywords: ['cidr', 'subnet', 'netmask', 'network', 'broadcast', 'ipv4'],
    description: 'Show network address, broadcast, netmask, wildcard, host range, host count and address class for an IPv4 CIDR.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?$/.exec(s);
      if (!m) throw new ToolError('Use the form 192.168.1.10/24 (or 192.168.1.10 for /32).', 'Invalid input', 'Example: 10.0.0.5/8');
      const ip = ipToInt(m[1]);
      const prefix = m[2] === undefined ? 32 : parseInt(m[2], 10);
      if (ip === null) throw new ToolError('IPv4 address is invalid.', 'Invalid input');
      if (prefix < 0 || prefix > 32) throw new ToolError('Prefix must be 0-32.', 'Invalid input');
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const network = (ip & mask) >>> 0;
      const broadcast = (network | (~mask >>> 0)) >>> 0;
      const size = 2 ** (32 - prefix);
      const first = prefix >= 31 ? network : network + 1;
      const last = prefix >= 31 ? broadcast : broadcast - 1;
      const privateRanges: [number, number, string][] = [
        [(10 << 24) >>> 0, ((10 << 24) | 0xffffff) >>> 0, 'RFC 1918 private (10.0.0.0/8)'],
        [(172 << 24 | 16 << 16) >>> 0, (172 << 24 | 31 << 16 | 0xffff) >>> 0, 'RFC 1918 private (172.16.0.0/12)'],
        [(192 << 24 | 168 << 16) >>> 0, (192 << 24 | 168 << 16 | 0xffff) >>> 0, 'RFC 1918 private (192.168.0.0/16)'],
        [(127 << 24) >>> 0, (127 << 24 | 0xffffff) >>> 0, 'Loopback (127.0.0.0/8)'],
        [(169 << 24 | 254 << 16) >>> 0, (169 << 24 | 254 << 16 | 0xffff) >>> 0, 'Link-local (169.254.0.0/16)'],
        [(100 << 24 | 64 << 16) >>> 0, (100 << 24 | 127 << 16 | 0xffff) >>> 0, 'Carrier-grade NAT (100.64.0.0/10)'],
        [(224 << 24) >>> 0, (239 << 24 | 0xffffff) >>> 0, 'Multicast (224.0.0.0/4)'],
        [0, 0xffffff, 'This network (0.0.0.0/8)'],
      ];
      const scope = privateRanges.find(([a, b]) => ip >= a && ip <= b)?.[2] ?? 'Public (global) address';
      const cls = ip < 0x80000000 ? 'A' : ip < 0xc0000000 ? 'B' : ip < 0xe0000000 ? 'C' : ip < 0xf0000000 ? 'D (multicast)' : 'E (reserved)';
      return { output: [`Input: ${m[1]}/${prefix}`, `Address class: ${cls}`, `Scope: ${scope}`, `Netmask: ${intToIp(mask)} (/${prefix})`, `Wildcard: ${intToIp(~mask >>> 0)}`, `Network: ${intToIp(network)}`, `Broadcast: ${intToIp(broadcast)}`, `Host range: ${intToIp(first)} - ${intToIp(last)}`, `Total addresses: ${size}`, `Usable hosts: ${prefix >= 31 ? size : Math.max(0, size - 2)}`].join('\n') };
    },
    what: 'Calculates subnet values for an IPv4 CIDR block.',
    when: 'You design or verify network ranges and firewall rules.',
    exampleInput: '192.168.1.10/24',
    exampleOutput: 'Input: 192.168.1.10/24\nAddress class: C\nScope: RFC 1918 private (192.168.0.0/16)\nNetmask: 255.255.255.0 (/24)\nWildcard: 0.0.0.255\nNetwork: 192.168.1.0\nBroadcast: 192.168.1.255\nHost range: 192.168.1.1 - 192.168.1.254\nTotal addresses: 256\nUsable hosts: 254',
  }),
  textTool({
    id: 'port-lookup', name: 'Network Port Reference', category: 'network-analysis', subcategory: 'Reference',
    keywords: ['port', 'service', 'tcp', 'udp', 'lookup', 'reference'],
    description: 'Look up common TCP/UDP port numbers, or list all known ports when input is empty.',
    run: (ctx) => {
      const s = (ctx.text ?? '').trim();
      if (!s) return { output: `${Object.keys(PORTS).length} common ports (offline list, not the full IANA registry):\n` + Object.entries(PORTS).map(([p, n]) => `${p.padStart(5)}  ${n}`).join('\n') };
      const out: string[] = [];
      for (const tok of s.split(/[\s,;]+/).filter(Boolean)) {
        const n = Number(tok);
        if (!Number.isInteger(n) || n < 0 || n > 65535) out.push(`${tok}: not a valid port number (0-65535)`);
        else out.push(`${n}: ${PORTS[n] ?? (n < 1024 ? 'unknown system port' : 'not in the built-in common list')}`);
      }
      return { output: out.join('\n') };
    },
    what: 'Maps port numbers to common services with a small built-in offline table.',
    when: 'You see a port in a capture or a scan result and want a quick hint.',
    exampleInput: '443\n22\n3389', exampleOutput: '443: HTTPS\n22: SSH\n3389: RDP',
    limitations: `Built-in table has ${Object.keys(PORTS).length} common ports. It is not the full IANA registry.`,
  }),
];
