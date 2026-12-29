import { textTool, pSel } from '../../registry/helpers';
import { ToolError, requireText, requireFile, type ToolDef } from '../../registry/types';
import { hexToBytes } from '../../lib/codecs';
import { identifyMagic, shannonEntropy } from '../../lib/analysis';
import { extractStrings } from '../../lib/analysis';

const WIFI_CHANNELS: Record<number, number> = { 1: 2412, 2: 2417, 3: 2422, 4: 2427, 5: 2432, 6: 2437, 7: 2442, 8: 2447, 9: 2452, 10: 2457, 11: 2462, 12: 2467, 13: 2472, 14: 2484 };
const WIFI_5: [number, number][] = [[36, 5180], [40, 5200], [44, 5220], [48, 5240], [52, 5260], [56, 5280], [60, 5300], [64, 5320], [100, 5500], [104, 5520], [108, 5540], [112, 5560], [116, 5580], [120, 5600], [124, 5620], [128, 5640], [132, 5660], [136, 5680], [140, 5700], [144, 5720], [149, 5745], [153, 5765], [157, 5785], [161, 5805], [165, 5825], [169, 5845], [173, 5865], [177, 5885]];

function fmtMac(hexBytes: number[]): string { return hexBytes.map((b) => b.toString(16).padStart(2, '0')).join(':'); }

function decodeWifiFrame(b: Uint8Array): string {
  if (b.length < 10) throw new ToolError('802.11 frame needs at least 10 bytes (24 bytes for management/data frames without radiotap).', 'Input too short');
  const fc = b[0] | (b[1] << 8);
  const type = (fc >> 2) & 3, subtype = fc >> 4;
  const typeName = ['Management', 'Control', 'Data', 'Extension'][type];
  const names: Record<string, string[]> = {
    '0': ['Association Request', 'Association Response', 'Reassociation Request', 'Reassociation Response', 'Probe Request', 'Probe Response', 'Timing Advertisement', 'Reserved', 'Beacon', 'ATIM', 'Disassociation', 'Authentication', 'Deauthentication', 'Action', 'Action No Ack', 'Reserved'],
    '1': ['Reserved', 'Reserved', 'Reserved', 'Reserved', 'Beamforming Report Poll', 'VHT NDP Announcement', 'Control Frame Extension', 'Control Wrapper', 'Block Ack Request', 'Block Ack', 'PS-Poll', 'RTS', 'CTS', 'ACK', 'CF-End', 'CF-End + CF-Ack'],
    '2': ['Data', 'Data + CF-Ack', 'Data + CF-Poll', 'Data + CF-Ack + CF-Poll', 'Null', 'CF-Ack', 'CF-Poll', 'CF-Ack + CF-Poll', 'QoS Data', 'QoS Data + CF-Ack', 'QoS Data + CF-Poll', 'QoS Data + CF-Ack + CF-Poll', 'QoS Null', 'Reserved', 'QoS CF-Poll', 'QoS CF-Ack + CF-Poll'],
    '3': ['Extension'],
  };
  const toDS = !!(fc & 0x0100), fromDS = !!(fc & 0x0200), moreFrag = !!(fc & 0x0400), retry = !!(fc & 0x0800), pwr = !!(fc & 0x1000), moreData = !!(fc & 0x2000), protectedFrame = !!(fc & 0x4000), order = !!(fc & 0x8000);
  const lines = [`Frame control: 0x${fc.toString(16).padStart(4, '0')}`, `Type: ${typeName}   Subtype: ${subtype} (${(names[String(type)] || [])[subtype] ?? 'unknown'})`, `Flags: ToDS=${toDS} FromDS=${fromDS} MoreFrag=${moreFrag} Retry=${retry} PowerMgmt=${pwr} MoreData=${moreData} Protected=${protectedFrame} Order=${order}`];
  const hasAddr4 = type === 2 && toDS && fromDS;
  const need = hasAddr4 ? 30 : 24;
  if (b.length < need) { lines.push('Frame is shorter than a full MAC header.'); return lines.join('\n'); }
  lines.push(`Duration/ID: ${b[2] | (b[3] << 8)}`);
  lines.push(`Address 1 (RA): ${fmtMac(Array.from(b.subarray(4, 10)))}`);
  lines.push(`Address 2 (TA): ${fmtMac(Array.from(b.subarray(10, 16)))}`);
  lines.push(`Address 3: ${fmtMac(Array.from(b.subarray(16, 22)))}`);
  lines.push(`Sequence control: 0x${b[22].toString(16).padStart(2, '0')}${b[23].toString(16).padStart(2, '0')} (fragment ${b[22] & 0x0f}, seq ${(b[23] | ((b[22] & 0xf0) << 4)) >> 4})`);
  let body = 24;
  if (hasAddr4) { lines.push(`Address 4: ${fmtMac(Array.from(b.subarray(24, 30)))}`); body = 30; }
  if (type === 2 && subtype >= 8) { body += 2; lines.push(`QoS control: ${b[body - 2] | (b[body - 1] << 8)}`); }
  if (type === 0 && (subtype === 8 || subtype === 5 || subtype === 4)) {
    if (b.length < body + 12) { lines.push('Management body is truncated.'); return lines.join('\n'); }
    const fixed = subtype === 8 ? 12 : 0;
    const beaconFixed = subtype === 8 ? body + 12 : body;
    if (subtype === 8) {
      const interval = b[body + 8] | (b[body + 9] << 8);
      const cap = b[body + 10] | (b[body + 11] << 8);
      lines.push(`Beacon interval: ${interval} TU (${interval * 1.024} ms)   Capability: 0x${cap.toString(16).padStart(4, '0')} (${cap & 1 ? 'ESS ' : ''}${cap & 2 ? 'IBSS ' : ''}${cap & 16 ? 'Privacy ' : ''})`);
      void fixed;
    }
    let p = beaconFixed, guard = 0;
    while (p + 2 <= b.length && guard++ < 64) {
      const tag = b[p], len = b[p + 1];
      if (p + 2 + len > b.length) break;
      const val = b.subarray(p + 2, p + 2 + len);
      if (tag === 0) lines.push(`SSID (tag 0): "${String.fromCharCode(...val).replace(/[^\x20-\x7e]/g, '.')}"`);
      else if (tag === 1) lines.push(`Supported rates: ${Array.from(val, (x) => ((x & 0x7f) * 0.5).toFixed(1)).join(', ')} Mbps`);
      else if (tag === 3 && len >= 1) lines.push(`DS Parameter Set: channel ${val[0]}`);
      else if (tag === 5) lines.push(`TIM (traffic indication map) length ${len}`);
      else if (tag === 48) lines.push(`RSN / WPA2-3 information element present (length ${len})`);
      else if (tag === 221) lines.push(`Vendor specific IE: ${Array.from(val.subarray(0, 4), (x) => x.toString(16).padStart(2, '0')).join(' ')} length ${len}`);
      else lines.push(`Tag ${tag} length ${len}`);
      p += 2 + len;
    }
    if (body < b.length && subtype === 4) lines.push(`Probe body: ${b.length - body} bytes`);
  } else if (b.length > body) lines.push(`Body / payload: ${b.length - body} bytes${protectedFrame ? ' (encrypted)' : ''}`);
  return lines.join('\n');
}

export const wirelessHardwareTools: ToolDef[] = [
  textTool({
    id: 'wifi-channel-freq', name: 'Wi-Fi Channel / Frequency Converter', category: 'wireless-hardware', subcategory: 'Wi-Fi',
    keywords: ['wifi', 'channel', 'frequency', '2.4ghz', '5ghz', 'mhz'],
    description: 'Convert between Wi-Fi channel numbers and center frequencies (2.4 GHz and 5 GHz bands).',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      if (/^\d+$/.test(s)) {
        const n = Number(s);
        if (WIFI_CHANNELS[n]) return { output: `Channel ${n} (2.4 GHz band) = ${WIFI_CHANNELS[n]} MHz\nBand: 2.4 GHz   Standard: 802.11b/g/n/ax` };
        const f = WIFI_5.find(([c]) => c === n);
        if (f) return { output: `Channel ${n} (5 GHz band) = ${f[1]} MHz\nBand: 5 GHz   Standard: 802.11a/n/ac/ax` };
        throw new ToolError(`Channel ${n} is not in the built-in 2.4/5 GHz tables.`, 'Invalid input', 'Use a channel such as 1, 6, 11, 36 or 149.');
      }
      const m = /^(\d+(?:\.\d+)?)\s*(mhz|ghz)?$/i.exec(s);
      if (!m) throw new ToolError('Enter a channel number or a frequency in MHz (for example 2437 or 2437 MHz).', 'Invalid input');
      let mhz = parseFloat(m[1]); if ((m[2] || '').toLowerCase() === 'ghz') mhz *= 1000;
      for (const [ch, f] of Object.entries(WIFI_CHANNELS)) if (f === mhz) return { output: `${mhz} MHz = channel ${ch} (2.4 GHz band).` };
      const f5 = WIFI_5.find(([, f]) => f === mhz);
      if (f5) return { output: `${mhz} MHz = channel ${f5[0]} (5 GHz band).` };
      let near = '';
      const all: [number, number, string][] = [...Object.entries(WIFI_CHANNELS).map(([c, f]) => [Number(c), f, '2.4 GHz'] as [number, number, string]), ...WIFI_5.map(([c, f]) => [c, f, '5 GHz'] as [number, number, string])];
      all.sort((a, b) => Math.abs(a[1] - mhz) - Math.abs(b[1] - mhz));
      if (Math.abs(all[0][1] - mhz) <= 5) near = `\nNearest: channel ${all[0][0]} (${all[0][1]} MHz, ${all[0][2]})`;
      return { output: `${mhz} MHz is not a standard Wi-Fi center frequency.${near}` };
    },
    what: 'Maps Wi-Fi channels to center frequencies and back.',
    when: 'You set or check a monitor-mode capture channel.',
    exampleInput: '6', exampleOutput: 'Channel 6 (2.4 GHz band) = 2437 MHz\nBand: 2.4 GHz   Standard: 802.11b/g/n/ax',
    limitations: 'Built-in table covers 2.4 GHz channels 1-14 and common 5 GHz channels. 6 GHz (Wi-Fi 6E/7) channels are not included.',
  }),
  textTool({
    id: 'dbm-converter', name: 'dBm / mW / W Converter', category: 'wireless-hardware', subcategory: 'Radio',
    keywords: ['dbm', 'mw', 'watt', 'signal', 'power', 'radio', 'rssi'],
    description: 'Convert signal power between dBm, milliwatts and watts, with a signal quality hint.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      const m = /^(-?\d+(?:\.\d+)?)\s*(dbm|mw|w)?$/i.exec(s);
      if (!m) throw new ToolError('Enter a value like -67 dBm, 0.2 mW or -10 dBm.', 'Invalid input');
      const v = parseFloat(m[1]);
      const unit = (m[2] || 'dbm').toLowerCase();
      let mw: number;
      if (unit === 'dbm') mw = 10 ** (v / 10);
      else if (unit === 'mw') mw = v;
      else mw = v * 1000;
      if (mw <= 0 && unit === 'dbm') throw new ToolError('dBm value is too small.', 'Invalid input');
      const dbm = 10 * Math.log10(mw);
      let hint = 'Very strong signal (close to the transmitter).';
      if (dbm < -30) hint = 'Strong signal.';
      if (dbm < -50) hint = 'Good signal.';
      if (dbm < -67) hint = 'Fair signal.';
      if (dbm < -75) hint = 'Weak signal.';
      if (dbm < -85) hint = 'Very weak signal: likely unstable.';
      return { output: `dBm: ${dbm.toFixed(2)} dBm\nMilliwatts: ${mw.toPrecision(4)} mW\nWatts: ${(mw / 1000).toPrecision(4)} W\nQuality hint: ${hint}` };
    },
    what: 'Converts radio power units used in Wi-Fi and RF work.',
    when: 'You compare signal strength values from a capture or a device.',
    exampleInput: '-67 dBm', exampleOutput: 'dBm: -67.00 dBm\nMilliwatts: 1.995e-7 mW\nWatts: 1.995e-10 W\nQuality hint: Good signal.',
    limitations: 'Quality hints assume a typical Wi-Fi receiver. Exact quality depends on the chip and noise floor.',
  }),
  textTool({
    id: 'mac-analyze', name: 'MAC Address Analyzer', category: 'wireless-hardware', subcategory: 'Hardware',
    keywords: ['mac', 'ethernet', 'oui', 'address', 'network', 'hardware'],
    description: 'Validate a MAC address, show its 24-bit OUI prefix and flag locally administered, multicast and broadcast bits.',
    run: (ctx) => {
      const s = requireText(ctx).trim();
      const clean = s.replace(/[:\-.\s]/g, '');
      if (!/^[0-9a-fA-F]{12}$/.test(clean)) throw new ToolError('MAC address must have 12 hex digits (00:1A:2B:3C:4D:5E).', 'Invalid input');
      const b = clean.match(/../g)!.map((x) => parseInt(x, 16));
      const first = b[0];
      const unicast = !(first & 1), global = !(first & 2);
      const lines = [`MAC: ${fmtMac(b)}`, `OUI prefix: ${fmtMac(b.slice(0, 3)).toUpperCase()} (first 24 bits)`, `NIC part: ${b.slice(3).map((x) => x.toString(16).padStart(2, '0')).join(':')}`, `Unicast: ${unicast ? 'yes' : 'no (multicast bit set)'}`, `Globally unique (burned-in): ${global ? 'yes' : 'no (locally administered / randomized)'}`];
      if (clean.toLowerCase() === 'ffffffffffff') lines.push('Type: broadcast address');
      lines.push('', 'Note: the OUI vendor name is not looked up offline here (no vendor database is bundled).');
      return { output: lines.join('\n') };
    },
    what: 'Checks MAC format and bit flags, and splits OUI from NIC part.',
    when: 'You analyze a capture and see randomized or multicast MAC addresses.',
    exampleInput: '00:1A:2B:3C:4D:5E', exampleOutput: 'MAC: 00:1a:2b:3c:4d:5e\nOUI prefix: 00:1A:2B (first 24 bits)\nNIC part: 3c:4d:5e\nUnicast: yes\nGlobally unique (burned-in): yes\n\nNote: the OUI vendor name is not looked up offline here (no vendor database is bundled).',
    limitations: 'No vendor OUI database. OUI prefix alone does not prove the device vendor.',
  }),
  textTool({
    id: 'wifi-frame-decode', name: '802.11 Frame Decoder', category: 'wireless-hardware', subcategory: 'Wi-Fi',
    keywords: ['802.11', 'wifi', 'frame', 'beacon', 'ssid', 'probe', 'mac', 'header'],
    description: 'Decode a raw 802.11 MAC frame from hex (no radiotap header): type, subtype, flags, addresses, sequence and beacon/probe information elements (SSID, channel, RSN).',
    run: (ctx) => ({ output: decodeWifiFrame(hexToBytes(requireText(ctx).replace(/\s+/g, ' '))) }),
    what: 'Parses a Wi-Fi frame header and management frame body.',
    when: 'You decode a frame from a challenge or a monitor-mode capture payload.',
    exampleInput: '80000000ffffffffffff0011223344550011223344550000000000000000000064000100000454657374030106',
    exampleOutput: 'Frame control: 0x0080\nType: Management   Subtype: 8 (Beacon)\nFlags: ToDS=false FromDS=false MoreFrag=false Retry=false PowerMgmt=false MoreData=false Protected=false Order=false\nDuration/ID: 0\nAddress 1 (RA): ff:ff:ff:ff:ff:ff\nAddress 2 (TA): 00:11:22:33:44:55\nAddress 3: 00:11:22:33:44:55\nSequence control: 0x0000 (fragment 0, seq 0)\nBeacon interval: 100 TU (102.4 ms)   Capability: 0x0001 (ESS )\nSSID (tag 0): "Test"\nDS Parameter Set: channel 6',
    errors: 'An error appears for odd or invalid hex and frames shorter than 10 bytes.',
    limitations: 'Input must start at the 802.11 frame (strip Radiotap first). Library and control frame bodies beyond the header are not decoded. Protected data payloads are not decrypted.',
  }),
  textTool({
    id: 'firmware-identify', name: 'Firmware / Embedded Image Identifier', category: 'wireless-hardware', subcategory: 'Hardware',
    keywords: ['firmware', 'binwalk', 'squashfs', 'ubi', 'router', 'embedded', 'trx', 'android boot'],
    description: 'Identify firmware containers and embedded file system signatures (SquashFS, UBI, JFFS2, cramfs, TRX, uImage, Android boot, FIT) and show a preview.',
    fileInput: true,
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const latin = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
      const found: string[] = [];
      const sigs: [string, string][] = [
        ['hsqs', 'SquashFS (little endian)'], ['sqsh', 'SquashFS (big endian)'], ['UBI#', 'UBI erase count header'], ['UBI!', 'UBI volume ID header'],
        ['\x85\x19\x03\x20', 'JFFS2 (little endian)'], ['\x19\x85\x03\x20', 'JFFS2 (big endian)'], ['\x45\x3d\xcd\x28', 'cramfs (little endian)'], ['\x28\xcd\x3d\x45', 'cramfs (big endian)'],
        ['HDR0', 'TRX firmware header'], ['\x27\x05\x19\x56', 'uImage (U-Boot legacy)'], ['ANDROID!', 'Android boot image'], ['\xd0\x0d\xfe\xed', 'FIT / Flattened Image Tree (device tree)'],
        ['\x7fELF', 'ELF executable'], ['\x1f\x8b\x08', 'GZIP stream'], ['\xfd7zXZ\x00', 'XZ stream'], ['BZh', 'BZIP2 stream'], ['\x04\x22\x4d\x18', 'LZ4 frame'], ['\x28\xb5\x2f\xfd', 'Zstandard frame'], ['PK\x03\x04', 'ZIP container'],
      ];
      for (const [sig, name] of sigs) {
        const idx = latin.indexOf(sig);
        if (idx >= 0) found.push(`  offset 0x${idx.toString(16)}  ${name}`);
      }
      const lines = [`File: ${ctx.fileName ?? '(unnamed)'}  size=${bytes.length} bytes  entropy=${shannonEntropy(bytes.subarray(0, 65536)).toFixed(3)}`, '', found.length ? `Signatures found (${found.length}):\n${found.join('\n')}` : 'No known firmware or file system signatures found.'];
      const top = identifyMagic(bytes);
      lines.push('', `Start of file: ${top ? top.name : 'no known header'}`);
      const strings = extractStrings(bytes.subarray(0, 64 * 1024), 8, 'ascii').filter((s) => /version|model|firmware|linux|busybox|http|admin|password/i.test(s)).slice(0, 10);
      if (strings.length) lines.push('', 'Hint strings:', ...strings.map((s) => '  ' + s));
      return { output: lines.join('\n') };
    },
    what: 'Finds embedded file system and firmware header signatures by scanning the whole file.',
    when: 'You inspect a router or IoT firmware image before extraction.',
    input: 'A firmware image or binary blob.',
    exampleInput: '', exampleOutput: '(attach a firmware image)',
    limitations: 'Signature scan only. It does not extract file systems or emulate firmware. Use binwalk or unsquashfs offline for extraction.',
  }),
  textTool({
    id: 'signal-reference', name: 'Wireless & Hardware Reference', category: 'wireless-hardware', subcategory: 'Reference',
    keywords: ['wireless', 'radio', 'reference', 'wifi', 'bluetooth', 'hardware'],
    description: 'Reference notes on Wi-Fi bands, common RF facts and hardware tool limits in this application.',
    run: (ctx) => {
      void ctx;
      return { output: [
        'Wi-Fi bands:',
        '- 2.4 GHz: channels 1-13 (14 in Japan), 20/40 MHz channels, longer range, more interference',
        '- 5 GHz: channels 36-177 (region dependent), 20-160 MHz channels, shorter range, more spectrum',
        '- 6 GHz (Wi-Fi 6E/7): not covered by the channel converter here',
        '',
        'Useful rules:',
        '- +3 dB = double the power, -3 dB = half the power',
        '- +6 dB = double the range in free space (roughly)',
        '- 0 dBm = 1 mW; 20 dBm = 100 mW; 30 dBm = 1 W',
        '',
        'Not included here:',
        '- Live Wi-Fi scanning, monitor mode or packet injection (needs hardware and OS drivers)',
        '- Bluetooth / BLE analysis',
        '- SDR capture and demodulation',
        '- RFID / NFC reading',
        '',
        'Use the 802.11 Frame Decoder and PCAP Analyzer for recorded frames.',
      ].join('\n') };
    },
    what: 'Shows radio facts and states the hardware limits of this app.',
    when: 'You need a quick RF reference.',
    exampleInput: '', exampleOutput: '(reference text; same as shown on screen)',
    related: ['wifi-channel-freq', 'dbm-converter', 'wifi-frame-decode'],
  }),
];
