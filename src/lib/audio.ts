/* WAV parsing, sample decoding, LSB stego and DTMF decoding. */
import { u16le, u32le, u16be, asciiAt, requireBytes } from './binary';
import { ToolError } from '../registry/types';

export interface WavInfo {
  format: number; formatName: string; channels: number; sampleRate: number; byteRate: number; blockAlign: number; bitsPerSample: number;
  dataOffset: number; dataSize: number; frames: number; duration: number; chunks: { id: string; size: number; offset: number }[];
  samples: Float32Array; rawSampleBytes: Uint8Array; rawSampleOffset: number; rawSampleStride: number;
}

export function parseWav(data: Uint8Array): WavInfo {
  requireBytes(data, 'file', 12);
  if (!(asciiAt(data, 0, 'RIFF') && asciiAt(data, 8, 'WAVE'))) throw new ToolError('Not a WAV file: missing RIFF/WAVE header.', 'Invalid file');
  let off = 12;
  const chunks: { id: string; size: number; offset: number }[] = [];
  let fmtOff = -1, fmtSize = 0, dataOff = -1, dataSize = 0;
  while (off + 8 <= data.length) {
    const id = String.fromCharCode(data[off], data[off + 1], data[off + 2], data[off + 3]);
    const size = u32le(data, off + 4);
    const body = off + 8;
    chunks.push({ id, size, offset: body });
    if (id === 'fmt ') { fmtOff = body; fmtSize = size; }
    if (id === 'data' && dataOff < 0) { dataOff = body; dataSize = Math.min(size, data.length - body); }
    off = body + size + (size % 2);
  }
  if (fmtOff < 0 || fmtSize < 16) throw new ToolError('WAV file has no valid fmt chunk.', 'Invalid file');
  if (dataOff < 0) throw new ToolError('WAV file has no data chunk.', 'Invalid file');
  const format = u16le(data, fmtOff), channels = u16le(data, fmtOff + 2), sampleRate = u32le(data, fmtOff + 4), byteRate = u32le(data, fmtOff + 8), blockAlign = u16le(data, fmtOff + 12), bitsPerSample = u16le(data, fmtOff + 14);
  const formats: Record<number, string> = { 1: 'PCM (integer)', 3: 'IEEE float', 6: 'A-law', 7: 'mu-law', 0xfffe: 'Extensible' };
  if (dataSize === 0) throw new ToolError('WAV data chunk is empty.', 'Invalid file');
  const bytesPerSample = bitsPerSample / 8;
  const rawSampleBytes = data.subarray(dataOff, dataOff + dataSize);
  if (blockAlign <= 0) throw new ToolError('WAV block alignment is invalid.', 'Invalid file');
  const frames = Math.floor(dataSize / blockAlign);
  const total = Math.min(frames * channels, 2_000_000);
  const samples = new Float32Array(total);
  if (format === 1 && (bitsPerSample === 8 || bitsPerSample === 16 || bitsPerSample === 24 || bitsPerSample === 32)) {
    for (let f = 0; f < frames && f * channels < total; f++) {
      for (let c = 0; c < channels && f * channels + c < total; c++) {
        const p = dataOff + f * blockAlign + c * bytesPerSample;
        let v: number;
        if (bitsPerSample === 8) v = (data[p] - 128) / 128;
        else if (bitsPerSample === 16) v = ((data[p] | (data[p + 1] << 8)) << 16 >> 16) / 32768;
        else if (bitsPerSample === 24) { const x = data[p] | (data[p + 1] << 8) | (data[p + 2] << 16); v = ((x << 8) >> 8) / 8388608; }
        else v = (((data[p] | (data[p + 1] << 8) | (data[p + 2] << 16) | (data[p + 3] << 24)) | 0)) / 2147483648;
        samples[f * channels + c] = v;
      }
    }
  }
  return { format, formatName: formats[format] ?? `Unknown (${format})`, channels, sampleRate, byteRate, blockAlign, bitsPerSample, dataOffset: dataOff, dataSize, frames, duration: sampleRate ? frames / sampleRate : 0, chunks, samples, rawSampleBytes, rawSampleOffset: dataOff, rawSampleStride: bytesPerSample };
}

/** Extract bits from the least significant bits of consecutive sample values. */
export function extractWavLsb(w: WavInfo, bits: number, channel: number, maxBytes = 1_000_000): { text: string; bytes: Uint8Array; bitCount: number } {
  if (w.format !== 1 || w.bitsPerSample % 8 !== 0) throw new ToolError('LSB extraction supports integer PCM WAV (8/16/24/32-bit) only.', 'Unsupported WAV format');
  if (channel < 0 || channel >= w.channels) throw new ToolError(`Channel ${channel} does not exist (file has ${w.channels}).`, 'Invalid parameter');
  const bps = w.bitsPerSample;
  const b = Math.min(8, Math.max(1, bits));
  const mask = (1 << b) - 1;
  const bytesPerFrame = w.blockAlign;
  const chOff = channel * (bps / 8);
  const frames = Math.floor(w.rawSampleBytes.length / bytesPerFrame);
  const maxBits = Math.min(frames * b, 40_000_000);
  const outBits: number[] = [];
  // Read the 32-bit length prefix first (big-endian style bit order: MSB of payload first).
  const readBit = (i: number): number => {
    const frame = Math.floor(i / b); const k = i % b;
    const p = frame * bytesPerFrame + chOff;
    const x = w.rawSampleBytes[p];
    return (x >> k) & 1;
  };
  if (maxBits < 32) throw new ToolError('Audio is too short to contain an LSB payload.', 'Input too short');
  let declared = 0;
  for (let i = 0; i < 32; i++) declared = (declared << 1) | readBit(i);
  if (declared <= 0 || declared > maxBytes || 32 + declared * 8 > maxBits) {
    throw new ToolError(`No valid LSB header found (declared length ${declared} bytes).`, 'No payload', 'Check the channel and bit count. Files without a length-prefixed payload give an error.');
  }
  for (let i = 32; i < 32 + declared * 8 && i < 4_000_000; i++) outBits.push(readBit(i));
  const bytes = new Uint8Array(Math.floor(outBits.length / 8));
  for (let i = 0; i < bytes.length; i++) { let v = 0; for (let j = 0; j < 8; j++) v = (v << 1) | outBits[i * 8 + j]; bytes[i] = v; }
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  void mask;
  return { text, bytes, bitCount: outBits.length };
}

/** Embed a length-prefixed payload into LSBs (used by tests and the encoder tool). */
export function embedWavLsb(data: Uint8Array, payload: Uint8Array, channel = 0, maxBitsPerSample = false): Uint8Array {
  const w = parseWav(data);
  if (w.format !== 1 || w.bitsPerSample % 8 !== 0) throw new ToolError('LSB embedding supports integer PCM WAV only.', 'Unsupported WAV format');
  const out = new Uint8Array(data);
  const bps = w.bitsPerSample, chOff = channel * (bps / 8), bytesPerFrame = w.blockAlign;
  const frames = Math.floor(w.rawSampleBytes.length / bytesPerFrame);
  const bits: number[] = [];
  for (let i = 31; i >= 0; i--) bits.push((payload.length >>> i) & 1);
  for (const byte of payload) for (let i = 7; i >= 0; i--) bits.push((byte >> i) & 1);
  if (bits.length > frames) throw new ToolError('Payload does not fit in the audio LSB capacity.', 'Capacity exceeded', `Capacity is ${Math.floor(frames / 8)} bytes for 1 bit per sample.`);
  void maxBitsPerSample;
  for (let i = 0; i < bits.length; i++) {
    const p = w.rawSampleOffset + i * bytesPerFrame + chOff;
    out[p] = (out[p] & 0xfe) | bits[i];
  }
  return out;
}

/* ---------- DTMF (Goertzel) ---------- */
const DTMF_LOW = [697, 770, 852, 941];
const DTMF_HIGH = [1209, 1336, 1477, 1633];
const DTMF_KEYS = [['1', '2', '3', 'A'], ['4', '5', '6', 'B'], ['7', '8', '9', 'C'], ['*', '0', '#', 'D']];

function goertzel(samples: Float32Array, start: number, len: number, freq: number, rate: number): number {
  const k = (2 * Math.PI * freq) / rate;
  const coeff = 2 * Math.cos(k);
  let s0 = 0, s1 = 0, s2 = 0;
  for (let i = 0; i < len; i++) { s0 = samples[start + i] + coeff * s1 - s2; s2 = s1; s1 = s0; }
  return s1 * s1 + s2 * s2 - coeff * s1 * s2;
}

export function decodeDtmf(w: WavInfo): string {
  if (!w.samples.length) throw new ToolError('No PCM samples decoded (float or compressed WAV is not supported).', 'Unsupported WAV format');
  const rate = w.sampleRate;
  const win = Math.min(Math.floor(rate * 0.04), 2048);
  if (win < 64) throw new ToolError('Sample rate too low for DTMF analysis.', 'Invalid file');
  const mono = new Float32Array(Math.floor(w.samples.length / w.channels));
  for (let i = 0; i < mono.length; i++) { let s = 0; for (let c = 0; c < w.channels; c++) s += w.samples[i * w.channels + c]; mono[i] = s / w.channels; }
  let rms = 0; for (const s of mono) rms += s * s; rms = Math.sqrt(rms / mono.length) || 1;
  const threshold = rms * 0.25;
  let result = '', last = '', silentRun = 0;
  const step = Math.floor(win / 2);
  for (let start = 0; start + win <= mono.length; start += step) {
    let e = 0; for (let i = 0; i < win; i++) e += mono[start + i] ** 2;
    e = Math.sqrt(e / win);
    if (e < threshold) { silentRun++; if (silentRun > 2) last = ''; continue; }
    let lowV = -1, lowF = 0, highV = -1, highF = 0;
    for (const f of DTMF_LOW) { const v = goertzel(mono, start, win, f, rate); if (v > lowV) { lowV = v; lowF = f; } }
    for (const f of DTMF_HIGH) { const v = goertzel(mono, start, win, f, rate); if (v > highV) { highV = v; highF = f; } }
    const totalE = mono[start] !== undefined ? e * e * win * win / 4 : 1;
    if (lowV > totalE * 0.05 && highV > totalE * 0.05 && lowV > 1e-9 && highV > 1e-9) {
      const key = DTMF_KEYS[DTMF_LOW.indexOf(lowF)][DTMF_HIGH.indexOf(highF)];
      if (key !== last) { result += key; last = key; }
      silentRun = 0;
    }
  }
  return result || '(no DTMF tones detected)';
}
