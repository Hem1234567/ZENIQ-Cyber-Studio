import { textTool, pNum } from '../../registry/helpers';
import { ToolError, requireFile, type ToolDef } from '../../registry/types';
import { parseWav, extractWavLsb, decodeDtmf } from '../../lib/audio';
import { utf8Decode } from '../../lib/codecs';

export const audioStegoTools: ToolDef[] = [
  textTool({
    id: 'wav-info', name: 'WAV Audio Inspector', category: 'audio-stego', subcategory: 'WAV',
    keywords: ['wav', 'audio', 'pcm', 'sample rate', 'chunks', 'info'],
    description: 'Parse a WAV file: format, channels, sample rate, bit depth, duration, chunks and sample statistics.',
    fileInput: true, accept: ['.wav'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const w = parseWav(bytes);
      let peak = 0, sum = 0, count = 0;
      for (let i = 0; i < w.samples.length; i++) { const v = w.samples[i]; if (Math.abs(v) > peak) peak = Math.abs(v); sum += v * v; count++; }
      const rms = count ? Math.sqrt(sum / count) : 0;
      const lines = [
        `Format: WAV (${w.formatName})`,
        `Channels: ${w.channels}   Sample rate: ${w.sampleRate} Hz   Bits per sample: ${w.bitsPerSample}   Block align: ${w.blockAlign}`,
        `Frames: ${w.frames}   Duration: ${w.duration.toFixed(3)} s   Data: ${w.dataSize} bytes at offset ${w.dataOffset}`,
        `Peak amplitude: ${(20 * Math.log10(peak || 1e-9)).toFixed(1)} dBFS   RMS: ${(20 * Math.log10(rms || 1e-9)).toFixed(1)} dBFS`,
        `LSB capacity (1 bit per frame, channel 0): ${Math.floor(w.frames / 8)} bytes`,
        '', 'Chunks:',
        ...w.chunks.map((c) => `  ${c.id}  size=${c.size}  offset=${c.offset}`),
      ];
      const afterRiff = 8 + (bytes.length >= 8 ? 0 : 0);
      void afterRiff;
      if (w.rawSampleOffset + w.dataSize < bytes.length) lines.push('', `Data after the data chunk: ${bytes.length - (w.rawSampleOffset + w.dataSize)} bytes`);
      return { output: lines.join('\n') };
    },
    what: 'Reads the WAV header and basic signal statistics.',
    when: 'You inspect an audio challenge file before LSB or DTMF analysis.',
    input: 'A .wav file (PCM recommended).',
    exampleInput: '', exampleOutput: '(attach a .wav file)',
    limitations: 'Sample decoding supports integer PCM 8/16/24/32-bit. Compressed or float WAV files show header data only.',
  }),
  textTool({
    id: 'wav-lsb-extract', name: 'WAV LSB Extractor', category: 'audio-stego', subcategory: 'LSB',
    keywords: ['wav', 'lsb', 'steganography', 'audio', 'hidden', 'extract'],
    description: 'Extract a length-prefixed payload (32-bit big-endian bit length, then bytes) from the LSB of PCM samples in a channel.',
    fileInput: true, accept: ['.wav'],
    params: [pNum('channel', 'Channel (0 = first)', 0), pNum('bits', 'Bits per sample to use (1-4)', 1)],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const w = parseWav(bytes);
      const r = extractWavLsb(w, Math.trunc(Number(ctx.params.bits)) || 1, Math.trunc(Number(ctx.params.channel)) || 0);
      const isText = !r.bytes.subarray(0, 1024).some((b) => b === 0);
      const text = utf8Decode(r.bytes.subarray(0, 200000)).replace(/[^\x09\x0a\x0d\x20-\x7e\u00a0-\uffff]/g, '.');
      return { output: `Extracted ${r.bytes.length} bytes (${r.bitCount} bits)\n\n${isText ? text : 'Binary payload. Use Export to save the bytes.'}`, bytes: r.bytes, meta: { Bytes: String(r.bytes.length) } };
    },
    what: 'Reads hidden bytes from the lowest sample bits of a WAV file.',
    when: 'You solve an audio steganography challenge with a 32-bit length-prefixed payload.',
    input: 'A PCM .wav file.',
    exampleInput: '', exampleOutput: '(attach a .wav file with an LSB payload)',
    errors: 'If the header is not valid, the tool reports the declared length and does not return data.',
    limitations: 'Supports integer PCM (8/16/24/32-bit), 1-4 bits per sample, 32-bit big-endian length prefix. Other embedding schemes are not supported.',
  }),
  textTool({
    id: 'dtmf-decode', name: 'DTMF Tone Decoder', category: 'audio-stego', subcategory: 'Signals',
    keywords: ['dtmf', 'tone', 'phone', 'keypad', 'goertzel', 'audio'],
    description: 'Decode telephone keypad tones (DTMF) from a WAV file with the Goertzel algorithm.',
    fileInput: true, accept: ['.wav'],
    run: (ctx) => {
      const { bytes } = requireFile(ctx);
      const w = parseWav(bytes);
      const result = decodeDtmf(w);
      return { output: `DTMF digits: ${result}`, meta: { Digits: result.replace(/[^0-9*#A-D]/g, '').length.toString() } };
    },
    what: 'Detects the pairs of frequencies used by telephone keypads and maps them to digits.',
    when: 'You decode a phone tone recording from a challenge.',
    input: 'A WAV file with clear DTMF tones (PCM 8/16-bit).',
    exampleInput: '', exampleOutput: '(attach a .wav file with DTMF tones)',
    limitations: 'Uses a fixed 40 ms window and energy threshold. Noisy, overlapping or very short tones can be missed. DTMF digits outside 697-1633 Hz are not detected.',
  }),
  {
    id: 'audio-tools-scope', name: 'Audio Tools Scope & Limits', category: 'audio-stego', subcategory: 'Reference',
    description: 'What the audio tools do and which audio features are not included.',
    keywords: ['audio', 'reference', 'spectrogram', 'scope', 'mp3'],
    input: 'none', output: 'text', engine: 'reference', status: 'native', offline: true, verified: true,
    docs: {
      what: 'Explains the local audio tool set.', when: 'You check whether a needed audio function exists here.',
      input: 'None.', steps: ['Open this tool to read the notes.'],
      exampleInput: '',
      exampleOutput: '',
    },
    run: () => ({ output: [
      'Audio tools included:',
      '- WAV Audio Inspector: header, chunks, duration, peak/RMS, LSB capacity',
      '- WAV LSB Extractor: length-prefixed LSB payload (PCM 8/16/24/32-bit)',
      '- DTMF Tone Decoder: Goertzel detection of telephone keypad tones',
      '',
      'Not included:',
      '- Spectrogram image rendering and waveform plots',
      '- MP3/AAC/FLAC/OGG decoding (WAV PCM only)',
      '- Audio LSB embedding (the extraction algorithm is implemented and tested; embedding exists in tests only)',
      '- Morse audio decoding',
      '',
      'Use a dedicated audio editor or SoX/FFmpeg offline for those tasks.',
    ].join('\n') }),
  },
];
