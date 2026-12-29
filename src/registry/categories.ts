import type { CategoryDef, CategoryId } from './types';

export const CATEGORIES: CategoryDef[] = [
  { id: 'universal-toolkit', module: '01', name: 'Universal Toolkit', description: 'Recipe builder, format suggestions and modular conversion blocks.' },
  { id: 'esolangs', module: '02', name: 'Esoteric Languages', description: 'Interpreters and analyzers for esoteric programming languages.' },
  { id: 'encoding', module: '03', name: 'Encoding & Decoding', description: 'Base encodings, character sets, number bases and text transforms.' },
  { id: 'classical-crypto', module: '04', name: 'Classical Cryptography', description: 'Historical ciphers, analysis and educational visualizations.' },
  { id: 'modern-crypto', module: '05', name: 'Modern Cryptography', description: 'Hashing, symmetric encryption, public-key math and certificates.' },
  { id: 'image-stego', module: '06', name: 'Image Steganography', description: 'Image inspection, metadata, bit planes, LSB and QR decoding.' },
  { id: 'audio-stego', module: '07', name: 'Audio Steganography', description: 'WAV inspection, waveform, spectrogram, DTMF and audio LSB.' },
  { id: 'video-analysis', module: '08', name: 'Video Analysis', description: 'Container metadata and frame analysis tools.' },
  { id: 'digital-forensics', module: '09', name: 'Digital Forensics', description: 'File identification, hex editor, hashes, strings and entropy.' },
  { id: 'document-forensics', module: '10', name: 'Document Forensics', description: 'PDF and Office document inspection.' },
  { id: 'archives', module: '11', name: 'Archives & Compression', description: 'Archive listing, integrity checks and guarded extraction.' },
  { id: 'network-analysis', module: '12', name: 'Network & Packet Analysis', description: 'PCAP parsing, protocol stats and network calculators.' },
  { id: 'web-security', module: '13', name: 'Web & API Security', description: 'Formatters, JWT, HTTP headers, CSP and secure coding reference.' },
  { id: 'reverse-engineering', module: '14', name: 'Reverse Engineering', description: 'Static binary inspection: PE, ELF, Mach-O, WASM.' },
  { id: 'decompilers', module: '15', name: 'Language Decompilers', description: 'Bytecode and package structure inspection.' },
  { id: 'mobile-analysis', module: '16', name: 'Mobile App Analysis', description: 'APK and IPA package inspection.' },
  { id: 'osint', module: '17', name: 'OSINT & Verification', description: 'IOC validation, URL normalization and public-source references.' },
  { id: 'malware-analysis', module: '18', name: 'Malware Analysis', description: 'Static indicators, YARA rule matching and suspicious strings.' },
  { id: 'os-forensics', module: '19', name: 'OS Forensics', description: 'Windows and Linux artifact inspection from supplied copies.' },
  { id: 'linux-utilities', module: '20', name: 'Linux Utilities', description: 'Graphical equivalents of common command-line text tools.' },
  { id: 'wireless-hardware', module: '21', name: 'Wireless & Hardware', description: 'Signal data inspection, protocol references and firmware ID.' },
  { id: 'mathematics', module: '22', name: 'Mathematics & Puzzles', description: 'Calculators, number theory, linear algebra and puzzle solvers.' },
  { id: 'programming', module: '23', name: 'Programming Utilities', description: 'Code formatters, converters, regex and data utilities.' },
  { id: 'password-security', module: '24', name: 'Password Security', description: 'Secure generators, strength estimation and KDF demonstration.' },
  { id: 'devsecops', module: '25', name: 'Cloud & DevSecOps', description: 'Secret scanning, IaC/config review and SBOM helpers.' },
  { id: 'security-operations', module: '26', name: 'Security Operations', description: 'Local log parsing, IOC matching, timeline and notes.' },
  { id: 'blockchain', module: '27', name: 'Blockchain Analysis', description: 'Address validation, unit conversion and read-only inspection.' },
  { id: 'ctf-practice', module: '28', name: 'Practice & Education', description: 'Local CTF challenges, tips and formulae.' },
];

export const CATEGORY_BY_ID: Record<CategoryId, CategoryDef> = Object.fromEntries(
  CATEGORIES.map((c) => [c.id, c]),
) as Record<CategoryId, CategoryDef>;
