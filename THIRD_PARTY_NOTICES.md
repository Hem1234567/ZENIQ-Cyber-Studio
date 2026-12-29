# Third-Party Notices

ZENIQ Cyber Studio bundles the following open-source libraries. Each library keeps its own license. Check the package directories in `node_modules/<name>/LICENSE` for the full license text.

## Runtime dependencies

| Package | Version range | License | Use |
| --- | --- | --- | --- |
| react, react-dom | ^18.3.1 | MIT | UI |
| zustand | ^5.0.3 | MIT | State store |
| lucide-react | ^0.469.0 | ISC | Icons |
| hash-wasm | ^4.12.0 | MIT | Hashes, HMAC, PBKDF2, bcrypt, scrypt, Argon2id, Keccak-256, CRC32 |
| fflate | ^0.8.2 | MIT | ZIP/GZIP decompression and test ZIP creation |
| exifr | ^7.1.3 | MIT | EXIF/XMP/IPTC metadata reading |
| jsqr | ^1.4.0 | Apache-2.0 | QR code decoding |
| yaml | ^2.7.0 | ISC | YAML parsing and serialization |
| monaco-editor, @monaco-editor/react | ^0.52.2 / ^4.6.0 | MIT | Bundled dependency; not imported by the current UI |

## Build and development dependencies

| Package | License |
| --- | --- |
| vite | MIT |
| @vitejs/plugin-react | MIT |
| typescript | Apache-2.0 |
| tailwindcss, @tailwindcss/vite | MIT |
| vitest | MIT |
| jsdom | MIT |
| @testing-library/react | MIT |
| @types/node, @types/react, @types/react-dom | MIT |

## Native shell dependencies

| Crate | License |
| --- | --- |
| tauri 2 | MIT OR Apache-2.0 |
| tauri-build 2 | MIT OR Apache-2.0 |
| serde, serde_json | MIT OR Apache-2.0 |

## Data and algorithms

- Magic signatures, Morse tables, NATO alphabet, DTMF frequency pairs, port table, event ID names, MITRE ATT&CK ID patterns, password word list and CTF challenges were written for this project.
- HTTP security header rules, CSP review rules and YARA subset are original implementations.
- EIP-55 checksum uses Keccak-256 from hash-wasm; Bech32/Bech32m (BIP 173/350) and Base58Check/Base32/Base45/Base91/Ascii85 are original implementations of the published specifications.
