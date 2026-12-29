# Development Plan and Status

Persistent checklist for ZENIQ Cyber Studio. Status values: DONE (verified), PARTIAL (implemented, limited or not verified), NOT DONE.

## Phase 0 - Environment

| Item | Status | Note |
| --- | --- | --- |
| Workspace inspection | DONE | `D:\ZENIQ Cyber`, Node v24, npm 12, Python 3.10 |
| Rust/Tauri toolchain | NOT DONE | No `rustc`/`cargo` installed; native build could not be run here |
| Dependency install | DONE | npm install exit 0 |

## Phase 1 - Core foundation

| Item | Status | Note |
| --- | --- | --- |
| Project config (package.json, Vite, TS, Tailwind v4) | DONE | build and typecheck pass |
| Theme CSS (dark/light/system, accent, density, motion, contrast) | DONE | CSS variables and data attributes |
| Registry types and 28 category definitions | DONE | all 28 modules have tools |
| Helper libraries (codecs, analysis, binary, PE/ELF/Mach-O/WASM, audio, PCAP, archives) | DONE | covered by core tests |
| Registry aggregation, search, coverage rule | DONE | duplicate ID guard, derived verified flag |

## Phase 2 - Tool modules (28)

| # | Module | Status | Tools | Verified | Note |
| --- | --- | --- | --- | --- | --- |
| 01 | Universal Toolkit | DONE | 5 | 5 | Recipe Builder is the dedicated page; `recipe-builder` entry opens docs |
| 02 | Esoteric Languages | DONE | 4 | 4 | Brainfuck, Ook!, Deadfish |
| 03 | Encoding & Decoding | DONE | 30 | 30 | base64..base91, URL, Punycode, Morse, bases |
| 04 | Classical Cryptography | DONE | 9 | 9 | Caesar, Vigenere, Affine, Rail Fence, Bacon, analysis |
| 05 | Modern Cryptography | DONE | 8 | 8 | hash-wasm: hash, HMAC, KDF, TOTP; AES-GCM via WebCrypto |
| 06 | Image Steganography | PARTIAL | 5 | 2 | EXIF, QR and LSB need a browser canvas or real sample |
| 07 | Audio Steganography | DONE | 4 | 4 | WAV info/LSB/DTMF tested; reference tool |
| 08 | Video Analysis | DONE | 3 | 2 | MP4/container tested; AVI needs a real sample |
| 09 | Digital Forensics | DONE | 7 | 7 | magic bytes, hex, strings, entropy, hashes |
| 10 | Document Forensics | DONE | 6 | 6 | PDF/OOXML/EML static analysis |
| 11 | Archives & Compression | DONE | 4 | 4 | central directory listing, guarded single-entry extract |
| 12 | Network & Packet Analysis | PARTIAL | 7 | 6 | PCAP analyzer tested; HTTP extractor needs a sample capture |
| 13 | Web & API Security | DONE | 7 | 7 | JWT, JSON/YAML, headers, CSP, cookies, URL |
| 14 | Reverse Engineering | PARTIAL | 6 | 2 | PE tested; ELF/Mach-O/WASM parsers tested at lib level only |
| 15 | Language Decompilers | PARTIAL | 4 | 2 | PYC tested; Java class inspector needs a real .class; no full decompilation |
| 16 | Mobile App Analysis | PARTIAL | 3 | 1 | package identifier tested; APK/IPA need real samples |
| 17 | OSINT & Verification | DONE | 7 | 7 | IOC extract/defang/refang, email, IP |
| 18 | Malware Analysis | DONE | 3 | 3 | YARA subset, suspicious strings, script obfuscation |
| 19 | OS Forensics | DONE | 3 | 3 | auth.log and Event XML tested; EVTX tested with synthetic file |
| 20 | Linux Utilities | DONE | 6 | 6 | grep, sed, sort/uniq, cut, awk, wc |
| 21 | Wireless & Hardware | PARTIAL | 6 | 5 | reference page is static text (verified by non-empty output) |
| 22 | Mathematics & Puzzles | DONE | 6 | 6 | safe expression parser, number theory, stats |
| 23 | Programming Utilities | PARTIAL | 8 | 7 | regex, cron, timestamp, UUID, CSV/JSON, color, diff |
| 24 | Password Security | PARTIAL | 5 | 2 | random generators have no fixed example (not example-verified) |
| 25 | Cloud & DevSecOps | DONE | 5 | 5 | secret scanner, Dockerfile, K8s, .env, lockfile |
| 26 | Security Operations | DONE | 4 | 4 | syslog, access log, IOC match, timeline |
| 27 | Blockchain Analysis | DONE | 5 | 5 | Bech32/Base58Check, EIP-55 (keccak), wei converter |
| 28 | Practice & Education | DONE | 4 | 4 | 8 challenges checked by tests |

Totals after `npm run registry:export`: **174 tools, 156 verified (89.7%), 18 implemented-not-verified, 28/28 modules populated**.

## Phase 3 - Application UI

| Item | Status |
| --- | --- |
| Top bar, tab strip, collapsible sidebar with Settings at bottom | DONE |
| Command palette (Ctrl+K) | DONE |
| Generic ToolPage (input/file/params/run/cancel/copy/export/example/reset/docs/errors) | DONE |
| Dashboard with real registry stats and recent tools | DONE |
| Tool Manager (filters, enable/disable) | DONE |
| Recipe Builder (chain, save, run) | DONE |
| Practice Lab (8 challenges, hints, progress) | DONE |
| Settings (theme, accent, font, density, reduced motion, contrast, privacy, history) | DONE |
| Docs, About, History, Favorites pages | DONE |
| UI automated smoke tests | DONE (5 RTL tests) |

## Phase 4 - Native packaging and CI

| Item | Status | Note |
| --- | --- | --- |
| Tauri 2 scaffold (config, Rust entry, capability, icons, CSP) | DONE | compiled and bundled on GitHub Actions runners |
| Windows installers (NSIS setup.exe + MSI) | DONE | produced by workflow run on commit `fa92a2f`; artifact `zeniq-cyber-studio-windows` |
| Android APK (arm64-v8a + armeabi-v7a, release, signed) | DONE | produced by workflow run on commit `fa92a2f`; artifact `zeniq-cyber-studio-android` |
| Cargo tests | NOT DONE | no Rust tests written; native shell has no custom Rust code |
| GitHub Actions CI (web checks) | DONE | `CI (web checks)` passed on GitHub |
| GitHub Actions app builds (`build-apps.yml`) | DONE | Windows + Android jobs passed; artifacts uploaded |
| Install APK on a phone / installer on Windows | NOT DONE | artifacts not downloaded and installed during this work |
| Python modules and pytest | NOT DONE | not included in v1.0.0 (tools are TypeScript/WASM) |

## Phase 5 - Documentation and release records

| Item | Status |
| --- | --- |
| README, ARCHITECTURE, SECURITY, CHANGELOG, TEST_REPORT | DONE |
| TOOL_REGISTRY.json, TOOL_COVERAGE.json | DONE (generated) |
| THIRD_PARTY_NOTICES.md | DONE |
| Dev server smoke check and preview | see TEST_REPORT.md |

## Next steps (recommended)

1. Install Rust 1.77+ and Tauri 2 CLI; run `npm run tauri build`; test NSIS and MSI installers; add Cargo tests for the native shell; record hashes.
2. Add real-sample file tests or browser (Playwright) tests for the 18 unverified tools (EXIF, QR, image LSB, APK, IPA, ELF, Mach-O, WASM, Java class, AVI, PCAP HTTP, etc.).
3. Optional: add Python-based modules if required; they are not part of v1.0.0.
4. Optional: add image bit-plane/spectrogram visualizations in the browser.
