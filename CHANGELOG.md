# Changelog

All notable changes to ZENIQ Cyber Studio are recorded here. Format follows Keep a Changelog; versions use SemVer.

## [1.0.0] - 2026-12-29

### Added

- Registry-driven application shell (React 18, TypeScript, Vite 6, Tailwind CSS v4, Zustand).
- 174 local tools across 28 modules, all marked `native` and `offline`:
  - Universal Toolkit: Multi Decoder, Format Identifier, Byte Inspector, Recipe Builder page, Hash All.
  - Esoteric Languages: Brainfuck, Ook!, Deadfish interpreters, reference page.
  - Encoding: base64/32/32hex/16/58/58check/62/36/45/85/ascii85/91, URL, Punycode, Unicode escapes, HTML entities, number base converter, Morse, A1Z26, NATO, Braille, text transforms, statistics.
  - Classical Crypto: Caesar, ROT13, brute force, Vigenère, Kasiski/IC, Affine, Rail Fence, Bacon, frequency analysis.
  - Modern Crypto: hash (12 algorithms via hash-wasm), HMAC, PBKDF2/bcrypt/scrypt/Argon2id, AES-256-GCM encrypt/decrypt, TOTP, hash identifier, key/nonce decoder.
  - Image Stego: PNG chunks, image info, EXIF, QR decode, LSB extract.
  - Audio Stego: WAV inspector, WAV LSB extract, DTMF decoder, scope notes.
  - Video Analysis: MP4 box tree, AVI inspector, container identifier.
  - Digital Forensics: file identifier, hex dump, strings, entropy, file hash, signature database, hash compare.
  - Document Forensics: PDF security analyzer and metadata, OOXML inspector and text extractor, EML header analyzer, link extractor.
  - Archives: ZIP inspector, one-entry safe extract, GZIP inspect, archive format identifier.
  - Network: PCAP analyzer, PCAP HTTP extractor, IPv4/TCP/UDP/DNS decoders, CIDR calculator, port reference.
  - Web Security: JWT decoder, JSON formatter/minifier, JSON/YAML converter, HTTP security headers, CSP analyzer, cookie analyzer, URL analyzer.
  - Reverse Engineering: PE analyzer and security check, ELF, Mach-O, WebAssembly, entropy map.
  - Decompilers: Java class inspector, PYC header inspector, binary strings preview, reference.
  - Mobile: APK inspector, IPA inspector, package identifier.
  - OSINT: IOC extractor, defang/refang, email analyzer, IP validator, reference.
  - Malware: YARA subset matcher, suspicious string scanner, script obfuscation analyzer.
  - OS Forensics: EVTX string extractor, auth.log analyzer, Windows Event XML analyzer.
  - Linux Utilities: grep, sed-like replace, sort/uniq, cut, awk-like fields, wc.
  - Wireless & Hardware: Wi-Fi channel/frequency converter, dBm converter, MAC analyzer, 802.11 frame decoder, firmware signature scan, reference.
  - Mathematics: expression calculator, number theory, GCD/LCM/modular inverse, modular arithmetic, statistics, Roman numerals.
  - Programming: regex tester, cron explainer, timestamp converter, UUID v4/v7 generator and inspector, CSV/JSON converter, color converter, line diff.
  - Password Security: password generator, passphrase generator, strength analyzer, PIN generator, bcrypt hash/verify.
  - DevSecOps: secret scanner, Dockerfile linter, Kubernetes YAML check, .env auditor, offline lockfile audit.
  - Security Operations: syslog analyzer, web access log analyzer, IOC matcher, timeline builder.
  - Blockchain: Bitcoin address validator (Base58Check, Bech32, Bech32m), Ethereum EIP-55 inspector, wei converter, address format identifier, scope notes.
  - Practice: 8 CTF challenges, decode advisor, cheat sheet, topic index.
- UI: dark default theme (`#000000` / emerald `#10b981`), light and system themes, accent presets, font size, density, reduced motion, high contrast; sidebar with Settings at the bottom; tabs; command palette (`Ctrl+K`); Tool Manager with enable/disable; favorites; history; privacy mode; Export (text/bytes); categorized errors with fix hints.
- Tauri 2 scaffold under `src-tauri/` with strict CSP and minimal capability, plus generated icons.
- GitHub Actions: `ci.yml` (typecheck, tests, build, registry check) and `build-apps.yml` (Windows NSIS/MSI installers and Android APK on every push to `main`, manual dispatch, and release attachment on `v*` tags). Android build uses JDK 21, Android SDK, NDK r27d, Rust Android targets, `tauri android init`, and a signing patch script (`scripts/patch-android-signing.mjs`).
- Timestamp Converter output now uses UTC on every line so results are identical on all machines and time zones.
- Documentation: README, ARCHITECTURE, SECURITY, DEVELOPMENT_PLAN, TEST_REPORT, TOOL_REGISTRY.json, TOOL_COVERAGE.json, THIRD_PARTY_NOTICES.md.
- Tests: 177 tests in Vitest (registry integrity, documented examples, codec/cipher/math/crypto vectors, synthetic file samples, React UI smoke tests).

### Verified on GitHub Actions

- `Build Windows and Android apps` workflow (run on commit `fa92a2f`): Windows job passed and produced NSIS setup `.exe`, `.msi` and `SHA256SUMS-windows.txt`; Android job passed and produced a signed universal release APK (arm64-v8a + armeabi-v7a) and `SHA256SUMS-android.txt`.
- `CI (web checks)` workflow passed on the latest commit.

### Not verified in this release

- Local Tauri native build and Cargo tests were not run (no Rust toolchain on the authoring machine); the builds were verified only on GitHub Actions runners.
- Android APK was not installed or opened on a real Android phone or emulator, and the Windows installer was not installed on a Windows machine during this work.
- Browser-canvas tools (QR decode, image LSB) and tools needing real sample files (EXIF, APK/IPA, ELF/Mach-O/WASM, Java class, AVI, PCAP HTTP) are labeled "Implemented, not verified".
- No Python modules are included in this release (the earlier plan mentioned Python; all tools are TypeScript/WASM).
