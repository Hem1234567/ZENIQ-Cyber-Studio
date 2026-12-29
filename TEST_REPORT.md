# Test Report

Date: 2026-12-29 (UTC). Environment: Windows, Git Bash, Node v24.20.0, npm 12.2.3, Python 3.10.11. Rust toolchain: **not installed**.

## Commands executed and results

| Command | Result | Detail |
| --- | --- | --- |
| `npm run typecheck` | PASS | `tsc --noEmit`, no errors |
| `npm test` | PASS | 3 test files, 177 tests passed, 0 failed (~9 s) |
| `npm run build` | PASS | `tsc --noEmit && vite build`; 1715 modules; main bundle 676 KB (225 KB gzip) + lazy chunks |
| `npm run registry:export` | PASS | 174 tools exported, 156 verified (89.7%), 28/28 modules |
| `npm run dev` | see below | Vite dev server started on 127.0.0.1 and previewed |

## Test suites

### tests/registry.test.ts

- Registry integrity: 28 categories, every category populated, unique IDs, complete docs and metadata, no external-only tools, search by name/keyword/alt name, reference tools.
- Documented examples: for every non-file tool with a fixed example output, run `exampleInput` with default parameters and compare `output` with `exampleOutput` exactly. This covers 120+ tools.

### tests/core.test.ts (47 tests)

- Codecs: hex, base64, base32, base58, Base58Check checksum failure, base45 (RFC 9285 vector), Ascii85, Base85, Base91 round trips, Punycode, SHA-256 sync vector.
- Analysis helpers: entropy, magic detection, ASCII + UTF-16LE strings at any offset.
- Classical ciphers: Caesar, Vigenère (known vector LEMON/ATTACKATDAWN -> LXFOPVEFRNHR), Affine, Rail Fence, invalid-key errors.
- Esolangs: Brainfuck "Hello World!", syntax error, step limit, input echo; Ook -> Brainfuck mapping; Deadfish.
- Modern crypto: SHA-256/SHA3-256/MD5/CRC32 vectors, HMAC-SHA-256 published vector, PBKDF2-HMAC-SHA256 vector (120fb6cf...), bcrypt hash + verify + mismatch, TOTP RFC 6238 vector (94287082 at time 59), AES-256-GCM encrypt/decrypt round trip and wrong-password rejection.
- Mathematics: safe expression parser (precedence, implicit multiplication, factorial, division by zero, rejected code injection), Roman numerals, number theory (factorization, totient, next/previous prime), GCD/LCM, modular exponentiation and inverse, statistics.
- Web security: JWT claims and `alg: none` warning, JSON format/minify, YAML/JSON conversion, CSP findings, security headers, cookie flags, URL flags.
- Network: IPv4 header, TCP header, DNS query decode, CIDR calculator, port lookup, synthetic PCAP parse (DNS/UDP) and summary.
- Audio: WAV header parse, LSB embed/extract round trip with sample difference below 1 LSB and error on unheadered audio, DTMF decoding of digits 1-5-9 via Goertzel.
- Binary: synthetic PE32+ parse (machine x64, section, subsystem), ZIP directory listing and unsafe-path detection, PNG chunk parse and dimensions, YARA subset matching (hex + text + nocase + "all of them"), IOC extraction, password generator/strength, Bitcoin Bech32 + Base58Check validation with invalid-checksum rejection.
- File-based tool runs with synthetic samples: file-identify, file-hash, strings-extract, png-chunks, image-info, zip-list, zip-extract (safe success + traversal block), gzip-inspect, archive-format-identify, pcap-analyze, pe-analyze, pe-security-report, yara-lite, wav-info, wav-lsb-extract, dtmf-decode, pdf-analyzer, pdf-metadata, ooxml-inspect, ooxml-text-extract, mp4-inspect, video-container-identify, pyc-inspect, firmware-identify, evtx-strings, suspicious-strings, mobile-package-identify.
- CTF: every one of the 8 challenges accepts its answer and rejects a wrong flag.
- Registry stats: 174 tools, verified > 60, 28/28 modules populated.

### tests/ui.test.tsx (5 tests, Testing Library + jsdom)

- Dashboard renders with registry stats.
- Sidebar search opens Base64 Encode, Example loads input, Run produces `SGVsbG8sIFpFTklRIQ==`.
- Ctrl+K opens the command palette and finds ROT13.
- Privacy mode blocks history writes; off mode allows them.
- Favorites toggle works.

## GitHub Actions builds (verified)

Workflow `Build Windows and Android apps` (`.github/workflows/build-apps.yml`), run `52485931124` on commit `fa92a2f`:

| Job | Result | Produced |
| --- | --- | --- |
| Windows app (NSIS + MSI installers), `windows-latest` | PASS | Artifact `zeniq-cyber-studio-windows` (3,177,183 bytes): NSIS setup `.exe`, `.msi`, `SHA256SUMS-windows.txt` |
| Android app (APK), `ubuntu-latest` | PASS | Artifact `zeniq-cyber-studio-android` (9,283,774 bytes): `ZENIQ-Cyber-Studio-1.0.0-android.apk` (9,071,920 bytes, release, signed with CI keystore, arm64-v8a + armeabi-v7a), `app-universal-release.apk`, `SHA256SUMS-android.txt` |

First CI attempt failed because Timestamp Converter printed local time (different on the Ubuntu runner). Output now uses UTC only; tests pass under `TZ=America/New_York` and `TZ=Asia/Kolkata` and on the runner.

## Not verified (honest gaps)

| Area | Status | Reason |
| --- | --- | --- |
| Local Tauri build and Cargo tests | NOT RUN locally | Rust/Cargo not installed on the authoring machine; builds passed only on GitHub Actions runners |
| Installing the Windows installer on a Windows PC | NOT RUN | Artifact produced by CI; not downloaded and installed during this work |
| Installing and opening the APK on an Android phone or emulator | NOT RUN | Artifact produced by CI; not installed during this work |
| Browser canvas tools: QR decode, image LSB extract | Implemented, not verified | jsdom has no canvas/Image decoding |
| EXIF reader | Implemented, not verified | No real EXIF sample in the test suite |
| ELF, Mach-O, WebAssembly, Java class, AVI, APK, IPA, PCAP HTTP extract | Implemented, not verified at tool level | Parsers exist; no synthetic end-to-end tool test or sample file |
| Random generators (UUID, password, passphrase, PIN, UUID v7) | Implemented, not verified by fixed example | Output is random by design; formatting checked only in code review and partial unit tests (password generator length/charset) |
| 802.11 frame decoder | Example-verified only | One synthetic beacon frame; no real capture test |
| Python modules / pytest | Not included | v1.0.0 has no Python code |
| CI workflows | Not executed on GitHub | Files are included; local equivalents (typecheck/test/build/export) passed |

## Coverage snapshot (from docs/TOOL_COVERAGE.json)

- Tools: 174
- Verified: 156 (89.7%)
- Implemented, not verified: 18
- Modules populated: 28 / 28
- Engines: typescript 155, wasm 9, embedded 2, reference 8
- Statuses: native 174 (no external-launcher, online-only, hardware-required or commercial entries; limits are described in each tool's Docs)
