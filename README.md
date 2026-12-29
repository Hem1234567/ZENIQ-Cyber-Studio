# ZENIQ Cyber Studio (ZCS) v1.0.0

Offline-first cybersecurity workstation for Windows. **174 working tools in 28 modules** run locally in the application: encoding, classical and modern crypto, steganography, forensics, archives, network/packet analysis, web security, reverse engineering, decompilers (structure inspectors), mobile packages, OSINT, malware triage, OS artifacts, Linux text tools, wireless/hardware calculators, mathematics, programming utilities, password security, DevSecOps, security operations, blockchain and CTF practice.

No telemetry. No automatic uploads. No shell execution. No hardware access.

## Quick start

```bash
npm install
npm run dev        # http://127.0.0.1:5173
npm run build      # typecheck + production build to dist/
npm test           # 177 automated tests (Vitest + Testing Library + jsdom)
npm run registry:export   # regenerate docs/TOOL_REGISTRY.json and docs/TOOL_COVERAGE.json
```

Open the app, press `Ctrl+K`, type a tool name, paste input or choose a file, and press `Run` (`Ctrl+Enter`). Every tool page has a **Docs** button with what it does, when to use it, input, steps, an example input/output pair, errors and limits.

## Features

- **174 tools / 28 modules / 28 modules populated**, 156 verified by automated tests (89.7%).
- **Registry-driven UI**: tool pages are generated from tool definitions (input, parameters, output, docs, status badges).
- **Themes**: dark (default, `#000000` background, emerald `#10b981` accent), light, system; 6 accent presets + custom color; font size, density, reduced motion, high contrast.
- **Command palette** (`Ctrl+K`), collapsible sidebar with Settings at the bottom, tabs, favorites, history, Tool Manager (enable/disable tools, filter by module/status).
- **Recipe Builder**: chain text tools into saved pipelines and run them on input.
- **Practice Lab**: 8 local CTF challenges with answer checking, hints and progress.
- **Privacy mode**: stops history writes. Settings, favorites, recipes, history and progress stay in this browser profile (localStorage).
- **Safe file handling**: files are read into memory (200 MB load limit); ZIP extraction blocks path traversal, absolute paths, drive letters, encrypted entries and unsupported compression; GZIP/archive limits of 128 MB; nothing is written to disk unless you press Export.

## Security design

- No arbitrary shell execution and no execution of unknown binaries. Parsers only read bytes.
- Tauri shell includes **no** shell, filesystem or HTTP plugins (`core:default` capability only).
- Strict CSP in `src-tauri/tauri.conf.json`.
- No telemetry, no analytics, no network calls from tools.
- External links and online services are not presented as native tools. Reference pages say clearly what needs the internet.

See [SECURITY.md](SECURITY.md).

## Build and installers

- **Web app** (verified in this environment): `npm run build` → `dist/`.
- **Native Windows app** (scaffolded, not built here): `src-tauri/` contains the Tauri 2 configuration, Rust entry point, capability file and icons. Build on a machine with Rust 1.77+ and Tauri CLI: `npm run tauri build` (after `npm install -D @tauri-apps/cli` and `cargo install tauri-cli --version "^2"`).
- **CI**: `.github/workflows/ci.yml` runs typecheck, tests, build and registry export check. `.github/workflows/release.yml` builds NSIS and MSI installers on Windows, creates a CycloneDX SBOM and `SHA256SUMS.txt`.

> **Honest status:** this development environment had no Rust toolchain (`cargo`/`rustc` absent). The Tauri native build, NSIS/MSI installers, Cargo tests and launcher were **not executed**. The React/Vite web application was typechecked, tested and built.

## Documentation

| File | Content |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Code structure, registry, data flow, storage |
| [SECURITY.md](SECURITY.md) | Threat model, permissions, limits, reporting |
| [CHANGELOG.md](CHANGELOG.md) | Version history |
| [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md) | Persistent checklist with real status |
| [TEST_REPORT.md](TEST_REPORT.md) | What was run, results, what was not verified |
| [docs/TOOL_REGISTRY.json](docs/TOOL_REGISTRY.json) | Machine-readable registry of all tools with docs |
| [docs/TOOL_COVERAGE.json](docs/TOOL_COVERAGE.json) | Verification coverage and unverified tool list |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Library licenses |

## Tool modules (module number · name · tools)

| # | Module | Tools | # | Module | Tools |
| --- | --- | --- | --- | --- | --- |
| 01 | Universal Toolkit | 5 | 15 | Language Decompilers | 4 |
| 02 | Esoteric Languages | 4 | 16 | Mobile App Analysis | 3 |
| 03 | Encoding & Decoding | 30 | 17 | OSINT & Verification | 7 |
| 04 | Classical Cryptography | 9 | 18 | Malware Analysis | 3 |
| 05 | Modern Cryptography | 8 | 19 | OS Forensics | 3 |
| 06 | Image Steganography | 5 | 20 | Linux Utilities | 6 |
| 07 | Audio Steganography | 4 | 21 | Wireless & Hardware | 6 |
| 08 | Video Analysis | 3 | 22 | Mathematics & Puzzles | 6 |
| 09 | Digital Forensics | 7 | 23 | Programming Utilities | 8 |
| 10 | Document Forensics | 6 | 24 | Password Security | 5 |
| 11 | Archives & Compression | 4 | 25 | Cloud & DevSecOps | 5 |
| 12 | Network & Packet Analysis | 7 | 26 | Security Operations | 4 |
| 13 | Web & API Security | 7 | 27 | Blockchain Analysis | 5 |
| 14 | Reverse Engineering | 6 | 28 | Practice & Education | 4 |

(The exact per-module counts are in `docs/TOOL_REGISTRY.json`; run `npm run registry:export` after changing tools.)

## Known limits (not included)

Live scanning/capture, packet injection, Wi-Fi/Bluetooth/SDR/RFID hardware access, external binary launchers, malware detonation, full decompilers, full YARA (simple subset only), PCAPNG parsing, PKCS#12/X.509 certificate parsing, image bit-plane/canvas tools outside a browser, and online reputation/threat-intel lookups. Tools with these limits state them in their Docs and show clear errors.

## License

Project code: provided as-is for the ZENIQ Cyber Studio project. Bundled libraries keep their own licenses; see THIRD_PARTY_NOTICES.md.
