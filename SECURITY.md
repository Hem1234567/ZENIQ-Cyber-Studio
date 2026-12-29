# Security Policy

## Security model

ZENIQ Cyber Studio (ZCS) is an offline analysis toolkit. It reads data that you paste or choose, and it never sends data over a network.

- **No shell execution**: tools never start processes or run commands.
- **No binary execution**: samples, scripts, macros and documents are parsed as bytes only. Nothing is detonated.
- **No network calls**: no tool uses `fetch`, `XMLHttpRequest`, WebSocket or remote URLs. Libraries are bundled locally.
- **No telemetry**: no analytics, crash reporting or update checks.
- **Least privilege in the native shell**: the Tauri configuration enables only `core:default`. The shell, filesystem, HTTP and process plugins are not included. The CSP restricts scripts to the app bundle (`'self' 'wasm-unsafe-eval'` for hash-wasm) and blocks remote connections.
- **Local storage only**: settings, favorites, recipes, history and practice progress are stored in the browser profile (localStorage). Privacy mode disables history writes.

## Resource limits

| Area | Limit |
| --- | --- |
| File load | 200 MB |
| Text file load | 50 MB |
| Strings extractor | first 8 MB, 5000 strings shown |
| EVTX string scan | first 16 MB |
| ZIP directory | 100,000 entries, no decompression |
| ZIP extract | one entry, Stored/Deflate only, max 128 MB, encrypted refused |
| GZIP decompress | 128 MB |
| PCAP | classic PCAP only, 5000 packets, packet capture length max 262,144 bytes |
| Brainfuck | 2,000,000 steps, 1,000,000 output characters |
| KDF | PBKDF2 max 2,000,000 iterations, bcrypt cost capped 4-14 |
| Image canvas | 40 megapixels |
| Regex tester | 5000 matches |
| Diff | about 2000 x 2000 lines |

Limits return clear errors instead of failing silently or exhausting memory.

## Archive safety

- `zip-list` reads only the central directory.
- `zip-extract` refuses entries whose names contain `..`, start with `/` or a drive letter, or contain NUL. It refuses encrypted entries, unknown compression methods, directories and entries over the size limit. Nothing is written to disk unless the user presses Export.
- `gzip-inspect` inflates into a fixed 128 MB buffer and reports corrupt streams.

## Input validation and errors

Tools validate input and return `ToolError` with a category and a fix hint (for example invalid hex, wrong file signature, unsupported format, missing parameter). Invalid expressions in the calculator are rejected by the parser, not evaluated.

## Data handling advice

- Use Privacy mode for sensitive material. Open tabs keep data in memory until closed.
- Do not store real private keys, seed phrases or production secrets in tool inputs. The Blockchain module never creates wallets or keys.
- This tool is for authorized testing and education only. Test systems you own or have written permission to test.

## Reporting a vulnerability

Report security issues to the project maintainers privately (for example through the repository's private security advisory channel). Include steps to reproduce and the affected tool ID. Do not attach live malware; use a sample hash or a benign test file.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | yes |

## Known limitations

Static analysis can miss malicious content and can produce false positives. Signatures and keyword heuristics are hints, not proof. The native Tauri build was not tested in the authoring environment; verify installer signatures and hashes before distribution.
