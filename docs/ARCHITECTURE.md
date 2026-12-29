# Architecture

## Overview

ZENIQ Cyber Studio (ZCS) is a registry-driven single-page application:

```
src/
  registry/         tool metadata types, 28 category definitions, helpers, registry index, coverage rule
  lib/              pure helpers: codecs, analysis (entropy/magic/strings), binary readers, PE/ELF/Mach-O/WASM
                    parsers, WAV/DTMF, PCAP parser, ZIP/GZIP directory reader, result byte store
  modules/<id>/     one file per module, each exports an array of ToolDef objects
  stores/app.ts     Zustand store with persist (settings, tabs, history, favorites, recipes, progress)
  components/       App shell: Sidebar, TopBar, CommandPalette, ToolPage, Dashboard, SettingsPage,
                    ToolManager, RecipesPage, PracticePage, DocsPage, AboutPage, HistoryPage, FavoritesPage
  App.tsx           shell, theme application, keyboard shortcuts, hash deep links
  index.css         Tailwind v4 import + theme CSS variables and utility classes
src-tauri/          Tauri 2 scaffold (Cargo.toml, build.rs, src/main.rs, src/lib.rs, tauri.conf.json,
                    capabilities/default.json, icons) - not compiled in the authoring environment
tests/              Vitest suites: registry (examples + integrity), core (libs + tools + file samples), ui (RTL)
scripts/            export-registry.ts, apply-examples.mjs (docs helper), make_icons.py
docs/               TOOL_REGISTRY.json, TOOL_COVERAGE.json, ARCHITECTURE.md
.github/workflows/  ci.yml (checks), release.yml (NSIS/MSI + SBOM + checksums)
```

## Tool registry

Every tool is a `ToolDef` (`src/registry/types.ts`):

- identity: `id`, `name`, `altNames`, `category`, `subcategory`, `keywords`, `description`
- I/O: `input` (`text` | `file` | `none`), `output` (`text` | `bytes` | `none`), `accept`
- configuration: `params` (`text`, `number`, `textarea`, `select`, `checkbox`)
- facts: `engine`, `status`, `offline`, `verified`, `resourceLimits`
- docs: `what`, `when`, `input`, `steps`, `exampleInput`, `exampleOutput`, `errors`, `limitations`, `related`
- implementation: `run(ctx)` returning `{ output, bytes?, meta? }` synchronously or as a Promise

`src/registry/index.ts` aggregates all module arrays, rejects duplicate IDs at import time, and derives the
`verified` flag from automated test coverage:

- `exampleTested(tool)`: non-file tool with a fixed `exampleOutput` that does not start with `(`. The registry test runs the example and compares output exactly.
- `EXTRA_TESTED`: tools covered by dedicated tests (bcrypt, AES, synthetic file-sample tests for 26 file tools).
- Everything else is shown as **Implemented, not verified** (random generators, browser-canvas tools, and tools needing real samples such as EXIF, APK/IPA, ELF/Mach-O/WASM).

`TOOLS_BY_CATEGORY` and `ALL_TOOLS` are the aggregated lists. Search (`searchTools`) is a weighted term match over name, alt names, id, keywords, description and module name.

## UI data flow

1. `useApp.openTool(id)` creates or focuses a tab (`Tab` holds `inputText`, `params`, `fileName`, `outputText`, `outputMeta`, `error`).
2. `ToolPage` renders input controls, parameter fields, Run/Cancel, Copy/Export and a Docs panel from the `ToolDef`.
3. Run builds a `ToolContext` (`text`, `bytes`, `fileName`, `params`), calls `tool.run`, and renders output or a categorized error with a fix hint (`ToolError`).
4. File bytes are kept in a module-level `Map` keyed by tab id (never persisted). Result bytes for export are kept in `lib/resultStore.ts`.
5. History writes only when privacy mode is off. Persisted state (settings, tabs, history, favorites, disabled tools, recipes, solved challenges) is stored under `zeniq-cyber-studio-v1` in localStorage.

## Error model

Tools throw `ToolError(message, category, hint)`. The UI shows category + message and a "How to fix" hint. Generic errors show "Unexpected error" with the message.

## Security boundaries

- No `eval` / `new Function` on user input. The calculator uses a recursive-descent parser. (The YARA subset evaluates only a sanitized boolean expression of `true`/`false` tokens after validation against `^[\s()!&|truefals]*$`.)
- Archive handling reads the ZIP central directory without decompression; extraction is limited to one safe, unencrypted, Stored/Deflate entry, max 128 MB, with path traversal/absolute/drive-letter blocking.
- Limits: 200 MB file load, 50 MB text load, 8 MB strings scan, 16 MB EVTX scan, 5000 PCAP packets, 100,000 ZIP entries, 40 MP image canvas limit, Brainfuck 2,000,000 steps, KDF iteration caps.

## Native shell (Tauri 2)

`src-tauri/` hosts the same `dist/` bundle in a WebView2 window. No plugins are enabled besides `core:default`, so the frontend cannot run commands or read/write files through the shell. Tauri was not compiled in this environment (no Rust toolchain); the workflow `release.yml` builds NSIS + MSI on Windows runners.

## Build artefacts

`npm run build` produces `dist/` (hashed assets). `npm run registry:export` writes the two JSON documents in `docs/`. `release.yml` uploads installers, `SHA256SUMS.txt` and `sbom.cdx.json`.
