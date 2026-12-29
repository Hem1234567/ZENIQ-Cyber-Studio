import React from 'react';
import { BookOpen } from 'lucide-react';
import { registryStats, CATEGORIES, TOOLS_BY_CATEGORY } from '../registry';

export default function DocsPage() {
  const stats = registryStats();
  return (
    <div className="p-4 max-w-4xl mx-auto prose-invert" style={{ lineHeight: 1.6 }}>
      <h1 className="text-xl font-semibold mb-2 flex items-center gap-2"><BookOpen size={20} className="z-accent" /> Documentation</h1>

      <Section title="What is ZENIQ Cyber Studio?">
        <p>ZENIQ Cyber Studio (ZCS) is an offline-first security toolkit with {stats.total} tools across {stats.categories} modules. It runs as a desktop-style web application (React + TypeScript + Vite) and has a Tauri 2 scaffold for a native Windows build. All tools work on data you provide. No tool sends data to the network.</p>
      </Section>

      <Section title="Quick start">
        <ol className="list-decimal pl-5 space-y-1">
          <li>Open the Dashboard and pick a module, or press <Kbd>Ctrl</Kbd> + <Kbd>K</Kbd> and type a tool name.</li>
          <li>Paste text or choose a file in the Input panel.</li>
          <li>Set options in the Configuration panel.</li>
          <li>Press <Kbd>Run</Kbd> (or <Kbd>Ctrl</Kbd> + <Kbd>Enter</Kbd>).</li>
          <li>Read the Output panel. Use Copy or Export to keep the result. Open Docs on the tool page for details, examples and limits.</li>
        </ol>
      </Section>

      <Section title="Keyboard shortcuts">
        <ul className="list-disc pl-5">
          <li><Kbd>Ctrl</Kbd> + <Kbd>K</Kbd>: open the command palette (search tools and pages).</li>
          <li><Kbd>Ctrl</Kbd> + <Kbd>Enter</Kbd> (in the Input panel): run the current tool.</li>
          <li><Kbd>Esc</Kbd>: close the command palette.</li>
          <li>Arrow keys + <Kbd>Enter</Kbd> in the palette: move and open a result.</li>
        </ul>
      </Section>

      <Section title="Tool status and verification">
        <p>Each tool shows its engine, status and verification state:</p>
        <ul className="list-disc pl-5">
          <li><strong>Verified</strong>: an automated test runs the documented example and compares the output, or a dedicated unit test covers the core logic.</li>
          <li><strong>Implemented, not verified</strong>: the tool is built and works in the app, but needs a browser or a real file to test (for example canvas-based image tools), or it is covered only by manual checks so far.</li>
          <li>Engines: typescript (in-app code), wasm (WebAssembly libraries such as hash-wasm), embedded (bundled library such as exifr/jsQR), reference (local text reference), and future external integrators.</li>
        </ul>
        <p>Registry totals: {stats.total} tools, {stats.verified} verified, {stats.offline} offline, {stats.fileTools} file-based tools.</p>
      </Section>

      <Section title="Files and safety">
        <ul className="list-disc pl-5">
          <li>Files are read into memory in this browser tab. Large files are capped: 200 MB load limit, 8 MB strings scan, 128 MB archive and GZIP decompression limits.</li>
          <li>ZIP extraction blocks path traversal ("..", absolute paths, drive letters), encrypted entries and unsupported compression. Nothing is written to disk unless you press Export.</li>
          <li>ZENIQ Cyber Studio never executes files, scripts, macros or binaries. Analysis tools parse bytes only.</li>
          <li>Privacy mode disables the local history. Settings, favorites, recipes and history live in this browser profile (localStorage). They are not uploaded.</li>
        </ul>
      </Section>

      <Section title="Modules">
        <div className="grid sm:grid-cols-2 gap-2">
          {CATEGORIES.map((c) => (
            <div key={c.id} className="p-2 rounded" style={{ border: '1px solid var(--z-border)' }}>
              <div className="text-sm font-medium"><span className="z-mono z-accent">{c.module}</span> {c.name} <span className="z-muted">({TOOLS_BY_CATEGORY[c.id].length})</span></div>
              <div className="z-muted text-xs">{c.description}</div>
            </div>
          ))}
        </div>
      </Section>

      <Section title="Limits and honest scope">
        <p>ZCS does not include: live network scanning, packet capture, external binary execution, malware detonation, full decompilers, full YARA, PCAPNG parsing, and online threat-intelligence lookups. Tools that need these show clear limits. For those tasks use dedicated offline tools on your computer. The native Windows installer (Tauri) is scaffolded but was not built or tested in this environment.</p>
      </Section>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return <section className="mb-4"><h2 className="text-base font-semibold mb-1 mt-4">{title}</h2><div className="text-sm">{children}</div></section>;
}
function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="z-bg3 z-mono px-1 py-0.5 rounded" style={{ border: '1px solid var(--z-border)', fontSize: '0.85em' }}>{children}</kbd>;
}
