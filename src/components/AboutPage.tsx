import React from 'react';
import { Info, ShieldCheck } from 'lucide-react';
import { registryStats, CATEGORIES } from '../registry';
import { CHALLENGES } from '../modules/ctf-practice';

export default function AboutPage() {
  const stats = registryStats();
  return (
    <div className="p-4 max-w-3xl mx-auto" style={{ lineHeight: 1.6 }}>
      <h1 className="text-xl font-semibold mb-2 flex items-center gap-2"><Info size={20} className="z-accent" /> About ZENIQ Cyber Studio</h1>
      <div className="z-card p-4 text-sm space-y-2">
        <div><strong>Name:</strong> ZENIQ Cyber Studio (ZCS)</div>
        <div><strong>Version:</strong> 1.0.0</div>
        <div><strong>Type:</strong> Offline-first Windows cybersecurity desktop application (Tauri 2 + Rust scaffold, React + TypeScript + Vite + Tailwind + Zustand frontend)</div>
        <div><strong>Tools:</strong> {stats.total} tools in {stats.categories} modules, {stats.verified} verified, {stats.fileTools} file tools, {CHALLENGES.length} practice challenges</div>
        <div><strong>Libraries:</strong> hash-wasm (hashes, HMAC, KDF), fflate (ZIP/GZIP), exifr (EXIF), jsQR (QR), yaml, zustand, lucide-react, Monaco Editor (bundled, lazy loaded for the code view), Tailwind CSS v4</div>
        <div><strong>Data:</strong> Settings, favorites, recipes and history are stored in localStorage on this computer. No telemetry. No analytics. No network requests from tools.</div>
        <div><strong>Privacy mode:</strong> disables history writing. Open tabs keep data in memory until closed.</div>
        <div><strong>External tools:</strong> none required or invoked. Optional external tools (such as ExifTool) are not integrated.</div>
        <div><strong>Native build status:</strong> the Tauri 2 configuration and Rust entry point are included under src-tauri, but the native build and installers (NSIS/MSI) were not built in this environment (no Rust toolchain). The web application build is the verified artifact.</div>
        <div><strong>License:</strong> project code is provided as-is for the ZENIQ Cyber Studio project; bundled third-party libraries keep their own licenses (see THIRD_PARTY_NOTICES.md).</div>
      </div>
      <div className="mt-3 z-card p-4 text-sm">
        <div className="font-semibold flex items-center gap-2 mb-1"><ShieldCheck size={15} className="z-accent" /> Safe use</div>
        <p>Use these tools only on systems and data you own or have written permission to test. Static analysis tools do not run samples. Always verify important findings with a second method.</p>
        <p className="z-muted mt-2">Module list: {CATEGORIES.map((c) => c.name).join(', ')}.</p>
      </div>
    </div>
  );
}
