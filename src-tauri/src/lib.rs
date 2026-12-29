//! ZENIQ Cyber Studio native shell (Tauri 2).
//!
//! Security model:
//! - No shell plugin, no filesystem plugin and no HTTP plugin are enabled.
//! - Tools run in the bundled frontend (TypeScript/WASM). The Rust side only hosts the webview.
//! - The content security policy is set in tauri.conf.json.
//!
//! NOTE: this native shell was not compiled or tested in the authoring environment because
//! the Rust toolchain was not installed. See docs/TEST_REPORT.md.

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running ZENIQ Cyber Studio");
}
