/** In-memory store for tool result bytes (for export), keyed by tab id. Never persisted. */
const resultBytes = new Map<string, Uint8Array>();
export function setResultBytes(tabId: string, bytes: Uint8Array | undefined): void {
  if (bytes) resultBytes.set(tabId, bytes); else resultBytes.delete(tabId);
}
export function getResultBytes(tabId: string): Uint8Array | undefined { return resultBytes.get(tabId); }
