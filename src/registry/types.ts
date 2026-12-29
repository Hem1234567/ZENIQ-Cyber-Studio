export type CategoryId =
  | 'universal-toolkit'
  | 'esolangs'
  | 'encoding'
  | 'classical-crypto'
  | 'modern-crypto'
  | 'image-stego'
  | 'audio-stego'
  | 'video-analysis'
  | 'digital-forensics'
  | 'document-forensics'
  | 'archives'
  | 'network-analysis'
  | 'web-security'
  | 'reverse-engineering'
  | 'decompilers'
  | 'mobile-analysis'
  | 'osint'
  | 'malware-analysis'
  | 'os-forensics'
  | 'linux-utilities'
  | 'wireless-hardware'
  | 'mathematics'
  | 'programming'
  | 'password-security'
  | 'devsecops'
  | 'security-operations'
  | 'blockchain'
  | 'ctf-practice';

export type Engine = 'typescript' | 'wasm' | 'rust' | 'python' | 'embedded' | 'external' | 'reference' | 'hardware';

export type ToolStatus =
  | 'native'
  | 'embedded'
  | 'external-integration'
  | 'external-launcher'
  | 'online-reference'
  | 'hardware-required'
  | 'unsupported-platform'
  | 'commercial-license'
  | 'legacy'
  | 'under-development';

export type ParamType = 'text' | 'number' | 'textarea' | 'select' | 'checkbox';

export interface ToolParam {
  id: string;
  label: string;
  type: ParamType;
  default: string | number | boolean;
  options?: { value: string; label: string }[];
  help?: string;
  placeholder?: string;
}

export interface ToolContext {
  text: string;
  bytes?: Uint8Array;
  fileName?: string;
  params: Record<string, any>;
  signal?: AbortSignal;
  onProgress?: (percent: number) => void;
}

export interface ToolOutput {
  output: string;
  bytes?: Uint8Array;
  meta?: Record<string, string>;
}

export type ToolRun = (ctx: ToolContext) => ToolOutput | Promise<ToolOutput>;

export interface ToolDocs {
  what: string;
  when: string;
  input: string;
  steps: string[];
  exampleInput: string;
  exampleOutput: string;
  errors?: string;
  limitations?: string;
  related?: string[];
}

export interface ToolDef {
  id: string;
  name: string;
  altNames?: string[];
  category: CategoryId;
  subcategory?: string;
  description: string;
  keywords: string[];
  input: 'text' | 'file' | 'none';
  output: 'text' | 'bytes' | 'none';
  accept?: string[];
  params?: ToolParam[];
  engine: Engine;
  status: ToolStatus;
  offline: boolean;
  verified: boolean;
  resourceLimits?: string;
  docs: ToolDocs;
  run: ToolRun;
}

export interface CategoryDef {
  id: CategoryId;
  module: string;
  name: string;
  description: string;
}

/** Error with a user-facing category and correction hint. */
export class ToolError extends Error {
  category: string;
  hint?: string;
  constructor(message: string, category = 'Processing error', hint?: string) {
    super(message);
    this.name = 'ToolError';
    this.category = category;
    this.hint = hint;
  }
}

export function requireText(ctx: ToolContext, label = 'Input'): string {
  if (!ctx.text || ctx.text.trim() === '') {
    throw new ToolError(`${label} is empty.`, 'Empty input', 'Paste text or load a file first.');
  }
  return ctx.text;
}

export function requireFile(ctx: ToolContext, label = 'File'): { bytes: Uint8Array; name: string } {
  if (!ctx.bytes || ctx.bytes.length === 0) {
    throw new ToolError(`${label} is missing or empty.`, 'Missing file', 'Choose a file in the Input panel.');
  }
  return { bytes: ctx.bytes, name: ctx.fileName || 'unnamed' };
}
