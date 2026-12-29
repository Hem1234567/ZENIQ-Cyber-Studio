import type { CategoryId, ToolDef, ToolParam, ToolRun, Engine, ToolStatus } from './types';

export interface TextToolOptions {
  id: string;
  name: string;
  category: CategoryId;
  subcategory?: string;
  description: string;
  keywords?: string[];
  altNames?: string[];
  params?: ToolParam[];
  run: ToolRun;
  what: string;
  when: string;
  input?: string;
  steps?: string[];
  exampleInput: string;
  exampleOutput: string;
  errors?: string;
  limitations?: string;
  related?: string[];
  engine?: Engine;
  status?: ToolStatus;
  offline?: boolean;
  verified?: boolean;
  resourceLimits?: string;
  accept?: string[];
  fileInput?: boolean;
  outputType?: 'text' | 'bytes';
}

/** Build a text-based native tool with complete documentation fields. */
export function textTool(o: TextToolOptions): ToolDef {
  const params = o.params ?? [];
  const paramList = params.length
    ? params.map((p) => `${p.label} (default: ${String(p.default)})${p.help ? ' - ' + p.help : ''}`).join('; ')
    : 'None required.';
  return {
    id: o.id,
    name: o.name,
    altNames: o.altNames,
    category: o.category,
    subcategory: o.subcategory,
    description: o.description,
    keywords: o.keywords ?? [],
    input: o.fileInput ? 'file' : 'text',
    output: o.outputType ?? 'text',
    accept: o.accept,
    params,
    engine: o.engine ?? 'typescript',
    status: o.status ?? 'native',
    offline: o.offline ?? true,
    verified: o.verified ?? false,
    resourceLimits: o.resourceLimits ?? 'Input limited by browser memory; typical text inputs under 10 MB.',
    docs: {
      what: o.what,
      when: o.when,
      input: o.input ?? 'Text in the Input panel. The tool reads it as UTF-8 text.',
      steps: o.steps ?? [
        'Paste or type the input in the Input panel, or load a file.',
        'Set the parameters in the Configuration panel if the tool shows any.',
        'Press Run (or Ctrl+Enter).',
        'Read the result in the Output panel. Use Copy or Export to keep it.',
      ],
      exampleInput: o.exampleInput,
      exampleOutput: o.exampleOutput,
      errors: o.errors,
      limitations: o.limitations ?? 'Runs fully offline in the local application. No data leaves this computer.',
      related: o.related,
    },
    run: o.run,
  };
}

export function pText(id: string, label: string, def = '', help?: string, placeholder?: string): ToolParam {
  return { id, label, type: 'text', default: def, help, placeholder };
}
export function pNum(id: string, label: string, def: number, help?: string): ToolParam {
  return { id, label, type: 'number', default: def, help };
}
export function pSel(id: string, label: string, def: string, options: { value: string; label: string }[], help?: string): ToolParam {
  return { id, label, type: 'select', default: def, options, help };
}
export function pBool(id: string, label: string, def = false, help?: string): ToolParam {
  return { id, label, type: 'checkbox', default: def, help };
}
export function pArea(id: string, label: string, def = '', help?: string): ToolParam {
  return { id, label, type: 'textarea', default: def, help };
}
