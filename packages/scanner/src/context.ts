import type { ProjectIndex } from './project-map.js';

export interface ContextOptions {
  /** Hard cap on the returned text (characters). Default 6000. */
  readonly maxChars?: number;
  /** Callers and callees shown at most this many each. Default 4. */
  readonly fanOut?: number;
}

export interface FunctionContext {
  readonly target: string;
  readonly text: string;
  readonly callerIds: readonly string[];
  readonly calleeIds: readonly string[];
  readonly truncated: boolean;
}

function clip(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 20))}\n/* ...cut... */`;
}

/** Callee bodies count for less than callers' call sites, so signatures first, then short bodies. */
export function buildFunctionContext(
  index: ProjectIndex,
  id: string,
  options: ContextOptions = {},
): FunctionContext | null {
  const maxChars = options.maxChars ?? 6000;
  const fanOut = options.fanOut ?? 4;
  const node = index.map.functions.find((f) => f.id === id);
  const def = index.defs.get(id);
  if (node === undefined || def === undefined) return null;

  const parts: string[] = [];
  parts.push(
    `// TARGET ${node.file}:${node.startLine}-${node.endLine}\n${clip(def.body, Math.floor(maxChars * 0.5))}`,
  );

  const callerIds = node.callers.slice(0, fanOut);
  for (const cid of callerIds) {
    const c = index.defs.get(cid);
    if (c === undefined) continue;
    const sites = c.calls
      .filter((k) => k.name === node.name)
      .map((k) => `  line ${k.line}: ${node.name}(${k.args.replace(/\s+/g, ' ').slice(0, 100)})`)
      .join('\n');
    parts.push(`// CALLER ${c.file}:${c.startLine} ${c.signature}\n${sites}`);
  }

  const calleeIds = node.callees.slice(0, fanOut);
  for (const eid of calleeIds) {
    const e = index.defs.get(eid);
    if (e === undefined) continue;
    parts.push(`// CALLEE ${e.file}:${e.startLine}\n${clip(e.body, 600)}`);
  }

  const joined = parts.join('\n\n');
  return {
    target: id,
    text: clip(joined, maxChars),
    callerIds,
    calleeIds,
    truncated:
      joined.length > maxChars || node.callers.length > fanOut || node.callees.length > fanOut,
  };
}
