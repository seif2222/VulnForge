import { extractFunctions } from './extract.js';
import { findIndexReads } from './index-read.js';
import { findLoopExitReads } from './loop-exit-read.js';
import { formatIsLiteral, parameterNames, readSize } from './sink-evidence.js';
import { SINK_BY_NAME } from './sinks.js';

/** Most sink facts one function contributes. Beyond this the text says how many were left out. */
const MAX_FACTS = 6;
/** The whole evidence text is cut here so a prompt stays short and bounded. */
const MAX_CHARS = 1200;
const MAX_LINE = 120;

function lineAt(name: string, body: string, startLine: number, line: number): string {
  const text = (body.split('\n')[line - startLine] ?? '').replace(/\s+/g, ' ').trim();
  // A one-line function would print its own name. The name is a project tell, so mask it.
  const masked = name === '' ? text : text.split(name).join('FUNC');
  return masked.slice(0, MAX_LINE);
}

/**
 * The facts the scanner extracts from one C snippet, as plain text for the Forge v5
 * evidence arms. It carries sink kind, size-source class, whether the format is a
 * literal, parameter names and the source line of each call. It never carries the
 * function name or the body beyond those lines. Same extractors as `scoreSnippet`,
 * so arm B sees what arm D's weights see, in words.
 */
export function snippetEvidence(code: string): string {
  const defs = extractFunctions('snippet.c', code);
  if (defs.length === 0) return 'No function could be read.';
  const out: string[] = [`functions read: ${defs.length}`];
  const first = defs[0];
  if (first !== undefined) {
    const names = parameterNames(first.params);
    out.push(`parameters: ${names.length === 0 ? 'none' : names.join(', ')}`);
  }
  const facts: string[] = [];
  for (const f of defs) {
    for (const c of f.calls) {
      const rule = SINK_BY_NAME.get(c.name);
      if (rule === undefined) continue;
      const literal = formatIsLiteral(rule.name, c.args);
      const reading = readSize(rule.name, c.args, f.params, f.body);
      const size =
        reading === null ? 'not a sized call' : `size source ${reading.source}, ${reading.why}`;
      facts.push(
        `sink ${rule.name} (${rule.cwe}, ${rule.why}); ${size}; literal format: ${literal ? 'yes' : 'no'}; line: ${lineAt(f.name, f.body, f.startLine, c.line)}`,
      );
    }
    for (const h of [
      ...findIndexReads(f.body, f.startLine),
      ...findLoopExitReads(f.body, f.startLine),
    ]) {
      facts.push(
        `read ${h.sink} (${h.cwe}, ${h.why}); line: ${lineAt(f.name, f.body, f.startLine, h.line)}`,
      );
    }
  }
  if (facts.length === 0) out.push('no risky calls or reads found');
  out.push(...facts.slice(0, MAX_FACTS));
  if (facts.length > MAX_FACTS) out.push(`${facts.length - MAX_FACTS} more facts left out`);
  const text = out.join('\n');
  return text.length > MAX_CHARS ? `${text.slice(0, MAX_CHARS - 12)}\n[cut at limit]` : text;
}
