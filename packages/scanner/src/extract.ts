import { blankNonCode, computeLineStarts, lineOf } from './lex.js';

export interface FunctionDef {
  /** Unique id: `relative/path.c:name:line`. */
  readonly id: string;
  readonly name: string;
  readonly file: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly signature: string;
  readonly params: readonly string[];
  readonly body: string;
  /** Names called inside the body (with line numbers), in source order. */
  readonly calls: readonly CallSite[];
}

export interface CallSite {
  readonly name: string;
  readonly line: number;
  /** Raw argument text of the call, from the original source. */
  readonly args: string;
}

const NOT_CALLS = new Set([
  'if',
  'while',
  'for',
  'switch',
  'return',
  'sizeof',
  'alignof',
  'defined',
  'else',
  'do',
  'case',
  'catch',
  'throw',
  'new',
  'delete',
  'typeof',
  'decltype',
  'static_assert',
  'static_cast',
  'dynamic_cast',
  'reinterpret_cast',
  'const_cast',
  '__attribute__',
  'offsetof',
]);

const NOT_FUNCTION_HEADS = /^(?:typedef|struct|union|enum|class|namespace)\b/;
/**
 * A definition whose return type starts with a type keyword, such as
 * `struct result decode(...) { ... }`. NOT_FUNCTION_HEADS exists to skip type
 * definitions (`struct point { ... }`), which have no parameter list, so a head
 * that carries a type keyword *and* a declarator followed by `(` is a function.
 */
const TYPED_DEFINITION = /^(?:struct|union|enum|class)\s+[\w:<>,\s*&]*?[\w:~]\s*\(/;
const TRANSPARENT = /(?:\bnamespace\s*[\w:]*|\bextern\s*"\s*(?:C|C\+\+)?\s*")\s*$/;

function matchBrace(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === '{') depth++;
    else if (c === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function matchParenBack(text: string, close: number): number {
  let depth = 0;
  for (let i = close; i >= 0; i--) {
    const c = text[i];
    if (c === ')') depth++;
    else if (c === '(') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitParams(raw: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const c of raw) {
    if (c === '(' || c === '<' || c === '[') depth++;
    else if (c === ')' || c === '>' || c === ']') depth--;
    if (c === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
    } else cur += c;
  }
  if (cur.trim() !== '' && cur.trim() !== 'void') out.push(cur.trim());
  return out;
}

function extractCalls(cleanBody: string, origBody: string, baseLine: number): CallSite[] {
  const calls: CallSite[] = [];
  const re = /([A-Za-z_]\w*(?:::\w+)*)\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cleanBody)) !== null) {
    const full = m[1] as string;
    const name = full.includes('::') ? (full.split('::').pop() as string) : full;
    if (NOT_CALLS.has(name)) continue;
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = open;
    for (; end < cleanBody.length; end++) {
      const c = cleanBody[end];
      if (c === '(') depth++;
      else if (c === ')') {
        depth--;
        if (depth === 0) break;
      }
    }
    const line = baseLine + (cleanBody.slice(0, m.index).match(/\n/g)?.length ?? 0);
    calls.push({ name, line, args: origBody.slice(open + 1, end).trim() });
  }
  return calls;
}

/** Extracts function definitions from one C/C++ file (no preprocessing, no type resolution). */
export function extractFunctions(file: string, source: string): FunctionDef[] {
  const clean = blankNonCode(source);
  const lineStarts = computeLineStarts(source);
  const funcs: FunctionDef[] = [];
  // Stack of open transparent scopes (namespace / extern "C"); depth 0 is file scope.
  let scopeDepth = 0;
  let headStart = 0;
  let i = 0;
  while (i < clean.length) {
    const c = clean[i] as string;
    if (c === ';' || c === '}') {
      if (c === '}' && scopeDepth > 0) scopeDepth--;
      headStart = i + 1;
      i++;
    } else if (c === '{') {
      const head = clean.slice(headStart, i);
      const trimmed = head.trim();
      if (TRANSPARENT.test(head)) {
        scopeDepth++;
        headStart = i + 1;
        i++;
        continue;
      }
      const end = matchBrace(clean, i);
      if (end === -1) break;
      const closeParen = trimmed.lastIndexOf(')');
      const afterParen = closeParen === -1 ? '' : trimmed.slice(closeParen + 1);
      if (
        closeParen !== -1 &&
        (!NOT_FUNCTION_HEADS.test(trimmed) || TYPED_DEFINITION.test(trimmed)) &&
        !trimmed.includes('=') &&
        /^[\s\w&:]*(?:->\s*[\w\s:*&<>]+)?$/.test(
          afterParen.replace(/__attribute__\s*\(\(.*\)\)/, ''),
        )
      ) {
        const headAbs = headStart + head.indexOf(trimmed);
        const openParen = matchParenBack(trimmed, closeParen);
        const before = openParen === -1 ? '' : trimmed.slice(0, openParen);
        const nm = /([A-Za-z_~]\w*(?:::~?\w+)*)\s*$/.exec(before);
        if (nm !== null && openParen !== -1) {
          const full = nm[1] as string;
          const name = full.includes('::') ? (full.split('::').pop() as string) : full;
          if (!NOT_CALLS.has(name)) {
            const startLine = lineOf(lineStarts, headAbs);
            const endLine = lineOf(lineStarts, end);
            const bodyClean = clean.slice(i + 1, end);
            const bodyOrig = source.slice(i + 1, end);
            funcs.push({
              id: `${file}:${name}:${startLine}`,
              name,
              file,
              startLine,
              endLine,
              signature: source.slice(headAbs, i).replace(/\s+/g, ' ').trim(),
              params: splitParams(trimmed.slice(openParen + 1, closeParen)),
              body: source.slice(headAbs, end + 1),
              calls: extractCalls(bodyClean, bodyOrig, lineOf(lineStarts, i)),
            });
          }
        }
      }
      headStart = end + 1;
      i = end + 1;
    } else i++;
  }
  return funcs;
}
