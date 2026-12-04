import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

import { extractFunctions, type FunctionDef } from './extract.js';
import { INPUT_SOURCES, SINK_BY_NAME } from './sinks.js';

export const SOURCE_EXTENSIONS: ReadonlySet<string> = new Set([
  '.c',
  '.h',
  '.cc',
  '.cpp',
  '.cxx',
  '.hpp',
  '.hh',
  '.hxx',
]);
const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'build',
  'cmake-build-debug',
  'dist',
  '.vs',
  'third_party',
  'vendor',
]);
const TEST_DIRS = new Set([
  'test',
  'tests',
  'testing',
  'unittest',
  'unittests',
  'testsuite',
  'testdata',
  'test-data',
  'examples',
  'example',
  'fuzzing',
  'fuzz',
  'bench',
  'benchmarks',
  'harness',
  'harnesses',
]);
/**
 * File names that hold tests, demos or fuzzing harnesses rather than the
 * library itself. Harnesses are code written to feed a function, not code that
 * ships, so they stay out of the default lead list.
 */
const TEST_FILE_RE =
  /^(?:tests?|test_.*|.*_tests?|.*\.test|example|demo|harness_.*|.*_harness|fuzz_.*|.*_fuzz|afl_.*|.*_afl)\.(?:c|cc|cpp|cxx|h|hpp)$/i;
/**
 * Which argument of a format-string call holds the format. printf and syslog
 * take it first; fprintf has the stream first; snprintf has the buffer and size.
 */
const FORMAT_ARG: ReadonlyMap<string, number> = new Map([
  ['printf', 0],
  ['fprintf', 1],
  ['snprintf', 2],
  ['syslog', 1],
]);

/** Split call arguments at top-level commas, keeping quoted text and nesting intact. */
function splitArgs(args: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  let quote: string | null = null;
  for (let i = 0; i < args.length; i += 1) {
    const ch = args[i] ?? '';
    if (quote !== null) {
      cur += ch;
      if (ch === '\\') {
        cur += args[i + 1] ?? '';
        i += 1;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    if (ch === ',' && depth === 0) {
      out.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim() !== '') out.push(cur.trim());
  return out;
}

/**
 * True when the format argument is a string literal, as in printf("done"). Such
 * a call cannot be a format-string bug on its own, so it is not a CWE-134 lead.
 */
function formatIsLiteral(sink: string, args: string): boolean {
  const index = FORMAT_ARG.get(sink);
  if (index === undefined) return false;
  const arg = splitArgs(args)[index];
  return arg !== undefined && /^(?:u8|u|U|L)?"/.test(arg);
}

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_FILES = 5000;

export interface SinkHit {
  readonly sink: string;
  readonly cwe: string;
  readonly line: number;
  readonly why: string;
  /** Argument text of the call, trimmed to 120 chars. */
  readonly args: string;
}

export interface FunctionNode {
  readonly id: string;
  readonly name: string;
  readonly file: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly signature: string;
  /** ids of project functions this one calls. */
  readonly callees: readonly string[];
  /** ids of project functions that call this one. */
  readonly callers: readonly string[];
  /** Calls to functions not defined in the project (libc, other libraries). */
  readonly externalCalls: readonly string[];
  readonly sinks: readonly SinkHit[];
  readonly readsInput: readonly string[];
  readonly isEntryPoint: boolean;
}

export interface ProjectMap {
  readonly schema: 'vulnforge.project-map/1';
  readonly root: string;
  readonly files: readonly string[];
  readonly skipped: readonly { readonly file: string; readonly reason: string }[];
  readonly functions: readonly FunctionNode[];
  /** Number of functions found by name more than once (calls to them are linked to every match). */
  readonly ambiguousNames: readonly string[];
}

/** Everything the map keeps in memory, including bodies for context building. */
export interface ProjectIndex {
  readonly map: ProjectMap;
  readonly defs: ReadonlyMap<string, FunctionDef>;
  readonly sources: ReadonlyMap<string, string>;
}

function walk(
  root: string,
  dir: string,
  out: string[],
  skipped: { file: string; reason: string }[],
  includeTests: boolean,
): void {
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    skipped.push({ file: relative(root, dir) || '.', reason: 'cannot read directory' });
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      if (!includeTests && TEST_DIRS.has(e.name.toLowerCase())) continue;
      walk(root, p, out, skipped, includeTests);
    } else if (e.isFile()) {
      const dot = e.name.lastIndexOf('.');
      if (dot === -1 || !SOURCE_EXTENSIONS.has(e.name.slice(dot).toLowerCase())) continue;
      if (!includeTests && TEST_FILE_RE.test(e.name)) continue;
      out.push(p);
    }
  }
}

export interface IndexOptions {
  /** Also read test, example and fuzzing folders (skipped by default: they hold deliberately odd code). */
  readonly includeTests?: boolean;
}

export function buildProjectIndex(root: string, options: IndexOptions = {}): ProjectIndex {
  const skipped: { file: string; reason: string }[] = [];
  const paths: string[] = [];
  walk(root, root, paths, skipped, options.includeTests === true);
  if (paths.length > MAX_FILES) {
    for (const p of paths.slice(MAX_FILES)) {
      skipped.push({ file: relative(root, p).split(sep).join('/'), reason: 'file limit reached' });
    }
    paths.length = MAX_FILES;
  }

  const defs = new Map<string, FunctionDef>();
  const sources = new Map<string, string>();
  const files: string[] = [];
  for (const p of paths) {
    const rel = relative(root, p).split(sep).join('/');
    try {
      if (statSync(p).size > MAX_FILE_BYTES) {
        skipped.push({ file: rel, reason: 'file larger than 2 MB' });
        continue;
      }
      const text = readFileSync(p, 'utf8');
      sources.set(rel, text);
      files.push(rel);
      for (const f of extractFunctions(rel, text)) defs.set(f.id, f);
    } catch {
      skipped.push({ file: rel, reason: 'could not read or parse' });
    }
  }

  const byName = new Map<string, string[]>();
  for (const f of defs.values()) {
    const list = byName.get(f.name) ?? [];
    list.push(f.id);
    byName.set(f.name, list);
  }
  const callers = new Map<string, Set<string>>();
  const nodesDraft = new Map<string, Omit<FunctionNode, 'callers' | 'isEntryPoint'>>();
  for (const f of defs.values()) {
    const callees = new Set<string>();
    const external = new Set<string>();
    const sinks: SinkHit[] = [];
    const inputs = new Set<string>();
    for (const c of f.calls) {
      const targets = byName.get(c.name);
      if (targets !== undefined) {
        for (const t of targets) {
          if (t === f.id) continue;
          callees.add(t);
          const set = callers.get(t) ?? new Set<string>();
          set.add(f.id);
          callers.set(t, set);
        }
        continue;
      }
      external.add(c.name);
      const rule = SINK_BY_NAME.get(c.name);
      if (rule !== undefined && !formatIsLiteral(rule.name, c.args)) {
        sinks.push({
          sink: rule.name,
          cwe: rule.cwe,
          line: c.line,
          why: rule.why,
          args: c.args.replace(/\s+/g, ' ').slice(0, 120),
        });
      }
      if (INPUT_SOURCES.has(c.name)) inputs.add(c.name);
    }
    if (f.name === 'main' && f.params.some((p) => /\bargv\b|\*\s*\*/.test(p))) inputs.add('argv');
    nodesDraft.set(f.id, {
      id: f.id,
      name: f.name,
      file: f.file,
      startLine: f.startLine,
      endLine: f.endLine,
      signature: f.signature,
      callees: [...callees].sort(),
      externalCalls: [...external].sort(),
      sinks,
      readsInput: [...inputs].sort(),
    });
  }

  const functions: FunctionNode[] = [...nodesDraft.values()]
    .map((n) => {
      const cs = [...(callers.get(n.id) ?? [])].sort();
      return { ...n, callers: cs, isEntryPoint: n.name === 'main' || cs.length === 0 };
    })
    .sort((a, b) => a.file.localeCompare(b.file) || a.startLine - b.startLine);

  const ambiguousNames = [...byName.entries()]
    .filter(([, ids]) => ids.length > 1)
    .map(([name]) => name)
    .sort();

  return {
    map: { schema: 'vulnforge.project-map/1', root, files, skipped, functions, ambiguousNames },
    defs,
    sources,
  };
}

/**
 * Returns a plain-language reason when the path cannot be scanned (missing, not a folder,
 * no C/C++ files, no functions), or null when there is something to work with.
 */
export function projectProblem(root: string, index: ProjectIndex): string | null {
  if (!existsSync(root)) return `the path does not exist: ${root}`;
  if (!statSync(root).isDirectory()) return `the path is a file, not a project folder: ${root}`;
  const unreadable = index.map.skipped.find((s) => s.reason === 'cannot read directory');
  if (index.map.files.length === 0) {
    return unreadable === undefined
      ? `no C/C++ files (.c .h .cc .cpp .cxx .hpp) found under ${root}. Test and example folders are skipped; add --include-tests to read them.`
      : `could not read the folder ${root}`;
  }
  if (index.map.functions.length === 0) {
    return `found ${index.map.files.length} C/C++ file(s) under ${root} but no function definitions in them`;
  }
  return null;
}
