import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

/**
 * A Python source audit. It is deliberately the same shape as the C path: parse, apply narrow lead
 * rules with evidence, and say what was read. It does not fuzz and cannot confirm anything; a lead
 * here is a place to look, not a finding.
 */
export interface PyFunction {
  readonly file: string;
  readonly name: string;
  readonly line: number;
  /** Fully qualified name, `Class.method` for methods. */
  readonly qualified: string;
  readonly isAsync: boolean;
  readonly args: readonly string[];
}

export type PyRuleId =
  | 'unsafe-deserialization'
  | 'shell-injection'
  | 'dynamic-code'
  | 'sql-string-building'
  | 'weak-hash'
  | 'hardcoded-secret';

export interface PyLead {
  readonly rule: PyRuleId;
  readonly cwe: string;
  readonly file: string;
  readonly line: number;
  readonly text: string;
  readonly why: string;
  /** The enclosing function, when the lead sits inside one. */
  readonly functionName: string | null;
}

export interface PyAudit {
  readonly files: readonly string[];
  readonly functions: readonly PyFunction[];
  readonly leads: readonly PyLead[];
  /** Why nothing was read, when that is the case. */
  readonly skipped: string | null;
}

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '__pycache__',
  '.venv',
  'venv',
  'env',
  'build',
  'dist',
  '.tox',
  '.mypy_cache',
  '.pytest_cache',
]);

/** Python files under `root`, skipping virtualenvs, caches and build output. */
export function pythonFiles(root: string, includeTests = false): string[] {
  const out: string[] = [];
  const walk = (dir: string, depth: number): void => {
    if (depth > 6) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.startsWith('.') && entry !== '.') continue;
      const full = join(dir, entry);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (SKIP_DIRS.has(entry)) continue;
        if (!includeTests && /^(tests?|testing|examples?|docs?)$/i.test(entry)) continue;
        walk(full, depth + 1);
      } else if (/\.py$/i.test(entry) && st.size < 1_000_000) {
        out.push(relative(root, full));
      }
    }
  };
  walk(root, 0);
  return out.sort();
}

const DEF_RE = /^(\s*)(async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/;
const CLASS_RE = /^(\s*)class\s+([A-Za-z_]\w*)/;

/** Functions and methods, with the class they belong to. Indentation decides nesting. */
export function parsePythonFunctions(file: string, source: string): PyFunction[] {
  const out: PyFunction[] = [];
  const classes: { indent: number; name: string }[] = [];
  const lines = source.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    // A blank line must not close the class: it has no indentation to compare against.
    if (line.trim() === '') continue;
    const indent = (line.match(/^\s*/)?.[0] ?? '').length;
    while (
      classes.length > 0 &&
      indent <= (classes[classes.length - 1] as { indent: number }).indent
    ) {
      classes.pop();
    }
    const cls = CLASS_RE.exec(line);
    if (cls !== null) {
      classes.push({ indent, name: cls[2] as string });
      continue;
    }
    const def = DEF_RE.exec(line);
    if (def === null) continue;
    const name = def[3] as string;
    const owner =
      classes.length > 0 ? `${(classes[classes.length - 1] as { name: string }).name}.` : '';
    out.push({
      file,
      name,
      line: i + 1,
      qualified: `${owner}${name}`,
      isAsync: def[2] !== undefined,
      args: (def[4] ?? '')
        .split(',')
        .map((a) => a.trim().split(/[:=]/)[0]?.trim() ?? '')
        .filter((a) => a !== ''),
    });
  }
  return out;
}

interface Rule {
  readonly id: PyRuleId;
  readonly cwe: string;
  readonly why: string;
  readonly match: RegExp;
  /** Extra condition that must hold for the line to count. */
  readonly unless?: RegExp;
}

const RULES: readonly Rule[] = [
  {
    id: 'unsafe-deserialization',
    cwe: 'CWE-502',
    why: 'deserialising untrusted data can run arbitrary code',
    match: /\b(?:pickle|cPickle|_pickle|dill|marshal)\.loads?\s*\(/,
  },
  {
    id: 'unsafe-deserialization',
    cwe: 'CWE-502',
    why: 'yaml.load without SafeLoader constructs arbitrary Python objects',
    match: /\byaml\.load\s*\(/,
    unless: /SafeLoader|safe_load|Loader\s*=\s*yaml\.(?:Safe|CSafe)Loader/,
  },
  {
    id: 'shell-injection',
    cwe: 'CWE-78',
    why: 'a shell string built from data runs whatever the data contains',
    match: /\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]*shell\s*=\s*True/,
  },
  {
    id: 'shell-injection',
    cwe: 'CWE-78',
    why: 'os.system/os.popen pass the string to a shell',
    match: /\bos\.(?:system|popen)\s*\(/,
  },
  {
    id: 'dynamic-code',
    cwe: 'CWE-95',
    why: 'eval/exec on non-literal input executes arbitrary code',
    match: /(?:^|[^.\w])(?:eval|exec)\s*\(/,
  },
  {
    id: 'sql-string-building',
    cwe: 'CWE-89',
    why: 'SQL assembled by concatenation or formatting carries the input into the query',
    match: /\.execute\s*\(\s*(?:f["']|[^)]*["']\s*[+%]|[^)]*\bformat\s*\()/,
  },
  {
    id: 'weak-hash',
    cwe: 'CWE-328',
    why: 'MD5 and SHA-1 are not collision resistant; unsafe for passwords and signatures',
    match: /hashlib\.(?:md5|sha1)\s*\(/,
  },
  {
    id: 'hardcoded-secret',
    cwe: 'CWE-798',
    why: 'a credential written in source is a credential in every copy of the source',
    match:
      /^\s*(?=[\w.]*(?:password|passwd|secret|token|api_?key|apikey|access_key))[\w.]+\s*=\s*["'][^"']{6,}["']/i,
  },
];

const COMMENT_RE = /^\s*#/;

/** Applies the rules line by line. Comment lines are skipped; strings are not parsed. */
export function findPythonLeads(
  file: string,
  source: string,
  functions: readonly PyFunction[],
): PyLead[] {
  const out: PyLead[] = [];
  const lines = source.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (COMMENT_RE.test(line)) continue;
    for (const rule of RULES) {
      if (!rule.match.test(line)) continue;
      if (rule.unless !== undefined && rule.unless.test(line)) continue;
      const enclosing = [...functions]
        .filter((f) => f.file === file && f.line <= i + 1)
        .sort((a, b) => b.line - a.line)[0];
      out.push({
        rule: rule.id,
        cwe: rule.cwe,
        file,
        line: i + 1,
        text: line.trim().slice(0, 200),
        why: rule.why,
        functionName: enclosing === undefined ? null : enclosing.qualified,
      });
    }
  }
  return out;
}

/** Reads every Python file under `root` and returns the leads, the functions, and what was read. */
export function auditPython(root: string, includeTests = false): PyAudit {
  const files = pythonFiles(root, includeTests);
  if (files.length === 0) {
    return { files: [], functions: [], leads: [], skipped: 'no Python files (.py) found' };
  }
  const functions: PyFunction[] = [];
  const leads: PyLead[] = [];
  for (const file of files) {
    let source: string;
    try {
      source = readFileSync(join(root, file), 'utf8');
    } catch {
      continue;
    }
    const fns = parsePythonFunctions(file, source);
    functions.push(...fns);
    leads.push(...findPythonLeads(file, source, fns));
  }
  return { files, functions, leads, skipped: null };
}
