import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { createOsvHttp, type OsvHttp, type OsvVulnerability } from '@vulnforge/core';
import { parsePythonFunctions } from '@vulnforge/scanner';

/**
 * The PyPI half of the audit. A Python project is matched to osv.dev by package name and
 * version, and each advisory that applies is traced to the functions its fix commit changed.
 * Nothing here is scored by a model and nothing is fuzzed: the function list comes from the
 * advisory's own patch, so it says where the bug WAS, not where a scanner would look.
 */
export interface PypiPackage {
  readonly name: string;
  readonly version: string;
  readonly from: string;
}

export interface ChangedFunction {
  readonly file: string;
  readonly function: string;
  readonly line: number;
}

export interface PypiAdvisory {
  readonly id: string;
  readonly aliases: readonly string[];
  readonly summary: string;
  readonly url: string;
  readonly fixCommits: readonly string[];
  /** Functions whose pre-fix body contains a line the fix changed. Empty when not traceable. */
  readonly functions: readonly ChangedFunction[];
  /** Why the functions could not be listed, when that is the case. */
  readonly trace: string | null;
}

export interface PypiLeg {
  readonly status: 'checked' | 'no-package' | 'unavailable';
  readonly package: PypiPackage | null;
  readonly detail: string | null;
  readonly advisories: readonly PypiAdvisory[];
}

function pick(text: string, re: RegExp): string | null {
  const m = re.exec(text);
  return m?.[1] ?? null;
}

/** Package name and version from setup.py, setup.cfg or pyproject.toml, as written in the tree. */
export function detectPypiPackage(root: string): PypiPackage | null {
  const read = (f: string): string | null => {
    try {
      return existsSync(join(root, f)) ? readFileSync(join(root, f), 'utf8') : null;
    } catch {
      return null;
    }
  };
  const quoted = (key: string): RegExp =>
    new RegExp(`(?:^|\\n)\\s*${key}\\s*[=:]\\s*['"]([^'"\\n]+)['"]`, 'i');
  const setupPy = read('setup.py');
  if (setupPy !== null) {
    const name = pick(setupPy, quoted('NAME')) ?? pick(setupPy, /name\s*=\s*['"]([^'"]+)['"]/);
    const version =
      pick(setupPy, quoted('VERSION')) ?? pick(setupPy, /version\s*=\s*['"]([^'"]+)['"]/);
    if (name !== null && version !== null) return { name, version, from: 'setup.py' };
  }
  const cfg = read('setup.cfg');
  if (cfg !== null) {
    const name = pick(cfg, /^\s*name\s*=\s*(\S+)/m);
    const version = pick(cfg, /^\s*version\s*=\s*(\d\S*)/m);
    if (name !== null && version !== null) return { name, version, from: 'setup.cfg' };
  }
  const toml = read('pyproject.toml');
  if (toml !== null) {
    const name = pick(toml, /^\s*name\s*=\s*"([^"]+)"/m);
    const version = pick(toml, /^\s*version\s*=\s*"([^"]+)"/m);
    if (name !== null && version !== null) return { name, version, from: 'pyproject.toml' };
  }
  return null;
}

/** Commit SHAs that a record's references name as GitHub commits. */
export function fixCommitsOf(vuln: OsvVulnerability): readonly string[] {
  const out = new Set<string>();
  for (const ref of vuln.references ?? []) {
    const m = /github\.com\/[^/]+\/[^/]+\/commit\/([0-9a-f]{40})\b/.exec(ref.url ?? '');
    if (m?.[1] !== undefined) out.add(m[1]);
  }
  return [...out];
}

export type GitRunner = (args: readonly string[]) => string | null;

export function gitRunner(root: string): GitRunner {
  return (args) => {
    try {
      return execFileSync('git', ['-C', root, ...args], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        maxBuffer: 32 * 1024 * 1024,
        timeout: 60_000,
      });
    } catch {
      return null;
    }
  };
}

/**
 * Functions (pre-fix) that contain a line the commit removed or replaced. A function runs from
 * its `def` to the line before the next `def` in the same file, so a nested helper and a method
 * at the end of a class are read generously, and the report says "contains a changed line".
 */
export function functionsChangedBy(git: GitRunner, sha: string): ChangedFunction[] | null {
  const diff = git(['diff', '-U0', '--no-color', `${sha}^`, sha, '--', '*.py']);
  if (diff === null) return null;
  const out: ChangedFunction[] = [];
  const seen = new Set<string>();
  let file: string | null = null;
  const hunks = new Map<string, [number, number][]>();
  for (const line of diff.split('\n')) {
    const f = /^--- a\/(.+)$/.exec(line);
    if (f?.[1] !== undefined) {
      file = f[1];
      continue;
    }
    const h = /^@@ -(\d+)(?:,(\d+))? \+/.exec(line);
    if (h !== null && file !== null) {
      const start = Number(h[1]);
      const count = h[2] === undefined ? 1 : Number(h[2]);
      if (count > 0) {
        const list = hunks.get(file) ?? [];
        list.push([start, start + count - 1]);
        hunks.set(file, list);
      }
    }
  }
  for (const [path, ranges] of hunks) {
    const source = git(['show', `${sha}^:${path}`]);
    if (source === null) continue;
    const fns = parsePythonFunctions(path, source)
      .slice()
      .sort((a, b) => a.line - b.line);
    for (const [from, to] of ranges) {
      for (let i = 0; i < fns.length; i++) {
        const fn = fns[i];
        if (fn === undefined) continue;
        const end = (fns[i + 1]?.line ?? Number.MAX_SAFE_INTEGER) - 1;
        if (fn.line <= to && end >= from) {
          const key = `${path}:${fn.qualified}`;
          if (seen.has(key)) continue;
          seen.add(key);
          out.push({ file: path, function: fn.qualified, line: fn.line });
        }
      }
    }
  }
  return out;
}

export interface PypiLegOptions {
  readonly http?: OsvHttp;
  readonly git?: GitRunner;
  readonly signal?: AbortSignal;
  /** Fetch a missing fix commit into the checkout. Default true; false keeps the run offline. */
  readonly fetchCommits?: boolean;
}

export async function runPypiLeg(root: string, options: PypiLegOptions = {}): Promise<PypiLeg> {
  const pkg = detectPypiPackage(root);
  if (pkg === null) {
    return {
      status: 'no-package',
      package: null,
      detail: 'no package name and version found in setup.py, setup.cfg or pyproject.toml',
      advisories: [],
    };
  }
  const http =
    options.http ?? createOsvHttp(options.signal === undefined ? {} : { signal: options.signal });
  const git = options.git ?? gitRunner(root);
  let vulns: readonly OsvVulnerability[];
  try {
    const [found] = await http.queryBatch([
      { ecosystem: 'PyPI', name: pkg.name, version: pkg.version },
    ]);
    vulns = found ?? [];
    if (http.getVuln !== undefined) {
      const full: OsvVulnerability[] = [];
      for (const v of vulns) full.push(v.id === undefined ? v : await http.getVuln(v.id));
      vulns = full;
    }
  } catch (error) {
    return {
      status: 'unavailable',
      package: pkg,
      detail: error instanceof Error ? error.message : 'osv.dev could not be reached',
      advisories: [],
    };
  }
  const advisories: PypiAdvisory[] = [];
  for (const v of vulns) {
    const id = v.id ?? '';
    if (id === '') continue;
    const commits = fixCommitsOf(v);
    const functions: ChangedFunction[] = [];
    let trace: string | null = null;
    if (commits.length === 0) trace = 'the advisory names no fix commit';
    for (const sha of commits) {
      if (options.fetchCommits !== false && git(['cat-file', '-e', `${sha}^{commit}`]) === null) {
        git(['fetch', '-q', '--depth', '2', 'origin', sha]);
      }
      const changed = functionsChangedBy(git, sha);
      if (changed === null) {
        trace = `fix commit ${sha.slice(0, 10)} is not in this checkout and could not be fetched`;
        continue;
      }
      for (const c of changed) {
        // Tests the fix touched are not the vulnerable code.
        if (/(^|\/)(tests?|testing)\//i.test(c.file)) continue;
        if (!functions.some((f) => f.file === c.file && f.function === c.function))
          functions.push(c);
      }
    }
    if (commits.length > 0 && functions.length === 0 && trace === null)
      trace = 'the fix changed no Python function body outside tests';
    advisories.push({
      id,
      aliases: v.aliases ?? [],
      summary: v.summary ?? '',
      url: `https://osv.dev/vulnerability/${id}`,
      fixCommits: commits,
      functions,
      trace,
    });
  }
  // The same bug is often listed twice (a GHSA and a PYSEC record that alias each other). Keep
  // the record that names a fix commit and drop its commit-less twin.
  const kept = advisories.filter(
    (a) =>
      a.fixCommits.length > 0 ||
      !advisories.some((o) => o !== a && o.fixCommits.length > 0 && a.aliases.includes(o.id)),
  );
  return { status: 'checked', package: pkg, detail: null, advisories: kept };
}

export function renderPypiLeg(leg: PypiLeg): string {
  const lines = ['## PyPI advisories at the scanned version', ''];
  if (leg.status !== 'checked' || leg.package === null) {
    lines.push(`Not checked: ${leg.detail ?? leg.status}.`, '');
    return lines.join('\n');
  }
  lines.push(
    `Package \`${leg.package.name}\` ${leg.package.version} (from ${leg.package.from}), osv.dev ecosystem PyPI: ${leg.advisories.length} advisories apply to this version.`,
    "Functions below are the ones the advisory's own fix commit changed. They come from the patch, not from a model or a scanner, and nothing was fuzzed.",
    '',
  );
  for (const a of leg.advisories) {
    lines.push(
      `- ${a.id}${a.aliases.length > 0 ? ` (${a.aliases.join(', ')})` : ''}: ${a.summary || 'no summary'} ${a.url}`,
    );
    for (const f of a.functions) lines.push(`  - ${f.file}:${f.line} ${f.function}()`);
    if (a.trace !== null) lines.push(`  - not traced: ${a.trace}`);
  }
  lines.push('');
  return lines.join('\n');
}
