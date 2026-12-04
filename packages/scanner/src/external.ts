import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { isAbsolute, relative, resolve, sep } from 'node:path';

/** A result from another analysis tool, normalised to one shape. */
export interface ExternalFinding {
  readonly tool: 'semgrep' | 'codeql' | 'sarif';
  readonly ruleId: string;
  /** Path relative to the scanned root, forward slashes. */
  readonly file: string;
  readonly line: number;
  readonly endLine: number;
  readonly message: string;
  readonly severity: 'error' | 'warning' | 'note';
  readonly cwes: readonly string[];
}

/** Path of the rules file shipped with the scanner package. */
export const BUNDLED_SEMGREP_RULES = fileURLToPath(
  new URL('../rules/vulnforge-c.yml', import.meta.url),
);

const CWE_RE = /CWE-(\d+)/gi;

function cwesFrom(value: unknown): string[] {
  const text = (JSON.stringify(value) as string | undefined) ?? '';
  const found = new Set<string>();
  for (const m of text.matchAll(CWE_RE)) found.add(`CWE-${m[1]}`);
  return [...found].sort();
}

function relPath(root: string, p: string): string {
  const cleaned = p.replace(/^file:\/\//, '');
  const abs = isAbsolute(cleaned) ? cleaned : resolve(root, cleaned);
  return relative(root, abs).split(sep).join('/');
}

function sev(s: string | undefined): 'error' | 'warning' | 'note' {
  const v = (s ?? '').toLowerCase();
  if (v === 'error' || v === 'critical' || v === 'high') return 'error';
  if (v === 'warning' || v === 'medium') return 'warning';
  return 'note';
}

interface SemgrepResult {
  check_id?: string;
  path?: string;
  start?: { line?: number };
  end?: { line?: number };
  extra?: { message?: string; severity?: string; metadata?: { cwe?: unknown } };
}

/** Parses `semgrep --json` output. Throws on text that is not semgrep JSON. */
export function parseSemgrepJson(text: string, root: string): ExternalFinding[] {
  const data = JSON.parse(text) as { results?: SemgrepResult[] };
  if (!Array.isArray(data.results)) throw new Error('not semgrep JSON: no results array');
  const out: ExternalFinding[] = [];
  for (const r of data.results) {
    if (typeof r.path !== 'string' || typeof r.start?.line !== 'number') continue;
    out.push({
      tool: 'semgrep',
      ruleId: r.check_id ?? 'semgrep',
      file: relPath(root, r.path),
      line: r.start.line,
      endLine: r.end?.line ?? r.start.line,
      message: (r.extra?.message ?? '').replace(/\s+/g, ' ').slice(0, 300),
      severity: sev(r.extra?.severity),
      cwes: cwesFrom(r.extra?.metadata?.cwe),
    });
  }
  return out;
}

interface SarifResult {
  ruleId?: string;
  level?: string;
  message?: { text?: string };
  locations?: {
    physicalLocation?: {
      artifactLocation?: { uri?: string };
      region?: { startLine?: number; endLine?: number };
    };
  }[];
}
interface SarifRule {
  id?: string;
  properties?: { tags?: string[]; 'security-severity'?: string };
}

/** Parses SARIF 2.1 (CodeQL and most other tools). Throws on text that is not SARIF. */
export function parseSarif(
  text: string,
  root: string,
  tool: 'codeql' | 'sarif' = 'sarif',
): ExternalFinding[] {
  const data = JSON.parse(text) as {
    runs?: { tool?: { driver?: { rules?: SarifRule[] } }; results?: SarifResult[] }[];
  };
  if (!Array.isArray(data.runs)) throw new Error('not SARIF: no runs array');
  const out: ExternalFinding[] = [];
  for (const run of data.runs) {
    const rules = new Map<string, SarifRule>();
    for (const r of run.tool?.driver?.rules ?? []) if (r.id !== undefined) rules.set(r.id, r);
    for (const r of run.results ?? []) {
      const loc = r.locations?.[0]?.physicalLocation;
      const uri = loc?.artifactLocation?.uri;
      const line = loc?.region?.startLine;
      if (uri === undefined || line === undefined) continue;
      const rule = r.ruleId === undefined ? undefined : rules.get(r.ruleId);
      const score = Number(rule?.properties?.['security-severity']);
      out.push({
        tool,
        ruleId: r.ruleId ?? 'sarif',
        file: relPath(root, decodeURIComponent(uri)),
        line,
        endLine: loc?.region?.endLine ?? line,
        message: (r.message?.text ?? '').replace(/\s+/g, ' ').slice(0, 300),
        severity: Number.isFinite(score)
          ? score >= 7
            ? 'error'
            : score >= 4
              ? 'warning'
              : 'note'
          : sev(r.level),
        cwes: cwesFrom([rule?.properties?.tags, r.message?.text]),
      });
    }
  }
  return out;
}

export type Exec = (
  cmd: string,
  args: readonly string[],
  opts: { cwd: string; timeoutMs: number },
) => Promise<{ code: number | null; stdout: string; stderr: string; missing: boolean }>;

export const defaultExec: Exec = (cmd, args, opts) =>
  new Promise((resolvePromise) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    const finish = (r: { code: number | null; missing: boolean }): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolvePromise({ ...r, stdout, stderr });
    };
    const child = spawn(cmd, [...args], { cwd: opts.cwd, windowsHide: true });
    const timer = setTimeout(() => {
      child.kill();
      stderr += '\ntimed out';
      finish({ code: null, missing: false });
    }, opts.timeoutMs);
    child.stdout.on('data', (d: Buffer) => (stdout += d.toString()));
    child.stderr.on('data', (d: Buffer) => (stderr += d.toString()));
    child.on('error', (e: NodeJS.ErrnoException) =>
      finish({ code: null, missing: e.code === 'ENOENT' || e.code === 'EACCES' }),
    );
    child.on('close', (code) => finish({ code, missing: false }));
  });

export interface ToolRun {
  readonly tool: 'semgrep' | 'codeql';
  readonly status: 'ok' | 'not-installed' | 'failed';
  readonly detail: string;
  readonly findings: readonly ExternalFinding[];
}

export interface RunOptions {
  readonly exec?: Exec;
  readonly timeoutMs?: number;
  /** Semgrep config(s): rule files or registry ids such as p/c. */
  readonly semgrepConfigs?: readonly string[];
}

/** Runs semgrep on the project. Never throws; reports why it did not run. */
export async function runSemgrep(root: string, options: RunOptions = {}): Promise<ToolRun> {
  const exec = options.exec ?? defaultExec;
  const configs = options.semgrepConfigs ?? [];
  const args = ['scan', '--json', '--quiet', '--metrics=off', '--disable-version-check'];
  for (const c of configs) args.push('--config', c);
  args.push('.');
  const r = await exec('semgrep', args, { cwd: root, timeoutMs: options.timeoutMs ?? 600_000 });
  if (r.missing) {
    return {
      tool: 'semgrep',
      status: 'not-installed',
      detail: 'semgrep not found (pip install semgrep)',
      findings: [],
    };
  }
  try {
    const findings = parseSemgrepJson(r.stdout, root);
    return { tool: 'semgrep', status: 'ok', detail: `${findings.length} result(s)`, findings };
  } catch {
    return {
      tool: 'semgrep',
      status: 'failed',
      detail: `semgrep exit ${String(r.code)}: ${r.stderr.slice(-200)}`,
      findings: [],
    };
  }
}

/**
 * Runs CodeQL (database without a build, then the cpp security-extended suite) and reads the SARIF.
 * Needs the CodeQL CLI on PATH. Never throws; reports why it did not run.
 */
export async function runCodeql(
  root: string,
  workDir: string,
  options: RunOptions = {},
): Promise<ToolRun> {
  const exec = options.exec ?? defaultExec;
  const timeoutMs = options.timeoutMs ?? 1_800_000;
  const db = resolve(workDir, 'codeql-db');
  const sarif = resolve(workDir, 'codeql.sarif');
  const create = await exec(
    'codeql',
    [
      'database',
      'create',
      db,
      '--language=cpp',
      '--build-mode=none',
      `--source-root=${root}`,
      '--overwrite',
    ],
    { cwd: root, timeoutMs },
  );
  if (create.missing) {
    return {
      tool: 'codeql',
      status: 'not-installed',
      detail: 'codeql CLI not found on PATH',
      findings: [],
    };
  }
  if (create.code !== 0) {
    return {
      tool: 'codeql',
      status: 'failed',
      detail: `database create exit ${String(create.code)}: ${create.stderr.slice(-200)}`,
      findings: [],
    };
  }
  const analyze = await exec(
    'codeql',
    [
      'database',
      'analyze',
      db,
      'codeql/cpp-queries:codeql-suites/cpp-security-extended.qls',
      '--format=sarif-latest',
      `--output=${sarif}`,
    ],
    { cwd: root, timeoutMs },
  );
  if (analyze.code !== 0) {
    return {
      tool: 'codeql',
      status: 'failed',
      detail: `analyze exit ${String(analyze.code)}: ${analyze.stderr.slice(-200)}`,
      findings: [],
    };
  }
  const { readFileSync } = await import('node:fs');
  try {
    const findings = parseSarif(readFileSync(sarif, 'utf8'), root, 'codeql');
    return { tool: 'codeql', status: 'ok', detail: `${findings.length} result(s)`, findings };
  } catch {
    return {
      tool: 'codeql',
      status: 'failed',
      detail: 'could not read CodeQL SARIF output',
      findings: [],
    };
  }
}
