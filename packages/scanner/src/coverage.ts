import { mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

import type { Exec } from './external.js';

/** Lines gcov counted for one file. */
export interface CoverageFile {
  readonly file: string;
  readonly percent: number;
  readonly lines: number;
}

export interface CoverageResult {
  readonly files: readonly CoverageFile[];
  /** Total lines and executed lines across every file gcov reported. */
  readonly lines: number;
  readonly executed: number;
}

export interface CoverageOptions {
  readonly root: string;
  readonly sources: readonly string[];
  readonly harness: string;
  readonly includeDirs: readonly string[];
  readonly inputs: readonly string[];
  readonly work: string;
  readonly compiler: string;
  readonly exec: Exec;
  readonly wrap: (cmd: string, a: readonly string[]) => [string, readonly string[]];
  readonly mapPath: (p: string) => string;
  readonly timeoutMs: number;
}

/**
 * Rebuilds the same translation units with gcov instrumentation, runs the same inputs, and reports
 * how much of each file the campaign actually executed. Reach is measured, not estimated: a harness
 * that only touches one branch of a parser shows up here as a small number.
 */
export async function measureCoverage(o: CoverageOptions): Promise<CoverageResult> {
  const cov = join(o.work, 'cov');
  mkdirSync(cov, { recursive: true });
  const objs: string[] = [];
  for (const [i, f] of [...o.sources, o.harness].entries()) {
    const obj = join(cov, `${i}.o`);
    const [cc, ca] = o.wrap(o.compiler, [
      '-c',
      '--coverage',
      '-g',
      '-O0',
      ...o.includeDirs,
      o.mapPath(resolve(o.root, f)),
      '-o',
      o.mapPath(obj),
    ]);
    const r = await o.exec(cc, ca, { cwd: o.root, timeoutMs: o.timeoutMs });
    if (r.code !== 0) return { files: [], lines: 0, executed: 0 };
    objs.push(obj);
  }
  const bin = join(cov, 'cov-bin');
  const [lc, la] = o.wrap(o.compiler, [
    '--coverage',
    '-Wl,--allow-multiple-definition',
    ...objs.map((x) => o.mapPath(x)),
    '-o',
    o.mapPath(bin),
    '-lm',
  ]);
  const link = await o.exec(lc, la, { cwd: o.root, timeoutMs: o.timeoutMs });
  if (link.code !== 0) return { files: [], lines: 0, executed: 0 };
  for (const input of o.inputs) {
    const abs = resolve(o.root, input);
    const [rc, ra] = o.wrap(o.mapPath(bin), [o.mapPath(abs)]);
    await o.exec(rc, ra, { cwd: cov, timeoutMs: o.timeoutMs });
  }
  // gcov matches a source to its data through the object file name, and here the objects are
  // numbered rather than named after their source, so the objects are what it is given.
  const [gc, ga] = o.wrap('gcov', ['-b', '-c', ...objs.map((x) => o.mapPath(x))]);
  const g = await o.exec(gc, ga, { cwd: cov, timeoutMs: o.timeoutMs });
  return parseGcov(g.stdout);
}

/** Reads gcov's own summary lines: `File 'x'` followed by `Lines executed:N% of M`. */
export function parseGcov(stdout: string): CoverageResult {
  const files: CoverageFile[] = [];
  let current = '';
  for (const line of stdout.split('\n')) {
    const f = /^File '(.+)'/.exec(line);
    if (f !== null) {
      current = f[1] ?? '';
      continue;
    }
    const m = /^Lines executed:([\d.]+)% of (\d+)/.exec(line);
    if (m !== null && current !== '') {
      files.push({ file: current, percent: Number(m[1]), lines: Number(m[2]) });
      current = '';
    }
  }
  const lines = files.reduce((a, f) => a + f.lines, 0);
  const executed = files.reduce((a, f) => a + Math.round((f.percent / 100) * f.lines), 0);
  return { files, lines, executed };
}
