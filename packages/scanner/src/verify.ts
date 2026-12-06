import { mkdirSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

import { measureCoverage, type CoverageResult } from './coverage.js';
import { defaultExec, type Exec } from './external.js';
import {
  materialiseGeneratedHeaders,
  resolvesIn,
  type GeneratedHeader,
} from './generated-headers.js';
import type { ProjectIndex } from './project-map.js';

export interface Frame {
  readonly func: string;
  readonly file: string;
  readonly line: number;
}

export interface SanitizerReport {
  readonly sanitizer: 'address' | 'undefined' | 'leak' | 'none';
  /** For example heap-buffer-overflow, stack-buffer-overflow, signed-integer-overflow. */
  readonly kind: string;
  readonly cwe: string | null;
  readonly frames: readonly Frame[];
}

const ASAN_CWE: Record<string, string> = {
  'heap-buffer-overflow': 'CWE-122',
  'stack-buffer-overflow': 'CWE-121',
  'global-buffer-overflow': 'CWE-787',
  'heap-use-after-free': 'CWE-416',
  'stack-use-after-return': 'CWE-562',
  'stack-use-after-scope': 'CWE-416',
  'double-free': 'CWE-415',
  'attempting double-free': 'CWE-415',
  'alloc-dealloc-mismatch': 'CWE-762',
  'negative-size-param': 'CWE-195',
  SEGV: 'CWE-476',
  'memcpy-param-overlap': 'CWE-119',
};

const UBSAN_CWE: Record<string, string> = {
  'signed integer overflow': 'CWE-190',
  'shift exponent': 'CWE-1335',
  'division by zero': 'CWE-369',
  'null pointer': 'CWE-476',
  index: 'CWE-129',
  'out of bounds': 'CWE-129',
  'misaligned address': 'CWE-704',
};

function framesFrom(text: string): Frame[] {
  const frames: Frame[] = [];
  const re = /#\d+\s+0x[0-9a-f]+\s+in\s+(\S+)\s+(\S+?):(\d+)/g;
  for (const m of text.matchAll(re)) {
    frames.push({ func: m[1] as string, file: m[2] as string, line: Number(m[3]) });
    if (frames.length >= 8) break;
  }
  return frames;
}

/** Reads AddressSanitizer / UndefinedBehaviorSanitizer / LeakSanitizer text from stderr. */
export function parseSanitizerReport(stderr: string): SanitizerReport {
  const asan = /ERROR: AddressSanitizer: (attempting double-free|[A-Za-z-]+)/.exec(stderr);
  if (asan !== null) {
    const kind = (asan[1] as string).trim();
    const key = Object.keys(ASAN_CWE).find((k) => kind.startsWith(k));
    return {
      sanitizer: 'address',
      kind,
      cwe: key === undefined ? null : (ASAN_CWE[key] as string),
      frames: framesFrom(stderr),
    };
  }
  const ub = /runtime error: ([^\n]+)/.exec(stderr);
  if (ub !== null) {
    const msg = ub[1] as string;
    const key = Object.keys(UBSAN_CWE).find((k) => msg.includes(k));
    const loc = /([^\s:]+):(\d+):\d+: runtime error/.exec(stderr);
    return {
      sanitizer: 'undefined',
      kind: msg.slice(0, 120),
      cwe: key === undefined ? null : (UBSAN_CWE[key] as string),
      frames: loc === null ? [] : [{ func: '?', file: loc[1] as string, line: Number(loc[2]) }],
    };
  }
  if (/ERROR: LeakSanitizer/.test(stderr)) {
    return { sanitizer: 'leak', kind: 'memory-leak', cwe: 'CWE-401', frames: framesFrom(stderr) };
  }
  return { sanitizer: 'none', kind: 'none', cwe: null, frames: [] };
}

export interface VerifyOptions {
  readonly harness: string;
  /** Input files; each is passed to the harness as argv[1] (or on stdin when `stdin` is true). */
  readonly inputs: readonly string[];
  readonly stdin?: boolean;
  /** Where to build; default `<root>/.vulnforge-verify`. */
  readonly workDir?: string;
  readonly exec?: Exec;
  /** Compiler command, default gcc (g++ when C++ files are present). */
  readonly compiler?: string;
  /** Run the compiler and binary through WSL (Windows). Paths are converted to /mnt/<drive>/. */
  readonly wsl?: boolean;
  readonly timeoutMs?: number;
  /** Project files (relative) to leave out of the build, for example a file the harness #includes. */
  readonly excludeFiles?: readonly string[];
  /** Rebuild with gcov instrumentation and report how much of each file the inputs executed. */
  readonly coverage?: boolean;
}

export interface InputResult {
  readonly input: string;
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly report: SanitizerReport;
}

export interface VerifyResult {
  readonly status: 'confirmed' | 'not-triggered' | 'build-failed' | 'tool-missing';
  readonly detail: string;
  readonly compiled: readonly string[];
  readonly results: readonly InputResult[];
  /** Function names from sanitizer frames that are defined in the project. */
  readonly projectFramesFunctions: readonly string[];
  /** Headers this run had to generate because the tree does not ship them. */
  readonly generatedHeaders?: readonly GeneratedHeader[];
  /** Translation units left out of the build because they do not compile on their own. */
  readonly droppedSources?: readonly string[];
  /** Line reach of the inputs, when coverage was asked for. */
  readonly coverage?: CoverageResult;
}

/** True when the directory holds a header whose name a system include would otherwise find. */
function shadowsSystemHeader(dir: string): boolean {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return false;
  }
  for (const entry of entries) {
    if (!/\.h$/i.test(entry)) continue;
    try {
      if (statSync(`/usr/include/${entry}`).isFile()) return true;
    } catch {
      continue;
    }
  }
  return false;
}

export function toWslPath(p: string): string {
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(p);
  return m === null
    ? p.replace(/\\/g, '/')
    : `/mnt/${(m[1] as string).toLowerCase()}/${(m[2] as string).replace(/\\/g, '/')}`;
}

/**
 * Builds the project sources plus a harness with ASan+UBSan, runs each input, and reports what the
 * sanitizers saw. A crash proves the bug is reachable with that input. No crash proves nothing.
 */
export async function verifyWithSanitizers(
  root: string,
  index: ProjectIndex,
  options: VerifyOptions,
): Promise<VerifyResult> {
  const exec = options.exec ?? defaultExec;
  const work = resolve(options.workDir ?? join(root, '.vulnforge-verify'));
  mkdirSync(work, { recursive: true });
  const harness = resolve(root, options.harness);
  const mapPath = (p: string): string => (options.wsl === true ? toWslPath(p) : p);

  const mainFiles = new Set(
    index.map.functions.filter((f) => f.name === 'main').map((f) => f.file),
  );
  const excluded = options.excludeFiles ?? [];
  const isExcluded = (f: string): boolean =>
    excluded.some((p) => (p.endsWith('/') ? f.startsWith(p) : f === p));
  // The harness decides the language. A C harness is built as C, so a stray C++ file elsewhere in
  // the tree (a language binding under contrib/, say) cannot turn the whole build into C++ and
  // break C code that is valid C only.
  const cpp = /\.(cc|cpp|cxx)$/i.test(harness);
  const sources = index.map.files.filter(
    (f) => (cpp ? /\.(c|cc|cpp|cxx)$/i : /\.c$/i).test(f) && !mainFiles.has(f) && !isExcluded(f),
  );
  const compiler = options.compiler ?? (cpp ? 'g++' : 'gcc');
  const dirs = new Set<string>([root]);
  // Vendored copies (third_party, vendor, external) carry their own versions of the same headers.
  // On the include path they shadow the real ones and the project stops compiling for reasons that
  // have nothing to do with the target, so they are left out.
  const vendored = /(^|\/)(third_party|third-party|vendor|external|node_modules)(\/|$)/i;
  for (const f of index.map.files) {
    const abs = resolve(root, f);
    if (vendored.test(relative(root, abs))) continue;
    dirs.add(dirname(abs));
  }
  const bin = join(work, 'verify-bin');

  // Some libraries ship without the headers their own build system generates, and then nothing
  // compiles. Write the ones the tree can produce (a `.in` template, a CMake export header) into a
  // scratch include directory, and say which ones were written.
  const genDir = join(work, 'generated-include');
  const materialised = materialiseGeneratedHeaders(
    root,
    (inc) => resolvesIn(inc, [...dirs]),
    genDir,
  );
  // `-I` also applies to `<...>` includes, so a project directory holding a header named like a
  // system one (libcbor ships src/cbor/strings.h) captures `#include <strings.h>` and the build
  // breaks for reasons that have nothing to do with the target. Such directories go on `-iquote`
  // only, which affects quoted includes and leaves the angle-bracket path alone.
  const includeDirs: string[] = [];
  for (const d of dirs) includeDirs.push(`-iquote${mapPath(d)}`);
  for (const d of dirs) if (!shadowsSystemHeader(d)) includeDirs.push(`-I${mapPath(d)}`);
  if (materialised.written.length > 0) {
    includeDirs.push(`-iquote${mapPath(genDir)}`);
    includeDirs.push(`-I${mapPath(genDir)}`);
  }

  const buildArgs = (srcs: readonly string[]): string[] => [
    '-fsanitize=address,undefined',
    '-fno-omit-frame-pointer',
    '-fno-sanitize-recover=undefined',
    '-Wl,--allow-multiple-definition',
    '-g',
    '-O0',
    ...includeDirs,
    ...srcs.map((f) => mapPath(resolve(root, f))),
    mapPath(harness),
    '-o',
    mapPath(bin),
    '-lm',
  ];
  const timeoutMs = options.timeoutMs ?? 60_000;
  const wrap = (cmd: string, a: readonly string[]): [string, readonly string[]] =>
    options.wsl === true ? ['wsl', [cmd, ...a]] : [cmd, a];

  const [bc, ba] = wrap(compiler, buildArgs(sources));
  const build = await exec(bc, ba, { cwd: root, timeoutMs: 300_000 });
  if (build.missing) {
    return {
      status: 'tool-missing',
      detail: `${compiler} not found${options.wsl === true ? ' in WSL' : ''}`,
      compiled: sources,
      results: [],
      projectFramesFunctions: [],
    };
  }
  let compiledSources: readonly string[] = sources;
  let droppedSources: readonly string[] = [];
  let buildOk = build.code === 0;
  let buildStderr = build.stderr;
  if (!buildOk) {
    // A project often carries a file that cannot compile on its own: a tool front end whose static
    // helper lives in another conditional branch, a file that needs a dependency header nobody has.
    // Try the translation units one at a time, keep the ones that compile, and relink only then.
    const kept: string[] = [];
    const dropped: string[] = [];
    for (const f of sources) {
      const obj = join(work, `tu-${kept.length}-${f.replace(/[^A-Za-z0-9_.-]/g, '_')}.o`);
      const [cc, ca] = wrap(compiler, [
        '-fsanitize=address,undefined',
        '-fno-omit-frame-pointer',
        '-fno-sanitize-recover=undefined',
        '-g',
        '-O0',
        ...includeDirs,
        '-c',
        mapPath(resolve(root, f)),
        '-o',
        mapPath(obj),
      ]);
      const r = await exec(cc, ca, { cwd: root, timeoutMs: 120_000 });
      if (r.code === 0) kept.push(f);
      else dropped.push(f);
    }
    if (kept.length > 0) {
      const [lc, la] = wrap(compiler, buildArgs(kept));
      const link = await exec(lc, la, { cwd: root, timeoutMs: 300_000 });
      if (link.code === 0) {
        buildOk = true;
        compiledSources = kept;
        droppedSources = dropped;
        buildStderr = '';
      } else {
        buildStderr = link.stderr;
      }
    }
  }
  if (!buildOk) {
    const missing = materialised.unresolved;
    return {
      status: 'build-failed',
      detail:
        missing.length > 0
          ? `${buildStderr.slice(-600)}\nmissing headers nothing in the tree can generate: ${missing.slice(0, 6).join(', ')}`
          : buildStderr.slice(-600),
      compiled: sources,
      results: [],
      projectFramesFunctions: [],
      generatedHeaders: materialised.written,
    };
  }

  const results: InputResult[] = [];
  for (const input of options.inputs) {
    const abs = resolve(root, input);
    const [rc, ra] =
      options.stdin === true
        ? wrap('sh', ['-c', `${mapPath(bin)} < ${mapPath(abs)}`])
        : wrap(mapPath(bin), [mapPath(abs)]);
    const r = await exec(rc, ra, { cwd: work, timeoutMs });
    results.push({
      input,
      exitCode: r.code,
      timedOut: r.stderr.includes('timed out'),
      report: parseSanitizerReport(r.stderr),
    });
  }

  const known = new Set(index.map.functions.map((f) => f.name));
  const hit = results.filter((r) => r.report.sanitizer !== 'none' && r.report.sanitizer !== 'leak');
  const names = [
    ...new Set(hit.flatMap((r) => r.report.frames.map((f) => f.func)).filter((n) => known.has(n))),
  ];
  const coverage =
    options.coverage === true
      ? await measureCoverage({
          root,
          sources: compiledSources,
          harness,
          includeDirs,
          inputs: options.inputs,
          work,
          compiler,
          exec,
          wrap,
          mapPath,
          timeoutMs: 300_000,
        })
      : undefined;
  return {
    status: hit.length > 0 ? 'confirmed' : 'not-triggered',
    detail:
      hit.length > 0
        ? `${hit.length} of ${results.length} input(s) made a sanitizer fire`
        : 'no sanitizer error on the given inputs (this does not prove the code is safe)',
    compiled: compiledSources,
    results,
    projectFramesFunctions: names,
    generatedHeaders: materialised.written,
    droppedSources,
    coverage,
  };
}
