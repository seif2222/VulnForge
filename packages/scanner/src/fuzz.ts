import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';

import type { Exec } from './external.js';
import { generateHarness } from './harness.js';
import type { FunctionDef } from './extract.js';
import type { ProjectIndex } from './project-map.js';
import { verifyWithSanitizers, type InputResult, type VerifyResult } from './verify.js';

/** Small deterministic PRNG so a run can be repeated from its seed. */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const MAGIC = [
  '%s%n%x',
  '../../../etc/passwd',
  '-1',
  '2147483647',
  '4294967295',
  '0',
  '\0\0\0\0',
  '\xff\xff\xff\xff',
  '{[(',
  '"',
  '\\',
  '\n\n',
  '9999999999999999999',
];

export function defaultSeeds(): Buffer[] {
  const seeds = [
    Buffer.alloc(0),
    Buffer.from('A'),
    Buffer.from('0'),
    Buffer.from('hello world\n'),
    Buffer.from('%s%s%s%n'),
  ];
  for (const n of [16, 64, 256, 1024, 4096]) seeds.push(Buffer.alloc(n, 0x41));
  for (const m of MAGIC) seeds.push(Buffer.from(m, 'latin1'));
  return seeds;
}

export function mutate(input: Buffer, rand: () => number): Buffer {
  const pick = (n: number): number => Math.floor(rand() * n);
  const b = Buffer.from(input);
  const rounds = 1 + pick(3);
  let cur: Buffer = b;
  for (let r = 0; r < rounds; r++) {
    const op = pick(6);
    if (op === 0 && cur.length > 0) {
      const c = Buffer.from(cur);
      c[pick(c.length)] = pick(256);
      cur = c;
    } else if (op === 1) {
      const at = pick(cur.length + 1);
      cur = Buffer.concat([cur.subarray(0, at), Buffer.from([pick(256)]), cur.subarray(at)]);
    } else if (op === 2 && cur.length > 0) {
      const at = pick(cur.length);
      cur = Buffer.concat([cur.subarray(0, at), cur.subarray(at + 1)]);
    } else if (op === 3 && cur.length > 0) {
      const from = pick(cur.length);
      const len = 1 + pick(Math.min(16, cur.length - from));
      const chunk = cur.subarray(from, from + len);
      const times = 2 + pick(40);
      cur = Buffer.concat([
        cur.subarray(0, from),
        ...Array<Buffer>(times).fill(chunk),
        cur.subarray(from),
      ]);
    } else if (op === 4) {
      const m = Buffer.from(MAGIC[pick(MAGIC.length)] as string, 'latin1');
      const at = pick(cur.length + 1);
      cur = Buffer.concat([cur.subarray(0, at), m, cur.subarray(at)]);
    } else if (op === 5 && cur.length > 1) {
      cur = cur.subarray(0, pick(cur.length));
    }
    if (cur.length > 60_000) cur = cur.subarray(0, 60_000);
  }
  return cur;
}

/** Calls that act on the machine. A fuzz harness must never run code that reaches them. */
export const DANGEROUS_CALLS: ReadonlySet<string> = new Set([
  'system',
  'popen',
  'execl',
  'execle',
  'execlp',
  'execv',
  'execve',
  'execvp',
  'execvpe',
  'fork',
  'vfork',
  'kill',
  'killpg',
  'remove',
  'unlink',
  'unlinkat',
  'rmdir',
  'rename',
  'chmod',
  'chown',
  'truncate',
  'ftruncate',
  'symlink',
  'link',
  'mkfifo',
  'mount',
  'umount',
  'reboot',
  'shutdown',
  'setuid',
  'setgid',
  'chroot',
  'socket',
  'connect',
  'sendto',
  'send',
  'ShellExecute',
  'ShellExecuteA',
  'ShellExecuteW',
  'CreateProcess',
  'CreateProcessA',
  'CreateProcessW',
  'WinExec',
  'DeleteFile',
  'DeleteFileA',
  'DeleteFileW',
]);

/** Name of a dangerous call reachable from the function through project code, or null. */
export function reachableDangerousCall(index: ProjectIndex, functionId: string): string | null {
  const byId = new Map(index.map.functions.map((f) => [f.id, f]));
  const seen = new Set<string>();
  const stack = [functionId];
  while (stack.length > 0) {
    const id = stack.pop() as string;
    if (seen.has(id)) continue;
    seen.add(id);
    const n = byId.get(id);
    if (n === undefined) continue;
    const hit = n.externalCalls.find((c) => DANGEROUS_CALLS.has(c));
    if (hit !== undefined) return hit;
    stack.push(...n.callees);
  }
  return null;
}

export interface FuzzCrash {
  /** kind + top project frame, used to group repeats. */
  readonly signature: string;
  readonly count: number;
  readonly input: string;
  readonly inputBytes: number;
  readonly report: InputResult['report'];
  /** Set when the crash may come from how the harness calls the function rather than from a bug in it. */
  readonly suspect: string | null;
}

export interface FuzzOptions {
  readonly iterations?: number;
  readonly seed?: number;
  readonly seedFiles?: readonly Buffer[];
  readonly workDir?: string;
  readonly exec?: Exec;
  readonly compiler?: string;
  readonly wsl?: boolean;
  /** Also rebuild with gcov and report how much of the project the campaign reached. */
  readonly coverage?: boolean;
}

export interface FuzzResult {
  readonly status:
    'crashes-found' | 'no-crash' | 'harness-unsupported' | 'build-failed' | 'tool-missing';
  readonly detail: string;
  readonly functionId: string;
  readonly harnessPath: string | null;
  readonly tried: number;
  readonly randomSeed: number;
  readonly crashes: readonly FuzzCrash[];
  readonly verify: VerifyResult | null;
}

/**
 * Generates a harness for one function, builds it with ASan+UBSan, and runs seed plus mutated inputs.
 * A crash is a reproducible input. Finding none proves nothing.
 */
export async function fuzzFunction(
  root: string,
  index: ProjectIndex,
  functionId: string,
  options: FuzzOptions = {},
): Promise<FuzzResult> {
  const iterations = options.iterations ?? 200;
  const randomSeed = options.seed ?? 1;
  const base = { functionId, randomSeed };
  const def = index.defs.get(functionId);
  if (def === undefined) {
    return {
      ...base,
      status: 'harness-unsupported',
      detail: 'unknown function id',
      harnessPath: null,
      tried: 0,
      crashes: [],
      verify: null,
    };
  }
  const danger = reachableDangerousCall(index, functionId);
  if (danger !== null) {
    return {
      ...base,
      status: 'harness-unsupported',
      detail: `refused: the function can reach ${danger}(), and fuzzing would run it on this machine`,
      harnessPath: null,
      tried: 0,
      crashes: [],
      verify: null,
    };
  }
  const h = generateHarness(def, root);
  if (!h.ok) {
    return {
      ...base,
      status: 'harness-unsupported',
      detail: h.reason,
      harnessPath: null,
      tried: 0,
      crashes: [],
      verify: null,
    };
  }
  const work = resolve(options.workDir ?? join(root, '.vulnforge-fuzz', def.name));
  const inDir = join(work, 'inputs');
  mkdirSync(inDir, { recursive: true });
  const harnessPath = join(work, 'harness.c');
  writeFileSync(harnessPath, h.code);

  return runCampaign(root, index, {
    functionId,
    harnessPath,
    work,
    excludeFiles: h.includesSource ? [def.file] : [],
    randomSeed,
    iterations,
    seedFiles: options.seedFiles ?? [],
    suspect: ownershipSuspect(def),
    // Any struct argument can hand the function a NULL buffer: zero-initialised
    // fields, or fields the generator filled only partly.
    zeroInitialised: h.plan.zeroInitialised === true || (h.plan.filledFields?.length ?? 0) > 0,
    options,
  });
}

function ownershipSuspect(def: FunctionDef): string | null {
  const paramNames = def.params.map((p) => /(\w+)\s*$/.exec(p)?.[1] ?? '').filter((n) => n !== '');
  const takesOwnership = def.calls.some(
    (c) =>
      (c.name === 'free' || c.name === 'realloc') &&
      paramNames.some((n) => new RegExp(`\\b${n}\\b`).test(c.args)),
  );
  return takesOwnership
    ? 'the function frees or reallocates a pointer parameter; the harness passes its own buffer, so this crash may be caused by the harness'
    : null;
}

interface CampaignInput {
  readonly functionId: string;
  readonly harnessPath: string;
  readonly work: string;
  readonly excludeFiles: readonly string[];
  readonly randomSeed: number;
  readonly iterations: number;
  readonly seedFiles: readonly Buffer[];
  readonly suspect: string | null;
  /** The harness could only zero-initialise a struct argument; its crashes are suspect. */
  readonly zeroInitialised: boolean;
  readonly options: FuzzOptions;
}

async function runCampaign(
  root: string,
  index: ProjectIndex,
  c: CampaignInput,
): Promise<FuzzResult> {
  const { options, harnessPath, work } = c;
  const base = { functionId: c.functionId, randomSeed: c.randomSeed };
  const inDir = join(work, 'inputs');
  mkdirSync(inDir, { recursive: true });
  const rand = mulberry32(c.randomSeed);
  const seeds = [...defaultSeeds(), ...c.seedFiles];
  const inputs: Buffer[] = [...seeds];
  while (inputs.length < c.iterations + seeds.length) {
    inputs.push(mutate(seeds[Math.floor(rand() * seeds.length)] as Buffer, rand));
  }
  const paths = inputs.map((buf, i) => {
    const p = join(inDir, `in-${String(i).padStart(5, '0')}.bin`);
    writeFileSync(p, buf);
    return p;
  });

  const verify = await verifyWithSanitizers(root, index, {
    harness: harnessPath,
    inputs: paths,
    workDir: work,
    excludeFiles: c.excludeFiles,
    ...(options.coverage === true ? { coverage: true } : {}),
    ...(options.exec === undefined ? {} : { exec: options.exec }),
    ...(options.compiler === undefined ? {} : { compiler: options.compiler }),
    ...(options.wsl === undefined ? {} : { wsl: options.wsl }),
  });
  if (verify.status === 'build-failed' || verify.status === 'tool-missing') {
    return {
      ...base,
      status: verify.status,
      detail: verify.detail,
      harnessPath,
      tried: 0,
      crashes: [],
      verify,
    };
  }

  const groups = new Map<string, { count: number; best: InputResult; size: number }>();
  verify.results.forEach((r, i) => {
    if (r.report.sanitizer === 'none' || r.report.sanitizer === 'leak') return;
    const top =
      r.report.frames.find((f) => index.map.functions.some((fn) => fn.name === f.func)) ??
      r.report.frames[0];
    const sig = `${r.report.sanitizer}:${r.report.kind}@${top === undefined ? '?' : `${top.func}:${top.line}`}`;
    const size = (inputs[i] as Buffer).length;
    const g = groups.get(sig);
    if (g === undefined) groups.set(sig, { count: 1, best: r, size });
    else {
      g.count++;
      if (size < g.size) {
        g.best = r;
        g.size = size;
      }
    }
  });
  const zeroSuspect =
    'the harness could only zero-initialise a struct argument, so this crash may come from the harness rather than from the function';
  const kept = [...groups.entries()].filter(([signature]) => {
    if (!c.zeroInitialised) return true;
    // A zeroed struct hands the function a NULL buffer. Reading through it is the
    // harness's doing, not the project's, so it is dropped instead of counted.
    return !/null pointer/i.test(signature);
  });
  const crashes: FuzzCrash[] = kept.map(([signature, g]) => ({
    signature,
    count: g.count,
    input: g.best.input,
    inputBytes: g.size,
    report: g.best.report,
    suspect: c.zeroInitialised ? zeroSuspect : c.suspect,
  }));
  return {
    ...base,
    status: crashes.length > 0 ? 'crashes-found' : 'no-crash',
    detail:
      crashes.length > 0
        ? `${crashes.length} distinct crash(es) in ${inputs.length} inputs`
        : `no sanitizer error in ${inputs.length} inputs (proves nothing about safety)`,
    harnessPath,
    tried: inputs.length,
    crashes,
    verify,
  };
}

export interface CustomHarnessOptions extends FuzzOptions {
  /** Project files or folders (relative, forward slashes, trailing / for folders) to leave out of the build. */
  readonly exclude?: readonly string[];
}

/** Reads regular files (up to 64 KB, at most 500) from a folder as seed inputs. */
export function readSeedDir(dir: string): Buffer[] {
  const out: Buffer[] = [];
  const walkDir = (d: string): void => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (out.length >= 500) return;
      const p = join(d, e.name);
      if (e.isDirectory()) walkDir(p);
      else if (e.isFile() && statSync(p).size <= 65_536) out.push(readFileSync(p));
    }
  };
  walkDir(dir);
  return out;
}

/**
 * Fuzzes a hand-written harness: a main() that reads the file in argv[1] and drives the project's
 * public API with it. This is how struct-taking code is covered. The harness is compiled with every
 * project source (minus `exclude`) under ASan+UBSan.
 */
export async function fuzzCustomHarness(
  root: string,
  index: ProjectIndex,
  harness: string,
  options: CustomHarnessOptions = {},
): Promise<FuzzResult> {
  const harnessPath = resolve(root, harness);
  const label = `harness:${basename(harnessPath)}`;
  const base = { functionId: label, randomSeed: options.seed ?? 1 };
  if (!existsSync(harnessPath)) {
    return {
      ...base,
      status: 'harness-unsupported',
      detail: `harness file not found: ${harnessPath}`,
      harnessPath: null,
      tried: 0,
      crashes: [],
      verify: null,
    };
  }
  const text = readFileSync(harnessPath, 'utf8');
  const hit = [...DANGEROUS_CALLS].find((n) => new RegExp(`\\b${n}\\s*\\(`).test(text));
  if (hit !== undefined) {
    return {
      ...base,
      status: 'harness-unsupported',
      detail: `refused: the harness itself calls ${hit}()`,
      harnessPath: null,
      tried: 0,
      crashes: [],
      verify: null,
    };
  }
  const excluded = index.map.files.filter((f) =>
    (options.exclude ?? []).some((x) => (x.endsWith('/') ? f.startsWith(x) : f === x)),
  );
  // Refuse when any project code that stays in the build can reach a dangerous call.
  for (const fn of index.map.functions) {
    if (excluded.includes(fn.file)) continue;
    const d = fn.externalCalls.find((c) => DANGEROUS_CALLS.has(c));
    if (d !== undefined) {
      return {
        ...base,
        status: 'harness-unsupported',
        detail: `refused: ${fn.name}() in ${fn.file} calls ${d}(); exclude that file with --exclude or fuzz a single function instead`,
        harnessPath: null,
        tried: 0,
        crashes: [],
        verify: null,
      };
    }
  }
  const work = resolve(
    options.workDir ?? join(root, '.vulnforge-fuzz', label.replace(/[^\w.-]/g, '_')),
  );
  return runCampaign(root, index, {
    functionId: label,
    harnessPath,
    work,
    excludeFiles: excluded,
    randomSeed: options.seed ?? 1,
    iterations: options.iterations ?? 200,
    seedFiles: options.seedFiles ?? [],
    suspect: null,
    zeroInitialised: false,
    options,
  });
}
