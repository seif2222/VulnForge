import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

import type { Exec } from './external.js';
import { generateHarness } from './harness.js';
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

  const rand = mulberry32(randomSeed);
  const seeds = [...defaultSeeds(), ...(options.seedFiles ?? [])];
  const inputs: Buffer[] = [...seeds];
  while (inputs.length < iterations + seeds.length) {
    inputs.push(mutate(seeds[Math.floor(rand() * seeds.length)] as Buffer, rand));
  }
  const paths = inputs.map((buf, i) => {
    const p = join(inDir, `in-${String(i).padStart(4, '0')}.bin`);
    writeFileSync(p, buf);
    return p;
  });

  const verify = await verifyWithSanitizers(root, index, {
    harness: harnessPath,
    inputs: paths,
    workDir: work,
    excludeFiles: h.includesSource ? [def.file] : [],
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
  const paramNames = def.params.map((p) => /(\w+)\s*$/.exec(p)?.[1] ?? '').filter((n) => n !== '');
  const takesOwnership = def.calls.some(
    (c) =>
      (c.name === 'free' || c.name === 'realloc') &&
      paramNames.some((n) => new RegExp(`\\b${n}\\b`).test(c.args)),
  );
  const suspect = takesOwnership
    ? 'the function frees or reallocates a pointer parameter; the harness passes its own buffer, so this crash may be caused by the harness'
    : null;
  const crashes: FuzzCrash[] = [...groups.entries()].map(([signature, g]) => ({
    signature,
    count: g.count,
    input: g.best.input,
    inputBytes: g.size,
    report: g.best.report,
    suspect,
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
