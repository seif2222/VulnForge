import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

import { afterAll, describe, expect, it } from 'vitest';

import {
  buildProjectIndex,
  fuzzCustomHarness,
  fuzzFunction,
  generateHarness,
  mulberry32,
  mutate,
  readSeedDir,
} from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-fuzz-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const haveGcc = spawnSync('gcc', ['--version']).status === 0;

const root = mkdtempSync(join(dir, 'p-'));
writeFileSync(
  join(root, 'lib.c'),
  `#include <string.h>
#include <stdlib.h>
void copy_name(const char *s) {
  char b[8];
  strcpy(b, s);
}
static int sum_bytes(const unsigned char *p, size_t len) {
  int t = 0;
  for (size_t i = 0; i <= len; i++) t += p[i];
  return t;
}
int takes_struct(struct foo *f) { return f != 0; }
void own(char *p, size_t n) { if (n > 4) free(p); free(p); }
int runs_cmd(const char *s) { char c[64]; snprintf(c, 64, "echo %s", s); return system(c); }
int calls_runner(const char *s) { return runs_cmd(s); }
int safe_len(const char *s) { return (int)strlen(s); }
`,
);
const index = buildProjectIndex(root);
const idOf = (name: string): string => index.map.functions.find((f) => f.name === name)?.id ?? '';

describe('generateHarness', () => {
  it('builds a char* harness that includes the source file', () => {
    const h = generateHarness(index.defs.get(idOf('copy_name'))!, root);
    expect(h.ok).toBe(true);
    if (h.ok) {
      expect(h.includesSource).toBe(true);
      expect(h.code).toContain('#include "');
      expect(h.code).toContain('copy_name(a0)');
    }
  });
  it('includes the source for static functions and pairs a pointer with its length', () => {
    const h = generateHarness(index.defs.get(idOf('sum_bytes'))!, root);
    expect(h.ok).toBe(true);
    if (h.ok) {
      expect(h.includesSource).toBe(true);
      expect(h.plan.args.map((a) => a.kind)).toEqual(['bytes', 'length']);
      expect(h.code).toContain('#include "');
    }
  });
  it('builds a harness for a struct parameter instead of refusing it', () => {
    // Structs, FILE* and callbacks were refused until the generator learned to fill them;
    // this fixture is the regression that keeps the refusal from coming back.
    const h = generateHarness(index.defs.get(idOf('takes_struct'))!, root);
    expect(h.ok).toBe(true);
    if (!h.ok) return;
    expect(h.plan.args.map((a) => a.kind)).toContain('struct');
  });
});

describe('mutation', () => {
  it('is deterministic for a seed and bounded', () => {
    const a = mutate(Buffer.from('abcdef'), mulberry32(7));
    const b = mutate(Buffer.from('abcdef'), mulberry32(7));
    expect(a.equals(b)).toBe(true);
    expect(a.length).toBeLessThanOrEqual(60_000);
  });
});

describe.skipIf(!haveGcc)('fuzzFunction (real gcc)', () => {
  it('finds the strcpy overflow and groups it', async () => {
    const r = await fuzzFunction(root, index, idOf('copy_name'), { iterations: 40 });
    expect(r.status).toBe('crashes-found');
    expect(r.crashes[0]?.report.kind).toMatch(/overflow/);
    expect(r.crashes[0]?.signature).toContain('copy_name');
    expect(r.harnessPath).not.toBeNull();
  }, 120_000);
  it('finds the off-by-one over-read in a static function', async () => {
    const r = await fuzzFunction(root, index, idOf('sum_bytes'), { iterations: 40 });
    expect(r.status).toBe('crashes-found');
    expect(r.crashes.map((c) => c.report.kind).join(',')).toMatch(/overflow/);
  }, 120_000);
  it('marks crashes in functions that free their parameter as possible harness artefacts', async () => {
    const r = await fuzzFunction(root, index, idOf('own'), { iterations: 20 });
    expect(r.status).toBe('crashes-found');
    expect(r.crashes.every((c) => c.suspect !== null)).toBe(true);
    const real = await fuzzFunction(root, index, idOf('copy_name'), { iterations: 20 });
    expect(real.crashes.every((c) => c.suspect === null)).toBe(true);
  }, 120_000);
  it('refuses to fuzz anything that can reach system(), directly or through a callee', async () => {
    for (const name of ['runs_cmd', 'calls_runner']) {
      const r = await fuzzFunction(root, index, idOf(name), { iterations: 10 });
      expect(r.status).toBe('harness-unsupported');
      expect(r.detail).toContain('system()');
      expect(r.tried).toBe(0);
    }
  });
  it('finds nothing in a safe function and says that proves nothing', async () => {
    const r = await fuzzFunction(root, index, idOf('safe_len'), { iterations: 40 });
    expect(r.status).toBe('no-crash');
    expect(r.detail).toContain('proves nothing');
  }, 120_000);
});

const harnessMain = `#include <stdio.h>
#include <stdlib.h>
void copy_name(const char *s);
int main(int argc, char **argv) {
  if (argc < 2) return 0;
  FILE *f = fopen(argv[1], "rb");
  if (f == NULL) return 0;
  char buf[4096];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = 0;
  copy_name(buf);
  return 0;
}
`;

const cleanRoot = mkdtempSync(join(dir, 'custom-'));
writeFileSync(
  join(cleanRoot, 'lib.c'),
  'void copy_name(const char *s) { char b[8]; strcpy(b, s); }\n',
);
writeFileSync(join(cleanRoot, 'harness.c'), harnessMain);
const cleanIndex = buildProjectIndex(cleanRoot);

const dirtyRoot = mkdtempSync(join(dir, 'dirty-'));
writeFileSync(
  join(dirtyRoot, 'lib.c'),
  'void copy_name(const char *s) { char b[8]; strcpy(b, s); }\n',
);
writeFileSync(join(dirtyRoot, 'cli.c'), 'int run_it(const char *s) { return system(s); }\n');
writeFileSync(join(dirtyRoot, 'harness.c'), harnessMain);
const dirtyIndex = buildProjectIndex(dirtyRoot);

describe('readSeedDir', () => {
  it('reads the files in a folder as seed inputs', () => {
    const seeds = mkdtempSync(join(dir, 'seeds-'));
    writeFileSync(join(seeds, 'a.toml'), 'x = 1\n');
    writeFileSync(join(seeds, 'b.toml'), 'y = "two"\n');
    const got = readSeedDir(seeds).map((b) => b.toString('utf8'));
    expect(got.sort()).toEqual(['x = 1\n', 'y = "two"\n']);
  });
});

describe.skipIf(!haveGcc)('fuzzCustomHarness (real gcc)', () => {
  it('runs a hand-written whole-input harness and finds the overflow it drives', async () => {
    const r = await fuzzCustomHarness(cleanRoot, cleanIndex, 'harness.c', { iterations: 40 });
    expect(r.status).toBe('crashes-found');
    expect(r.functionId).toBe('harness:harness.c');
    expect(r.crashes[0]?.report.kind).toMatch(/overflow/);
    expect(r.crashes[0]?.signature).toContain('copy_name');
  }, 120_000);
  it('uses seed files alongside the built-in ones', async () => {
    const r = await fuzzCustomHarness(cleanRoot, cleanIndex, 'harness.c', {
      iterations: 10,
      seedFiles: [Buffer.from('a very long seed value')],
    });
    expect(r.status).toBe('crashes-found');
    expect(r.tried).toBeGreaterThan(10);
  }, 120_000);
  it('refuses a missing harness and a harness that calls system() itself', async () => {
    const r = await fuzzCustomHarness(cleanRoot, cleanIndex, 'missing.c', { iterations: 5 });
    expect(r.status).toBe('harness-unsupported');
    expect(r.detail).toContain('harness file not found');
    writeFileSync(join(cleanRoot, 'shells.c'), 'int main(void) { return system("echo hi"); }\n');
    const bad = await fuzzCustomHarness(cleanRoot, cleanIndex, 'shells.c', { iterations: 5 });
    expect(bad.status).toBe('harness-unsupported');
    expect(bad.detail).toContain('the harness itself calls system()');
    expect(bad.tried).toBe(0);
  });
  it('refuses a project whose code can shell out, and runs once that file is excluded', async () => {
    const refused = await fuzzCustomHarness(dirtyRoot, dirtyIndex, 'harness.c', { iterations: 10 });
    expect(refused.status).toBe('harness-unsupported');
    expect(refused.detail).toContain('system()');
    expect(refused.detail).toContain('--exclude');
    const r = await fuzzCustomHarness(dirtyRoot, dirtyIndex, 'harness.c', {
      iterations: 40,
      exclude: ['cli.c'],
    });
    expect(r.status).toBe('crashes-found');
  }, 120_000);
});
