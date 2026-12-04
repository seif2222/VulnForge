import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

import { afterAll, describe, expect, it } from 'vitest';

import { buildProjectIndex, fuzzFunction, generateHarness, mulberry32, mutate } from './index.js';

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
  it('explains why a struct parameter is not supported', () => {
    const h = generateHarness(index.defs.get(idOf('takes_struct'))!, root);
    expect(h).toMatchObject({ ok: false });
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
