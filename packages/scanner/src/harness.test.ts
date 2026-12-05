import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import type { FunctionDef } from './extract.js';
import { generateHarness } from './harness.js';

function def(params: readonly string[]): FunctionDef {
  return {
    id: 'x.c:f:1',
    name: 'f',
    file: 'x.c',
    startLine: 1,
    endLine: 1,
    signature: `int f(${params.join(', ')})`,
    params,
    body: '',
    calls: [],
  };
}

describe('generateHarness parameter types', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vulnforge-harness-'));
  writeFileSync(join(dir, 'x.c'), 'int f(const char *s, int n) { return n; }\n');

  it('feeds char* from the input', () => {
    const r = generateHarness(def(['const char *s', 'int n']), dir);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.plan.args.map((a) => a.kind)).toEqual(['string', 'length']);
  });

  it('feeds unsigned char* from the input as exact bytes', () => {
    const r = generateHarness(def(['unsigned char *buf', 'size_t n']), dir);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.plan.args.map((a) => a.kind)).toEqual(['bytes', 'length']);
  });

  it('refuses void*, which is an opaque context or out-parameter, not a buffer', () => {
    const r = generateHarness(def(['const char *ptr', 'int len', 'void *fn_data']), dir);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toContain('cannot build');
  });

  it('refuses a pointer-to-pointer', () => {
    const r = generateHarness(def(['char **out']), dir);
    expect(r.ok).toBe(false);
  });

  rmSync(dir, { recursive: true, force: true });
});
