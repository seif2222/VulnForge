import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { extractFunctions } from './extract.js';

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

describe('generateHarness: struct, FILE* and callback parameters', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vulnforge-harness2-'));
  writeFileSync(
    join(dir, 'buffer.h'),
    `typedef struct {
  char *buf;
  int buf_len;
  int cur_pos;
} Buffer;
`,
  );

  it('fills a struct instance from its own char and length fields', () => {
    const h = generateHarness(def(['Buffer *ds']), dir);
    expect(h.ok).toBe(true);
    if (!h.ok) return;
    expect(h.code).toContain('a0->buf = (void *)data;');
    expect(h.code).toContain('a0->buf_len = (__typeof__(a0->buf_len))n;');
    expect(h.plan.filledFields).toContain('Buffer.buf=input');
    expect(h.plan.zeroInitialised).toBeUndefined();
  });

  it('zero-initialises a struct it has no fields for, and says so', () => {
    const h = generateHarness(def(['struct mystery *m']), dir);
    expect(h.ok).toBe(true);
    if (!h.ok) return;
    expect(h.plan.zeroInitialised).toBe(true);
    expect(h.code).toContain('calloc(1, sizeof(struct mystery))');
  });

  it('backs a FILE * with a temp file seeded from the input', () => {
    const h = generateHarness(def(['FILE *in']), dir);
    expect(h.ok).toBe(true);
    if (!h.ok) return;
    expect(h.code).toContain('mkstemp');
    expect(h.code).toContain('fdopen');
    expect(h.code).toContain('unlink(t0);');
  });

  it('stubs a callback with a matching signature', () => {
    const h = generateHarness(
      def(['const char *s', 'int (*cb)(void *, const char *, size_t)']),
      dir,
    );
    expect(h.ok).toBe(true);
    if (!h.ok) return;
    expect(h.code).toContain('static int cb1(void *, const char *, size_t) { return 0; }');
    expect(h.code).toContain('f(a0, cb1)');
  });

  it('fills a char-typedef field such as SXML_CHAR*, which a word-boundary char check misses', () => {
    const dsDir = mkdtempSync(join(tmpdir(), 'vulnforge-harness3-'));
    writeFileSync(
      join(dsDir, 'ds.h'),
      `typedef char SXML_CHAR;
typedef struct _DataSourceBuffer {
  SXML_CHAR* buf;
  int buf_len;
  int cur_pos;
} DataSourceBuffer;
`,
    );
    const h = generateHarness(def(['DataSourceBuffer* ds']), dsDir);
    expect(h.ok).toBe(true);
    if (!h.ok) return;
    expect(h.code).toContain('a0->buf = (void *)data;');
    expect(h.code).toContain('a0->buf_len = (__typeof__(a0->buf_len))n;');
  });

  it('still refuses void *, which is how a fabricated crash got in once', () => {
    const h = generateHarness(def(['void *ctx']), dir);
    expect(h.ok).toBe(false);
  });
});

describe('generateHarness resolves project typedefs', () => {
  it('maps a byte-pointer alias, a function-pointer typedef and bool', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-harness4-'));
    try {
      writeFileSync(
        join(dir, 'types.h'),
        'typedef const unsigned char *data_t;\ntypedef void *(*alloc_t)(size_t);\ntypedef struct { int x; } tag_t;\n',
      );
      writeFileSync(
        join(dir, 'a.c'),
        '#include "types.h"\nint load(data_t buf, size_t n, alloc_t alloc, bool flag) { return (int)n + flag; }\n',
      );
      const [def] = extractFunctions('a.c', readFileSync(join(dir, 'a.c'), 'utf8'));
      const r = generateHarness(def!, dir);
      expect(r.ok).toBe(true);
      if (r.ok)
        expect(r.plan.args.map((a) => a.kind)).toEqual(['bytes', 'length', 'callback', 'int']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
