import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import {
  blankNonCode,
  buildFunctionContext,
  buildProjectIndex,
  extractFunctions,
  rankLeads,
} from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-scanner-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function project(files: Record<string, string>): string {
  const root = mkdtempSync(join(dir, 'p-'));
  for (const [name, text] of Object.entries(files)) {
    const full = join(root, name);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, text);
  }
  return root;
}

describe('blankNonCode', () => {
  it('keeps offsets and newlines, blanks comments, strings and preprocessor lines', () => {
    const src = '#define X {\nint a; // {\nchar *s = "}{"; /* } */\n';
    const out = blankNonCode(src);
    expect(out.length).toBe(src.length);
    expect(out).not.toMatch(/[{}]/);
    expect(out.split('\n').length).toBe(src.split('\n').length);
  });
});

describe('extractFunctions', () => {
  it('finds definitions, skips structs, prototypes and control blocks', () => {
    const src = `
struct point { int x; int y; };
static int helper(int a);
static int helper(int a) { if (a) { return a; } return 0; }
int main(int argc, char **argv) {
  char buf[8];
  strcpy(buf, argv[1]);
  return helper(argc);
}
int table[] = { 1, 2, 3 };
`;
    const fns = extractFunctions('a.c', src);
    expect(fns.map((f) => f.name)).toEqual(['helper', 'main']);
    const main = fns[1];
    expect(main?.params).toEqual(['int argc', 'char **argv']);
    expect(main?.calls.map((c) => c.name)).toEqual(['strcpy', 'helper']);
    expect(main?.calls[0]?.args).toBe('buf, argv[1]');
    expect(main?.startLine).toBe(5);
  });

  it('sees through extern "C" and namespaces, and takes the last name of Class::method', () => {
    const src = `
extern "C" {
int c_api(void) { return 1; }
}
namespace ns {
int Foo::bar(int v) const { return c_api() + v; }
}
`;
    const fns = extractFunctions('a.cpp', src);
    expect(fns.map((f) => f.name)).toEqual(['c_api', 'bar']);
  });

  it('ignores braces inside strings and comments', () => {
    const src =
      'int f(void) { const char *s = "}"; /* } */ return 0; }\nint g(void) { return f(); }\n';
    expect(extractFunctions('a.c', src).map((f) => f.name)).toEqual(['f', 'g']);
  });
});

describe('project map', () => {
  const root = project({
    'src/main.c': `
#include "parse.h"
int main(int argc, char **argv) { return run(argv[1]); }
`,
    'src/parse.c': `
int run(const char *path) {
  char line[64];
  FILE *f = fopen(path, "r");
  fgets(line, 256, f);
  return parse_line(line);
}
int parse_line(const char *s) {
  char out[16];
  strcpy(out, s);
  return 0;
}
int unused_safe(int a) { return a + 1; }
`,
    'node_modules/x/skip.c': 'int skipped(void) { return 0; }',
  });
  const index = buildProjectIndex(root);

  it('links callers and callees across files and skips excluded dirs', () => {
    const names = index.map.functions.map((f) => f.name);
    expect(names).toEqual(['main', 'run', 'parse_line', 'unused_safe']);
    const run = index.map.functions.find((f) => f.name === 'run');
    const parse = index.map.functions.find((f) => f.name === 'parse_line');
    expect(run?.callers).toHaveLength(1);
    expect(run?.callees).toEqual([parse?.id]);
    expect(parse?.callers).toEqual([run?.id]);
    expect(index.map.files).toEqual(['src/main.c', 'src/parse.c']);
  });

  it('ranks the input-reachable sink first and records the call chain', () => {
    const leads = rankLeads(index);
    expect(leads).toHaveLength(1);
    expect(leads[0]?.name).toBe('parse_line');
    expect(leads[0]?.cwes).toEqual(['CWE-120']);
    expect(leads[0]?.inputPath).toEqual(['run', 'parse_line']);
  });

  it('builds bounded context with callers and callees', () => {
    const parse = index.map.functions.find((f) => f.name === 'parse_line');
    const ctx = buildFunctionContext(index, parse?.id ?? '', { maxChars: 4000 });
    expect(ctx?.text).toContain('// TARGET src/parse.c');
    expect(ctx?.text).toContain('// CALLER src/parse.c');
    expect(ctx?.text).toContain('parse_line(line)');
    const small = buildFunctionContext(index, parse?.id ?? '', { maxChars: 120 });
    expect(small?.text.length).toBeLessThanOrEqual(120);
    expect(buildFunctionContext(index, 'nope')).toBeNull();
  });
});
