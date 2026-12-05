import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { buildProjectIndex } from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-map-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** A file with one function, enough for the map to list it. */
function lib(name: string): string {
  return `int ${name}(int x) { return x + 1; }\n`;
}

mkdirSync(join(dir, 'src'), { recursive: true });
mkdirSync(join(dir, 'unittest'), { recursive: true });
mkdirSync(join(dir, 'tests'), { recursive: true });
mkdirSync(join(dir, 'fuzz'), { recursive: true });
mkdirSync(join(dir, 'harnesses'), { recursive: true });
mkdirSync(join(dir, 'oss-fuzz'), { recursive: true });
writeFileSync(join(dir, 'src', 'lib.c'), lib('real_function'));
writeFileSync(join(dir, 'unittest', 't1.c'), lib('unittest_main'));
writeFileSync(join(dir, 'tests', 'unit.c'), lib('tests_main'));
writeFileSync(join(dir, 'fuzz', 'target.c'), lib('fuzz_dir_main'));
writeFileSync(join(dir, 'harnesses', 'h.c'), lib('harness_dir_main'));
writeFileSync(join(dir, 'harness_afl.c'), lib('harness_afl_main'));
writeFileSync(join(dir, 'afl_harness.c'), lib('afl_harness_main'));
writeFileSync(join(dir, 'fuzz_target.c'), lib('fuzz_target_main'));
writeFileSync(join(dir, 'example.c'), lib('example_main'));
writeFileSync(join(dir, 'cbor_load_fuzzer.cc'), lib('fuzzer_suffix_main'));
writeFileSync(join(dir, 'oss-fuzz', 'cbor_load_fuzzer.cc'), lib('ossfuzz_dir_main'));

function names(includeTests: boolean): string[] {
  const index = buildProjectIndex(dir, includeTests ? { includeTests: true } : {});
  return index.map.functions.map((f) => f.name).sort();
}

describe('project map test and harness exclusion', () => {
  it('keeps only the library code by default', () => {
    expect(names(false)).toEqual(['real_function']);
  });

  it('skips unittest folders and harness files', () => {
    const kept = buildProjectIndex(dir).map.files.map((f) => f.split(/[\\/]/).join('/'));
    expect(kept).toEqual(['src/lib.c']);
  });

  it('includes tests, unittest folders and harnesses when asked', () => {
    expect(names(true)).toEqual([
      'afl_harness_main',
      'example_main',
      'fuzz_dir_main',
      'fuzz_target_main',
      'fuzzer_suffix_main',
      'harness_afl_main',
      'harness_dir_main',
      'ossfuzz_dir_main',
      'real_function',
      'tests_main',
      'unittest_main',
    ]);
  });
});

const fmtDir = mkdtempSync(join(tmpdir(), 'vf-fmt-'));
afterAll(() => rmSync(fmtDir, { recursive: true, force: true }));
writeFileSync(
  join(fmtDir, 'fmt.c'),
  [
    '#include <stdio.h>',
    'void literal_format(void) { printf("done %d\\n", 1); }',
    'void variable_format(const char *fmt) { printf(fmt, 1); }',
    'void literal_fprintf(FILE *f) { fprintf(f, "done\\n"); }',
    'void variable_fprintf(FILE *f, const char *fmt) { fprintf(f, fmt, 1); }',
    '',
  ].join('\n'),
);

describe('format string leads', () => {
  const index = buildProjectIndex(fmtDir);
  const sinksFor = (name: string): string[] =>
    (index.map.functions.find((f) => f.name === name)?.sinks ?? []).map((s) => s.cwe);

  it('drops a call whose format argument is a literal', () => {
    expect(sinksFor('literal_format')).toEqual([]);
    expect(sinksFor('literal_fprintf')).toEqual([]);
  });

  it('keeps a call whose format argument is not a literal', () => {
    expect(sinksFor('variable_format')).toEqual(['CWE-134']);
    expect(sinksFor('variable_fprintf')).toEqual(['CWE-134']);
  });
});

const sizeDir = mkdtempSync(join(tmpdir(), 'vf-size-'));
afterAll(() => rmSync(sizeDir, { recursive: true, force: true }));
writeFileSync(
  join(sizeDir, 'sizes.c'),
  [
    '#include <string.h>',
    'void copy_tied(char *dst, const char *src) { memcpy(dst, src, strlen(src)); }',
    'void copy_param(char *dst, const char *src, unsigned long n) { memcpy(dst, src, n); }',
    'void copy_const(char *dst, const char *src) { memcpy(dst, src, 8); }',
    '',
  ].join('\n'),
);

describe('size argument evidence', () => {
  const index = buildProjectIndex(sizeDir);
  const sinkFor = (name: string) =>
    index.map.functions.find((f) => f.name === name)?.sinks.find((s) => s.sink === 'memcpy');

  it('reads a size that is the source length as weak evidence', () => {
    const sink = sinkFor('copy_tied');
    expect(sink?.why).toContain("source buffer's own length");
    expect(sink?.weight).toBe(2);
  });

  it('keeps a size from a parameter at full weight', () => {
    const sink = sinkFor('copy_param');
    expect(sink?.why).toContain('parameter n');
    expect(sink?.weight).toBe(4);
  });

  it('drops a constant size to a weak signal', () => {
    const sink = sinkFor('copy_const');
    expect(sink?.why).toContain('constant');
    expect(sink?.weight).toBe(1);
  });
});
