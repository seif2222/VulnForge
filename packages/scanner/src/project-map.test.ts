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
writeFileSync(join(dir, 'src', 'lib.c'), lib('real_function'));
writeFileSync(join(dir, 'unittest', 't1.c'), lib('unittest_main'));
writeFileSync(join(dir, 'tests', 'unit.c'), lib('tests_main'));
writeFileSync(join(dir, 'fuzz', 'target.c'), lib('fuzz_dir_main'));
writeFileSync(join(dir, 'harnesses', 'h.c'), lib('harness_dir_main'));
writeFileSync(join(dir, 'harness_afl.c'), lib('harness_afl_main'));
writeFileSync(join(dir, 'afl_harness.c'), lib('afl_harness_main'));
writeFileSync(join(dir, 'fuzz_target.c'), lib('fuzz_target_main'));
writeFileSync(join(dir, 'example.c'), lib('example_main'));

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
      'harness_afl_main',
      'harness_dir_main',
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
