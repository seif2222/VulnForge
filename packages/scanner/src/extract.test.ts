import { describe, expect, it } from 'vitest';

import { extractFunctions } from './extract.js';

const MACRO_THEN_DEFINITION = [
  '#include <stddef.h>',
  '#define CLAIM(n) do { \\',
  '    int ok = (n); \\',
  '    (void)ok; \\',
  '  } while (0)',
  '',
  'struct result decode(',
  '    const char *src, size_t n) {',
  '  CLAIM(n);',
  '  return (struct result){0};',
  '}',
  '',
  'int other(int x) { return x + 1; }',
  '',
].join('\n');

const names = (source: string): string[] =>
  extractFunctions('lib.c', source)
    .map((f) => f.name)
    .sort();

describe('function extraction', () => {
  it('finds a definition whose return type starts with a struct keyword', () => {
    expect(names('struct result decode(const char *s) { return r; }\n')).toEqual(['decode']);
  });

  it('still skips a struct type definition', () => {
    expect(names('struct point { int x; int y; };\n')).toEqual([]);
  });

  it('finds the same functions with LF and CRLF line endings', () => {
    const lf = names(MACRO_THEN_DEFINITION);
    const crlf = names(MACRO_THEN_DEFINITION.replace(/\n/g, '\r\n'));
    expect(lf).toEqual(['decode', 'other']);
    expect(crlf).toEqual(lf);
  });
});
