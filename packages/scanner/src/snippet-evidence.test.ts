import { describe, expect, it } from 'vitest';
import { snippetEvidence } from './snippet-evidence.js';

describe('snippetEvidence', () => {
  it('reports sink kind, size source, parameters and the call line', () => {
    const text = snippetEvidence('void copy_it(char *d, char *s, int n) {\n  memcpy(d, s, n);\n}');
    expect(text).toContain('parameters: d, s, n');
    expect(text).toContain('sink memcpy');
    expect(text).toContain('size source parameter');
    expect(text).toContain('line: memcpy(d, s, n);');
  });

  it('never prints the function name', () => {
    expect(snippetEvidence('void secret_name(char *s) { strcpy(s, s); }')).not.toContain(
      'secret_name',
    );
  });

  it('says so when nothing risky is found', () => {
    expect(snippetEvidence('int f(int a) { return a + 1; }')).toContain(
      'no risky calls or reads found',
    );
  });

  it('marks a literal format and a constant size', () => {
    expect(snippetEvidence('void f(void) { printf("hi"); }')).toContain('literal format: yes');
    expect(snippetEvidence('void f(char *d, char *s) { memcpy(d, s, 4); }')).toContain(
      'size source constant',
    );
  });

  it('is deterministic and bounded', () => {
    const calls = Array.from({ length: 40 }, () => 'strcpy(a, b);').join('\n');
    const code = `void f(char *a, char *b) {\n${calls}\n}`;
    const text = snippetEvidence(code);
    expect(text).toBe(snippetEvidence(code));
    expect(text.length).toBeLessThanOrEqual(1200);
    expect(text).toContain('more facts left out');
  });

  it('handles text that is not C', () => {
    expect(snippetEvidence('not c at all')).toBe('No function could be read.');
  });
});
