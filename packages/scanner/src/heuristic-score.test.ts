import { describe, expect, it } from 'vitest';
import { scoreSnippet } from './heuristic-score.js';

describe('scoreSnippet', () => {
  it('scores an unbounded copy above a bounded one', () => {
    const bad = scoreSnippet('void f(char *s) { char b[8]; strcpy(b, s); }');
    const good = scoreSnippet('void f(char *s) { char b[8]; memcpy(b, s, 8); }');
    expect(bad.functions).toBe(1);
    expect(bad.sinks).toContain('strcpy');
    expect(bad.score).toBeGreaterThan(good.score);
  });

  it('weights a parameter-sized copy above a constant-sized one', () => {
    const param = scoreSnippet('void f(char *d, char *s, int n) { memcpy(d, s, n); }');
    const constant = scoreSnippet('void f(char *d, char *s) { memcpy(d, s, 4); }');
    expect(param.score).toBe(4);
    expect(constant.score).toBe(1);
  });

  it('counts repeats of the same call at a quarter', () => {
    const r = scoreSnippet('void f(char *d, char *s) { strcpy(d, s); strcpy(d, s); }');
    expect(r.score).toBe(8.75);
  });

  it('returns zero when no function can be read', () => {
    expect(scoreSnippet('not c at all')).toEqual({ score: 0, functions: 0, sinks: [] });
  });

  it('ignores format calls with a literal format', () => {
    expect(scoreSnippet('void f(void) { printf("hi"); }').score).toBe(0);
  });
});
