import { describe, expect, it } from 'vitest';
import { findLoopExitReads } from './loop-exit-read.js';

describe('loop exit read', () => {
  it('catches the mustach shape: a loop to the length, then another buffer at that index', () => {
    const body = `int f(const char *clstr, const char *term, unsigned cllen)
{
	unsigned l;
	for (l = 0 ; l < cllen && clstr[l] == '}' ; l++);
	if (l < cllen) {
		return 1;
	} else {
		if (term[l] != '}')
			return 2;
	}
	return 0;
}`;
    const hits = findLoopExitReads(body, 1);
    expect(hits).toHaveLength(1);
    expect(hits[0]?.line).toBe(8);
    expect(hits[0]?.cwe).toBe('CWE-125');
    expect(hits[0]?.why).toContain('cllen');
  });

  it('says nothing when the index is re-tested before the read', () => {
    const body = `int f(const char *a, const char *b, unsigned n)
{
	unsigned i;
	for (i = 0 ; i < n && a[i] != 0 ; i++);
	if (i < n && b[i] != 0) return 1;
	return 0;
}`;
    expect(findLoopExitReads(body, 1)).toEqual([]);
  });

  it('says nothing when the read is of the array the loop tested', () => {
    const body = `int f(const char *a, unsigned n)
{
	unsigned i;
	for (i = 0 ; i < n && a[i] != 0 ; i++);
	if (a[i] != 0) return 1;
	return 0;
}`;
    expect(findLoopExitReads(body, 1)).toEqual([]);
  });

  it('says nothing for a loop bounded by something that is not a length', () => {
    const body = `int f(const char *a, const char *b, int k)
{
	int i;
	for (i = 0 ; i < k && a[i] != 0 ; i++);
	if (b[i] != 0) return 1;
	return 0;
}`;
    expect(findLoopExitReads(body, 1)).toEqual([]);
  });
});
