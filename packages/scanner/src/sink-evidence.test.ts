import { describe, expect, it } from 'vitest';

import { formatIsLiteral, parameterNames, readSize, splitArgs } from './sink-evidence.js';

describe('splitArgs', () => {
  it('keeps quoted commas and nested calls together', () => {
    expect(splitArgs('buf, "a,b", f(x, y)')).toEqual(['buf', '"a,b"', 'f(x, y)']);
  });
});

describe('formatIsLiteral', () => {
  it('finds the format argument in each call', () => {
    expect(formatIsLiteral('printf', '"%d", n')).toBe(true);
    expect(formatIsLiteral('printf', 'fmt, n')).toBe(false);
    expect(formatIsLiteral('fprintf', 'stderr, "x"')).toBe(true);
    expect(formatIsLiteral('snprintf', 'buf, sizeof(buf), fmt')).toBe(false);
    expect(formatIsLiteral('memcpy', '"x"')).toBe(false);
  });
});

describe('parameterNames', () => {
  it('reads the name off each parameter', () => {
    expect(parameterNames(['const char *s', 'size_t n', 'void'])).toEqual(['s', 'n']);
    expect(parameterNames(['int buf[16]', 'void (*cb)(void)'])).toEqual(['buf', 'cb']);
  });
});

describe('readSize', () => {
  it('reads a constant as a constant', () => {
    const reading = readSize('memcpy', 'dst, src, 16', []);
    expect(reading?.source).toBe('constant');
    expect(reading?.weight).toBe(0.25);
  });

  it('reads sizeof of the destination', () => {
    const reading = readSize('memcpy', 'dst, src, sizeof(dst)', []);
    expect(reading?.source).toBe('destination-size');
    expect(reading?.why).toContain("destination's own size");
  });

  it('reads strlen of the source', () => {
    const reading = readSize('memcpy', 'dst, src, strlen(src)', []);
    expect(reading?.source).toBe('source-length');
    expect(reading?.weight).toBe(0.5);
  });

  it('reads a size that comes from a parameter', () => {
    const reading = readSize('memcpy', 'dst, src, n', ['size_t n']);
    expect(reading?.source).toBe('parameter');
    expect(reading?.why).toContain('n');
    expect(reading?.weight).toBe(1);
  });

  it('says so when the size is computed locally', () => {
    const reading = readSize('memcpy', 'dst, src, len + 1', ['size_t n']);
    expect(reading?.source).toBe('untraced');
    expect(reading?.why).toContain('did not trace');
  });

  it('uses the right argument for each call', () => {
    expect(readSize('calloc', '10, sizeof(int)', [])?.source).toBe('constant');
    expect(readSize('realloc', 'p, n * 2', ['size_t n'])?.source).toBe('parameter');
    expect(readSize('strncpy', 'dst, src, sizeof(dst)', [])?.source).toBe('destination-size');
    expect(readSize('alloca', 'n', ['size_t n'])?.source).toBe('parameter');
  });

  it('has nothing to say about calls without a size', () => {
    expect(readSize('free', 'p', [])).toBeNull();
    expect(readSize('printf', 'fmt', [])).toBeNull();
  });

  it('reports a missing size argument instead of guessing', () => {
    expect(readSize('memcpy', 'dst, src', [])?.source).toBe('untraced');
  });
});
