import { describe, expect, it } from 'vitest';

import { parseGcov } from './coverage.js';

describe('parseGcov', () => {
  it('reads per-file line counts and totals them', () => {
    const out = [
      "File '/p/src/a.c'",
      'Lines executed:50.00% of 100',
      'Branches executed:10.00% of 20',
      '',
      "File '/p/src/b.c'",
      'Lines executed:10.00% of 50',
      '',
    ].join('\n');
    const r = parseGcov(out);
    expect(r.files.map((f) => [f.file, f.percent, f.lines])).toEqual([
      ['/p/src/a.c', 50, 100],
      ['/p/src/b.c', 10, 50],
    ]);
    expect(r.lines).toBe(150);
    expect(r.executed).toBe(55);
  });

  it('ignores a summary line that belongs to no file', () => {
    expect(parseGcov('Lines executed:99.00% of 100\n').files).toEqual([]);
  });
});
