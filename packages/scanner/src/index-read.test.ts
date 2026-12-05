import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { findIndexReads } from './index-read.js';
import { buildProjectIndex, projectProblem } from './project-map.js';
import { rankLeads } from './rank.js';

const BEOB = `int _beob(DataSourceBuffer* ds)
{
	if (ds == NULL || ds->buf[ds->cur_pos] == NULC || ds->cur_pos >= ds->buf_len)
		return TRUE;

	return FALSE;
}
`;

describe('findIndexReads', () => {
  it('flags a read that comes before its own bounds test', () => {
    const hits = findIndexReads(BEOB, 10);
    expect(hits).toHaveLength(1);
    const hit = hits[0];
    expect(hit?.sink).toBe('index-read');
    expect(hit?.cwe).toBe('CWE-125');
    expect(hit?.line).toBe(12);
    expect(hit?.why).toContain('ds->buf[ds->cur_pos]');
    expect(hit?.why).toContain('ds->cur_pos >= ds->buf_len');
    expect(hit?.why).toContain('after the read');
  });

  it('accepts the correctly ordered check', () => {
    const ordered = `int f(const char *buf, size_t n, size_t i)
{
	if (i >= n || buf[i] == 0)
		return 1;
	return 0;
}
`;
    expect(findIndexReads(ordered, 1)).toEqual([]);
  });

  it('ignores a constant index', () => {
    const constant = `int f(const char *buf, size_t n)
{
	return buf[0] == 0 && n > 0;
}
`;
    expect(findIndexReads(constant, 1)).toEqual([]);
  });

  it('ignores a read with no length comparison at all', () => {
    const unchecked = `char f(char *buf, size_t i)
{
	return buf[i];
}
`;
    expect(findIndexReads(unchecked, 1)).toEqual([]);
  });

  it('ignores a comparison against a literal, which bounds nothing', () => {
    const literal = `int f(char *buf, size_t i)
{
	if (buf[i] == 0 || i > 10)
		return 1;
	return 0;
}
`;
    expect(findIndexReads(literal, 1)).toEqual([]);
  });

  it('finds the read when the condition spans several lines', () => {
    const multiline = `int g(struct d *s)
{
	if (s == NULL ||
	    s->buf[s->pos] == 0 ||
	    s->pos >= s->buf_len)
		return 1;
	return 0;
}
`;
    const hits = findIndexReads(multiline, 1);
    expect(hits).toHaveLength(1);
    expect(hits[0]?.line).toBe(4);
  });
});

describe('the index-read rule in a project', () => {
  it('turns the sxmlc ordering bug into a ranked lead', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-index-read-'));
    try {
      writeFileSync(join(dir, 'parser.c'), BEOB);
      const index = buildProjectIndex(dir);
      expect(projectProblem(dir, index)).toBeNull();
      const leads = rankLeads(index);
      expect(leads).toHaveLength(1);
      expect(leads[0]?.name).toBe('_beob');
      expect(leads[0]?.cwes).toContain('CWE-125');
      expect(leads[0]?.score).toBeGreaterThan(6);
      expect(leads[0]?.sinks[0]?.why).toContain('before the bounds test');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('keeps a unitest folder out of the default lead list', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-unitest-'));
    try {
      writeFileSync(join(dir, 'real.c'), 'int add(int a, int b)\n{\n\treturn a + b;\n}\n');
      const testDir = join(dir, 'unitest');
      mkdirSync(testDir);
      writeFileSync(
        join(testDir, 'unitest.c'),
        'int t(void)\n{\n\tchar b[8];\n\tsprintf(b, "%d", 1);\n\treturn 0;\n}\n',
      );
      const index = buildProjectIndex(dir);
      expect(index.map.files).toEqual(['real.c']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
