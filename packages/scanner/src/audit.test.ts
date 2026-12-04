import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

import { afterAll, describe, expect, it } from 'vitest';

import { renderAuditMarkdown, runAudit } from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-audit-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const haveGcc = spawnSync('gcc', ['--version']).status === 0;

const root = mkdtempSync(join(dir, 'p-'));
writeFileSync(
  join(root, 'lib.c'),
  `#include <string.h>
#include <stdio.h>
int main(int argc, char **argv) { return parse(argv[1]); }
int parse(const char *s) { char b[8]; strcpy(b, s); return 0; }
int fine(const char *s) { return (int)strlen(s); }
`,
);

describe('runAudit', () => {
  it('without fuzzing reports potential findings only and says so', async () => {
    const { report } = await runAudit(root, { workDir: join(dir, 'w1') });
    expect(report.summary.confirmed).toBe(0);
    expect(report.findings[0]).toMatchObject({
      status: 'potential',
      function: 'parse',
      file: 'lib.c',
    });
    expect(report.findings[0]?.cwes).toContain('CWE-120');
    expect(report.findings[0]?.reproducer).toBeNull();
    expect(report.notes.join(' ')).toContain('Not finding a crash proves nothing');
  });

  it.skipIf(!haveGcc)(
    'with fuzzing confirms the overflow and includes a reproducer',
    async () => {
      const { report } = await runAudit(root, {
        workDir: join(dir, 'w2'),
        fuzz: 2,
        fuzzIterations: 40,
      });
      const f = report.findings.find((x) => x.function === 'parse');
      expect(f?.status).toBe('confirmed');
      expect(f?.cwes.some((c) => /CWE-12[12]|CWE-787/.test(c))).toBe(true);
      expect(f?.reproducer?.run).toContain('./repro');
      const md = renderAuditMarkdown(report);
      expect(md).toContain('Confirmed: parse() in lib.c');
      expect(md).toContain('Reproducer');
    },
    120_000,
  );
});
