import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

import { afterAll, describe, expect, it } from 'vitest';

import { parseForgeScoreFile, renderAuditMarkdown, runAudit, topLeadOf } from './index.js';
import { LEAD_SEVERITIES, leadSeverity } from './lead-severity.js';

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

  it('gives every finding the band its own score falls into', async () => {
    const { report } = await runAudit(root, { workDir: join(dir, 'w-band') });
    expect(report.findings.length).toBeGreaterThan(0);
    for (const finding of report.findings) {
      expect(finding.severity).toBe(leadSeverity(finding.score));
      expect(LEAD_SEVERITIES).toContain(finding.severity);
    }
    expect(report.topLead?.severity).toBe(leadSeverity(report.topLead?.score ?? 0));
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

  it.skipIf(!haveGcc)(
    'counts only the leads a harness actually ran',
    async () => {
      const dir2 = mkdtempSync(join(dir, 'p2-'));
      writeFileSync(
        join(dir2, 'lib.c'),
        `#include <string.h>
void unsupported(void *p) { char b[8]; strcpy(b, (const char *)p); }
void supported(const char *s) { char b[8]; strcpy(b, s); }
`,
      );
      const { report } = await runAudit(dir2, {
        workDir: join(dir, 'w-nf'),
        fuzz: 4,
        fuzzIterations: 20,
      });
      expect(report.summary.notFuzzed).toBe(1);
      expect(report.summary.fuzzed).toBe(1);
      expect(renderAuditMarkdown(report)).toContain('1 not harnessable');
    },
    120_000,
  );
});

describe('top lead', () => {
  it('carries the rank-1 finding and changes no score', async () => {
    const { report } = await runAudit(root, { workDir: join(dir, 'w-top') });
    const first = report.findings[0];
    expect(first).toBeDefined();
    expect(report.topLead).toMatchObject({
      rank: 1,
      function: first?.function,
      file: first?.file,
      line: first?.line,
      score: first?.score,
      status: first?.status,
    });
    expect(report.topLead).not.toHaveProperty('note');
    // Picking the lead does not touch the ranking itself.
    expect(report.findings.map((f) => f.rank)).toEqual(
      report.findings.map((_, i) => i + 1).slice(0, report.findings.length),
    );
  });

  it('opens the markdown report with the same lead', async () => {
    const { report } = await runAudit(root, { workDir: join(dir, 'w-top-md') });
    const md = renderAuditMarkdown(report);
    const top = md.indexOf('## Top lead (unverified)');
    const next = md.indexOf('## Not checked against osv.dev');
    expect(top).toBeGreaterThan(0);
    expect(next).toBeGreaterThan(top);
    const block = md.slice(top, next);
    expect(block).toContain(report.topLead?.function ?? 'no-function');
    expect(block).toContain(`${report.topLead?.file ?? ''}:${String(report.topLead?.line)}`);
    expect(block).toContain(`- Lead score: ${(report.topLead?.score ?? 0).toFixed(2)}`);
    expect(block).toContain('- Severity: ');
    expect(block).not.toContain('Unverified:');
  });

  it('lists every lead in one table with its band, and says the band is not CVSS', async () => {
    const { report } = await runAudit(root, { workDir: join(dir, 'w-table-md') });
    const md = renderAuditMarkdown(report);
    expect(md).toContain('## Leads at a glance');
    expect(md).toContain(
      '| #   | severity | lead score | forge       | osv.dev    | function | where |',
    );
    for (const finding of report.findings) {
      expect(md).toContain(
        `| ${String(finding.rank)} | ${finding.severity} | ${finding.score.toFixed(2)} |`,
      );
    }
    expect(md).toContain('Severity is a heuristic band from the lead score, not CVSS.');
    expect(md).not.toMatch(/CVSS[ -]?\d/);
  });

  it('is null when nothing was ranked', () => {
    expect(topLeadOf([])).toBeNull();
  });

  it('does not add a note field for a sanitizer-confirmed top lead', () => {
    const base = {
      rank: 1,
      status: 'confirmed' as const,
      file: 'a.c',
      line: 1,
      function: 'f',
      score: 3,
      severity: 'low' as const,
      cwes: ['CWE-120'],
      rootCause: 'x',
      evidence: [],
      forge: null,
      reproducer: null,
      caveat: null,
      osv: { status: 'unchecked' as const, matches: [] },
    };
    expect(topLeadOf([base])).not.toHaveProperty('note');
  });
});

describe('osv.dev check', () => {
  const statuses = (status: 'known' | 'not-in-osv', names: readonly string[]) => () =>
    Promise.resolve({
      report: {
        status: 'checked' as const,
        detail: null,
        queried: [{ ecosystem: 'OSS-Fuzz', name: 'p', advisories: status === 'known' ? 1 : 0 }],
        advisories:
          status === 'known'
            ? [
                {
                  id: 'OSV-2020-215',
                  summary: 'Stack-overflow in parse',
                  url: 'https://osv.dev/vulnerability/OSV-2020-215',
                  functions: ['parse'],
                },
              ]
            : [],
      },
      byFunction: new Map(
        names.map((name) => [
          name,
          {
            status,
            matches:
              status === 'known'
                ? [
                    {
                      id: 'OSV-2020-215',
                      url: 'https://osv.dev/vulnerability/OSV-2020-215',
                      why: 'x',
                    },
                  ]
                : [],
          },
        ]),
      ),
    });

  it('separates findings osv.dev does not record from ones it does', async () => {
    const forgeOnly = await runAudit(root, {
      workDir: join(dir, 'w3'),
      osvCheck: statuses('not-in-osv', ['parse', 'fine', 'main']),
    });
    const n = forgeOnly.report.findings.length;
    expect(forgeOnly.report.schema).toBe('vulnforge.audit/2');
    expect(forgeOnly.report.summary.forgeOnly).toBe(n);
    expect(forgeOnly.report.summary.knownToOsv).toBe(0);
    const md = renderAuditMarkdown(forgeOnly.report);
    expect(md).toContain(`## Not in osv.dev: Forge-only findings (${n})`);
    expect(md).toContain('no advisory names this function');
    expect(md).not.toContain('## Already recorded in osv.dev');

    const known = await runAudit(root, {
      workDir: join(dir, 'w4'),
      osvCheck: statuses('known', ['parse', 'fine', 'main']),
    });
    expect(known.report.summary.knownToOsv).toBe(n);
    expect(known.report.summary.forgeOnly).toBe(0);
    const knownMd = renderAuditMarkdown(known.report);
    expect(knownMd).toContain(`## Already recorded in osv.dev (${n})`);
    expect(knownMd).toContain('OSV-2020-215');
  });

  it('leaves findings unclassified when osv.dev could not be asked', async () => {
    const { report } = await runAudit(root, {
      workDir: join(dir, 'w5'),
      osvCheck: () =>
        Promise.resolve({
          report: {
            status: 'unavailable' as const,
            detail: 'osv.dev is unreachable',
            queried: [],
            advisories: [],
          },
          byFunction: new Map(),
        }),
    });
    expect(report.summary.forgeOnly).toBe(0);
    expect(report.findings.every((f) => f.osv.status === 'unchecked')).toBe(true);
    const md = renderAuditMarkdown(report);
    expect(md).toContain('could not be checked');
    expect(md).toContain('## Not checked against osv.dev');
    expect(md).not.toContain('Forge-only findings (');
  });

  it('says osv.dev was not asked when no check runs', async () => {
    const { report } = await runAudit(root, { workDir: join(dir, 'w6') });
    expect(report.osv).toBeNull();
    expect(report.notes.join(' ')).toContain('osv.dev was not asked');
    expect(renderAuditMarkdown(report)).not.toContain('Forge-only findings');
  });
});

describe('imported Forge scores', () => {
  it('attaches a score file without a model or a network call', async () => {
    const forgeScores = parseForgeScoreFile(
      JSON.stringify({
        modelId: 'forge-file-model',
        adapterSha256: 'c'.repeat(64),
        scores: [{ function: 'parse', file: 'lib.c', score: 1.75 }],
      }),
    );
    const { report } = await runAudit(root, { workDir: join(dir, 'w7'), forgeScores });
    expect(report.forge).toMatchObject({
      status: 'completed',
      modelId: 'forge-file-model',
      source: 'file',
    });
    const finding = report.findings.find((f) => f.function === 'parse');
    expect(finding?.forge).toMatchObject({ score: 1.75, candidate: true });
    expect(report.notes.join(' ')).toContain('Forge scores came from a file');
    expect(renderAuditMarkdown(report)).toContain('model score 1.75');
    expect(renderAuditMarkdown(report)).toContain('scores imported from a file');
  });
});

describe('runAudit languages', () => {
  it('reads a Python-only project and names what it read and skipped', async () => {
    const py = mkdtempSync(join(dir, 'py-'));
    writeFileSync(
      join(py, 'app.py'),
      'import pickle, subprocess\ndef load(b):\n    return pickle.loads(b)\ndef run(c):\n    subprocess.call(c, shell=True)\n',
    );
    const { report } = await runAudit(py, { workDir: join(dir, 'wpy') });
    expect(report.languages.read).toEqual([{ language: 'Python', files: 1, functions: 2 }]);
    expect(report.languages.skipped.map((s) => s.language)).toEqual(['C/C++']);
    expect(report.pythonLeads.length).toBeGreaterThanOrEqual(2);
    const md = renderAuditMarkdown(report);
    expect(md).toContain('Skipped: C/C++');
    expect(md).toContain('unconfirmed');
    expect(report.summary.confirmed).toBe(0);
  });
  it('says Python was skipped when a C project has none', async () => {
    const { report } = await runAudit(root, { workDir: join(dir, 'wc') });
    expect(report.languages.skipped.map((s) => s.language)).toContain('Python');
  });
});
