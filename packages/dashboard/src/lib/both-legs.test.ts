import { describe, expect, it } from 'vitest';
import type { AuditFinding, AuditReport } from './audit.js';
import { BOTH_LEG_SORT_NOTE, bothLegRows } from './both-legs.js';
import type { Report } from './core.js';

const vuln = (over: {
  id: string;
  package: string;
  score: number | null;
  fixedVersion?: string | null;
}) => ({
  findingKey: `${over.package}-${over.id}`,
  id: over.id,
  package: over.package,
  installedVersion: '6.6',
  severity: 'low',
  cvss: over.score === null ? null : { score: over.score, vector: 'CVSS:3.1/AV:N' },
  fixedVersion: over.fixedVersion ?? null,
  advisoryUrl: null,
  summary: 'open redirect via triple-slash redirect paths',
  dependencyType: 'direct',
  reachable: 'undetermined',
  affectedRange: '>=0 <6.6.1',
  flags: [],
});

const report = (vulns: readonly unknown[]): Report =>
  ({ vulnerabilities: vulns }) as unknown as Report;

const finding = (over: Partial<AuditFinding>): AuditFinding => ({
  rank: 1,
  status: 'lead',
  file: 'src/sxmlc.c',
  line: 1959,
  function: '_beob',
  score: 61,
  cwes: ['CWE-125'],
  rootCause: 'reads one byte past the end of the buffer',
  evidence: [],
  forge: null,
  osv: { status: 'not-in-osv', matches: [] },
  ...over,
});

const audit = (findings: readonly AuditFinding[]): AuditReport =>
  ({ findings }) as unknown as AuditReport;

describe('both legs in one table', () => {
  it('carries an OSV row and a FORGE row in the same shape, each with its own score label', () => {
    const rows = bothLegRows(
      report([
        vuln({ id: 'CVE-2026-126347', package: 'tornado', score: 3.1, fixedVersion: '6.6.1' }),
      ]),
      audit([finding({})]),
    );
    expect(rows.map((row) => row.leg)).toEqual(['OSV', 'FORGE']);
    expect(rows[0]?.scoreLabel).toBe('CVSS 3.1');
    expect(rows[0]?.where).toBe('tornado@6.6');
    expect(rows[0]?.note).toBe('fixed in 6.6.1');
    expect(rows[1]?.scoreLabel).toBe('rank 61');
    expect(rows[1]?.where).toBe('src/sxmlc.c:1959');
    expect(rows[1]?.note).toBe('CWE-125');
  });

  it('says a row has no score in words instead of showing a zero', () => {
    const rows = bothLegRows(
      report([vuln({ id: 'GHSA-x', package: 'left-pad', score: null })]),
      null,
    );
    expect(rows[0]?.scoreLabel).toBe('no score in the advisory');
    expect(rows[0]?.scoreValue).toBeNull();
    expect(rows[0]?.note).toBeNull();
  });

  it('sorts OSV first, then each leg by its own score, and says so on screen', () => {
    const rows = bothLegRows(
      report([
        vuln({ id: 'A-low', package: 'a', score: 2.0 }),
        vuln({ id: 'B-high', package: 'b', score: 8.0 }),
      ]),
      audit([
        finding({ function: 'low_rank', score: 10 }),
        finding({ function: 'high_rank', score: 90 }),
      ]),
    );
    expect(rows.map((row) => row.id)).toEqual(['B-high', 'A-low', 'high_rank', 'low_rank']);
    expect(BOTH_LEG_SORT_NOTE).toContain('never averaged');
  });

  it('has nothing to show when neither leg ran', () => {
    expect(bothLegRows(null, null)).toEqual([]);
  });
});
