import { describe, expect, it } from 'vitest';

import type { AnalysisPayload } from './api.js';
import type { Report } from './core.js';
import { dependencyRows, notAnalyzed, truncationNote } from './results.js';

const report = {
  vulnerabilities: [
    {
      findingKey: 'GHSA-x|django@2.0.0',
      id: 'GHSA-x',
      package: 'django',
      installedVersion: '2.0.0',
      severity: 'high',
      cvss: { score: 7.5, vector: 'CVSS:3.1/AV:N', source: 'nvd' },
      summary: 'Some Django issue',
      fixedVersion: '2.0.1',
      advisoryUrl: 'https://github.com/advisories/GHSA-x',
    },
    {
      findingKey: 'CVE-1|flask@0.12',
      id: 'CVE-1',
      package: 'flask',
      installedVersion: '0.12',
      severity: 'medium',
      cvss: null,
      summary: 'A Flask issue',
      fixedVersion: null,
      advisoryUrl: null,
    },
  ],
} as unknown as Report;

const both: AnalysisPayload = {
  dependency: { ran: true, reason: null },
  audit: { ran: true, reason: null },
};

const pythonOnly: AnalysisPayload = {
  dependency: { ran: true, reason: null },
  audit: {
    ran: false,
    reason: 'no C/C++ sources under this path; the source audit reads C and C++ only',
  },
};

describe('dependencyRows', () => {
  it('reads the report as one row per finding, with its own score', () => {
    const rows = dependencyRows(report);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      id: 'GHSA-x',
      package: 'django',
      severity: 'high',
      score: 7.5,
      fixedVersion: '2.0.1',
    });
    expect(rows[1]?.score).toBeNull();
  });

  it('is empty without a report', () => {
    expect(dependencyRows(null)).toEqual([]);
  });
});

describe('notAnalyzed', () => {
  it('names the analysis that did not run and why', () => {
    expect(notAnalyzed(pythonOnly)).toEqual([
      {
        analysis: 'source audit',
        reason: 'no C/C++ sources under this path; the source audit reads C and C++ only',
      },
    ]);
  });

  it('says nothing was skipped when both ran', () => {
    expect(notAnalyzed(both)).toEqual([]);
  });

  it('is empty before a run', () => {
    expect(notAnalyzed(null)).toEqual([]);
  });
});

describe('truncationNote', () => {
  it('names the cap when the report holds fewer leads than the audit ranked', () => {
    expect(truncationNote(29, 20)).toBe(
      'this report lists the top 20 of 29 ranked leads; rerun the audit with --top 29 to include the rest',
    );
  });

  it('says nothing when every ranked lead is listed', () => {
    expect(truncationNote(20, 20)).toBeNull();
    expect(truncationNote(0, 0)).toBeNull();
  });
});
