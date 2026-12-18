import { describe, expect, it } from 'vitest';

import type { AnalysisPayload } from './api.js';
import { parseAuditReport } from './audit.js';
import type { Report } from './core.js';
import {
  coverageRows,
  dependencyRows,
  forgeModelLine,
  notAnalyzed,
  osvCheck,
  truncationNote,
} from './results.js';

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

const pythonReport = {
  meta: {
    projectName: 'py37',
    ecosystem: 'pypi',
    manifestPath: 'requirements.txt',
    unresolved: [],
  },
  stats: { totalPackages: 37, totalVulnerabilities: 1 },
  vulnerabilities: [],
  risk: [],
} as unknown as Report;

const auditReport = {
  schema: 'vulnforge.audit/2',
  root: '/tmp/libcbor',
  summary: {
    files: 42,
    functions: 255,
    callEdges: 621,
    leads: 13,
    fuzzed: 0,
    notFuzzed: 3,
    confirmed: 0,
    knownToOsv: 0,
    forgeOnly: 6,
  },
  tools: [],
  forge: { status: 'skipped', modelId: null, source: 'endpoint' as const },
  osv: {
    status: 'checked',
    detail: null,
    advisories: 2,
    queried: [{ ecosystem: 'OSS-Fuzz', name: 'libcbor', advisories: 2 }],
    advisoryList: [
      {
        id: 'OSV-2020-105',
        summary: 'Segv on unknown address in cbor_typeof',
        url: 'https://osv.dev/vulnerability/OSV-2020-105',
        functions: ['cbor_typeof', '_cbor_nested_describe'],
      },
    ],
  },
  findings: [],
  notes: [],
};

describe('coverageRows', () => {
  it('names the leg that did not run, why, and what would run it', () => {
    const rows = coverageRows({
      report: pythonReport,
      source: null,
      analysis: {
        dependency: { ran: true, reason: null },
        audit: { ran: false, reason: 'no C/C++ sources under this path' },
      },
    });
    expect(rows).toHaveLength(2);
    expect(rows[0]?.ran).toBe(true);
    expect(rows[0]?.detail).toContain('37 packages');
    expect(rows[0]?.detail).toContain('1 advisories');
    expect(rows[1]?.ran).toBe(false);
    expect(rows[1]?.detail).toBe('no C/C++ sources under this path');
    expect(rows[1]?.next).toContain('C and C++ only');
  });

  it('says "not run for this report" once when a loaded report carries no reason', () => {
    const rows = coverageRows({ report: pythonReport, source: null, analysis: null });
    expect(rows[0]?.detail).toBe(
      "37 packages · 1 advisories · severity and CVSS are the advisory's own",
    );
    expect(rows[1]?.detail).toBe('not run for this report');
    expect(rows[1]?.detail).not.toContain('not run ·');
  });

  it('does not repeat the badge word when the server gave a reason', () => {
    const rows = coverageRows({
      report: null,
      source: null,
      analysis: {
        dependency: {
          ran: false,
          reason: 'no package.json, package-lock.json or requirements.txt found',
        },
        audit: { ran: false, reason: 'no C/C++ sources under this path' },
      },
    });
    expect(rows[0]?.detail).toBe('no package.json, package-lock.json or requirements.txt found');
    expect(rows[0]?.detail).not.toContain('not run');
  });

  it('says a C project has no manifest instead of showing zero advisories as an answer', () => {
    const rows = coverageRows({
      report: null,
      source: auditReport as never,
      analysis: {
        dependency: {
          ran: false,
          reason: 'no package.json, package-lock.json or requirements.txt found',
        },
        audit: { ran: true, reason: null },
      },
    });
    const dependency = rows[0];
    expect(dependency?.ran).toBe(false);
    expect(dependency?.detail).toBe('no package.json, package-lock.json or requirements.txt found');
    expect(dependency?.next).toContain('--osv-package');
    expect(rows[1]?.ran).toBe(true);
    expect(rows[1]?.detail).toContain('255 functions');
    expect(rows[1]?.detail).toContain('not a CVSS');
  });

  it('does not infer why a legacy report omitted Forge', () => {
    const rows = coverageRows({ report: null, source: auditReport as never, analysis: null });
    const forge = rows.find((row) => row.leg === 'forge scoring');
    expect(forge?.ran).toBe(false);
    expect(forge?.detail).toContain('no Forge run details');
    expect(forge?.next).toContain('--forge-scores');
  });
});

describe('osvCheck', () => {
  it('says an advisory that names other functions does not make a lead known', () => {
    const check = osvCheck(auditReport as never, { osvKnown: [], forgeOnly: [], unchecked: [] });
    expect(check?.headline).toContain('OSS-Fuzz/libcbor');
    expect(check?.headline).toContain('1 advisories returned');
    expect(check?.advisories[0]?.names).toBe('names cbor_typeof, _cbor_nested_describe');
    expect(check?.verdict).toContain('none of these advisories names a function the audit flagged');
  });

  it('says which leads are known when an advisory does name one', () => {
    const check = osvCheck(auditReport as never, {
      osvKnown: [{ rank: 1 } as never],
      forgeOnly: [],
      unchecked: [],
    });
    expect(check?.verdict).toContain('1 flagged leads are named by an advisory');
    expect(check?.verdict).toContain('OSV-KNOWN');
  });

  it('is honest when osv.dev was never asked', () => {
    const skipped = { ...auditReport, osv: null } as never;
    const check = osvCheck(skipped, null);
    expect(check?.headline).toContain('was not asked');
    expect(check?.verdict).toContain('no source lead is labelled known or Forge-only');
  });

  it('returns nothing when there is no audit at all', () => {
    expect(osvCheck(null, null)).toBeNull();
  });
});

describe('forgeModelLine', () => {
  const endpoint = 'http://127.0.0.1:8765/predict';
  it.each([
    [
      { status: 'completed', source: 'endpoint', endpoint, scored: 2 },
      `Forge model: scored 2 leads via ${endpoint}`,
    ],
    [
      { status: 'skipped', scored: 0, reason: 'VULNFORGE_SOURCE_ENDPOINT not set' },
      'Forge model: not used (VULNFORGE_SOURCE_ENDPOINT not set)',
    ],
    [
      { status: 'failed', source: 'endpoint', endpoint, scored: 0, reason: 'endpoint unreachable' },
      `Forge model: failed at ${endpoint} (endpoint unreachable)`,
    ],
    [
      { status: 'partial', source: 'endpoint', endpoint, scored: 1, reason: 'endpoint timed out' },
      `Forge model: partial, scored 1 lead via ${endpoint} (endpoint timed out)`,
    ],
    [
      { status: 'completed', source: 'file', scored: 1 },
      'Forge model: imported scores for 1 lead from file',
    ],
  ])('shows the outcome saved in audit JSON', (forgeRun, line) => {
    const parsed = parseAuditReport({ schema: 'vulnforge.audit/2', findings: [], forgeRun });
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(forgeModelLine(parsed.report)).toBe(line);
  });
});
