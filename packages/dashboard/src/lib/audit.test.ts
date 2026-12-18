import { describe, expect, it } from 'vitest';

import {
  AUDIT_SCHEMA,
  LEAD_SEVERITY_BANDS,
  LEAD_SEVERITIES,
  findingLabel,
  formatScore,
  leadSeverityOf,
  parseAuditReport,
  splitFindings,
} from './audit.js';

function finding(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    rank: 1,
    status: 'lead',
    file: 'src/toml.c',
    line: 42,
    function: 'toml_parse',
    score: 9.1,
    cwes: ['CWE-787'],
    rootCause: 'copy into fixed buffer',
    evidence: ['strcpy at 42'],
    forge: { score: 1.2, candidate: true },
    osv: { status: 'not-in-osv', matches: [] },
    ...overrides,
  };
}

function report(findings: unknown[], extra: Record<string, unknown> = {}): unknown {
  return {
    schema: AUDIT_SCHEMA,
    root: 'C:/targets/tomlc99',
    summary: {
      files: 7,
      functions: 103,
      callEdges: 240,
      leads: 34,
      fuzzed: 0,
      confirmed: 0,
      knownToOsv: 1,
      forgeOnly: 33,
    },
    tools: [{ tool: 'osv', status: 'checked', detail: '2 advisories' }],
    forge: { status: 'file', modelId: 'forge-v2', source: 'file' },
    osv: { status: 'checked', detail: null, advisories: 2 },
    findings,
    notes: ['scores imported from forge-scores.json'],
    ...extra,
  };
}

describe('parseAuditReport', () => {
  it('reads the top lead the audit put first without retaining its old note field', () => {
    const parsed = parseAuditReport(
      report([finding({ rank: 2 }), finding()], {
        topLead: { ...finding(), note: 'legacy report note' },
      }),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.topLead).toMatchObject({ rank: 1, function: 'toml_parse' });
    expect(parsed.report.topLead).not.toHaveProperty('note');
    expect(parsed.report.findings[0]?.rank).toBe(1);
  });

  it('leaves the top lead null for a report written before it existed', () => {
    const parsed = parseAuditReport(report([finding()]));
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.topLead).toBeNull();
  });

  it('reads a real audit report', () => {
    const parsed = parseAuditReport(
      report([
        finding({ rank: 2, function: 'toml_free', osv: { status: 'known', matches: [] } }),
        finding(),
      ]),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.root).toBe('C:/targets/tomlc99');
    expect(parsed.report.summary.leads).toBe(34);
    expect(parsed.report.forge).toEqual({
      status: 'file',
      modelId: 'forge-v2',
      source: 'file',
    });
    expect(parsed.report.findings.map((f) => f.function)).toEqual(['toml_parse', 'toml_free']);
    expect(parsed.report.findings[0]?.forge?.score).toBe(1.2);
    expect(parsed.report.notes).toHaveLength(1);
  });

  it('rejects a dependency-scan report with the schema it found', () => {
    const parsed = parseAuditReport({ schemaVersion: 6, packages: [] });
    expect(parsed.ok).toBe(false);
    if (parsed.ok) return;
    expect(parsed.reason).toContain(AUDIT_SCHEMA);
    expect(parsed.reason).toContain('none');
  });

  it('rejects a report without findings', () => {
    const parsed = parseAuditReport({ schema: AUDIT_SCHEMA, root: '.' });
    expect(parsed.ok).toBe(false);
  });

  it('rejects anything that is not an object', () => {
    expect(parseAuditReport('audit').ok).toBe(false);
    expect(parseAuditReport(null).ok).toBe(false);
    expect(parseAuditReport([]).ok).toBe(false);
  });

  it('survives a finding with missing and wrong-typed fields', () => {
    const parsed = parseAuditReport(
      report([{ rank: 'first', function: 7, forge: 'none', osv: { status: 'weird' } }]),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    const [only] = parsed.report.findings;
    expect(only?.rank).toBe(0);
    expect(only?.function).toBe('');
    expect(only?.forge).toBeNull();
    expect(only?.osv.status).toBe('unchecked');
    // No score and no band in the file: the band is low, not invented.
    expect(only?.severity).toBe('low');
  });

  it('reads the band the report carries, and derives it from the score for older reports', () => {
    const parsed = parseAuditReport(
      report([
        finding({ rank: 1, score: 13.65, severity: 'critical' }),
        finding({ rank: 2, score: 9.75, severity: 'high' }),
        // A report written before the field existed: the same bands, from the score.
        finding({ rank: 3, score: 6.5 }),
        finding({ rank: 4, score: 3.9 }),
        // A word that is not one of the four bands is ignored in favour of the score.
        finding({ rank: 5, score: 1, severity: 'severe' }),
      ]),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.findings.map((f) => f.severity)).toEqual([
      'critical',
      'high',
      'medium',
      'low',
      'low',
    ]);
  });

  it('keeps the dashboard bands in step with the scanner and never calls them CVSS', () => {
    expect(LEAD_SEVERITIES).toEqual(['critical', 'high', 'medium', 'low']);
    expect(LEAD_SEVERITY_BANDS).toEqual({ critical: 12, high: 9, medium: 6 });
    expect(leadSeverityOf(12)).toBe('critical');
    expect(leadSeverityOf(11.99)).toBe('high');
    expect(leadSeverityOf(9)).toBe('high');
    expect(leadSeverityOf(8.99)).toBe('medium');
    expect(leadSeverityOf(6)).toBe('medium');
    expect(leadSeverityOf(5.99)).toBe('low');
    expect(leadSeverityOf(Number.NaN)).toBe('low');
    for (const severity of LEAD_SEVERITIES) expect(severity).not.toMatch(/cvss/i);
  });
});

describe('labels and split', () => {
  const parsed = parseAuditReport(
    report([
      finding({ rank: 1, function: 'copy_into', osv: { status: 'not-in-osv', matches: [] } }),
      finding({ rank: 2, function: 'parse_ext', osv: { status: 'known', matches: [] } }),
      finding({ rank: 3, function: 'unchecked_one', osv: { status: 'unchecked', matches: [] } }),
    ]),
  );
  const findings = parsed.ok ? parsed.report.findings : [];

  it('labels known functions OSV-KNOWN, answered ones FORGE-ONLY, the rest UNCHECKED', () => {
    expect(findings.map(findingLabel)).toEqual(['FORGE-ONLY', 'OSV-KNOWN', 'UNCHECKED']);
  });

  it('splits the lead list into the three sections', () => {
    const split = splitFindings(findings);
    expect(split.osvKnown.map((f) => f.function)).toEqual(['parse_ext']);
    expect(split.forgeOnly.map((f) => f.function)).toEqual(['copy_into']);
    expect(split.unchecked.map((f) => f.function)).toEqual(['unchecked_one']);
  });

  it('prints scores with two decimals', () => {
    expect(formatScore(9.1)).toBe('9.10');
    expect(formatScore(1.234)).toBe('1.23');
  });
});

describe('the audit osv block', () => {
  const raw = {
    schema: AUDIT_SCHEMA,
    root: '/tmp/libcbor',
    summary: { files: 42, functions: 255, leads: 13 },
    tools: [],
    forge: { status: 'skipped' },
    findings: [finding()],
    notes: [],
    osv: {
      status: 'checked',
      detail: null,
      advisories: 2,
      queried: [{ ecosystem: 'OSS-Fuzz', name: 'libcbor', advisories: 2 }],
      advisories_list: [],
    },
  };

  it('keeps what the audit asked osv.dev and what came back', () => {
    const parsed = parseAuditReport({
      ...raw,
      osv: {
        ...raw.osv,
        advisories: [
          {
            id: 'OSV-2020-88',
            summary: 'Segv on unknown address in cbor_decref',
            url: 'https://osv.dev/vulnerability/OSV-2020-88',
            functions: ['cbor_decref', 'cbor_load'],
          },
        ],
      },
    });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.osv?.queried).toEqual([
      { ecosystem: 'OSS-Fuzz', name: 'libcbor', advisories: 2 },
    ]);
    expect(parsed.report.osv?.advisoryList).toEqual([
      {
        id: 'OSV-2020-88',
        summary: 'Segv on unknown address in cbor_decref',
        url: 'https://osv.dev/vulnerability/OSV-2020-88',
        functions: ['cbor_decref', 'cbor_load'],
      },
    ]);
  });

  it('defaults the new fields to empty rather than inventing queries', () => {
    const parsed = parseAuditReport(raw);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.osv?.queried).toEqual([
      { ecosystem: 'OSS-Fuzz', name: 'libcbor', advisories: 2 },
    ]);
    expect(parsed.report.osv?.advisoryList).toEqual([]);
  });

  it('counts the advisories the CLI lists, because that field is the list itself', () => {
    const parsed = parseAuditReport(
      report([finding()], {
        osv: {
          status: 'checked',
          detail: null,
          advisories: [
            { id: 'OSV-2022-126', summary: 'heap overflow', url: null, functions: ['md_parse'] },
            { id: 'OSV-2026-816', summary: 'heap overflow', url: null, functions: ['md_parse'] },
          ],
        },
      }),
    );
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.report.osv?.advisories).toBe(2);
    expect(parsed.report.osv?.advisoryList.map((a) => a.id)).toEqual([
      'OSV-2022-126',
      'OSV-2026-816',
    ]);
  });
});
