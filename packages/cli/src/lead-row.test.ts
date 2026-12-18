import { describe, expect, it } from 'vitest';

import type { AuditFinding } from '@vulnforge/scanner';

import { renderLeadRow } from './lead-row.js';

function finding(overrides: Partial<AuditFinding> = {}): AuditFinding {
  return {
    rank: 1,
    status: 'potential',
    file: 'src/md4c.c',
    line: 7349,
    function: 'md_process_doc',
    score: 13.65,
    severity: 'critical',
    cwes: ['CWE-120'],
    rootCause: 'sprintf() at line 7392: formatted write without a length limit.',
    evidence: [],
    forge: { score: 0.53, candidate: true },
    reproducer: null,
    caveat: null,
    osv: { status: 'not-in-osv', matches: [] },
    ...overrides,
  };
}

describe('renderLeadRow', () => {
  it('prints one row per band, with the band word in front of the status', () => {
    const rows = (['critical', 'high', 'medium', 'low'] as const).map((severity) =>
      renderLeadRow(finding({ severity })),
    );
    expect(rows[0]).toContain(' 1. CRITICAL potential');
    expect(rows[1]).toContain(' 1. HIGH     potential');
    expect(rows[2]).toContain(' 1. MEDIUM   potential');
    expect(rows[3]).toContain(' 1. LOW      potential');
    for (const row of rows) expect(row).toContain('potential');
  });

  it('keeps the score, the separate Forge score and the osv.dev state on the row', () => {
    const row = renderLeadRow(finding());
    expect(row).toContain('src/md4c.c:7349 md_process_doc');
    expect(row).toContain('[CWE-120]');
    expect(row).toContain('score 13.65');
    expect(row).toContain('forge 0.53');
    expect(row).toContain('FORGE-ONLY');
  });

  it('never labels the band CVSS and never folds the model score into it', () => {
    const row = renderLeadRow(finding());
    expect(row).not.toMatch(/cvss/i);
    // The band word is the only severity on the row: a high model score does not
    // move it, and a low one does not soften it.
    expect(renderLeadRow(finding({ forge: { score: 0.99, candidate: true } }))).toContain(
      'CRITICAL',
    );
    expect(renderLeadRow(finding({ forge: { score: 0.01, candidate: false } }))).toContain(
      'CRITICAL',
    );
    expect(renderLeadRow(finding({ severity: 'low', score: 3.9, forge: null }))).toContain('LOW');
  });

  it('says osv.dev was not asked rather than calling the lead Forge-only', () => {
    expect(renderLeadRow(finding({ osv: { status: 'unchecked', matches: [] } }))).toContain(
      'osv unchecked',
    );
  });
});
