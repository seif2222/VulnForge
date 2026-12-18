import { describe, expect, it } from 'vitest';

import type { AuditTopLead } from '@vulnforge/scanner';

import { osvLabelOf, renderTopLead } from './top-lead.js';

function lead(overrides: Partial<AuditTopLead> = {}): AuditTopLead {
  return {
    rank: 1,
    status: 'potential',
    file: 'src/md4c.c',
    line: 7349,
    function: 'md_process_doc',
    score: 13.65,
    cwes: ['CWE-120'],
    rootCause: 'sprintf() at line 7392: formatted write without a length limit.',
    evidence: [],
    forge: { score: 0.53, candidate: true },
    reproducer: null,
    caveat: null,
    osv: { status: 'not-in-osv', matches: [] },
    note: 'Unverified: a ranked lead that still needs a sanitizer run on a real input, not a proven bug.',
    ...overrides,
  };
}

/** The frame is presentation: read the text back out of it for assertions. */
function inner(block: string): string[] {
  return block
    .split('\n')
    .filter((line) => line.startsWith('| '))
    .map((line) => line.slice(2, -2).trimEnd());
}

describe('renderTopLead', () => {
  it('frames the lead with its function, location, cwe, scores and osv status', () => {
    const block = renderTopLead(lead(), 32);
    const lines = inner(block);
    expect(lines[0]).toContain('TOP LEAD');
    expect(lines[0]).toContain('rank 1 of 32');
    expect(lines[0]).toContain('unverified');
    expect(lines).toContain('function  md_process_doc');
    expect(lines).toContain('where     src/md4c.c:7349');
    expect(lines).toContain('cwe       CWE-120');
    expect(lines.some((line) => line.startsWith('lead      13.65'))).toBe(true);
    expect(lines.some((line) => line.startsWith('forge     0.53'))).toBe(true);
    expect(lines).toContain('osv.dev   no advisory names this function (FORGE-ONLY)');
  });

  it('prints the audit note verbatim, and never calls the lead a vulnerability', () => {
    const block = renderTopLead(lead(), 32);
    expect(inner(block).join(' ').replace(/\s+/g, ' ')).toContain(lead().note);
    expect(block).not.toMatch(/vulnerab|CVE-|confirmed vulnerability/i);
  });

  it('says so when the model never scored the lead', () => {
    const block = renderTopLead(lead({ forge: null }), 4);
    expect(inner(block).some((line) => line.startsWith('forge     not scored'))).toBe(true);
  });

  it('keeps every character of a long function name and path', () => {
    const name = 'a_very_long_function_name_that_will_not_fit_on_one_line_at_all';
    const file = 'a/deeply/nested/directory/with/a/long/path/that/also/wraps/source.c';
    const block = renderTopLead(lead({ function: name, file, line: 12 }), 3);
    // Nothing is dropped, whatever the frame does with the spacing.
    const text = inner(block).join('').replace(/\s+/g, '');
    expect(text).toContain(name);
    expect(text).toContain(`${file}:12`);
  });

  it('drops the unverified wording when a sanitizer actually crashed on it', () => {
    const block = renderTopLead(
      lead({ status: 'confirmed', note: 'Sanitizer-confirmed in a generated harness.' }),
      2,
    );
    expect(inner(block)[0]).toContain('sanitizer crashed in a generated harness');
    expect(inner(block).join(' ')).toContain('Sanitizer-confirmed in a generated harness.');
  });

  it('names the advisory osv.dev already holds for the function', () => {
    expect(
      osvLabelOf(
        lead({
          osv: {
            status: 'known',
            matches: [{ id: 'OSV-2021-1134', url: 'https://osv.dev/x', why: 'names it' }],
          },
        }),
      ),
    ).toBe('osv.dev already holds OSV-2021-1134 for this function');
    expect(osvLabelOf(lead({ osv: { status: 'unchecked', matches: [] } }))).toBe(
      'not checked against osv.dev',
    );
  });
});
