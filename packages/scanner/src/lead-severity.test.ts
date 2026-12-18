import { describe, expect, it } from 'vitest';

import {
  LEAD_SEVERITIES,
  LEAD_SEVERITY_BANDS,
  LEAD_SEVERITY_NOTE,
  leadSeverity,
  severityTitle,
} from './lead-severity.js';

describe('leadSeverity', () => {
  it('calls a score at or above 12 critical', () => {
    expect(leadSeverity(12)).toBe('critical');
    expect(leadSeverity(13.65)).toBe('critical');
    expect(leadSeverity(20.8)).toBe('critical');
  });

  it('calls 9 up to 11.99 high', () => {
    expect(leadSeverity(LEAD_SEVERITY_BANDS.high)).toBe('high');
    expect(leadSeverity(9.75)).toBe('high');
    expect(leadSeverity(11.99)).toBe('high');
  });

  it('calls 6 up to 8.99 medium', () => {
    expect(leadSeverity(LEAD_SEVERITY_BANDS.medium)).toBe('medium');
    expect(leadSeverity(7)).toBe('medium');
    expect(leadSeverity(8.99)).toBe('medium');
  });

  it('calls everything under 6 low', () => {
    expect(leadSeverity(5.99)).toBe('low');
    expect(leadSeverity(3.9)).toBe('low');
    expect(leadSeverity(0)).toBe('low');
  });

  it('treats a score that is not a number as low instead of inventing a band', () => {
    expect(leadSeverity(Number.NaN)).toBe('low');
    expect(leadSeverity(Number.POSITIVE_INFINITY)).toBe('low');
    expect(leadSeverity(-4)).toBe('low');
  });

  it('splits the recorded md4c leads into a pyramid, which is why the bands sit there', () => {
    // The 25 leads md4c's audit wrote on 2026-12-18, highest first.
    const md4c = [
      13.65, 11.7, 9.75, 9.1, 9.1, 7.15, 6.5, 6.5, 6.4, 5.2, 5.2, 5.2, 5.2, 5.2, 4.88, 4, 3.9, 3.9,
      3.9, 3.9, 3.9, 3.9, 3.25, 3.25, 3,
    ];
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const score of md4c) counts[leadSeverity(score)] += 1;
    expect(counts).toEqual({ critical: 1, high: 4, medium: 4, low: 16 });
  });

  it('never calls the band CVSS', () => {
    for (const severity of LEAD_SEVERITIES) {
      expect(severity).not.toMatch(/cvss/i);
      expect(severityTitle(severity)).not.toMatch(/cvss/i);
    }
    // The only mention of CVSS is the line that says this is not it.
    expect(LEAD_SEVERITY_NOTE).toContain('heuristic');
    expect(LEAD_SEVERITY_NOTE).toContain('not CVSS');
  });
});
