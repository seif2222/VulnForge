import { describe, expect, it } from 'vitest';
import type { StoredScanSummary } from './api.js';
import { openTab, scanWhen, tally } from './scan-rows.js';

const scan = (over: Partial<StoredScanSummary>): StoredScanSummary => ({
  id: 'scan-20261205T164933-abcdef',
  target: '/tmp/libcbor',
  projectName: 'libcbor',
  ecosystem: 'c',
  commit: '444770d',
  startedAt: '2026-12-05T16:49:33.123Z',
  finishedAt: '2026-12-05T16:51:02.400Z',
  status: 'complete',
  packages: 37,
  advisories: 1,
  functions: null,
  leads: null,
  note: null,
  ...over,
});

describe('scan history rows', () => {
  it('reads a leg that did not run as a dash, never as zero', () => {
    expect(tally(null)).toBe('—');
    expect(tally(0)).toBe('0');
    expect(tally(1234)).toBe('1,234');
  });

  it('shows the date and minute of a stored timestamp, and says UTC when it is UTC', () => {
    expect(scanWhen('2026-12-05T16:49:33.123Z')).toBe('2026-12-05 16:49 UTC');
    expect(scanWhen('2026-12-05T16:49:33.123+02:00')).toBe('2026-12-05 16:49');
    expect(scanWhen('soon')).toBe('soon');
  });

  it('opens a stored scan on the leg it actually ran', () => {
    expect(openTab(scan({}))).toBe('findings');
    expect(openTab(scan({ packages: null, advisories: null }))).toBe('audit');
  });
});
