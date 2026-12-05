import assert from 'node:assert/strict';
import { test } from 'node:test';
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

test('a leg that did not run reads as a dash, never as zero', () => {
  assert.equal(tally(null), '—');
  assert.equal(tally(0), '0');
  assert.equal(tally(1234), '1,234');
});

test('a stored timestamp shows its date and minute, and says UTC when it is UTC', () => {
  assert.equal(scanWhen('2026-12-05T16:49:33.123Z'), '2026-12-05 16:49 UTC');
  assert.equal(scanWhen('2026-12-05T16:49:33.123+02:00'), '2026-12-05 16:49');
  assert.equal(scanWhen('soon'), 'soon');
});

test('a stored scan opens on the leg it actually ran', () => {
  assert.equal(openTab(scan({})), 'findings');
  assert.equal(openTab(scan({ packages: null, advisories: null })), 'audit');
});
