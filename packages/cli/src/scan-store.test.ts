import { mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { createScanStore } from './scan-store.js';

const report = {
  meta: {
    projectName: 'py37',
    ecosystem: 'pypi',
    manifestPath: 'requirements.txt',
    generatedAt: '2026-12-05T16:21:57.905Z',
  },
  stats: { totalPackages: 37, totalVulnerabilities: 1 },
  vulnerabilities: [],
  risk: [],
} as never;

const audit = { schema: 'vulnforge.audit/2', summary: { functions: 255, leads: 13 } };

function freshDir(): string {
  return join(mkdtempSync(join(tmpdir(), 'vf-scan-store-')), 'scans');
}

describe('scan store', () => {
  it('writes one record per scan and reads it back whole', () => {
    const dir = freshDir();
    const store = createScanStore(dir);
    const begun = store.begin({ target: '/tmp/project', commit: 'abc1234' });
    expect(begun.status).toBe('running');
    store.finish(begun.id, { status: 'complete', report, audit });

    const read = store.read(begun.id);
    expect(read?.status).toBe('complete');
    expect(read?.target).toBe('/tmp/project');
    expect(read?.commit).toBe('abc1234');
    expect(read?.projectName).toBe('py37');
    expect(read?.ecosystem).toBe('pypi');
    expect(read?.report).toEqual(report);
    expect(read?.audit).toEqual(audit);
    expect(read?.finishedAt).not.toBeNull();
  });

  it('survives a restart: a new store on the same directory sees the scan', () => {
    const dir = freshDir();
    const first = createScanStore(dir);
    const scan = first.begin({ target: '/tmp/libcbor' });
    first.finish(scan.id, { status: 'complete', audit });

    // Nothing is kept in memory across a restart: this is a different store object.
    const second = createScanStore(dir);
    const listed = second.list();
    expect(listed).toHaveLength(1);
    expect(listed[0]?.id).toBe(scan.id);
    expect(listed[0]?.functions).toBe(255);
    expect(listed[0]?.leads).toBe(13);
    expect(second.read(scan.id)?.audit).toEqual(audit);
  });

  it('marks a record left running by a dead process as interrupted, once', () => {
    const dir = freshDir();
    const first = createScanStore(dir);
    const scan = first.begin({ target: '/tmp/project' });
    first.finish(scan.id, { status: 'complete', report });

    const orphan = first.begin({ target: '/tmp/other' });
    const second = createScanStore(dir);
    expect(second.closeInterrupted('2026-12-05T17:00:00.000Z')).toBe(1);
    const read = second.read(orphan.id);
    expect(read?.status).toBe('interrupted');
    expect(read?.note).toContain('dashboard stopped while this scan was running');
    // A second pass closes nothing, so a restart does not rewrite old records.
    expect(second.closeInterrupted()).toBe(0);
    expect(second.read(scan.id)?.status).toBe('complete');
  });

  it('keeps the record when the run was cancelled, with the legs it had', () => {
    const dir = freshDir();
    const store = createScanStore(dir);
    const scan = store.begin({ target: '/tmp/project' });
    store.finish(scan.id, {
      status: 'cancelled',
      analysis: {
        dependency: { ran: true, reason: null },
        audit: { ran: false, reason: 'cancelled' },
      },
      report,
    });
    const read = store.read(scan.id);
    expect(read?.status).toBe('cancelled');
    expect(read?.analysis?.dependency.ran).toBe(true);
    expect(read?.audit).toBeNull();
  });

  it('writes atomically: no temp files left behind', () => {
    const dir = freshDir();
    const store = createScanStore(dir);
    const scan = store.begin({ target: '/tmp/project' });
    store.finish(scan.id, { status: 'complete', report });
    expect(readdirSync(dir).filter((name) => name.endsWith('.tmp'))).toHaveLength(0);
  });

  it('ignores a corrupt record instead of failing the whole list', () => {
    const dir = freshDir();
    const store = createScanStore(dir);
    const scan = store.begin({ target: '/tmp/project' });
    store.finish(scan.id, { status: 'complete', report });
    writeFileSync(join(dir, 'scan-broken-000000.json'), '{not json');
    expect(store.list()).toHaveLength(1);
    expect(store.read('scan-broken-000000')).toBeNull();
  });

  it('lists newest first', () => {
    const dir = freshDir();
    const store = createScanStore(dir);
    const older = store.begin({ target: '/a', startedAt: '2026-12-05T10:00:00.000Z' });
    const newer = store.begin({ target: '/b', startedAt: '2026-12-05T11:00:00.000Z' });
    expect(store.list().map((entry) => entry.id)).toEqual([newer.id, older.id]);
  });

  it('hands back the newest record that actually produced a report', () => {
    const dir = freshDir();
    const store = createScanStore(dir);
    expect(store.latestWithReport()).toBeNull();
    const oldest = store.begin({ target: '/a', startedAt: '2026-12-05T09:00:00.000Z' });
    store.finish(oldest.id, { status: 'complete', report });
    const newest = store.begin({ target: '/b', startedAt: '2026-12-05T11:00:00.000Z' });
    store.finish(newest.id, { status: 'complete', report });
    // A later run that produced no report has nothing to show, so it is skipped.
    const cancelled = store.begin({ target: '/c', startedAt: '2026-12-05T12:00:00.000Z' });
    store.finish(cancelled.id, { status: 'cancelled', report: null });
    expect(store.latestWithReport()?.id).toBe(newest.id);
  });
});
