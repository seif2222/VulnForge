import { randomBytes } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';

import type { Report } from '@vulnforge/core';

/**
 * One scan, stored on disk so it survives a dropped connection, a closed tab and
 * a restarted dashboard. The record holds what the run produced, verbatim: no
 * field is recomputed when a stored scan is reopened.
 */
export interface StoredScan {
  readonly schema: 'vulnforge.scan/1';
  readonly id: string;
  /** Absolute path the scan was pointed at. */
  readonly target: string;
  readonly projectName: string | null;
  readonly ecosystem: string | null;
  /** The target's git commit when it is a repository, so a result names its code. */
  readonly commit: string | null;
  readonly startedAt: string;
  readonly finishedAt: string | null;
  readonly status: ScanStatus;
  /** What each leg did, with the reason when it did not run. */
  readonly analysis: StoredAnalysis | null;
  /** The dependency report exactly as produced; null when that leg did not run. */
  readonly report: Report | null;
  /** The audit report exactly as produced; null when that leg did not run. */
  readonly audit: unknown;
  /** Plain words for anything the operator should know about this record. */
  readonly note: string | null;
}

export type ScanStatus = 'running' | 'complete' | 'failed' | 'cancelled' | 'interrupted';

export interface StoredAnalysis {
  readonly dependency: { readonly ran: boolean; readonly reason: string | null };
  readonly audit: { readonly ran: boolean; readonly reason: string | null };
}

export interface ScanSummary {
  readonly id: string;
  readonly target: string;
  readonly projectName: string | null;
  readonly ecosystem: string | null;
  readonly commit: string | null;
  readonly startedAt: string;
  readonly finishedAt: string | null;
  readonly status: ScanStatus;
  readonly packages: number | null;
  readonly advisories: number | null;
  readonly functions: number | null;
  readonly leads: number | null;
  readonly note: string | null;
}

/** The newest N scans are listed; older files stay on disk, unlisted. */
const LIST_LIMIT = 200;

function stamp(iso: string): string {
  return iso.replace(/[-:]/g, '').replace(/\..*$/, '');
}

function newId(startedAt: string): string {
  return `scan-${stamp(startedAt)}-${randomBytes(3).toString('hex')}`;
}

function isStoredScan(value: unknown): value is StoredScan {
  if (typeof value !== 'object' || value === null) return false;
  const record = value as Record<string, unknown>;
  return record['schema'] === 'vulnforge.scan/1' && typeof record['id'] === 'string';
}

function auditSummary(audit: unknown): { functions: number | null; leads: number | null } {
  if (typeof audit !== 'object' || audit === null) return { functions: null, leads: null };
  const summary = (audit as Record<string, unknown>)['summary'];
  if (typeof summary !== 'object' || summary === null) return { functions: null, leads: null };
  const record = summary as Record<string, unknown>;
  return {
    functions: typeof record['functions'] === 'number' ? record['functions'] : null,
    leads: typeof record['leads'] === 'number' ? record['leads'] : null,
  };
}

function summarise(scan: StoredScan): ScanSummary {
  const audit = auditSummary(scan.audit);
  return {
    id: scan.id,
    target: scan.target,
    projectName: scan.projectName,
    ecosystem: scan.ecosystem,
    commit: scan.commit,
    startedAt: scan.startedAt,
    finishedAt: scan.finishedAt,
    status: scan.status,
    packages: scan.report === null ? null : scan.report.stats.totalPackages,
    advisories: scan.report === null ? null : scan.report.stats.totalVulnerabilities,
    functions: audit.functions,
    leads: audit.leads,
    note: scan.note,
  };
}

/**
 * A directory of one-file-per-scan records. Writes are atomic (temp file then
 * rename) and 0600, so a crash never leaves a half-written record behind and a
 * scan already stored is never destroyed by a later failure.
 */
export function createScanStore(dir: string) {
  const fileOf = (id: string): string => join(dir, `${id}.json`);

  function write(scan: StoredScan): StoredScan {
    mkdirSync(dir, { recursive: true });
    const target = fileOf(scan.id);
    const temp = `${target}.${String(process.pid)}.tmp`;
    writeFileSync(temp, JSON.stringify(scan, null, 2), { mode: 0o600 });
    renameSync(temp, target);
    return scan;
  }

  function read(id: string): StoredScan | null {
    const path = fileOf(id);
    if (!existsSync(path)) return null;
    try {
      const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
      return isStoredScan(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  function all(): StoredScan[] {
    if (!existsSync(dir)) return [];
    const scans: StoredScan[] = [];
    for (const name of readdirSync(dir)) {
      if (!name.endsWith('.json')) continue;
      const scan = read(name.slice(0, -'.json'.length));
      if (scan !== null) scans.push(scan);
    }
    return scans.sort((a, b) => b.startedAt.localeCompare(a.startedAt));
  }

  return {
    /** Record a scan before it produces anything, so an interruption leaves a trace. */
    begin(input: {
      readonly target: string;
      readonly startedAt?: string;
      readonly commit?: string | null;
    }): StoredScan {
      const startedAt = input.startedAt ?? new Date().toISOString();
      return write({
        schema: 'vulnforge.scan/1',
        id: newId(startedAt),
        target: input.target,
        projectName: null,
        ecosystem: null,
        commit: input.commit ?? null,
        startedAt,
        finishedAt: null,
        status: 'running',
        analysis: null,
        report: null,
        audit: null,
        note: null,
      });
    },

    /** Rewrite a scan with what it produced and how it ended. */
    finish(
      id: string,
      patch: {
        readonly status: Exclude<ScanStatus, 'running'>;
        readonly analysis?: StoredAnalysis | null;
        readonly report?: Report | null;
        readonly audit?: unknown;
        readonly note?: string | null;
        readonly finishedAt?: string;
      },
    ): StoredScan | null {
      const existing = read(id);
      if (existing === null) return null;
      return write({
        ...existing,
        status: patch.status,
        finishedAt: patch.finishedAt ?? new Date().toISOString(),
        analysis: patch.analysis === undefined ? existing.analysis : patch.analysis,
        report: patch.report === undefined ? existing.report : patch.report,
        audit: patch.audit === undefined ? existing.audit : patch.audit,
        note: patch.note === undefined ? existing.note : patch.note,
        projectName:
          patch.report === undefined || patch.report === null
            ? existing.projectName
            : patch.report.meta.projectName,
        ecosystem:
          patch.report === undefined || patch.report === null
            ? existing.ecosystem
            : patch.report.meta.ecosystem,
      });
    },

    /** A record still marked running after a restart was interrupted: say so. */
    closeInterrupted(now = new Date().toISOString()): number {
      let closed = 0;
      for (const scan of all()) {
        if (scan.status !== 'running') continue;
        write({
          ...scan,
          status: 'interrupted',
          finishedAt: now,
          note: 'the dashboard stopped while this scan was running; the legs below are the ones that had finished',
        });
        closed += 1;
      }
      return closed;
    },

    list(): ScanSummary[] {
      return all().slice(0, LIST_LIMIT).map(summarise);
    },

    /**
     * The newest record that actually produced a report, which is what a bare
     * `vulnforge dashboard` opens on. A record without a report (a cancelled or
     * failed run, or a run whose only leg was the source audit) has nothing to
     * render, so it is skipped rather than shown as an empty page.
     */
    latestWithReport(): StoredScan | null {
      return all().find((scan) => scan.report !== null) ?? null;
    },

    read,

    count(): number {
      return all().length;
    },
  };
}

export type ScanStore = ReturnType<typeof createScanStore>;
