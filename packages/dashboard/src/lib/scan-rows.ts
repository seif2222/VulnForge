import type { StoredScanSummary } from './api.js';

/** A tally that did not run says so; it never reads as zero. */
export function tally(value: number | null): string {
  return value === null ? '—' : value.toLocaleString('en-US');
}

/** "2026-12-05T16:49:33.123Z" as "2026-12-05 16:49 UTC". Unparseable input passes through. */
export function scanWhen(iso: string): string {
  if (iso.length < 16) return iso;
  const head = `${iso.slice(0, 10)} ${iso.slice(11, 16)}`;
  return iso.endsWith('Z') ? `${head} UTC` : head;
}

/** Which screen a stored scan opens on: its dependency report if it has one, else its audit. */
export function openTab(scan: StoredScanSummary): 'findings' | 'audit' {
  return scan.packages === null ? 'audit' : 'findings';
}
