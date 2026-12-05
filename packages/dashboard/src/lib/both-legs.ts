import type { AuditReport } from './audit.js';
import type { Report } from './core.js';
import { dependencyRows } from './results.js';

/** Which leg produced a row. Never a claim that the two are comparable. */
export type BothLeg = 'OSV' | 'FORGE';

export interface BothLegRow {
  readonly leg: BothLeg;
  readonly id: string;
  readonly where: string;
  readonly severity: string | null;
  /** The row's own score, named with the scale it comes from. */
  readonly scoreLabel: string;
  readonly scoreValue: number | null;
  readonly explanation: string;
  readonly note: string | null;
}

/** Printed on screen next to the table, so the sort is never a guess. */
export const BOTH_LEG_SORT_NOTE =
  "one table, one sort: OSV rows first, then FORGE rows, and inside a leg by that leg's own score, highest first. A CVSS number and a Forge ranker score are different scales: they are shown side by side, never averaged, and a higher Forge rank does not mean a worse advisory.";

/**
 * Every row both legs produced, in one shape: the id, where it lives, its own
 * score with its own label, and one line of why. A row with no score says so in
 * words instead of showing a zero.
 */
export function bothLegRows(
  report: Report | null,
  audit: AuditReport | null,
): readonly BothLegRow[] {
  const rows: BothLegRow[] = [];
  for (const row of dependencyRows(report)) {
    rows.push({
      leg: 'OSV',
      id: row.id,
      where: `${row.package}@${row.installedVersion}`,
      severity: row.severity,
      scoreLabel: row.score === null ? 'no score in the advisory' : `CVSS ${row.score.toFixed(1)}`,
      scoreValue: row.score,
      explanation: row.summary,
      note: row.fixedVersion === null ? null : `fixed in ${row.fixedVersion}`,
    });
  }
  for (const finding of audit?.findings ?? []) {
    rows.push({
      leg: 'FORGE',
      id: finding.function,
      where: `${finding.file}:${finding.line}`,
      severity: null,
      scoreLabel: `rank ${finding.score}`,
      scoreValue: finding.score,
      explanation: finding.rootCause,
      note: finding.cwes.length === 0 ? null : finding.cwes.join(', '),
    });
  }
  return sortBothLegRows(rows);
}

export function sortBothLegRows(rows: readonly BothLegRow[]): readonly BothLegRow[] {
  return [...rows].sort((a, b) => {
    if (a.leg !== b.leg) return a.leg === 'OSV' ? -1 : 1;
    const av = a.scoreValue ?? -1;
    const bv = b.scoreValue ?? -1;
    if (av !== bv) return bv - av;
    return a.id.localeCompare(b.id);
  });
}
