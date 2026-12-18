import type { AuditReport } from './audit.js';
import type { AnalysisPayload } from './api.js';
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
      severity: finding.severity,
      scoreLabel: `Forge ${String(finding.score)}`,
      scoreValue: finding.score,
      explanation: finding.rootCause,
      note: finding.cwes.length === 0 ? null : finding.cwes.join(', '),
    });
  }
  return sortBothLegRows(rows);
}

/**
 * The headline over the one table. It keeps the two advisory kinds apart, because
 * a dependency advisory and an advisory on the project's own code are different
 * questions and one zero does not answer the other. The dependency half only says
 * "no manifest" when the server's own reason said so.
 */
export function bothLegHeadline(input: {
  readonly report: Report | null;
  readonly audit: AuditReport | null;
  readonly analysis: AnalysisPayload | null;
}): string {
  const { report, audit, analysis } = input;
  const dependencyRan = analysis === null ? report !== null : analysis.dependency.ran;
  const reason = analysis?.dependency.reason ?? null;
  const dependency =
    dependencyRan && report !== null
      ? `dependency advisories ${String(report.stats.totalVulnerabilities)}`
      : reason !== null && /(manifest|package\.json|package-lock|requirements\.txt)/i.test(reason)
        ? 'dependency advisories 0 (no manifest)'
        : 'dependency advisories not run';
  const advisories =
    audit === null ? 0 : Math.max(audit.osv?.advisories ?? 0, audit.osv?.advisoryList.length ?? 0);
  const named =
    audit === null ? 0 : audit.findings.filter((finding) => finding.osv.status === 'known').length;
  const code =
    audit === null
      ? 'project-code advisories not checked'
      : advisories === 0
        ? 'project-code advisories 0'
        : `project-code advisories ${String(advisories)}, ${String(named)} naming a ranked lead`;
  const forge =
    audit === null ? 'Forge leg not run' : `${String(audit.findings.length)} Forge leads`;
  return `findings, both legs · ${dependency} · ${code} · ${forge}`;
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
