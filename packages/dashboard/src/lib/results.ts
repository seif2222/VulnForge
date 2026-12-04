import type { AnalysisPayload } from './api.js';
import type { Report } from './core.js';

/** One dependency finding, as the results screen shows it. */
export interface DependencyRow {
  readonly key: string;
  readonly id: string;
  readonly package: string;
  readonly installedVersion: string;
  readonly severity: string;
  /** CVSS base score when the advisory carried one; never invented. */
  readonly score: number | null;
  readonly fixedVersion: string | null;
  readonly url: string | null;
  readonly summary: string;
}

/**
 * The dependency side of a project's result. These findings come from osv.dev
 * advisories for the project's packages, which is a different question from the
 * source audit's per-function check, so they are kept in their own table.
 */
export function dependencyRows(report: Report | null): readonly DependencyRow[] {
  if (report === null) {
    return [];
  }
  return report.vulnerabilities.map((finding) => ({
    key: finding.findingKey,
    id: finding.id,
    package: finding.package,
    installedVersion: finding.installedVersion,
    severity: finding.severity,
    score: finding.cvss === null ? null : finding.cvss.score,
    fixedVersion: finding.fixedVersion,
    url: finding.advisoryUrl,
    summary: finding.summary,
  }));
}

export interface NotAnalyzed {
  readonly analysis: string;
  readonly reason: string;
}

/**
 * Every analysis that did not run, with the server's reason. Nothing is
 * dropped silently: a Python project says the source audit reads C and C++ only.
 */
export function notAnalyzed(analysis: AnalysisPayload | null): readonly NotAnalyzed[] {
  if (analysis === null) {
    return [];
  }
  const out: NotAnalyzed[] = [];
  if (!analysis.dependency.ran) {
    out.push({
      analysis: 'dependency scan',
      reason: analysis.dependency.reason ?? 'not run',
    });
  }
  if (!analysis.audit.ran) {
    out.push({ analysis: 'source audit', reason: analysis.audit.reason ?? 'not run' });
  }
  return out;
}

/**
 * The audit writes only the top N ranked leads into its report. Name the cap
 * instead of letting the shorter table look like the whole result.
 */
export function truncationNote(ranked: number, listed: number): string | null {
  if (listed >= ranked) {
    return null;
  }
  return `this report lists the top ${String(listed)} of ${String(ranked)} ranked leads; rerun the audit with --top ${String(ranked)} to include the rest`;
}
