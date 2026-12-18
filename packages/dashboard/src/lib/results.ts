import type { AuditReport, AuditSplit } from './audit.js';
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

/** One leg of the scan, as the results screen lists it. */
export interface CoverageRow {
  readonly leg: string;
  readonly ran: boolean;
  /** What the leg produced, or why it did not run. Never a bare "not run". */
  readonly detail: string;
  /** What to do about a leg that did not run; null when it ran. */
  readonly next: string | null;
}

/**
 * Both legs, each with its provenance, plus the Forge scoring state. A leg that
 * did not run says why and what would run it, so a Python project never reads as
 * "no bugs found" and a C project never reads as "0 advisories, all clear".
 */
export function coverageRows(input: {
  readonly report: Report | null;
  readonly source: AuditReport | null;
  readonly analysis: AnalysisPayload | null;
}): readonly CoverageRow[] {
  const { report, source, analysis } = input;
  const dependencyRan = analysis === null ? report !== null : analysis.dependency.ran;
  const auditRan = analysis === null ? source !== null : analysis.audit.ran;
  const rows: CoverageRow[] = [];

  if (dependencyRan && report !== null) {
    rows.push({
      leg: 'dependency advisories (osv.dev)',
      ran: true,
      detail: `${String(report.stats.totalPackages)} packages · ${String(report.stats.totalVulnerabilities)} advisories · severity and CVSS are the advisory's own`,
      next: null,
    });
  } else {
    // The badge already says "not run", so the line under it says it once: the
    // server's reason when it gave one, a plain sentence when it did not.
    const reason = analysis?.dependency.reason;
    rows.push({
      leg: 'dependency advisories (osv.dev)',
      ran: false,
      detail:
        reason === null || reason === undefined
          ? 'not run for this report · no manifest found, so there is no package list to check here'
          : reason,
      next: 'the CLI can still ask osv.dev about the project itself: vulnforge audit <path> --osv-package <name>',
    });
  }

  if (auditRan && source !== null) {
    rows.push({
      leg: 'source audit (C/C++ leads)',
      ran: true,
      detail: `${String(source.summary.functions)} functions · ${String(source.summary.callEdges)} call edges · ${String(source.summary.leads)} leads · the ranker score is ours, it is not a CVSS`,
      next: null,
    });
  } else {
    const reason = analysis?.audit.reason;
    rows.push({
      leg: 'source audit (C/C++ leads)',
      ran: false,
      detail: reason === null || reason === undefined ? 'not run for this report' : reason,
      next: 'the source audit reads C and C++ only, so there is nothing for it to audit on this project today',
    });
  }

  // New dashboard reports show their model outcome in the results header.
  // Older reports have no recorded endpoint or reason, so do not infer one.
  if (source !== null && source.forgeRun === undefined) {
    const ran = source.forge.status !== 'skipped';
    rows.push({
      leg: 'forge scoring',
      ran,
      detail: ran
        ? `${source.forge.status}${source.forge.modelId === null ? '' : ` · ${source.forge.modelId}`} · ${source.forge.source}`
        : 'not run · this report has no Forge run details',
      next: ran
        ? null
        : 'set VULNFORGE_SOURCE_ENDPOINT before starting the dashboard, or pass --forge-scores <scores.json>',
    });
  }

  return rows;
}

/** One advisory osv.dev returned for the project, with the functions it names. */
export interface OsvCheckAdvisory {
  readonly id: string;
  readonly summary: string;
  readonly names: string;
  readonly url: string | null;
}

export interface OsvCheck {
  readonly headline: string;
  readonly advisories: readonly OsvCheckAdvisory[];
  readonly verdict: string;
}

/**
 * The audit's own osv.dev check on the project's source, not on its packages.
 * "Known" means an advisory names a function the audit flagged; an advisory for
 * the project that names other functions does not make a lead known.
 */
export function osvCheck(source: AuditReport | null, split: AuditSplit | null): OsvCheck | null {
  if (source === null) {
    return null;
  }
  const info = source.osv;
  if (info === null) {
    return {
      headline: 'osv.dev was not asked about this project',
      advisories: [],
      verdict:
        'the audit ran without the osv.dev check, so no source lead is labelled known or Forge-only.',
    };
  }
  const targets = info.queried.map((query) => `${query.ecosystem}/${query.name}`).join(', ');
  const headline =
    info.status === 'checked'
      ? `asked osv.dev for ${targets === '' ? 'this project' : targets} · ${String(info.advisoryList.length)} advisories returned`
      : `osv.dev check ${info.status}${info.detail === null ? '' : ` · ${info.detail}`}`;
  const advisories = info.advisoryList.map((advisory) => ({
    id: advisory.id,
    summary: advisory.summary,
    names:
      advisory.functions.length === 0
        ? 'names no function'
        : `names ${advisory.functions.join(', ')}`,
    url: advisory.url,
  }));
  const known = split === null ? 0 : split.osvKnown.length;
  const verdict =
    advisories.length === 0
      ? 'osv.dev holds no advisory for this project, so no lead is labelled known.'
      : known === 0
        ? 'none of these advisories names a function the audit flagged, so no lead is known to osv.dev. An advisory for the project is not evidence about one of its functions.'
        : `${String(known)} flagged leads are named by an advisory and carry the OSV-KNOWN label below.`;
  return { headline, advisories, verdict };
}

/** Explain the recorded result, not the current server's configuration. */
export function forgeModelLine(report: AuditReport | null): string | null {
  const run = report?.forgeRun;
  if (run === undefined) return null;
  if (run.status === 'skipped') {
    return `Forge model: not used (${run.reason ?? 'no reason recorded'})`;
  }
  if (run.status === 'failed') {
    const at = run.endpoint === null ? '' : ` at ${run.endpoint}`;
    return `Forge model: failed${at} (${run.reason ?? 'no reason recorded'})`;
  }
  const leads = `${String(run.scored)} ${run.scored === 1 ? 'lead' : 'leads'}`;
  const detail = run.reason === null ? '' : ` (${run.reason})`;
  if (run.source === 'file') {
    return `Forge model: imported scores for ${leads} from file${detail}`;
  }
  const via = run.endpoint === null ? '' : ` via ${run.endpoint}`;
  const partial = run.status === 'partial' ? 'partial, ' : '';
  return `Forge model: ${partial}scored ${leads}${via}${detail}`;
}
