/**
 * A heuristic severity for a ranked lead, derived from the lead score alone.
 *
 * The score is the deterministic ranker's own number (sink weights, input
 * reachability, tool agreement: see rank.ts). The bands below are a reading aid
 * on that number: they say how loudly the ranker is asking for a look. They are
 * NOT CVSS - no vector, no base score, no CVE - and the Forge model score is
 * never folded in: a lead keeps the band its ranker score earns, and the model
 * score is shown next to it as a separate signal.
 *
 * Where the numbers come from: real audits, not a round guess. md4c's 25
 * reported leads ran 3.00 to 13.65 (one 13.65, four 9.10-11.70, four
 * 6.40-7.15, sixteen below 6); parson ran 4.00-7.80; inih 1.00-3.90; tomlc99's
 * test lead hit 20.8. A single heavy sink (`gets` 10, `strcpy` 7, `system` 9)
 * reached from input multiplies by 1.6, so one such call already lands near 11;
 * two heavy sinks, or a heavy sink agreed on by a second tool, clear 12. That
 * makes critical rare (1 of 25 in md4c, none in parson or inih) and keeps the
 * low band for the long tail of one light sink with no input path.
 */
export type LeadSeverity = 'critical' | 'high' | 'medium' | 'low';

/** The score at which each band starts. Anything under `medium` is low. */
export const LEAD_SEVERITY_BANDS: Readonly<Record<Exclude<LeadSeverity, 'low'>, number>> = {
  critical: 12,
  high: 9,
  medium: 6,
};

/** Every band, loudest first, so a UI can render them in a fixed order. */
export const LEAD_SEVERITIES: readonly LeadSeverity[] = ['critical', 'high', 'medium', 'low'];

/**
 * Printed next to the band wherever it is shown. The one place the bands are
 * explained to a reader, so nobody mistakes them for CVSS or for a model score.
 */
export const LEAD_SEVERITY_NOTE = 'heuristic band from the lead score, not CVSS';

/** The band a lead score falls into. A non-finite score is low, never invented. */
export function leadSeverity(score: number): LeadSeverity {
  if (!Number.isFinite(score)) return 'low';
  if (score >= LEAD_SEVERITY_BANDS.critical) return 'critical';
  if (score >= LEAD_SEVERITY_BANDS.high) return 'high';
  if (score >= LEAD_SEVERITY_BANDS.medium) return 'medium';
  return 'low';
}

/** `critical` -> `Critical`, for prose. Badges keep the lower-case word. */
export function severityTitle(severity: LeadSeverity): string {
  return `${severity.charAt(0).toUpperCase()}${severity.slice(1)}`;
}
