/**
 * The audit report (`vulnforge.audit/2`) the scanner writes: the project map plus
 * ranked leads, each carrying its osv.dev status and its Forge model score. The
 * dashboard parses it defensively - it is a file on disk, not a response the
 * server validated against a schema.
 */

export type AuditOsvState = 'known' | 'not-in-osv' | 'unchecked';

export interface AuditOsvMatch {
  readonly id: string;
  readonly url: string;
  readonly why: string;
}

export interface AuditOsvStatus {
  readonly status: AuditOsvState;
  readonly matches: readonly AuditOsvMatch[];
}

export interface AuditForgeScore {
  readonly score: number;
  readonly candidate: boolean;
}

export interface AuditFinding {
  readonly rank: number;
  readonly status: string;
  readonly file: string;
  readonly line: number;
  readonly function: string;
  /** Ranker score: static evidence only. */
  readonly score: number;
  /** The band the ranker score falls into: a reading aid, never CVSS. */
  readonly severity: LeadSeverity;
  readonly cwes: readonly string[];
  readonly rootCause: string;
  readonly evidence: readonly string[];
  /** Model score, present only when a Forge pass ran (endpoint or scores file). */
  readonly forge: AuditForgeScore | null;
  readonly osv: AuditOsvStatus;
}

/**
 * The lead the audit put in front: the finding the ranker placed first.
 */
export type AuditTopLead = AuditFinding;

export interface AuditSummary {
  readonly files: number;
  readonly functions: number;
  readonly callEdges: number;
  readonly leads: number;
  readonly fuzzed: number;
  /** Leads the audit could not harness. Absent in reports written before this field existed. */
  readonly notFuzzed?: number;
  readonly confirmed: number;
  readonly knownToOsv: number;
  readonly forgeOnly: number;
}

export interface AuditTool {
  readonly tool: string;
  readonly status: string;
  readonly detail: string;
}

export interface AuditForgeInfo {
  readonly status: string;
  readonly modelId: string | null;
  readonly source: 'endpoint' | 'file';
}

export interface AuditForgeRun {
  readonly status: 'skipped' | 'completed' | 'partial' | 'failed';
  readonly source: 'endpoint' | 'file' | null;
  readonly endpoint: string | null;
  readonly scored: number;
  readonly reason: string | null;
}

/** One project-level osv.dev query the audit made (ecosystem + name). */
export interface AuditOsvQuery {
  readonly ecosystem: string;
  readonly name: string;
  readonly advisories: number;
}

/** One advisory osv.dev returned for the project itself, with the functions it names. */
export interface AuditOsvAdvisory {
  readonly id: string;
  readonly summary: string;
  readonly url: string | null;
  readonly functions: readonly string[];
}

export interface AuditOsvInfo {
  readonly status: string;
  readonly detail: string | null;
  readonly advisories: number;
  /** What the audit actually asked osv.dev about, verbatim from its report. */
  readonly queried: readonly AuditOsvQuery[];
  /** The advisories osv.dev returned, with the functions each one names. */
  readonly advisoryList: readonly AuditOsvAdvisory[];
}

export interface AuditReport {
  readonly schema: 'vulnforge.audit/2';
  readonly root: string;
  readonly summary: AuditSummary;
  readonly tools: readonly AuditTool[];
  readonly forge: AuditForgeInfo;
  readonly forgeRun?: AuditForgeRun;
  readonly osv: AuditOsvInfo | null;
  readonly findings: readonly AuditFinding[];
  /** Absent in reports written before the audit carried a top lead. */
  readonly topLead: AuditTopLead | null;
  readonly notes: readonly string[];
}

export type AuditParse =
  | { readonly ok: true; readonly report: AuditReport }
  | { readonly ok: false; readonly reason: string };

export const AUDIT_SCHEMA = 'vulnforge.audit/2';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export type LeadSeverity = 'critical' | 'high' | 'medium' | 'low';

/**
 * The scanner writes each lead's band into the report (packages/scanner/src/
 * lead-severity.ts). These are the same bands, kept here only so a report written
 * before that field existed still renders a band instead of a dash. Change them
 * there first, then here.
 */
export const LEAD_SEVERITY_BANDS: Readonly<Record<Exclude<LeadSeverity, 'low'>, number>> = {
  critical: 12,
  high: 9,
  medium: 6,
};

export const LEAD_SEVERITIES: readonly LeadSeverity[] = ['critical', 'high', 'medium', 'low'];

/** Printed beside the band, so it is never read as a CVSS rating. */
export const LEAD_SEVERITY_NOTE = 'heuristic band from the lead score, not CVSS';

/** The band a lead score falls into, for reports written before the field existed. */
export function leadSeverityOf(score: number): LeadSeverity {
  if (!Number.isFinite(score)) return 'low';
  if (score >= LEAD_SEVERITY_BANDS.critical) return 'critical';
  if (score >= LEAD_SEVERITY_BANDS.high) return 'high';
  if (score >= LEAD_SEVERITY_BANDS.medium) return 'medium';
  return 'low';
}

/** The report's own band when it has one, otherwise the score's band. */
function parseSeverity(value: unknown, score: number): LeadSeverity {
  return value === 'critical' || value === 'high' || value === 'medium' || value === 'low'
    ? value
    : leadSeverityOf(score);
}

function num(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

function str(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function strList(value: unknown): readonly string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : [];
}

function osvStatus(value: unknown): AuditOsvStatus {
  if (!isRecord(value)) {
    return { status: 'unchecked', matches: [] };
  }
  const status = value['status'];
  const matches = Array.isArray(value['matches'])
    ? value['matches'].filter(isRecord).map((match) => ({
        id: str(match['id']),
        url: str(match['url']),
        why: str(match['why']),
      }))
    : [];
  return {
    status: status === 'known' || status === 'not-in-osv' ? status : 'unchecked',
    matches,
  };
}

function parseFinding(value: Record<string, unknown>): AuditFinding {
  const score = num(value['score']);
  const forge = isRecord(value['forge'])
    ? { score: num(value['forge']['score']), candidate: value['forge']['candidate'] === true }
    : null;
  return {
    rank: num(value['rank']),
    status: str(value['status'], 'lead'),
    file: str(value['file']),
    line: num(value['line']),
    function: str(value['function']),
    score,
    severity: parseSeverity(value['severity'], score),
    cwes: strList(value['cwes']),
    rootCause: str(value['rootCause']),
    evidence: strList(value['evidence']),
    forge,
    osv: osvStatus(value['osv']),
  };
}

function parseTopLead(value: unknown): AuditTopLead | null {
  if (!isRecord(value)) return null;
  return parseFinding(value);
}

/** Parses a candidate audit report; a wrong schema is reported, never rendered. */
function parseForgeRun(value: unknown): AuditForgeRun | null {
  if (!isRecord(value)) return null;
  const status = value['status'];
  if (
    status !== 'skipped' &&
    status !== 'completed' &&
    status !== 'partial' &&
    status !== 'failed'
  ) {
    return null;
  }
  const count = value['scored'];
  if (typeof count !== 'number' || !Number.isSafeInteger(count) || count < 0) return null;
  const source = value['source'];
  return {
    status,
    source: source === 'endpoint' || source === 'file' ? source : null,
    endpoint: typeof value['endpoint'] === 'string' ? value['endpoint'] : null,
    scored: count,
    reason: typeof value['reason'] === 'string' ? value['reason'] : null,
  };
}

export function parseAuditReport(value: unknown): AuditParse {
  if (!isRecord(value)) {
    return { ok: false, reason: 'the file is not a JSON object' };
  }
  const schema = value['schema'];
  if (schema !== AUDIT_SCHEMA) {
    const found = typeof schema === 'string' ? schema : 'none';
    return { ok: false, reason: `expected schema ${AUDIT_SCHEMA}, found ${found}` };
  }
  const rawFindings = value['findings'];
  if (!Array.isArray(rawFindings)) {
    return { ok: false, reason: 'the report has no findings array' };
  }
  const summary = isRecord(value['summary']) ? value['summary'] : {};
  const forge = isRecord(value['forge']) ? value['forge'] : {};
  const forgeRun = parseForgeRun(value['forgeRun']);
  const osv = isRecord(value['osv'])
    ? {
        status: str(value['osv']['status'], 'skipped'),
        detail: typeof value['osv']['detail'] === 'string' ? value['osv']['detail'] : null,
        // The CLI writes the advisories themselves here (a list), not a count: read
        // the length, so the number on screen is the number of advisories it lists.
        advisories: Array.isArray(value['osv']['advisories'])
          ? value['osv']['advisories'].length
          : num(value['osv']['advisories']),
        queried: Array.isArray(value['osv']['queried'])
          ? value['osv']['queried'].filter(isRecord).map((query) => ({
              ecosystem: str(query['ecosystem']),
              name: str(query['name']),
              advisories: num(query['advisories']),
            }))
          : [],
        advisoryList: Array.isArray(value['osv']['advisories'])
          ? value['osv']['advisories'].filter(isRecord).map((advisory) => ({
              id: str(advisory['id']),
              summary: str(advisory['summary']),
              url: typeof advisory['url'] === 'string' ? advisory['url'] : null,
              functions: strList(advisory['functions']),
            }))
          : [],
      }
    : null;
  const findings = rawFindings
    .filter(isRecord)
    .map(parseFinding)
    .sort((a, b) => a.rank - b.rank);
  return {
    ok: true,
    report: {
      schema: AUDIT_SCHEMA,
      root: str(value['root']),
      summary: {
        files: num(summary['files']),
        functions: num(summary['functions']),
        callEdges: num(summary['callEdges']),
        leads: num(summary['leads']),
        fuzzed: num(summary['fuzzed']),
        notFuzzed: num(summary['notFuzzed']),
        confirmed: num(summary['confirmed']),
        knownToOsv: num(summary['knownToOsv']),
        forgeOnly: num(summary['forgeOnly']),
      },
      tools: Array.isArray(value['tools'])
        ? value['tools'].filter(isRecord).map((tool) => ({
            tool: str(tool['tool']),
            status: str(tool['status']),
            detail: str(tool['detail']),
          }))
        : [],
      forge: {
        status: str(forge['status'], 'skipped'),
        modelId: typeof forge['modelId'] === 'string' ? forge['modelId'] : null,
        source: forge['source'] === 'file' ? 'file' : 'endpoint',
      },
      ...(forgeRun === null ? {} : { forgeRun }),
      osv,
      findings,
      topLead: parseTopLead(value['topLead']),
      notes: strList(value['notes']),
    },
  };
}

export type AuditLabel = 'FORGE-ONLY' | 'OSV-KNOWN' | 'UNCHECKED';

/**
 * The label Saif reads in the lead list: OSV-KNOWN means osv.dev has an advisory
 * that names this function; FORGE-ONLY means it has none. Forge-only is a
 * statement about osv.dev coverage, never a claim that the bug is new or real.
 */
export function findingLabel(finding: AuditFinding): AuditLabel {
  if (finding.osv.status === 'known') return 'OSV-KNOWN';
  if (finding.osv.status === 'not-in-osv') return 'FORGE-ONLY';
  return 'UNCHECKED';
}

export interface AuditSplit {
  readonly osvKnown: readonly AuditFinding[];
  readonly forgeOnly: readonly AuditFinding[];
  /** osv.dev was never asked about these, so they are not a Forge-only claim. */
  readonly unchecked: readonly AuditFinding[];
}

export function splitFindings(findings: readonly AuditFinding[]): AuditSplit {
  return {
    osvKnown: findings.filter((finding) => findingLabel(finding) === 'OSV-KNOWN'),
    forgeOnly: findings.filter((finding) => findingLabel(finding) === 'FORGE-ONLY'),
    unchecked: findings.filter((finding) => findingLabel(finding) === 'UNCHECKED'),
  };
}

/** Two decimals, the way the CLI prints scores. */
export function formatScore(score: number): string {
  return score.toFixed(2);
}
