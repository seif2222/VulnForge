import { readFileSync } from 'node:fs';

import {
  BUNDLED_SEMGREP_RULES,
  parseSarif,
  runCodeql,
  runSemgrep,
  type ExternalFinding,
  type ToolRun,
} from './external.js';
import { fuzzFunction, type FuzzResult } from './fuzz.js';
import {
  applyForgeScores,
  assertLoopbackEndpoint,
  scoreLeadsWithForge,
  type ForgeScoreFile,
  type ForgeScoreResult,
  type ScoredLead,
} from './forge-score.js';
import {
  LEAD_SEVERITY_NOTE,
  leadSeverity,
  severityTitle,
  type LeadSeverity,
} from './lead-severity.js';
import { auditPython, type PyLead } from './python.js';
import { buildProjectIndex, type ProjectIndex } from './project-map.js';
import { rankLeads, type Lead } from './rank.js';

export type FindingStatus = 'confirmed' | 'potential';

/** One osv.dev advisory that appears to describe a finding. */
export interface AuditOsvMatch {
  readonly id: string;
  readonly url: string;
  readonly why: string;
}

/**
 * Whether osv.dev already records this bug. `unchecked` is the honest default:
 * a check that never ran is not evidence that a finding is new.
 */
export interface AuditOsvStatus {
  readonly status: 'known' | 'not-in-osv' | 'unchecked';
  readonly matches: readonly AuditOsvMatch[];
}

/** One advisory osv.dev holds for the project's own code. */
export interface AuditOsvAdvisory {
  readonly id: string;
  readonly summary: string;
  readonly url: string;
  /** Function names the advisory names in its summary or crash state. */
  readonly functions: readonly string[];
  /**
   * Whether the scanned checkout lies inside the advisory's git range: false when the bug was
   * fixed before this commit or introduced after it, null when that could not be decided.
   */
  readonly inRange?: boolean | null;
}

/** What the osv.dev check asked and what came back. */
export interface AuditOsv {
  readonly status: 'checked' | 'unavailable' | 'skipped';
  readonly detail: string | null;
  readonly queried: readonly {
    readonly ecosystem: string;
    readonly name: string;
    readonly advisories: number;
  }[];
  readonly advisories: readonly AuditOsvAdvisory[];
}

/** The part of a finding the osv.dev check reads. */
export interface AuditFindingInput {
  readonly function: string;
  readonly file: string;
  readonly cwes: readonly string[];
}

/** Result of one osv.dev check: the report block plus a status per function. */
export interface AuditOsvCheck {
  readonly report: AuditOsv;
  readonly byFunction: ReadonlyMap<string, AuditOsvStatus>;
}

export interface AuditFinding {
  readonly rank: number;
  readonly status: FindingStatus;
  readonly file: string;
  readonly line: number;
  readonly function: string;
  /** Heuristic rank score from the deterministic ranker. Higher is more suspicious; not a probability. */
  readonly score: number;
  /**
   * The band `score` falls into (see lead-severity.ts). A reading aid for the
   * ranker's own number: not CVSS, and the Forge model score never changes it.
   */
  readonly severity: LeadSeverity;
  readonly cwes: readonly string[];
  readonly rootCause: string;
  readonly evidence: readonly string[];
  readonly forge: { readonly score: number; readonly candidate: boolean } | null;
  readonly reproducer: {
    readonly harness: string;
    readonly input: string;
    readonly inputBytes: number;
    readonly sanitizer: string;
    readonly build: string;
    readonly run: string;
  } | null;
  /** Why a crash may not be a real bug, if any. */
  readonly caveat: string | null;
  /** Whether osv.dev already records this bug. Never guessed. */
  readonly osv: AuditOsvStatus;
}

/**
 * The single highest-ranked lead, carried on its own so the CLI, the markdown
 * report and the dashboard all read the same object instead of re-deriving it.
 * It is the finding itself; surfaces present its rank and score without adding a note.
 */
export type AuditTopLead = AuditFinding;

/**
 * The lead to put in front of the reader: rank 1 of whatever the audit ranked.
 * Ranking is untouched - this only picks the finding the ranker already put first.
 */
export function topLeadOf(findings: readonly AuditFinding[]): AuditTopLead | null {
  let best: AuditFinding | undefined;
  for (const finding of findings) {
    if (best === undefined || finding.rank < best.rank) best = finding;
  }
  if (best === undefined) return null;
  return { ...best };
}

/** Model-run details recorded by the dashboard, independent of the findings display limit. */
export interface AuditForgeRun {
  readonly status: 'skipped' | 'completed' | 'partial' | 'failed';
  readonly source: 'endpoint' | 'file' | null;
  readonly endpoint: string | null;
  readonly scored: number;
  readonly reason: string | null;
}

export interface AuditReport {
  readonly schema: 'vulnforge.audit/2';
  readonly root: string;
  readonly summary: {
    readonly files: number;
    readonly functions: number;
    readonly callEdges: number;
    readonly leads: number;
    /** Leads a harness was built for and inputs actually ran through. */
    readonly fuzzed: number;
    /** Leads the audit tried but could not harness, so no input ever reached them. */
    readonly notFuzzed: number;
    readonly confirmed: number;
    /** Findings whose function osv.dev already names in an advisory. */
    readonly knownToOsv: number;
    /** Findings osv.dev has no advisory for. Only counted when the check ran. */
    readonly forgeOnly: number;
  };
  readonly tools: readonly {
    readonly tool: string;
    readonly status: string;
    readonly detail: string;
  }[];
  readonly forge: {
    readonly status: string;
    readonly modelId: string | null;
    /** Where the scores came from: a live local endpoint, or a file a batch run wrote. */
    readonly source: 'endpoint' | 'file';
  } | null;
  readonly forgeRun?: AuditForgeRun;
  /** null when the run never asked osv.dev. */
  readonly osv: AuditOsv | null;
  readonly findings: readonly AuditFinding[];
  /** The finding the ranker put first, or null when nothing was ranked. */
  readonly topLead: AuditTopLead | null;
  /** Which languages the audit read and which it could not, so a quiet language is not read as clean. */
  readonly languages: {
    readonly read: readonly {
      readonly language: string;
      readonly files: number;
      readonly functions: number;
    }[];
    readonly skipped: readonly { readonly language: string; readonly reason: string }[];
  };
  /** Python leads: places to look. Never fuzzed, never confirmed. */
  readonly pythonLeads: readonly PyLead[];
  readonly notes: readonly string[];
}

export interface AuditOptions {
  readonly includeTests?: boolean;
  readonly top?: number;
  readonly semgrep?: boolean;
  readonly codeql?: boolean;
  readonly sarifFiles?: readonly string[];
  readonly forgeEndpoint?: string;
  readonly forgeTop?: number;
  readonly recordForgeRun?: boolean;
  readonly forgeSignal?: AbortSignal;
  /** Scores a batch run wrote, attached without a model or a network call. */
  readonly forgeScores?: ForgeScoreFile;
  /** Fuzz this many top leads (0 = off). */
  readonly fuzz?: number;
  readonly fuzzIterations?: number;
  readonly seed?: number;
  readonly wsl?: boolean;
  readonly compiler?: string;
  readonly workDir: string;
  readonly onProgress?: (message: string) => void;
  /**
   * Asks osv.dev whether these findings are already recorded. The CLI owns the
   * network; the scanner stays offline. Omitted means no check, `unchecked`.
   */
  readonly osvCheck?: (findings: readonly AuditFindingInput[]) => Promise<AuditOsvCheck>;
}

function rootCauseOf(lead: Lead, fuzz: FuzzResult | undefined): string {
  const crash = fuzz?.crashes.find((c) => c.suspect === null) ?? fuzz?.crashes[0];
  const parts: string[] = [];
  if (crash !== undefined) {
    parts.push(
      `AddressSanitizer/UBSan reported ${crash.report.kind}${crash.report.cwe === null ? '' : ` (${crash.report.cwe})`} while ${lead.name}() ran on a crafted input.`,
    );
  }
  const first = lead.sinks[0];
  if (first !== undefined) {
    parts.push(`${first.sink}() at line ${first.line}: ${first.why}.`);
  } else if (lead.evidence[0] !== undefined) {
    parts.push(
      `${lead.evidence[0].tool} ${lead.evidence[0].ruleId} at line ${lead.evidence[0].line}: ${lead.evidence[0].message}`,
    );
  }
  return parts.join(' ') || 'Flagged by heuristics; no root cause established.';
}

function repro(
  fuzz: FuzzResult | undefined,
  root: string,
  wsl: boolean,
): AuditFinding['reproducer'] {
  const crash = fuzz?.crashes.find((c) => c.suspect === null) ?? fuzz?.crashes[0];
  if (fuzz === undefined || crash === undefined || fuzz.harnessPath === null) return null;
  const sources = fuzz.verify?.compiled.join(' ') ?? '';
  const cc = wsl ? 'wsl gcc' : 'gcc';
  return {
    harness: fuzz.harnessPath,
    input: crash.input,
    inputBytes: crash.inputBytes,
    sanitizer: crash.signature,
    build: `${cc} -fsanitize=address,undefined -fno-omit-frame-pointer -g -O0 -Wl,--allow-multiple-definition ${sources} ${fuzz.harnessPath} -o repro (run from ${root})`,
    run: `./repro ${crash.input}`,
  };
}

/** Runs the whole pipeline: map, optional tools, optional Forge, optional fuzzing, then one report. */
export async function runAudit(
  root: string,
  options: AuditOptions,
): Promise<{ report: AuditReport; index: ProjectIndex }> {
  const say = options.onProgress ?? (() => undefined);
  const notes: string[] = [];
  const index = buildProjectIndex(root, { includeTests: options.includeTests === true });
  say(`mapped ${index.map.functions.length} functions in ${index.map.files.length} files`);

  const findings: ExternalFinding[] = [];
  const runs: ToolRun[] = [];
  for (const f of options.sarifFiles ?? []) {
    try {
      findings.push(...parseSarif(readFileSync(f, 'utf8'), root));
    } catch {
      notes.push(`Could not read SARIF file ${f}; continued without it.`);
    }
  }
  if (options.semgrep === true) {
    say('running Semgrep');
    runs.push(await runSemgrep(root, { semgrepConfigs: [BUNDLED_SEMGREP_RULES] }));
  }
  if (options.codeql === true) {
    say('running CodeQL (can take several minutes)');
    runs.push(await runCodeql(root, options.workDir));
  }
  for (const r of runs) findings.push(...r.findings);

  let leads: readonly (Lead | ScoredLead)[] = rankLeads(index, findings);
  let forge: ForgeScoreResult | null = null;
  let forgeSource: 'endpoint' | 'file' | null = null;
  let forgeRun: AuditForgeRun = {
    status: 'skipped',
    source: null,
    endpoint: null,
    scored: 0,
    reason: 'VULNFORGE_SOURCE_ENDPOINT not set',
  };
  if (options.forgeScores !== undefined) {
    say('attaching imported Forge scores');
    const applied = applyForgeScores(leads, options.forgeScores);
    leads = applied.leads;
    forgeSource = 'file';
    forgeRun = {
      status: 'completed',
      source: 'file',
      endpoint: null,
      scored: applied.matched,
      reason: applied.matched === 0 ? 'no leads matched a score in the file' : null,
    };
    notes.push(
      `Forge scores came from a file: ${applied.matched} of ${leads.length} leads scored${
        applied.unused.length === 0
          ? ''
          : `, ${applied.unused.length} entries matched no lead (${applied.unused.slice(0, 3).join(', ')})`
      }.`,
    );
  } else if (options.forgeEndpoint !== undefined && options.forgeEndpoint !== '') {
    say('asking local Forge to score leads');
    try {
      const endpoint = assertLoopbackEndpoint(options.forgeEndpoint);
      forge = await scoreLeadsWithForge(index, leads, {
        endpoint: options.forgeEndpoint,
        top: options.forgeTop ?? 20,
        ...(options.forgeSignal === undefined ? {} : { signal: options.forgeSignal }),
      });
      leads = forge.leads;
      forgeSource = 'endpoint';
      const scored = forge.leads.filter((lead) => lead.forge !== null).length;
      forgeRun = {
        status: forge.status === 'unavailable' ? 'failed' : scored === 0 ? 'skipped' : forge.status,
        source: 'endpoint',
        endpoint: endpoint.href,
        scored,
        reason:
          forge.failureReason ??
          forge.skipped[0]?.reason ??
          (scored === 0 ? 'no eligible leads to score' : null),
      };
    } catch {
      forgeRun = {
        status: 'failed',
        source: 'endpoint',
        endpoint: null,
        scored: 0,
        reason:
          'VULNFORGE_SOURCE_ENDPOINT must be a loopback HTTP URL without credentials, query or fragment',
      };
      notes.push('Forge endpoint must be http://127.0.0.1:<port>/; Forge scoring skipped.');
    }
  }

  const fuzzResults = new Map<string, FuzzResult>();
  const fuzzN = options.fuzz ?? 0;
  if (fuzzN > 0) {
    for (const lead of leads.slice(0, fuzzN)) {
      say(`fuzzing ${lead.name}`);
      const r = await fuzzFunction(root, index, lead.functionId, {
        iterations: options.fuzzIterations ?? 200,
        seed: options.seed ?? 1,
        workDir: `${options.workDir}/fuzz-${lead.name}`,
        ...(options.wsl === undefined ? {} : { wsl: options.wsl }),
        ...(options.compiler === undefined ? {} : { compiler: options.compiler }),
      });
      fuzzResults.set(lead.functionId, r);
      if (r.status === 'tool-missing') {
        notes.push(`Fuzzing stopped: ${r.detail}.`);
        break;
      }
    }
  }

  const top = options.top ?? 10;
  const out: AuditFinding[] = leads.slice(0, top).map((lead, i) => {
    const fz = fuzzResults.get(lead.functionId);
    const real = fz?.crashes.find((c) => c.suspect === null);
    const anyCrash = fz?.crashes[0];
    const evidence: string[] = [];
    if (lead.inputPath.length > 1)
      evidence.push(`reachable from input: ${lead.inputPath.join(' -> ')}`);
    else if (lead.inputPath.length === 1) evidence.push('reads outside data itself');
    for (const s of lead.sinks) evidence.push(`${s.sink}(${s.args}) at line ${s.line}`);
    for (const e of lead.evidence) evidence.push(`${e.tool} ${e.ruleId} at line ${e.line}`);
    if (real !== undefined)
      evidence.push(`sanitizer: ${real.signature}, ${real.count} of ${fz?.tried ?? 0} inputs`);
    if (fz !== undefined && fz.crashes.length === 0) evidence.push(`${fz.status}: ${fz.detail}`);
    const forgeScore = 'forge' in lead ? lead.forge : null;
    return {
      rank: i + 1,
      status: real !== undefined ? 'confirmed' : 'potential',
      file: lead.file,
      line: lead.line,
      function: lead.name,
      score: lead.score,
      severity: leadSeverity(lead.score),
      cwes:
        real?.report.cwe === undefined || real.report.cwe === null
          ? lead.cwes
          : [...new Set([real.report.cwe, ...lead.cwes])],
      rootCause: rootCauseOf(lead, fz),
      evidence,
      forge:
        forgeScore === null ? null : { score: forgeScore.score, candidate: forgeScore.candidate },
      reproducer: repro(fz, root, options.wsl === true),
      caveat:
        real !== undefined
          ? lead.inputPath.length > 0
            ? 'Reached through a generated harness. Check by hand that real callers can pass such a value.'
            : 'Reached through a generated harness, and no input path from the program to this function was found. It may be unreachable in practice.'
          : anyCrash?.suspect !== undefined && anyCrash.suspect !== null
            ? anyCrash.suspect
            : null,
      osv: { status: 'unchecked', matches: [] },
    };
  });

  const py = auditPython(root, options.includeTests === true);
  const languages: AuditReport['languages'] = {
    read: [
      ...(index.map.files.length > 0
        ? [
            {
              language: 'C/C++',
              files: index.map.files.length,
              functions: index.map.functions.length,
            },
          ]
        : []),
      ...(py.files.length > 0
        ? [{ language: 'Python', files: py.files.length, functions: py.functions.length }]
        : []),
    ],
    skipped: [
      ...(index.map.files.length === 0
        ? [{ language: 'C/C++', reason: 'no C/C++ files under this path' }]
        : []),
      ...(py.files.length === 0
        ? [{ language: 'Python', reason: py.skipped ?? 'no Python files under this path' }]
        : []),
    ],
  };
  if (py.files.length > 0)
    notes.push(
      `Python was read by pattern rules only (${py.leads.length} leads). Nothing in Python is fuzzed or confirmed, so a lead is a place to look and an empty list is not proof of safety.`,
    );

  const edges = index.map.functions.reduce((a, f) => a + f.callees.length, 0);

  let osv: AuditOsv | null = null;
  let labelled: readonly AuditFinding[] = out;
  if (options.osvCheck !== undefined) {
    say('checking osv.dev for the same bugs');
    const checked = await options.osvCheck(
      out.map((f) => ({ function: f.function, file: f.file, cwes: f.cwes })),
    );
    osv = checked.report;
    labelled = out.map((f) => ({
      ...f,
      osv: checked.byFunction.get(f.function) ?? { status: 'unchecked', matches: [] },
    }));
    if (osv.status === 'unavailable') {
      notes.push(
        `osv.dev could not be checked (${osv.detail ?? 'unknown error'}); findings are unclassified, not Forge-only.`,
      );
    } else if (osv.status === 'checked' && osv.advisories.length > 0) {
      const outside = osv.advisories.filter((a) => a.inRange === false).length;
      const undecided = osv.advisories.filter(
        (a) => a.inRange === null || a.inRange === undefined,
      ).length;
      notes.push(
        `osv.dev holds ${osv.advisories.length} advisory(ies) for this project; only an advisory that names a flagged function counts as known.${
          outside > 0
            ? ` ${outside} were fixed before, or introduced after, the scanned commit and were not matched.`
            : ''
        }${
          undecided > 0
            ? ` ${undecided} could not be placed against the scanned commit (not a git checkout, or no git range), so they were matched without a version check.`
            : ''
        }`,
      );
    }
  } else {
    notes.push('osv.dev was not asked, so no finding here is labelled Forge-only.');
  }

  notes.push(
    'Confirmed means a sanitizer fired on a reproducible input through a generated harness. Everything else is a suspect to review, not a vulnerability.',
  );
  notes.push(
    'Not finding a crash proves nothing about safety. Functions with struct, FILE* or callback parameters are not fuzzed automatically.',
  );
  return {
    index,
    report: {
      schema: 'vulnforge.audit/2',
      root,
      summary: {
        files: index.map.files.length,
        functions: index.map.functions.length,
        callEdges: edges,
        leads: leads.length,
        fuzzed: [...fuzzResults.values()].filter(
          (r) => r.status === 'no-crash' || r.status === 'crashes-found',
        ).length,
        notFuzzed: [...fuzzResults.values()].filter(
          (r) => r.status !== 'no-crash' && r.status !== 'crashes-found',
        ).length,
        confirmed: labelled.filter((f) => f.status === 'confirmed').length,
        knownToOsv: labelled.filter((f) => f.osv.status === 'known').length,
        forgeOnly: labelled.filter((f) => f.osv.status === 'not-in-osv').length,
      },
      tools: runs.map((r) => ({ tool: r.tool, status: r.status, detail: r.detail })),
      forge:
        forgeSource === 'file'
          ? { status: 'completed', modelId: options.forgeScores?.modelId ?? null, source: 'file' }
          : forge === null
            ? null
            : { status: forge.status, modelId: forge.modelId, source: 'endpoint' },
      ...(options.recordForgeRun === true ? { forgeRun } : {}),
      osv,
      findings: labelled,
      topLead: topLeadOf(labelled),
      languages,
      pythonLeads: py.leads,
      notes,
    },
  };
}

export function renderAuditMarkdown(report: AuditReport): string {
  const s = report.summary;
  const lines: string[] = [
    '# VulnForge audit',
    '',
    `Project: \`${report.root}\``,
    '',
    `${s.files} files, ${s.functions} functions, ${s.callEdges} call edges, ${s.leads} leads, ${s.fuzzed} fuzzed${s.notFuzzed > 0 ? `, ${s.notFuzzed} not harnessable` : ''}, **${s.confirmed} confirmed**.`,
    '',
  ];
  for (const t of report.tools) lines.push(`- ${t.tool}: ${t.status} (${t.detail})`);
  if (report.forge !== null)
    lines.push(
      `- Forge: ${report.forge.status}${report.forge.modelId === null ? '' : ` (${report.forge.modelId})`}, ${report.forge.source === 'file' ? 'scores imported from a file' : 'scores from the local endpoint'}, score only nudges the order`,
    );
  const queried = queriedText(report);
  if (report.osv !== null) {
    if (report.osv.status === 'checked') {
      lines.push(
        `- osv.dev: checked ${queried}. ${s.knownToOsv} already recorded there, ${s.forgeOnly} not in osv.dev.`,
      );
    } else if (report.osv.status === 'skipped') {
      lines.push(
        `- osv.dev: not checked (${report.osv.detail ?? 'skipped'}). Findings are unclassified, not Forge-only.`,
      );
    } else {
      lines.push(
        `- osv.dev: could not be checked (${report.osv.detail ?? 'unknown error'}). Findings are unclassified, not Forge-only.`,
      );
    }
  }
  lines.push('');

  if (report.topLead !== null) {
    lines.push(...topLeadBlock(report.topLead, s.leads), '');
  }
  if (report.findings.length > 0) {
    lines.push(...leadsTable(report.findings), '');
  }

  const byStatus = (status: AuditFinding['osv']['status']): readonly AuditFinding[] =>
    report.findings.filter((f) => f.osv.status === status);
  const section = (title: string, note: string | null, findings: readonly AuditFinding[]): void => {
    if (findings.length === 0) return;
    lines.push(`## ${title} (${findings.length})`, '');
    if (note !== null) lines.push(note, '');
    for (const f of findings) {
      lines.push(...findingBlock(f, queried), '');
    }
  };

  section(
    'Not in osv.dev: Forge-only findings',
    'osv.dev holds no advisory that names these functions. The bug is not recorded upstream; that is not proof the code is safe.',
    byStatus('not-in-osv'),
  );
  section(
    'Already recorded in osv.dev',
    'osv.dev already has an advisory for these functions. They are not new findings.',
    byStatus('known'),
  );
  section(
    'Not checked against osv.dev',
    'The osv.dev check did not run or could not finish, so these are unclassified.',
    byStatus('unchecked'),
  );

  lines.push('## Languages', '');
  for (const l of report.languages.read)
    lines.push(`- Read: ${l.language}, ${l.files} files, ${l.functions} functions`);
  for (const l of report.languages.skipped) lines.push(`- Skipped: ${l.language} (${l.reason})`);
  lines.push('');
  if (report.pythonLeads.length > 0) {
    lines.push(`## Python leads (${report.pythonLeads.length}, unconfirmed)`, '');
    for (const l of report.pythonLeads)
      lines.push(
        `- ${l.file}:${l.line} ${l.rule} (${l.cwe})${l.functionName === null ? '' : ` in ${l.functionName}()`}: ${l.why}`,
      );
    lines.push('');
  }
  lines.push('## Notes', '');
  for (const n of report.notes) lines.push(`- ${n}`);
  lines.push('');
  return lines.join('\n');
}

/** One line saying what osv.dev holds for this function, never a guess. */
function osvLineOf(f: AuditFinding): string {
  if (f.osv.status === 'known') {
    const ids = f.osv.matches.map((m) => m.id).join(', ');
    return `osv.dev already holds ${ids === '' ? 'an advisory' : ids} for this function.`;
  }
  if (f.osv.status === 'not-in-osv') {
    return 'no advisory names this function (FORGE-ONLY).';
  }
  return 'not checked against osv.dev.';
}

/**
 * The framed lead that opens the report. The same object the CLI prints and the
 * dashboard shows as a card, so the three can never disagree about the lead.
 */
function topLeadBlock(lead: AuditTopLead, rankedLeads: number): readonly string[] {
  const confirmed = lead.status === 'confirmed';
  return [
    `## Top lead (${confirmed ? 'sanitizer crashed in a generated harness' : 'unverified'})`,
    '',
    `**${lead.function}** in \`${lead.file}:${lead.line}\` - rank ${lead.rank} of ${rankedLeads}`,
    '',
    `- CWE: ${lead.cwes.length > 0 ? lead.cwes.join(', ') : 'unknown'}`,
    `- Severity: ${severityTitle(lead.severity)} (${LEAD_SEVERITY_NOTE})`,
    `- Lead score: ${lead.score.toFixed(2)} (heuristic rank, not a probability)`,
    lead.forge === null
      ? '- Forge: not scored (no model score for this function)'
      : `- Forge: model score ${lead.forge.score.toFixed(2)} (logit margin, uncalibrated)`,
    `- osv.dev: ${osvLineOf(lead)}`,
  ];
}

/**
 * The ranked leads as one table, so the whole list can be read without opening
 * each finding's section. The severity column is the heuristic band from the
 * lead score, never a CVSS rating; the Forge column stays a separate signal.
 */
function leadsTable(findings: readonly AuditFinding[]): readonly string[] {
  const lines: string[] = [
    '## Leads at a glance',
    '',
    '| #   | severity | lead score | forge       | osv.dev    | function | where |',
    '| --- | -------- | ---------- | ----------- | ---------- | -------- | ----- |',
  ];
  for (const f of findings) {
    lines.push(
      `| ${String(f.rank)} | ${f.severity} | ${f.score.toFixed(2)} | ${
        f.forge === null ? 'not scored' : f.forge.score.toFixed(2)
      } | ${f.osv.status} | \`${f.function}\` | \`${f.file}:${String(f.line)}\` |`,
    );
  }
  lines.push('', `Severity is a ${LEAD_SEVERITY_NOTE}.`, '');
  return lines;
}

function queriedText(report: AuditReport): string {
  const queried = report.osv?.queried ?? [];
  if (queried.length === 0) return 'no package name';
  return queried.map((q) => `${q.ecosystem} \`${q.name}\` (${q.advisories} advisories)`).join(', ');
}

function findingBlock(f: AuditFinding, queried: string): readonly string[] {
  const lines: string[] = [
    `### ${f.rank}. ${f.status === 'confirmed' ? 'Confirmed' : 'Potential'}: ${f.function}() in ${f.file}:${f.line}`,
    '',
    `- Severity: ${severityTitle(f.severity)} (${LEAD_SEVERITY_NOTE})`,
    `- Score: ${f.score.toFixed(2)} (heuristic rank, not a probability)`,
    `- CWE: ${f.cwes.length > 0 ? f.cwes.join(', ') : 'unknown'}`,
    `- Root cause: ${f.rootCause}`,
  ];
  if (f.osv.status === 'known') {
    for (const m of f.osv.matches) lines.push(`- osv.dev: ${m.id} (${m.why}): ${m.url}`);
  } else if (f.osv.status === 'not-in-osv') {
    lines.push(`- osv.dev: no advisory names this function (queried ${queried}).`);
  } else {
    lines.push('- osv.dev: not checked.');
  }
  if (f.forge !== null)
    lines.push(
      `- Forge: ${f.forge.candidate ? 'flags it' : 'does not flag it'}, model score ${f.forge.score.toFixed(2)} (logit margin, uncalibrated)`,
    );
  else lines.push('- Forge: not scored (no model score for this function)');
  if (f.caveat !== null) lines.push(`- Caveat: ${f.caveat}`);
  lines.push('- Evidence:');
  for (const e of f.evidence) lines.push(`  - ${e}`);
  if (f.reproducer !== null) {
    lines.push('- Reproducer:');
    lines.push(`  - harness: \`${f.reproducer.harness}\``);
    lines.push(`  - input (${f.reproducer.inputBytes} bytes): \`${f.reproducer.input}\``);
    lines.push(`  - build: \`${f.reproducer.build}\``);
    lines.push(`  - run: \`${f.reproducer.run}\``);
  }
  return lines;
}
