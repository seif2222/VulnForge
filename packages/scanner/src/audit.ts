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
import { scoreLeadsWithForge, type ForgeScoreResult, type ScoredLead } from './forge-score.js';
import { buildProjectIndex, type ProjectIndex } from './project-map.js';
import { rankLeads, type Lead } from './rank.js';

export type FindingStatus = 'confirmed' | 'potential';

export interface AuditFinding {
  readonly rank: number;
  readonly status: FindingStatus;
  readonly file: string;
  readonly line: number;
  readonly function: string;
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
}

export interface AuditReport {
  readonly schema: 'vulnforge.audit/1';
  readonly root: string;
  readonly summary: {
    readonly files: number;
    readonly functions: number;
    readonly callEdges: number;
    readonly leads: number;
    readonly fuzzed: number;
    readonly confirmed: number;
  };
  readonly tools: readonly {
    readonly tool: string;
    readonly status: string;
    readonly detail: string;
  }[];
  readonly forge: { readonly status: string; readonly modelId: string | null } | null;
  readonly findings: readonly AuditFinding[];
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
  /** Fuzz this many top leads (0 = off). */
  readonly fuzz?: number;
  readonly fuzzIterations?: number;
  readonly seed?: number;
  readonly wsl?: boolean;
  readonly compiler?: string;
  readonly workDir: string;
  readonly onProgress?: (message: string) => void;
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
  if (options.forgeEndpoint !== undefined && options.forgeEndpoint !== '') {
    say('asking local Forge to score leads');
    try {
      forge = await scoreLeadsWithForge(index, leads, {
        endpoint: options.forgeEndpoint,
        top: options.forgeTop ?? 20,
      });
      leads = forge.leads;
    } catch {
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
    };
  });

  const edges = index.map.functions.reduce((a, f) => a + f.callees.length, 0);
  notes.push(
    'Confirmed means a sanitizer fired on a reproducible input through a generated harness. Everything else is a suspect to review, not a vulnerability.',
  );
  notes.push(
    'Not finding a crash proves nothing about safety. Functions with struct, FILE* or callback parameters are not fuzzed automatically.',
  );
  return {
    index,
    report: {
      schema: 'vulnforge.audit/1',
      root,
      summary: {
        files: index.map.files.length,
        functions: index.map.functions.length,
        callEdges: edges,
        leads: leads.length,
        fuzzed: fuzzResults.size,
        confirmed: out.filter((f) => f.status === 'confirmed').length,
      },
      tools: runs.map((r) => ({ tool: r.tool, status: r.status, detail: r.detail })),
      forge: forge === null ? null : { status: forge.status, modelId: forge.modelId },
      findings: out,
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
    `${s.files} files, ${s.functions} functions, ${s.callEdges} call edges, ${s.leads} leads, ${s.fuzzed} fuzzed, **${s.confirmed} confirmed**.`,
    '',
  ];
  for (const t of report.tools) lines.push(`- ${t.tool}: ${t.status} (${t.detail})`);
  if (report.forge !== null)
    lines.push(
      `- Forge: ${report.forge.status}${report.forge.modelId === null ? '' : ` (${report.forge.modelId})`}, score only nudges the order`,
    );
  lines.push('');
  for (const f of report.findings) {
    lines.push(
      `## ${f.rank}. ${f.status === 'confirmed' ? 'Confirmed' : 'Potential'}: ${f.function}() in ${f.file}:${f.line}`,
    );
    lines.push('');
    lines.push(`- CWE: ${f.cwes.length > 0 ? f.cwes.join(', ') : 'unknown'}`);
    lines.push(`- Root cause: ${f.rootCause}`);
    if (f.forge !== null)
      lines.push(
        `- Forge: ${f.forge.candidate ? 'flags it' : 'does not flag it'} (score ${f.forge.score.toFixed(2)}, uncalibrated)`,
      );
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
    lines.push('');
  }
  lines.push('## Notes', '');
  for (const n of report.notes) lines.push(`- ${n}`);
  lines.push('');
  return lines.join('\n');
}
