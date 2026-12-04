import { readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';

import { createOsvHttp, isOsvError, type OsvHttp, type OsvVulnerability } from '@vulnforge/core';
import type {
  AuditFindingInput,
  AuditOsv,
  AuditOsvAdvisory,
  AuditOsvCheck,
  AuditOsvMatch,
  AuditOsvStatus,
} from '@vulnforge/scanner';

/**
 * Source-level bugs live under OSS-Fuzz in osv.dev: one package per fuzzed
 * project, with the crashing function named in the summary and crash state.
 * That is the only osv.dev ecosystem that indexes a project's own code.
 */
export const DEFAULT_OSV_ECOSYSTEM = 'OSS-Fuzz';

export const OSV_VULNERABILITY_URL = 'https://osv.dev/vulnerability/';

/** The public page for one advisory. The same id the API returned. */
export function osvUrl(id: string): string {
  return `${OSV_VULNERABILITY_URL}${encodeURIComponent(id)}`;
}

/**
 * The function names an advisory names: the summary's `... in <name>` and every
 * bare identifier line of the crash state. OSS-Fuzz reports are stack traces,
 * so this is the closest osv.dev gets to a source location.
 */
export function advisoryFunctionNames(vulnerability: OsvVulnerability): readonly string[] {
  const names = new Set<string>();
  const named = / in ([A-Za-z_][A-Za-z0-9_:]*)\s*$/.exec(vulnerability.summary ?? '');
  if (named?.[1] !== undefined) names.add(named[1]);
  for (const raw of (vulnerability.details ?? '').split('\n')) {
    const line = raw.trim();
    if (/^[A-Za-z_][A-Za-z0-9_:]{2,}$/.test(line)) names.add(line);
  }
  return [...names];
}

interface AdvisoryText {
  readonly id: string;
  readonly text: string;
  /** Every function name the advisory names, summary or crash state. */
  readonly functions: readonly string[];
  /** Only the function the summary names: the report's culprit, not a stack frame. */
  readonly summaryFunctions: readonly string[];
}

/**
 * Entry points that say nothing on their own: almost every project has a
 * `main`, and a crash-state frame named `main` is a stack frame, not this bug.
 * For these names only the advisory summary counts as evidence.
 */
const GENERIC_NAMES: ReadonlySet<string> = new Set(['main', 'fuzz', 'LLVMFuzzerTestOneInput']);

function summaryFunctionNames(vulnerability: OsvVulnerability): readonly string[] {
  const named = / in ([A-Za-z_][A-Za-z0-9_:]*)\s*$/.exec(vulnerability.summary ?? '');
  return named?.[1] === undefined ? [] : [named[1]];
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Whether osv.dev already records this finding. Only a function-name match
 * counts as known: a same-project advisory about a different function is not
 * evidence that this bug was known, so it stays out of the per-finding status
 * and only appears in the project's advisory list.
 */
export function matchFinding(
  finding: AuditFindingInput,
  advisories: readonly AdvisoryText[],
): AuditOsvStatus {
  const matches: AuditOsvMatch[] = [];
  const word = new RegExp(`\\b${escapeRegExp(finding.function)}\\b`);
  const generic = GENERIC_NAMES.has(finding.function);
  for (const advisory of advisories) {
    if (advisory.summaryFunctions.includes(finding.function)) {
      matches.push({
        id: advisory.id,
        url: osvUrl(advisory.id),
        why: 'the advisory summary names this function',
      });
    } else if (generic) {
      // A stack frame that happens to be main() or a fuzz entry point is not evidence.
      continue;
    } else if (advisory.functions.includes(finding.function)) {
      matches.push({
        id: advisory.id,
        url: osvUrl(advisory.id),
        why: 'the advisory names this function',
      });
    } else if (word.test(advisory.text)) {
      matches.push({
        id: advisory.id,
        url: osvUrl(advisory.id),
        why: 'the advisory text names this function',
      });
    }
  }
  return matches.length > 0 ? { status: 'known', matches } : { status: 'not-in-osv', matches: [] };
}

function unchecked(findings: readonly AuditFindingInput[]): ReadonlyMap<string, AuditOsvStatus> {
  const map = new Map<string, AuditOsvStatus>();
  for (const finding of findings) {
    map.set(finding.function, { status: 'unchecked', matches: [] });
  }
  return map;
}

function addName(names: Set<string>, raw: string): void {
  const trimmed = raw.trim().replace(/\.git$/i, '');
  if (trimmed === '') return;
  names.add(trimmed);
  const lower = trimmed.toLowerCase();
  if (lower !== trimmed) names.add(lower);
}

/** The git remote's repository name, when the scanned folder is a checkout. */
export function gitRemoteName(root: string): string | null {
  try {
    const config = readFileSync(resolve(root, '.git', 'config'), 'utf8');
    const url = /url\s*=\s*(\S+)/.exec(config)?.[1];
    if (url === undefined) return null;
    const last = url
      .replace(/\.git$/i, '')
      .split(/[/:]/)
      .filter((part) => part !== '')
      .pop();
    return last ?? null;
  } catch {
    return null;
  }
}

/**
 * Names to ask osv.dev about: what the caller gave, the folder's own name and
 * the git remote's repository name. No guessing beyond those.
 */
export function projectNames(root: string, extra: readonly string[] = []): readonly string[] {
  const names = new Set<string>();
  for (const name of extra) addName(names, name);
  addName(names, basename(resolve(root)));
  const remote = gitRemoteName(root);
  if (remote !== null) addName(names, remote);
  return [...names];
}

export interface OsvCheckOptions {
  readonly names: readonly string[];
  readonly ecosystem?: string;
  readonly http?: OsvHttp;
  readonly signal?: AbortSignal;
}

/**
 * Asks osv.dev whether the project's own code is already recorded, then labels
 * every finding `known` or `not-in-osv`. A failure to reach osv.dev leaves
 * every finding `unchecked`: an unreachable database never becomes a claim
 * that a finding is new.
 */
export async function checkFindingsAgainstOsv(
  findings: readonly AuditFindingInput[],
  options: OsvCheckOptions,
): Promise<AuditOsvCheck> {
  const ecosystem = options.ecosystem ?? DEFAULT_OSV_ECOSYSTEM;
  const names = [...new Set(options.names.map((name) => name.trim()).filter((n) => n !== ''))];
  if (names.length === 0) {
    return {
      report: {
        status: 'unavailable',
        detail: 'no project name to query; pass --osv-package <name>',
        queried: [],
        advisories: [],
      },
      byFunction: unchecked(findings),
    };
  }

  const http =
    options.http ?? createOsvHttp(options.signal === undefined ? {} : { signal: options.signal });
  if (typeof http.queryPackage !== 'function') {
    return {
      report: {
        status: 'unavailable',
        detail: 'this osv.dev client cannot query a package name',
        queried: [],
        advisories: [],
      },
      byFunction: unchecked(findings),
    };
  }

  const queried: { ecosystem: string; name: string; advisories: number }[] = [];
  const advisories = new Map<string, AuditOsvAdvisory>();
  const texts: AdvisoryText[] = [];
  try {
    for (const name of names) {
      const vulns = await http.queryPackage({ ecosystem, name });
      queried.push({ ecosystem, name, advisories: vulns.length });
      for (const vuln of vulns) {
        const id = vuln.id;
        if (id === undefined || id === '' || advisories.has(id)) continue;
        const functions = advisoryFunctionNames(vuln);
        advisories.set(id, { id, summary: vuln.summary ?? '', url: osvUrl(id), functions });
        texts.push({
          id,
          functions,
          summaryFunctions: summaryFunctionNames(vuln),
          text: `${vuln.summary ?? ''}\n${vuln.details ?? ''}`,
        });
      }
    }
  } catch (error) {
    const detail = isOsvError(error)
      ? error.message
      : error instanceof Error
        ? error.message
        : 'osv.dev could not be reached';
    return {
      report: { status: 'unavailable', detail, queried, advisories: [] },
      byFunction: unchecked(findings),
    };
  }

  const byFunction = new Map<string, AuditOsvStatus>();
  for (const finding of findings) {
    if (byFunction.has(finding.function)) continue;
    byFunction.set(finding.function, matchFinding(finding, texts));
  }
  return {
    report: {
      status: 'checked',
      detail: null,
      queried,
      advisories: [...advisories.values()],
    },
    byFunction,
  };
}

/** The report a run that deliberately skipped the check carries. */
export function skippedOsvCheck(detail: string): AuditOsv {
  return { status: 'skipped', detail, queried: [], advisories: [] };
}
