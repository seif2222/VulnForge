import type { Lead } from './rank.js';
import { buildFunctionContext } from './context.js';
import type { ProjectIndex } from './project-map.js';

export const FORGE_CONTRACT = 'forge-source-v1';
const MAX_CODE_CHARS = 3500;

export interface ForgeScore {
  /** logit(yes) - logit(no). Not a probability. */
  readonly score: number;
  readonly candidate: boolean;
  readonly modelId: string;
  readonly adapterSha256: string;
}

export interface ScoredLead extends Lead {
  readonly forge: ForgeScore | null;
  /** Heuristic score nudged by Forge: x1.25 when Forge flags it, x0.9 when not. Unscored leads keep their score. */
  readonly finalScore: number;
}

export interface ForgeScoreOptions {
  readonly endpoint: string;
  /** Score only the first N leads by heuristic score. Default 20. */
  readonly top?: number;
  readonly threshold?: number;
  /** Send caller/callee context with the function. The shipped arm C is scored from a scores file built with its own evidence prompt, so this live option stays off by default. */
  readonly withContext?: boolean;
  readonly fetch?: typeof fetch;
  readonly signal?: AbortSignal;
}

export interface ForgeScoreResult {
  readonly status: 'completed' | 'partial' | 'unavailable';
  readonly leads: readonly ScoredLead[];
  readonly modelId: string | null;
  readonly failureReason: string | null;
  readonly skipped: readonly { readonly functionId: string; readonly reason: string }[];
}

/** Source code may only go to a loopback HTTP endpoint on this machine. */
export function assertLoopbackEndpoint(endpoint: string): URL {
  const url = new URL(endpoint);
  if (
    url.protocol !== 'http:' ||
    !['127.0.0.1', '[::1]'].includes(url.hostname) ||
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== ''
  ) {
    throw new Error('Forge scoring needs an HTTP loopback IP endpoint (127.0.0.1 or [::1])');
  }
  return url;
}

function finalScoreOf(lead: Lead, forge: ForgeScore | null): number {
  if (forge === null) return lead.score;
  return Math.round(lead.score * (forge.candidate ? 1.25 : 0.9) * 100) / 100;
}

/**
 * Asks the local Forge endpoint (same contract as `vulnforge source`) to score the top leads.
 * Never throws for endpoint trouble: leads come back unscored with the reason.
 */
export async function scoreLeadsWithForge(
  index: ProjectIndex,
  leads: readonly Lead[],
  options: ForgeScoreOptions,
): Promise<ForgeScoreResult> {
  const endpoint = assertLoopbackEndpoint(options.endpoint);
  const top = options.top ?? 20;
  const threshold = options.threshold ?? 0;
  const doFetch = options.fetch ?? fetch;
  const scores = new Map<string, ForgeScore>();
  const skipped: { functionId: string; reason: string }[] = [];
  let modelId: string | null = null;
  let adapter: string | null = null;
  let failureReason: string | null = null;

  for (const lead of leads.slice(0, top)) {
    const def = index.defs.get(lead.functionId);
    if (def === undefined) continue;
    const code =
      options.withContext === true
        ? (buildFunctionContext(index, lead.functionId, { maxChars: MAX_CODE_CHARS })?.text ??
          def.body)
        : def.body;
    if (code.length > MAX_CODE_CHARS) {
      skipped.push({
        functionId: lead.functionId,
        reason: 'function longer than 3500 characters, not truncated',
      });
      continue;
    }
    const timeout = AbortSignal.timeout(60_000);
    let reason = 'endpoint unreachable';
    try {
      const response = await doFetch(endpoint, {
        method: 'POST',
        redirect: 'error',
        signal: options.signal === undefined ? timeout : AbortSignal.any([options.signal, timeout]),
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          contract: FORGE_CONTRACT,
          functionId: lead.functionId,
          language: 'c',
          code,
        }),
      });
      if (!response.ok) {
        reason = `endpoint returned HTTP ${response.status}`;
        throw new Error(reason);
      }
      reason = 'invalid endpoint response';
      const text = await response.text();
      if (text.length > 16_384) throw new Error('oversized endpoint response');
      const data = JSON.parse(text) as Record<string, unknown>;
      if (
        data.contract !== FORGE_CONTRACT ||
        data.functionId !== lead.functionId ||
        typeof data.score !== 'number' ||
        !Number.isFinite(data.score) ||
        typeof data.modelId !== 'string' ||
        data.modelId === '' ||
        typeof data.adapterSha256 !== 'string' ||
        !/^[a-f0-9]{64}$/u.test(data.adapterSha256) ||
        data.truncated !== false
      ) {
        throw new Error('invalid or truncated endpoint response');
      }
      if (modelId !== null && (modelId !== data.modelId || adapter !== data.adapterSha256)) {
        reason = 'model identity changed during scoring';
        throw new Error(reason);
      }
      modelId = data.modelId;
      adapter = data.adapterSha256;
      scores.set(lead.functionId, {
        score: data.score,
        candidate: data.score >= threshold,
        modelId: data.modelId,
        adapterSha256: data.adapterSha256,
      });
    } catch {
      skipped.push({
        functionId: lead.functionId,
        reason: 'endpoint unavailable or invalid; remaining leads not scored',
      });
      failureReason = options.signal?.aborted
        ? 'scoring cancelled'
        : timeout.aborted
          ? 'endpoint timed out'
          : reason;
      break;
    }
  }

  const scored: ScoredLead[] = leads
    .map((l) => {
      const forge = scores.get(l.functionId) ?? null;
      return { ...l, forge, finalScore: finalScoreOf(l, forge) };
    })
    .sort((a, b) => b.finalScore - a.finalScore || a.file.localeCompare(b.file) || a.line - b.line);
  return {
    status:
      failureReason !== null && scores.size === 0
        ? 'unavailable'
        : failureReason !== null || skipped.length > 0
          ? 'partial'
          : 'completed',
    leads: scored,
    modelId,
    failureReason,
    skipped,
  };
}

/** One score written by a batch run (Colab, or a CPU box) instead of a live endpoint. */
export interface ForgeScoreEntry {
  /** `<file>:<function>:<startLine>`, the id `vulnforge map` gives the function. */
  readonly functionId: string | null;
  readonly file: string;
  readonly function: string;
  /** logit(yes) - logit(no). Not a probability. */
  readonly score: number;
}

/** A scores file: what a batch run produced, and which model produced it. */
export interface ForgeScoreFile {
  readonly modelId: string | null;
  readonly adapterSha256: string | null;
  /** Score at or above which this arm calls a function a candidate (arm C: -0.4062). */
  readonly threshold: number | null;
  readonly scores: readonly ForgeScoreEntry[];
}

/** A scores file that cannot be used as written. Names the entry, never guesses. */
export class ForgeScoreFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ForgeScoreFileError';
  }
}

function normalisePath(value: string): string {
  return value.replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Reads a scores file. Only a function name and a finite score are required per
 * entry; the id and file are optional, so a hand-written file still works.
 */
export function parseForgeScoreFile(text: string): ForgeScoreFile {
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch (error) {
    throw new ForgeScoreFileError(
      `not JSON: ${error instanceof Error ? error.message : 'parse failed'}`,
    );
  }
  if (typeof payload !== 'object' || payload === null || Array.isArray(payload)) {
    throw new ForgeScoreFileError('the file must be a JSON object');
  }
  const record = payload as Record<string, unknown>;
  const rawScores = record['scores'];
  if (!Array.isArray(rawScores) || rawScores.length === 0) {
    throw new ForgeScoreFileError('"scores" must be a non-empty array');
  }
  const scores: ForgeScoreEntry[] = [];
  rawScores.forEach((item, index) => {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new ForgeScoreFileError(`scores[${index}] is not an object`);
    }
    const entry = item as Record<string, unknown>;
    const name = entry['function'];
    const score = entry['score'];
    if (typeof name !== 'string' || name === '') {
      throw new ForgeScoreFileError(`scores[${index}] has no function name`);
    }
    if (typeof score !== 'number' || !Number.isFinite(score)) {
      throw new ForgeScoreFileError(`scores[${index}] has no finite score`);
    }
    scores.push({
      functionId:
        typeof entry['functionId'] === 'string' && entry['functionId'] !== ''
          ? entry['functionId']
          : null,
      file: typeof entry['file'] === 'string' ? normalisePath(entry['file']) : '',
      function: name,
      score,
    });
  });
  return {
    modelId: typeof record['modelId'] === 'string' ? record['modelId'] : null,
    adapterSha256: typeof record['adapterSha256'] === 'string' ? record['adapterSha256'] : null,
    threshold:
      typeof record['threshold'] === 'number' && Number.isFinite(record['threshold'])
        ? record['threshold']
        : null,
    scores,
  };
}

export interface AppliedForgeScores {
  readonly leads: readonly ScoredLead[];
  /** Leads that received a score. */
  readonly matched: number;
  /** Entries that matched no lead, as `file:function`: a stale or wrong-project file. */
  readonly unused: readonly string[];
}

/**
 * Attaches imported scores to leads: by function id first, then file and name,
 * then the name alone when the file holds exactly one entry for it. A lead with
 * no entry stays unscored rather than borrowing someone else's number.
 */
export function applyForgeScores(
  leads: readonly Lead[],
  file: ForgeScoreFile,
  threshold?: number,
): AppliedForgeScores {
  // The scores file names the arm that produced it, and each arm has its own cut:
  // arm C's best-F1 threshold is -0.4062, not the 0 a margin scale suggests. An
  // explicit argument still wins, for callers that know better.
  const cut = threshold ?? file.threshold ?? 0;
  const byId = new Map<string, ForgeScoreEntry>();
  const byFileAndName = new Map<string, ForgeScoreEntry>();
  const byName = new Map<string, ForgeScoreEntry[]>();
  for (const entry of file.scores) {
    if (entry.functionId !== null) byId.set(entry.functionId, entry);
    if (entry.file !== '') byFileAndName.set(`${entry.file}|${entry.function}`, entry);
    const list = byName.get(entry.function) ?? [];
    list.push(entry);
    byName.set(entry.function, list);
  }

  const used = new Set<ForgeScoreEntry>();
  let matched = 0;
  const scored: ScoredLead[] = leads.map((lead) => {
    const named = byName.get(lead.name);
    const entry =
      byId.get(lead.functionId) ??
      byFileAndName.get(`${normalisePath(lead.file)}|${lead.name}`) ??
      (named !== undefined && named.length === 1 ? named[0] : undefined);
    if (entry === undefined) {
      return { ...lead, forge: null, finalScore: lead.score };
    }
    used.add(entry);
    matched += 1;
    const forge: ForgeScore = {
      score: entry.score,
      candidate: entry.score >= cut,
      modelId: file.modelId ?? 'imported-forge-scores',
      adapterSha256: file.adapterSha256 ?? '',
    };
    return { ...lead, forge, finalScore: finalScoreOf(lead, forge) };
  });

  const unused = file.scores
    .filter((entry) => !used.has(entry))
    .map((entry) => `${entry.file === '' ? '?' : entry.file}:${entry.function}`);

  return {
    leads: scored.sort(
      (a, b) => b.finalScore - a.finalScore || a.file.localeCompare(b.file) || a.line - b.line,
    ),
    matched,
    unused,
  };
}
