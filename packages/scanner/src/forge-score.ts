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
  /** Send caller/callee context with the function. Forge v2 was trained on single functions, so off by default. */
  readonly withContext?: boolean;
  readonly fetch?: typeof fetch;
  readonly signal?: AbortSignal;
}

export interface ForgeScoreResult {
  readonly status: 'completed' | 'partial' | 'unavailable';
  readonly leads: readonly ScoredLead[];
  readonly modelId: string | null;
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
  let failed = false;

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
    try {
      const timeout = AbortSignal.timeout(60_000);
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
      if (!response.ok) throw new Error('endpoint returned an error');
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
        throw new Error('model identity changed during scoring');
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
      failed = true;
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
      failed && scores.size === 0
        ? 'unavailable'
        : failed || skipped.length > 0
          ? 'partial'
          : 'completed',
    leads: scored,
    modelId,
    skipped,
  };
}
