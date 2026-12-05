import { extractFunctions } from './extract.js';
import { findIndexReads } from './index-read.js';
import { findLoopExitReads } from './loop-exit-read.js';
import { formatIsLiteral, readSize } from './sink-evidence.js';
import { SINK_BY_NAME } from './sinks.js';

export interface HeuristicScore {
  /** Ranker score for the code, the same weights rank.ts uses, with no call-graph input boost. */
  readonly score: number;
  /** Functions the extractor found in the code. 0 means nothing could be scored. */
  readonly functions: number;
  readonly sinks: readonly string[];
}

/**
 * Scores one C snippet the way the audit ranker scores a function: each risky
 * call counts its base weight times what its size argument says, repeats of the
 * same call count a quarter. Used as the no-model baseline (arm D) of the Forge
 * v5 experiment. It cannot see callers, so input reachability is not included.
 */
export function scoreSnippet(code: string): HeuristicScore {
  const defs = extractFunctions('snippet.c', code);
  let score = 0;
  const sinks: string[] = [];
  for (const f of defs) {
    const seen = new Set<string>();
    const hits: { sink: string; weight: number }[] = [];
    for (const c of f.calls) {
      const rule = SINK_BY_NAME.get(c.name);
      if (rule === undefined || formatIsLiteral(rule.name, c.args)) continue;
      const reading = readSize(rule.name, c.args, f.params, f.body);
      hits.push({
        sink: rule.name,
        weight: reading === null ? rule.weight : rule.weight * reading.weight,
      });
    }
    for (const h of findIndexReads(f.body, f.startLine))
      hits.push({ sink: h.sink, weight: h.weight });
    for (const h of findLoopExitReads(f.body, f.startLine))
      hits.push({ sink: h.sink, weight: h.weight });
    for (const h of hits) {
      score += seen.has(h.sink) ? h.weight * 0.25 : h.weight;
      seen.add(h.sink);
      sinks.push(h.sink);
    }
  }
  return { score: Math.round(score * 100) / 100, functions: defs.length, sinks };
}
