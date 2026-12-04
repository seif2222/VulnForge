import type { ExternalFinding } from './external.js';
import type { FunctionNode, ProjectIndex, SinkHit } from './project-map.js';
import { SINK_BY_NAME } from './sinks.js';

export interface Lead {
  readonly functionId: string;
  readonly file: string;
  readonly name: string;
  readonly line: number;
  readonly score: number;
  readonly cwes: readonly string[];
  readonly sinks: readonly SinkHit[];
  /** Shortest call chain (function names) from an input-reading function to this one, or empty. */
  readonly inputPath: readonly string[];
  readonly reasons: readonly string[];
  /** Results from Semgrep, CodeQL or imported SARIF that fall inside this function. */
  readonly evidence: readonly ExternalFinding[];
}

/** Puts each result on the function whose line range holds it (innermost wins on overlap). */
export function attachFindings(
  index: ProjectIndex,
  findings: readonly ExternalFinding[],
): Map<string, ExternalFinding[]> {
  const byFile = new Map<string, FunctionNode[]>();
  for (const f of index.map.functions) {
    const list = byFile.get(f.file) ?? [];
    list.push(f);
    byFile.set(f.file, list);
  }
  const out = new Map<string, ExternalFinding[]>();
  for (const e of findings) {
    let best: FunctionNode | undefined;
    for (const f of byFile.get(e.file) ?? []) {
      if (e.line < f.startLine || e.line > f.endLine) continue;
      if (best === undefined || f.endLine - f.startLine < best.endLine - best.startLine) best = f;
    }
    if (best === undefined) continue;
    const list = out.get(best.id) ?? [];
    list.push(e);
    out.set(best.id, list);
  }
  return out;
}

function inputPaths(nodes: ReadonlyMap<string, FunctionNode>): Map<string, string[]> {
  const best = new Map<string, string[]>();
  const queue: string[] = [];
  for (const n of nodes.values()) {
    if (n.readsInput.length > 0) {
      best.set(n.id, [n.name]);
      queue.push(n.id);
    }
  }
  while (queue.length > 0) {
    const id = queue.shift() as string;
    const path = best.get(id) as string[];
    for (const callee of nodes.get(id)?.callees ?? []) {
      if (best.has(callee)) continue;
      const target = nodes.get(callee);
      if (target === undefined) continue;
      best.set(callee, [...path, target.name]);
      queue.push(callee);
    }
  }
  return best;
}

/**
 * Ranks functions that call risky APIs. Input reachability raises the score.
 * This is a heuristic ordering for the model and verifiers, not a verdict.
 */
export function rankLeads(index: ProjectIndex, findings: readonly ExternalFinding[] = []): Lead[] {
  const nodes = new Map(index.map.functions.map((f) => [f.id, f]));
  const paths = inputPaths(nodes);
  const leads: Lead[] = [];
  const evidenceBy = attachFindings(index, findings);
  for (const n of nodes.values()) {
    const evidence = evidenceBy.get(n.id) ?? [];
    if (n.sinks.length === 0 && evidence.length === 0) continue;
    let score = 0;
    const reasons: string[] = [];
    const seen = new Set<string>();
    for (const s of n.sinks) {
      const w = s.weight ?? SINK_BY_NAME.get(s.sink)?.weight ?? 1;
      score += seen.has(s.sink) ? w * 0.25 : w;
      seen.add(s.sink);
      reasons.push(`${s.sink}() at line ${s.line}: ${s.why}`);
    }
    const tools = new Set(evidence.map((e) => e.tool));
    for (const e of evidence) {
      score += e.severity === 'error' ? 6 : e.severity === 'warning' ? 4 : 2;
      reasons.push(`${e.tool} ${e.ruleId} at line ${e.line}: ${e.message}`);
    }
    if (tools.size > 1) {
      score *= 1.5;
      reasons.push(`confirmed as suspicious by ${[...tools].sort().join(' and ')}`);
    }
    const path = paths.get(n.id) ?? [];
    if (path.length > 0) {
      score *= path.length === 1 ? 1.6 : 1.3;
      reasons.push(
        path.length === 1
          ? `reads outside data itself (${n.readsInput.join(', ')})`
          : `reachable from input: ${path.join(' -> ')}`,
      );
    }
    if (n.isEntryPoint && n.name !== 'main')
      reasons.push('no callers in this project (public API or unused)');
    leads.push({
      functionId: n.id,
      file: n.file,
      name: n.name,
      line: n.startLine,
      score: Math.round(score * 100) / 100,
      cwes: [...new Set([...n.sinks.map((s) => s.cwe), ...evidence.flatMap((e) => e.cwes)])].sort(),
      sinks: n.sinks,
      inputPath: path.length > 1 || (path.length === 1 && n.readsInput.length > 0) ? path : [],
      reasons,
      evidence,
    });
  }
  return leads.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file) || a.line - b.line);
}
