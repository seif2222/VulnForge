import type { SinkHit } from './project-map.js';

/**
 * Reads a buffer with the index a loop just ran to its length with.
 *
 *   for (l = 0 ; l < cllen && clstr[l] == '}' ; l++);
 *   ...
 *   if (term[l] != '}')            /* l == cllen here: one past the end of term *\/
 *
 * The ordering rule in index-read.ts cannot see this: the bound test is not
 * after the read, it is the loop that ended. This is the real defect in
 * mustach 1e30cba (mini-mustach.c:209), and it produced no lead before this
 * rule existed. It stays narrow on purpose: the loop must bound its index with
 * a length-named identifier while indexing one array, and the read after the
 * loop must index a different array with no fresh bound check in between.
 */

/** Names that read as a length, so a loop bounded by one is a scan to its end. */
const LENGTH_RE = /len|size|count|capacity|length|limit|max|num|bytes|end/i;

/** How far past the loop header the read may sit. */
const WINDOW = 400;

const FOR_RE = /\bfor\s*\(\s*([A-Za-z_]\w*)\s*=\s*[^;]{1,40};([^;]{1,200});[^)]{0,60}\)\s*;?/g;

function countNewlines(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') n++;
  return n;
}

function escape(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * One hit per loop that ends at a length and is followed by a read of another
 * buffer at that same index, with no bound check on that buffer in between.
 */
export function findLoopExitReads(body: string, startLine: number): SinkHit[] {
  const hits: SinkHit[] = [];
  const seen = new Set<string>();
  FOR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = FOR_RE.exec(body)) !== null) {
    const index = m[1] ?? '';
    const condition = m[2] ?? '';
    if (index === '') continue;
    const bound = new RegExp(`\\b${escape(index)}\\s*<\\s*([A-Za-z_]\\w*)`).exec(condition);
    if (bound === null) continue;
    const lengthName = bound[1] ?? '';
    if (!LENGTH_RE.test(lengthName)) continue;
    const scanned = new RegExp(`([A-Za-z_]\\w*)\\s*\\[\\s*${escape(index)}\\s*\\]`).exec(condition);
    if (scanned === null) continue;
    const scannedArray = scanned[1] ?? '';
    const from = m.index + m[0].length;
    const window = body.slice(from, from + WINDOW);
    const readRe = new RegExp(`([A-Za-z_]\\w*)\\s*\\[\\s*${escape(index)}\\s*\\]`, 'g');
    let read: RegExpExecArray | null;
    while ((read = readRe.exec(window)) !== null) {
      const base = read[1] ?? '';
      if (base === scannedArray) continue;
      // A guard on the index in the same condition as the read means the code
      // re-tested it there (a loop-exit value used behind `i < n && b[i]`).
      const justBefore = window.slice(Math.max(0, read.index - 40), read.index);
      if (new RegExp(`\\b${escape(index)}\\s*(<|<=)`).test(justBefore)) break;
      const line = startLine + countNewlines(body.slice(0, from + read.index));
      const key = `${line}:${base}[${index}]`;
      if (seen.has(key)) break;
      seen.add(key);
      hits.push({
        sink: 'loop-exit-read',
        cwe: 'CWE-125',
        line,
        why: `reads ${base}[${index}] after a loop that stops at ${index} == ${lengthName} (its bound test covers ${scannedArray}), with no fresh bound check on ${base}`,
        weight: 3,
        args: `${base}[${index}]`.slice(0, 120),
      });
      break;
    }
  }
  return hits;
}
