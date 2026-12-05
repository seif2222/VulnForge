import type { SinkHit } from './project-map.js';

/**
 * Reads a buffer at a variable index and only then tests that index against a
 * length. The call-based sink list cannot see this class at all: there is no
 * dangerous function to match, just an ordering mistake inside one condition.
 *
 *   if (ds == NULL || ds->buf[ds->cur_pos] == NULC || ds->cur_pos >= ds->buf_len)
 *
 * That line is the real defect in sxmlc 4.6.1, and it produced no lead before
 * this rule existed.
 */

/** A read of `base[index]`, where index is not a literal number. */
const INDEX_RE =
  /([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*\[\s*([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)*)\s*\]/g;

/** Names that read as a length, so a comparison against them bounds the read. */
const LENGTH_RE = /len|size|count|capacity|length|limit|max|num|bytes|end/i;

const MAX_STATEMENT = 400;

function lastComponent(expr: string): string {
  const parts = expr.split(/->|\./);
  return (parts[parts.length - 1] ?? expr).trim();
}

function countNewlines(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i++) if (text[i] === '\n') n++;
  return n;
}

/** Start of the statement or block that holds `at`, capped so a runaway file cannot blow up. */
function statementStart(body: string, at: number): number {
  const floor = Math.max(0, at - MAX_STATEMENT);
  for (let i = at - 1; i >= floor; i--) {
    const c = body[i];
    if (c === ';' || c === '{' || c === '}') return i + 1;
  }
  return floor;
}

/** End of the expression: the next `;` or the `)` that closes the condition. */
function statementEnd(body: string, at: number): number {
  const ceiling = Math.min(body.length, at + MAX_STATEMENT);
  let depth = 0;
  for (let i = at; i < ceiling; i++) {
    const c = body[i];
    if (c === '(') depth++;
    else if (c === ')') {
      if (depth === 0) return i + 1;
      depth--;
    } else if (c === ';' && depth === 0) return i + 1;
  }
  return ceiling;
}

interface Comparison {
  /** Offset of the comparison inside the statement. */
  readonly at: number;
  /** The side of the comparison that is not the index. */
  readonly other: string;
  /** The comparison as written, whitespace collapsed. */
  readonly text: string;
}

/** A comparison between two identifier chains, e.g. `ds->cur_pos >= ds->buf_len`. */
const CMP_RE =
  /((?:[A-Za-z_]\w*\s*(?:->|\.)\s*)*[A-Za-z_]\w*)\s*(>=|<=|>|<)\s*((?:[A-Za-z_]\w*\s*(?:->|\.)\s*)*[A-Za-z_]\w*)/g;

function findComparisons(statement: string, indexName: string): Comparison[] {
  const out: Comparison[] = [];
  CMP_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CMP_RE.exec(statement)) !== null) {
    const left = (m[1] ?? '').replace(/\s+/g, '');
    const right = (m[3] ?? '').replace(/\s+/g, '');
    const text = `${left} ${m[2] ?? ''} ${right}`;
    const leftIsIndex = lastComponent(left) === indexName;
    const rightIsIndex = lastComponent(right) === indexName;
    if (leftIsIndex && LENGTH_RE.test(lastComponent(right))) {
      out.push({ at: m.index, other: right, text });
    } else if (rightIsIndex && LENGTH_RE.test(lastComponent(left))) {
      out.push({ at: m.index, other: left, text });
    }
  }
  return out.sort((a, b) => a.at - b.at);
}

/**
 * Returns one hit per line for each buffer read whose own bounds test comes
 * after the read inside the same condition. A correctly ordered check
 * (`i >= n || buf[i] == 0`) produces nothing, and so does a read with no
 * length comparison at all.
 */
export function findIndexReads(body: string, startLine: number): SinkHit[] {
  const hits: SinkHit[] = [];
  const seen = new Set<string>();
  INDEX_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = INDEX_RE.exec(body)) !== null) {
    const base = (m[1] ?? '').replace(/\s+/g, '');
    const index = (m[2] ?? '').replace(/\s+/g, '');
    if (base === '' || index === '' || /^\d+$/.test(index)) continue;
    const readEnd = m.index + m[0].length;
    const from = statementStart(body, m.index);
    const to = statementEnd(body, readEnd);
    const statement = body.slice(from, to);
    const readOffset = m.index - from;
    const later = findComparisons(statement, lastComponent(index)).find(
      (c) => c.at > readOffset && LENGTH_RE.test(c.other),
    );
    if (later === undefined) continue;
    const line = startLine + countNewlines(body.slice(0, m.index));
    const key = `${line}:${base}[${index}]`;
    if (seen.has(key)) continue;
    seen.add(key);
    hits.push({
      sink: 'index-read',
      cwe: 'CWE-125',
      line,
      why: `reads ${base}[${index}] before the bounds test "${later.text}", which comes after the read in the same condition`,
      weight: 6.5,
      args: `${base}[${index}]`.slice(0, 120),
    });
  }
  return hits;
}
