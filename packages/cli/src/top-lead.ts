/**
 * The "TOP LEAD" block the audit prints before the ranked list, and the same
 * block the dashboard shows as a card. It frames the lead the ranker already put
 * first - ranking and scores are untouched - and it carries the one line that
 * says how far that lead has actually been verified, so nobody reads a ranked
 * lead as a bug.
 */
import type { AuditTopLead } from '@vulnforge/scanner';

/** Inner width of the frame, so the block stays readable in an 80-column terminal. */
const INNER = 74;

function rule(char: string): string {
  return `+${char.repeat(INNER)}+`;
}

/** Word-wraps to the frame width; a token longer than the width is broken, never dropped. */
function wrap(text: string, width: number): readonly string[] {
  const lines: string[] = [];
  let current = '';
  for (const word of text.split(/\s+/).filter((w) => w !== '')) {
    const candidate = current === '' ? word : `${current} ${word}`;
    if (candidate.length <= width) {
      current = candidate;
      continue;
    }
    if (current !== '') lines.push(current);
    let rest = word;
    while (rest.length > width) {
      lines.push(rest.slice(0, width));
      rest = rest.slice(width);
    }
    current = rest;
  }
  if (current !== '') lines.push(current);
  return lines.length === 0 ? [''] : lines;
}

function row(line: string): string {
  return `| ${line.padEnd(INNER - 2)} |`;
}

/** Label column width, so every value starts in the same place. */
const LABEL = 10;

function field(label: string, value: string): readonly string[] {
  const width = INNER - 2 - LABEL;
  if (value.length <= width) return [row(`${label.padEnd(LABEL)}${value}`)];
  // Too long for one line: wrap it, keeping the continuation under the value column.
  const [first, ...rest] = wrap(value, width);
  return [
    row(`${label.padEnd(LABEL)}${first ?? ''}`),
    ...rest.map((line) => row(`${' '.repeat(LABEL)}${line}`)),
  ];
}

/** One line saying what osv.dev holds for this function, never a guess. */
export function osvLabelOf(lead: AuditTopLead): string {
  if (lead.osv.status === 'known') {
    const ids = lead.osv.matches.map((match) => match.id).join(', ');
    return `osv.dev already holds ${ids === '' ? 'an advisory' : ids} for this function`;
  }
  if (lead.osv.status === 'not-in-osv') {
    return 'no advisory names this function (FORGE-ONLY)';
  }
  return 'not checked against osv.dev';
}

/** The framed block: what the lead is, where it is, how it scored, how far it is verified. */
export function renderTopLead(lead: AuditTopLead, rankedLeads: number): string {
  const confirmed = lead.status === 'confirmed';
  const verdict = confirmed
    ? 'sanitizer crashed in a generated harness'
    : 'unverified - a ranked lead, not a proven bug';
  const lines: string[] = [
    rule('-'),
    row(`TOP LEAD   rank ${String(lead.rank)} of ${String(rankedLeads)}, ${verdict}`),
    rule('-'),
    ...field('function', lead.function),
    ...field('where', `${lead.file}:${String(lead.line)}`),
    ...field('cwe', lead.cwes.length > 0 ? lead.cwes.join(', ') : 'unknown'),
    ...field('lead', `${lead.score.toFixed(2)}   heuristic rank, not a probability`),
    ...field(
      'forge',
      lead.forge === null
        ? 'not scored (no model score for this lead)'
        : `${lead.forge.score.toFixed(2)}   model score, uncalibrated`,
    ),
    ...field('osv.dev', osvLabelOf(lead)),
    rule('-'),
    ...wrap(lead.note, INNER - 2).map(row),
    rule('-'),
  ];
  return `${lines.join('\n')}\n`;
}
