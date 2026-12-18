/**
 * One row of the ranked list the audit prints under the TOP LEAD block. The
 * severity word is the band the lead score falls into (see the scanner's
 * lead-severity.ts): a heuristic reading of the ranker, not CVSS, and the Forge
 * model score stays in its own column so the two are never added together.
 */
import type { AuditFinding } from '@vulnforge/scanner';

/** Wide enough for the longest band, so the columns line up down the list. */
const SEVERITY_WIDTH = 8;

/** What osv.dev holds for the function, in the shortest form that stays honest. */
function osvMark(finding: AuditFinding): string {
  if (finding.osv.status === 'known') return 'known to osv.dev';
  if (finding.osv.status === 'not-in-osv') return 'FORGE-ONLY';
  return 'osv unchecked';
}

export function renderLeadRow(finding: AuditFinding): string {
  const severity = finding.severity.toUpperCase().padEnd(SEVERITY_WIDTH);
  const status = finding.status === 'confirmed' ? 'CONFIRMED' : 'potential';
  const forge = finding.forge === null ? '' : `  forge ${finding.forge.score.toFixed(2)}`;
  return `  ${String(finding.rank).padStart(2)}. ${severity} ${status}  ${finding.file}:${String(finding.line)} ${finding.function}  [${finding.cwes.join(', ')}]  score ${finding.score.toFixed(2)}${forge}  ${osvMark(finding)}\n`;
}
