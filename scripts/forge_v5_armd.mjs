// Arm D of the Forge v5 experiment: score every row with the audit ranker's
// weights, no model. Writes {id, score, functions} per line.
//   node scripts/forge_v5_armd.mjs datasets/forge-v5/test.jsonl armd-test-scores.jsonl
import { readFileSync, writeFileSync } from 'node:fs';
import { scoreSnippet } from '../packages/scanner/dist/index.js';

const [input, output] = process.argv.slice(2);
if (!input || !output) {
  console.error('usage: node scripts/forge_v5_armd.mjs <split.jsonl> <scores.jsonl>');
  process.exit(2);
}
const rows = readFileSync(input, 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((l) => JSON.parse(l));
const out = rows.map((row) => {
  const r = scoreSnippet(row.code);
  return JSON.stringify({ id: row.id, score: r.score, functions: r.functions });
});
writeFileSync(output, out.join('\n') + '\n');
console.log(`scored ${rows.length} rows`);
