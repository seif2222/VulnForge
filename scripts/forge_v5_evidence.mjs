// Evidence for the Forge v5 arms B and C: the scanner's facts for every row, as text.
//   node scripts/forge_v5_evidence.mjs datasets/forge-v5/test.jsonl datasets/forge-v5-evidence/test.jsonl
// Each line: {id, code_sha1, evidence}. The sha1 lets training refuse a split that differs
// from the one the evidence was built on.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { snippetEvidence } from '../packages/scanner/dist/index.js';

const [input, output] = process.argv.slice(2);
if (!input || !output) {
  console.error('usage: node scripts/forge_v5_evidence.mjs <split.jsonl> <evidence.jsonl>');
  process.exit(2);
}
const rows = readFileSync(input, 'utf8')
  .split('\n')
  .filter(Boolean)
  .map((l) => JSON.parse(l));
const out = rows.map((row) =>
  JSON.stringify({
    id: row.id,
    code_sha1: createHash('sha1').update(row.code).digest('hex'),
    evidence: snippetEvidence(row.code),
  }),
);
mkdirSync(dirname(output), { recursive: true });
writeFileSync(output, out.join('\n') + '\n');
console.log(`wrote ${rows.length} rows`);
