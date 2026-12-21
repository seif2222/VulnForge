// Evidence for the Forge arms B and C on a real project: the scanner's facts for every
// function in a project map, in the shape scripts/forge_score_functions.py reads.
//
//   node scripts/forge_project_evidence.mjs project-map.json <project-dir> evidence.jsonl
//
// Each line: {functionId, code_sha1, evidence}. The sha1 is of the exact function text the
// scorer will read, so a map or a checkout that differs from this one is refused instead of
// scored with facts about different code.
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

import { snippetEvidence } from '../packages/scanner/dist/index.js';

import { resolveInsideProject } from './forge_evidence_path.mjs';

const [mapPath, projectDir, outPath] = process.argv.slice(2);
if (!mapPath || !projectDir || !outPath) {
  console.error(
    'usage: node scripts/forge_project_evidence.mjs <map.json> <project-dir> <out.jsonl>',
  );
  process.exit(2);
}

const map = JSON.parse(readFileSync(mapPath, 'utf8'));
if (map.schema !== 'vulnforge.project-map/1') {
  console.error(`not a vulnforge project map: ${mapPath}`);
  process.exit(2);
}
const root = resolve(projectDir);
const cache = new Map();

function codeOf(fn) {
  const { path, inside } = resolveInsideProject(root, fn.file);
  if (!inside) {
    throw new Error(`map entry escapes the project: ${fn.file}`);
  }
  let lines = cache.get(path);
  if (lines === undefined) {
    lines = readFileSync(path, 'utf8').split(/\r?\n/);
    cache.set(path, lines);
  }
  const start = Math.max(1, Number(fn.startLine));
  const end = Math.min(lines.length, Number(fn.endLine));
  return lines.slice(start - 1, end).join('\n');
}

const out = [];
for (const fn of map.functions) {
  const code = codeOf(fn);
  out.push(
    JSON.stringify({
      functionId: fn.id,
      code_sha1: createHash('sha1').update(code, 'utf8').digest('hex'),
      evidence: snippetEvidence(code),
    }),
  );
}
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, out.join('\n') + '\n');
console.log(`wrote ${out.length} evidence rows to ${outPath}`);
