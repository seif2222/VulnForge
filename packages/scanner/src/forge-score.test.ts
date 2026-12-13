import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';

import { afterAll, describe, expect, it } from 'vitest';

import {
  applyForgeScores,
  assertLoopbackEndpoint,
  buildProjectIndex,
  parseForgeScoreFile,
  rankLeads,
  scoreLeadsWithForge,
} from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-forge-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
writeFileSync(
  join(dir, 'a.c'),
  [
    'int one(const char *s) { char b[8]; strcpy(b, s); return 0; }',
    'int two(const char *s) { char b[8]; gets(b); return 0; }',
    '',
  ].join('\n'),
);
const index = buildProjectIndex(dir);
const leads = rankLeads(index);

function serve(
  handler: (body: { functionId: string; code: string }) => Record<string, unknown> | number,
): Promise<{ server: Server; url: string; seen: string[] }> {
  const seen: string[] = [];
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      let raw = '';
      req.on('data', (c: Buffer) => (raw += c.toString()));
      req.on('end', () => {
        const body = JSON.parse(raw) as { functionId: string; code: string };
        seen.push(body.code);
        const out = handler(body);
        if (typeof out === 'number') {
          res.writeHead(out).end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(out));
      });
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/`, seen });
    });
  });
}

const good = (functionId: string, score: number): Record<string, unknown> => ({
  contract: 'forge-source-v1',
  functionId,
  score,
  modelId: 'test-model',
  adapterSha256: 'a'.repeat(64),
  truncated: false,
});

describe('scoreLeadsWithForge', () => {
  it('rejects non-loopback endpoints', () => {
    expect(() => assertLoopbackEndpoint('http://example.com/')).toThrow();
    expect(() => assertLoopbackEndpoint('https://127.0.0.1/')).toThrow();
    expect(() => assertLoopbackEndpoint('http://127.0.0.1:9/')).not.toThrow();
  });

  it('scores leads, nudges the order and sends only the function by default', async () => {
    expect(leads.map((l) => l.name)).toEqual(['two', 'one']);
    const s = await serve((b) => good(b.functionId, b.code.includes('strcpy') ? 2.5 : -1.5));
    try {
      const r = await scoreLeadsWithForge(index, leads, { endpoint: s.url });
      expect(r.status).toBe('completed');
      expect(r.modelId).toBe('test-model');
      expect(r.leads.map((l) => l.name)).toEqual(['two', 'one']);
      expect(r.leads.find((l) => l.name === 'one')?.forge?.candidate).toBe(true);
      expect(r.leads.find((l) => l.name === 'two')?.forge?.candidate).toBe(false);
      expect(s.seen.every((c) => !c.includes('// CALLER'))).toBe(true);
    } finally {
      s.server.close();
    }
  });

  it('reports unavailable without throwing when the endpoint fails or answers badly', async () => {
    const bad = await serve(() => 500);
    try {
      const r = await scoreLeadsWithForge(index, leads, { endpoint: bad.url });
      expect(r.status).toBe('unavailable');
      expect(r.leads.every((l) => l.forge === null)).toBe(true);
      expect(r.leads.map((l) => l.finalScore)).toEqual(leads.map((l) => l.score));
    } finally {
      bad.server.close();
    }
    const wrong = await serve((b) => ({ ...good(b.functionId, 1), truncated: true }));
    try {
      expect((await scoreLeadsWithForge(index, leads, { endpoint: wrong.url })).status).toBe(
        'unavailable',
      );
    } finally {
      wrong.server.close();
    }
  });
});

describe('imported Forge scores', () => {
  const [first, second] = leads;

  it("uses the arm's own threshold from the file, so arm C's negative cut works", () => {
    const body = {
      modelId: 'Qwen/Qwen2.5-Coder-1.5B-Instruct+forge-arm-c',
      adapterSha256: 'b'.repeat(64),
      scores: [
        { functionId: first?.functionId, function: first?.name, file: first?.file, score: -0.3 },
      ],
    };
    const plain = applyForgeScores(leads, parseForgeScoreFile(JSON.stringify(body)));
    const armC = applyForgeScores(
      leads,
      parseForgeScoreFile(JSON.stringify({ ...body, threshold: -0.4062 })),
    );
    const name = first?.name;
    expect(plain.leads.find((lead) => lead.name === name)?.forge?.candidate).toBe(false);
    expect(armC.leads.find((lead) => lead.name === name)?.forge?.candidate).toBe(true);
  });

  it('attaches a score by function id and by file and name', () => {
    const file = parseForgeScoreFile(
      JSON.stringify({
        modelId: 'forge-file-model',
        adapterSha256: 'a'.repeat(64),
        scores: [
          { functionId: first?.functionId, function: first?.name, file: first?.file, score: 1.25 },
          { function: second?.name, file: second?.file, score: -2 },
        ],
      }),
    );
    const applied = applyForgeScores(leads, file);
    expect(applied.matched).toBe(2);
    expect(applied.unused).toEqual([]);
    const scored = applied.leads.find((lead) => lead.name === first?.name);
    expect(scored?.forge).toMatchObject({
      score: 1.25,
      candidate: true,
      modelId: 'forge-file-model',
    });
    const negative = applied.leads.find((lead) => lead.name === second?.name);
    expect(negative?.forge?.candidate).toBe(false);
  });

  it('leaves a lead unscored when the file holds nothing for it', () => {
    const file = parseForgeScoreFile(
      JSON.stringify({ scores: [{ function: 'not_in_this_project', file: 'x.c', score: 1 }] }),
    );
    const applied = applyForgeScores(leads, file);
    expect(applied.matched).toBe(0);
    expect(applied.leads.every((lead) => lead.forge === null)).toBe(true);
    expect(applied.unused).toHaveLength(1);
  });

  it('uses the name alone when the file has exactly one entry for it', () => {
    const file = parseForgeScoreFile(
      JSON.stringify({ scores: [{ function: second?.name, score: 0.5 }] }),
    );
    const applied = applyForgeScores(leads, file);
    expect(applied.leads.find((lead) => lead.name === second?.name)?.forge?.score).toBe(0.5);
  });

  it('refuses a file with no scores or a score that is not a finite number', () => {
    expect(() => parseForgeScoreFile('{"scores":[]}')).toThrow(/"scores" must be a non-empty/);
    expect(() => parseForgeScoreFile('{"scores":[{"function":"f","score":"high"}]}')).toThrow(
      /finite score/,
    );
    expect(() => parseForgeScoreFile('not json')).toThrow(/not JSON/);
  });
});
