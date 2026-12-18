import { createServer } from 'node:http';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import type { OsvHttp } from '@vulnforge/core';

import { parseArgs } from './args.js';
import { runCli } from './run.js';
import { captureIo } from './test-helpers.js';

describe('map command', () => {
  it('parses flags and rejects bad ones', () => {
    const ok = parseArgs(['map', './p', '--top', '3', '--include-tests', '--function', 'f']);
    expect(ok).toEqual({
      kind: 'map',
      flags: {
        path: './p',
        out: 'project-map.json',
        top: 3,
        includeTests: true,
        functionName: 'f',
        semgrep: false,
        codeql: false,
        sarif: [],
        forge: false,
        forgeTop: 20,
        forgeContext: false,
      },
    });
    expect(
      parseArgs(['map', '.', '--semgrep', '--codeql', '--sarif', 'a.sarif', '--sarif', 'b.sarif']),
    ).toMatchObject({
      flags: { semgrep: true, codeql: true, sarif: ['a.sarif', 'b.sarif'] },
    });
    expect(parseArgs(['map', '--top', '0']).kind).toBe('usage-error');
    expect(parseArgs(['map', '--nope']).kind).toBe('usage-error');
    expect(parseArgs(['map', 'a', 'b']).kind).toBe('usage-error');
  });

  it('writes a map with ranked leads and prints function context', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-map-cli-'));
    try {
      writeFileSync(
        join(cwd, 'a.c'),
        'int main(int argc, char **argv) { return go(argv[1]); }\nint go(const char *s) { char b[8]; strcpy(b, s); return 0; }\n',
      );
      const captured = captureIo();
      expect(await runCli(['map', cwd, '--out', join(cwd, 'm.json')], captured.io)).toBe(0);
      expect(captured.stdout()).toContain('2 functions');
      expect(captured.stdout()).toContain('CWE-120');
      const written = JSON.parse(readFileSync(join(cwd, 'm.json'), 'utf8')) as {
        leads: { name: string }[];
      };
      expect(written.leads[0]?.name).toBe('go');

      const ctx = captureIo();
      expect(await runCli(['map', cwd, '--function', 'go'], ctx.io)).toBe(0);
      expect(ctx.stdout()).toContain('// CALLER a.c');
      const missing = captureIo();
      expect(await runCli(['map', cwd, '--function', 'zzz'], missing.io)).toBe(2);
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});

describe('verify command', () => {
  it('requires a harness and an input', () => {
    expect(parseArgs(['verify', '.']).kind).toBe('usage-error');
    expect(parseArgs(['verify', '.', '--harness', 'h.c']).kind).toBe('usage-error');
    expect(
      parseArgs(['verify', 'p', '--harness', 'h.c', '--input', 'a', '--input', 'b', '--wsl']),
    ).toEqual({
      kind: 'verify',
      flags: {
        path: 'p',
        harness: 'h.c',
        inputs: ['a', 'b'],
        stdin: false,
        wsl: true,
        compiler: null,
        out: 'verify-report.json',
        coverage: false,
      },
    });
  });

  it('reports a missing compiler without crashing', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-verify-cli-'));
    try {
      writeFileSync(join(cwd, 'h.c'), 'int main(void) { return 0; }\n');
      writeFileSync(join(cwd, 'in.txt'), 'x');
      const captured = captureIo();
      const code = await runCli(
        [
          'verify',
          cwd,
          '--harness',
          'h.c',
          '--input',
          join(cwd, 'in.txt'),
          '--compiler',
          'no-such-compiler-zz',
          '--out',
          join(cwd, 'r.json'),
        ],
        captured.io,
      );
      expect(code).toBe(2);
      expect(captured.stderr()).toContain('tool-missing');
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});

describe('map --forge', () => {
  it('parses forge flags', () => {
    expect(parseArgs(['map', '.', '--forge', '--forge-top', '5', '--forge-context'])).toMatchObject(
      {
        flags: { forge: true, forgeTop: 5, forgeContext: true },
      },
    );
    expect(parseArgs(['map', '.', '--forge-top', 'x']).kind).toBe('usage-error');
  });
  it('skips scoring with a clear message when no endpoint is set', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-map-forge-'));
    try {
      writeFileSync(
        join(cwd, 'a.c'),
        'int go(const char *s) { char b[8]; strcpy(b, s); return 0; }\n',
      );
      const captured = captureIo();
      expect(await runCli(['map', cwd, '--forge', '--out', join(cwd, 'm.json')], captured.io)).toBe(
        0,
      );
      expect(captured.stderr()).toContain('VULNFORGE_SOURCE_ENDPOINT');
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});

describe('fuzz command', () => {
  it('parses flags and rejects bad numbers', () => {
    expect(
      parseArgs(['fuzz', 'p', '--function', 'f', '--iterations', '50', '--seed', '0']),
    ).toMatchObject({
      kind: 'fuzz',
      flags: { path: 'p', functionName: 'f', iterations: 50, seed: 0, leads: 5 },
    });
    expect(parseArgs(['fuzz', '--iterations', '0']).kind).toBe('usage-error');
    expect(parseArgs(['fuzz', '--bogus']).kind).toBe('usage-error');
  });
  it('parses --coverage for the reach measurement', () => {
    const p = parseArgs(['fuzz', 'p', '--coverage']);
    expect(p.kind).toBe('fuzz');
    if (p.kind === 'fuzz') expect(p.flags.coverage).toBe(true);
    const q = parseArgs(['fuzz', 'p']);
    if (q.kind === 'fuzz') expect(q.flags.coverage).toBe(false);
  });

  it('parses --harness, --seeds and repeated --exclude', () => {
    expect(
      parseArgs([
        'fuzz',
        'p',
        '--harness',
        'h.c',
        '--seeds',
        'corpus',
        '--exclude',
        'compat/',
        '--exclude',
        'src\\cli.c',
      ]),
    ).toMatchObject({
      kind: 'fuzz',
      flags: { harness: 'h.c', seeds: 'corpus', exclude: ['compat/', 'src/cli.c'] },
    });
    expect(parseArgs(['fuzz', 'p', '--harness']).kind).toBe('usage-error');
    expect(parseArgs(['fuzz', 'p', '--harness', 'h.c', '--function', 'f']).kind).toBe(
      'usage-error',
    );
  });
  it('runs a hand-written harness and reports its crash', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-fuzz-harness-'));
    try {
      writeFileSync(
        join(cwd, 'lib.c'),
        'void copy_name(const char *s) { char b[8]; strcpy(b, s); }\n',
      );
      writeFileSync(
        join(cwd, 'h.c'),
        [
          '#include <stdio.h>',
          'void copy_name(const char *s);',
          'int main(int argc, char **argv) {',
          '  if (argc < 2) return 0;',
          '  FILE *f = fopen(argv[1], "rb");',
          '  if (f == NULL) return 0;',
          '  char buf[4096];',
          '  size_t n = fread(buf, 1, sizeof(buf) - 1, f);',
          '  fclose(f);',
          '  buf[n] = 0;',
          '  copy_name(buf);',
          '  return 0;',
          '}',
          '',
        ].join('\n'),
      );
      const captured = captureIo();
      const code = await runCli(
        ['fuzz', cwd, '--harness', 'h.c', '--iterations', '30', '--out', join(cwd, 'rep.json')],
        captured.io,
      );
      expect(code).toBe(0);
      expect(captured.stdout()).toContain('harness:h.c: crashes-found');
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  }, 180_000);
  it('reports an unknown function', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-fuzz-cli-'));
    try {
      writeFileSync(join(cwd, 'a.c'), 'int go(const char *s) { return s[0]; }\n');
      const captured = captureIo();
      expect(await runCli(['fuzz', cwd, '--function', 'zzz'], captured.io)).toBe(2);
      expect(captured.stderr()).toContain('no function named zzz');
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});

describe('audit command', () => {
  it('parses flags', () => {
    expect(
      parseArgs(['audit', 'p', '--fuzz', '3', '--semgrep', '--forge', '--out', 'r']),
    ).toMatchObject({
      kind: 'audit',
      flags: { path: 'p', fuzz: 3, semgrep: true, forge: true, out: 'r', top: 10 },
    });
    expect(parseArgs(['audit', '--top', '0']).kind).toBe('usage-error');
    expect(parseArgs(['audit', '--x']).kind).toBe('usage-error');
  });
  it('writes a markdown and json report', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-audit-cli-'));
    try {
      writeFileSync(
        join(cwd, 'a.c'),
        'int go(const char *s) { char b[8]; strcpy(b, s); return 0; }\n',
      );
      const captured = captureIo();
      expect(await runCli(['audit', cwd, '--out', join(cwd, 'rep'), '--no-osv'], captured.io)).toBe(
        0,
      );
      expect(captured.stdout()).toContain('potential');
      expect(captured.stdout()).toContain('osv.dev: not checked (--no-osv)');
      expect(readFileSync(join(cwd, 'rep.md'), 'utf8')).toContain('# VulnForge audit');
      const json = JSON.parse(readFileSync(join(cwd, 'rep.json'), 'utf8')) as {
        findings: { osv: { status: string }; score: number; severity: string }[];
        topLead: { rank: number; function: string; severity: string } | null;
      };
      expect(json.findings).toHaveLength(1);
      expect(json.findings[0]?.osv.status).toBe('unchecked');
      // The band is a stable field on every lead: this fixture scores 7.00.
      expect(json.findings[0]?.severity).toBe('medium');
      expect(json.topLead).toMatchObject({ rank: 1, function: 'go', severity: 'medium' });
      expect(json.topLead).not.toHaveProperty('note');
      expect(readFileSync(join(cwd, 'rep.md'), 'utf8')).toContain(
        'Severity is a heuristic band from the lead score, not CVSS.',
      );
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });

  it('labels a finding Forge-only when osv.dev has no advisory for it', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-audit-cli-osv-'));
    try {
      writeFileSync(
        join(cwd, 'a.c'),
        'int go(const char *s) { char b[8]; strcpy(b, s); return 0; }\n',
      );
      const captured = captureIo();
      const http: OsvHttp = {
        queryBatch: () => Promise.resolve([]),
        queryPackage: () => Promise.resolve([]),
      };
      expect(await runCli(['audit', cwd, '--out', join(cwd, 'rep')], captured.io, { http })).toBe(
        0,
      );
      expect(captured.stdout()).toContain('FORGE-ONLY');
      expect(captured.stdout()).toContain('osv.dev: 1 Forge-only, 0 already recorded');
      // The framed top lead comes before the ranked list, with the same fields.
      const out = captured.stdout();
      expect(out.indexOf('TOP LEAD')).toBeGreaterThan(0);
      // The ranked row follows the block and now starts with the band.
      expect(out.search(/\n\s+1\. (CRITICAL|HIGH|MEDIUM|LOW) +potential/)).toBeGreaterThan(
        out.indexOf('TOP LEAD'),
      );
      expect(out).toContain('| function  go');
      expect(out).toContain('| severity  Medium   heuristic band from the lead score, not CVSS');
      expect(out).toContain('1. MEDIUM');
      expect(out).toContain('potential  a.c:1 go');
      expect(out).toContain('osv.dev   no advisory names this function (FORGE-ONLY)');
      const md = readFileSync(join(cwd, 'rep.md'), 'utf8');
      expect(md).toContain('## Top lead (unverified)');
      expect(md).toContain('## Not in osv.dev: Forge-only findings (1)');
      expect(md).toContain('no advisory names this function');
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });

  it('puts the Forge model score next to a Forge-only finding', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-audit-cli-forge-'));
    const server = createServer((req, res) => {
      let body = '';
      req.on('data', (chunk: Buffer) => {
        body += chunk.toString();
      });
      req.on('end', () => {
        const data = JSON.parse(body) as { functionId: string };
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            contract: 'forge-source-v1',
            functionId: data.functionId,
            modelId: 'mock-not-real-forge',
            adapterSha256: 'b'.repeat(64),
            score: 1.5,
            truncated: false,
          }),
        );
      });
    });
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', resolve);
    });
    try {
      const address = server.address();
      if (address === null || typeof address === 'string') throw new Error('no test server');
      writeFileSync(
        join(cwd, 'a.c'),
        'int go(const char *s) { char b[8]; strcpy(b, s); return 0; }\n',
      );
      const captured = captureIo({ cwd });
      const http: OsvHttp = {
        queryBatch: () => Promise.resolve([]),
        queryPackage: () => Promise.resolve([]),
      };
      const io = {
        ...captured.io,
        env: { VULNFORGE_SOURCE_ENDPOINT: `http://127.0.0.1:${address.port}/predict` },
      };
      expect(await runCli(['audit', '.', '--out', join(cwd, 'rep'), '--forge'], io, { http })).toBe(
        0,
      );
      expect(captured.stdout()).toContain('forge 1.50');
      expect(captured.stdout()).toContain('FORGE-ONLY');
      // The top-lead block carries the model score too, uncalibrated and labelled as such.
      expect(captured.stdout()).toContain('forge     1.50   model score, uncalibrated');
      const md = readFileSync(join(cwd, 'rep.md'), 'utf8');
      expect(md).toContain('model score 1.50');
      expect(md).toContain('- Forge: model score 1.50');
      expect(md).toContain('Score:');
    } finally {
      server.close();
      rmSync(cwd, { recursive: true, force: true });
    }
  });

  it('imports a scores file written by a batch run', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-audit-cli-scores-'));
    try {
      writeFileSync(
        join(cwd, 'a.c'),
        'int go(const char *s) { char b[8]; strcpy(b, s); return 0; }\n',
      );
      writeFileSync(
        join(cwd, 'scores.json'),
        JSON.stringify({
          modelId: 'forge-file-model',
          scores: [{ function: 'go', file: 'a.c', score: 2.25 }],
        }),
      );
      const captured = captureIo({ cwd });
      const http: OsvHttp = {
        queryBatch: () => Promise.resolve([]),
        queryPackage: () => Promise.resolve([]),
      };
      expect(
        await runCli(
          ['audit', '.', '--out', join(cwd, 'rep'), '--forge-scores', 'scores.json'],
          captured.io,
          { http },
        ),
      ).toBe(0);
      expect(captured.stdout()).toContain('forge 2.25');
      const json = JSON.parse(readFileSync(join(cwd, 'rep.json'), 'utf8')) as {
        forge: { source: string };
      };
      expect(json.forge.source).toBe('file');
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });

  it('refuses a scores file it cannot use, and mixing it with --forge', async () => {
    const cwd = mkdtempSync(join(tmpdir(), 'vf-audit-cli-badscores-'));
    try {
      writeFileSync(
        join(cwd, 'a.c'),
        'int go(const char *s) { char b[8]; strcpy(b, s); return 0; }\n',
      );
      writeFileSync(join(cwd, 'bad.json'), '{"scores":[{"function":"go"}]}');
      const captured = captureIo({ cwd });
      expect(await runCli(['audit', '.', '--forge-scores', 'bad.json'], captured.io)).toBe(2);
      expect(captured.stderr()).toContain('cannot use bad.json');
      expect(parseArgs(['audit', '.', '--forge', '--forge-scores', 'x.json']).kind).toBe(
        'usage-error',
      );
    } finally {
      rmSync(cwd, { recursive: true, force: true });
    }
  });
});

describe('empty or missing project path', () => {
  it.each(['map', 'audit', 'fuzz'])(
    '%s fails loudly for a missing folder and a folder without C files',
    async (cmd) => {
      const cwd = mkdtempSync(join(tmpdir(), 'vf-empty-'));
      try {
        const missing = captureIo();
        expect(await runCli([cmd, join(cwd, 'nope')], missing.io)).toBe(2);
        expect(missing.stderr()).toContain('does not exist');
        writeFileSync(join(cwd, 'readme.txt'), 'hi');
        const empty = captureIo();
        expect(await runCli([cmd, cwd], empty.io)).toBe(2);
        expect(empty.stderr()).toContain('no C/C++ files');
        expect(empty.stdout()).not.toContain('mapped 0');
      } finally {
        rmSync(cwd, { recursive: true, force: true });
      }
    },
  );
  it('verify reports a missing folder too', async () => {
    const captured = captureIo();
    expect(
      await runCli(['verify', '/no/such/dir', '--harness', 'h.c', '--input', 'x'], captured.io),
    ).toBe(2);
    expect(captured.stderr()).toContain('does not exist');
  });
});
