import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import {
  buildProjectIndex,
  parseSarif,
  parseSemgrepJson,
  rankLeads,
  runCodeql,
  runSemgrep,
  type Exec,
} from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-ext-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
mkdirSync(join(dir, 'src'));
writeFileSync(
  join(dir, 'src', 'a.c'),
  [
    'int safe(int a) { return a + 1; }',
    'int parse(const char *s) {',
    '  char b[8];',
    '  copy_it(b, s);',
    '  strcpy(b, s);',
    '  return 0;',
    '}',
    'int logic(int n) {',
    '  int *p = custom_alloc(n);',
    '  return p[n];',
    '}',
    '',
  ].join('\n'),
);

const semgrepJson = JSON.stringify({
  results: [
    {
      check_id: 'c.lang.strcpy',
      path: join(dir, 'src', 'a.c'),
      start: { line: 5 },
      end: { line: 5 },
      extra: {
        message: 'bad strcpy',
        severity: 'ERROR',
        metadata: { cwe: ['CWE-120: Buffer Copy'] },
      },
    },
    { check_id: 'x', path: 'src/a.c', start: { line: 99 }, extra: { severity: 'INFO' } },
    { check_id: 'broken' },
  ],
});

const sarifJson = JSON.stringify({
  runs: [
    {
      tool: {
        driver: {
          rules: [
            {
              id: 'cpp/overrun',
              properties: { tags: ['external/cwe/cwe-119'], 'security-severity': '8.1' },
            },
          ],
        },
      },
      results: [
        {
          ruleId: 'cpp/overrun',
          message: { text: 'Buffer overrun' },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: 'src/a.c' },
                region: { startLine: 10, endLine: 10 },
              },
            },
          ],
        },
        { ruleId: 'cpp/overrun', message: { text: 'no location' } },
      ],
    },
  ],
});

describe('parsers', () => {
  it('reads semgrep JSON into relative-path findings and skips malformed rows', () => {
    const f = parseSemgrepJson(semgrepJson, dir);
    expect(f).toHaveLength(2);
    expect(f[0]).toMatchObject({
      tool: 'semgrep',
      file: 'src/a.c',
      line: 5,
      severity: 'error',
      cwes: ['CWE-120'],
    });
    expect(() => parseSemgrepJson('{}', dir)).toThrow();
  });
  it('reads SARIF with CWE tags and security-severity', () => {
    const f = parseSarif(sarifJson, dir, 'codeql');
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({
      tool: 'codeql',
      file: 'src/a.c',
      line: 10,
      severity: 'error',
      cwes: ['CWE-119'],
    });
    expect(() => parseSarif('[]', dir)).toThrow();
  });
});

describe('ranking with external evidence', () => {
  const index = buildProjectIndex(dir);
  it('adds tool-only leads and boosts functions both a sink rule and a tool flag', () => {
    const none = rankLeads(index);
    expect(none.map((l) => l.name)).toEqual(['parse']);
    const withTools = rankLeads(index, [
      ...parseSemgrepJson(semgrepJson, dir),
      ...parseSarif(sarifJson, dir, 'codeql'),
    ]);
    expect(withTools.map((l) => l.name)).toEqual(['parse', 'logic']);
    expect(withTools[0]?.score).toBeGreaterThan(none[0]?.score ?? 0);
    expect(withTools[1]?.evidence[0]?.tool).toBe('codeql');
    expect(withTools[1]?.cwes).toEqual(['CWE-119']);
  });
});

describe('tool runners', () => {
  it('report not-installed instead of throwing', async () => {
    const missing: Exec = () =>
      Promise.resolve({ code: null, stdout: '', stderr: '', missing: true });
    expect((await runSemgrep(dir, { exec: missing })).status).toBe('not-installed');
    expect((await runCodeql(dir, dir, { exec: missing })).status).toBe('not-installed');
  });
  it('parse semgrep output from the executable and report failures', async () => {
    const ok: Exec = (cmd, args) => {
      expect(cmd).toBe('semgrep');
      expect(args).toContain('--config');
      return Promise.resolve({ code: 1, stdout: semgrepJson, stderr: '', missing: false });
    };
    const r = await runSemgrep(dir, { exec: ok, semgrepConfigs: ['rules.yml'] });
    expect(r.status).toBe('ok');
    expect(r.findings).toHaveLength(2);
    const bad: Exec = () =>
      Promise.resolve({ code: 2, stdout: 'oops', stderr: 'boom', missing: false });
    expect((await runSemgrep(dir, { exec: bad })).status).toBe('failed');
  });
  it('run CodeQL create then analyze and read the SARIF', async () => {
    const calls: string[] = [];
    const exec: Exec = (_cmd, args) => {
      calls.push(args[1] ?? '');
      if (args[1] === 'analyze') writeFileSync(join(dir, 'codeql.sarif'), sarifJson);
      return Promise.resolve({ code: 0, stdout: '', stderr: '', missing: false });
    };
    const r = await runCodeql(dir, dir, { exec });
    expect(calls).toEqual(['create', 'analyze']);
    expect(r.status).toBe('ok');
    expect(r.findings).toHaveLength(1);
  });
});
