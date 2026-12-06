import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

import { OsvError, type OsvHttp, type OsvQuery, type OsvVulnerability } from '@vulnforge/core';

import {
  advisoryFunctionNames,
  affectsCheckout,
  checkFindingsAgainstOsv,
  gitRemoteName,
  matchFinding,
  osvUrl,
  projectNames,
  skippedOsvCheck,
} from './osv-check.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-osv-check-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

/** The shape of a real OSS-Fuzz entry: summary plus a crash-state stack. */
const stackOverflow: OsvVulnerability = {
  id: 'OSV-2020-215',
  summary: 'Stack-overflow in parse_array',
  details:
    'OSS-Fuzz report: https://bugs.chromium.org/p/oss-fuzz/issues/detail?id=1\n\n```\nCrash type: Stack-overflow\nCrash state:\nparse_array\nparse_keyval\nmain\n```\n',
};

function stubHttp(vulns: Readonly<Record<string, readonly OsvVulnerability[]>>): OsvHttp {
  return {
    queryBatch: (queries: readonly OsvQuery[]) => Promise.resolve(queries.map(() => [])),
    queryPackage: (query) => Promise.resolve(vulns[query.name] ?? []),
  };
}

describe('advisoryFunctionNames', () => {
  it('reads the summary and the crash-state stack', () => {
    expect(advisoryFunctionNames(stackOverflow)).toEqual(
      expect.arrayContaining(['parse_array', 'parse_keyval', 'main']),
    );
  });
  it('returns nothing for an advisory with no names', () => {
    expect(advisoryFunctionNames({ id: 'X', summary: 'Something bad' })).toEqual([]);
  });
});

describe('matchFinding', () => {
  const texts = [
    {
      id: 'OSV-2020-215',
      text: `${stackOverflow.summary ?? ''}\n${stackOverflow.details ?? ''}`,
      functions: advisoryFunctionNames(stackOverflow),
      summaryFunctions: ['parse_array'],
    },
  ];

  it('is known when the crash state names the function', () => {
    const status = matchFinding({ function: 'parse_array', file: 'a.c', cwes: ['CWE-674'] }, texts);
    expect(status.status).toBe('known');
    expect(status.matches[0]).toMatchObject({
      id: 'OSV-2020-215',
      url: 'https://osv.dev/vulnerability/OSV-2020-215',
    });
  });

  it('is not-in-osv for a different function in the same project', () => {
    const status = matchFinding({ function: 'read_config', file: 'a.c', cwes: ['CWE-120'] }, texts);
    expect(status).toEqual({ status: 'not-in-osv', matches: [] });
  });

  it('matches a function name only as a whole word', () => {
    const status = matchFinding({ function: 'parse', file: 'a.c', cwes: [] }, texts);
    expect(status.status).toBe('not-in-osv');
  });

  it('does not count main() in a crash-state stack as this bug', () => {
    const withMain = [
      {
        id: 'OSV-2021-1',
        text: 'Crash state:\nparse_array\nmain',
        functions: ['parse_array', 'main'],
        summaryFunctions: ['parse_array'],
      },
    ];
    const status = matchFinding({ function: 'main', file: 'a.c', cwes: [] }, withMain);
    expect(status).toEqual({ status: 'not-in-osv', matches: [] });
  });

  it('still counts main() when the advisory summary names it', () => {
    const named = [
      {
        id: 'OSV-2021-2',
        text: 'Stack-overflow in main',
        functions: ['main'],
        summaryFunctions: ['main'],
      },
    ];
    expect(matchFinding({ function: 'main', file: 'a.c', cwes: [] }, named).status).toBe('known');
  });
});

describe('projectNames', () => {
  it('takes the folder name and the git remote name, plus explicit names', () => {
    const root = join(dir, 'tomlc99');
    mkdirSync(join(root, '.git'), { recursive: true });
    writeFileSync(
      join(root, '.git', 'config'),
      '[remote "origin"]\n\turl = https://github.com/cktan/tomlc99.git\n',
    );
    expect(gitRemoteName(root)).toBe('tomlc99');
    expect(projectNames(root, ['extra'])).toEqual(['extra', 'tomlc99']);
  });

  it('survives a folder that is not a checkout', () => {
    const root = join(dir, 'plain');
    mkdirSync(root, { recursive: true });
    expect(gitRemoteName(root)).toBeNull();
    expect(projectNames(root)).toEqual(['plain']);
  });
});

describe('checkFindingsAgainstOsv', () => {
  const findings = [
    { function: 'parse_array', file: 'a.c', cwes: ['CWE-674'] },
    { function: 'read_config', file: 'b.c', cwes: ['CWE-120'] },
  ];

  it('labels each finding from the advisories it got back', async () => {
    const outcome = await checkFindingsAgainstOsv(findings, {
      names: ['tomlc99'],
      http: stubHttp({ tomlc99: [stackOverflow] }),
    });
    expect(outcome.report.status).toBe('checked');
    expect(outcome.report.queried).toEqual([
      { ecosystem: 'OSS-Fuzz', name: 'tomlc99', advisories: 1 },
    ]);
    expect(outcome.report.advisories.map((a) => a.id)).toEqual(['OSV-2020-215']);
    expect(outcome.byFunction.get('parse_array')?.status).toBe('known');
    expect(outcome.byFunction.get('read_config')?.status).toBe('not-in-osv');
  });

  it('says not-in-osv when osv.dev has nothing for the project', async () => {
    const outcome = await checkFindingsAgainstOsv(findings, {
      names: ['tomlc99'],
      http: stubHttp({}),
    });
    expect(outcome.report.status).toBe('checked');
    expect(outcome.report.queried[0]?.advisories).toBe(0);
    expect([...outcome.byFunction.values()].every((s) => s.status === 'not-in-osv')).toBe(true);
  });

  it('never turns an unreachable osv.dev into a Forge-only claim', async () => {
    const failing: OsvHttp = {
      queryBatch: () => Promise.resolve([]),
      queryPackage: () =>
        Promise.reject(new OsvError('network-unavailable', 'osv.dev is unreachable', 1)),
    };
    const outcome = await checkFindingsAgainstOsv(findings, { names: ['x'], http: failing });
    expect(outcome.report.status).toBe('unavailable');
    expect(outcome.report.detail).toContain('unreachable');
    expect([...outcome.byFunction.values()].every((s) => s.status === 'unchecked')).toBe(true);
  });

  it('stays unchecked when the client cannot query a package name', async () => {
    const outcome = await checkFindingsAgainstOsv(findings, {
      names: ['x'],
      http: { queryBatch: () => Promise.resolve([]) },
    });
    expect(outcome.report.status).toBe('unavailable');
    expect(outcome.byFunction.get('parse_array')?.status).toBe('unchecked');
  });

  it('asks for nothing when it has no name to ask about', async () => {
    const outcome = await checkFindingsAgainstOsv(findings, {
      names: ['  '],
      http: stubHttp({}),
    });
    expect(outcome.report.status).toBe('unavailable');
    expect(outcome.report.queried).toEqual([]);
  });
});

describe('osvUrl and skippedOsvCheck', () => {
  it('builds the public advisory page', () => {
    expect(osvUrl('OSV-2020-215')).toBe('https://osv.dev/vulnerability/OSV-2020-215');
  });
  it('carries the reason the check was skipped', () => {
    expect(skippedOsvCheck('--offline')).toMatchObject({
      status: 'skipped',
      detail: '--offline',
      queried: [],
      advisories: [],
    });
  });
});

describe('affectsCheckout', () => {
  const sh = (cwd: string, ...a: string[]): string =>
    execFileSync('git', ['-C', cwd, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim();
  it('is true between introduced and fixed, false after the fix and before the intro', () => {
    const repo = mkdtempSync(join(tmpdir(), 'vf-git-'));
    try {
      sh(repo, 'init', '-q');
      const commit = (n: string): string => {
        writeFileSync(join(repo, 'f'), n);
        sh(repo, 'add', '.');
        sh(repo, 'commit', '-qm', n);
        return sh(repo, 'rev-parse', 'HEAD');
      };
      const c1 = commit('1');
      const c2 = commit('2');
      const c3 = commit('3');
      const vuln = {
        id: 'X',
        affected: [{ ranges: [{ type: 'GIT', events: [{ introduced: c2 }, { fixed: c3 }] }] }],
      };
      expect(affectsCheckout(vuln, repo, c1)).toBe(false);
      expect(affectsCheckout(vuln, repo, c2)).toBe(true);
      expect(affectsCheckout(vuln, repo, c3)).toBe(false);
      expect(affectsCheckout(vuln, repo, null)).toBeNull();
      expect(affectsCheckout({ id: 'Y' }, repo, c2)).toBeNull();
      // Two intervals: fixed at c2 then re-introduced at c3 and never fixed again.
      const twice = {
        id: 'Z',
        affected: [
          {
            ranges: [
              { type: 'GIT', events: [{ introduced: c1 }, { fixed: c2 }, { introduced: c3 }] },
            ],
          },
        ],
      };
      expect(affectsCheckout(twice, repo, c1)).toBe(true);
      expect(affectsCheckout(twice, repo, c2)).toBe(false);
      expect(affectsCheckout(twice, repo, c3)).toBe(true);
      // The second interval opens at a commit this clone does not hold: undecided, not "fixed".
      const missing = {
        id: 'W',
        affected: [
          {
            ranges: [
              {
                type: 'GIT',
                events: [{ introduced: c1 }, { fixed: c2 }, { introduced: 'f'.repeat(40) }],
              },
            ],
          },
        ],
      };
      expect(affectsCheckout(missing, repo, c3)).toBeNull();
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });
});
