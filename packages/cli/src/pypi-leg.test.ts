import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import type { OsvHttp } from '@vulnforge/core';
import { describe, expect, it } from 'vitest';

import {
  detectPypiPackage,
  fixCommitsOf,
  functionsChangedBy,
  gitRunner,
  renderPypiLeg,
  runPypiLeg,
} from './pypi-leg.js';

const sh = (cwd: string, ...a: string[]): string =>
  execFileSync('git', ['-C', cwd, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
    encoding: 'utf8',
  }).trim();

describe('pypi leg', () => {
  it('reads name and version from setup.py', () => {
    const d = mkdtempSync(join(tmpdir(), 'vf-py-'));
    try {
      writeFileSync(join(d, 'setup.py'), "NAME = 'Demo'\nVERSION = '1.2'\n");
      expect(detectPypiPackage(d)).toEqual({ name: 'Demo', version: '1.2', from: 'setup.py' });
      expect(detectPypiPackage(tmpdir())).toBeNull();
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it('finds commit shas in references only', () => {
    const sha = 'a'.repeat(40);
    expect(
      fixCommitsOf({
        references: [
          { url: `https://github.com/o/r/commit/${sha}` },
          { url: 'https://example.com/commit/zzz' },
        ],
      }),
    ).toEqual([sha]);
  });

  it('traces a fix commit to the pre-fix function it changed, and skips tests', async () => {
    const d = mkdtempSync(join(tmpdir(), 'vf-pyrepo-'));
    try {
      sh(d, 'init', '-q');
      mkdirSync(join(d, 'tests'));
      writeFileSync(join(d, 'setup.py'), "NAME = 'demo'\nVERSION = '1.0'\n");
      writeFileSync(
        join(d, 'lib.py'),
        'def safe(x):\n    return x\n\ndef load(b):\n    return eval(b)\n',
      );
      writeFileSync(join(d, 'tests', 'test_lib.py'), 'def test_a():\n    assert 1\n');
      sh(d, 'add', '.');
      sh(d, 'commit', '-qm', 'v1');
      writeFileSync(
        join(d, 'lib.py'),
        'def safe(x):\n    return x\n\ndef load(b):\n    return int(b)\n',
      );
      writeFileSync(join(d, 'tests', 'test_lib.py'), 'def test_a():\n    assert 2\n');
      sh(d, 'commit', '-qam', 'fix');
      const fix = sh(d, 'rev-parse', 'HEAD');
      sh(d, 'checkout', '-q', 'HEAD^');
      const changed = functionsChangedBy(gitRunner(d), fix);
      expect(changed?.map((c) => c.function).sort()).toEqual(['load', 'test_a']);
      const http: OsvHttp = {
        queryBatch: () => Promise.resolve([[{ id: 'X-1' }]]),
        getVuln: () =>
          Promise.resolve({
            id: 'X-1',
            summary: 'bad eval',
            references: [{ url: `https://github.com/o/r/commit/${fix}` }],
          }),
      };
      const leg = await runPypiLeg(d, { http, fetchCommits: false });
      expect(leg.status).toBe('checked');
      expect(leg.advisories[0]?.functions.map((f) => f.function)).toEqual(['load']);
      const md = renderPypiLeg(leg);
      expect(md).toContain('load()');
      expect(md).toContain('not from a model');
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });
});
