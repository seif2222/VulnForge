import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterAll, describe, expect, it } from 'vitest';

import { detectProject } from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-detect-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function project(name: string): string {
  const root = join(dir, name);
  mkdirSync(root, { recursive: true });
  return root;
}

const cFile = 'int read_it(char *p) { return strlen(p); }\n';

describe('detectProject', () => {
  it('finds a dependency project by its manifest', () => {
    const root = project('npm');
    writeFileSync(join(root, 'package.json'), '{"name":"x"}');
    const found = detectProject(root);
    expect(found.kind).toBe('dependency');
    expect(found.manifests).toEqual(['package.json']);
    expect(found.cFunctions).toBe(0);
  });

  it('finds a C project with no manifest', () => {
    const root = project('c');
    writeFileSync(join(root, 'lib.c'), cFile);
    const found = detectProject(root);
    expect(found.kind).toBe('c-source');
    expect(found.cFiles).toBe(1);
    expect(found.cFunctions).toBe(1);
  });

  it('finds a project that is both', () => {
    const root = project('mixed');
    writeFileSync(join(root, 'package.json'), '{"name":"x"}');
    writeFileSync(join(root, 'lib.c'), cFile);
    expect(detectProject(root).kind).toBe('mixed');
  });

  it('reports an empty directory as none instead of throwing', () => {
    const found = detectProject(project('empty'));
    expect(found.kind).toBe('none');
    expect(found.cFiles).toBe(0);
  });

  it('reports a missing directory as none instead of throwing', () => {
    expect(detectProject(join(dir, 'does-not-exist')).kind).toBe('none');
  });

  it('does not count test files as C sources', () => {
    const root = project('c-with-tests');
    writeFileSync(join(root, 'lib.c'), cFile);
    mkdirSync(join(root, 'unittest'));
    writeFileSync(join(root, 'unittest', 't1.c'), cFile);
    const found = detectProject(root);
    expect(found.cFiles).toBe(1);
    expect(found.cFunctions).toBe(1);
  });
});
