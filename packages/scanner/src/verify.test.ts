import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

import { afterAll, describe, expect, it } from 'vitest';

import {
  buildProjectIndex,
  parseSanitizerReport,
  toWslPath,
  verifyWithSanitizers,
} from './index.js';

const dir = mkdtempSync(join(tmpdir(), 'vf-verify-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe('parseSanitizerReport', () => {
  it('reads ASan heap overflow with frames and CWE', () => {
    const text = [
      '==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2',
      '    #0 0x4a in copy_name /src/lib.c:12',
      '    #1 0x4b in main /src/h.c:9',
    ].join('\n');
    const r = parseSanitizerReport(text);
    expect(r).toMatchObject({ sanitizer: 'address', kind: 'heap-buffer-overflow', cwe: 'CWE-122' });
    expect(r.frames[0]).toEqual({ func: 'copy_name', file: '/src/lib.c', line: 12 });
  });
  it('reads UBSan and clean output', () => {
    expect(
      parseSanitizerReport('a.c:5:9: runtime error: signed integer overflow: 1 + 2'),
    ).toMatchObject({
      sanitizer: 'undefined',
      cwe: 'CWE-190',
    });
    expect(parseSanitizerReport('all fine').sanitizer).toBe('none');
  });
  it('converts Windows paths for WSL', () => {
    expect(toWslPath('E:\\VulnForge\\x.c')).toBe('/mnt/e/VulnForge/x.c');
  });
});

const haveGcc = spawnSync('gcc', ['--version']).status === 0;

describe.skipIf(!haveGcc)('verifyWithSanitizers (real gcc)', () => {
  const root = mkdtempSync(join(dir, 'p-'));
  mkdirSync(join(root, 'in'));
  writeFileSync(
    join(root, 'lib.c'),
    '#include <string.h>\nvoid copy_name(const char *s) {\n  char b[8];\n  strcpy(b, s);\n}\n',
  );
  writeFileSync(
    join(root, 'harness.c'),
    '#include <stdio.h>\nvoid copy_name(const char *s);\nint main(int argc, char **argv) {\n  char buf[256] = {0};\n  FILE *f = fopen(argv[1], "r");\n  if (!f) return 2;\n  fread(buf, 1, 255, f);\n  fclose(f);\n  copy_name(buf);\n  return 0;\n}\n',
  );
  writeFileSync(join(root, 'in', 'short.txt'), 'abc');
  writeFileSync(join(root, 'in', 'long.txt'), 'A'.repeat(64));
  const index = buildProjectIndex(root);

  it('confirms the overflow with the long input only and names the project function', async () => {
    const r = await verifyWithSanitizers(root, index, {
      harness: 'harness.c',
      inputs: ['in/short.txt', 'in/long.txt'],
    });
    expect(r.status).toBe('confirmed');
    expect(r.results[0]?.report.sanitizer).toBe('none');
    expect(r.results[1]?.report.kind).toMatch(/buffer-overflow/);
    expect(r.projectFramesFunctions).toContain('copy_name');
  }, 60_000);

  it('says not-triggered when only harmless input is given', async () => {
    const r = await verifyWithSanitizers(root, index, {
      harness: 'harness.c',
      inputs: ['in/short.txt'],
    });
    expect(r.status).toBe('not-triggered');
  }, 60_000);

  it('drops a file that cannot compile on its own, and still fails on a broken harness', async () => {
    // A project often carries a file that does not compile by itself (a tool front end needing a
    // dependency header nobody has). It is left out of the build when the link still works without
    // it, and the omission is reported rather than hidden.
    writeFileSync(join(root, 'bad.c'), 'int broken( {');
    const bad = await verifyWithSanitizers(root, buildProjectIndex(root), {
      harness: 'harness.c',
      inputs: [],
    });
    expect(bad.status).toBe('not-triggered');
    expect(bad.droppedSources).toContain('bad.c');
    rmSync(join(root, 'bad.c'));
    writeFileSync(join(root, 'broken-harness.c'), 'int main( {');
    const harnessFails = await verifyWithSanitizers(root, buildProjectIndex(root), {
      harness: 'broken-harness.c',
      inputs: [],
    });
    expect(harnessFails.status).toBe('build-failed');
    rmSync(join(root, 'broken-harness.c'));
    const none = await verifyWithSanitizers(root, index, {
      harness: 'harness.c',
      inputs: [],
      compiler: 'no-such-compiler-zz',
    });
    expect(none.status).toBe('tool-missing');
  }, 60_000);
});
