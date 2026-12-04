import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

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
