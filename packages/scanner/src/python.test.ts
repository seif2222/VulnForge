import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { auditPython, findPythonLeads, parsePythonFunctions, pythonFiles } from './python.js';

const SAMPLE = [
  'import pickle, subprocess, hashlib, os, yaml',
  '',
  'API_KEY = "sk-live-abcdef123456"',
  '',
  'class Loader:',
  '    def load(self, blob):',
  '        return pickle.loads(blob)',
  '',
  '    async def fetch(self, name):',
  '        return subprocess.run("ls " + name, shell=True)',
  '',
  'def risky(expr, uid):',
  '    eval(expr)',
  '    os.system("rm " + uid)',
  '    hashlib.md5(b"x")',
  '    cur.execute("select * from t where id = " + uid)',
  '    yaml.load(blob)',
  '    # eval(expr) in a comment does not count',
  '',
  'def safe(blob):',
  '    return yaml.safe_load(blob)',
  '',
].join('\n');

describe('parsePythonFunctions', () => {
  it('finds methods with their class and plain functions', () => {
    const fns = parsePythonFunctions('a.py', SAMPLE);
    expect(fns.map((f) => f.qualified)).toEqual(['Loader.load', 'Loader.fetch', 'risky', 'safe']);
    expect(fns[1]?.isAsync).toBe(true);
    expect(fns[2]?.line).toBe(12);
    expect(fns[2]?.args).toEqual(['expr', 'uid']);
  });
});

describe('findPythonLeads', () => {
  it('applies each rule and skips comments and safe loaders', () => {
    const fns = parsePythonFunctions('a.py', SAMPLE);
    const leads = findPythonLeads('a.py', SAMPLE, fns);
    expect(leads.map((l) => l.rule)).toEqual([
      'hardcoded-secret',
      'unsafe-deserialization',
      'shell-injection',
      'dynamic-code',
      'shell-injection',
      'weak-hash',
      'sql-string-building',
      'unsafe-deserialization',
    ]);
    expect(leads[1]?.functionName).toBe('Loader.load');
    expect(leads.every((l) => l.cwe.startsWith('CWE-'))).toBe(true);
  });
});

describe('pythonFiles and auditPython', () => {
  it('skips virtualenvs and test folders, and reports when nothing was read', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-py-'));
    try {
      mkdirSync(join(dir, 'pkg'));
      mkdirSync(join(dir, '.venv'));
      mkdirSync(join(dir, 'tests'));
      writeFileSync(join(dir, 'pkg', 'app.py'), 'import os\n\ndef run(x):\n    os.system(x)\n');
      writeFileSync(join(dir, '.venv', 'lib.py'), 'eval(x)\n');
      writeFileSync(join(dir, 'tests', 'test_app.py'), 'eval(x)\n');
      expect(pythonFiles(dir)).toEqual(['pkg/app.py']);
      const audit = auditPython(dir);
      expect(audit.files).toEqual(['pkg/app.py']);
      expect(audit.leads.map((l) => l.rule)).toEqual(['shell-injection']);
      mkdirSync(join(dir, 'empty'));
      const empty = auditPython(join(dir, 'empty'));
      expect(empty.skipped).toBe('no Python files (.py) found');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
