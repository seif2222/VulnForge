import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { materialiseGeneratedHeaders, resolvesIn } from './generated-headers.js';

describe('materialiseGeneratedHeaders', () => {
  it('renders a .in template with the values a default configure would use', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-genhdr-'));
    try {
      writeFileSync(
        join(dir, 'CMakeLists.txt'),
        'project(demo VERSION 1.2.3 LANGUAGES C)\nset(DEMO_MAX 64 CACHE STRING "max")\noption(DEMO_PRETTY "pretty" ON)\n',
      );
      writeFileSync(
        join(dir, 'demo.h.in'),
        '#define DEMO_MAJOR ${PROJECT_VERSION_MAJOR}\n#define DEMO_MAX ${DEMO_MAX}\n#cmakedefine01 DEMO_PRETTY\n#cmakedefine DEMO_MISSING\n',
      );
      writeFileSync(join(dir, 'a.c'), '#include "demo.h"\nint f(void) { return DEMO_MAX; }\n');
      const out = join(dir, 'gen');
      const r = materialiseGeneratedHeaders(dir, () => false, out);
      const text = readFileSync(join(out, 'demo.h'), 'utf8');
      expect(text).toContain('#define DEMO_MAJOR 1');
      expect(text).toContain('#define DEMO_MAX 64');
      expect(text).toContain('#define DEMO_PRETTY 1');
      expect(text).toContain('/* #undef DEMO_MISSING */');
      expect(r.written.map((w) => w.path)).toEqual(['demo.h']);
      expect(r.unresolved).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('writes the export header CMake would generate', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-genhdr2-'));
    try {
      writeFileSync(
        join(dir, 'CMakeLists.txt'),
        'generate_export_header(demo EXPORT_FILE_NAME ${CMAKE_CURRENT_BINARY_DIR}/demo/demo_export.h)\n',
      );
      writeFileSync(join(dir, 'demo.h'), '#include "demo/demo_export.h"\n');
      const out = join(dir, 'gen');
      const r = materialiseGeneratedHeaders(dir, () => false, out);
      const text = readFileSync(join(out, 'demo/demo_export.h'), 'utf8');
      expect(text).toContain('#define DEMO_EXPORT');
      expect(r.written[0]?.source).toContain('GenerateExportHeader');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does not report a bare system header as missing, but does report a real gap', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-genhdr3-'));
    try {
      writeFileSync(join(dir, 'a.c'), '#include <stdbool.h>\n#include "vendor/api.h"\n');
      const r = materialiseGeneratedHeaders(dir, () => false, join(dir, 'gen'));
      expect(r.unresolved).toEqual(['vendor/api.h']);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('resolvesIn', () => {
  it('finds a header in one of the include directories', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-genhdr4-'));
    try {
      writeFileSync(join(dir, 'x.h'), '#define X 1\n');
      expect(resolvesIn('x.h', [dir])).toBe(true);
      expect(resolvesIn('y.h', [dir])).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('autotools headers', () => {
  it('writes an empty config.h and the AX_NEED_STDINT_H header, and nothing for a plain tree', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-genhdr-at-'));
    try {
      writeFileSync(
        join(dir, 'configure.ac'),
        'AC_INIT([demo],[1])\nAX_NEED_STDINT_H([lib/_stdint.h])\n',
      );
      writeFileSync(
        join(dir, 'a.c'),
        '#include <config.h>\n#include <lib/_stdint.h>\nint f(void){return 0;}\n',
      );
      const out = join(dir, 'gen');
      const r = materialiseGeneratedHeaders(dir, () => false, out);
      expect(r.written.map((w) => w.path).sort()).toEqual(['config.h', 'lib/_stdint.h']);
      expect(readFileSync(join(out, 'lib/_stdint.h'), 'utf8')).toContain('#include <stdint.h>');
      expect(readFileSync(join(out, 'config.h'), 'utf8')).toContain('GETTEXT_PACKAGE');
      expect(readFileSync(join(out, 'config.h'), 'utf8')).not.toMatch(/#define HAVE_/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
  it('does not invent a config.h for a tree that has no autotools files', () => {
    const dir = mkdtempSync(join(tmpdir(), 'vulnforge-genhdr-at2-'));
    try {
      writeFileSync(join(dir, 'a.c'), '#include <config.h>\nint f(void){return 0;}\n');
      const r = materialiseGeneratedHeaders(dir, () => false, join(dir, 'gen'));
      expect(r.written).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
