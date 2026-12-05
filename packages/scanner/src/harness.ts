import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

import type { FunctionDef } from './extract.js';

export type ArgKind = 'string' | 'bytes' | 'length' | 'int' | 'struct' | 'file' | 'callback';

export interface HarnessPlan {
  readonly args: readonly { readonly kind: ArgKind; readonly param: string }[];
  /** How a struct argument was filled: field names pointed at the input, or [] for a zeroed one. */
  readonly filledFields?: readonly string[];
  /** True when a struct argument was only zero-initialised because its fields are unknown. */
  readonly zeroInitialised?: boolean;
}

export type HarnessResult =
  | {
      readonly ok: true;
      readonly code: string;
      readonly plan: HarnessPlan;
      readonly includesSource: boolean;
    }
  | { readonly ok: false; readonly reason: string };

const INT_RE =
  /^(?:const\s+)?(?:unsigned\s+|signed\s+)?(?:int|long|short|char|size_t|ssize_t|uint\d+_t|int\d+_t|unsigned|long\s+long|bool|_Bool)\s*\w*$/;
const STRING_RE = /^(?:const\s+)?(?:signed\s+)?char\s*\*\s*(?:const\s+)?\w*$/;
const BYTES_RE = /^(?:const\s+)?(?:uint8_t|unsigned\s+char|u_char|byte)\s*\*\s*(?:const\s+)?\w*$/;
/*
 * `void *` is deliberately not a byte buffer. In practice it is an opaque
 * context or an out-parameter (mjson_print_dynamic_buf() reads it as a
 * `char **`), and feeding it raw input bytes makes the generated harness
 * dereference a buffer that was never a pointer. That produced a heap
 * overflow labelled confirmed on mjson, so an unbuildable parameter is the
 * honest answer here: a skipped target is better than a fabricated crash.
 */

/** A callback parameter, e.g. `int (*cb)(void *, const char *, size_t)`. */
const CALLBACK_RE = /^(.*?)\(\s*\*\s*\w+\s*\)\s*\((.*)\)$/;
/** A `FILE *` parameter. */
const FILE_RE = /^FILE\s*\*+\s*\w*$/;
/** A pointer to a struct or to a typedef'd project type: `struct x *p`, `DataSourceBuffer *ds`. */
const STRUCT_RE = /^(?:const\s+)?((?:struct|union)\s+\w+|[A-Za-z_]\w*)\s*\*+\s*\w*$/;

function classify(param: string): ArgKind | null {
  const p = param.replace(/\s+/g, ' ').trim();
  if (/\*\s*\*/.test(p) || /\[/.test(p) || p === '...') return null;
  if (BYTES_RE.test(p)) return 'bytes';
  if (STRING_RE.test(p)) return 'string';
  if (INT_RE.test(p) && !p.includes('*')) return 'int';
  if (CALLBACK_RE.test(p)) return 'callback';
  if (FILE_RE.test(p)) return 'file';
  const st = STRUCT_RE.exec(p);
  if (st !== null) {
    const type = (st[1] ?? '').trim();
    // void* stays refused: it is an opaque context or an out-parameter, and feeding it
    // raw bytes produced a fabricated crash on mjson once already.
    if (type !== 'void') return 'struct';
  }
  return null;
}

export interface StructField {
  readonly name: string;
  readonly isCharish: boolean;
  readonly isLength: boolean;
}

const structCache = new Map<string, Map<string, readonly StructField[]>>();

/** A typedef the generator can resolve: a plain alias, or a function-pointer type. */
type Typedef =
  | { readonly kind: 'alias'; readonly text: string }
  | { readonly kind: 'fnptr'; readonly ret: string; readonly params: string };

const typedefCache = new Map<string, Map<string, Typedef>>();

const TYPEDEF_FN_RE = /typedef\s+([^;{}]*?)\(\s*\*\s*([A-Za-z_]\w*)\s*\)\s*\(([^)]*)\)\s*;/g;
const TYPEDEF_ALIAS_RE = /typedef\s+([^;{}()]+?)(\**)\s*([A-Za-z_]\w*)\s*;/g;

/** Rewrites a parameter through the project's typedefs so the normal rules can classify it. */
function resolveParam(param: string, table: Map<string, Typedef>): string {
  const p = param.replace(/\s+/g, ' ').trim();
  const m = /^(.*?)([A-Za-z_]\w*)$/.exec(p);
  if (m === null) return p;
  const base = (m[1] ?? '')
    .trim()
    .replace(/\s*\*+$/, '')
    .replace(/^const\s+/, '');
  const name = m[2] ?? '';
  const stars = ((m[1] ?? '').match(/\*/g) ?? []).length;
  const td = table.get(base);
  if (td === undefined) return p;
  if (td.kind === 'fnptr') return `${td.ret} (*${name})(${td.params})`;
  const underlying = td.text.replace(/^const\s+/, '');
  const starText = stars === 0 ? '' : '*'.repeat(stars);
  return `${underlying}${starText === '' ? '' : ` ${starText}`}${name}`.replace(/\s+/g, ' ').trim();
}

const STRUCT_DEF_RE = /(?:typedef\s+)?struct\s*(\w*)\s*\{([^}]*)\}\s*(\w+)?\s*;/g;
const ALIAS_RE = /typedef\s+struct\s+(\w+)\s+(\w+)\s*;/g;

function parseFields(body: string): StructField[] {
  const out: StructField[] = [];
  for (const raw of body.split(';')) {
    const decl = raw.replace(/\s+/g, ' ').trim();
    if (decl === '') continue;
    // A bit-field cannot be named by __typeof__, so it is left at its zero value.
    if (/\s:\s*\d+\s*$/.test(decl)) continue;
    const m = /^(.*?)([A-Za-z_]\w*)\s*(?::\s*\d+)?$/.exec(decl);
    if (m === null) continue;
    const type = (m[1] ?? '').trim();
    const name = m[2] ?? '';
    if (name === '' || type === '' || type === 'return') continue;
    out.push({
      name,
      // SXML_CHAR, TCHAR and friends are char typedefs; a word-boundary char misses them.
      isCharish: /(char|byte|uint8)/i.test(type) && type.includes('*'),
      isLength: /len|size|count|cap|length|num/i.test(name) && !type.includes('*'),
    });
  }
  return out;
}

/**
 * Every struct the project declares, by name, so a struct argument can be filled from the
 * function's own field usage instead of being handed over zeroed. Read once per project.
 */
/** Every C source and header in the project, read once per root. */
const fileCache = new Map<string, readonly { readonly path: string; readonly text: string }[]>();

function projectFiles(root: string): readonly { readonly path: string; readonly text: string }[] {
  const cached = fileCache.get(root);
  if (cached !== undefined) return cached;
  const out: { path: string; text: string }[] = [];
  const walk = (dir: string, depth: number): void => {
    if (depth > 6) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.startsWith('.') || entry === 'node_modules') continue;
      const full = join(dir, entry);
      let stat;
      try {
        stat = statSync(full);
      } catch {
        continue;
      }
      if (stat.isDirectory()) {
        walk(full, depth + 1);
        continue;
      }
      if (!/\.(c|h|cc|cpp|hpp)$/i.test(entry) || stat.size > 2_000_000) continue;
      let text: string;
      try {
        text = readFileSync(full, 'utf8');
      } catch {
        continue;
      }
      out.push({ path: full, text });
    }
  };
  walk(root, 0);
  fileCache.set(root, out);
  return out;
}

/** Project typedefs, so `cbor_data source` resolves to a byte pointer and a fnptr typedef to a stub. */
export function collectTypedefs(root: string): Map<string, Typedef> {
  const cached = typedefCache.get(root);
  if (cached !== undefined) return cached;
  const table = new Map<string, Typedef>();
  for (const { text } of projectFiles(root)) {
    TYPEDEF_FN_RE.lastIndex = 0;
    let f: RegExpExecArray | null;
    while ((f = TYPEDEF_FN_RE.exec(text)) !== null) {
      const name = (f[2] ?? '').trim();
      const ret = (f[1] ?? '').trim();
      if (name === '' || ret === '') continue;
      table.set(name, { kind: 'fnptr', ret, params: (f[3] ?? '').trim() });
    }
    TYPEDEF_ALIAS_RE.lastIndex = 0;
    let a: RegExpExecArray | null;
    while ((a = TYPEDEF_ALIAS_RE.exec(text)) !== null) {
      const aliasText = `${(a[1] ?? '').trim()}${a[2] ?? ''}`;
      const name = (a[3] ?? '').trim();
      if (name === '' || aliasText === '' || /\b(struct|union|enum)\b/.test(aliasText)) continue;
      if (!table.has(name)) table.set(name, { kind: 'alias', text: aliasText });
    }
  }
  typedefCache.set(root, table);
  return table;
}

export function collectStructs(root: string): Map<string, readonly StructField[]> {
  const cached = structCache.get(root);
  if (cached !== undefined) return cached;
  const table = new Map<string, readonly StructField[]>();
  for (const { text } of projectFiles(root)) {
    {
      STRUCT_DEF_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = STRUCT_DEF_RE.exec(text)) !== null) {
        const name = (m[3] ?? '').trim() || (m[1] ?? '').trim();
        if (name === '') continue;
        table.set(name, parseFields(m[2] ?? ''));
        if ((m[1] ?? '') !== '') table.set((m[1] ?? '').trim(), parseFields(m[2] ?? ''));
      }
      // `typedef struct _x { ... } x;` is already covered above; the split form
      // `struct _x { ... };  typedef struct _x x;` is not, and missing it means a
      // zeroed instance with a NULL buffer, which reads as a crash that is not a bug.
      ALIAS_RE.lastIndex = 0;
      let a: RegExpExecArray | null;
      while ((a = ALIAS_RE.exec(text)) !== null) {
        const target = (a[2] ?? '').trim();
        const alias = (a[3] ?? '').trim();
        const fields = table.get(target);
        if (fields !== undefined && alias !== '') table.set(alias, fields);
      }
    }
  }
  structCache.set(root, table);
  return table;
}

/** The type name a struct parameter points at: `struct x *p` -> `struct x`, `Buffer *b` -> `Buffer`. */
function structTypeName(param: string): string | null {
  const m = STRUCT_RE.exec(param.replace(/\s+/g, ' ').trim());
  return m === null ? null : (m[1] ?? '').trim();
}

/**
 * Writes a main() that reads one file and calls the function with arguments built from it:
 * char* = the bytes plus a NUL, other pointers = the exact bytes (no padding, so over-reads trip ASan),
 * an integer right after a pointer = its length, other integers = the length too.
 * Returns a reason instead of a harness for parameter types it cannot fill (structs, FILE*, callbacks...).
 */
export function generateHarness(def: FunctionDef, root: string): HarnessResult {
  if (/\.(cc|cpp|cxx)$/i.test(def.file) && /::/.test(def.signature)) {
    return { ok: false, reason: 'C++ member functions need an object; not supported' };
  }
  const kinds: { kind: ArgKind; param: string }[] = [];
  const typedefs = collectTypedefs(root);
  for (let i = 0; i < def.params.length; i++) {
    const rawParam = def.params[i] as string;
    const param = resolveParam(rawParam, typedefs);
    const k = classify(param);
    if (k === null)
      return { ok: false, reason: `parameter "${param}" has a type the harness cannot build` };
    const prev = kinds[kinds.length - 1];
    if (k === 'int' && prev !== undefined && (prev.kind === 'string' || prev.kind === 'bytes')) {
      kinds.push({ kind: 'length', param });
    } else kinds.push({ kind: k, param });
  }
  if (kinds.length === 0) return { ok: false, reason: 'function takes no input' };
  if (
    !kinds.some(
      (k) => k.kind === 'string' || k.kind === 'bytes' || k.kind === 'struct' || k.kind === 'file',
    )
  ) {
    return { ok: false, reason: 'no pointer parameter to feed with input' };
  }
  // The harness #includes the whole source file, so static functions, project types and
  // macros all resolve exactly as they do in the project. The file is left out of the build.
  const includesSource = true;

  const decls: string[] = [];
  const callArgs: string[] = [];
  const stubs: string[] = [];
  const filled: string[] = [];
  const frees: string[] = [];
  let zeroInitialised = false;
  kinds.forEach((k, i) => {
    if (k.kind === 'string') {
      decls.push(
        `  char *a${i} = (char *)malloc(n + 1); if (!a${i}) return 2; memcpy(a${i}, data, n); a${i}[n] = 0;`,
      );
      callArgs.push(`a${i}`);
      frees.push(`  free(a${i});`);
    } else if (k.kind === 'bytes') {
      decls.push(
        `  unsigned char *a${i} = (unsigned char *)malloc(n ? n : 1); if (!a${i}) return 2; if (n) memcpy(a${i}, data, n);`,
      );
      callArgs.push(`a${i}`);
      frees.push(`  free(a${i});`);
    } else if (k.kind === 'struct') {
      const type = structTypeName(k.param) ?? 'int';
      const table = collectStructs(root);
      const fields = table.get(type.replace(/^(struct|union)\s+/, '')) ?? table.get(type) ?? [];
      decls.push(`  ${type} *a${i} = (${type} *)calloc(1, sizeof(${type})); if (!a${i}) return 2;`);
      for (const f of fields) {
        if (f.isCharish) {
          decls.push(`  a${i}->${f.name} = (void *)data;`);
          filled.push(`${type}.${f.name}=input`);
        } else if (f.isLength) {
          decls.push(`  a${i}->${f.name} = (__typeof__(a${i}->${f.name}))n;`);
          filled.push(`${type}.${f.name}=length`);
        }
      }
      if (fields.length === 0) zeroInitialised = true;
      callArgs.push(`a${i}`);
      frees.push(`  free(a${i});`);
    } else if (k.kind === 'file') {
      decls.push(
        `  char t${i}[] = "/tmp/vulnforge-harness-XXXXXX"; int fd${i} = mkstemp(t${i}); if (fd${i} < 0) return 2;`,
        `  if (n > 0) { ssize_t w${i} = write(fd${i}, data, n); (void)w${i}; } lseek(fd${i}, 0, SEEK_SET);`,
        `  FILE *a${i} = fdopen(fd${i}, "r+"); if (!a${i}) return 2;`,
      );
      callArgs.push(`a${i}`);
      frees.push(`  fclose(a${i}); unlink(t${i});`);
    } else if (k.kind === 'callback') {
      const m = CALLBACK_RE.exec(k.param.replace(/\s+/g, ' ').trim());
      const ret = (m?.[1] ?? 'int').replace(/\s*\w+$/, '').trim() || 'int';
      const params = (m?.[2] ?? '').trim() || 'void';
      stubs.push(`static ${ret} cb${i}(${params}) { ${ret === 'void' ? '' : 'return 0;'} }`);
      callArgs.push(`cb${i}`);
    } else {
      callArgs.push(
        `(${
          k.param
            .replace(/\s*\w+$/, '')
            .replace(/^const\s+/, '')
            .trim() || 'int'
        })n`,
      );
    }
  });
  const freesCode = frees.join('\n');
  const head = `#define main vulnforge_original_main
#include "${resolve(root, def.file).replace(/\\/g, '/')}"
#undef main`;
  const code = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
${head}
${stubs.join('\n')}

/* Generated by vulnforge. Reads the file in argv[1] and calls ${def.name}() with it. */
int main(int argc, char **argv) {
  if (argc < 2) return 2;
  FILE *f = fopen(argv[1], "rb");
  if (!f) return 2;
  size_t cap = 1 << 16;
  unsigned char *data = (unsigned char *)malloc(cap);
  if (!data) return 2;
  size_t n = fread(data, 1, cap, f);
  fclose(f);
${decls.join('\n')}
  (void)${def.name}(${callArgs.join(', ')});
${freesCode}
  free(data);
  return 0;
}
`;
  return {
    ok: true,
    code,
    plan: {
      args: kinds,
      ...(filled.length === 0 ? {} : { filledFields: filled }),
      ...(zeroInitialised ? { zeroInitialised: true } : {}),
    },
    includesSource,
  };
}
