import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';

/**
 * Libraries routinely ship without the headers their build system generates: a
 * `configuration.h` rendered from a `.in` template, or an export header produced by
 * CMake's GenerateExportHeader. Without them no translation unit compiles, so the
 * harness never gets a chance. This materialises those headers the way a default
 * configure would, into a scratch include directory, and says which ones it wrote.
 */
export interface GeneratedHeader {
  /** Path written, relative to the scratch include root. */
  readonly path: string;
  /** Where the content came from: a template in the tree, or a CMake generator. */
  readonly source: string;
}

export interface MaterialiseResult {
  readonly written: readonly GeneratedHeader[];
  /** Headers that are missing and that nothing in the tree can produce. */
  readonly unresolved: readonly string[];
}

const INCLUDE_RE = /^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]/gm;

/** Include paths used by the sources, in first-seen order. */
export function includesUsed(sources: readonly { readonly text: string }[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const { text } of sources) {
    INCLUDE_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = INCLUDE_RE.exec(text)) !== null) {
      const inc = (m[1] ?? '').trim();
      if (inc === '' || seen.has(inc)) continue;
      seen.add(inc);
      out.push(inc);
    }
  }
  return out;
}

/** Includes used anywhere in the project, headers included, in first-seen order. */
export function allIncludes(root: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const rel of projectPaths(root)) {
    if (!/\.(c|h|cc|cpp|cxx|hpp)$/i.test(rel)) continue;
    let text: string;
    try {
      text = readFileSync(join(root, rel), 'utf8');
    } catch {
      continue;
    }
    for (const inc of includesUsed([{ text }])) {
      if (seen.has(inc)) continue;
      seen.add(inc);
      out.push(inc);
    }
  }
  return out;
}

/** Every file in the project, as relative paths, so an include can be matched to a template. */
function projectPaths(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string, depth: number): void => {
    if (depth > 5) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.startsWith('.') || entry === 'node_modules') continue;
      const full = join(dir, entry);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) walk(full, depth + 1);
      else if (st.size < 2_000_000) out.push(relative(root, full));
    }
  };
  walk(root, 0);
  return out;
}

/** Values a CMake configure would have: project version, `set(... CACHE ...)` and `option(...)`. */
function cmakeVariables(root: string, paths: readonly string[]): Map<string, string> {
  const vars = new Map<string, string>();
  const cmakeFiles = paths.filter((p) => /(^|\/)CMakeLists\.txt$/i.test(p));
  const strip = (v: string): string => v.trim().replace(/^"|"$/g, '').trim();
  for (const rel of cmakeFiles) {
    let text: string;
    try {
      text = readFileSync(join(root, rel), 'utf8');
    } catch {
      continue;
    }
    const proj = /project\s*\(([^)]*)\)/s.exec(text);
    if (proj !== null) {
      const version = /\bVERSION\s+(\d+)\.(\d+)\.(\d+)/.exec(proj[1] ?? '');
      if (version !== null) {
        vars.set('PROJECT_VERSION_MAJOR', version[1] ?? '0');
        vars.set('PROJECT_VERSION_MINOR', version[2] ?? '0');
        vars.set('PROJECT_VERSION_PATCH', version[3] ?? '0');
        vars.set('PROJECT_VERSION', `${version[1]}.${version[2]}.${version[3]}`);
      }
    }
    const setRe = /\bset\s*\(\s*([A-Za-z_]\w*)\s+([^)]*)\)/gs;
    let s: RegExpExecArray | null;
    while ((s = setRe.exec(text)) !== null) {
      const name = s[1] ?? '';
      const rest = (s[2] ?? '').replace(/CACHE\s+\w+\s+[^)]*/s, '');
      const value = strip(rest.split(/\s+/)[0] ?? '');
      if (name !== '' && value !== '') vars.set(name, value);
    }
    const optRe = /\boption\s*\(\s*([A-Za-z_]\w*)\s+"[^"]*"\s+(ON|OFF|TRUE|FALSE|1|0)\s*\)/g;
    let o: RegExpExecArray | null;
    while ((o = optRe.exec(text)) !== null) {
      vars.set(o[1] ?? '', /^(ON|TRUE|1)$/i.test(o[2] ?? '') ? '1' : '0');
    }
  }
  return vars;
}

/** Renders a CMake `.in` template the way `configure_file` would for a default build. */
function renderTemplate(text: string, vars: Map<string, string>): string {
  let out = text.replace(
    /#cmakedefine01\s+([A-Za-z_]\w*)/g,
    (_m, name: string) => `#define ${name} ${vars.get(name) ?? '0'}`,
  );
  out = out.replace(/#cmakedefine\s+([A-Za-z_]\w*)/g, (_m, name: string) =>
    vars.has(name) && vars.get(name) !== '0' ? `#define ${name}` : `/* #undef ${name} */`,
  );
  out = out.replace(/\$\{([A-Za-z_]\w*)\}|@([A-Za-z_]\w*)@/g, (_m, a: string, b: string) => {
    const name = a ?? b;
    return vars.get(name) ?? '';
  });
  return out;
}

/** The header CMake's GenerateExportHeader writes, for a static/visibility-default build. */
function exportHeader(base: string): string {
  const up = base.toUpperCase();
  const target = base.toLowerCase();
  return `/* Generated by VulnForge to stand in for CMake's GenerateExportHeader output. */
#ifndef ${up}_EXPORT_H
#define ${up}_EXPORT_H

#ifdef ${up}_STATIC_DEFINE
#  define ${up}_EXPORT
#  define ${up}_NO_EXPORT
#else
#  define ${up}_EXPORT __attribute__((visibility("default")))
#  define ${up}_NO_EXPORT __attribute__((visibility("hidden")))
#endif

#ifndef ${up}_DEPRECATED
#  define ${up}_DEPRECATED __attribute__((__deprecated__))
#endif
#ifndef ${up}_DEPRECATED_EXPORT
#  define ${up}_DEPRECATED_EXPORT ${up}_EXPORT ${up}_DEPRECATED
#endif
#ifndef ${up}_DEPRECATED_NO_EXPORT
#  define ${up}_DEPRECATED_NO_EXPORT ${up}_NO_EXPORT ${up}_DEPRECATED
#endif

#endif /* ${up}_EXPORT_H */
/* ${target} */
`;
}

/** Base names passed to `generate_export_header(<target> BASE_NAME <BASE>)`. */
function exportBases(root: string, paths: readonly string[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const rel of paths.filter((p) => /(^|\/)CMakeLists\.txt$/i.test(p))) {
    let text: string;
    try {
      text = readFileSync(join(root, rel), 'utf8');
    } catch {
      continue;
    }
    const re = /generate_export_header\s*\(\s*([A-Za-z_][\w-]*)([^)]*)\)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const target = m[1] ?? '';
      const rest = m[2] ?? '';
      const base = /BASE_NAME\s+([A-Za-z_]\w*)/.exec(rest)?.[1] ?? target;
      const file = /EXPORT_FILE_NAME\s+([^\s)]+)/.exec(rest)?.[1] ?? '';
      const tail = file.replace(/.*\$\{CMAKE_CURRENT_BINARY_DIR\}\/?/, '').replace(/^.*\//, '');
      out.set(tail === '' ? `${base.toLowerCase()}_export.h` : tail, base);
    }
  }
  return out;
}

/**
 * Writes the generated headers the sources ask for and that are absent from the tree.
 * `have` is the set of include paths that already resolve, so nothing is overwritten.
 */
export function materialiseGeneratedHeaders(
  root: string,
  have: (inc: string) => boolean,
  outDir: string,
): MaterialiseResult {
  const includes = allIncludes(root);
  const paths = projectPaths(root);
  const vars = cmakeVariables(root, paths);
  const bases = exportBases(root, paths);
  const written: GeneratedHeader[] = [];
  const unresolved: string[] = [];
  for (const inc of includes) {
    if (have(inc)) continue;
    const tail = inc.replace(/^.*\//, '');
    const template = paths.find(
      (p) => p === `${inc}.in` || p.endsWith(`/${inc}.in`) || p.endsWith(`/${tail}.in`),
    );
    const dest = join(outDir, inc);
    if (template !== undefined) {
      let text: string;
      try {
        text = renderTemplate(readFileSync(join(root, template), 'utf8'), vars);
      } catch {
        unresolved.push(inc);
        continue;
      }
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, text);
      written.push({ path: inc, source: `template ${template}` });
      continue;
    }
    const base = bases.get(tail) ?? bases.get(inc);
    if (base !== undefined) {
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, exportHeader(base));
      written.push({ path: inc, source: `GenerateExportHeader ${base}` });
      continue;
    }
    // AX_NEED_STDINT_H([path]) in configure.ac writes `path` at configure time. On a system with
    // <stdint.h> its content is a plain include of it.
    if (stdintHeaders(root).has(inc)) {
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(
        dest,
        '/* Written by VulnForge in place of AX_NEED_STDINT_H. */\n#include <stdint.h>\n',
      );
      written.push({ path: inc, source: 'AX_NEED_STDINT_H (includes <stdint.h>)' });
      continue;
    }
    // An autotools project ships no config.h: autoheader writes it at configure time. With no
    // feature probes run, the honest default is a header that defines nothing, which is what a
    // configure that found none of the optional features would write.
    if (
      inc === 'config.h' &&
      paths.some((p) => p === 'configure.ac' || p === 'configure.in' || p.endsWith('/configure.ac'))
    ) {
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(
        dest,
        '/* Written by VulnForge: this tree is an autotools project and ships no config.h.\n   No configure probe was run, so no HAVE_* feature is defined. */\n' +
          // gettext's macros and the build's -D flags are not probes: sources name them and a
          // compile needs a value. They only feed bindtextdomain, never program behaviour.
          '#ifndef GETTEXT_PACKAGE\n#define GETTEXT_PACKAGE "vulnforge"\n#endif\n#ifndef LOCALEDIR\n#define LOCALEDIR "/usr/share/locale"\n#endif\n',
      );
      written.push({ path: inc, source: 'autotools default (empty config.h, no probes run)' });
      continue;
    }
    // A bare name that is not in the tree is a system header (`<stdbool.h>`, `<string.h>`), which
    // the compiler resolves on its own. Anything with a path component is a real gap.
    if (!inc.includes('/')) continue;
    unresolved.push(inc);
  }
  return { written, unresolved };
}

/** Header paths a configure.ac asks AX_NEED_STDINT_H to write. */
function stdintHeaders(root: string): Set<string> {
  const out = new Set<string>();
  for (const name of ['configure.ac', 'configure.in']) {
    let text: string;
    try {
      text = readFileSync(join(root, name), 'utf8');
    } catch {
      continue;
    }
    for (const m of text.matchAll(/AX_NEED_STDINT_H\(\s*\[?([^\])\s,]+)/g)) {
      if (m[1] !== undefined) out.add(m[1]);
    }
  }
  return out;
}

/** True when `inc` resolves inside one of the include directories. */
export function resolvesIn(inc: string, dirs: readonly string[]): boolean {
  for (const dir of dirs) {
    try {
      if (statSync(resolve(dir, inc)).isFile()) return true;
    } catch {
      continue;
    }
  }
  return false;
}
