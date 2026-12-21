// Whether a project-map entry stays inside the project it was built from.
//
// Split out of forge_project_evidence.mjs so the separator bug that broke every Windows run
// can be tested from any host: the test passes node:path.win32 as `impl`.
import nodePath from 'node:path';

/**
 * Resolve `file` (as written in a project map) against `root` and say whether it stays inside.
 * Containment is checked with the same path implementation that resolved it, so a Windows root
 * and a Windows entry compare with backslashes and a POSIX root with slashes.
 */
export function resolveInsideProject(root, file, impl = nodePath) {
  const rootPath = impl.resolve(root);
  const full = impl.resolve(rootPath, file);
  return { path: full, inside: full === rootPath || full.startsWith(rootPath + impl.sep) };
}
