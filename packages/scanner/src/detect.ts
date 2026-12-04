import { existsSync } from 'node:fs';
import { join } from 'node:path';

import { buildProjectIndex } from './project-map.js';

/**
 * The dependency manifests `vulnforge analyze` can read. Keep this list in step
 * with the engine's own detection: claiming more than it accepts would send a
 * project down a path that fails.
 */
export const DEPENDENCY_MANIFESTS = [
  'package.json',
  'package-lock.json',
  'requirements.txt',
] as const;

/** What a directory holds, decided from files that are actually there. */
export type ProjectKind = 'dependency' | 'c-source' | 'mixed' | 'none';

export interface ProjectDetection {
  readonly kind: ProjectKind;
  readonly root: string;
  readonly manifests: readonly string[];
  /** C/C++ files the project map would read (test and harness files excluded). */
  readonly cFiles: number;
  readonly cFunctions: number;
}

/**
 * Decides which analysis fits a directory: the dependency scan needs a
 * manifest, the source audit needs C/C++ functions, and a project can have
 * both. Nothing here fails: an empty or unreadable directory comes back as
 * 'none' with zero counts, so a caller can say what it looked for instead of
 * raising "no package.json found" at a C project.
 */
export function detectProject(root: string): ProjectDetection {
  const manifests = DEPENDENCY_MANIFESTS.filter((name) => existsSync(join(root, name)));
  let cFiles = 0;
  let cFunctions = 0;
  try {
    const index = buildProjectIndex(root);
    cFiles = index.map.files.length;
    cFunctions = index.map.functions.length;
  } catch {
    // An unreadable tree is reported by the run itself; detection reports what it saw.
  }
  const dependency = manifests.length > 0;
  const cSource = cFunctions > 0;
  const kind: ProjectKind =
    dependency && cSource ? 'mixed' : dependency ? 'dependency' : cSource ? 'c-source' : 'none';
  return { kind, root, manifests, cFiles, cFunctions };
}
