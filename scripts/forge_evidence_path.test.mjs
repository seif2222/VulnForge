// Regression test for the containment guard in forge_project_evidence.mjs. A project map whose
// entries are bare filenames (utf8proc keeps its sources at the repository root) was rejected on
// Windows, because the check compared a backslash path against root + '/'. The win32 cases run
// node:path.win32 explicitly, so they exercise the Windows branch on any host.
import assert from 'node:assert/strict';
import nodePath from 'node:path';
import { test } from 'node:test';

import { resolveInsideProject } from './forge_evidence_path.mjs';

const win = nodePath.win32;
const posix = nodePath.posix;

test('win32: a bare filename at the project root is inside', () => {
  const resolved = resolveInsideProject('E:\\VulnForge\\forge-run\\utf8proc', 'utf8proc.c', win);
  assert.equal(resolved.path, 'E:\\VulnForge\\forge-run\\utf8proc\\utf8proc.c');
  assert.equal(resolved.inside, true);
});

test('win32: a subdirectory entry written with forward slashes is inside', () => {
  const resolved = resolveInsideProject(
    'E:\\VulnForge\\forge-run\\libexif',
    'libexif/exif-data.c',
    win,
  );
  assert.equal(resolved.inside, true);
});

test('win32: an entry that climbs out of the project is outside', () => {
  const resolved = resolveInsideProject(
    'E:\\VulnForge\\forge-run\\libexif',
    '..\\..\\secrets.c',
    win,
  );
  assert.equal(resolved.inside, false);
});

test('win32: an absolute entry elsewhere is outside', () => {
  const resolved = resolveInsideProject('E:\\VulnForge\\forge-run\\libexif', 'D:\\other\\x.c', win);
  assert.equal(resolved.inside, false);
});

test('posix: inside, climbing out, absolute elsewhere, and a sibling with the same prefix', () => {
  assert.equal(resolveInsideProject('/work/libexif', 'libexif/exif-data.c', posix).inside, true);
  assert.equal(resolveInsideProject('/work/libexif', '../x.c', posix).inside, false);
  assert.equal(resolveInsideProject('/work/libexif', '/etc/passwd', posix).inside, false);
  assert.equal(resolveInsideProject('/work/lib', '../libexif/x.c', posix).inside, false);
});
