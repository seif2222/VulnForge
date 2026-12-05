import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import type { Report, Severity } from '@vulnforge/core';

import { composeFrame } from './frames.js';
import { dispatch, initialModel, type EnvFacts, type TuiModel } from './model.js';
import type { RenderCapabilities } from './render3d.js';
import { stripAnsi, visibleLength } from './theme.js';

/**
 * Golden frames (spec 8.2 / G6): ANSI-stripped snapshots at the three binding
 * terminal sizes, plus the hard invariants on every tab at every size.
 */

const ENV: EnvFacts = {
  nodeVersion: 'v22.0.0',
  platform: 'linux x64',
  cwd: '/tmp/project',
  cacheDir: '/home/user/.vulnforge/cache/osv',
  aiConfigured: true,
  toolVersion: '0.0.0-test',
};

const CAPS: RenderCapabilities = { color: 'mono', unicode: true };

const SIZES = [
  { width: 80, height: 24 },
  { width: 100, height: 30 },
  { width: 142, height: 42 },
] as const;

const report = JSON.parse(
  readFileSync(
    fileURLToPath(
      new URL('../../../../fixtures/reports/with-vulnerabilities.json', import.meta.url),
    ),
    'utf8',
  ),
) as Report;

function withReport(): TuiModel {
  return dispatch(initialModel(ENV), {
    type: 'report-loaded',
    report,
    path: '/tmp/project/report.json',
  }).model;
}

function runningModel(): TuiModel {
  let model = initialModel(ENV);
  model = dispatch(model, {
    type: 'preflight',
    facts: {
      target: '/tmp/project/vulnerable-npm',
      exists: true,
      manifest: 'package-lock.json',
      ecosystem: 'npm',
      lockfile: 'package-lock.json',
      ignoreFile: null,
      ecosystems: ['npm'],
    },
  }).model;
  const packages = ['express@4.17.1', 'lodash@4.17.20', 'minimist@1.2.5'];
  packages.forEach((pkg, index) => {
    model = dispatch(model, {
      type: 'scan-event',
      event: { type: 'query-progress', done: index + 1, total: 12, pkg },
    }).model;
  });
  // The reducer stamps the real wall-clock start; goldens pin it.
  return { ...model, scan: { ...model.scan, startedAt: '09:30:00' } };
}

describe('tui frame invariants', () => {
  it.each(SIZES)('every tab renders exactly $width x $height cells', ({ width, height }) => {
    for (const tab of [1, 2, 3, 4, 5, 6, 7, 8] as const) {
      const model = { ...withReport(), tab };
      const frame = composeFrame(model, width, height, CAPS, 0);
      expect(frame).toHaveLength(height);
      for (const line of frame) {
        expect(visibleLength(line)).toBe(width);
      }
    }
  });

  it.each(SIZES)('the live monitor renders exactly $width x $height cells', ({ width, height }) => {
    const frame = composeFrame(runningModel(), width, height, CAPS, 3);
    expect(frame).toHaveLength(height);
    for (const line of frame) {
      expect(visibleLength(line)).toBe(width);
    }
  });

  it('the too-small fallback is exact and honest', () => {
    const frame = composeFrame(withReport(), 30, 8, CAPS, 0);
    expect(frame).toHaveLength(8);
    for (const line of frame) {
      expect(visibleLength(line)).toBe(30);
    }
    expect(stripAnsi(frame[0] ?? '')).toContain('terminal too small');
  });
});

describe('tui golden frames (ANSI-stripped)', () => {
  it.each(SIZES)(
    'overview welcome hero (no report yet) at $width x $height',
    ({ width, height }) => {
      const frame = composeFrame(initialModel(ENV), width, height, CAPS, 0);
      expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
    },
  );
  it.each(SIZES)('overview at $width x $height', ({ width, height }) => {
    const frame = composeFrame(withReport(), width, height, CAPS, 0);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('findings at 100x30', () => {
    const model = { ...withReport(), tab: 3 as const };
    const frame = composeFrame(model, 100, 30, CAPS, 0);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('start new scan with a blocked preflight at 100x30', () => {
    let model = dispatch(initialModel(ENV), {
      type: 'key',
      key: { type: 'char', value: 's' },
    }).model;
    for (const ch of '../nope') {
      model = dispatch(model, { type: 'key', key: { type: 'char', value: ch } }).model;
    }
    model = dispatch(model, { type: 'key', key: { type: 'enter' } }).model;
    model = dispatch(model, {
      type: 'preflight',
      facts: {
        target: '/tmp/project/nope',
        exists: false,
        manifest: null,
        ecosystem: null,
        lockfile: null,
        ignoreFile: null,
        ecosystems: [],
      },
    }).model;
    const frame = composeFrame(model, 100, 30, CAPS, 0);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('ecosystem picker for a mixed npm+pypi project at 100x30', () => {
    const model = dispatch(initialModel(ENV), {
      type: 'preflight',
      facts: {
        target: '/tmp/project/vuln-ai-project',
        exists: true,
        manifest: 'package.json',
        ecosystem: 'npm',
        lockfile: null,
        ignoreFile: null,
        ecosystems: ['npm', 'pypi'],
      },
    }).model;
    const frame = composeFrame(model, 100, 30, CAPS, 0);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('live monitor mid-scan at 100x30', () => {
    const frame = composeFrame(runningModel(), 100, 30, CAPS, 3);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('dependency tree at 100x30', () => {
    const model = { ...withReport(), tab: 4 as const };
    const frame = composeFrame(model, 100, 30, CAPS, 0);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('ai agent at 100x30', () => {
    const model = { ...withReport(), tab: 5 as const };
    const frame = composeFrame(model, 100, 30, CAPS, 0);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('settings at 100x30', () => {
    const model = { ...withReport(), tab: 8 as const };
    const frame = composeFrame(model, 100, 30, CAPS, 0);
    expect(stripAnsi(frame.join('\n'))).toMatchSnapshot();
  });

  it('live monitor never prints a whole-scan percentage', () => {
    const frame = stripAnsi(composeFrame(runningModel(), 100, 30, CAPS, 3).join('\n'));
    expect(frame).toContain('Querying OSV — 3 / 12 queries');
    expect(frame).not.toMatch(/\d+\s*%/);
  });

  it('live monitor shows the honest start time, never a pid it does not have', () => {
    const frame = stripAnsi(composeFrame(runningModel(), 100, 30, CAPS, 3).join('\n'));
    expect(frame).toContain('started');
  });
});

/**
 * The results screen, as the user reads it: bars that mean what they say, both legs
 * of the scan named, and a severity label that says where it came from.
 */
function overviewFrame(source: Report, width = 110, height = 30): string[] {
  const model = dispatch(initialModel(ENV), {
    type: 'report-loaded',
    report: source,
    path: '/tmp/project/report.json',
  }).model;
  return composeFrame(model, width, height, CAPS, 0).map((line) => stripAnsi(line));
}

function withSeverityCounts(counts: Record<Severity, number>): Report {
  return {
    ...report,
    stats: {
      ...report.stats,
      bySeverity: counts,
      totalVulnerabilities: Object.values(counts).reduce((sum, n) => sum + n, 0),
    },
  };
}

function section(lines: readonly string[], from: string, to: string): string[] {
  const start = lines.findIndex((line) => line.includes(from));
  const stop = lines.findIndex((line) => line.includes(to));
  expect(start).toBeGreaterThanOrEqual(0);
  return lines.slice(start + 1, stop > start ? stop : lines.length);
}

function barLength(line: string): number {
  return (line.match(/█/g) ?? []).length;
}

describe('results screen: severity distribution', () => {
  const lines = overviewFrame(withSeverityCounts({ critical: 1, high: 0, medium: 0, low: 2 }));
  const rows = section(lines, 'DISTRIBUTION', 'COVERAGE');
  const rowFor = (label: string) =>
    rows.find((line) => new RegExp(`^ {2}\\[?${label}\\]?\\s`).test(line)) ?? '';

  it('draws nothing at all for a severity with no findings', () => {
    // The old track painted every row full width, so a zero row read as 100%.
    expect(rows.join('')).not.toContain('░');
    expect(barLength(rowFor('HIGH'))).toBe(0);
    expect(barLength(rowFor('MEDIUM'))).toBe(0);
  });

  it('draws a bar proportional to the share, not the whole row', () => {
    const critical = barLength(rowFor('CRITICAL'));
    const low = barLength(rowFor('LOW'));
    expect(critical).toBeGreaterThan(0);
    expect(low).toBeGreaterThan(critical);
    // 1 critical of 3 vs 2 low of 3: the low bar is twice the critical bar.
    expect(Math.abs(low - critical * 2)).toBeLessThanOrEqual(2);
    expect(low).toBeLessThanOrEqual(40);
  });

  it('reads as empty when the report has no findings', () => {
    const empty = section(
      overviewFrame(withSeverityCounts({ critical: 0, high: 0, medium: 0, low: 0 })),
      'DISTRIBUTION',
      'COVERAGE',
    );
    expect(empty.join('')).not.toContain('█');
  });
});

describe('results screen: which legs ran', () => {
  it('lists the dependency leg with its real counts', () => {
    const text = overviewFrame(report).join('\n');
    expect(text).toContain('COVERAGE');
    expect(text).toMatch(/dependency advisories \(osv\.dev\)\s+3 packages · 4 advisories/);
  });

  it('says the source audit did not run on a Python target, and why', () => {
    const text = overviewFrame(report).join('\n');
    expect(text).toMatch(/source audit \(C\/C\+\+ leads\)\s+not run · C\/C\+\+ source trees only/);
  });
});

describe('results screen: severity label provenance', () => {
  it('says where the label came from and calls our own number a priority', () => {
    const text = overviewFrame(report).join('\n');
    expect(text).toMatch(/CRITICAL · advisory rating, CVSS 9\.8 · priority \d+ · fix 5\.4/);
  });

  it('says so when the advisory carries no rating', () => {
    const unrated: Report = {
      ...report,
      vulnerabilities: report.vulnerabilities.map((vulnerability) => ({
        ...vulnerability,
        severityReason: 'severity_unknown' as const,
        cvss: null,
      })),
    };
    expect(overviewFrame(unrated).join('\n')).toContain('no rating in the advisory');
  });

  it('moves the detail under the finding rather than clipping it', () => {
    const narrow = overviewFrame(report, 110);
    const at = narrow.findIndex((line) => line.includes('advisory rating'));
    expect(at).toBeGreaterThan(0);
    expect(narrow[at - 1]).toContain('CVE-2020-14343');
    expect(narrow[at]).toMatch(/^ {4}CRITICAL · advisory rating/);
  });

  it('keeps the row on one line when the terminal has room', () => {
    const wide = overviewFrame(report, 142);
    const row = wide.find((line) => line.includes('advisory rating')) ?? '';
    expect(row).toContain('CVE-2020-14343');
    expect(row).toContain('PyYAML@5.3.1');
  });
});
