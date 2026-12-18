import { existsSync, mkdtempSync, readFileSync, writeFileSync, renameSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import {
  AnalyzeError,
  analyzeProject,
  createFileCache,
  writeReportAtomic,
  type AnalyzeDeps,
  type Report,
  type Severity,
} from '@vulnforge/core';
import {
  scanSource,
  ForgeError,
  attachSuggestions,
  createForgeClient,
  explainFindings,
  loadForgeConfig,
  suggestForReport,
  type ForgeClient,
} from '@vulnforge/forge';

import {
  BUNDLED_SEMGREP_RULES,
  buildFunctionContext,
  buildProjectIndex,
  detectProject,
  fuzzCustomHarness,
  fuzzFunction,
  parseForgeScoreFile,
  parseSarif,
  projectProblem,
  rankLeads,
  readSeedDir,
  renderAuditMarkdown,
  runAudit,
  runCodeql,
  runSemgrep,
  scoreLeadsWithForge,
  verifyWithSanitizers,
  type ExternalFinding,
  type ForgeScoreFile,
  type FuzzResult,
  type ToolRun,
} from '@vulnforge/scanner';

import { EXIT_CODES } from './exit-codes.js';
import { runPypiLeg, renderPypiLeg } from './pypi-leg.js';
import { checkFindingsAgainstOsv, projectNames, skippedOsvCheck } from './osv-check.js';
import { DashboardError, startDashboardServer } from './dashboard-server.js';
import { runTui } from './tui/app.js';
import { parseArgs, type AnalyzeFlags, type DashboardFlags } from './args.js';
import {
  ProgressRenderer,
  colorEnabled,
  progressEnabled,
  resolveColumns,
  type ProgressEnv,
} from './progress.js';
import { renderTable } from './table.js';
import { renderTopLead } from './top-lead.js';
import { banner, usage } from './usage.js';

export interface CliIo {
  readonly stdout: (chunk: string) => void;
  readonly stderr: (chunk: string) => void;
  readonly env: ProgressEnv & Readonly<Record<string, string | undefined>>;
  readonly isStdoutTTY: boolean;
  readonly isStderrTTY: boolean;
  readonly cwd: string;
  /** TTY width when stdout is a terminal; undefined otherwise. */
  readonly columns?: number | undefined;
  readonly version: string;
}

export interface CliDeps extends AnalyzeDeps {
  readonly signal?: AbortSignal;
  /** Test seam: a prebuilt Forge client. Real runs build one from the env. */
  readonly forgeClient?: ForgeClient;
}

const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 3,
  high: 2,
  medium: 1,
  low: 0,
};

/**
 * Exit decision from a finished report. Precedence: error (handled by the
 * caller before this runs) > gate > incomplete > success.
 */
export function decideExitCode(report: Report, flags: AnalyzeFlags): number {
  const threshold = flags.failOn === null ? null : SEVERITY_RANK[flags.failOn];
  const gateHit =
    threshold !== null &&
    report.vulnerabilities.some((finding) => SEVERITY_RANK[finding.severity] >= threshold);
  const unresolvedHit = flags.failOnUnresolved && report.stats.unresolvedCount > 0;
  if (gateHit || unresolvedHit) {
    return EXIT_CODES.gate;
  }

  // Every package unqueried because osv.dev failed = unavailable, not "clean".
  const osvErrors = report.meta.incomplete.filter((entry) => entry.reason === 'osv-error');
  if (report.packages.length > 0 && osvErrors.length >= report.packages.length) {
    return EXIT_CODES.unavailable;
  }

  if (!flags.allowIncomplete) {
    if (report.meta.incomplete.length > 0 || report.stats.unresolvedCount > 0) {
      return EXIT_CODES.incomplete;
    }
  }
  return EXIT_CODES.success;
}

/** Maps an engine error to the exit table. */
export function errorExitCode(error: AnalyzeError): number {
  switch (error.code) {
    case 'ambiguous-ecosystem':
    case 'no-ecosystem':
    case 'parse-error':
    case 'ignore-file-error':
      return EXIT_CODES.usage;
    case 'nothing-resolved':
    case 'invalid-report':
      // The engine refused to certify "clean" over unresolved inputs.
      return EXIT_CODES.incomplete;
    case 'write-failed':
      return EXIT_CODES.internal;
  }
}

async function runAnalyze(flags: AnalyzeFlags, io: CliIo, deps: CliDeps): Promise<number> {
  if (flags.explain && flags.format === 'json') {
    io.stderr('error: --explain prints human text, so it needs --format table\n');
    return EXIT_CODES.usage;
  }

  const showProgress = progressEnabled({
    isStderrTTY: io.isStderrTTY,
    quiet: flags.quiet,
    env: io.env,
  });
  const progress = new ProgressRenderer(io.stderr);
  const cache =
    deps.cache ?? createFileCache({ ...(flags.cacheDir === null ? {} : { dir: flags.cacheDir }) });

  const projectDir = resolve(io.cwd, flags.path);
  const outPath = resolve(io.cwd, flags.out);

  const forgeConfig = loadForgeConfig({
    VULNFORGE_AI_BASE_URL: io.env.VULNFORGE_AI_BASE_URL,
    VULNFORGE_AI_MODEL: io.env.VULNFORGE_AI_MODEL,
    VULNFORGE_AI_API_KEY: io.env.VULNFORGE_AI_API_KEY,
    VULNFORGE_AI_TIMEOUT_MS: io.env.VULNFORGE_AI_TIMEOUT_MS,
  });
  const forgeAvailable = deps.forgeClient !== undefined || forgeConfig !== null;
  // the write is delayed past the Forge step only when Forge will actually run
  const wantsSuggest = flags.suggest && forgeAvailable;
  const result = await analyzeProject(
    {
      projectDir,
      // with --suggest the enriched report is written after the Forge step
      ...(wantsSuggest ? {} : { outPath }),
      toolVersion: io.version,
      ...(flags.ecosystem === null ? {} : { ecosystem: flags.ecosystem }),
      offline: flags.offline,
      ignoreIds: flags.ignoreIds,
      ...(flags.ignoreFile === null ? {} : { ignoreFile: resolve(io.cwd, flags.ignoreFile) }),
      onProgress: showProgress ? (event) => progress.update(event) : undefined,
      signal: deps.signal,
    },
    {
      cache,
      ...(deps.http === undefined ? {} : { http: deps.http }),
      ...(deps.clock === undefined ? {} : { clock: deps.clock }),
      ...(deps.pid === undefined ? {} : { pid: deps.pid }),
    },
  );

  progress.finish();

  if (!result.ok) {
    if (result.cancelled === true) {
      io.stderr('cancelled: no report written\n');
      return EXIT_CODES.cancelled;
    }
    // A directory with no dependency manifest but real C/C++ sources is not a
    // crash and not a scan that found nothing: the dependency scan does not apply
    // to that code, so the command is the wrong one. Say that plainly, point at
    // the command that reads it, and name the exit code so a demo does not read a
    // usage error as a failed scan.
    if (result.error.code === 'no-ecosystem') {
      const detection = detectProject(projectDir);
      const noManifest = 'no package.json, package-lock.json or requirements.txt here';
      if (detection.cFunctions > 0) {
        io.stderr(`not a dependency scan: ${noManifest}.\n`);
        io.stderr(
          `this is a C/C++ project (${String(detection.cFunctions)} functions in ${String(detection.cFiles)} files), so the dependency scan does not apply and nothing was scanned.\n`,
        );
        io.stderr(`the source audit reads this code: vulnforge audit ${flags.path}\n`);
        io.stderr(
          'exit 2 (usage) - analyze could not scan this project; this is not a clean result\n',
        );
        return EXIT_CODES.usage;
      }
      if (detection.pyFiles > 0) {
        io.stderr(`not a dependency scan: ${noManifest}.\n`);
        io.stderr(
          `this is a Python project (${String(detection.pyFiles)} .py files), so the dependency scan does not apply and nothing was scanned.\n`,
        );
        io.stderr(
          `the source audit reads it, though its leads there are unconfirmed: vulnforge audit ${flags.path}\n`,
        );
        io.stderr(
          'exit 2 (usage) - analyze could not scan this project; this is not a clean result\n',
        );
        return EXIT_CODES.usage;
      }
      io.stderr(
        `nothing to scan: ${noManifest}, and no C/C++ or Python sources under this path either.\n`,
      );
      io.stderr(
        'exit 2 (usage) - analyze could not scan anything here; this is not a clean result\n',
      );
      return EXIT_CODES.usage;
    }
    io.stderr(`error: ${result.error.message}\n`);
    return errorExitCode(result.error);
  }

  let report: Report = result.report;

  // Opt-in Forge steps. The AI layer never fails a scan and never changes findings.
  if ((flags.suggest || flags.explain) && !forgeAvailable) {
    io.stderr(
      'forge: not configured (set VULNFORGE_AI_BASE_URL for a local server or VULNFORGE_AI_API_KEY for a hosted one); skipping the AI step\n',
    );
  } else if (flags.suggest || flags.explain) {
    const client =
      deps.forgeClient ?? createForgeClient(forgeConfig as NonNullable<typeof forgeConfig>);
    if (flags.suggest) {
      try {
        const { suggestions, warnings } = await suggestForReport(report, { client });
        for (const warning of warnings) io.stderr(`forge: ${warning}\n`);
        report = attachSuggestions(report, suggestions);
        if (!flags.quiet)
          io.stderr(`forge: added ${suggestions.length} suggestion(s) to the report\n`);
      } catch (error) {
        if (error instanceof ForgeError) {
          io.stderr(`forge: suggestion step skipped: ${error.message}\n`);
        } else {
          throw error;
        }
      }
      // the enriched (or, on Forge failure, the original) report lands now
      try {
        writeReportAtomic(outPath, report, deps.pid ?? process.pid);
      } catch {
        io.stderr(`error: could not write report to ${outPath}\n`);
        return EXIT_CODES.internal;
      }
    }
    if (flags.explain) {
      try {
        const { explanations, warnings } = await explainFindings(report, { client });
        for (const warning of warnings) io.stderr(`forge: ${warning}\n`);
        if (explanations.length > 0) {
          const blocks = explanations.map(
            (entry) =>
              `\n--- ${entry.findingKey} ---\n${entry.explanation}\nfix: ${entry.remediation}`,
          );
          io.stdout(`\nForge explanations (${explanations.length}):\n${blocks.join('\n')}\n`);
        }
      } catch (error) {
        if (error instanceof ForgeError) {
          io.stderr(`forge: explanation step skipped: ${error.message}\n`);
        } else {
          throw error;
        }
      }
    }
  }

  // Report output on stdout only. A renderer crash exits 3, never 1.
  try {
    if (flags.format === 'json') {
      io.stdout(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      io.stdout(
        renderTable(report, {
          color: colorEnabled({
            noColor: flags.noColor,
            isStdoutTTY: io.isStdoutTTY,
            env: io.env,
          }),
          columns: resolveColumns(io.env, io.columns),
        }),
      );
    }
  } catch (error) {
    io.stderr(
      `error: report renderer crashed: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    return EXIT_CODES.internal;
  }

  const writtenPath = wantsSuggest ? outPath : result.reportPath;
  if (!flags.quiet && writtenPath !== null) {
    io.stderr(`wrote report: ${writtenPath}\n`);
  }

  return decideExitCode(report, flags);
}

/**
 * Runs the dashboard server until SIGINT/SIGTERM. The URL and lifecycle messages go to
 * stderr (never stdout - stdout is reserved for report output). Exit 6 on any dashboard
 * startup failure; 130 when the user interrupts.
 */
async function runDashboard(flags: DashboardFlags, io: CliIo): Promise<number> {
  const assetsRoot = resolve(import.meta.dirname, '..', 'assets', 'dashboard');
  const forgeConfig = loadForgeConfig({
    VULNFORGE_AI_BASE_URL: io.env.VULNFORGE_AI_BASE_URL,
    VULNFORGE_AI_MODEL: io.env.VULNFORGE_AI_MODEL,
    VULNFORGE_AI_API_KEY: io.env.VULNFORGE_AI_API_KEY,
    VULNFORGE_AI_TIMEOUT_MS: io.env.VULNFORGE_AI_TIMEOUT_MS,
  });
  const server = await startDashboardServer({
    port: flags.port ?? undefined,
    reportPath: flags.reportPath ?? undefined,
    auditPath: flags.auditPath ?? undefined,
    ...(flags.forgeScores === null ? {} : { forgeScoresPath: resolve(io.cwd, flags.forgeScores) }),
    forgeEndpoint: io.env.VULNFORGE_SOURCE_ENDPOINT?.trim(),
    assetsRoot,
    historyPath: resolve(homedir(), '.vulnforge', 'dashboard-history.json'),
    scanStoreDir: resolve(homedir(), '.vulnforge', 'scans'),
    toolVersion: io.version,
    aiAvailable: forgeConfig !== null,
    // When a provider is configured, scans launched from the dashboard can ask
    // Forge for explanations. One client per suggestion pass; Forge failures
    // surface as scan-level warnings, never scan failures.
    ...(forgeConfig === null
      ? {}
      : {
          suggest: async (report) => {
            const client = createForgeClient(forgeConfig);
            const { suggestions } = await suggestForReport(report, { client });
            return attachSuggestions(report, suggestions);
          },
        }),
  });
  if (!flags.quiet) {
    // Say which report the page opens on. A bare `vulnforge dashboard` shows the
    // newest stored scan; naming it keeps the operator from mistaking an old scan
    // for a fresh one, and an empty dashboard for a broken one.
    if (server.reportSource === 'scan' && server.reportScan !== null) {
      io.stderr(
        `no report path given: showing the newest stored scan (${server.reportScan.id}) of ${server.reportScan.target}\n`,
      );
    } else if (server.reportSource === null) {
      io.stderr(
        'no report path given and no scan stored yet: the dashboard opens empty; run a scan from it, or pass a report file\n',
      );
    }
    io.stderr(`vulnforge dashboard listening at ${server.url}\n`);
    io.stderr('press ctrl+c to stop\n');
  }

  const interrupted = await new Promise<boolean>((resolvePromise) => {
    const onSigint = (): void => {
      resolvePromise(true);
    };
    const onSigterm = (): void => {
      resolvePromise(false);
    };
    process.once('SIGINT', onSigint);
    process.once('SIGTERM', onSigterm);
  });
  await server.close();
  return interrupted ? EXIT_CODES.cancelled : EXIT_CODES.success;
}

/** Runs the CLI and resolves with the process exit code. */
export async function runCli(
  argv: readonly string[],
  io: CliIo,
  deps: CliDeps = {},
): Promise<number> {
  const parsed = parseArgs(argv);

  switch (parsed.kind) {
    case 'audit': {
      const root = resolve(io.cwd, parsed.flags.path);
      const work = mkdtempSync(join(tmpdir(), 'vulnforge-audit-'));
      try {
        const endpoint = io.env.VULNFORGE_SOURCE_ENDPOINT;
        if (parsed.flags.forge && (endpoint === undefined || endpoint === '')) {
          io.stderr('audit: --forge needs VULNFORGE_SOURCE_ENDPOINT; continuing without Forge\n');
        }
        let forgeScores: ForgeScoreFile | undefined;
        if (parsed.flags.forgeScores !== null) {
          const scoresPath = resolve(io.cwd, parsed.flags.forgeScores);
          try {
            forgeScores = parseForgeScoreFile(readFileSync(scoresPath, 'utf8'));
          } catch (error) {
            io.stderr(
              `audit: cannot use ${parsed.flags.forgeScores}: ${error instanceof Error ? error.message : String(error)}\n`,
            );
            return EXIT_CODES.usage;
          }
        }
        const problem = projectProblem(
          root,
          buildProjectIndex(root, { includeTests: parsed.flags.includeTests }),
        );
        if (problem !== null) {
          io.stderr(`audit: ${problem}\n`);
          return EXIT_CODES.usage;
        }
        const { report: baseReport } = await runAudit(root, {
          workDir: work,
          top: parsed.flags.top,
          includeTests: parsed.flags.includeTests,
          semgrep: parsed.flags.semgrep,
          codeql: parsed.flags.codeql,
          sarifFiles: parsed.flags.sarif.map((f) => resolve(io.cwd, f)),
          fuzz: parsed.flags.fuzz,
          fuzzIterations: parsed.flags.iterations,
          seed: parsed.flags.seed,
          wsl: parsed.flags.wsl,
          ...(parsed.flags.compiler === null ? {} : { compiler: parsed.flags.compiler }),
          ...(parsed.flags.forge && endpoint !== undefined && endpoint !== ''
            ? { forgeEndpoint: endpoint }
            : {}),
          ...(forgeScores === undefined ? {} : { forgeScores }),
          osvCheck:
            parsed.flags.osv && !parsed.flags.offline
              ? (findings) =>
                  checkFindingsAgainstOsv(findings, {
                    root,
                    names: projectNames(root, parsed.flags.osvNames),
                    ...(deps.http === undefined ? {} : { http: deps.http }),
                    ...(deps.signal === undefined ? {} : { signal: deps.signal }),
                  })
              : () =>
                  Promise.resolve({
                    report: skippedOsvCheck(parsed.flags.offline ? '--offline' : '--no-osv'),
                    byFunction: new Map(),
                  }),
          onProgress: (m) => io.stderr(`audit: ${m}\n`),
        });
        const pypi =
          parsed.flags.osv && !parsed.flags.offline && detectProject(root).pyFiles > 0
            ? await runPypiLeg(root, {
                ...(deps.http === undefined ? {} : { http: deps.http }),
                ...(deps.signal === undefined ? {} : { signal: deps.signal }),
              })
            : null;
        const report = pypi === null ? baseReport : { ...baseReport, pypi };
        const base = resolve(io.cwd, parsed.flags.out);
        writeFileSync(`${base}.json`, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
        writeFileSync(
          `${base}.md`,
          `${renderAuditMarkdown(report)}${pypi === null ? '' : `\n${renderPypiLeg(pypi)}`}`,
          'utf8',
        );
        if (pypi !== null)
          io.stdout(
            `PyPI: ${pypi.package === null ? (pypi.detail ?? pypi.status) : `${pypi.package.name} ${pypi.package.version}, ${String(pypi.advisories.length)} advisories apply, ${String(pypi.advisories.reduce((n, a) => n + a.functions.length, 0))} functions traced to their fix commits`}\n`,
          );
        const s = report.summary;
        io.stdout(
          `Audit: ${s.functions} functions, ${s.leads} leads, ${s.fuzzed} fuzzed${s.notFuzzed > 0 ? `, ${s.notFuzzed} not harnessable` : ''}, ${s.confirmed} confirmed by a sanitizer\n`,
        );
        if (report.topLead !== null) io.stdout(`\n${renderTopLead(report.topLead, s.leads)}\n`);
        for (const f of report.findings) {
          const osvMark =
            f.osv.status === 'known'
              ? 'known to osv.dev'
              : f.osv.status === 'not-in-osv'
                ? 'FORGE-ONLY'
                : 'osv unchecked';
          const forgeMark = f.forge === null ? '' : `  forge ${f.forge.score.toFixed(2)}`;
          io.stdout(
            `  ${String(f.rank).padStart(2)}. ${f.status === 'confirmed' ? 'CONFIRMED' : 'potential'}  ${f.file}:${f.line} ${f.function}  [${f.cwes.join(', ')}]  score ${f.score.toFixed(2)}${forgeMark}  ${osvMark}\n`,
          );
        }
        if (report.osv?.status === 'checked') {
          const asked = report.osv.queried
            .map((q) => `${q.ecosystem} ${q.name}: ${q.advisories}`)
            .join(', ');
          io.stdout(
            `osv.dev: ${report.summary.forgeOnly} Forge-only, ${report.summary.knownToOsv} already recorded (${asked})\n`,
          );
        } else if (report.osv !== null) {
          io.stdout(`osv.dev: not checked (${report.osv.detail ?? report.osv.status})\n`);
        }
        if (report.findings.every((f) => f.forge === null)) {
          io.stdout(
            'forge model: not scored (set VULNFORGE_SOURCE_ENDPOINT and pass --forge for a model score)\n',
          );
        }
        io.stdout(`Wrote ${base}.md and ${base}.json\n`);
        return EXIT_CODES.success;
      } catch {
        io.stderr('audit: could not read the project or write the report\n');
        return EXIT_CODES.usage;
      } finally {
        rmSync(work, { recursive: true, force: true });
      }
    }

    case 'fuzz': {
      const root = resolve(io.cwd, parsed.flags.path);
      try {
        const index = buildProjectIndex(root);
        const problem = projectProblem(root, index);
        if (problem !== null) {
          io.stderr(`fuzz: ${problem}\n`);
          return EXIT_CODES.usage;
        }
        const results: FuzzResult[] = [];
        const show = (name: string, r: FuzzResult): void => {
          io.stdout(`  ${name}: ${r.status}. ${r.detail}\n`);
          for (const c of r.crashes) {
            io.stdout(
              `    ${c.signature} x${c.count}, smallest input ${c.inputBytes} bytes: ${c.input}\n`,
            );
          }
          const cov = r.verify?.coverage;
          if (cov !== undefined && cov.lines > 0) {
            const pct = Math.round((cov.executed / cov.lines) * 1000) / 10;
            io.stdout(`    reach: ${cov.executed} of ${cov.lines} instrumented lines (${pct}%)\n`);
          }
        };
        const common = {
          iterations: parsed.flags.iterations,
          seed: parsed.flags.seed,
          wsl: parsed.flags.wsl,
          ...(parsed.flags.coverage ? { coverage: true } : {}),
          ...(parsed.flags.compiler === null ? {} : { compiler: parsed.flags.compiler }),
        };
        if (parsed.flags.harness !== null) {
          let seedFiles: Buffer[] = [];
          if (parsed.flags.seeds !== null) {
            const dir = resolve(io.cwd, parsed.flags.seeds);
            if (!existsSync(dir)) {
              io.stderr(`fuzz: seeds folder not found: ${dir}\n`);
              return EXIT_CODES.usage;
            }
            seedFiles = readSeedDir(dir);
            io.stderr(`fuzz: ${seedFiles.length} seed file(s) from ${dir}\n`);
          }
          io.stderr(`fuzz: ${parsed.flags.harness} (${parsed.flags.iterations} inputs)...\n`);
          const r = await fuzzCustomHarness(root, index, parsed.flags.harness, {
            ...common,
            seedFiles,
            exclude: parsed.flags.exclude,
          });
          results.push(r);
          show(r.functionId, r);
          if (r.status === 'tool-missing') io.stderr(`fuzz: ${r.status}: ${r.detail}\n`);
        } else {
          let targets: { id: string; name: string }[];
          if (parsed.flags.functionName !== null) {
            const wanted = parsed.flags.functionName;
            targets = index.map.functions
              .filter((f) => f.name === wanted)
              .map((f) => ({ id: f.id, name: f.name }));
            if (targets.length === 0) {
              io.stderr(`fuzz: no function named ${wanted} in ${root}\n`);
              return EXIT_CODES.usage;
            }
          } else {
            targets = rankLeads(index)
              .slice(0, parsed.flags.leads)
              .map((l) => ({ id: l.functionId, name: l.name }));
          }
          for (const t of targets) {
            io.stderr(`fuzz: ${t.name} (${parsed.flags.iterations} inputs)...\n`);
            const r = await fuzzFunction(root, index, t.id, common);
            results.push(r);
            show(t.name, r);
            if (r.status === 'tool-missing') {
              io.stderr(`fuzz: ${r.status}: ${r.detail}\n`);
              break;
            }
          }
        }
        const out = resolve(io.cwd, parsed.flags.out);
        const temporary = `${out}.${process.pid}.tmp`;
        const slim = results.map(({ verify: _v, ...rest }) => rest);
        writeFileSync(
          temporary,
          `${JSON.stringify({ seed: parsed.flags.seed, results: slim }, null, 2)}\n`,
          {
            encoding: 'utf8',
            flag: 'wx',
          },
        );
        renameSync(temporary, out);
        io.stdout(`A crash is a reproducible input; no crash proves nothing. Wrote ${out}\n`);
        return results.some((r) => r.status === 'tool-missing')
          ? EXIT_CODES.usage
          : EXIT_CODES.success;
      } catch {
        io.stderr('fuzz: could not read the project or write the report\n');
        return EXIT_CODES.usage;
      }
    }

    case 'verify': {
      const root = resolve(io.cwd, parsed.flags.path);
      try {
        const index = buildProjectIndex(root);
        const problem = projectProblem(root, index);
        if (problem !== null) {
          io.stderr(`verify: ${problem}\n`);
          return EXIT_CODES.usage;
        }
        const result = await verifyWithSanitizers(root, index, {
          harness: parsed.flags.harness,
          inputs: parsed.flags.inputs.map((i) => resolve(io.cwd, i)),
          stdin: parsed.flags.stdin,
          wsl: parsed.flags.wsl,
          coverage: parsed.flags.coverage,
          ...(parsed.flags.compiler === null ? {} : { compiler: parsed.flags.compiler }),
        });
        const out = resolve(io.cwd, parsed.flags.out);
        const temporary = `${out}.${process.pid}.tmp`;
        writeFileSync(temporary, `${JSON.stringify(result, null, 2)}\n`, {
          encoding: 'utf8',
          flag: 'wx',
        });
        renameSync(temporary, out);
        io.stdout(`Verification: ${result.status}. ${result.detail}\n`);
        for (const r of result.results) {
          const top = r.report.frames[0];
          io.stdout(
            `  ${r.input}: ${r.report.sanitizer === 'none' ? 'no sanitizer error' : `${r.report.kind}${r.report.cwe === null ? '' : ` (${r.report.cwe})`}${top === undefined ? '' : ` at ${top.func} ${top.file}:${top.line}`}`}\n`,
          );
        }
        if (result.coverage !== undefined) {
          const c = result.coverage;
          const pct = c.lines === 0 ? 0 : Math.round((c.executed / c.lines) * 1000) / 10;
          io.stdout(`Reach: ${c.executed} of ${c.lines} instrumented lines executed (${pct}%)\n`);
          for (const f of [...c.files].sort((a, b) => b.percent - a.percent).slice(0, 8)) {
            io.stdout(`  ${f.file}: ${f.percent}% of ${f.lines}\n`);
          }
        }
        io.stdout(`Wrote ${out}\n`);
        if (result.status === 'tool-missing' || result.status === 'build-failed') {
          io.stderr(`verify: ${result.status}: ${result.detail}\n`);
          return EXIT_CODES.usage;
        }
        return EXIT_CODES.success;
      } catch {
        io.stderr('verify: could not read the project or write the report\n');
        return EXIT_CODES.usage;
      }
    }

    case 'map': {
      const root = resolve(io.cwd, parsed.flags.path);
      try {
        const index = buildProjectIndex(root, { includeTests: parsed.flags.includeTests });
        const problem = projectProblem(root, index);
        if (problem !== null) {
          io.stderr(`map: ${problem}\n`);
          return EXIT_CODES.usage;
        }
        const findings: ExternalFinding[] = [];
        const runs: ToolRun[] = [];
        for (const file of parsed.flags.sarif) {
          try {
            const got = parseSarif(readFileSync(resolve(io.cwd, file), 'utf8'), root);
            findings.push(...got);
            io.stderr(`map: imported ${got.length} result(s) from ${file}\n`);
          } catch {
            io.stderr(`map: could not read SARIF file ${file}; continuing without it\n`);
          }
        }
        if (parsed.flags.semgrep && parsed.flags.functionName === null) {
          io.stderr('map: running semgrep with the VulnForge rules...\n');
          runs.push(await runSemgrep(root, { semgrepConfigs: [BUNDLED_SEMGREP_RULES] }));
        }
        if (parsed.flags.codeql && parsed.flags.functionName === null) {
          io.stderr('map: running CodeQL (this can take several minutes)...\n');
          const work = mkdtempSync(join(tmpdir(), 'vulnforge-codeql-'));
          try {
            runs.push(await runCodeql(root, work));
          } finally {
            rmSync(work, { recursive: true, force: true });
          }
        }
        for (const r of runs) {
          findings.push(...r.findings);
          io.stderr(`map: ${r.tool} ${r.status} (${r.detail})\n`);
        }
        let leads: readonly (ReturnType<typeof rankLeads>[number] & {
          forge?: { score: number; candidate: boolean } | null;
          finalScore?: number;
        })[] = rankLeads(index, findings);
        let forgeNote = '';
        if (parsed.flags.forge && parsed.flags.functionName === null) {
          const endpoint = io.env.VULNFORGE_SOURCE_ENDPOINT;
          if (endpoint === undefined || endpoint === '') {
            io.stderr(
              'map: --forge needs VULNFORGE_SOURCE_ENDPOINT (local Forge endpoint); skipping Forge scoring\n',
            );
          } else {
            try {
              io.stderr('map: asking local Forge to score the top leads...\n');
              const scored = await scoreLeadsWithForge(index, leads, {
                endpoint,
                top: parsed.flags.forgeTop,
                withContext: parsed.flags.forgeContext,
                ...(deps.signal === undefined ? {} : { signal: deps.signal }),
              });
              leads = scored.leads;
              forgeNote = `Forge ${scored.status}${scored.modelId === null ? '' : ` (${scored.modelId})`}; its score only nudges the order and is not a calibrated probability.\n`;
            } catch {
              io.stderr(
                'map: Forge endpoint must be http://127.0.0.1:<port>/ ; skipping Forge scoring\n',
              );
            }
          }
        }
        if (parsed.flags.functionName !== null) {
          const wanted = parsed.flags.functionName;
          const hits = index.map.functions.filter((f) => f.name === wanted);
          if (hits.length === 0) {
            io.stderr(`map: no function named ${wanted} in ${root}\n`);
            return EXIT_CODES.usage;
          }
          for (const h of hits) {
            io.stdout(`${buildFunctionContext(index, h.id)?.text ?? ''}\n\n`);
          }
          return EXIT_CODES.success;
        }
        const out = resolve(io.cwd, parsed.flags.out);
        const temporary = `${out}.${process.pid}.tmp`;
        const json = `${JSON.stringify(
          { ...index.map, tools: runs.map(({ findings: _f, ...rest }) => rest), leads },
          null,
          2,
        )}\n`;
        writeFileSync(temporary, json, { encoding: 'utf8', flag: 'wx' });
        renameSync(temporary, out);
        const m = index.map;
        const edges = m.functions.reduce((a, f) => a + f.callees.length, 0);
        io.stdout(
          `Project map: ${m.files.length} files, ${m.functions.length} functions, ${edges} call edges, ${leads.length} leads\n`,
        );
        for (const l of leads.slice(0, parsed.flags.top)) {
          const chain = l.inputPath.length > 1 ? `  via ${l.inputPath.join(' -> ')}` : '';
          io.stdout(
            `  ${l.score.toFixed(1).padStart(5)}  ${l.file}:${l.line} ${l.name}  [${l.cwes.join(', ')}]${chain}\n`,
          );
        }
        if (m.skipped.length > 0)
          io.stdout(`Skipped ${m.skipped.length} item(s): see "skipped" in ${out}\n`);
        if (forgeNote !== '') io.stdout(forgeNote);
        io.stdout(`Leads are suspects to verify, not confirmed vulnerabilities. Wrote ${out}\n`);
        return EXIT_CODES.success;
      } catch {
        io.stderr('map: could not read the project or write the map\n');
        return EXIT_CODES.usage;
      }
    }

    case 'source': {
      const endpoint = io.env.VULNFORGE_SOURCE_ENDPOINT;
      if (endpoint === undefined || endpoint === '') {
        io.stderr(
          'forge source: set VULNFORGE_SOURCE_ENDPOINT to a loopback inference endpoint; no code read or sent\n',
        );
        return EXIT_CODES.usage;
      }
      const out = resolve(io.cwd, parsed.flags.out);
      const temporary = `${out}.${process.pid}.tmp`;
      try {
        const result = await scanSource(resolve(io.cwd, parsed.flags.path), {
          endpoint,
          threshold: parsed.flags.threshold,
          ...(deps.signal === undefined ? {} : { signal: deps.signal }),
        });
        const json = `${JSON.stringify(result, null, 2)}\n`;
        writeFileSync(temporary, json, { encoding: 'utf8', flag: 'wx' });
        renameSync(temporary, out);
        io.stdout(json);
        io.stderr(
          `forge source: ${result.status}; ${result.predictions.filter((p) => p.candidate).length} unconfirmed candidate(s). OSV findings and gates unchanged.\n`,
        );
        return result.status === 'completed' ? EXIT_CODES.success : EXIT_CODES.incomplete;
      } catch {
        rmSync(temporary, { force: true });
        io.stderr(
          'forge source: configuration, source read or report write failed; no successful analysis claimed\n',
        );
        return EXIT_CODES.usage;
      }
    }

    case 'help':
      io.stdout(`${usage(io.version)}\n`);
      return EXIT_CODES.success;
    case 'version':
      io.stdout(`${io.version}\n`);
      return EXIT_CODES.success;
    case 'bare':
      if (!io.isStdoutTTY) {
        io.stdout(`${banner(io.version)}\n`);
        return EXIT_CODES.success;
      }
      try {
        return await runTui(io, deps, null);
      } catch (error) {
        io.stderr(`error: internal: ${error instanceof Error ? error.message : String(error)}\n`);
        return EXIT_CODES.internal;
      }
    case 'ui':
      if (!io.isStdoutTTY) {
        io.stdout(`${banner(io.version)}\n`);
        io.stderr('the interactive UI needs a terminal; showing the banner instead\n');
        return EXIT_CODES.success;
      }
      try {
        return await runTui(io, deps, parsed.flags.reportPath);
      } catch (error) {
        io.stderr(`error: internal: ${error instanceof Error ? error.message : String(error)}\n`);
        return EXIT_CODES.internal;
      }
    case 'dashboard':
      try {
        return await runDashboard(parsed.flags, io);
      } catch (error) {
        if (error instanceof DashboardError) {
          io.stderr(`error: ${error.message}\n`);
          return EXIT_CODES.dashboard;
        }
        io.stderr(`error: internal: ${error instanceof Error ? error.message : String(error)}\n`);
        return EXIT_CODES.internal;
      }
    case 'usage-error':
      io.stderr(`error: ${parsed.message}\n\n${usage(io.version)}\n`);
      return EXIT_CODES.usage;
    case 'analyze':
      try {
        return await runAnalyze(parsed.flags, io, deps);
      } catch (error) {
        if (error instanceof AnalyzeError) {
          io.stderr(`error: ${error.message}\n`);
          return errorExitCode(error);
        }
        io.stderr(`error: internal: ${error instanceof Error ? error.message : String(error)}\n`);
        if (io.env.VULNFORGE_DEBUG !== undefined && io.env.VULNFORGE_DEBUG !== '') {
          io.stderr(`${error instanceof Error ? (error.stack ?? '') : ''}\n`);
        }
        return EXIT_CODES.internal;
      }
  }
}
