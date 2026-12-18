import { createDashboardHistory } from './dashboard-history.js';
import { createScanStore } from './scan-store.js';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
} from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { extname, join, normalize, posix, resolve, sep } from 'node:path';

import {
  analyzeProject,
  validateReport,
  type AnalyzeDeps,
  type AnalyzeOptions,
  type AnalyzeResult,
  type Report,
} from '@vulnforge/core';
import { detectProject, parseForgeScoreFile, runAudit, type AuditReport } from '@vulnforge/scanner';

import { checkFindingsAgainstOsv, projectNames } from './osv-check.js';

/**
 * The local-only, hardened dashboard server (G4). Every rule from the spec's section 4
 * lives here and has a test: bind 127.0.0.1, exact Host allow-list, foreign Origin 403,
 * no CORS headers, strict CSP with no unsafe-inline/unsafe-eval, URL hardening with
 * realpath containment, 64 KiB scan-body cap, single-flight scans with abort on client
 * disconnect, per-request temp dirs always removed, SSE streaming the engine's real
 * progress events, and security headers on every response including errors.
 */

const CSP =
  "default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; " +
  "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const MAX_URL_LENGTH = 2048;
const MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_PORT = 4173;
/** Idle sockets die fast; the scan and SSE routes opt out explicitly. */
const IDLE_SOCKET_MS = 30_000;

const CONTENT_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.map': 'application/json; charset=utf-8',
};

export const DASHBOARD_ERROR_CODES = [
  'invalid-report',
  'report-unreadable',
  'invalid-audit',
  'audit-unreadable',
  'assets-missing',
  'listen-failed',
] as const;

export type DashboardErrorCode = (typeof DASHBOARD_ERROR_CODES)[number];

export class DashboardError extends Error {
  readonly code: DashboardErrorCode;

  constructor(code: DashboardErrorCode, message: string) {
    super(message);
    this.name = 'DashboardError';
    this.code = code;
  }
}

export type AnalyzeFn = (options: AnalyzeOptions, deps?: AnalyzeDeps) => Promise<AnalyzeResult>;

/** The target's commit when it is a git repository, so a stored scan names its code. */
function readGitCommit(root: string): string | null {
  try {
    const out = execFileSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 2000,
    });
    const sha = out.trim();
    return /^[0-9a-f]{7,40}$/u.test(sha) ? sha : null;
  } catch {
    return null;
  }
}

/** Default number of leads an audit from the dashboard reports. */
const DEFAULT_AUDIT_TOP = 20;

/**
 * What `/report.json` answers when there is nothing to show. A bare
 * `vulnforge dashboard` with no stored scan has no report; saying so in a
 * sentence the page can print beats a 404, which reads as a broken dashboard.
 */
const NO_REPORT_MESSAGE =
  'no report to show yet: no scan is stored on this computer and no report file was given. ' +
  'Run a scan from this dashboard, or start it with a report file: vulnforge dashboard <report.json>';

/**
 * The C/C++ source audit, injectable for tests. The real one maps the project,
 * checks leads against osv.dev and attaches imported scores or asks a configured
 * loopback Forge server to score leads.
 */
export type AuditFn = (options: {
  readonly root: string;
  readonly top: number;
  readonly signal: AbortSignal;
  readonly forgeScoresPath: string | null;
  readonly forgeEndpoint: string | null;
  readonly onProgress: (message: string) => void;
}) => Promise<AuditReport>;

async function runAuditForDashboard(options: Parameters<AuditFn>[0]): Promise<AuditReport> {
  const workDir = mkdtempSync(join(tmpdir(), 'vulnforge-dash-audit-'));
  try {
    const forgeScores =
      options.forgeScoresPath === null
        ? undefined
        : parseForgeScoreFile(readFileSync(options.forgeScoresPath, 'utf8'));
    const { report } = await runAudit(options.root, {
      workDir,
      top: options.top,
      ...(forgeScores === undefined ? {} : { forgeScores }),
      ...(options.forgeEndpoint === null ? {} : { forgeEndpoint: options.forgeEndpoint }),
      recordForgeRun: true,
      forgeSignal: options.signal,
      osvCheck: (findings) =>
        checkFindingsAgainstOsv(findings, {
          root: options.root,
          names: projectNames(options.root),
          signal: options.signal,
        }),
      onProgress: options.onProgress,
    });
    return report;
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

/** Forge suggestion pass: takes a scan report, returns it with suggestions attached. */
export type SuggestFn = (report: Report) => Promise<Report>;

/** One row of the project structure listing shown during a live scan. */
export interface StructureEntry {
  /** Slash-separated path relative to the scanned root. */
  readonly path: string;
  readonly name: string;
  readonly kind: 'dir' | 'file';
  /** 0 = direct child of the scanned root. */
  readonly depth: number;
}

const STRUCTURE_MAX_ENTRIES = 400;
const STRUCTURE_MAX_DEPTH = 3;
const STRUCTURE_SKIP = new Set(['.git', '.svn', '.hg']);

/**
 * Lists the real project tree for the live-scan structure view. Directories
 * first, alphabetical; node_modules is collapsed to its package dirs (those
 * are the rows scan progress maps onto) without descending into them. Capped
 * and honest about truncation.
 */
export function listStructure(root: string): {
  readonly entries: StructureEntry[];
  readonly truncated: boolean;
} {
  const entries: StructureEntry[] = [];
  let truncated = false;

  const push = (entry: StructureEntry): boolean => {
    if (entries.length >= STRUCTURE_MAX_ENTRIES) {
      truncated = true;
      return false;
    }
    entries.push(entry);
    return true;
  };

  const walk = (dir: string, rel: string, depth: number): void => {
    if (truncated || depth > STRUCTURE_MAX_DEPTH) {
      return;
    }
    let items;
    try {
      items = readdirSync(dir, { withFileTypes: true });
    } catch {
      return; // unreadable directories are simply absent from the listing
    }
    items.sort(
      (a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name),
    );
    for (const item of items) {
      if (STRUCTURE_SKIP.has(item.name)) {
        continue;
      }
      const childRel = rel === '' ? item.name : `${rel}/${item.name}`;
      const isDir = item.isDirectory();
      if (!push({ path: childRel, name: item.name, kind: isDir ? 'dir' : 'file', depth })) {
        return;
      }
      if (!isDir) {
        continue;
      }
      if (item.name === 'node_modules') {
        // Collapse: list package dirs (and scoped packages one level deeper)
        // so scan progress can point at the real installed package rows.
        let packages;
        try {
          packages = readdirSync(join(dir, item.name), { withFileTypes: true });
        } catch {
          continue;
        }
        packages.sort((a, b) => a.name.localeCompare(b.name));
        for (const pkg of packages) {
          const pkgRel = `${childRel}/${pkg.name}`;
          if (pkg.name.startsWith('@') && pkg.isDirectory()) {
            if (!push({ path: pkgRel, name: pkg.name, kind: 'dir', depth: depth + 1 })) {
              return;
            }
            let scoped;
            try {
              scoped = readdirSync(join(dir, item.name, pkg.name), { withFileTypes: true });
            } catch {
              continue;
            }
            scoped.sort((a, b) => a.name.localeCompare(b.name));
            for (const inner of scoped) {
              if (
                !push({
                  path: `${pkgRel}/${inner.name}`,
                  name: inner.name,
                  kind: inner.isDirectory() ? 'dir' : 'file',
                  depth: depth + 2,
                })
              ) {
                return;
              }
            }
          } else if (
            !push({
              path: pkgRel,
              name: pkg.name,
              kind: pkg.isDirectory() ? 'dir' : 'file',
              depth: depth + 1,
            })
          ) {
            return;
          }
        }
        continue;
      }
      walk(join(dir, item.name), childRel, depth + 1);
    }
  };

  walk(root, '', 0);
  return { entries, truncated };
}

export interface DashboardServerOptions {
  /** 0 picks a free port; used by tests. */
  readonly port?: number;
  /** Report shown at startup; validated once, here. */
  readonly reportPath?: string;
  /**
   * Audit report (`vulnforge.audit/2`) shown at startup, served at /audit.json.
   * Only its schema tag is checked here; the dashboard parses the rest.
   */
  readonly auditPath?: string;
  readonly historyPath?: string;
  /** Directory of one-file-per-scan records; survives a restart. */
  readonly scanStoreDir?: string;
  /** Static bundle root; realpath containment is enforced against it. */
  readonly assetsRoot: string;
  /** Stamped into reports the scan route produces. */
  readonly toolVersion: string;
  /** Capability booleans only, never keys: true when an AI provider is configured. */
  readonly aiAvailable: boolean;
  /** Engine injection point for tests; defaults to the real analyzeProject. */
  readonly analyze?: AnalyzeFn;
  readonly analyzeDeps?: AnalyzeDeps;
  /**
   * Forge suggestion pass, applied to a fresh scan report when the client asks
   * for AI explanations. Absent when no provider is configured. Forge must
   * never fail a scan: the server swallows its errors and keeps the base report.
   */
  readonly suggest?: SuggestFn;
  /** C/C++ audit runner; defaults to the real one. */
  readonly audit?: AuditFn;
  /**
   * Forge scores file used by audits the dashboard starts, when the request does
   * not name one. `dashboard --forge-scores scores.json` sets it, so the Forge
   * column is filled without typing a path into the browser.
   */
  readonly forgeScoresPath?: string;
  /** Operator-configured loopback inference endpoint. An explicit scores file takes precedence. */
  readonly forgeEndpoint?: string;
}

export interface RunningServer {
  readonly port: number;
  readonly url: string;
  /**
   * Where the report served at `/report.json` came from: the path the operator
   * named, the newest scan the store already held, or nowhere (no report at all).
   */
  readonly reportSource: 'path' | 'scan' | null;
  /** The stored scan the startup report came from; null when a path was given. */
  readonly reportScan: { readonly id: string; readonly target: string } | null;
  readonly close: () => Promise<void>;
}

interface ActiveScan {
  readonly runId: string;
  readonly controller: AbortController;
  readonly tempDir: string;
  lastProgress: { done: number; total: number; pkg: string } | null;
}

export async function startDashboardServer(
  options: DashboardServerOptions,
): Promise<RunningServer> {
  if (!existsSync(options.assetsRoot)) {
    throw new DashboardError(
      'assets-missing',
      `dashboard assets not found at ${options.assetsRoot}`,
    );
  }
  const assetsRoot = realpathSync(resolve(options.assetsRoot));
  if (!existsSync(join(assetsRoot, 'index.html'))) {
    throw new DashboardError(
      'assets-missing',
      `dashboard assets not found at ${assetsRoot} (index.html missing)`,
    );
  }

  const history = createDashboardHistory(options.historyPath);
  // Only a caller that names a directory gets a store. A test or an embedded server
  // must never write rows into the operator's real scan history.
  const scans = options.scanStoreDir === undefined ? null : createScanStore(options.scanStoreDir);
  // A record still marked running belongs to a process that is gone: nothing runs
  // across a restart, so say "interrupted" instead of leaving a phantom in progress.
  scans?.closeInterrupted();
  let startupReport: Report | null = null;
  let reportSource: 'path' | 'scan' | null = null;
  let reportScan: { readonly id: string; readonly target: string } | null = null;
  if (options.reportPath !== undefined) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(options.reportPath, 'utf8')) as unknown;
    } catch {
      throw new DashboardError('report-unreadable', `cannot read report at ${options.reportPath}`);
    }
    const validation = validateReport(parsed);
    if (!validation.ok) {
      throw new DashboardError(
        'invalid-report',
        `report at ${options.reportPath} failed schema validation at startup`,
      );
    }
    startupReport = validation.report;
    reportSource = 'path';
  } else if (scans !== null) {
    // No report path given: open on the newest report the scans index already
    // tracks, so `vulnforge dashboard` shows the work that is already here
    // instead of an empty page. A record that no longer validates is skipped,
    // never fatal: a dashboard must still start.
    const latest = scans.latestWithReport();
    if (latest !== null) {
      const validation = validateReport(latest.report);
      if (validation.ok) {
        startupReport = validation.report;
        reportSource = 'scan';
        reportScan = { id: latest.id, target: latest.target };
      }
    }
  }

  let startupAudit: unknown = null;
  if (options.auditPath !== undefined) {
    let parsedAudit: unknown;
    try {
      parsedAudit = JSON.parse(readFileSync(options.auditPath, 'utf8')) as unknown;
    } catch {
      throw new DashboardError(
        'audit-unreadable',
        `cannot read audit report at ${options.auditPath}`,
      );
    }
    const schema =
      typeof parsedAudit === 'object' && parsedAudit !== null
        ? (parsedAudit as { schema?: unknown }).schema
        : undefined;
    if (schema !== 'vulnforge.audit/2') {
      throw new DashboardError(
        'invalid-audit',
        `audit report at ${options.auditPath} is not a vulnforge.audit/2 document`,
      );
    }
    startupAudit = parsedAudit;
  }

  const analyze = options.analyze ?? analyzeProject;
  const auditRun = options.audit ?? runAuditForDashboard;
  let activeScan: ActiveScan | null = null;
  let runSeq = 0;
  // The events channel is persistent: clients connect before launching a scan and see
  // every state change and progress event from then on.
  const eventListeners = new Set<ServerResponse>();

  const server: Server = createServer((req, res) => {
    void handle(req, res).catch(() => {
      sendJson(res, 500, { error: 'internal' });
    });
  });
  server.headersTimeout = 5_000;
  server.requestTimeout = 15_000;
  server.timeout = IDLE_SOCKET_MS;

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const port = boundPort();
    const host = req.headers.host ?? '';
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
      sendJson(res, 403, { error: 'forbidden-host' });
      return;
    }
    const origin = req.headers.origin;
    if (origin !== undefined) {
      let originHost: string;
      try {
        originHost = new URL(origin).host;
      } catch {
        originHost = '';
      }
      if (originHost !== host) {
        sendJson(res, 403, { error: 'forbidden-origin' });
        return;
      }
    }

    const rawUrl = req.url ?? '/';
    if (rawUrl.length > MAX_URL_LENGTH) {
      sendJson(res, 414, { error: 'url-too-long' });
      return;
    }
    // Backslash, NUL and control characters never reach the path logic.
    // eslint-disable-next-line no-control-regex
    if (/[\\\u0000-\u001f]/u.test(rawUrl)) {
      sendJson(res, 400, { error: 'bad-url' });
      return;
    }
    const pathname = safePathname(rawUrl);
    if (pathname === null) {
      sendJson(res, 400, { error: 'bad-url' });
      return;
    }

    if (req.method === 'GET' && pathname === '/api/history') {
      sendJson(res, 200, history.snapshot());
      return;
    }

    if (req.method === 'GET' && pathname === '/api/scans') {
      sendJson(res, 200, { count: scans?.count() ?? 0, scans: scans?.list() ?? [] });
      return;
    }

    if (req.method === 'GET' && pathname.startsWith('/api/scans/')) {
      const id = pathname.slice('/api/scans/'.length);
      const record = scans !== null && /^scan-[0-9A-Za-z-]+$/u.test(id) ? scans.read(id) : null;
      if (record === null) {
        sendJson(res, 404, { error: 'scan-not-found' });
        return;
      }
      sendJson(res, 200, record);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/status') {
      sendJson(res, 200, {
        ok: true,
        capabilities: {
          ai: options.aiAvailable,
          scan: true,
          audit: startupAudit !== null,
          report: startupReport !== null,
        },
        report: {
          source: reportSource,
          scanId: reportScan?.id ?? null,
          target: reportScan?.target ?? null,
        },
        toolVersion: options.toolVersion,
      });
      return;
    }

    if (req.method === 'GET' && pathname === '/report.json') {
      if (startupReport === null) {
        // Nothing to show is an answer, not a broken page: the dashboard renders
        // this sentence instead of a 404 it could only display as an error.
        sendJson(res, 200, { status: 'no-report', message: NO_REPORT_MESSAGE });
        return;
      }
      sendJson(res, 200, startupReport);
      return;
    }

    if (req.method === 'GET' && pathname === '/audit.json') {
      if (startupAudit === null) {
        sendJson(res, 404, { error: 'no-audit' });
        return;
      }
      sendJson(res, 200, startupAudit);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/scan/events') {
      serveEvents(req, res);
      return;
    }

    if (req.method === 'POST' && pathname === '/api/scan') {
      await serveScan(req, res);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/project') {
      serveProject(rawUrl, res);
      return;
    }

    if (req.method === 'GET' && pathname === '/api/structure') {
      serveStructure(rawUrl, res);
      return;
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
      serveStatic(pathname, res);
      return;
    }

    sendJson(res, 404, { error: 'not-found' });
  }

  function serveEvents(req: IncomingMessage, res: ServerResponse): void {
    req.socket.setTimeout(0);
    res.writeHead(200, {
      ...securityHeaders(),
      'content-type': 'text/event-stream; charset=utf-8',
    });
    const scan = activeScan;
    const snapshot =
      scan === null
        ? { state: 'idle' }
        : { state: 'scanning', runId: scan.runId, progress: scan.lastProgress };
    res.write(`event: state\ndata: ${JSON.stringify(snapshot)}\n\n`);
    eventListeners.add(res);
    req.on('close', () => {
      eventListeners.delete(res);
    });
  }

  function emitEvent(event: string, data: unknown): void {
    const line = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const listener of eventListeners) {
      listener.write(line);
    }
  }

  /**
   * The real file/folder structure of a scan target, for the live-scan
   * structure view. Same trust model as launching a scan: local-only server,
   * the user names their own project paths. Missing/unreadable targets answer
   * honestly so the dashboard can say so instead of inventing a tree.
   */
  function serveStructure(rawUrl: string, res: ServerResponse): void {
    const projectPath = new URL(rawUrl, 'http://127.0.0.1').searchParams.get('path');
    if (projectPath === null || projectPath.trim() === '') {
      sendJson(res, 400, { error: 'bad-project-path' });
      return;
    }
    const root = resolve(projectPath);
    try {
      const stats = statSync(root);
      if (!stats.isDirectory()) {
        sendJson(res, 400, { error: 'not-a-directory' });
        return;
      }
    } catch {
      sendJson(res, 404, { error: 'path-not-found' });
      return;
    }
    const { entries, truncated } = listStructure(root);
    sendJson(res, 200, { root, entries, truncated });
  }

  /**
   * What kind of project a path is: the same probe the scan route uses, so the
   * dashboard can say what it will run before anything runs.
   */
  function serveProject(rawUrl: string, res: ServerResponse): void {
    const projectPath = new URL(rawUrl, 'http://127.0.0.1').searchParams.get('path');
    if (projectPath === null || projectPath.trim() === '') {
      sendJson(res, 400, { error: 'bad-project-path' });
      return;
    }
    const root = resolve(projectPath);
    try {
      if (!statSync(root).isDirectory()) {
        sendJson(res, 400, { error: 'not-a-directory' });
        return;
      }
    } catch {
      sendJson(res, 404, { error: 'path-not-found' });
      return;
    }
    sendJson(res, 200, detectProject(root));
  }

  async function serveScan(req: IncomingMessage, res: ServerResponse): Promise<void> {
    req.socket.setTimeout(0);
    if (activeScan !== null) {
      sendJson(res, 409, { error: 'scan-already-running', runId: activeScan.runId });
      return;
    }
    let body: unknown;
    try {
      body = JSON.parse(await readBody(req));
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        // Respond, then close once the response is flushed - destroying the socket first
        // would tear down the client's write side before it sees the 413.
        sendJson(res, 413, { error: 'body-too-large' });
        res.on('finish', () => {
          req.socket.destroy();
        });
        return;
      }
      sendJson(res, 400, { error: 'bad-json' });
      return;
    }
    const fields = (typeof body === 'object' && body !== null ? body : {}) as Record<
      string,
      unknown
    >;
    const projectPath = fields['projectPath'];
    if (typeof projectPath !== 'string' || projectPath.trim() === '') {
      sendJson(res, 400, { error: 'bad-project-path' });
      return;
    }
    const aiExplanations = fields['aiExplanations'] === true;
    const requested = fields['mode'];
    const mode = requested === 'deps' || requested === 'audit' ? requested : 'auto';
    const rawTop = fields['top'];
    const top =
      typeof rawTop === 'number' && Number.isFinite(rawTop)
        ? Math.min(Math.max(Math.trunc(rawTop), 1), 200)
        : DEFAULT_AUDIT_TOP;
    const rawScores = fields['forgeScoresPath'];
    const requestScores =
      typeof rawScores === 'string' && rawScores.trim() !== '' ? resolve(rawScores.trim()) : null;
    const forgeScoresPath =
      requestScores ?? (options.forgeScoresPath === undefined ? null : options.forgeScoresPath);

    const root = resolve(projectPath);
    // A path that is not there is a real error with a real answer, unlike a path
    // that simply holds nothing to analyze.
    try {
      if (!statSync(root).isDirectory()) {
        sendJson(res, 400, { error: 'not-a-directory', message: `${root} is not a directory` });
        return;
      }
    } catch {
      sendJson(res, 404, { error: 'path-not-found', message: `no directory at ${root}` });
      return;
    }
    // One probe decides what runs, so a C project is never handed to the dependency
    // engine and an npm project is never handed to the C audit.
    const detection = detectProject(root);
    const wantsDeps =
      mode === 'deps' ||
      (mode === 'auto' && (detection.kind === 'dependency' || detection.kind === 'mixed'));
    const wantsAudit =
      mode === 'audit' ||
      (mode === 'auto' &&
        (detection.kind === 'c-source' ||
          detection.kind === 'python-source' ||
          detection.kind === 'mixed'));
    // What ran, and for anything that did not, the reason in plain words. A
    // project whose source is Python gets a dependency report and a line saying
    // the source audit does not read Python, never a silent half-answer.
    const dependencySkipped =
      detection.manifests.length === 0
        ? 'no package.json, package-lock.json or requirements.txt found'
        : 'only requested for the dependency scan';
    const auditSkipped =
      detection.cFunctions === 0 && detection.pyFiles === 0
        ? 'no C/C++ or Python sources under this path; the source audit reads C, C++ and Python'
        : 'only requested for the source audit';
    const analysis = {
      dependency: wantsDeps
        ? { ran: true, reason: null }
        : { ran: false, reason: dependencySkipped },
      audit: wantsAudit ? { ran: true, reason: null } : { ran: false, reason: auditSkipped },
    };
    if (!wantsDeps && !wantsAudit) {
      // Nothing to run is an answer, not a failure.
      sendJson(res, 200, {
        kind: 'none',
        detection,
        analysis,
        message:
          'nothing to scan here: no package.json, package-lock.json or requirements.txt, and no C/C++ or Python sources under this path',
      });
      return;
    }

    // The record exists before the scan produces anything, so a run that never
    // finishes still leaves a row saying so instead of vanishing.
    // Persistence never fails a scan: if the record cannot be written the run
    // still happens and the response says so in `stored`.
    let stored: { readonly id: string } | null;
    try {
      stored = scans === null ? null : scans.begin({ target: root, commit: readGitCommit(root) });
    } catch {
      stored = null;
    }
    let finished = false;
    const tempDir = mkdtempSync(join(tmpdir(), 'vulnforge-scan-'));
    const controller = new AbortController();
    const scan: ActiveScan = {
      runId: `pid${process.pid}-run${++runSeq}`,
      controller,
      tempDir,
      lastProgress: null,
    };
    activeScan = scan;
    // A client that goes away mid-scan cancels the engine for real. The response 'close'
    // event (not the request's, which fires when the body is merely read) is the signal.
    res.on('close', () => {
      if (!res.writableEnded) {
        controller.abort();
      }
    });

    const emit = emitEvent;

    emit('state', { state: 'scanning', runId: scan.runId });
    try {
      mkdirSync(tempDir, { recursive: true });
      let report: Report | null = null;
      if (wantsDeps) {
        const result = await analyze(
          {
            projectDir: projectPath,
            toolVersion: options.toolVersion,
            outPath: join(tempDir, 'report.json'),
            signal: controller.signal,
            onProgress: (progress) => {
              scan.lastProgress = {
                done: progress.done,
                total: progress.total,
                pkg: progress.package,
              };
              emit('progress', scan.lastProgress);
            },
          },
          options.analyzeDeps,
        );
        if (!result.ok) {
          if (result.cancelled === true) {
            emit('state', { state: 'cancelled', runId: scan.runId });
            if (!res.writableEnded) {
              sendJson(res, 499, { error: 'cancelled' });
            }
            return;
          }
          emit('state', { state: 'error', message: result.error.message });
          sendJson(res, 500, { error: result.error.code, message: result.error.message });
          return;
        }
        const validation = validateReport(result.report);
        if (!validation.ok) {
          emit('state', { state: 'error', message: 'engine produced an invalid report' });
          sendJson(res, 500, { error: 'invalid-report' });
          return;
        }
        report = result.report;
        if (aiExplanations && options.suggest !== undefined) {
          try {
            emit('state', { state: 'analyzing', runId: scan.runId });
            const enriched = await options.suggest(report);
            // Only swap in the enriched report when it still validates; Forge
            // writes suggestions, never findings, and must never fail a scan.
            const enrichedValidation = validateReport(enriched);
            if (enrichedValidation.ok) {
              report = enriched;
            }
          } catch {
            // Forge failure keeps the base report.
          }
        }
        history.add(report);
      }

      let audit: AuditReport | null = null;
      if (wantsAudit) {
        emit('state', {
          state: 'analyzing',
          runId: scan.runId,
          message: 'auditing the C/C++ sources',
        });
        try {
          audit = await auditRun({
            root,
            top,
            signal: controller.signal,
            forgeScoresPath,
            forgeEndpoint: forgeScoresPath === null ? (options.forgeEndpoint ?? null) : null,
            onProgress: (message) => {
              emit('audit', { message });
            },
          });
        } catch (error) {
          if (controller.signal.aborted) {
            emit('state', { state: 'cancelled', runId: scan.runId });
            if (!res.writableEnded) {
              sendJson(res, 499, { error: 'cancelled' });
            }
            return;
          }
          const message = error instanceof Error ? error.message : 'the audit failed';
          emit('state', { state: 'error', message });
          sendJson(res, 500, { error: 'audit-failed', message });
          return;
        }
      }

      if (stored !== null) {
        try {
          scans?.finish(stored.id, { status: 'complete', analysis, report, audit });
        } catch {
          // The result is still returned to the client; only the stored copy failed.
        }
      }
      finished = true;
      emit('state', { state: 'completed', runId: scan.runId });
      sendJson(res, 200, {
        kind: detection.kind,
        detection,
        analysis,
        ...(report === null ? {} : { report }),
        ...(audit === null ? {} : { audit }),
      });
    } finally {
      if (!finished && stored !== null) {
        // Cancelled by the client or failed mid-run: keep the record, name the ending.
        try {
          scans?.finish(stored.id, {
            status: controller.signal.aborted ? 'cancelled' : 'failed',
            analysis,
            note: controller.signal.aborted
              ? 'the scan was cancelled before it finished; legs that completed are kept below'
              : 'the scan failed before it finished; legs that completed are kept below',
          });
        } catch {
          // Nothing to do: the client already got its answer.
        }
      }
      // The single-flight lease and the temp dir are always released, so the next
      // scan never sees a stale 409 and no scan artifacts linger. Event listeners stay
      // subscribed: the channel is persistent across runs.
      activeScan = null;
      rmSync(tempDir, { recursive: true, force: true });
    }
  }

  function serveStatic(pathname: string, res: ServerResponse): void {
    const relative = pathname === '/' ? 'index.html' : pathname.slice(1);
    const candidate = resolve(assetsRoot, normalize(relative));
    if (!isContained(assetsRoot, candidate)) {
      sendJson(res, 403, { error: 'forbidden-path' });
      return;
    }
    let real: string;
    try {
      real = realpathSync(candidate);
    } catch {
      sendJson(res, 404, { error: 'not-found' });
      return;
    }
    if (!isContained(assetsRoot, real)) {
      sendJson(res, 403, { error: 'forbidden-path' });
      return;
    }
    let content: Buffer;
    try {
      content = readFileSync(real);
    } catch {
      sendJson(res, 404, { error: 'not-found' });
      return;
    }
    res.writeHead(200, {
      ...securityHeaders(),
      'content-type': CONTENT_TYPES[extname(real)] ?? 'application/octet-stream',
    });
    res.end(content);
  }

  function boundPort(): number {
    const address = server.address();
    if (address !== null && typeof address === 'object') {
      return address.port;
    }
    return options.port ?? DEFAULT_PORT;
  }

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once('error', () => {
      rejectPromise(
        new DashboardError('listen-failed', `port ${options.port ?? DEFAULT_PORT} unavailable`),
      );
    });
    server.listen(options.port ?? DEFAULT_PORT, '127.0.0.1', () => {
      resolvePromise();
    });
  });

  const port = boundPort();
  return {
    port,
    url: `http://127.0.0.1:${port}/`,
    reportSource,
    reportScan,
    close: () =>
      new Promise<void>((resolvePromise) => {
        for (const listener of eventListeners) {
          listener.end();
        }
        eventListeners.clear();
        server.closeAllConnections();
        server.close(() => resolvePromise());
      }),
  };
}

function securityHeaders(): Record<string, string> {
  return {
    'content-security-policy': CSP,
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
  };
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  if (res.writableEnded) {
    return;
  }
  res.writeHead(status, {
    ...securityHeaders(),
    'content-type': 'application/json; charset=utf-8',
  });
  res.end(JSON.stringify(payload));
}

class BodyTooLargeError extends Error {}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.removeAllListeners('data');
        req.resume(); // drain the rest so the response can be delivered
        rejectPromise(new BodyTooLargeError());
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolvePromise(Buffer.concat(chunks).toString('utf8')));
    req.on('error', rejectPromise);
  });
}

/** Decode twice and reject anything that escapes the root or fails to decode. */
function safePathname(rawUrl: string): string | null {
  const withoutQuery = rawUrl.split('?')[0] ?? '/';
  let decoded = withoutQuery;
  for (let round = 0; round < 2; round++) {
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      return null;
    }
  }
  // eslint-disable-next-line no-control-regex
  if (/[\\\u0000-\u001f]/u.test(decoded)) {
    return null;
  }
  // URL paths always use '/', so they must be normalized with POSIX semantics.
  // node:path's normalize turns '/' into '\' on Windows, which broke every route.
  const normalized = posix.normalize(decoded);
  if (normalized.includes('..')) {
    return null;
  }
  return normalized.startsWith('/') ? normalized : '/' + normalized;
}

function isContained(root: string, candidate: string): boolean {
  return candidate === root || candidate.startsWith(root + sep);
}
