import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { type IncomingMessage, createServer, request as httpRequest } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { AuditReport } from '@vulnforge/scanner';

import {
  DashboardError,
  listStructure,
  startDashboardServer,
  type AnalyzeFn,
  type RunningServer,
  type SuggestFn,
} from './dashboard-server.js';
import { createScanStore } from './scan-store.js';

/**
 * Every security rule from the spec's section 4 has a test here, plus the cancel path
 * and the single-flight release. Tests run against a real listening server on
 * 127.0.0.1 with an injected engine stub, so no network and no osv.dev.
 */

const fixtureReport = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../fixtures/reports/with-vulnerabilities.json', import.meta.url)),
    'utf8',
  ),
) as unknown;

let workDir: string;
let assetsRoot: string;
let reportPath: string;
let npmProject: string;
let cProject: string;
let emptyProject: string;
let server: RunningServer;
let base: string;

function okAnalyze(report: unknown = fixtureReport): AnalyzeFn {
  return (options) => {
    options.onProgress?.({ done: 1, total: 2, package: 'lodash@4.17.20' });
    options.onProgress?.({ done: 2, total: 2, package: 'minimist@1.2.5' });
    return Promise.resolve({
      ok: true,
      report: report as never,
      reportPath: options.outPath ?? null,
    });
  };
}

beforeAll(async () => {
  workDir = mkdtempSync(join(tmpdir(), 'vulnforge-server-test-'));
  assetsRoot = join(workDir, 'assets');
  rmSync(assetsRoot, { recursive: true, force: true });
  const { mkdirSync } = await import('node:fs');
  mkdirSync(assetsRoot, { recursive: true });
  writeFileSync(join(assetsRoot, 'index.html'), '<!doctype html><title>vf</title>');
  writeFileSync(join(assetsRoot, 'app.js'), 'console.log("vf")');
  reportPath = join(workDir, 'report.json');
  writeFileSync(reportPath, JSON.stringify(fixtureReport));
  // Auto-detection reads the real path, so the scan tests need real projects.
  npmProject = join(workDir, 'npm-project');
  mkdirSync(npmProject, { recursive: true });
  writeFileSync(join(npmProject, 'package.json'), '{"name":"demo","version":"1.0.0"}');
  cProject = join(workDir, 'c-project');
  mkdirSync(cProject, { recursive: true });
  writeFileSync(join(cProject, 'lib.c'), 'int read_it(char *p) { return strlen(p); }\n');
  emptyProject = join(workDir, 'empty-project');
  mkdirSync(emptyProject, { recursive: true });

  server = await startDashboardServer({
    port: 0,
    reportPath,
    assetsRoot,
    toolVersion: '0.1.0-test',
    aiAvailable: false,
    analyze: okAnalyze(),
  });
  base = `http://127.0.0.1:${server.port}`;
});

afterAll(async () => {
  await server.close();
  rmSync(workDir, { recursive: true, force: true });
});

function rawRequest(
  path: string,
  headers: Record<string, string>,
  method = 'GET',
): Promise<{ status: number; headers: Record<string, unknown>; body: string }> {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpRequest(
      { host: '127.0.0.1', port: server.port, path, method, headers },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () =>
          resolvePromise({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        );
      },
    );
    req.on('error', rejectPromise);
    req.end();
  });
}

/** Reads an SSE stream until `done(body)` is true, then cancels. `trigger` runs after subscribing. */
async function readSseUntil(
  port: number,
  done: (body: string) => boolean,
  trigger?: () => Promise<void>,
): Promise<string> {
  const res = await fetch(`http://127.0.0.1:${port}/api/scan/events`);
  expect(res.headers.get('content-type')).toContain('text/event-stream');
  const reader = (res.body as ReadableStream<Uint8Array> | null)?.getReader();
  if (reader === undefined) {
    throw new Error('no SSE body');
  }
  let body = '';
  const decoder = new TextDecoder();
  const pump = (async () => {
    for (;;) {
      const { value, done: ended } = await reader.read();
      if (ended) {
        break;
      }
      body += decoder.decode(value, { stream: true });
      if (done(body)) {
        break;
      }
    }
  })();
  await trigger?.();
  await pump;
  await reader.cancel();
  return body;
}

describe('dashboard server: host and origin rules', () => {
  it('rejects a foreign Host header', async () => {
    const res = await rawRequest('/api/status', { host: 'evil.example.com' });
    expect(res.status).toBe(403);
  });

  it('accepts localhost:<port> as Host', async () => {
    const res = await rawRequest('/api/status', { host: `localhost:${server.port}` });
    expect(res.status).toBe(200);
  });

  it('rejects a foreign Origin and never emits CORS headers', async () => {
    const res = await rawRequest('/api/status', {
      host: `127.0.0.1:${server.port}`,
      origin: 'https://evil.example.com',
    });
    expect(res.status).toBe(403);
    expect(res.headers['access-control-allow-origin']).toBeUndefined();
  });

  it('accepts a same-host Origin', async () => {
    const res = await rawRequest('/api/status', {
      host: `127.0.0.1:${server.port}`,
      origin: `http://127.0.0.1:${server.port}`,
    });
    expect(res.status).toBe(200);
  });
});

describe('dashboard server: security headers', () => {
  it('sends the strict CSP and friends on a 200', async () => {
    const res = await fetch(`${base}/api/status`);
    const csp = res.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toContain('unsafe-inline');
    expect(csp).not.toContain('unsafe-eval');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('sends the same headers on errors', async () => {
    const res = await fetch(`${base}/nope`);
    expect(res.status).toBe(404);
    expect(res.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
  });
});

describe('dashboard server: URL hardening', () => {
  it('rejects overlong URLs', async () => {
    const res = await fetch(`${base}/${'a'.repeat(3000)}`);
    expect(res.status).toBe(414);
  });

  it('rejects double-encoded traversal', async () => {
    const res = await fetch(`${base}/%252e%252e%252f%252e%252e%252fetc%252fpasswd`);
    expect([400, 403, 404]).toContain(res.status);
    expect(res.status).not.toBe(200);
  });

  it('rejects single-encoded traversal', async () => {
    const res = await rawRequest('/%2e%2e/%2e%2e/etc/passwd', {
      host: `127.0.0.1:${server.port}`,
    });
    expect(res.status).not.toBe(200);
    expect(res.body).not.toContain('root:');
  });

  it('rejects backslashes in the URL', async () => {
    const res = await rawRequest('/app%5c..%5csecret', { host: `127.0.0.1:${server.port}` });
    expect(res.status).toBe(400);
  });

  it('contains static files under the assets root via realpath', async () => {
    const res = await fetch(`${base}/app.js`);
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('vf');
  });

  it('serves index.html at /', async () => {
    const res = await fetch(`${base}/`);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/html');
  });
});

describe('dashboard server: status and report routes', () => {
  it('/api/status exposes capability booleans only, never keys', async () => {
    const res = await fetch(`${base}/api/status`);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body['ok']).toBe(true);
    const caps = body['capabilities'] as Record<string, unknown>;
    for (const value of Object.values(caps)) {
      expect(typeof value).toBe('boolean');
    }
    expect(JSON.stringify(body)).not.toMatch(/key|token|secret/i);
  });

  it('/report.json returns the report validated at startup', async () => {
    const res = await fetch(`${base}/report.json`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { schemaVersion: number };
    expect(body.schemaVersion).toBe(6);
  });

  it('refuses to boot with an invalid startup report', async () => {
    const badPath = join(workDir, 'bad.json');
    writeFileSync(badPath, JSON.stringify({ nope: true }));
    await expect(
      startDashboardServer({
        port: 0,
        reportPath: badPath,
        assetsRoot,
        toolVersion: '0.1.0-test',
        aiAvailable: false,
      }),
    ).rejects.toBeInstanceOf(DashboardError);
  });

  it('refuses to boot when assets are missing', async () => {
    await expect(
      startDashboardServer({
        port: 0,
        assetsRoot: join(workDir, 'nowhere'),
        toolVersion: '0.1.0-test',
        aiAvailable: false,
      }),
    ).rejects.toMatchObject({ code: 'assets-missing' });
  });
});

describe('dashboard server: audit report route', () => {
  const auditReport = {
    schema: 'vulnforge.audit/2',
    root: 'C:/targets/tomlc99',
    summary: {
      files: 7,
      functions: 103,
      callEdges: 240,
      leads: 2,
      fuzzed: 0,
      confirmed: 0,
      knownToOsv: 1,
      forgeOnly: 1,
    },
    tools: [],
    forge: { status: 'file', modelId: 'forge-v2', source: 'file' },
    osv: { status: 'checked', detail: null, advisories: 0 },
    findings: [
      {
        rank: 1,
        status: 'lead',
        file: 'src/toml.c',
        line: 42,
        function: 'toml_parse',
        score: 9.1,
        cwes: ['CWE-787'],
        rootCause: 'copy into fixed buffer',
        evidence: [],
        forge: { score: 1.2, candidate: true },
        osv: { status: 'not-in-osv', matches: [] },
      },
    ],
    notes: [],
  };

  it('/audit.json serves the audit report given at startup, verbatim', async () => {
    const auditPath = join(workDir, 'audit.json');
    writeFileSync(auditPath, JSON.stringify(auditReport));
    const withAudit = await startDashboardServer({
      port: 0,
      auditPath,
      assetsRoot,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
    });
    try {
      const res = await fetch(`http://127.0.0.1:${withAudit.port}/audit.json`);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual(auditReport);
      const status = (await (
        await fetch(`http://127.0.0.1:${withAudit.port}/api/status`)
      ).json()) as { capabilities: { audit: boolean } };
      expect(status.capabilities.audit).toBe(true);
    } finally {
      await withAudit.close();
    }
  });

  it('/audit.json 404s when no audit report was given', async () => {
    const res = await fetch(`${base}/audit.json`);
    expect(res.status).toBe(404);
    const status = (await (await fetch(`${base}/api/status`)).json()) as {
      capabilities: { audit: boolean };
    };
    expect(status.capabilities.audit).toBe(false);
  });

  it('refuses to boot when the file is not an audit report', async () => {
    const notAudit = join(workDir, 'not-audit.json');
    writeFileSync(notAudit, JSON.stringify(fixtureReport));
    await expect(
      startDashboardServer({
        port: 0,
        auditPath: notAudit,
        assetsRoot,
        toolVersion: '0.1.0-test',
        aiAvailable: false,
      }),
    ).rejects.toMatchObject({ code: 'invalid-audit' });
  });

  it('refuses to boot when the audit file cannot be read', async () => {
    await expect(
      startDashboardServer({
        port: 0,
        auditPath: join(workDir, 'missing-audit.json'),
        assetsRoot,
        toolVersion: '0.1.0-test',
        aiAvailable: false,
      }),
    ).rejects.toMatchObject({ code: 'audit-unreadable' });
  });
});

describe('dashboard server: Forge model leg', () => {
  async function scanWithForge(options: { forgeEndpoint?: string; forgeScoresPath?: string } = {}) {
    const project = join(workDir, 'model-status-demo');
    mkdirSync(project, { recursive: true });
    // Bounded constant copies still produce two heuristic leads. No target code is executed.
    writeFileSync(
      join(project, 'lib.c'),
      '#include <string.h>\nint one(void) { char s[8]; strcpy(s, "paper"); return s[0]; }\nint two(void) { char s[8]; strcpy(s, "ink"); return s[0]; }\n',
    );
    const dashboard = await startDashboardServer({
      port: 0,
      assetsRoot,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
      ...options,
    });
    const realFetch = globalThis.fetch;
    vi.stubGlobal('fetch', (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : input);
      return url.hostname === 'api.osv.dev'
        ? Promise.resolve(Response.json({ vulns: [] }))
        : realFetch(input, init);
    });
    try {
      const response = await fetch(`${dashboard.url}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ projectPath: project, top: 1 }),
      });
      expect(response.status).toBe(200);
      const body = (await response.json()) as { kind: string; audit: AuditReport };
      expect(body.kind).toBe('c-source');
      return body.audit;
    } finally {
      vi.unstubAllGlobals();
      await dashboard.close();
    }
  }

  async function endpoint(respond: (req: IncomingMessage) => Promise<unknown>) {
    const server = createServer((req, res) => {
      void respond(req).then((body) => {
        res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body));
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
      href: `http://127.0.0.1:${(server.address() as AddressInfo).port}/predict`,
      close: () => new Promise<void>((resolve) => server.close(() => resolve())),
    };
  }

  it('uses the same loopback scoring contract as the CLI and counts before report truncation', async () => {
    const local = await endpoint(async (req) => {
      let raw = '';
      for await (const chunk of req) raw += String(chunk);
      const { contract, functionId } = JSON.parse(raw) as { contract: string; functionId: string };
      return {
        contract,
        functionId,
        score: 1.25,
        modelId: 'mock-model',
        adapterSha256: 'a'.repeat(64),
        truncated: false,
      };
    });
    try {
      const audit = await scanWithForge({ forgeEndpoint: local.href });
      expect(audit.forgeRun).toEqual({
        status: 'completed',
        source: 'endpoint',
        endpoint: local.href,
        scored: 2,
        reason: null,
      });
      expect(audit.findings).toHaveLength(1);
      expect(audit.topLead?.forge?.score).toBe(1.25);
    } finally {
      await local.close();
    }
  });

  it('records why scoring was not used when no endpoint or scores file is supplied', async () => {
    const audit = await scanWithForge();
    expect(audit.forgeRun).toMatchObject({
      status: 'skipped',
      scored: 0,
      reason: 'VULNFORGE_SOURCE_ENDPOINT not set',
    });
    expect(audit.topLead?.forge).toBeNull();
  });

  it('keeps the audit and records the failure when a configured endpoint is unreachable', async () => {
    const local = await endpoint(() => Promise.resolve({}));
    await local.close();
    const audit = await scanWithForge({ forgeEndpoint: local.href });
    expect(audit.forgeRun).toMatchObject({
      status: 'failed',
      endpoint: local.href,
      scored: 0,
      reason: 'endpoint unreachable',
    });
    expect(audit.topLead?.forge).toBeNull();
  });

  it('records invalid endpoint configuration without trying it or exposing the supplied URL', async () => {
    const audit = await scanWithForge({ forgeEndpoint: 'http://example.invalid/predict' });
    expect(audit.forgeRun).toMatchObject({
      status: 'failed',
      endpoint: null,
      scored: 0,
    });
    expect(audit.forgeRun?.reason).toContain('must be a loopback HTTP URL');
    expect(audit.topLead?.forge).toBeNull();
  });

  it('uses imported scores instead of contacting a configured endpoint', async () => {
    const local = await endpoint(() => Promise.resolve({}));
    await local.close();
    const forgeScoresPath = join(workDir, 'model-status-file.json');
    writeFileSync(forgeScoresPath, JSON.stringify({ scores: [{ function: 'one', score: 3 }] }));
    const audit = await scanWithForge({ forgeEndpoint: local.href, forgeScoresPath });
    expect(audit.forgeRun).toMatchObject({ status: 'completed', source: 'file', scored: 1 });
    expect(audit.topLead?.forge?.score).toBe(3);
  });
});

describe('dashboard server: scan route', () => {
  it('caps the scan body at 64 KiB', async () => {
    const res = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ projectPath: '/x', pad: 'a'.repeat(70 * 1024) }),
    });
    expect(res.status).toBe(413);
  });

  it('rejects a body without a projectPath', async () => {
    const res = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({}),
    });
    expect(res.status).toBe(400);
  });

  it('runs a scan single-flight and returns a validated report', async () => {
    const res = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ projectPath: npmProject }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      kind: string;
      report?: { schemaVersion: number };
    };
    expect(body.kind).toBe('dependency');
    expect(body.report?.schemaVersion).toBe(6);
  });

  it('answers a path with nothing to scan without an error', async () => {
    const res = await fetch(`${base}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ projectPath: emptyProject }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { kind: string; message?: string };
    expect(body.kind).toBe('none');
    expect(body.message).toContain('nothing to scan');
  });

  it('sends a C project to the audit runner, not the dependency engine', async () => {
    const calls: string[] = [];
    const scoresPath = join(workDir, 'forge-scores.json');
    writeFileSync(scoresPath, '{"scores":[]}');
    const auditOnly = await startDashboardServer({
      port: 0,
      assetsRoot,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
      forgeScoresPath: scoresPath,
      analyze: () => {
        calls.push('analyze');
        return Promise.resolve({ ok: true, report: fixtureReport as never, reportPath: null });
      },
      audit: (options) => {
        calls.push(`audit:${String(options.top)}:${String(options.forgeScoresPath)}`);
        options.onProgress('mapped 1 function in 1 file');
        return Promise.resolve({ schema: 'vulnforge.audit/2', findings: [] } as never);
      },
    });
    try {
      const res = await fetch(`http://127.0.0.1:${auditOnly.port}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ projectPath: cProject, top: 7 }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { kind: string; report?: unknown; audit?: unknown };
      expect(body.kind).toBe('c-source');
      expect(body.report).toBeUndefined();
      expect(body.audit).toBeDefined();
      // The scores file the dashboard was started with is the default for its audits.
      expect(calls).toEqual([`audit:7:${scoresPath}`]);
    } finally {
      await auditOnly.close();
    }
  });

  it('409s a second concurrent scan and releases single-flight in a finally', async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolvePromise) => {
      release = resolvePromise;
    });
    const slow = await startDashboardServer({
      port: 0,
      assetsRoot,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
      analyze: async (options) => {
        await gate;
        return { ok: true, report: fixtureReport as never, reportPath: options.outPath ?? null };
      },
    });
    try {
      const first = fetch(`http://127.0.0.1:${slow.port}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ projectPath: npmProject }),
      });
      await new Promise((resolvePromise) => setTimeout(resolvePromise, 50));
      const second = await fetch(`http://127.0.0.1:${slow.port}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ projectPath: npmProject }),
      });
      expect(second.status).toBe(409);
      release();
      const firstRes = await first;
      expect(firstRes.status).toBe(200);
      // The lease was released: the next scan is not a 409.
      const third = await fetch(`http://127.0.0.1:${slow.port}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ projectPath: npmProject }),
      });
      expect(third.status).toBe(200);
    } finally {
      release();
      await slow.close();
    }
  });

  it('aborts the engine when the client disconnects mid-scan and removes the temp dir', async () => {
    let sawAbort = false;
    let tempSeen = '';
    const blocking = await startDashboardServer({
      port: 0,
      assetsRoot,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
      analyze: async (options) => {
        tempSeen = options.outPath ?? '';
        await new Promise<void>((resolvePromise) => {
          options.signal?.addEventListener('abort', () => {
            sawAbort = true;
            resolvePromise();
          });
        });
        return { ok: false, cancelled: true };
      },
    });
    try {
      const controller = new AbortController();
      const pending = fetch(`http://127.0.0.1:${blocking.port}/api/scan`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ projectPath: npmProject }),
        signal: controller.signal,
      });
      pending.catch(() => undefined);
      await new Promise((resolvePromise) => setTimeout(resolvePromise, 50));
      controller.abort();
      await new Promise((resolvePromise) => setTimeout(resolvePromise, 100));
      expect(sawAbort).toBe(true);
      expect(tempSeen).not.toBe('');
      // The per-request temp dir is always removed.
      const tempDir = tempSeen.slice(0, tempSeen.lastIndexOf('/'));
      expect(() => readFileSync(join(tempDir, 'report.json'))).toThrow();
      const { existsSync } = await import('node:fs');
      expect(existsSync(tempDir)).toBe(false);
      // (Single-flight release after cancellation is covered by the 409 test above.)
    } finally {
      await blocking.close();
    }
  });

  it('streams the real progress events over SSE with package identity', async () => {
    const sse = await startDashboardServer({
      port: 0,
      assetsRoot,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
      analyze: okAnalyze(),
    });
    try {
      // Subscribe first, then launch - the persistent channel replays nothing but
      // delivers every event from subscription onward.
      const stream = await readSseUntil(
        sse.port,
        (body) => body.includes('"state":"completed"'),
        async () => {
          await fetch(`http://127.0.0.1:${sse.port}/api/scan`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ projectPath: npmProject }),
          });
        },
      );
      expect(stream).toContain('event: progress');
      expect(stream).toContain('"done":1');
      expect(stream).toContain('"total":2');
      expect(stream).toContain('lodash@4.17.20');
      expect(stream).toContain('minimist@1.2.5');
      expect(stream).toContain('event: state');
      expect(stream).toContain('"state":"completed"');
    } finally {
      await sse.close();
    }
  });
  it('reports the live state on the events channel, idle included', async () => {
    const body = await readSseUntil(server.port, (text) => text.includes('"state":"idle"'));
    expect(body).toContain('event: state');
    expect(body).toContain('"state":"idle"');
  });
});
describe('dashboard server: scan route aiExplanations', () => {
  // The fixture already carries one suggestion (PyYAML); the Forge pass adds one for requests.
  const forgeSuggestion = {
    findingKey: 'CVE-2018-18074|requests@2.19.1',
    saferVersion: '2.20.0',
    alternativePackage: null,
    rationale: 'upgrade past the vulnerable line',
    provider: 'llm' as const,
  };

  async function startWith(suggest: SuggestFn): Promise<RunningServer> {
    return startDashboardServer({
      port: 0,
      assetsRoot,
      toolVersion: '0.1.0-test',
      aiAvailable: true,
      analyze: okAnalyze(),
      suggest,
    });
  }

  async function postScan(port: number, aiExplanations: boolean): Promise<unknown> {
    const res = await fetch(`http://127.0.0.1:${port}/api/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ projectPath: npmProject, aiExplanations }),
    });
    expect(res.status).toBe(200);
    // The route answers {kind, report, audit}; these tests are about the report.
    const body = (await res.json()) as { report?: unknown };
    return body.report;
  }

  it('attaches Forge suggestions when the client asks and a provider is wired', async () => {
    const ai = await startWith((report) =>
      Promise.resolve({ ...report, suggestions: [...report.suggestions, forgeSuggestion] }),
    );
    try {
      const body = (await postScan(ai.port, true)) as {
        suggestions: { findingKey: string; provider: string }[];
      };
      expect(body.suggestions).toHaveLength(2);
      const added = body.suggestions.find(
        (entry) => entry.findingKey === forgeSuggestion.findingKey,
      );
      expect(added?.provider).toBe('llm');
    } finally {
      await ai.close();
    }
  });

  it('does not run the Forge pass when the client does not ask', async () => {
    let calls = 0;
    const ai = await startWith((report) => {
      calls += 1;
      return Promise.resolve(report);
    });
    try {
      const body = (await postScan(ai.port, false)) as { suggestions: unknown[] };
      expect(body.suggestions).toHaveLength(1);
      expect(calls).toBe(0);
    } finally {
      await ai.close();
    }
  });

  it('ignores aiExplanations when no provider is wired', async () => {
    // The shared test server has no suggest pass configured.
    const body = (await postScan(server.port, true)) as { suggestions: unknown[] };
    expect(body.suggestions).toHaveLength(1);
  });

  it('keeps the base report when the Forge pass throws', async () => {
    const ai = await startWith(() => Promise.reject(new Error('provider down')));
    try {
      const body = (await postScan(ai.port, true)) as { suggestions: unknown[] };
      expect(body.suggestions).toHaveLength(1);
    } finally {
      await ai.close();
    }
  });

  it('keeps the base report when the enriched report fails validation', async () => {
    const ai = await startWith((report) =>
      Promise.resolve({
        ...report,
        suggestions: [
          ...report.suggestions,
          { ...forgeSuggestion, findingKey: 'GHSA-0000-0000-0000|nope@1.0.0' },
        ],
      }),
    );
    try {
      const body = (await postScan(ai.port, true)) as { suggestions: unknown[] };
      expect(body.suggestions).toHaveLength(1);
    } finally {
      await ai.close();
    }
  });
});
describe('dashboard server: structure route', () => {
  it('lists the real tree with node_modules collapsed to package dirs', () => {
    const project = join(workDir, 'sample-project');
    mkdirSync(join(project, 'src', 'deep', 'deeper', 'tooDeep'), { recursive: true });
    mkdirSync(join(project, 'node_modules', 'lodash'), { recursive: true });
    mkdirSync(join(project, 'node_modules', '@scope', 'left-pad'), { recursive: true });
    mkdirSync(join(project, '.git', 'objects'), { recursive: true });
    writeFileSync(join(project, 'package.json'), '{}');
    writeFileSync(join(project, 'src', 'index.js'), '//');
    const { entries, truncated } = listStructure(project);
    expect(truncated).toBe(false);
    const paths = entries.map((entry) => entry.path);
    expect(paths).toContain('package.json');
    expect(paths).toContain('src');
    expect(paths).toContain('src/index.js');
    expect(paths).toContain('src/deep/deeper/tooDeep');
    expect(paths).toContain('node_modules');
    expect(paths).toContain('node_modules/lodash');
    expect(paths).toContain('node_modules/@scope/left-pad');
    // collapsed: nothing inside an installed package, nothing from .git
    expect(paths.some((p) => p.startsWith('node_modules/lodash/'))).toBe(false);
    expect(paths.some((p) => p.startsWith('.git'))).toBe(false);
    // directories sort before files
    const names = entries.filter((e) => e.depth === 0).map((e) => e.path);
    expect(names.indexOf('node_modules')).toBeLessThan(names.indexOf('package.json'));
  });

  it('marks truncation instead of listing without end', () => {
    const project = join(workDir, 'wide-project');
    mkdirSync(project, { recursive: true });
    for (let i = 0; i < 450; i += 1) {
      writeFileSync(join(project, `file-${String(i).padStart(3, '0')}.txt`), 'x');
    }
    const { entries, truncated } = listStructure(project);
    expect(truncated).toBe(true);
    expect(entries.length).toBeLessThanOrEqual(400);
  });

  it('answers 404 for a missing path and 400 without a path param', async () => {
    const missing = await fetch(
      `${base}/api/structure?path=${encodeURIComponent(join(workDir, 'nope'))}`,
    );
    expect(missing.status).toBe(404);
    const bare = await fetch(`${base}/api/structure`);
    expect(bare.status).toBe(400);
    const ok = await fetch(`${base}/api/structure?path=${encodeURIComponent(workDir)}`);
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as { root: string; entries: unknown[]; truncated: boolean };
    expect(body.root).toBe(workDir);
    expect(Array.isArray(body.entries)).toBe(true);
  });
});

describe('dashboard server: the scan store is opt-in', () => {
  it('lists no scans when the caller names no store directory', async () => {
    // An embedded server (a test, an editor plugin) must never write rows into the
    // operator's real scan history: the directory is the caller's to name.
    const res = await fetch(`${base}/api/scans`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ count: 0, scans: [] });
  });

  it('answers 404 for a scan id when nothing is stored', async () => {
    const res = await fetch(`${base}/api/scans/scan-20261205T000000-abcdef`);
    expect(res.status).toBe(404);
  });
});

describe('dashboard server: a bare start opens on the newest stored scan', () => {
  const cleanReport = JSON.parse(
    readFileSync(
      fileURLToPath(new URL('../../../fixtures/reports/clean.json', import.meta.url)),
      'utf8',
    ),
  ) as { stats: { totalVulnerabilities: number } };

  async function bootWithStore(storeDir: string): Promise<RunningServer> {
    return startDashboardServer({
      port: 0,
      assetsRoot,
      scanStoreDir: storeDir,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
    });
  }

  it('serves the newest stored report at /report.json when no path is given', async () => {
    const storeDir = join(mkdtempSync(join(tmpdir(), 'vf-bare-dash-')), 'scans');
    const store = createScanStore(storeDir);
    const older = store.begin({ target: '/tmp/older', startedAt: '2026-12-01T10:00:00.000Z' });
    store.finish(older.id, { status: 'complete', report: cleanReport as never });
    const newer = store.begin({ target: '/tmp/newer', startedAt: '2026-12-02T10:00:00.000Z' });
    store.finish(newer.id, { status: 'complete', report: fixtureReport as never });

    const bare = await bootWithStore(storeDir);
    try {
      const res = await fetch(`http://127.0.0.1:${bare.port}/report.json`);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { schemaVersion: number; stats: unknown };
      // The newer scan's report, not the older one and not a 404.
      expect(body.schemaVersion).toBe(6);
      expect(body.stats).toEqual((fixtureReport as { stats: unknown }).stats);
      expect(bare.reportSource).toBe('scan');
      expect(bare.reportScan).toEqual({ id: newer.id, target: '/tmp/newer' });

      const status = (await (await fetch(`http://127.0.0.1:${bare.port}/api/status`)).json()) as {
        capabilities: { report: boolean };
        report: { source: string; scanId: string; target: string };
      };
      expect(status.capabilities.report).toBe(true);
      expect(status.report).toEqual({ source: 'scan', scanId: newer.id, target: '/tmp/newer' });
    } finally {
      await bare.close();
    }
  });

  it('skips a stored record that produced no report instead of showing an empty page', async () => {
    const storeDir = join(mkdtempSync(join(tmpdir(), 'vf-bare-dash-')), 'scans');
    const store = createScanStore(storeDir);
    const withReport = store.begin({
      target: '/tmp/with-report',
      startedAt: '2026-12-01T10:00:00.000Z',
    });
    store.finish(withReport.id, { status: 'complete', report: fixtureReport as never });
    const cancelled = store.begin({
      target: '/tmp/cancelled',
      startedAt: '2026-12-03T10:00:00.000Z',
    });
    store.finish(cancelled.id, { status: 'cancelled', report: null });

    const bare = await bootWithStore(storeDir);
    try {
      const res = await fetch(`http://127.0.0.1:${bare.port}/report.json`);
      expect(res.status).toBe(200);
      expect(bare.reportScan).toEqual({ id: withReport.id, target: '/tmp/with-report' });
    } finally {
      await bare.close();
    }
  });

  it('says there is no report instead of answering 404 when nothing is stored', async () => {
    const storeDir = join(mkdtempSync(join(tmpdir(), 'vf-bare-dash-')), 'scans');
    const bare = await bootWithStore(storeDir);
    try {
      const res = await fetch(`http://127.0.0.1:${bare.port}/report.json`);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { status: string; message: string };
      expect(body.status).toBe('no-report');
      expect(body.message).toContain('no report to show yet');
      expect(body.message).toContain('vulnforge dashboard <report.json>');
      expect(bare.reportSource).toBeNull();
      expect(bare.reportScan).toBeNull();
    } finally {
      await bare.close();
    }
  });

  it('keeps the path behaviour unchanged when a report path is passed', async () => {
    const storeDir = join(mkdtempSync(join(tmpdir(), 'vf-bare-dash-')), 'scans');
    const store = createScanStore(storeDir);
    const stored = store.begin({ target: '/tmp/stored', startedAt: '2026-12-02T10:00:00.000Z' });
    store.finish(stored.id, { status: 'complete', report: fixtureReport as never });
    const explicit = await startDashboardServer({
      port: 0,
      reportPath,
      assetsRoot,
      scanStoreDir: storeDir,
      toolVersion: '0.1.0-test',
      aiAvailable: false,
    });
    try {
      const res = await fetch(`http://127.0.0.1:${explicit.port}/report.json`);
      expect(res.status).toBe(200);
      expect(explicit.reportSource).toBe('path');
      expect(explicit.reportScan).toBeNull();
    } finally {
      await explicit.close();
    }
  });
});
