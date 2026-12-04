import type { OsvQuery, OsvVulnerability } from './osv-types.js';

export const OSV_BATCH_ENDPOINT = 'https://api.osv.dev/v1/querybatch';

export const OSV_VULN_ENDPOINT = 'https://api.osv.dev/v1/vulns';

/** One query, no version: every advisory osv.dev holds for a package name. */
export const OSV_QUERY_ENDPOINT = 'https://api.osv.dev/v1/query';

/** OSV accepts at most 1000 queries in one batch. */
export const OSV_MAX_BATCH_SIZE = 1000;

export const DEFAULT_TIMEOUT_MS = 15_000;
export const DEFAULT_RETRIES = 2;
export const DEFAULT_BASE_DELAY_MS = 500;

/** A server-sent Retry-After never makes a scan wait longer than this. */
export const MAX_RETRY_DELAY_MS = 10_000;

export const OSV_ERROR_CODES = [
  'network-unavailable',
  'timeout',
  'http-error',
  'malformed-response',
] as const;

export type OsvErrorCode = (typeof OSV_ERROR_CODES)[number];

/** A failure to reach or understand osv.dev. Never a finding problem. */
export class OsvError extends Error {
  readonly code: OsvErrorCode;
  readonly status: number | null;
  readonly attempts: number;

  constructor(code: OsvErrorCode, message: string, attempts: number, status: number | null = null) {
    super(message);
    this.name = 'OsvError';
    this.code = code;
    this.status = status;
    this.attempts = attempts;
  }
}

export function isOsvError(value: unknown): value is OsvError {
  return value instanceof OsvError;
}

/** The injectable HTTP layer. Tests pass their own; nothing in core calls fetch directly. */
export interface OsvHttp {
  /** Returns one vulnerability list per query, in the same order. */
  queryBatch(queries: readonly OsvQuery[]): Promise<readonly OsvVulnerability[][]>;
  /** Hydrates one full advisory record. Absent on stub clients such as recordings. */
  getVuln?(id: string): Promise<OsvVulnerability>;
  /**
   * Every advisory osv.dev holds for one package name, with no version filter.
   * Source-level checks ask it whether a project's own code is already recorded
   * upstream. Absent on stub clients such as recordings.
   */
  queryPackage?(query: OsvPackageQuery): Promise<readonly OsvVulnerability[]>;
}

/** A package-only query. osv.dev answers with the package's whole advisory list. */
export interface OsvPackageQuery {
  readonly ecosystem: string;
  readonly name: string;
}

export interface OsvHttpOptions {
  readonly endpoint?: string;
  /** Single-query endpoint used by queryPackage; defaults to OSV_QUERY_ENDPOINT. */
  readonly queryEndpoint?: string;
  readonly timeoutMs?: number;
  readonly retries?: number;
  readonly baseDelayMs?: number;
  /** Injected for tests; must behave like `fetch`. */
  readonly fetchImpl?: typeof fetch;
  /** Injected for tests so backoff does not really sleep. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** Caller cancellation; combined with the per-request timeout. */
  readonly signal?: AbortSignal;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Retry on 429 and 5xx. Everything else fails immediately. */
function isRetryableStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

function retryAfterMs(response: Response): number | null {
  const header = response.headers.get('retry-after');
  if (header === null) {
    return null;
  }
  const seconds = Number.parseInt(header, 10);
  return Number.isNaN(seconds) ? null : Math.min(Math.max(seconds, 0) * 1000, MAX_RETRY_DELAY_MS);
}

/** Caller cancellation plus the per-request timeout, whichever fires first. */
function combinedSignal(timeoutMs: number, caller: AbortSignal | undefined): AbortSignal {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new DOMException('The operation timed out.', 'TimeoutError'));
  }, timeoutMs);
  // Never keep the event loop alive for a timer whose request already finished.
  timer.unref?.();
  const onCallerAbort = (): void => {
    clearTimeout(timer);
    controller.abort(caller?.reason);
  };
  if (caller !== undefined) {
    if (caller.aborted) {
      onCallerAbort();
    } else {
      caller.addEventListener('abort', onCallerAbort, { once: true });
    }
  }
  return controller.signal;
}

function chunk<T>(items: readonly T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let index = 0; index < items.length; index += size) {
    chunks.push(items.slice(index, index + size));
  }
  return chunks;
}

function parseBatchResponse(payload: unknown, expected: number): OsvVulnerability[][] {
  if (!isRecord(payload) || !Array.isArray(payload['results'])) {
    throw new OsvError('malformed-response', 'osv.dev returned no results array', 1);
  }

  const results = payload['results'];
  if (results.length !== expected) {
    throw new OsvError(
      'malformed-response',
      `osv.dev answered ${results.length} results for ${expected} queries`,
      1,
    );
  }

  return results.map((item) => {
    if (!isRecord(item)) {
      throw new OsvError('malformed-response', 'osv.dev returned a non-object result', 1);
    }
    // osv.dev omits the vulns key entirely when a package has no known vulnerabilities:
    // an empty object result means "clean", not "malformed".
    const vulns = item['vulns'];
    if (vulns === undefined) {
      return [];
    }
    if (!Array.isArray(vulns)) {
      throw new OsvError('malformed-response', 'osv.dev returned a non-array vulns field', 1);
    }
    return vulns as OsvVulnerability[];
  });
}

/** osv.dev omits `vulns` for a package with no advisories: empty means clean. */
function parseSingleResponse(payload: unknown): readonly OsvVulnerability[] {
  if (!isRecord(payload)) {
    throw new OsvError('malformed-response', 'osv.dev returned a non-object package response', 1);
  }
  const vulns = payload['vulns'];
  if (vulns === undefined) {
    return [];
  }
  if (!Array.isArray(vulns)) {
    throw new OsvError('malformed-response', 'osv.dev returned a non-array vulns field', 1);
  }
  return vulns as OsvVulnerability[];
}

/** The wire shape osv.dev expects; OsvQuery is the engine's flat internal form. */
interface OsvWireQuery {
  readonly package: { readonly name: string; readonly ecosystem: string };
  readonly version: string;
}

function toWireQuery(query: OsvQuery): OsvWireQuery {
  return {
    package: { name: query.name, ecosystem: query.ecosystem },
    version: query.version,
  };
}

/**
 * The real client: one HTTP round trip per batch, with a timeout, exponential backoff and
 * a typed error when osv.dev cannot be reached.
 */
export function createOsvHttp(options: OsvHttpOptions = {}): OsvHttp {
  const endpoint = options.endpoint ?? OSV_BATCH_ENDPOINT;
  const queryEndpoint = options.queryEndpoint ?? OSV_QUERY_ENDPOINT;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const retries = options.retries ?? DEFAULT_RETRIES;
  const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
  const doFetch = options.fetchImpl ?? fetch;
  const sleep =
    options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const callerSignal = options.signal;

  const postJson = async (url: string, payload: unknown, attempt: number): Promise<unknown> => {
    let response: Response;
    try {
      response = await doFetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
        signal: combinedSignal(timeoutMs, callerSignal),
      });
    } catch (error) {
      const detail = error instanceof Error ? error.message : 'request failed';
      const timedOut = error instanceof Error && error.name === 'TimeoutError';
      throw new OsvError(
        timedOut ? 'timeout' : 'network-unavailable',
        `${url} is unreachable: ${detail}`,
        attempt,
      );
    }

    if (!response.ok) {
      const failure = new OsvError(
        'http-error',
        `${url} answered ${response.status} ${response.statusText}`,
        attempt,
        response.status,
      );
      if (!isRetryableStatus(response.status) || attempt > retries) {
        throw failure;
      }
      await sleep(retryAfterMs(response) ?? baseDelayMs * 2 ** (attempt - 1));
      return postJson(url, payload, attempt + 1);
    }

    try {
      return await response.json();
    } catch (error) {
      const detail = error instanceof Error ? error.message : 'invalid JSON';
      throw new OsvError('malformed-response', `${url} returned invalid JSON: ${detail}`, attempt);
    }
  };

  const post = async (
    queries: readonly OsvQuery[],
    attempt: number,
  ): Promise<OsvVulnerability[][]> => {
    const payload = await postJson(endpoint, { queries: queries.map(toWireQuery) }, attempt);
    return parseBatchResponse(payload, queries.length);
  };

  const getVuln = async (id: string, attempt: number): Promise<OsvVulnerability> => {
    const url = `${OSV_VULN_ENDPOINT}/${encodeURIComponent(id)}`;
    let response: Response;
    try {
      response = await doFetch(url, {
        method: 'GET',
        signal: combinedSignal(timeoutMs, callerSignal),
      });
    } catch (error) {
      const detail = error instanceof Error ? error.message : 'request failed';
      const timedOut = error instanceof Error && error.name === 'TimeoutError';
      throw new OsvError(
        timedOut ? 'timeout' : 'network-unavailable',
        `${url} is unreachable: ${detail}`,
        attempt,
      );
    }

    if (!response.ok) {
      const failure = new OsvError(
        'http-error',
        `${url} answered ${response.status} ${response.statusText}`,
        attempt,
        response.status,
      );
      if (!isRetryableStatus(response.status) || attempt > retries) {
        throw failure;
      }
      await sleep(retryAfterMs(response) ?? baseDelayMs * 2 ** (attempt - 1));
      return getVuln(id, attempt + 1);
    }

    try {
      return (await response.json()) as OsvVulnerability;
    } catch (error) {
      const detail = error instanceof Error ? error.message : 'invalid JSON';
      throw new OsvError('malformed-response', `${url} returned invalid JSON: ${detail}`, attempt);
    }
  };

  return {
    getVuln: (id: string) => getVuln(id, 1),

    async queryPackage(query: OsvPackageQuery): Promise<readonly OsvVulnerability[]> {
      const payload = await postJson(
        queryEndpoint,
        { package: { name: query.name, ecosystem: query.ecosystem } },
        1,
      );
      return parseSingleResponse(payload);
    },

    async queryBatch(queries: readonly OsvQuery[]): Promise<readonly OsvVulnerability[][]> {
      if (queries.length === 0) {
        return [];
      }
      const answers: OsvVulnerability[][] = [];
      for (const batch of chunk(queries, OSV_MAX_BATCH_SIZE)) {
        answers.push(...(await post(batch, 1)));
      }
      return answers;
    },
  };
}
