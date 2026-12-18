import type { Report } from './core.js';
/** Typed client for the G4 dashboard server. Every field maps to a real endpoint. */

export interface StatusPayload {
  readonly ok: boolean;
  readonly capabilities: {
    readonly ai: boolean;
    readonly scan: boolean;
    readonly audit: boolean;
    readonly report: boolean;
  };
  /** Where the startup report came from, so the page can name it. */
  readonly report?: {
    readonly source: 'path' | 'scan' | null;
    readonly scanId: string | null;
    readonly target: string | null;
  };
  readonly toolVersion: string;
}

export type ScanStateName =
  'idle' | 'scanning' | 'analyzing' | 'detected' | 'completed' | 'error' | 'cancelled';

export interface ScanProgress {
  readonly done: number;
  readonly total: number;
  readonly pkg: string | null;
}

export interface ScanStateEvent {
  readonly state: ScanStateName;
  readonly runId?: string;
  readonly message?: string;
  readonly progress?: ScanProgress | null;
}

export async function fetchStatus(signal?: AbortSignal): Promise<StatusPayload> {
  const res = await fetch('/api/status', { signal: signal ?? null });
  if (!res.ok) {
    throw new Error(`status failed: HTTP ${res.status}`);
  }
  return (await res.json()) as StatusPayload;
}

/** What `/report.json` gave back: a report to render, or the server's plain words for why not. */
export interface StartupReport {
  readonly report: Record<string, unknown> | null;
  /** Set when the server has nothing to show; null when a report came back. */
  readonly message: string | null;
}

export async function fetchStartupReport(signal?: AbortSignal): Promise<StartupReport> {
  const res = await fetch('/report.json', { signal: signal ?? null });
  if (res.status === 404) {
    return { report: null, message: null };
  }
  if (!res.ok) {
    throw new Error(`report failed: HTTP ${res.status}`);
  }
  const body: unknown = await res.json();
  const record =
    typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : null;
  // The server answers "nothing to show" with a sentence instead of a 404, so the
  // page can say why it is empty rather than look broken.
  if (record !== null && record['status'] === 'no-report') {
    const message = record['message'];
    return { report: null, message: typeof message === 'string' ? message : null };
  }
  return { report: record, message: null };
}

export type ProjectKind = 'dependency' | 'c-source' | 'python-source' | 'mixed' | 'none';

/** What the server found at a path, so the dashboard can say what it will run. */
export interface ProjectDetectionPayload {
  readonly kind: ProjectKind;
  readonly root: string;
  readonly manifests: readonly string[];
  readonly cFiles: number;
  readonly cFunctions: number;
}

/**
 * One run's answer. A dependency scan returns `report`, a C audit returns
 * `audit`, a mixed project returns both, and a path with neither returns
 * `kind: 'none'` with a plain message instead of an error.
 */
export interface AnalysisRun {
  readonly ran: boolean;
  /** Why this analysis did not run; null when it ran. */
  readonly reason: string | null;
}

export interface AnalysisPayload {
  readonly dependency: AnalysisRun;
  readonly audit: AnalysisRun;
}

export interface ScanResponse {
  readonly kind: ProjectKind;
  readonly detection?: ProjectDetectionPayload;
  readonly report?: Report;
  readonly audit?: unknown;
  readonly analysis?: AnalysisPayload;
  readonly message?: string;
}

export type RunMode = 'auto' | 'deps' | 'audit';

export interface ScanLaunch {
  readonly response: Promise<unknown>;
  /** Aborting cancels the engine for real: the server aborts on client disconnect. */
  readonly cancel: () => void;
}

export function launchScan(
  projectPath: string,
  aiExplanations: boolean,
  mode: RunMode = 'auto',
): ScanLaunch {
  const controller = new AbortController();
  const response = fetch('/api/scan', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ projectPath, aiExplanations, mode }),
    signal: controller.signal,
  }).then(async (res) => {
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      const code = typeof body['error'] === 'string' ? body['error'] : `http-${res.status}`;
      const message = typeof body['message'] === 'string' ? body['message'] : code;
      throw new Error(`${message} [${code}]`);
    }
    return (await res.json()) as unknown;
  });
  return { response, cancel: () => controller.abort() };
}

/** Subscribes to the persistent SSE channel. Returns an unsubscribe function. */
export function subscribeScanEvents(
  onState: (event: ScanStateEvent) => void,
  onProgress: (progress: ScanProgress) => void,
  onAudit?: (message: string) => void,
): () => void {
  const source = new EventSource('/api/scan/events');
  source.addEventListener('state', (event) => {
    onState(JSON.parse(event.data as string) as ScanStateEvent);
  });
  source.addEventListener('progress', (event) => {
    onProgress(JSON.parse(event.data as string) as ScanProgress);
  });
  // The audit stream is its own event: the dependency progress counters do not
  // describe a source audit, and pretending they do would invent numbers.
  source.addEventListener('audit', (event) => {
    const payload = JSON.parse(event.data as string) as { message?: unknown };
    if (typeof payload.message === 'string') {
      onAudit?.(payload.message);
    }
  });
  return () => source.close();
}

/** What the server would run for this path: dependency scan, C audit, both, or nothing. */
export async function fetchProjectKind(
  projectPath: string,
  signal?: AbortSignal,
): Promise<ProjectDetectionPayload | null> {
  const res = await fetch(`/api/project?path=${encodeURIComponent(projectPath)}`, {
    signal: signal ?? null,
  });
  if (!res.ok) {
    return null;
  }
  return (await res.json()) as ProjectDetectionPayload;
}

export interface StructureEntryPayload {
  readonly path: string;
  readonly name: string;
  readonly kind: 'dir' | 'file';
  readonly depth: number;
}

export interface StructurePayload {
  readonly root: string;
  readonly entries: readonly StructureEntryPayload[];
  readonly truncated: boolean;
}

/** The real project tree for the live-scan structure view; null when unavailable. */
export async function fetchStructure(
  projectPath: string,
  signal?: AbortSignal,
): Promise<StructurePayload | null> {
  const res = await fetch(`/api/structure?path=${encodeURIComponent(projectPath)}`, {
    signal: signal ?? null,
  });
  if (!res.ok) {
    return null;
  }
  return (await res.json()) as StructurePayload;
}

/** The audit report the server was started with; null when it has none. */
export async function fetchAudit(signal?: AbortSignal): Promise<unknown> {
  const res = await fetch('/audit.json', { signal: signal ?? null });
  if (res.status === 404) {
    return null;
  }
  if (!res.ok) {
    throw new Error(`audit report failed: HTTP ${res.status}`);
  }
  return (await res.json()) as unknown;
}

export async function fetchHistory(): Promise<{
  reports: Report[];
  warning: string | null;
  path: string | null;
}> {
  const res = await fetch('/api/history');
  if (!res.ok) throw new Error('Saved history could not be loaded');
  return (await res.json()) as { reports: Report[]; warning: string | null; path: string | null };
}

/** A stored scan as the store lists it: identity, tallies, and why a leg did not run. */
export interface StoredScanSummary {
  readonly id: string;
  readonly target: string;
  readonly projectName: string | null;
  readonly ecosystem: string | null;
  readonly commit: string | null;
  readonly startedAt: string;
  readonly finishedAt: string | null;
  readonly status: 'running' | 'complete' | 'failed' | 'cancelled' | 'interrupted';
  readonly packages: number | null;
  readonly advisories: number | null;
  readonly functions: number | null;
  readonly leads: number | null;
  readonly note: string | null;
}

/** One stored scan in full: the report and audit exactly as produced. */
export interface StoredScanRecord extends StoredScanSummary {
  readonly schema: string;
  readonly analysis: unknown;
  readonly report: Report | null;
  readonly audit: unknown;
}

export async function fetchScans(): Promise<{ count: number; scans: StoredScanSummary[] }> {
  const res = await fetch('/api/scans');
  if (!res.ok) throw new Error('Stored scans could not be loaded');
  return (await res.json()) as { count: number; scans: StoredScanSummary[] };
}

export async function fetchScan(id: string): Promise<StoredScanRecord> {
  const res = await fetch(`/api/scans/${encodeURIComponent(id)}`);
  if (!res.ok) throw new Error('That stored scan could not be opened');
  return (await res.json()) as StoredScanRecord;
}
