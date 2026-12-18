import { useCallback, useEffect, useRef, useState } from 'react';

import type { Report, ScanHistoryEntry, UiScanState } from './core.js';
import { INITIAL_UI_STATE, historyEntryFromReport, transition } from './core.js';
import type {
  AnalysisPayload,
  ProjectKind,
  RunMode,
  ScanProgress,
  ScanResponse,
  StructurePayload,
} from './api.js';
import {
  fetchHistory,
  fetchStartupReport,
  fetchStructure,
  launchScan,
  subscribeScanEvents,
  fetchScan,
  fetchScans,
  type StoredScanSummary,
} from './api.js';

export interface ScanSession {
  readonly ui: UiScanState;
  readonly report: Report | null;
  readonly reportLoad: 'loading' | 'ready' | 'empty' | 'error';
  /** Plain words for why no report is loaded, when the server has nothing to show. */
  readonly reportNotice: string | null;
  readonly history: readonly ScanHistoryEntry[];
  readonly historyWarning: string | null;
  readonly openHistory: (index: number) => void;
  /** Every scan stored on this computer, newest first. */
  readonly scans: readonly StoredScanSummary[];
  /** Reopen a stored scan by id; renders the stored record, nothing is re-run. */
  readonly openScan: (id: string) => void;
  readonly scanOpenError: string | null;
  /** Every package the engine queried, in real arrival order (from SSE progress). */
  readonly scannedPackages: readonly string[];
  /** The real file/folder structure of the scan target; null until fetched. */
  readonly structure: StructurePayload | null;
  /** True when the structure could not be listed for the target (said plainly in the UI). */
  readonly structureUnavailable: boolean;
  /** Plain answer when a path holds nothing to scan; never an error. */
  readonly notice: string | null;
  /** Latest line from a running C audit. */
  readonly auditProgress: string | null;
  /** What the last run actually did, so the UI can open the right screen. */
  readonly lastRunKind: ProjectKind | null;
  /** Which analyses ran, and the reason for each one that did not. */
  readonly analysis: AnalysisPayload | null;
  readonly launch: (projectPath: string, aiExplanations: boolean, mode?: RunMode) => void;
  readonly cancel: () => void;
  readonly acknowledge: () => void;
  readonly reset: () => void;
}

function worstSeverity(report: Report): 'critical' | 'high' | 'medium' | 'low' | null {
  for (const severity of ['critical', 'high', 'medium', 'low'] as const) {
    if ((report.stats.bySeverity[severity] ?? 0) > 0) {
      return severity;
    }
  }
  return null;
}

/**
 * The dashboard's single scan session: drives the shared state machine from the
 * server's real SSE events, keeps the newest report, and records session history.
 * Cancel is real: aborting the fetch disconnects the client and the server
 * aborts the engine.
 */
export function useScan(onAudit?: (report: unknown) => void): ScanSession {
  const [ui, setUi] = useState<UiScanState>(INITIAL_UI_STATE);
  const [report, setReport] = useState<Report | null>(null);
  const [reportLoad, setReportLoad] = useState<'loading' | 'ready' | 'empty' | 'error'>('loading');
  const [reportNotice, setReportNotice] = useState<string | null>(null);
  const [history, setHistory] = useState<readonly ScanHistoryEntry[]>([]);
  const [savedReports, setSavedReports] = useState<readonly Report[]>([]);
  const [historyWarning, setHistoryWarning] = useState<string | null>(null);
  const refreshHistory = useCallback(async () => {
    try {
      const saved = await fetchHistory();
      setSavedReports(saved.reports);
      setHistory(
        saved.reports.map((r) => historyEntryFromReport(r, saved.path ?? 'server memory')),
      );
      setHistoryWarning(saved.warning);
      return saved.reports;
    } catch {
      setHistoryWarning('Saved history could not be loaded. Current results are still available.');
      return [];
    }
  }, []);
  useEffect(() => {
    void refreshHistory();
  }, [refreshHistory]);
  const [scans, setScans] = useState<readonly StoredScanSummary[]>([]);
  const [scanOpenError, setScanOpenError] = useState<string | null>(null);
  const refreshScans = useCallback(async () => {
    try {
      const listed = await fetchScans();
      setScans(listed.scans);
    } catch {
      setScans([]);
    }
  }, []);
  useEffect(() => {
    void refreshScans();
  }, [refreshScans]);
  const [scannedPackages, setScannedPackages] = useState<readonly string[]>([]);
  // True once the POST response of the current run arrived. Late SSE progress events (a burst
  // of 1000+ queries can still be queued in the event stream) must never pull a finished run
  // back to 'scanning'.
  const runFinishedRef = useRef(false);
  const [structure, setStructure] = useState<StructurePayload | null>(null);
  const [structureUnavailable, setStructureUnavailable] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [auditProgress, setAuditProgress] = useState<string | null>(null);
  const [lastRunKind, setLastRunKind] = useState<ProjectKind | null>(null);
  const [analysis, setAnalysis] = useState<AnalysisPayload | null>(null);
  const onAuditRef = useRef(onAudit);
  onAuditRef.current = onAudit;
  const structureSeq = useRef(0);
  const cancelRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    let alive = true;
    fetchStartupReport()
      .then((loaded) => {
        if (!alive) {
          return;
        }
        if (loaded.report === null) {
          // The server said why it has nothing: keep those words for the page, then
          // fall back to the session history before giving up.
          if (loaded.message !== null) setReportNotice(loaded.message);
          void fetchHistory()
            .then((saved) => {
              if (!alive) return;
              const latest = saved.reports[0];
              if (latest !== undefined) {
                setReport(latest);
                setReportLoad('ready');
                setReportNotice(null);
              } else setReportLoad('empty');
            })
            .catch(() => {
              if (alive) setReportLoad('empty');
            });
          return;
        }
        setReport(loaded.report as unknown as Report);

        setReportLoad('ready');
      })
      .catch(() => {
        if (alive) {
          setReportLoad('error');
        }
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    const unsubscribe = subscribeScanEvents(
      (event) => {
        if (event.state === 'error') {
          setUi(
            (current) =>
              transition(current, { type: 'scan-failed', message: event.message ?? 'scan failed' })
                .next,
          );
        } else if (event.state === 'cancelled') {
          setUi((current) => transition(current, { type: 'scan-cancelled' }).next);
        } else if (event.state === 'analyzing') {
          setUi((current) => transition(current, { type: 'ai-started' }).next);
        }
        // POST response owns completion: it carries the finished report.
        // 'scanning' and 'idle' snapshots need no transition: launch and reset own those.
      },
      (progress: ScanProgress) => {
        if (runFinishedRef.current || progress.pkg === null) {
          return;
        }
        setScannedPackages((current) =>
          current[current.length - 1] === progress.pkg ? current : [...current, progress.pkg ?? ''],
        );
        setUi(
          (current) =>
            transition(current, {
              type: 'query-progress',
              done: progress.done,
              total: progress.total,
              pkg: progress.pkg ?? '',
            }).next,
        );
      },
      (message: string) => {
        if (!runFinishedRef.current) {
          setAuditProgress(message);
        }
      },
    );
    return unsubscribe;
  }, []);

  const launch = useCallback(
    (projectPath: string, aiExplanations: boolean, mode: RunMode = 'auto') => {
      const startedAt = new Date().toTimeString().slice(0, 8);
      setNotice(null);
      setAuditProgress(null);
      setLastRunKind(null);
      setAnalysis(null);
      setScannedPackages([]);
      setStructure(null);
      setStructureUnavailable(false);
      const seq = (structureSeq.current += 1);
      fetchStructure(projectPath)
        .then((listed) => {
          if (seq !== structureSeq.current) {
            return; // a newer launch owns the structure state
          }
          if (listed === null) {
            setStructureUnavailable(true);
          } else {
            setStructure(listed);
          }
        })
        .catch(() => {
          if (seq === structureSeq.current) {
            setStructureUnavailable(true);
          }
        });
      setUi(
        (current) =>
          transition(current, { type: 'scan-started', target: projectPath, startedAt }).next,
      );
      runFinishedRef.current = false;
      const scan = launchScan(projectPath, aiExplanations, mode);
      cancelRef.current = scan.cancel;
      scan.response
        .then((result) => {
          const payload = result as ScanResponse;
          runFinishedRef.current = true;
          cancelRef.current = null;
          setLastRunKind(payload.kind);
          setAnalysis(payload.analysis ?? null);
          // A run without an audit clears the previous one, so the results screen
          // never mixes two projects.
          onAuditRef.current?.(payload.audit === undefined ? null : payload.audit);
          if (payload.kind === 'none') {
            // Nothing to scan is an answer. Say what was looked for and stop.
            setNotice(payload.message ?? 'nothing to scan in this path');
            setUi((current) => transition(current, { type: 'reset' }).next);
            return;
          }
          const finished = payload.report;
          if (finished === undefined) {
            // An audit-only run has no dependency report. Clear any earlier one so the
            // results screen describes this project, not the previous scan.
            setReport(null);
            setReportLoad('empty');
            setUi((current) => transition(current, { type: 'scan-completed' }).next);
            return;
          }
          setReport(finished);
          void refreshScans();
          setReportLoad('ready');
          void refreshHistory();
          const worst = worstSeverity(finished);
          setUi(
            (current) =>
              transition(
                current,
                worst === null ? { type: 'scan-completed' } : { type: 'detected', severity: worst },
              ).next,
          );
        })
        .catch((error: unknown) => {
          runFinishedRef.current = true;
          cancelRef.current = null;
          if (error instanceof DOMException && error.name === 'AbortError') {
            return; // the SSE cancelled event owns the state
          }
          const message = error instanceof Error ? error.message : 'scan failed';
          setUi((current) => transition(current, { type: 'scan-failed', message }).next);
        });
    },
    [refreshHistory],
  );

  const cancel = useCallback(() => {
    cancelRef.current?.();
  }, []);

  const acknowledge = useCallback(() => {
    setUi((current) => transition(current, { type: 'acknowledge' }).next);
  }, []);

  const reset = useCallback(() => {
    setScannedPackages([]);
    setStructure(null);
    setStructureUnavailable(false);
    structureSeq.current += 1;
    setUi((current) => transition(current, { type: 'reset' }).next);
  }, []);

  const openHistory = useCallback(
    (index: number) => {
      const saved = savedReports[index];
      if (saved === undefined) return;
      setReport(saved);
      setReportLoad('ready');
    },
    [savedReports],
  );

  const openScan = useCallback((id: string) => {
    void (async () => {
      setScanOpenError(null);
      try {
        const record = await fetchScan(id);
        setReport(record.report);
        setReportLoad(record.report === null ? 'empty' : 'ready');
        onAuditRef.current?.(record.audit ?? null);
      } catch {
        setScanOpenError('That stored scan could not be opened.');
      }
    })();
  }, []);

  return {
    ui,
    report,
    reportLoad,
    reportNotice,
    history,
    historyWarning,
    openHistory,
    scans,
    openScan,
    scanOpenError,
    scannedPackages,
    structure,
    structureUnavailable,
    notice,
    auditProgress,
    lastRunKind,
    analysis,
    launch,
    cancel,
    acknowledge,
    reset,
  };
}
