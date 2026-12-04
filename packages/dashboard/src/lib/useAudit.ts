import { useCallback, useEffect, useState } from 'react';

import { parseAuditReport, type AuditReport } from './audit.js';
import { fetchAudit } from './api.js';

export interface AuditState {
  /** loading: request in flight. none: server has no audit report. unusable: file present but rejected. */
  readonly phase: 'loading' | 'none' | 'ready' | 'unusable';
  readonly report: AuditReport | null;
  readonly message: string | null;
  /** Bumped every time a run hands over a fresh report, so the shell can open it. */
  readonly revision: number;
  /** Takes the report a run just produced; the audit view shows it immediately. */
  readonly apply: (value: unknown) => void;
}

/**
 * The audit report the server was started with (`vulnforge dashboard --audit
 * audit.json`). Absent is normal: the dashboard's dependency scan needs none.
 */
export function useAudit(): AuditState {
  const [state, setState] = useState<{
    phase: 'loading' | 'none' | 'ready' | 'unusable';
    report: AuditReport | null;
    message: string | null;
    revision: number;
  }>({
    phase: 'loading',
    report: null,
    message: null,
    revision: 0,
  });

  const apply = useCallback((value: unknown) => {
    if (value === null) {
      // The run produced no source audit, so an earlier audit is not this project's result.
      setState((current) => ({
        phase: 'none',
        report: null,
        message: null,
        revision: current.revision + 1,
      }));
      return;
    }
    const parsed = parseAuditReport(value);
    setState((current) => ({
      phase: parsed.ok ? 'ready' : 'unusable',
      report: parsed.ok ? parsed.report : null,
      message: parsed.ok ? null : parsed.reason,
      revision: current.revision + 1,
    }));
  }, []);
  useEffect(() => {
    let alive = true;
    void fetchAudit()
      .then((payload) => {
        if (!alive) return;
        if (payload === null) {
          setState((current) => ({
            phase: 'none',
            report: null,
            message: null,
            revision: current.revision,
          }));
          return;
        }
        const parsed = parseAuditReport(payload);
        setState((current) => ({
          phase: parsed.ok ? 'ready' : 'unusable',
          report: parsed.ok ? parsed.report : null,
          message: parsed.ok ? null : parsed.reason,
          revision: current.revision,
        }));
      })
      .catch((error: unknown) => {
        if (!alive) return;
        setState((current) => ({
          phase: 'unusable',
          report: null,
          message: error instanceof Error ? error.message : 'audit report could not be loaded',
          revision: current.revision,
        }));
      });
    return () => {
      alive = false;
    };
  }, []);
  return { ...state, apply };
}
