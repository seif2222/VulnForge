import { useEffect, useState } from 'react';

import { parseAuditReport, type AuditReport } from './audit.js';
import { fetchAudit } from './api.js';

export interface AuditState {
  /** loading: request in flight. none: server has no audit report. unusable: file present but rejected. */
  readonly phase: 'loading' | 'none' | 'ready' | 'unusable';
  readonly report: AuditReport | null;
  readonly message: string | null;
}

/**
 * The audit report the server was started with (`vulnforge dashboard --audit
 * audit.json`). Absent is normal: the dashboard's dependency scan needs none.
 */
export function useAudit(): AuditState {
  const [state, setState] = useState<AuditState>({
    phase: 'loading',
    report: null,
    message: null,
  });
  useEffect(() => {
    let alive = true;
    void fetchAudit()
      .then((payload) => {
        if (!alive) return;
        if (payload === null) {
          setState({ phase: 'none', report: null, message: null });
          return;
        }
        const parsed = parseAuditReport(payload);
        setState(
          parsed.ok
            ? { phase: 'ready', report: parsed.report, message: null }
            : { phase: 'unusable', report: null, message: parsed.reason },
        );
      })
      .catch((error: unknown) => {
        if (!alive) return;
        setState({
          phase: 'unusable',
          report: null,
          message: error instanceof Error ? error.message : 'audit report could not be loaded',
        });
      });
    return () => {
      alive = false;
    };
  }, []);
  return state;
}
