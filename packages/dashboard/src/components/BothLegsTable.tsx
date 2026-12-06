import type { ReactElement } from 'react';
import type { AuditReport } from '../lib/audit.js';
import type { AnalysisPayload } from '../lib/api.js';
import { BOTH_LEG_SORT_NOTE, bothLegHeadline, bothLegRows } from '../lib/both-legs.js';
import type { Report } from '../lib/core.js';

/**
 * One table for both legs: the same columns whatever produced the row, a badge
 * saying which leg it came from, and each row's own score under its own label.
 * The columns are fixed-width and wrap, so the table fits the window instead of
 * running off the side of it.
 */
export function BothLegsTable(props: {
  readonly report: Report | null;
  readonly source: AuditReport | null;
  readonly analysis: AnalysisPayload | null;
}): ReactElement {
  const rows = bothLegRows(props.report, props.source);

  return (
    <section className="panel">
      <h2>
        {bothLegHeadline({ report: props.report, audit: props.source, analysis: props.analysis })}
      </h2>
      <p className="muted mono">{BOTH_LEG_SORT_NOTE}</p>
      {rows.length === 0 ? (
        <p className="muted mono">neither leg produced a row for this project</p>
      ) : (
        <table className="table both-legs">
          <colgroup>
            <col className="col-leg" />
            <col className="col-id" />
            <col className="col-where" />
            <col className="col-severity" />
            <col className="col-score" />
            <col className="col-why" />
            <col className="col-note" />
          </colgroup>
          <thead>
            <tr>
              <th>leg</th>
              <th>id</th>
              <th>where</th>
              <th>severity</th>
              <th>own score</th>
              <th>what it is</th>
              <th>note</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={`${row.leg}-${row.id}-${row.where}`}>
                <td>
                  <span className="badge">{row.leg}</span>
                </td>
                <td className="mono">{row.id}</td>
                <td className="mono">{row.where}</td>
                <td>{row.severity ?? '—'}</td>
                <td className="mono score-cell">{row.scoreLabel}</td>
                <td className="audit-why">{row.explanation}</td>
                <td className="mono">{row.note ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
