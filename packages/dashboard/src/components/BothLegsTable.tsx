import type { ReactElement } from 'react';
import type { AuditReport } from '../lib/audit.js';
import { BOTH_LEG_SORT_NOTE, bothLegRows } from '../lib/both-legs.js';
import type { Report } from '../lib/core.js';

/**
 * One table for both legs: the same columns whatever produced the row, a badge
 * saying which leg it came from, and each row's own score under its own label.
 */
export function BothLegsTable(props: {
  readonly report: Report | null;
  readonly source: AuditReport | null;
}): ReactElement {
  const rows = bothLegRows(props.report, props.source);
  const osv = rows.filter((row) => row.leg === 'OSV').length;
  const forge = rows.length - osv;

  return (
    <section className="panel">
      <h2>
        findings, both legs ({osv} from osv.dev advisories, {forge} from the Forge source audit)
      </h2>
      <p className="muted mono">{BOTH_LEG_SORT_NOTE}</p>
      {rows.length === 0 ? (
        <p className="muted mono">neither leg produced a row for this project</p>
      ) : (
        <table className="table">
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
                <td className="mono">{row.scoreLabel}</td>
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
