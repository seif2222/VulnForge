import type { ScanSession } from '../lib/useScan.js';
import { openTab, scanWhen, tally } from '../lib/scan-rows.js';

/**
 * Scan History: every scan stored on this computer, newest first. Reopening a row
 * reads the stored record and renders it; nothing is scanned again.
 */
export function HistoryScreen(props: {
  readonly session: ScanSession;
  readonly onOpen: (tab: 'findings' | 'audit') => void;
}) {
  const { scans } = props.session;

  return (
    <section className="panel">
      <h2>scan history</h2>
      <p className="muted mono">
        Every scan stored on this computer, newest first. A row is the record on disk: reopening it
        reads that record, it does not scan again. A dash means that leg did not run for that scan.
      </p>
      {props.session.scanOpenError !== null && (
        <p role="alert" className="warn-list">
          {props.session.scanOpenError}
        </p>
      )}
      {scans.length === 0 ? (
        <p className="muted mono">no stored scans yet</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>target</th>
              <th>when</th>
              <th>commit</th>
              <th>status</th>
              <th>packages</th>
              <th>advisories</th>
              <th>functions</th>
              <th>leads</th>
              <th>record</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((scan) => (
              <tr key={scan.id}>
                <td>{scan.projectName ?? scan.target}</td>
                <td className="mono">{scanWhen(scan.startedAt)}</td>
                <td className="mono">{scan.commit === null ? '—' : scan.commit.slice(0, 7)}</td>
                <td>{scan.status}</td>
                <td>{tally(scan.packages)}</td>
                <td>{tally(scan.advisories)}</td>
                <td>{tally(scan.functions)}</td>
                <td>{tally(scan.leads)}</td>
                <td>
                  <button
                    type="button"
                    onClick={() => {
                      void props.session.openScan(scan.id);
                      props.onOpen(openTab(scan));
                    }}>
                    open
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}
