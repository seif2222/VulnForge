import { Fragment, type ReactElement } from 'react';

import {
  findingLabel,
  formatScore,
  splitFindings,
  type AuditFinding,
  type AuditReport,
} from '../lib/audit.js';
import type { AuditState } from '../lib/useAudit.js';

function LabelBadge(props: { readonly finding: AuditFinding }): ReactElement {
  const label = findingLabel(props.finding);
  return (
    <span className={`badge ${label === 'OSV-KNOWN' ? 'osv-known' : 'forge-only'}`}>{label}</span>
  );
}

function FindingTable(props: {
  readonly findings: readonly AuditFinding[];
  readonly empty: string;
}): ReactElement {
  if (props.findings.length === 0) {
    return <p className="muted mono">{props.empty}</p>;
  }
  return (
    <table className="table">
      <thead>
        <tr>
          <th>#</th>
          <th>label</th>
          <th>function</th>
          <th>location</th>
          <th>ranker</th>
          <th>forge</th>
          <th>cwe</th>
          <th>why</th>
        </tr>
      </thead>
      <tbody>
        {props.findings.map((finding) => (
          <tr key={`${finding.rank}-${finding.file}-${finding.line}-${finding.function}`}>
            <td className="mono">{finding.rank}</td>
            <td>
              <LabelBadge finding={finding} />
            </td>
            <td className="mono">{finding.function}</td>
            <td className="mono">
              {finding.file}:{finding.line}
            </td>
            <td className="mono">{formatScore(finding.score)}</td>
            <td className="mono">
              {finding.forge === null ? 'n/a' : formatScore(finding.forge.score)}
            </td>
            <td className="mono">{finding.cwes.join(', ')}</td>
            <td className="audit-why">{finding.rootCause}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ReportBody(props: { readonly report: AuditReport }): ReactElement {
  const { report } = props;
  const split = splitFindings(report.findings);
  const osvLine =
    report.osv === null
      ? 'not run'
      : `${report.osv.status}${report.osv.detail === null ? '' : ` · ${report.osv.detail}`}`;
  return (
    <>
      <section className="panel">
        <h2>audit report</h2>
        <p className="mono posture-line">{report.root}</p>
        <p className="muted mono posture-meta">
          schema {report.schema} · {report.summary.files} files · {report.summary.functions}{' '}
          functions · {report.summary.callEdges} call edges
        </p>
        <dl className="details-grid mono">
          <dt>forge</dt>
          <dd>
            {report.forge.status}
            {report.forge.modelId === null ? '' : ` · ${report.forge.modelId}`}
            {report.forge.status === 'skipped' ? '' : ` · scores from ${report.forge.source}`}
          </dd>
          <dt>osv.dev</dt>
          <dd>{osvLine}</dd>
          {report.tools.map((tool) => (
            <Fragment key={tool.tool}>
              <dt>{tool.tool}</dt>
              <dd>
                {tool.status}
                {tool.detail === '' ? '' : ` · ${tool.detail}`}
              </dd>
            </Fragment>
          ))}
        </dl>
        <div className="grid-cards">
          <div className="stat-card">
            <div className="value">{report.summary.leads}</div>
            <div className="label">Leads</div>
          </div>
          <div className="stat-card">
            <div className="value">{split.forgeOnly.length}</div>
            <div className="label">Forge-only shown</div>
          </div>
          <div className="stat-card">
            <div className="value">{split.osvKnown.length}</div>
            <div className="label">OSV-known shown</div>
          </div>
          <div className="stat-card">
            <div className="value">{report.summary.fuzzed}</div>
            <div className="label">Fuzzed</div>
          </div>
          <div className="stat-card">
            <div className="value">{report.summary.confirmed}</div>
            <div className="label">Confirmed</div>
          </div>
        </div>
        <p className="muted mono">
          FORGE-ONLY means osv.dev has no advisory naming that function. It is not proof the bug is
          new or real. Ranker score is static evidence; forge score is the model.
        </p>
      </section>

      <section className="panel">
        <h2>forge-only ({split.forgeOnly.length} shown)</h2>
        <FindingTable findings={split.forgeOnly} empty="no forge-only leads in this report" />
      </section>

      <section className="panel">
        <h2>known to osv.dev ({split.osvKnown.length} shown)</h2>
        <FindingTable
          findings={split.osvKnown}
          empty="osv.dev named no function in this lead list"
        />
      </section>

      {report.notes.length > 0 && (
        <section className="panel">
          <h2>notes</h2>
          <ul className="muted mono">
            {report.notes.map((note, index) => (
              <li key={`${index}-${note}`}>{note}</li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

/** The audit report view: the Forge-only / OSV-known split with both scores. */
export function AuditScreen(props: { readonly audit: AuditState }): ReactElement {
  const { audit } = props;
  if (audit.phase === 'loading') {
    return <div className="empty">loading audit report…</div>;
  }
  if (audit.phase === 'unusable') {
    return (
      <div className="empty">
        the audit report could not be read
        <br />
        {audit.message}
      </div>
    );
  }
  if (audit.phase === 'none' || audit.report === null) {
    return (
      <div className="empty">
        no audit report loaded
        <br />
        vulnforge audit C:\targets\tomlc99 --out audit
        <br />
        vulnforge dashboard --audit audit.json
      </div>
    );
  }
  return (
    <div className="audit-view">
      <ReportBody report={audit.report} />
    </div>
  );
}
