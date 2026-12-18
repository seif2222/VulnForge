import { Fragment, type ReactElement } from 'react';

import {
  findingLabel,
  formatScore,
  LEAD_SEVERITY_NOTE,
  splitFindings,
  type AuditFinding,
  type AuditReport,
  type AuditTopLead,
} from '../lib/audit.js';
import type { AnalysisPayload } from '../lib/api.js';
import { BothLegsTable } from '../components/BothLegsTable.js';
import type { Report } from '../lib/core.js';
import {
  coverageRows,
  dependencyRows,
  forgeModelLine,
  osvCheck,
  truncationNote,
  type CoverageRow,
  type DependencyRow,
} from '../lib/results.js';
import type { AuditState } from '../lib/useAudit.js';

function LabelBadge(props: { readonly finding: AuditFinding }): ReactElement {
  const label = findingLabel(props.finding);
  const tone =
    label === 'OSV-KNOWN' ? 'osv-known' : label === 'FORGE-ONLY' ? 'forge-only' : 'unchecked';
  return <span className={`badge ${tone}`}>{label}</span>;
}

function SeverityBadge(props: { readonly severity: string }): ReactElement {
  const known = ['critical', 'high', 'medium', 'low'].includes(props.severity);
  return <span className={`badge ${known ? props.severity : ''}`}>{props.severity}</span>;
}

function SourceTable(props: {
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
          <th>severity</th>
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
            <td>
              <SeverityBadge severity={finding.severity} />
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

/**
 * The one card at the top of the results view: the lead the audit ranked first,
 * framed so the eye lands on it, with the fields that show how it scored.
 */
function TopLeadCard(props: {
  readonly lead: AuditTopLead;
  readonly rankedLeads: number;
}): ReactElement {
  const { lead } = props;
  const verdict =
    lead.status === 'confirmed'
      ? 'sanitizer crashed in a generated harness'
      : 'unverified, a ranked lead, not a proven bug';
  const osv =
    lead.osv.status === 'known'
      ? `osv.dev holds ${lead.osv.matches.map((match) => match.id).join(', ') || 'an advisory'} for this function`
      : lead.osv.status === 'not-in-osv'
        ? 'no advisory names this function'
        : 'not checked against osv.dev';
  return (
    <section className="panel top-lead">
      <div className="top-lead-head">
        <span className="top-lead-flag">TOP LEAD</span>
        <span className="mono top-lead-rank">
          rank {lead.rank} of {props.rankedLeads} · {verdict}
        </span>
        <LabelBadge finding={lead} />
      </div>
      <div className="top-lead-name mono">{lead.function}</div>
      <div className="top-lead-where mono">
        {lead.file}:{lead.line}
      </div>
      <dl className="top-lead-fields mono">
        <dt>cwe</dt>
        <dd>{lead.cwes.length > 0 ? lead.cwes.join(', ') : 'unknown'}</dd>
        <dt>severity</dt>
        <dd>
          <SeverityBadge severity={lead.severity} />{' '}
          <span className="muted">{LEAD_SEVERITY_NOTE}</span>
        </dd>
        <dt>lead score</dt>
        <dd>
          {formatScore(lead.score)} <span className="muted">heuristic rank, not a probability</span>
        </dd>
        <dt>forge</dt>
        <dd>
          {lead.forge === null ? (
            <span className="muted">not scored (no model score for this lead)</span>
          ) : (
            <>
              {formatScore(lead.forge.score)}{' '}
              <span className="muted">model score, uncalibrated</span>
            </>
          )}
        </dd>
        <dt>osv.dev</dt>
        <dd>{osv}</dd>
      </dl>
    </section>
  );
}

function DependencyTable(props: { readonly rows: readonly DependencyRow[] }): ReactElement {
  if (props.rows.length === 0) {
    return <p className="muted mono">no dependency advisories for this project</p>;
  }
  return (
    <table className="table">
      <thead>
        <tr>
          <th>advisory</th>
          <th>package</th>
          <th>installed</th>
          <th>severity</th>
          <th>cvss</th>
          <th>fixed</th>
          <th>summary</th>
        </tr>
      </thead>
      <tbody>
        {props.rows.map((row) => (
          <tr key={row.key}>
            <td className="mono">
              {row.url === null ? (
                row.id
              ) : (
                <a href={row.url} target="_blank" rel="noreferrer noopener">
                  {row.id}
                </a>
              )}
            </td>
            <td className="mono">{row.package}</td>
            <td className="mono">{row.installedVersion}</td>
            <td>
              <SeverityBadge severity={row.severity} />
            </td>
            <td className="mono">{row.score === null ? 'n/a' : formatScore(row.score)}</td>
            <td className="mono">{row.fixedVersion ?? 'none'}</td>
            <td className="audit-why">{row.summary}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * Which legs ran, what each one produced, and what would run a leg that did not.
 * The badge is the state; the line under it is the provenance.
 */
function CoverageList(props: { readonly rows: readonly CoverageRow[] }): ReactElement {
  return (
    <div className="coverage">
      {props.rows.map((row) => (
        <div key={row.leg} className="coverage-row">
          <div className="mono">
            <span className={`badge ${row.ran ? 'osv-known' : ''}`}>
              {row.ran ? 'ran' : 'not run'}
            </span>{' '}
            {row.leg}
          </div>
          <div className="mono muted">{row.detail}</div>
          {row.next === null ? null : <div className="mono coverage-next">{row.next}</div>}
        </div>
      ))}
    </div>
  );
}

function SourceHeader(props: { readonly report: AuditReport }): ReactElement {
  const { report } = props;
  const osvLine =
    report.osv === null
      ? 'not run'
      : `${report.osv.status}${report.osv.detail === null ? '' : ` · ${report.osv.detail}`}`;
  return (
    <dl className="details-grid mono">
      <dt>source</dt>
      <dd>
        {report.summary.files} files · {report.summary.functions} functions ·{' '}
        {report.summary.callEdges} call edges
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
  );
}

/**
 * One project's result, both sides in one place: the dependency advisories
 * osv.dev knows for its packages, and the source leads the audit ranked, split
 * into OSV-known and Forge-only with both scores. Whatever did not run is named
 * with its reason, so a Python project never looks like a C project with no bugs.
 */
export function ResultsScreen(props: {
  readonly audit: AuditState;
  readonly report: Report | null;
  readonly analysis: AnalysisPayload | null;
}): ReactElement {
  const { audit, report, analysis } = props;
  const source = audit.report;
  const rows = dependencyRows(report);
  const truncation =
    source === null ? null : truncationNote(source.summary.leads, source.findings.length);

  if (audit.phase === 'loading' && report === null) {
    return <div className="empty">loading results…</div>;
  }
  if (source === null && report === null) {
    if (audit.phase === 'unusable') {
      return (
        <div className="empty">
          the audit report could not be read
          <br />
          {audit.message}
        </div>
      );
    }
    return (
      <div className="empty">
        no results loaded
        <br />
        start a scan on a project path: C/C++ projects get the source audit, npm and Python projects
        get the dependency scan
      </div>
    );
  }

  const split = source === null ? null : splitFindings(source.findings);
  const coverage = coverageRows({ report, source, analysis });
  const osv = osvCheck(source, split);
  const root = source?.root ?? report?.meta.manifestPath ?? '';
  const modelLine = forgeModelLine(source);

  return (
    <div className="audit-view">
      {modelLine === null ? null : (
        <section className="panel" aria-label="Forge model status">
          <p className="mono posture-line">{modelLine}</p>
        </section>
      )}
      {source === null || source.topLead === null ? null : (
        <TopLeadCard lead={source.topLead} rankedLeads={source.summary.leads} />
      )}
      <BothLegsTable report={report} source={source} analysis={analysis} />
      <section className="panel">
        <h2>results</h2>
        <p className="mono posture-line">{root}</p>
        <CoverageList rows={coverage} />
        <div className="grid-cards">
          <div className="stat-card">
            <div className="value">{rows.length}</div>
            <div className="label">OSV advisories</div>
          </div>
          <div className="stat-card">
            <div className="value">{split === null ? 0 : split.forgeOnly.length}</div>
            <div className="label">Forge-only leads</div>
          </div>
          <div className="stat-card">
            <div className="value">{split === null ? 0 : split.osvKnown.length}</div>
            <div className="label">Leads osv.dev names</div>
          </div>
          <div className="stat-card">
            <div className="value">{source?.summary.leads ?? 0}</div>
            <div className="label">Leads ranked</div>
          </div>
        </div>
        {source === null ? null : <SourceHeader report={source} />}
        {truncation === null ? null : <p className="muted mono">{truncation}</p>}
        {report === null ? null : (
          <p className="muted mono">
            dependency scan: {report.meta.projectName} · {report.meta.ecosystem} ·{' '}
            {report.stats.totalVulnerabilities} findings · {report.stats.unresolvedCount}{' '}
            requirement(s) unchecked
          </p>
        )}
      </section>

      <section className="panel">
        <h2>osv.dev advisories for dependencies ({rows.length})</h2>
        <p className="muted mono">
          An advisory that names a package and version this project installs. Severity and CVSS come
          from the advisory, not from the model.
        </p>
        <DependencyTable rows={rows} />
      </section>

      {osv === null ? null : (
        <section className="panel">
          <h2>osv.dev check on this project's own code</h2>
          <p className="muted mono">{osv.headline}</p>
          {osv.advisories.map((advisory) => (
            <div key={advisory.id} className="osv-line mono">
              {advisory.url === null ? (
                advisory.id
              ) : (
                <a href={advisory.url} target="_blank" rel="noreferrer noopener">
                  {advisory.id}
                </a>
              )}{' '}
              · {advisory.summary} · <span className="muted">{advisory.names}</span>
            </div>
          ))}
          <p className="muted mono">{osv.verdict}</p>
        </section>
      )}

      <section className="panel">
        <h2>source leads, forge-only ({split === null ? 0 : split.forgeOnly.length})</h2>
        <SourceTable
          findings={split === null ? [] : split.forgeOnly}
          empty={
            source === null
              ? 'source audit did not run, so there are no source leads'
              : 'osv.dev names every source lead the audit ranked'
          }
        />
      </section>

      <section className="panel">
        <h2>source leads, known to osv.dev ({split === null ? 0 : split.osvKnown.length})</h2>
        <SourceTable
          findings={split === null ? [] : split.osvKnown}
          empty={
            source === null
              ? 'source audit did not run, so there are no source leads'
              : 'osv.dev names none of the source leads the audit ranked'
          }
        />
      </section>

      {split === null || split.unchecked.length === 0 ? null : (
        <section className="panel">
          <h2>source leads, osv.dev did not check ({split.unchecked.length})</h2>
          <p className="muted mono">
            osv.dev was not asked about these functions, so nothing here is a Forge-only claim.
          </p>
          <SourceTable findings={split.unchecked} empty="none" />
        </section>
      )}

      {source === null || source.notes.length === 0 ? null : (
        <section className="panel">
          <h2>notes</h2>
          <ul className="muted mono">
            {source.notes.map((note, index) => (
              <li key={`${index}-${note}`}>{note}</li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
