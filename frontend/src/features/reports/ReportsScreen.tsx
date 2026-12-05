import type {
  Enrichment,
  EvidenceType,
  Investigation,
  InvestigationGraph,
  PhantomEvent,
  PolicyExecutionItem,
  RiskAssessment,
  ScreenStatus,
  SensorHealth,
} from '../../lib/types';
import { formatReportMarkdown, triggerFileDownload } from '../../lib/reportExport';
import {
  SENSOR_LABELS,
  SENSOR_STATUS_LABELS,
  eventCommand,
  eventHeadline,
  formatClock,
  formatDateTime,
  isTimeWindowMethod,
  qualityFlagItems,
} from '../../lib/format';
import type { AttackContextItem, ReportSummaryItem } from '../preview/previewScreens';
import { ActionStatus } from '../../components/ActionStatus';
import { CommandText } from '../../components/CommandText';
import { ConfidenceIndicator } from '../../components/ConfidenceIndicator';
import { CorrelationBadge } from '../../components/CorrelationBadge';
import { EmptyState } from '../../components/EmptyState';
import { EnrichmentNote } from '../../components/EnrichmentNote';
import { EvidenceBadge } from '../../components/EvidenceBadge';
import { LoadingState } from '../../components/LoadingState';
import { Panel } from '../../components/Panel';
import { QualityFlag } from '../../components/QualityFlag';
import { RiskPanel } from '../../components/RiskPanel';
import { SensorHealthChip } from '../../components/SensorHealthChip';

export interface ReportsScreenProps {
  status?: ScreenStatus;
  errorMessage?: string;
  investigation: Investigation;
  summaryItems: ReportSummaryItem[];
  attackContext: AttackContextItem[];
  graph: InvestigationGraph;
  events: PhantomEvent[];
  sensors: SensorHealth[];
  risk: RiskAssessment | null;
  enrichment: Enrichment | null;
  /** Controller actions & verifications scoped to this investigation, when available. */
  executions?: PolicyExecutionItem[];
  quarantinedCount: number;
  isSyntheticPreview?: boolean;
  /** Origin of the report payload: live/mock `/api/v1/reports` vs local fixture synthesis. */
  reportSource?: 'api' | 'preview';
  onSelectEvent?: (eventId: string) => void;
  onNavigate?: (view: 'investigation' | 'controller' | 'dashboard') => void;
}

function graphNodeLabel(graph: InvestigationGraph, id: string): string {
  return graph.nodes.find((node) => node.id === id)?.label ?? id;
}

/**
 * Screen 5 — Intelligence & Reporting (architecture §10.1, P3 report layout).
 *
 * Presents investigation summary claims with observed/inferred/predicted
 * separation, independent risk and confidence assessments, chronological event
 * provenance, correlation and structural graph links, bounded action
 * verification status, and sensor health metrics without inventing missing data.
 */
export function ReportsScreen({
  status = 'ready',
  errorMessage,
  investigation,
  summaryItems,
  attackContext,
  graph,
  events,
  sensors,
  risk,
  enrichment,
  executions = [],
  quarantinedCount,
  isSyntheticPreview = false,
  reportSource = isSyntheticPreview ? 'preview' : 'api',
  onSelectEvent,
  onNavigate,
}: ReportsScreenProps) {
  const correlationEdges = graph.edges.filter(
    (edge) => typeof edge.method === 'string' && typeof edge.confidence === 'number',
  );
  const structuralEdges = graph.edges.filter(
    (edge) => typeof edge.method !== 'string' || typeof edge.confidence !== 'number',
  );
  const strongCount = correlationEdges.filter((edge) => !isTimeWindowMethod(edge.method!)).length;
  const timeWindowCount = correlationEdges.filter((edge) =>
    isTimeWindowMethod(edge.method!),
  ).length;
  const degradedEvents = events.filter((event) => qualityFlagItems(event.quality).length > 0);

  const epistemicCounts: Record<EvidenceType, number> = {
    observed: events.filter((e) => e.evidenceType === 'observed').length,
    inferred: events.filter((e) => e.evidenceType === 'inferred').length,
    predicted: events.filter((e) => e.evidenceType === 'predicted').length,
  };

  const eventTags = events.flatMap((event) => {
    const rawTags = Array.isArray(event.data.tags)
      ? event.data.tags.filter((tag): tag is string => typeof tag === 'string' && tag.length > 0)
      : [];
    return rawTags.map((tag) => ({
      tag,
      eventId: event.id,
      sensor: event.source.sensor,
      evidenceType: event.evidenceType,
    }));
  });

  const handleExportJson = () => {
    triggerFileDownload(
      `phantom-report-${investigation.id}.json`,
      JSON.stringify(
        {
          report_origin: reportSource === 'api' ? 'phantom_api_reports' : 'synthetic_preview',
          synthetic_preview: isSyntheticPreview,
          investigation,
          epistemic_counts: epistemicCounts,
          risk_assessment: risk,
          summary_claims: summaryItems,
          events: events.map((event) => ({
            id: event.id,
            timestamp: event.timestamp,
            source_time_raw: event.sourceTimeRaw,
            sensor: event.source,
            event_type: event.eventType,
            evidence_type: event.evidenceType,
            provenance: event.provenance,
            quality: event.quality ?? null,
          })),
          graph_edges: graph.edges,
          controller_executions: executions,
          sensors,
          quarantined_inputs: quarantinedCount,
        },
        null,
        2,
      ),
      'application/json',
    );
  };

  const handleExportMarkdown = () => {
    const markdown = formatReportMarkdown({
      investigation,
      summaryItems,
      attackContext,
      graph,
      events,
      sensors,
      risk,
      enrichment,
      quarantinedCount,
    });
    triggerFileDownload(
      `phantom-report-${investigation.id}.md`,
      markdown,
      'text/markdown;charset=utf-8',
    );
  };

  return (
    <div className="flex min-w-0 flex-col gap-3" data-testid="reports-screen">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
            Intelligence &amp; reporting
          </p>
          <h1 className="text-xl font-semibold tracking-tight">{investigation.title}</h1>
          <p className="text-text-muted mt-0.5 text-xs">
            Case <span className="font-mono">{investigation.id}</span> · status{' '}
            <span className="font-medium uppercase">{investigation.status}</span> · opened{' '}
            {formatDateTime(investigation.createdAt)} · updated{' '}
            {formatDateTime(investigation.updatedAt)} ·{' '}
            {reportSource === 'api'
              ? 'Grounded report from /api/v1/reports'
              : 'Synthetic preview fixture report'}
          </p>
        </div>

        <div className="no-print flex flex-wrap items-center gap-2">
          {onNavigate ? (
            <button
              type="button"
              className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs font-medium"
              onClick={() => onNavigate('investigation')}
            >
              Open workspace
            </button>
          ) : null}
          <button
            type="button"
            className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs"
            onClick={handleExportMarkdown}
          >
            Export Markdown
          </button>
          <button
            type="button"
            className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs"
            onClick={handleExportJson}
          >
            Export JSON
          </button>
          <button
            type="button"
            className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs"
            onClick={() => window.print()}
          >
            Print report
          </button>
          {isSyntheticPreview ? (
            <span className="border-border-subtle bg-surface-raised text-text-muted rounded border border-dashed px-2.5 py-1 text-[0.6875rem]">
              Synthetic preview fixture · not exported operational report
            </span>
          ) : null}
        </div>
      </header>

      {status === 'loading' ? (
        <Panel title="Loading report" headingId="rep-loading-heading">
          <LoadingState label="Assembling investigation report" />
        </Panel>
      ) : status === 'error' ? (
        <Panel title="Report unavailable" headingId="rep-error-heading">
          <div role="alert" className="text-xs">
            <p className="font-medium">Unable to load investigation report data.</p>
            <p className="text-text-muted mt-1">
              {errorMessage ?? 'Required investigation evidence or assessment failed to load.'}
            </p>
          </div>
        </Panel>
      ) : (
        <>
          <section
            aria-label="Evidence composition summary"
            className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4"
          >
            <div className="border-border-subtle bg-surface-raised rounded-md border p-2.5 text-xs">
              <EvidenceBadge kind="observed" />
              <p className="mt-1.5 text-xl font-semibold tabular-nums">
                {epistemicCounts.observed}
              </p>
              <p className="text-text-muted text-[0.6875rem]">Direct sensor observations</p>
            </div>
            <div className="border-border-subtle bg-surface-raised rounded-md border p-2.5 text-xs">
              <EvidenceBadge kind="inferred" />
              <p className="mt-1.5 text-xl font-semibold tabular-nums">
                {epistemicCounts.inferred}
              </p>
              <p className="text-text-muted text-[0.6875rem]">Rule-derived detections</p>
            </div>
            <div className="border-evidence-predicted bg-surface-raised rounded-md border border-dashed p-2.5 text-xs">
              <EvidenceBadge kind="predicted" />
              <p className="mt-1.5 text-xl font-semibold tabular-nums">
                {epistemicCounts.predicted}
              </p>
              <p className="text-evidence-predicted text-[0.6875rem] italic">
                Model output — never counted as observed fact
              </p>
            </div>
            <div className="border-border-subtle bg-surface-raised rounded-md border p-2.5 text-xs">
              <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
                Verified controller actions
              </p>
              <p className="mt-1.5 text-xl font-semibold tabular-nums">
                {executions.filter((e) => e.status === 'success').length} / {executions.length}
              </p>
              <p className="text-text-muted text-[0.6875rem]">
                Success reported only after post-action verification
              </p>
            </div>
          </section>

          <div className="grid gap-3 lg:grid-cols-3">
            <Panel
              title="Evidence-grounded summary"
              headingId="rep-summary-heading"
              className="lg:col-span-2"
            >
              {summaryItems.length === 0 ? (
                <EmptyState title="No summary items">
                  Investigation summary claims appear only with supporting evidence IDs.
                </EmptyState>
              ) : (
                <ul className="flex flex-col gap-2">
                  {summaryItems.map((item) => (
                    <li
                      key={item.id}
                      className={[
                        'rounded-md border p-3 text-xs',
                        item.evidenceKind === 'predicted'
                          ? 'border-evidence-predicted border-dashed'
                          : 'border-border-subtle',
                      ].join(' ')}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <EvidenceBadge kind={item.evidenceKind} />
                        <span className="text-text-muted font-mono text-[0.6875rem]">
                          Supporting:{' '}
                          {item.supportingEventIds.map((eventId, index) => (
                            <span key={eventId}>
                              {index > 0 ? ', ' : null}
                              {onSelectEvent ? (
                                <button
                                  type="button"
                                  className="hover:text-text underline underline-offset-2"
                                  onClick={() => onSelectEvent(eventId)}
                                >
                                  {eventId}
                                </button>
                              ) : (
                                eventId
                              )}
                            </span>
                          ))}
                        </span>
                      </div>
                      <p className="mt-1.5 text-sm">{item.claim}</p>
                      {item.note ? (
                        <p
                          className={[
                            'mt-1 text-[0.6875rem]',
                            item.evidenceKind === 'predicted'
                              ? 'text-evidence-predicted italic'
                              : 'text-text-muted',
                          ].join(' ')}
                        >
                          {item.note}
                        </p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel title="Risk & confidence assessment" headingId="rep-risk-heading">
              <div className="flex flex-col gap-4">
                <RiskPanel
                  score={risk?.score ?? null}
                  level={risk?.level ?? null}
                  rules={risk?.rules ?? []}
                  assessedAt={risk?.assessedAt}
                  rulesVersion={risk?.rulesVersion}
                  onSelectEvidence={onSelectEvent}
                />
                <div className="border-border-subtle border-t pt-3">
                  <ConfidenceIndicator
                    value={risk?.confidence ?? null}
                    tier={risk?.confidenceTier ?? null}
                    factors={risk?.confidenceFactors}
                    headingId="rep-confidence-heading"
                  />
                </div>
                {enrichment ? <EnrichmentNote {...enrichment} /> : null}
              </div>
            </Panel>
          </div>

          <Panel
            title="Timeline of relevant events & provenance"
            headingId="rep-timeline-heading"
            action={
              <span className="text-text-muted text-[0.6875rem]">
                {events.length} ordered event{events.length === 1 ? '' : 's'}
              </span>
            }
          >
            {events.length === 0 ? (
              <EmptyState title="No events recorded">
                No observed, inferred or predicted events are attached to this investigation yet.
              </EmptyState>
            ) : (
              <>
                <ol
                  className="flex flex-col gap-2 md:hidden"
                  aria-label="Investigation event timeline summary"
                >
                  {events.map((event) => {
                    const command = eventCommand(event);
                    const flags = qualityFlagItems(event.quality);
                    const predicted = event.evidenceType === 'predicted';
                    return (
                      <li
                        key={event.id}
                        className={[
                          'flex flex-col gap-1.5 rounded-md border p-2.5 text-xs',
                          predicted
                            ? 'border-evidence-predicted border-dashed'
                            : 'border-border-subtle',
                        ].join(' ')}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono" title={formatDateTime(event.timestamp)}>
                            {formatClock(event.timestamp)}
                          </span>
                          <EvidenceBadge kind={event.evidenceType} />
                        </div>
                        <p className="font-medium">
                          {command ? 'Command received' : eventHeadline(event)}
                        </p>
                        {command ? (
                          <div className="bg-surface-inset rounded px-2 py-0.5">
                            <CommandText text={command} />
                          </div>
                        ) : null}
                        {predicted ? (
                          <p className="text-evidence-predicted text-[0.6875rem] italic">
                            Model output — not an observed fact.
                          </p>
                        ) : null}
                        <p className="text-text-muted text-[0.6875rem] break-all">
                          {SENSOR_LABELS[event.source.sensor]} ({event.source.sensorId}) ·{' '}
                          {event.provenance.sourceFile
                            ? `${event.provenance.sourceFile}${
                                event.provenance.sourceOffset === undefined
                                  ? ''
                                  : `:${event.provenance.sourceOffset}`
                              }`
                            : event.provenance.rawEventRef}
                        </p>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-[0.6875rem]">
                          {onSelectEvent ? (
                            <button
                              type="button"
                              className="text-text-muted hover:text-text font-mono underline underline-offset-2"
                              onClick={() => onSelectEvent(event.id)}
                            >
                              {event.id}
                            </button>
                          ) : (
                            <span className="text-text-muted font-mono">{event.id}</span>
                          )}
                          {flags.length > 0 ? <QualityFlag flags={flags} /> : null}
                        </div>
                      </li>
                    );
                  })}
                </ol>

                <div className="hidden overflow-x-auto md:block">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-border-subtle text-text-muted border-b">
                        <th className="py-1.5 pr-3 font-semibold">Time (UTC)</th>
                        <th className="py-1.5 pr-3 font-semibold">Evidence</th>
                        <th className="py-1.5 pr-3 font-semibold">Event / Claim</th>
                        <th className="py-1.5 pr-3 font-semibold">Source &amp; Provenance</th>
                        <th className="py-1.5 font-semibold">Quality</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.map((event) => {
                        const command = eventCommand(event);
                        const flags = qualityFlagItems(event.quality);
                        const predicted = event.evidenceType === 'predicted';
                        return (
                          <tr
                            key={event.id}
                            className={[
                              'border-b align-top last:border-b-0',
                              predicted
                                ? 'border-evidence-predicted border-dashed'
                                : 'border-border-subtle',
                            ].join(' ')}
                          >
                            <td className="py-2 pr-3 font-mono whitespace-nowrap">
                              <span title={formatDateTime(event.timestamp)}>
                                {formatClock(event.timestamp)}
                              </span>
                              <span className="text-text-muted block text-[0.6875rem]">
                                raw: {event.sourceTimeRaw}
                              </span>
                            </td>
                            <td className="py-2 pr-3">
                              <EvidenceBadge kind={event.evidenceType} />
                            </td>
                            <td className="py-2 pr-3">
                              <p className="font-medium">
                                {command ? 'Command received' : eventHeadline(event)}
                              </p>
                              {command ? (
                                <div className="bg-surface-inset mt-1 rounded px-2 py-0.5">
                                  <CommandText text={command} />
                                </div>
                              ) : null}
                              {predicted ? (
                                <p className="text-evidence-predicted mt-0.5 text-[0.6875rem] italic">
                                  Model output — not an observed fact.
                                </p>
                              ) : null}
                              <p className="text-text-muted mt-0.5 font-mono text-[0.6875rem]">
                                {onSelectEvent ? (
                                  <button
                                    type="button"
                                    className="hover:text-text underline underline-offset-2"
                                    onClick={() => onSelectEvent(event.id)}
                                  >
                                    {event.id}
                                  </button>
                                ) : (
                                  event.id
                                )}
                              </p>
                            </td>
                            <td className="py-2 pr-3 text-[0.6875rem]">
                              <p className="font-medium">
                                {SENSOR_LABELS[event.source.sensor]}{' '}
                                <span className="text-text-muted font-mono">
                                  ({event.source.sensorId})
                                </span>
                              </p>
                              <p className="text-text-muted font-mono">
                                ref {event.provenance.rawEventRef} · adapter{' '}
                                {event.provenance.adapterVersion}
                              </p>
                              <p className="text-text-muted font-mono">
                                {event.provenance.sourceFile
                                  ? `${event.provenance.sourceFile}${
                                      event.provenance.sourceOffset === undefined
                                        ? ''
                                        : `:${event.provenance.sourceOffset}`
                                    }`
                                  : 'File/offset not recorded'}
                              </p>
                            </td>
                            <td className="py-2">
                              {flags.length > 0 ? (
                                <QualityFlag flags={flags} />
                              ) : (
                                <span className="text-text-muted text-[0.6875rem]">No flags</span>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </Panel>

          <div className="grid gap-3 lg:grid-cols-2">
            <Panel title="Correlation quality & graph relationships" headingId="rep-corr-heading">
              <p className="text-text-muted mb-2 text-xs">
                Strong methods (<span className="font-mono">{strongCount}</span>) vs time-window
                matches (<span className="font-mono">{timeWindowCount}</span>) · structural &amp;
                policy links (<span className="font-mono">{structuralEdges.length}</span>).
              </p>
              {graph.edges.length === 0 ? (
                <EmptyState title="No graph relationships">
                  Correlation and structural graph links appear once events are linked.
                </EmptyState>
              ) : (
                <div className="flex flex-col gap-3">
                  {correlationEdges.length > 0 ? (
                    <ul className="flex flex-col gap-2" aria-label="Evidence links">
                      {correlationEdges.map((edge) => (
                        <li
                          key={edge.id}
                          className={[
                            'flex flex-col gap-1 rounded-md border p-2 text-xs',
                            edge.relation === 'PREDICTS'
                              ? 'border-evidence-predicted border-dashed'
                              : 'border-border-subtle',
                          ].join(' ')}
                        >
                          <p className="font-medium">
                            {graphNodeLabel(graph, edge.source)}{' '}
                            <span className="text-text-muted font-mono">
                              → {edge.relation.replace(/_/g, ' ')} →
                            </span>{' '}
                            {graphNodeLabel(graph, edge.target)}
                          </p>
                          <CorrelationBadge method={edge.method!} confidence={edge.confidence!} />
                          {edge.supportingEventIds.length > 0 ? (
                            <p className="text-text-muted font-mono text-[0.6875rem]">
                              Supporting: {edge.supportingEventIds.join(', ')}
                            </p>
                          ) : null}
                          {edge.limitations ? (
                            <p className="text-text-muted text-[0.6875rem]">{edge.limitations}</p>
                          ) : null}
                        </li>
                      ))}
                    </ul>
                  ) : null}

                  {structuralEdges.length > 0 ? (
                    <div>
                      <p className="text-text-muted mb-1 text-[0.6875rem] font-semibold uppercase">
                        Entity, sensor &amp; controller relationships
                      </p>
                      <ul className="flex flex-col gap-1 text-[0.6875rem]">
                        {structuralEdges.map((edge) => (
                          <li
                            key={edge.id}
                            className="border-border-subtle rounded border px-2 py-1"
                          >
                            <span>{graphNodeLabel(graph, edge.source)}</span>{' '}
                            <span className="text-text-muted font-mono">
                              → {edge.relation.replace(/_/g, ' ')} →
                            </span>{' '}
                            <span>{graphNodeLabel(graph, edge.target)}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </div>
              )}
            </Panel>

            <Panel title="Supported ATT&CK & sensor rule context" headingId="rep-attack-heading">
              {attackContext.length === 0 && eventTags.length === 0 ? (
                <EmptyState title="No ATT&CK context">
                  Only rule metadata or model predictions explicitly attached to events are shown.
                </EmptyState>
              ) : (
                <div className="flex flex-col gap-3">
                  {attackContext.length > 0 ? (
                    <ul className="flex flex-col gap-2">
                      {attackContext.map((item) => (
                        <li
                          key={item.tactic}
                          className={[
                            'rounded-md border p-2.5 text-xs',
                            item.evidenceKind === 'predicted'
                              ? 'border-evidence-predicted border-dashed'
                              : 'border-border-subtle',
                          ].join(' ')}
                        >
                          <EvidenceBadge kind={item.evidenceKind} />
                          <p className="mt-1.5 font-medium">{item.tactic}</p>
                          <p className="text-text-muted mt-0.5 text-[0.6875rem]">
                            Source: {item.source} · supporting:{' '}
                            <span className="font-mono">{item.supportingEventIds.join(', ')}</span>
                          </p>
                        </li>
                      ))}
                    </ul>
                  ) : null}

                  {eventTags.length > 0 ? (
                    <div>
                      <p className="text-text-muted mb-1 text-[0.6875rem] font-semibold uppercase">
                        Event-level sensor tags
                      </p>
                      <ul className="flex flex-wrap gap-1.5 text-[0.6875rem]">
                        {eventTags.map((entry) => (
                          <li
                            key={`${entry.eventId}-${entry.tag}`}
                            className="border-border-subtle rounded border px-1.5 py-0.5 font-mono"
                          >
                            {entry.tag} ({SENSOR_LABELS[entry.sensor]})
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </div>
              )}
            </Panel>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <Panel
              title="Actions & verification status"
              headingId="rep-actions-heading"
              action={
                onNavigate ? (
                  <button
                    type="button"
                    className="text-text-muted hover:text-text text-xs underline underline-offset-2"
                    onClick={() => onNavigate('controller')}
                  >
                    Open controller
                  </button>
                ) : null
              }
            >
              {executions.length === 0 ? (
                <EmptyState title="No controller actions recorded">
                  Allowlisted containment actions and post-execution verification status appear
                  here.
                </EmptyState>
              ) : (
                <ul className="flex flex-col gap-2">
                  {executions.map((exec) => (
                    <li
                      key={exec.id}
                      className="border-border-subtle flex flex-col gap-1.5 rounded-md border p-2.5 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono font-medium">{exec.actionSummary}</span>
                        <ActionStatus status={exec.status} verifiedAt={exec.finishedAt} />
                      </div>
                      <p className="text-text-muted font-mono text-[0.6875rem]">
                        {exec.id} · policy {exec.policyId} v{exec.policyVersion}
                      </p>
                      {exec.verificationResult ? (
                        <p className="text-text-muted text-[0.6875rem] break-words">
                          Verification:{' '}
                          <span className="text-text font-mono">
                            {exec.verificationResult.result}
                          </span>{' '}
                          <span className="font-mono break-all">
                            ({JSON.stringify(exec.verificationResult.detail)})
                          </span>
                        </p>
                      ) : (
                        <p className="text-text-muted text-[0.6875rem]">
                          Not verified — execution was rejected or did not complete verification.
                        </p>
                      )}
                      {exec.triggerEventIds.length > 0 ? (
                        <p className="text-text-muted font-mono text-[0.6875rem]">
                          Triggering evidence:{' '}
                          {exec.triggerEventIds.map((eventId, index) => (
                            <span key={eventId}>
                              {index > 0 ? ', ' : null}
                              {onSelectEvent ? (
                                <button
                                  type="button"
                                  className="hover:text-text underline underline-offset-2"
                                  onClick={() => onSelectEvent(eventId)}
                                >
                                  {eventId}
                                </button>
                              ) : (
                                eventId
                              )}
                            </span>
                          ))}
                        </p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel title="Sensor health & quality metrics" headingId="rep-metrics-heading">
              {sensors.length === 0 ? (
                <EmptyState title="No sensor metadata attached">
                  Sensor availability and quality flags appear once sensors report telemetry.
                </EmptyState>
              ) : (
                <ul className="flex flex-col gap-2">
                  {sensors.map((sensor) => (
                    <li
                      key={sensor.sensorId}
                      className="border-border-subtle flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-xs"
                    >
                      <div>
                        <span>
                          {SENSOR_LABELS[sensor.sensor]}{' '}
                          <span className="text-text-muted font-mono">{sensor.sensorId}</span>
                        </span>
                        <p className="text-text-muted text-[0.6875rem]">
                          {sensor.instanceName ?? 'Registered sensor'}
                          {sensor.adapterVersion
                            ? ` · adapter ${sensor.adapterVersion}`
                            : ''} ·{' '}
                          {sensor.lastSeen
                            ? `last seen ${formatDateTime(sensor.lastSeen)}`
                            : `status ${SENSOR_STATUS_LABELS[sensor.status].toLowerCase()}`}
                        </p>
                      </div>
                      <SensorHealthChip status={sensor.status} lastSeen={sensor.lastSeen} />
                    </li>
                  ))}
                </ul>
              )}
              <div className="border-border-subtle mt-3 border-t pt-2.5 text-xs">
                <p className="text-text-muted">
                  Degraded events flagged:{' '}
                  <span className="text-text font-mono">{degradedEvents.length}</span> · Quarantined
                  inputs: <span className="text-text font-mono">{quarantinedCount}</span>
                </p>
                {degradedEvents.length > 0 ? (
                  <div className="mt-2 flex flex-col gap-1.5">
                    {degradedEvents.map((event) => (
                      <div key={event.id} className="flex flex-wrap items-center gap-2">
                        <span className="text-text-muted font-mono text-[0.6875rem]">
                          {event.id}
                        </span>
                        <QualityFlag flags={qualityFlagItems(event.quality)} />
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
