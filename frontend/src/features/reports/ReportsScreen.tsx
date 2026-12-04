import type {
  Enrichment,
  Investigation,
  InvestigationGraph,
  PhantomEvent,
  RiskAssessment,
  SensorHealth,
} from '../../lib/types';
import {
  SENSOR_LABELS,
  formatDateTime,
  isTimeWindowMethod,
  qualityFlagItems,
} from '../../lib/format';
import type { AttackContextItem, ReportSummaryItem } from '../preview/previewScreens';
import { ConfidenceIndicator } from '../../components/ConfidenceIndicator';
import { CorrelationBadge } from '../../components/CorrelationBadge';
import { EmptyState } from '../../components/EmptyState';
import { EnrichmentNote } from '../../components/EnrichmentNote';
import { EvidenceBadge } from '../../components/EvidenceBadge';
import { Panel } from '../../components/Panel';
import { QualityFlag } from '../../components/QualityFlag';
import { RiskPanel } from '../../components/RiskPanel';
import { SensorHealthChip } from '../../components/SensorHealthChip';

export interface ReportsScreenProps {
  investigation: Investigation;
  summaryItems: ReportSummaryItem[];
  attackContext: AttackContextItem[];
  graph: InvestigationGraph;
  events: PhantomEvent[];
  sensors: SensorHealth[];
  risk: RiskAssessment | null;
  enrichment: Enrichment | null;
  quarantinedCount: number;
  isSyntheticPreview?: boolean;
  onSelectEvent?: (eventId: string) => void;
}

/**
 * Screen 5 — Intelligence & Reporting (architecture §10.1).
 *
 * Shows evidence-grounded summaries (observed vs inferred vs predicted),
 * investigation report metadata, supported ATT&CK context, correlation quality
 * and sensor health metrics.
 */
export function ReportsScreen({
  investigation,
  summaryItems,
  attackContext,
  graph,
  events,
  sensors,
  risk,
  enrichment,
  quarantinedCount,
  isSyntheticPreview = false,
  onSelectEvent,
}: ReportsScreenProps) {
  const correlationEdges = graph.edges.filter(
    (edge) => typeof edge.method === 'string' && typeof edge.confidence === 'number',
  );
  const strongCount = correlationEdges.filter((edge) => !isTimeWindowMethod(edge.method!)).length;
  const timeWindowCount = correlationEdges.filter((edge) =>
    isTimeWindowMethod(edge.method!),
  ).length;
  const degradedEvents = events.filter((event) => qualityFlagItems(event.quality).length > 0);

  return (
    <div className="flex flex-col gap-3" data-testid="reports-screen">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
            Intelligence & reporting
          </p>
          <h1 className="text-xl font-semibold tracking-tight">{investigation.title}</h1>
          <p className="text-text-muted mt-0.5 text-xs">
            Report draft for <span className="font-mono">{investigation.id}</span> · updated{' '}
            {formatDateTime(investigation.updatedAt)} (`GET /reports` backend endpoint is planned /
            501).
          </p>
        </div>
        {isSyntheticPreview ? (
          <span className="border-border-subtle bg-surface-raised text-text-muted rounded border border-dashed px-2.5 py-1 text-[0.6875rem]">
            Synthetic preview fixture · not exported operational report
          </span>
        ) : null}
      </header>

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

      <div className="grid gap-3 lg:grid-cols-3">
        <Panel title="Supported ATT&CK context" headingId="rep-attack-heading">
          {attackContext.length === 0 ? (
            <EmptyState title="No ATT&CK context">
              Only rule metadata or model predictions explicitly attached to events are shown.
            </EmptyState>
          ) : (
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
                  <p className="text-text-muted mt-0.5 text-[0.6875rem]">Source: {item.source}</p>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Correlation quality" headingId="rep-corr-heading">
          <p className="text-text-muted mb-2 text-xs">
            Strong methods (<span className="font-mono">{strongCount}</span>) vs time-window matches
            (<span className="font-mono">{timeWindowCount}</span>).
          </p>
          {correlationEdges.length === 0 ? (
            <EmptyState title="No correlation links">
              Correlation quality metrics appear once events are linked.
            </EmptyState>
          ) : (
            <ul className="flex flex-col gap-2">
              {correlationEdges.map((edge) => (
                <li
                  key={edge.id}
                  className="border-border-subtle flex flex-col gap-1 rounded-md border p-2 text-xs"
                >
                  <CorrelationBadge method={edge.method!} confidence={edge.confidence!} />
                  {edge.limitations ? (
                    <p className="text-text-muted text-[0.6875rem]">{edge.limitations}</p>
                  ) : null}
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel title="Sensor health & quality metrics" headingId="rep-metrics-heading">
          <ul className="flex flex-col gap-2">
            {sensors.map((sensor) => (
              <li
                key={sensor.sensorId}
                className="border-border-subtle flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-xs"
              >
                <span>
                  {SENSOR_LABELS[sensor.sensor]}{' '}
                  <span className="text-text-muted font-mono">{sensor.sensorId}</span>
                </span>
                <SensorHealthChip status={sensor.status} lastSeen={sensor.lastSeen} />
              </li>
            ))}
          </ul>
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
                    <span className="text-text-muted font-mono text-[0.6875rem]">{event.id}</span>
                    <QualityFlag flags={qualityFlagItems(event.quality)} />
                  </div>
                ))}
              </div>
            ) : null}
          </div>
        </Panel>
      </div>
    </div>
  );
}
