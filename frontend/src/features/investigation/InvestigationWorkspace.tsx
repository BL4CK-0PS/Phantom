import type {
  Enrichment,
  Investigation,
  InvestigationGraph,
  PhantomEvent,
  RiskAssessment,
  SensorHealth,
} from '../../lib/types';
import { SENSOR_LABELS, formatDateTime } from '../../lib/format';
import { ConfidenceIndicator } from '../../components/ConfidenceIndicator';
import { EmptyState } from '../../components/EmptyState';
import { LoadingState } from '../../components/LoadingState';
import { Panel } from '../../components/Panel';
import { RiskPanel } from '../../components/RiskPanel';
import { SensorHealthChip } from '../../components/SensorHealthChip';
import { EvidenceDetails } from './EvidenceDetails';
import { EventTimeline } from './EventTimeline';
import { EvidenceGraph } from './graph/EvidenceGraph';

export type WorkspaceStatus = 'ready' | 'loading' | 'empty';

export interface InvestigationWorkspaceProps {
  status: WorkspaceStatus;
  investigation?: Investigation | null;
  /** Timeline order as supplied by `GET /investigations/{id}/evidence`. */
  events: PhantomEvent[];
  graph: InvestigationGraph;
  sensors: SensorHealth[];
  /** Latest assessment; risk and confidence are rendered separately. */
  risk?: RiskAssessment | null;
  /** Enrichment for the selected event, if fetched. Context only. */
  enrichment?: Enrichment | null;
  selectedEventId?: string;
  selectedEdgeId?: string;
  onSelectEvent: (eventId: string) => void;
  onSelectEdge: (edgeId: string) => void;
}

const EMPTY_GRAPH: InvestigationGraph = { nodes: [], edges: [] };

/**
 * The investigation workspace: timeline, evidence graph and details.
 *
 * Selection is controlled by the caller so the URL can remain the single source
 * of truth (frontend guide, "Shared selection"). This component owns no data
 * fetching and computes no risk, confidence or correlation.
 */
export function InvestigationWorkspace({
  status,
  investigation,
  events,
  graph,
  sensors,
  risk,
  enrichment,
  selectedEventId,
  selectedEdgeId,
  onSelectEvent,
  onSelectEdge,
}: InvestigationWorkspaceProps) {
  const loading = status === 'loading';

  return (
    <div className="flex h-full min-h-0 flex-col gap-3">
      <header className="workspace-panel border-border-subtle bg-surface-raised flex flex-col gap-3 rounded-lg border px-4 py-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
                Investigation workspace
              </p>
              {investigation ? (
                <span className="border-border-subtle bg-surface-inset text-text inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[0.6875rem] font-medium">
                  <span
                    aria-hidden="true"
                    className={`h-1.5 w-1.5 rounded-full ${
                      investigation.status === 'open' ? 'bg-evidence-observed' : 'bg-text-muted'
                    }`}
                  />
                  <span className="text-text-muted">Status:</span>
                  {investigation.status === 'open' ? 'Open' : 'Closed'}
                </span>
              ) : null}
            </div>
            <h1 className="mt-1 text-lg font-semibold tracking-tight sm:text-xl">
              {loading
                ? 'Loading investigation…'
                : (investigation?.title ?? 'No investigation selected')}
            </h1>
            {loading ? (
              <p className="text-text-muted mt-0.5 text-xs">Waiting for investigation data.</p>
            ) : investigation ? (
              <p className="text-text-muted mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                <span className="bg-surface-inset rounded px-1.5 py-0.5 font-mono text-[0.6875rem]">
                  {investigation.id}
                </span>
                <span aria-hidden="true">·</span>
                <span>Updated {formatDateTime(investigation.updatedAt)}</span>
              </p>
            ) : (
              <p className="text-text-muted mt-0.5 text-xs">
                Open an investigation to see its timeline, evidence graph and provenance.
              </p>
            )}
          </div>

          {sensors.length > 0 ? (
            <ul className="flex flex-wrap items-center gap-2" aria-label="Sensor health">
              {sensors.map((sensor) => (
                <li
                  key={sensor.sensorId}
                  className="border-border-subtle bg-surface-inset/50 flex items-center gap-2 rounded-md border px-2 py-1"
                >
                  <span className="text-text text-[0.6875rem] font-medium">
                    {SENSOR_LABELS[sensor.sensor]}{' '}
                    <span className="text-text-muted font-mono font-normal">{sensor.sensorId}</span>
                  </span>
                  <SensorHealthChip status={sensor.status} lastSeen={sensor.lastSeen} />
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      </header>

      <div className="grid min-h-0 flex-1 gap-3 overflow-y-auto pb-1 lg:grid-cols-[minmax(17rem,20rem)_minmax(24rem,1fr)_minmax(20rem,23rem)] lg:overflow-hidden">
        <Panel
          title="Timeline"
          headingId="timeline-heading"
          scroll
          className="max-h-[26rem] lg:max-h-none"
          action={
            <span className="text-text-muted text-[0.6875rem]">
              {loading ? 'Loading' : `${events.length} event${events.length === 1 ? '' : 's'}`}
            </span>
          }
        >
          {loading ? (
            <LoadingState label="Loading investigation timeline" />
          ) : status === 'empty' ? (
            <EmptyState title="Empty investigation">
              This investigation has no events yet. Evidence appears here once a sensor event is
              associated.
            </EmptyState>
          ) : (
            <EventTimeline
              events={events}
              selectedEventId={selectedEventId}
              onSelectEvent={onSelectEvent}
            />
          )}
        </Panel>

        <Panel
          title="Evidence graph"
          headingId="graph-heading"
          className="h-[26rem] lg:h-auto"
          action={
            <span className="text-text-muted text-[0.6875rem]">
              Shapes and labels identify nodes
            </span>
          }
        >
          {loading ? (
            <LoadingState label="Loading evidence graph" />
          ) : status === 'empty' ? (
            <EmptyState title="Nothing linked yet">
              The graph is built from evidence links. An empty investigation has nothing to draw.
            </EmptyState>
          ) : (
            <EvidenceGraph
              graph={graph.nodes.length > 0 ? graph : EMPTY_GRAPH}
              selectedEventId={selectedEventId}
              selectedEdgeId={selectedEdgeId}
              onSelectEvent={onSelectEvent}
              onSelectEdge={onSelectEdge}
            />
          )}
        </Panel>

        <div className="flex min-h-0 flex-col gap-3">
          <Panel title="Risk and confidence" headingId="assessment-heading">
            {loading ? (
              <LoadingState label="Loading risk and confidence" />
            ) : (
              <>
                <p className="text-text-muted mb-3 text-[0.6875rem]">
                  Two separate measurements: risk is the significance of the supported behaviour;
                  confidence is the strength and completeness of the evidence behind it.
                </p>
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-1">
                  <RiskPanel
                    score={risk?.score ?? null}
                    level={risk?.level ?? null}
                    rules={risk?.rules ?? []}
                    assessedAt={risk?.assessedAt}
                    rulesVersion={risk?.rulesVersion}
                    onSelectEvidence={onSelectEvent}
                  />
                  <ConfidenceIndicator
                    value={risk?.confidence ?? null}
                    tier={risk?.confidenceTier ?? null}
                    factors={risk?.confidenceFactors}
                  />
                </div>
              </>
            )}
          </Panel>

          <Panel
            title="Evidence details"
            headingId="details-heading"
            scroll
            className="max-h-[32rem] min-h-[18rem] flex-1 lg:max-h-none"
          >
            {loading ? (
              <LoadingState label="Loading evidence details" />
            ) : (
              <EvidenceDetails
                events={events}
                graph={graph}
                enrichment={enrichment}
                selectedEventId={selectedEventId}
                selectedEdgeId={selectedEdgeId}
                onSelectEvent={onSelectEvent}
                onSelectEdge={onSelectEdge}
              />
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
