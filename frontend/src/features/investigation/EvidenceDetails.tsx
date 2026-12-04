import type {
  Enrichment,
  GraphEdgeModel,
  InvestigationGraph,
  PhantomEvent,
} from '../../lib/types';
import {
  EVIDENCE_LABELS,
  SENSOR_LABELS,
  eventCommand,
  eventHeadline,
  formatDateTime,
  qualityFlagItems,
} from '../../lib/format';
import { CommandText } from '../../components/CommandText';
import { CorrelationBadge } from '../../components/CorrelationBadge';
import { EmptyState } from '../../components/EmptyState';
import { EnrichmentNote } from '../../components/EnrichmentNote';
import { EvidenceBadge } from '../../components/EvidenceBadge';
import { ProvenanceBlock } from '../../components/ProvenanceBlock';
import { QualityFlag } from '../../components/QualityFlag';

export interface EvidenceDetailsProps {
  events: PhantomEvent[];
  graph: InvestigationGraph;
  /** Enrichment for the selected event, if one was fetched. Context only. */
  enrichment?: Enrichment | null;
  selectedEventId?: string;
  selectedEdgeId?: string;
  onSelectEvent: (eventId: string) => void;
}

function nodeLabel(graph: InvestigationGraph, id: string): string {
  return graph.nodes.find((node) => node.id === id)?.label ?? id;
}

/**
 * Details for whatever is selected in the timeline or graph: the event with its
 * provenance, or a correlation link with its method, confidence and supporting
 * evidence.
 */
export function EvidenceDetails({
  events,
  graph,
  enrichment,
  selectedEventId,
  selectedEdgeId,
  onSelectEvent,
}: EvidenceDetailsProps) {
  const edge = selectedEdgeId ? graph.edges.find((candidate) => candidate.id === selectedEdgeId) : undefined;
  if (edge) {
    return <CorrelationDetails edge={edge} graph={graph} onSelectEvent={onSelectEvent} />;
  }

  const event = selectedEventId ? events.find((candidate) => candidate.id === selectedEventId) : undefined;
  if (!event) {
    return (
      <EmptyState title="Select an event">
        Choose an event in the timeline or an event node in the graph to see its evidence, provenance
        and related links.
      </EmptyState>
    );
  }

  const command = eventCommand(event);
  const relatedLinks = graph.edges.filter(
    (candidate) => candidate.source === event.id || candidate.target === event.id,
  );
  const flags = qualityFlagItems(event.quality);

  return (
    <div className="flex flex-col gap-4">
      <div>
        <p className="text-[0.6875rem] font-semibold tracking-wide text-text-muted uppercase">
          Selected evidence
        </p>
        <p className="mt-1 text-xs text-text-muted">{formatDateTime(event.timestamp)}</p>
        <h3 className="mt-1 text-base font-semibold">{eventHeadline(event)}</h3>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <EvidenceBadge kind={event.evidenceType} />
          <span className="text-xs text-text-muted">
            {SENSOR_LABELS[event.source.sensor]} · {event.source.sensorId}
          </span>
        </div>
        <p className="mt-2 text-xs text-text-muted">
          Evidence type: {EVIDENCE_LABELS[event.evidenceType]}.
        </p>
      </div>

      {command ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">Command</h3>
          <div className="rounded border border-border-subtle bg-surface-inset px-2 py-1.5">
            <CommandText text={command} />
          </div>
        </div>
      ) : null}

      {event.rule ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">
            Sensor claim
          </h3>
          <p className="text-xs">
            {SENSOR_LABELS[event.source.sensor]} rule:{' '}
            <span className="font-medium">{event.rule.name}</span>
            {event.rule.id ? <span className="font-mono text-text-muted"> ({event.rule.id})</span> : null}
          </p>
          <p className="mt-1 text-[0.6875rem] text-text-muted">
            The rule name is the rule author's interpretation. The underlying observation stays observed evidence.
          </p>
        </div>
      ) : null}

      {event.network ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">Network</h3>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <dt className="text-text-muted">Source</dt>
            <dd className="font-mono">
              {event.network.srcIp ?? 'not recorded'}
              {event.network.srcPort === undefined ? '' : `:${event.network.srcPort}`}
            </dd>
            <dt className="text-text-muted">Destination</dt>
            <dd className="font-mono">
              {event.network.dstIp ?? 'not recorded'}
              {event.network.dstPort === undefined ? '' : `:${event.network.dstPort}`}
            </dd>
            <dt className="text-text-muted">Protocol</dt>
            <dd className="font-mono">{event.network.proto ?? 'not recorded'}</dd>
            {event.network.communityId ? (
              <>
                <dt className="text-text-muted">Community ID</dt>
                <dd className="font-mono break-all">{event.network.communityId}</dd>
              </>
            ) : null}
          </dl>
        </div>
      ) : null}

      {flags.length > 0 ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">
            Evidence quality
          </h3>
          <QualityFlag flags={flags} />
        </div>
      ) : (
        <p className="text-[0.6875rem] text-text-muted">No quality flags reported for this event.</p>
      )}

      <div>
        <h3 className="mb-1.5 text-xs font-semibold tracking-wide text-text-muted uppercase">Provenance</h3>
        <ProvenanceBlock
          sensor={event.source.sensor}
          sensorId={event.source.sensorId}
          adapterVersion={event.provenance.adapterVersion}
          rawEventRef={event.provenance.rawEventRef}
          sourceFile={event.provenance.sourceFile}
          sourceOffset={event.provenance.sourceOffset}
        />
      </div>

      {relatedLinks.length > 0 ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">
            Linked evidence
          </h3>
          <ul className="flex flex-col gap-1.5">
            {relatedLinks.map((link) => {
              const otherId = link.source === event.id ? link.target : link.source;
              return (
                <li key={link.id} className="rounded border border-border-subtle px-2 py-1.5">
                  <p className="text-[0.6875rem] text-text-muted">
                    {link.relation.replace(/_/g, ' ')} · {nodeLabel(graph, otherId)}
                  </p>
                  {typeof link.method === 'string' && typeof link.confidence === 'number' ? (
                    <span className="mt-1 inline-block">
                      <CorrelationBadge method={link.method} confidence={link.confidence} />
                    </span>
                  ) : (
                    <p className="text-[0.6875rem] text-text-muted">No correlation method recorded.</p>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}

      {enrichment ? <EnrichmentNote {...enrichment} /> : null}
    </div>
  );
}

function CorrelationDetails({
  edge,
  graph,
  onSelectEvent,
}: {
  edge: GraphEdgeModel;
  graph: InvestigationGraph;
  onSelectEvent: (eventId: string) => void;
}) {
  return (
    <div className="flex flex-col gap-4">
      <div>
        <p className="text-[0.6875rem] font-semibold tracking-wide text-text-muted uppercase">
          Selected correlation
        </p>
        <h3 className="mt-1 text-base font-semibold">{edge.relation.replace(/_/g, ' ')}</h3>
        <p className="mt-1 text-xs text-text-muted">
          {nodeLabel(graph, edge.source)} → {nodeLabel(graph, edge.target)}
        </p>
      </div>

      {edge.method && typeof edge.confidence === 'number' ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">Method</h3>
          <CorrelationBadge method={edge.method} confidence={edge.confidence} />
        </div>
      ) : (
        <p className="text-xs text-text-muted">No correlation method or confidence recorded for this link.</p>
      )}

      {edge.limitations ? (
        <div>
          <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">Limitations</h3>
          <p className="text-xs text-text-muted">{edge.limitations}</p>
        </div>
      ) : null}

      <div>
        <h3 className="mb-1 text-xs font-semibold tracking-wide text-text-muted uppercase">
          Supporting evidence
        </h3>
        {edge.supportingEventIds.length === 0 ? (
          <p className="text-xs text-text-muted">No supporting event IDs were recorded for this link.</p>
        ) : (
          <ul className="flex flex-col gap-1">
            {edge.supportingEventIds.map((eventId) => {
              const known = graph.nodes.some((node) => node.id === eventId);
              return (
                <li key={eventId}>
                  {known ? (
                    <button
                      type="button"
                      className="font-mono text-xs underline underline-offset-2 hover:text-text"
                      onClick={() => onSelectEvent(eventId)}
                    >
                      {eventId}
                    </button>
                  ) : (
                    <span className="font-mono text-xs">{eventId}</span>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
