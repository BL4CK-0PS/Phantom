import type { Enrichment, GraphEdgeModel, InvestigationGraph, PhantomEvent } from '../../lib/types';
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
  onSelectEdge?: (edgeId: string) => void;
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
  onSelectEdge,
}: EvidenceDetailsProps) {
  const edge = selectedEdgeId
    ? graph.edges.find((candidate) => candidate.id === selectedEdgeId)
    : undefined;
  if (edge) {
    return <CorrelationDetails edge={edge} graph={graph} onSelectEvent={onSelectEvent} />;
  }

  const event = selectedEventId
    ? events.find((candidate) => candidate.id === selectedEventId)
    : undefined;
  if (!event) {
    return (
      <EmptyState title="Select an event">
        Choose an event in the timeline or an event node in the graph to see its evidence,
        provenance and related links.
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
      <div className="border-border-subtle border-b pb-3">
        <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
          Selected evidence
        </p>
        <p className="text-text-muted mt-1 font-mono text-[0.6875rem] tabular-nums">
          {formatDateTime(event.timestamp)}
        </p>
        <h3 className="mt-1 text-base leading-snug font-semibold">{eventHeadline(event)}</h3>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <EvidenceBadge kind={event.evidenceType} />
          <span className="border-border-subtle bg-surface-inset text-text-muted rounded border px-1.5 py-0.5 text-[0.6875rem]">
            {SENSOR_LABELS[event.source.sensor]} ·{' '}
            <span className="font-mono">{event.source.sensorId}</span>
          </span>
        </div>
        <p className="text-text-muted mt-2 text-xs">
          Evidence type: {EVIDENCE_LABELS[event.evidenceType]}.
        </p>
      </div>

      {command ? (
        <div>
          <h3 className="text-text-muted mb-1.5 text-xs font-semibold tracking-wide uppercase">
            Command
          </h3>
          <div className="border-border-subtle bg-surface-inset flex items-start gap-1.5 rounded-md border px-2.5 py-2">
            <span className="text-text-muted font-mono text-xs select-none" aria-hidden="true">
              $
            </span>
            <CommandText text={command} />
          </div>
        </div>
      ) : null}

      {event.rule ? (
        <div className="border-border-subtle bg-surface-inset/40 rounded-md border px-2.5 py-2">
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Sensor claim
          </h3>
          <p className="text-xs">
            {SENSOR_LABELS[event.source.sensor]} rule:{' '}
            <span className="font-medium">{event.rule.name}</span>
            {event.rule.id ? (
              <span className="text-text-muted font-mono"> ({event.rule.id})</span>
            ) : null}
          </p>
          <p className="text-text-muted mt-1 text-[0.6875rem]">
            The rule name is the rule author's interpretation. The underlying observation stays
            observed evidence.
          </p>
        </div>
      ) : null}

      {event.network ? (
        <div>
          <h3 className="text-text-muted mb-1.5 text-xs font-semibold tracking-wide uppercase">
            Network
          </h3>
          <dl className="border-border-subtle bg-surface-inset/50 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 rounded-md border px-2.5 py-2 text-xs">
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
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Evidence quality
          </h3>
          <QualityFlag flags={flags} />
        </div>
      ) : (
        <p className="text-text-muted text-[0.6875rem]">
          No quality flags reported for this event.
        </p>
      )}

      <div>
        <h3 className="text-text-muted mb-1.5 text-xs font-semibold tracking-wide uppercase">
          Provenance
        </h3>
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
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            {event.evidenceType === 'inferred' ? 'Supporting & linked evidence' : 'Linked evidence'}
          </h3>
          <ul className="flex flex-col gap-1.5">
            {relatedLinks.map((link) => {
              const otherId = link.source === event.id ? link.target : link.source;
              const otherIsEvent = events.some((candidate) => candidate.id === otherId);
              return (
                <li
                  key={link.id}
                  className="border-border-subtle bg-surface-inset/30 rounded-md border px-2.5 py-2"
                >
                  <p className="text-text-muted text-[0.6875rem]">
                    <span className="font-mono font-medium">
                      {link.relation.replace(/_/g, ' ')}
                    </span>{' '}
                    ·{' '}
                    {otherIsEvent ? (
                      <button
                        type="button"
                        className="text-text hover:text-focus cursor-pointer text-left underline underline-offset-2"
                        onClick={() => onSelectEvent(otherId)}
                      >
                        {nodeLabel(graph, otherId)}
                      </button>
                    ) : (
                      nodeLabel(graph, otherId)
                    )}
                  </p>
                  {typeof link.method === 'string' && typeof link.confidence === 'number' ? (
                    <div className="mt-1 flex flex-wrap items-center gap-2">
                      <CorrelationBadge method={link.method} confidence={link.confidence} />
                      {onSelectEdge ? (
                        <button
                          type="button"
                          className="text-text-muted hover:text-text text-[0.6875rem] underline underline-offset-2"
                          onClick={() => onSelectEdge(link.id)}
                        >
                          Inspect link
                        </button>
                      ) : null}
                    </div>
                  ) : (
                    <p className="text-text-muted text-[0.6875rem]">
                      No correlation method recorded.
                    </p>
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
        <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
          Selected correlation
        </p>
        <h3 className="mt-1 text-base font-semibold">{edge.relation.replace(/_/g, ' ')}</h3>
        <p className="text-text-muted mt-1 text-xs">
          {nodeLabel(graph, edge.source)} → {nodeLabel(graph, edge.target)}
        </p>
      </div>

      {edge.method && typeof edge.confidence === 'number' ? (
        <div>
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Method
          </h3>
          <CorrelationBadge method={edge.method} confidence={edge.confidence} />
        </div>
      ) : (
        <p className="text-text-muted text-xs">
          No correlation method or confidence recorded for this link.
        </p>
      )}

      {edge.limitations ? (
        <div>
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Limitations
          </h3>
          <p className="text-text-muted text-xs">{edge.limitations}</p>
        </div>
      ) : null}

      <div>
        <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
          Supporting evidence
        </h3>
        {edge.supportingEventIds.length === 0 ? (
          <p className="text-text-muted text-xs">
            No supporting event IDs were recorded for this link.
          </p>
        ) : (
          <ul className="flex flex-col gap-1">
            {edge.supportingEventIds.map((eventId) => {
              const known = graph.nodes.some((node) => node.id === eventId);
              return (
                <li key={eventId}>
                  {known ? (
                    <button
                      type="button"
                      className="hover:text-text font-mono text-xs underline underline-offset-2"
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
