import type {
  Enrichment,
  GraphEdgeModel,
  GraphNodeModel,
  InvestigationGraph,
  PcapRef,
  PhantomEvent,
} from '../../lib/types';
import { buildArkimeSessionUrl } from '../../lib/arkime';
import {
  ACTION_STATUS_LABELS,
  EVIDENCE_LABELS,
  NODE_KIND_LABELS,
  SENSOR_LABELS,
  SENSOR_STATUS_LABELS,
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
  /** Arkime PCAP reference for the selected event (`GET /events/{id}/pcap`). */
  pcapRef?: PcapRef | null;
  pcapLoading?: boolean;
  arkimeBaseUrl?: string;
  selectedEventId?: string;
  selectedNodeId?: string;
  selectedEdgeId?: string;
  onSelectEvent: (eventId: string) => void;
  onSelectNode?: (nodeId: string) => void;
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
  pcapRef,
  pcapLoading = false,
  arkimeBaseUrl = import.meta.env.VITE_ARKIME_BASE_URL,
  selectedEventId,
  selectedNodeId,
  selectedEdgeId,
  onSelectEvent,
  onSelectNode,
  onSelectEdge,
}: EvidenceDetailsProps) {
  const edge = selectedEdgeId
    ? graph.edges.find((candidate) => candidate.id === selectedEdgeId)
    : undefined;
  if (edge) {
    return <CorrelationDetails edge={edge} graph={graph} onSelectEvent={onSelectEvent} />;
  }

  const selectedGraphNode = selectedNodeId
    ? graph.nodes.find((candidate) => candidate.id === selectedNodeId)
    : undefined;
  if (selectedGraphNode && selectedGraphNode.kind !== 'event') {
    return (
      <NodeDetails
        node={selectedGraphNode}
        events={events}
        graph={graph}
        onSelectEvent={onSelectEvent}
        onSelectNode={onSelectNode}
        onSelectEdge={onSelectEdge}
      />
    );
  }

  const event = selectedEventId
    ? events.find((candidate) => candidate.id === selectedEventId)
    : undefined;
  if (!event) {
    return (
      <EmptyState title="Select an event">
        Choose an event in the timeline or any node or link in the graph to inspect its evidence,
        provenance and relationships.
      </EmptyState>
    );
  }

  const command = eventCommand(event);
  const relatedLinks = graph.edges.filter(
    (candidate) => candidate.source === event.id || candidate.target === event.id,
  );
  const flags = qualityFlagItems(event.quality);
  const tags = Array.isArray(event.data.tags)
    ? event.data.tags.filter((item): item is string => typeof item === 'string' && item.length > 0)
    : [];
  const containerName =
    typeof event.data.container_name === 'string'
      ? event.data.container_name
      : typeof event.data.containerName === 'string'
        ? event.data.containerName
        : undefined;

  return (
    <div className="flex flex-col gap-4">
      <div>
        <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
          Selected evidence
        </p>
        <p className="text-text-muted mt-1 text-xs">{formatDateTime(event.timestamp)}</p>
        <h3 className="mt-1 text-base font-semibold">{eventHeadline(event)}</h3>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <EvidenceBadge kind={event.evidenceType} />
          <span className="text-text-muted text-xs">
            {SENSOR_LABELS[event.source.sensor]} · {event.source.sensorId}
          </span>
        </div>
        <p className="text-text-muted mt-2 text-xs">
          Evidence type: {EVIDENCE_LABELS[event.evidenceType]}.
        </p>
      </div>

      {command ? (
        <div>
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Command
          </h3>
          <div className="border-border-subtle bg-surface-inset rounded border px-2 py-1.5">
            <CommandText text={command} />
          </div>
        </div>
      ) : null}

      {event.rule ? (
        <div>
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Sensor claim
          </h3>
          <p className="text-xs">
            {SENSOR_LABELS[event.source.sensor]} rule:{' '}
            <span className="font-medium">{event.rule.name}</span>
            {event.rule.id ? (
              <span className="text-text-muted font-mono"> ({event.rule.id})</span>
            ) : null}
            {event.rule.severity ? (
              <span className="border-border-subtle ml-2 rounded border px-1.5 py-0.5 font-mono text-[0.6875rem]">
                {event.rule.severity}
              </span>
            ) : null}
          </p>
          <p className="text-text-muted mt-1 text-[0.6875rem]">
            The rule name is the rule author&apos;s interpretation. The underlying observation stays
            observed evidence.
          </p>
        </div>
      ) : null}

      {tags.length > 0 ? (
        <div data-testid="sensor-rule-tags">
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Sensor &amp; rule tags
          </h3>
          <ul className="flex flex-wrap gap-1.5">
            {tags.map((tag) => (
              <li
                key={tag}
                className="border-border-subtle bg-surface-inset rounded border px-1.5 py-0.5 font-mono text-[0.6875rem]"
              >
                {tag}
              </li>
            ))}
          </ul>
          <p className="text-text-muted mt-1 text-[0.6875rem]">
            Attached by sensor rule metadata — not independent confirmation.
          </p>
        </div>
      ) : null}

      {event.process ? (
        <div data-testid="process-details">
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Process &amp; container
          </h3>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            {event.process.name ? (
              <>
                <dt className="text-text-muted">Process</dt>
                <dd className="font-mono">{event.process.name}</dd>
              </>
            ) : null}
            {event.process.pid === undefined ? null : (
              <>
                <dt className="text-text-muted">PID</dt>
                <dd className="font-mono tabular-nums">{event.process.pid}</dd>
              </>
            )}
            {event.process.exe ? (
              <>
                <dt className="text-text-muted">Executable</dt>
                <dd className="font-mono break-all">{event.process.exe}</dd>
              </>
            ) : null}
            {event.process.cmdline ? (
              <>
                <dt className="text-text-muted">Command line</dt>
                <dd className="bg-surface-inset rounded px-2 py-1">
                  <CommandText text={event.process.cmdline} />
                </dd>
              </>
            ) : null}
            {event.process.containerId || containerName ? (
              <>
                <dt className="text-text-muted">Container</dt>
                <dd className="font-mono break-all">
                  {containerName ? `${containerName} ` : ''}
                  {event.process.containerId ? `(${event.process.containerId})` : ''}
                </dd>
              </>
            ) : null}
          </dl>
        </div>
      ) : null}

      {event.network ? (
        <div>
          <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
            Network
          </h3>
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
          <ArkimePcapSection
            pcapRef={pcapRef}
            pcapLoading={pcapLoading}
            arkimeBaseUrl={arkimeBaseUrl}
          />
        </div>
      ) : null}

      <SensorSpecificDetails event={event} />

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
        <dl className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          <dt className="text-text-muted">Source time</dt>
          <dd className="font-mono break-all">{event.sourceTimeRaw}</dd>
          <dt className="text-text-muted">Ingested at</dt>
          <dd className="font-mono">{formatDateTime(event.ingestedAt)}</dd>
          {event.provenance.dedupKey ? (
            <>
              <dt className="text-text-muted">Dedup key</dt>
              <dd className="font-mono text-[0.6875rem] break-all">{event.provenance.dedupKey}</dd>
            </>
          ) : null}
        </dl>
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
                <li key={link.id} className="border-border-subtle rounded border px-2 py-1.5">
                  <p className="text-text-muted text-[0.6875rem]">
                    {link.relation.replace(/_/g, ' ')} ·{' '}
                    {otherIsEvent ? (
                      <button
                        type="button"
                        className="text-text hover:text-focus text-left underline underline-offset-2"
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

function ArkimePcapSection({
  pcapRef,
  pcapLoading,
  arkimeBaseUrl,
}: {
  pcapRef?: PcapRef | null;
  pcapLoading?: boolean;
  arkimeBaseUrl?: string;
}) {
  if (pcapLoading) {
    return (
      <p className="text-text-muted mt-2 text-[0.6875rem]">
        Checking packet capture reference…
      </p>
    );
  }
  if (pcapRef === undefined) return null;
  if (pcapRef === null) {
    return (
      <p className="text-text-muted mt-2 text-[0.6875rem]">
        No packet capture reference recorded for this event.
      </p>
    );
  }

  const arkimeUrl = buildArkimeSessionUrl(arkimeBaseUrl, pcapRef);

  return (
    <div
      className="border-border-subtle bg-surface-inset mt-2 rounded border p-2 text-[0.6875rem]"
      data-testid="arkime-pcap-section"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-text font-medium">Packet capture (Arkime)</span>
        {arkimeUrl ? (
          <a
            href={arkimeUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="text-focus font-medium underline underline-offset-2"
          >
            Open in Arkime
          </a>
        ) : (
          <span className="text-text-muted">Viewer URL not configured</span>
        )}
      </div>
      <p className="text-text-muted mt-1">
        Window: {formatDateTime(pcapRef.startTime)} – {formatDateTime(pcapRef.endTime)}
        {pcapRef.arkimeNode ? ` · node ${pcapRef.arkimeNode}` : ''}
      </p>
      <p className="text-text-muted mt-0.5 italic">
        Packets may not be available if capture was down or retention expired.
      </p>
    </div>
  );
}

function strField(data: Record<string, unknown>, key: string): string | undefined {
  const value = data[key];
  if (typeof value === 'string' && value.trim()) return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return undefined;
}

function SensorSpecificDetails({ event }: { event: PhantomEvent }) {
  const data = event.data;

  if (event.source.sensor === 'sysmon' || event.process) {
    const parentGuid = strField(data, 'parent_process_guid');
    const user = strField(data, 'user');
    const computer = strField(data, 'computer');
    const eventId = strField(data, 'event_id');
    return (
      <div data-testid="sensor-detail-sysmon">
        <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
          Process & Sysmon details
        </h3>
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          {eventId ? (
            <>
              <dt className="text-text-muted">Sysmon Event ID</dt>
              <dd className="font-mono">{eventId}</dd>
            </>
          ) : null}
          {computer ? (
            <>
              <dt className="text-text-muted">Host</dt>
              <dd className="font-mono">{computer}</dd>
            </>
          ) : null}
          {user ? (
            <>
              <dt className="text-text-muted">User</dt>
              <dd className="font-mono">{user}</dd>
            </>
          ) : null}
          {event.process?.pid !== undefined ? (
            <>
              <dt className="text-text-muted">PID</dt>
              <dd className="font-mono">{event.process.pid}</dd>
            </>
          ) : null}
          {event.process?.exe ? (
            <>
              <dt className="text-text-muted">Executable</dt>
              <dd className="font-mono break-all">{event.process.exe}</dd>
            </>
          ) : null}
          {event.process?.guid ? (
            <>
              <dt className="text-text-muted">ProcessGuid</dt>
              <dd className="font-mono break-all">{event.process.guid}</dd>
            </>
          ) : null}
          {parentGuid ? (
            <>
              <dt className="text-text-muted">ParentProcessGuid</dt>
              <dd className="font-mono break-all">{parentGuid}</dd>
            </>
          ) : null}
          {event.process?.containerId ? (
            <>
              <dt className="text-text-muted">Container</dt>
              <dd className="font-mono break-all">{event.process.containerId}</dd>
            </>
          ) : null}
        </dl>
        {event.process?.cmdline ? (
          <div className="border-border-subtle bg-surface-inset mt-1.5 rounded border px-2 py-1">
            <CommandText text={event.process.cmdline} />
          </div>
        ) : null}
      </div>
    );
  }

  if (event.source.sensor === 'zeek') {
    const zeekFields: Array<[string, string | undefined]> = [
      ['Zeek UID', strField(data, 'uid')],
      ['Protocol', strField(data, 'protocol')],
      ['Conn state', strField(data, 'conn_state')],
      ['Duration (s)', strField(data, 'duration')],
      ['Orig bytes', strField(data, 'orig_bytes')],
      ['Resp bytes', strField(data, 'resp_bytes')],
      ['DNS query', strField(data, 'query')],
      ['HTTP host', strField(data, 'host')],
      ['HTTP URI', strField(data, 'uri')],
      ['Status code', strField(data, 'status_code')],
      ['TLS SNI', strField(data, 'server_name')],
      ['SSH client', strField(data, 'client')],
      ['SSH auth attempts', strField(data, 'auth_attempts')],
      ['Notice note', strField(data, 'note')],
    ].filter((pair): pair is [string, string] => Boolean(pair[1]));
    const authSuccessHeuristic = data.auth_success;
    if (zeekFields.length === 0 && authSuccessHeuristic === undefined) return null;

    return (
      <div data-testid="sensor-detail-zeek">
        <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
          Zeek protocol details
        </h3>
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          {zeekFields.map(([label, value]) => (
            <div key={label} className="contents">
              <dt className="text-text-muted">{label}</dt>
              <dd className="font-mono break-all">{value}</dd>
            </div>
          ))}
          {authSuccessHeuristic !== undefined ? (
            <>
              <dt className="text-text-muted">SSH auth_success (heuristic)</dt>
              <dd className="font-mono">
                {String(authSuccessHeuristic)} — inferred from packet sizes, not an observed login
              </dd>
            </>
          ) : null}
        </dl>
      </div>
    );
  }

  if (event.source.sensor === 'blackspider') {
    const authResult = strField(data, 'auth_result');
    const username = strField(data, 'username');
    const tactic = strField(data, 'tactic');
    const probability = strField(data, 'probability');
    if (!event.sessionId && !event.commandId && !authResult && !tactic) return null;

    return (
      <div data-testid="sensor-detail-blackspider">
        <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
          BlackSpider session details
        </h3>
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
          {event.sessionId ? (
            <>
              <dt className="text-text-muted">Session ID</dt>
              <dd className="font-mono">{event.sessionId}</dd>
            </>
          ) : null}
          {event.commandId ? (
            <>
              <dt className="text-text-muted">Command ID</dt>
              <dd className="font-mono">{event.commandId}</dd>
            </>
          ) : null}
          {username ? (
            <>
              <dt className="text-text-muted">Username</dt>
              <dd className="font-mono">{username}</dd>
            </>
          ) : null}
          {authResult ? (
            <>
              <dt className="text-text-muted">Auth result</dt>
              <dd className="font-mono">{authResult}</dd>
            </>
          ) : null}
          {tactic ? (
            <>
              <dt className="text-text-muted">Predicted tactic</dt>
              <dd className="font-mono">
                {tactic}
                {probability ? ` (p=${probability})` : ''}
              </dd>
            </>
          ) : null}
        </dl>
      </div>
    );
  }

  return null;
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

function NodeDetails({
  node,
  events,
  graph,
  onSelectEvent,
  onSelectNode,
  onSelectEdge,
}: {
  node: GraphNodeModel;
  events: PhantomEvent[];
  graph: InvestigationGraph;
  onSelectEvent: (eventId: string) => void;
  onSelectNode?: (nodeId: string) => void;
  onSelectEdge?: (edgeId: string) => void;
}) {
  const connectedEdges = graph.edges.filter(
    (candidate) => candidate.source === node.id || candidate.target === node.id,
  );

  return (
    <div className="flex flex-col gap-4" data-testid="node-details">
      <div>
        <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
          Selected {NODE_KIND_LABELS[node.kind]}
        </p>
        <h3 className="mt-1 text-base font-semibold">{node.label}</h3>
        <p className="text-text-muted mt-0.5 font-mono text-[0.6875rem]">{node.id}</p>
        {node.detail ? <p className="text-text-muted mt-1 text-xs">{node.detail}</p> : null}
        {node.status ? (
          <p className="mt-1 text-xs">
            <span className="text-text-muted">Sensor status: </span>
            {SENSOR_STATUS_LABELS[node.status]}
          </p>
        ) : null}
        {node.actionStatus ? (
          <p className="mt-1 text-xs">
            <span className="text-text-muted">Action status: </span>
            {ACTION_STATUS_LABELS[node.actionStatus]}
          </p>
        ) : null}
      </div>

      <div>
        <h3 className="text-text-muted mb-1 text-xs font-semibold tracking-wide uppercase">
          Connected graph items ({connectedEdges.length})
        </h3>
        {connectedEdges.length === 0 ? (
          <p className="text-text-muted text-xs">No connected links recorded for this node.</p>
        ) : (
          <ul className="flex flex-col gap-1.5">
            {connectedEdges.map((link) => {
              const otherId = link.source === node.id ? link.target : link.source;
              const otherIsEvent = events.some((candidate) => candidate.id === otherId);
              return (
                <li
                  key={link.id}
                  className="border-border-subtle rounded border px-2 py-1.5 text-xs"
                >
                  <p className="text-text-muted text-[0.6875rem]">
                    {link.relation.replace(/_/g, ' ')}
                  </p>
                  <div className="mt-0.5 flex flex-wrap items-center gap-2">
                    {otherIsEvent ? (
                      <button
                        type="button"
                        className="text-text hover:text-focus text-left font-medium underline underline-offset-2"
                        onClick={() => onSelectEvent(otherId)}
                      >
                        {nodeLabel(graph, otherId)}
                      </button>
                    ) : onSelectNode ? (
                      <button
                        type="button"
                        className="text-text hover:text-focus text-left font-medium underline underline-offset-2"
                        onClick={() => onSelectNode(otherId)}
                      >
                        {nodeLabel(graph, otherId)}
                      </button>
                    ) : (
                      <span className="font-medium">{nodeLabel(graph, otherId)}</span>
                    )}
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
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}
