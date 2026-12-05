/**
 * PREVIEW FIXTURE — not API data.
 *
 * A hand-written scenario used by the component gallery, the preview workspace
 * and the tests. It follows docs/reference/event-schema.md and uses only
 * documentation address ranges (192.0.2.0/24, 198.51.100.0/24).
 *
 * Replace this with `src/api/` query hooks once `phantom-api` is live; nothing
 * outside the preview shell and tests should import it.
 */
import type {
  Enrichment,
  EvidenceLink,
  GraphNodeModel,
  Investigation,
  InvestigationGraph,
  PhantomEvent,
  RiskAssessment,
  SensorHealth,
} from '../../../lib/types';
import { eventHeadline, formatClock } from '../../../lib/format';

const SESSION_ID = '1a22ae6fdd5-4d68';
const ADDRESS_EGRESS = '198.51.100.7';

type EventSeed = Omit<
  PhantomEvent,
  'schemaVersion' | 'sourceTimeRaw' | 'ingestedAt' | 'provenance'
> & {
  provenance?: Partial<PhantomEvent['provenance']>;
};

function makeEvent(
  seed: EventSeed & { adapter?: string; file?: string; offset?: number; raw: string },
): PhantomEvent {
  const { raw, adapter = '0.1.0', file, offset, provenance, ...event } = seed;
  return {
    ...event,
    schemaVersion: '1.0',
    sourceTimeRaw: event.timestamp.replace('Z', '000Z'),
    ingestedAt: event.timestamp,
    provenance: {
      rawEventRef: raw,
      adapterVersion: adapter,
      sourceFile: file,
      sourceOffset: offset,
      dedupKey: `sha256:${raw}`,
      ...provenance,
    },
  };
}

export const previewEvents: PhantomEvent[] = [
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2A',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2A',
    timestamp: '2026-12-04T06:00:01.100Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'auth_attempt',
    evidenceType: 'observed',
    data: { auth_result: 'failed' },
    file: 'auth_events.jsonl',
    offset: 0,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2B',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2B',
    timestamp: '2026-12-04T06:00:04.200Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'auth_attempt',
    evidenceType: 'observed',
    sessionId: SESSION_ID,
    data: { auth_result: 'success' },
    file: 'auth_events.jsonl',
    offset: 412,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2C',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2C',
    timestamp: '2026-12-04T06:00:04.400Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'session_start',
    evidenceType: 'observed',
    sessionId: SESSION_ID,
    data: {},
    file: 'auth_events.jsonl',
    offset: 660,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2D',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2D',
    timestamp: '2026-12-04T06:00:06.000Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'command_observation',
    evidenceType: 'observed',
    sessionId: SESSION_ID,
    commandId: `${SESSION_ID}-c0001`,
    data: { command: 'whoami' },
    file: 'clean_events.jsonl',
    offset: 128,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2E',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2E',
    timestamp: '2026-12-04T06:00:09.500Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'command_observation',
    evidenceType: 'observed',
    sessionId: SESSION_ID,
    commandId: `${SESSION_ID}-c0002`,
    // Trailing newline is intentional: it exercises visible control characters.
    data: { command: 'cat /etc/shadow\n' },
    file: 'clean_events.jsonl',
    offset: 356,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2F',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2F',
    timestamp: '2026-12-04T06:00:09.800Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'behavior_detection',
    evidenceType: 'inferred',
    sessionId: SESSION_ID,
    rule: { id: 'BS-DET-004', name: 'Sensitive file read after credential access' },
    data: {},
    file: 'detections.jsonl',
    offset: 0,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2G',
    timestamp: '2026-12-04T06:00:12.000Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'network_attempt',
    evidenceType: 'observed',
    sessionId: SESSION_ID,
    commandId: `${SESSION_ID}-c0003`,
    network: { dstIp: ADDRESS_EGRESS, dstPort: 443, proto: 'tcp' },
    process: { pid: 205, name: 'curl', exe: '/usr/bin/curl' },
    data: { syscall: 'connect', outcome: 'timed_out' },
    quality: { trace_truncated: true, trace_status: 'partial' },
    file: 'network_attempts.jsonl',
    offset: 88,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2H',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2H',
    timestamp: '2026-12-04T06:00:12.050Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'firewall_block',
    evidenceType: 'observed',
    sessionId: SESSION_ID,
    network: { dstIp: ADDRESS_EGRESS, dstPort: 443, proto: 'tcp' },
    data: {},
    file: 'network_attempts.jsonl',
    offset: 512,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2J',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2J',
    timestamp: '2026-12-04T06:00:12.100Z',
    source: { sensor: 'suricata', sensorId: 'sr-01' },
    eventType: 'ids_alert',
    evidenceType: 'observed',
    network: {
      srcIp: '192.0.2.10',
      dstIp: ADDRESS_EGRESS,
      dstPort: 443,
      proto: 'tcp',
    },
    rule: {
      id: '2010935',
      name: 'ET POLICY Outbound TLS to uncommon destination',
      authorSource: 'ET Open',
    },
    data: {},
    quality: { capture_dropped: 12 },
    adapter: '0.1.0',
    file: 'eve.json',
    offset: 2048,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2K',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2K',
    timestamp: '2026-12-04T06:00:12.300Z',
    source: { sensor: 'zeek', sensorId: 'zk-01' },
    eventType: 'network_flow',
    evidenceType: 'observed',
    network: {
      srcIp: '192.0.2.10',
      dstIp: ADDRESS_EGRESS,
      dstPort: 443,
      proto: 'tcp',
      communityId: '1:Y2Q0YjM5ZjA5ZDEyMzQ1NmFiY2RlZg==',
    },
    data: {},
    adapter: '0.1.0',
    file: 'conn.log',
    offset: 0,
  }),
  makeEvent({
    id: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2M',
    raw: 'raw_01JQ8K3M4N5P6R7S8T9V0W1X2M',
    timestamp: '2026-12-04T06:00:13.000Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'tactic_prediction',
    evidenceType: 'predicted',
    sessionId: SESSION_ID,
    commandId: `${SESSION_ID}-c0002`,
    data: { command: 'cat /etc/shadow' },
    file: 'intent_output_log.jsonl',
    offset: 96,
  }),
];

const eventsById = new Map(previewEvents.map((event) => [event.id, event]));

function eventNode(id: string): GraphNodeModel {
  const event = eventsById.get(id);
  if (!event) throw new Error(`Fixture event ${id} is missing`);
  return {
    id,
    kind: 'event',
    label: eventHeadline(event),
    detail: formatClock(event.timestamp),
    timestamp: event.timestamp,
    evidenceType: event.evidenceType,
  };
}

const nodes: GraphNodeModel[] = [
  ...previewEvents.map((event) => eventNode(event.id)),
  {
    id: 'session_node',
    kind: 'session',
    label: `SSH session ${SESSION_ID}`,
    detail: 'BlackSpider session',
  },
  {
    id: 'asset_decoy',
    kind: 'asset',
    label: 'decoy-shell-01',
    detail: 'Synthetic decoy host',
  },
  { id: 'identity_ssh', kind: 'identity', label: 'Attacker SSH identity' },
  {
    id: 'inv_01JQ8K3M4N5P6R7S8T9V0W1X30',
    kind: 'investigation',
    label: 'Credential access & egress case',
    detail: 'Open investigation',
  },
  { id: 'sensor_bs_01', kind: 'sensor', label: 'BlackSpider bs-01', status: 'ok' },
  { id: 'sensor_sr_01', kind: 'sensor', label: 'Suricata sr-01', status: 'degraded' },
  { id: 'sensor_zk_01', kind: 'sensor', label: 'Zeek zk-01', status: 'ok' },
  {
    id: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P01',
    kind: 'policy',
    label: 'Isolate decoy on high risk egress',
  },
  {
    id: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E01',
    kind: 'action',
    label: 'apply_firewall_profile (isolate-host)',
    actionStatus: 'success',
  },
];

const links: EvidenceLink[] = [
  {
    id: 'lnk_auth_session',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2B',
    toKind: 'session',
    toId: 'session_node',
    relation: 'ASSOCIATED_WITH',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_session_asset',
    fromKind: 'session',
    fromId: 'session_node',
    toKind: 'asset',
    toId: 'asset_decoy',
    relation: 'INTERACTED_WITH',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_identity_session',
    fromKind: 'identity',
    fromId: 'identity_ssh',
    toKind: 'session',
    toId: 'session_node',
    relation: 'ASSOCIATED_WITH',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_bs_auth_failed',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2A',
    toKind: 'sensor',
    toId: 'sensor_bs_01',
    relation: 'OBSERVED_BY',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_bs_command',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2E',
    toKind: 'sensor',
    toId: 'sensor_bs_01',
    relation: 'OBSERVED_BY',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_sr_alert',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2J',
    toKind: 'sensor',
    toId: 'sensor_sr_01',
    relation: 'OBSERVED_BY',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_zk_flow',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2K',
    toKind: 'sensor',
    toId: 'sensor_zk_01',
    relation: 'OBSERVED_BY',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_inferred_from_command',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2F',
    toKind: 'event',
    toId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2E',
    relation: 'DERIVED_FROM',
    method: 'behaviour_rule',
    confidence: 0.78,
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2E'],
  },
  {
    id: 'lnk_prediction',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2M',
    toKind: 'event',
    toId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G',
    relation: 'PREDICTS',
    method: 'intent_model',
    confidence: 0.62,
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2E'],
    limitations: 'Model output only; the predicted behaviour was not observed.',
  },
  {
    id: 'lnk_firewall_time_window',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G',
    toKind: 'event',
    toId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2H',
    relation: 'CORRELATED_WITH',
    method: 'time_window',
    confidence: 0.56,
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2G', 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2H'],
    limitations:
      'A denied connection may not expose a source port, so this link is weaker than a Community ID match.',
  },
  {
    id: 'lnk_community_id',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2J',
    toKind: 'event',
    toId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2K',
    relation: 'CORRELATED_WITH',
    method: 'community_id',
    confidence: 0.97,
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2J', 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2K'],
  },
  {
    id: 'lnk_session_investigation',
    fromKind: 'session',
    fromId: 'session_node',
    toKind: 'investigation',
    toId: 'inv_01JQ8K3M4N5P6R7S8T9V0W1X30',
    relation: 'BELONGS_TO',
    method: '',
    confidence: 0,
    supportingEventIds: [],
  },
  {
    id: 'lnk_triggered_policy',
    fromKind: 'event',
    fromId: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G',
    toKind: 'policy',
    toId: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P01',
    relation: 'TRIGGERED_POLICY',
    method: '',
    confidence: 0,
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2G', 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2J'],
  },
  {
    id: 'lnk_actioned_by',
    fromKind: 'policy',
    fromId: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P01',
    toKind: 'action',
    toId: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E01',
    relation: 'ACTIONED_BY',
    method: '',
    confidence: 0,
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2G'],
  },
];

export const previewGraph: InvestigationGraph = {
  nodes,
  edges: links.map((link) => ({
    id: link.id,
    source: link.fromId,
    target: link.toId,
    relation: link.relation,
    method: link.method || undefined,
    confidence: link.method ? link.confidence : undefined,
    supportingEventIds: link.supportingEventIds,
    limitations: link.limitations,
  })),
};

export const previewInvestigation: Investigation = {
  id: 'inv_01JQ8K3M4N5P6R7S8T9V0W1X30',
  title: 'Credential access and blocked egress in the SSH decoy',
  status: 'open',
  createdAt: '2026-12-04T05:59:58.000Z',
  updatedAt: '2026-12-04T06:00:13.000Z',
};

export const previewSensors: SensorHealth[] = [
  { sensorId: 'bs-01', sensor: 'blackspider', status: 'ok', lastSeen: '2026-12-04T06:00:13.000Z' },
  {
    sensorId: 'sr-01',
    sensor: 'suricata',
    status: 'degraded',
    lastSeen: '2026-12-04T06:00:12.100Z',
  },
  { sensorId: 'zk-01', sensor: 'zeek', status: 'ok', lastSeen: '2026-12-04T06:00:12.300Z' },
];

export const previewRisk: RiskAssessment = {
  score: 72,
  level: 'high',
  confidence: 0.74,
  confidenceTier: 'moderate',
  confidenceFactors: [
    'Evidence from 3 sensor kinds (BlackSpider, Suricata, Zeek)',
    'Community ID correlation between Suricata alert and Zeek flow',
    'Partial trace truncation and Suricata capture drops noted on supporting events',
  ],
  rulesVersion: 'risk-rules-0.1.0',
  assessedAt: '2026-12-04T06:00:14.000Z',
  rules: [
    {
      rule: 'Sensitive file read in the decoy session',
      evidenceIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2E'],
    },
    {
      rule: 'Outbound connection attempt after a credential-access detection',
      evidenceIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2F', 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G'],
    },
    {
      rule: 'Network signature matched the blocked egress flow',
      evidenceIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2J'],
    },
  ],
};

export const previewEnrichment: Enrichment = {
  provider: 'MISP',
  matched: true,
  mispEventIds: ['misp:event:1842'],
  tags: ['c2-candidate', 'documentation-range'],
  lookedUpAt: '2026-12-04T06:00:15.000Z',
};
