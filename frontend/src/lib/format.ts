/**
 * Display helpers. Every function here is pure so it can be unit tested.
 *
 * Display text is derived only from documented schema fields; when a field is
 * absent the UI says so instead of guessing.
 */
import type {
  ConfidenceTier,
  EventQuality,
  EventType,
  EvidenceType,
  ExecutionStatus,
  GraphNodeKind,
  PhantomEvent,
  RiskLevel,
  SensorHealthStatus,
  SensorKind,
} from './types';

export const EVIDENCE_LABELS: Record<EvidenceType, string> = {
  observed: 'Observed',
  inferred: 'Inferred',
  predicted: 'Predicted (model output)',
};

export const SENSOR_LABELS: Record<SensorKind, string> = {
  blackspider: 'BlackSpider',
  suricata: 'Suricata',
  zeek: 'Zeek',
  wazuh: 'Wazuh',
  osquery: 'osquery',
  falco: 'Falco',
  sysmon: 'Sysmon',
};

export const NODE_KIND_LABELS: Record<GraphNodeKind, string> = {
  event: 'Event',
  asset: 'Asset',
  identity: 'Identity',
  session: 'Session',
  investigation: 'Investigation',
  sensor: 'Sensor',
  policy: 'Policy',
  action: 'Action',
};

export const SENSOR_STATUS_LABELS: Record<SensorHealthStatus, string> = {
  ok: 'Healthy',
  degraded: 'Degraded',
  down: 'Down',
  unknown: 'Unknown',
};

export const RISK_LEVEL_LABELS: Record<RiskLevel, string> = {
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
};

export const CONFIDENCE_TIER_LABELS: Record<ConfidenceTier, string> = {
  tentative: 'Tentative',
  moderate: 'Moderate',
  high: 'High',
};

export const ACTION_STATUS_LABELS: Record<ExecutionStatus, string> = {
  pending: 'Pending',
  rejected: 'Rejected',
  executing: 'Executing',
  success: 'Verified success',
  failed: 'Failed',
  uncertain: 'Uncertain',
};

/** Documented confidence words: Tentative < 0.70, Moderate 0.70–0.85, High ≥ 0.85. */
export function confidenceTier(value: number): ConfidenceTier {
  if (value >= 0.85) return 'high';
  if (value >= 0.7) return 'moderate';
  return 'tentative';
}

/** Confidence is shown as a word plus a number, never as a colour scale. */
export function formatConfidence(value: number): string {
  return `${CONFIDENCE_TIER_LABELS[confidenceTier(value)]} (${value.toFixed(2)})`;
}

/**
 * UI only distinguishes time-window matches from stronger methods. The method
 * name itself always comes from the backend link.
 */
export function isTimeWindowMethod(method: string): boolean {
  return /time[\s_-]?window/i.test(method);
}

export function formatClock(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Invalid timestamp';
  return new Intl.DateTimeFormat('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    timeZone: 'UTC',
    hour12: false,
  }).format(date);
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return 'Invalid timestamp';
  return `${new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date)}, ${formatClock(iso)} UTC`;
}

/** Short, deterministic relative time. `now` is injectable for tests. */
export function formatRelativeTime(iso: string, now: number = Date.now()): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return 'unknown time';
  const seconds = Math.round((now - then) / 1000);
  if (seconds < 0) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export interface QualityFlagItem {
  /** Raw flag code as supplied by the sensor. */
  code: string;
  label: string;
  detail?: string;
}

const QUALITY_LABELS: Record<string, string> = {
  traceTruncated: 'Trace truncated',
  traceStatus: 'Trace status',
  captureDropped: 'Capture drops',
};

/**
 * Converts the documented `quality` object into display items. Unknown flags
 * are kept with their raw code, so a new sensor flag stays visible.
 */
export function qualityFlagItems(quality?: EventQuality): QualityFlagItem[] {
  if (!quality) return [];
  const items: QualityFlagItem[] = [];
  for (const [rawKey, value] of Object.entries(quality)) {
    if (value === undefined || value === null || value === false) continue;
    const code = camelize(rawKey);
    const label = QUALITY_LABELS[code] ?? rawKey;
    if (value === true) {
      items.push({ code, label });
    } else {
      items.push({ code, label, detail: String(value) });
    }
  }
  return items;
}

function camelize(key: string): string {
  return key.replace(/_([a-z])/g, (_, letter: string) => letter.toUpperCase());
}

export function eventCommand(event: PhantomEvent): string | undefined {
  const command = event.data.command;
  return typeof command === 'string' ? command : undefined;
}

/** `auth_result` is a documented BlackSpider field. */
function readAuthResult(event: PhantomEvent): string | undefined {
  const value = event.data.auth_result ?? event.data.authResult;
  return typeof value === 'string' ? value : undefined;
}

export function humanizeEventType(eventType: EventType): string {
  return eventType
    .split('_')
    .map((part, index) => (index === 0 ? part.charAt(0).toUpperCase() + part.slice(1) : part))
    .join(' ');
}

/**
 * One-line headline for an event. This is display composition, not a new data
 * field: each branch reads only fields documented for that event type.
 */
export function eventHeadline(event: PhantomEvent): string {
  switch (event.eventType) {
    case 'command_observation':
      return 'Command received in decoy session';
    case 'command_completed':
      return 'Command completed';
    case 'auth_attempt': {
      const result = readAuthResult(event);
      if (result === 'failed') return 'SSH authentication failed';
      if (result === 'success') return 'SSH authentication succeeded';
      return 'SSH authentication attempt';
    }
    case 'behavior_detection':
      return event.rule?.name
        ? `Sensor rule flagged: ${event.rule.name}`
        : 'Sensor behaviour detection';
    case 'tactic_prediction':
      return 'Model predicted a possible tactic';
    case 'ids_alert':
      return event.rule?.name ? `Signature matched: ${event.rule.name}` : 'IDS signature match';
    case 'host_alert':
    case 'runtime_alert':
      return event.rule?.name ? `Rule matched: ${event.rule.name}` : 'Rule match';
    case 'network_attempt':
      return formatNetworkEvent(event, 'Outbound connection attempt');
    case 'firewall_block':
      return formatNetworkEvent(event, 'Firewall blocked outbound traffic');
    case 'network_flow':
    case 'protocol_record':
    case 'network_connection':
      return formatNetworkEvent(event, 'Network activity');
    default:
      return humanizeEventType(event.eventType);
  }
}

function formatNetworkEvent(event: PhantomEvent, prefix: string): string {
  const { dstIp, dstPort, proto } = event.network ?? {};
  const target = [dstIp, dstPort === undefined ? undefined : String(dstPort)]
    .filter((part): part is string => Boolean(part))
    .join(':');
  if (!target) return prefix;
  const protoLabel = proto ? `${proto.toUpperCase()} ` : '';
  return `${prefix}: ${protoLabel}${target}`;
}
