/**
 * Frontend view types for PHANTOM's canonical model.
 *
 * These mirror docs/reference/event-schema.md, docs/reference/data-model.md and
 * docs/reference/api.md. They are intentionally a subset: only fields the UI
 * displays are typed, and nothing here invents a backend field.
 *
 * The snake_case → camelCase mapping belongs in `src/api/` (Amirtha's data
 * layer). Presentational components only ever see these camelCase types.
 */

/** Evidence a single event can carry. `correlated` is a link property, not an event type. */
export type EvidenceType = 'observed' | 'inferred' | 'predicted';

/** Sensor kinds in the canonical schema. */
export type SensorKind =
  'blackspider' | 'suricata' | 'zeek' | 'wazuh' | 'osquery' | 'falco' | 'sysmon';

/** Event types from the schema's registry. */
export type EventType =
  | 'auth_attempt'
  | 'session_start'
  | 'session_end'
  | 'command_observation'
  | 'command_completed'
  | 'network_attempt'
  | 'firewall_block'
  | 'behavior_detection'
  | 'tactic_prediction'
  | 'ids_alert'
  | 'network_flow'
  | 'protocol_record'
  | 'host_alert'
  | 'file_integrity_change'
  | 'host_state'
  | 'runtime_alert'
  | 'process_start'
  | 'process_end'
  | 'network_connection';

export interface EventSource {
  sensor: SensorKind;
  sensorId: string;
}

export interface EventNetwork {
  srcIp?: string;
  srcPort?: number;
  dstIp?: string;
  dstPort?: number;
  proto?: string;
  communityId?: string;
}

export interface EventProcess {
  pid?: number;
  name?: string;
  exe?: string;
  cmdline?: string;
  guid?: string;
  containerId?: string;
}

export interface EventRule {
  id?: string;
  name: string;
  version?: string;
  severity?: string;
  authorSource?: string;
}

export interface EventProvenance {
  rawEventRef: string;
  adapterVersion: string;
  sourceFile?: string;
  sourceOffset?: number;
  dedupKey?: string;
}

/**
 * Sensor-quality flags. Known keys come from the schema; the index signature
 * keeps unknown sensor flags visible instead of silently dropping them.
 */
export type EventQuality = {
  traceTruncated?: boolean;
  traceStatus?: string;
  captureDropped?: number;
} & Record<string, unknown>;

export interface PhantomEvent {
  id: string;
  schemaVersion: string;
  /** RFC 3339 UTC, as reported by the source. */
  timestamp: string;
  sourceTimeRaw: string;
  ingestedAt: string;
  source: EventSource;
  eventType: EventType;
  evidenceType: EvidenceType;
  assetId?: string;
  sessionId?: string;
  commandId?: string;
  network?: EventNetwork;
  process?: EventProcess;
  rule?: EventRule;
  /** Sensor-specific normalized fields; shape varies by sensor. */
  data: Record<string, unknown>;
  quality?: EventQuality;
  provenance: EventProvenance;
}

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

/** Confidence words reuse BlackSpider's documented tiers. */
export type ConfidenceTier = 'tentative' | 'moderate' | 'high';

export interface RiskRuleContribution {
  /** Documented rule ID as supplied by the risk assessment. */
  ruleId?: string;
  /** Documented rule name or description as supplied by the risk assessment. */
  rule: string;
  evidenceIds: string[];
  /** Optional rule weight, when the assessment provides one. */
  weight?: number;
  /** Optional rule points, when the assessment provides them. */
  points?: number;
}

export interface RiskAssessment {
  score: number | null;
  level: RiskLevel | null;
  rules: RiskRuleContribution[];
  /** Assessment confidence is a separate measurement and is never merged into score. */
  confidence: number | null;
  /** Backend-supplied confidence tier, when present. */
  confidenceTier?: ConfidenceTier | null;
  /** Plain-language explanation of why confidence is what it is. */
  confidenceFactors?: string[];
  /** Risk ruleset version from the backend assessment. */
  rulesVersion?: string;
  assessedAt?: string;
}

export type SensorHealthStatus = 'ok' | 'degraded' | 'down' | 'unknown';

export interface SensorHealth {
  sensorId: string;
  sensor: SensorKind;
  status: SensorHealthStatus;
  lastSeen?: string;
  instanceName?: string;
  adapterVersion?: string;
  lastHealthAt?: string;
}

export interface Enrichment {
  provider: string;
  matched: boolean;
  mispEventIds: string[];
  tags: string[];
  lookedUpAt: string;
}

/** What the UI needs to build an Arkime link (`GET /events/{id}/pcap`). */
export interface PcapRef {
  communityId: string;
  startTime: string;
  endTime: string;
  arkimeNode?: string;
}

export interface UserSession {
  id: string;
  username: string;
  role: 'analyst' | 'admin';
}

/** Policy execution statuses from `crates/phantom-domain/src/policy.rs`. */
export type ExecutionStatus =
  'pending' | 'rejected' | 'executing' | 'success' | 'failed' | 'uncertain';

export interface InvestigationSummaryItem {
  id: string;
  title: string;
  status: 'open' | 'closed';
  preserved: boolean;
  createdAt: string;
  updatedAt: string;
  eventCount: number;
  riskScore: number | null;
  riskLevel: RiskLevel | null;
  /** Kept strictly separate from `riskScore`. */
  confidence: number | null;
}

export interface DashboardOverviewData {
  eventsLast24h: number;
  quarantinedLast24h: number;
  openInvestigations: number;
  actionsLast24h: number;
  sensors: SensorHealth[];
  activeInvestigations: InvestigationSummaryItem[];
}

export type AssetKind = 'host' | 'service' | 'decoy';

export interface AssetItem {
  id: string;
  orgId?: string;
  kind: AssetKind;
  name: string;
  address?: string;
  profile?: string;
  state?: string;
  synthetic: boolean;
}

export interface AssetRelationshipItem {
  id: string;
  fromAssetId: string;
  toAssetId: string;
  kind: string;
  createdAt: string;
}

export interface FirewallStateItem {
  assetId: string;
  profileId?: string;
  profileVersion?: number;
  appliedByExecutionId?: string;
  verifiedAt?: string;
  verification: Record<string, unknown>;
}

export interface PolicyItem {
  id: string;
  version: number;
  name: string;
  condition: {
    minRiskLevel?: RiskLevel;
    minConfidence?: number;
    requiresEventTypes: EventType[];
  };
  actionSummary: string;
  cooldownSecs: number;
  maxExecutions: number;
  enabled: boolean;
  createdBy: string;
  createdAt: string;
}

export interface SafetyCheckItem {
  name: string;
  passed: boolean;
  detail: string;
}

export interface PolicyExecutionItem {
  id: string;
  policyId: string;
  policyVersion: number;
  investigationId: string;
  idempotencyKey: string;
  triggerEventIds: string[];
  actionSummary: string;
  status: ExecutionStatus;
  safetyChecks: SafetyCheckItem[];
  verificationResult?: {
    result: string;
    detail: Record<string, unknown>;
  };
  startedAt: string;
  finishedAt?: string;
}

export interface AuditRecordItem {
  id: string;
  at: string;
  actor: string;
  action: string;
  target: string;
  details: Record<string, unknown>;
}

/** Graph node kinds from `crates/phantom-domain/src/investigation.rs` (architecture §5.5). */
export type GraphNodeKind =
  'event' | 'asset' | 'identity' | 'session' | 'investigation' | 'sensor' | 'policy' | 'action';

/** Relationship names from architecture §5.5. */
export type GraphRelation =
  | 'OBSERVED_BY'
  | 'INTERACTED_WITH'
  | 'ASSOCIATED_WITH'
  | 'CORRELATED_WITH'
  | 'DERIVED_FROM'
  | 'PREDICTS'
  | 'BELONGS_TO'
  | 'TRIGGERED_POLICY'
  | 'ACTIONED_BY';

/** An evidence link as returned by `GET /investigations/{id}/graph`. */
export interface EvidenceLink {
  id: string;
  fromKind: GraphNodeKind;
  fromId: string;
  toKind: GraphNodeKind;
  toId: string;
  relation: GraphRelation;
  /** Correlation method supplied by the backend, e.g. `session`, `community_id`, `time_window`. */
  method: string;
  confidence: number;
  supportingEventIds: string[];
  limitations?: string;
}

export interface Investigation {
  id: string;
  title: string;
  status: 'open' | 'closed';
  createdAt: string;
  updatedAt: string;
}

/**
 * Graph node projection used by the workspace.
 *
 * `nodes`/`edges` wrapper shape is documented, but the per-node field names are
 * not in the API reference yet; this model is provisional until
 * `phantom-api-contracts` defines them (tracked as a known limitation).
 */
export interface GraphNodeModel {
  id: string;
  kind: GraphNodeKind;
  label: string;
  detail?: string;
  /** Event node timestamp, used only for deterministic column ordering. */
  timestamp?: string;
  evidenceType?: EvidenceType;
  /** Event type for event nodes, matching `phantom-api-contracts`. */
  eventType?: EventType;
  status?: SensorHealthStatus;
  /** Optional action execution status for `action` nodes. */
  actionStatus?: ExecutionStatus;
}

export interface GraphEdgeModel {
  id: string;
  source: string;
  target: string;
  relation: GraphRelation;
  /** Backend correlation method; absence means the relation names itself. */
  method?: string;
  confidence?: number;
  supportingEventIds: string[];
  limitations?: string;
}

export interface InvestigationGraph {
  nodes: GraphNodeModel[];
  edges: GraphEdgeModel[];
}

export type ScreenStatus = 'ready' | 'loading' | 'error';
