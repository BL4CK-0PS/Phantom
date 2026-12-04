/**
 * Exact snake_case wire DTOs matching `crates/phantom-api-contracts/src/dto.rs`,
 * `crates/phantom-domain/src/*.rs`, and `crates/phantom-correlation/src/graph.rs`.
 */
import type {
  AssetKind,
  ConfidenceTier,
  EventType,
  EvidenceType,
  ExecutionStatus,
  GraphNodeKind,
  GraphRelation,
  RiskLevel,
  SensorHealthStatus,
  SensorKind,
} from '../lib/types';

export interface PageDto<T> {
  items: T[];
  next_cursor: string | null;
}

export interface ErrorDetailDto {
  code: string;
  message: string;
}

export interface ErrorBodyDto {
  error: ErrorDetailDto;
}

export type RoleDto = 'analyst' | 'admin';

export interface LoginRequestDto {
  username: string;
  password: string;
}

export interface MeDto {
  id: string;
  username: string;
  role: RoleDto;
}

export interface SensorSummaryDto {
  id: string;
  kind: SensorKind;
  instance_name: string | null;
  adapter_version: string | null;
  status: SensorHealthStatus;
  last_event_at: string | null;
  last_health_at: string | null;
}

export interface SensorHealthRecordDto {
  sensor_id: string;
  observed_at: string;
  status: SensorHealthStatus;
  last_event_at: string | null;
  capture_drops: number | null;
  details: Record<string, unknown>;
}

export interface EventSourceDto {
  sensor: SensorKind;
  sensor_id: string;
}

export interface NetworkInfoDto {
  src_ip?: string | null;
  src_port?: number | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  proto?: string | null;
  community_id?: string | null;
}

export interface ProcessInfoDto {
  pid?: number | null;
  name?: string | null;
  exe?: string | null;
  cmdline?: string | null;
  guid?: string | null;
  container_id?: string | null;
}

export interface RuleInfoDto {
  id?: string | null;
  name?: string | null;
  version?: string | null;
  severity?: string | null;
  author_source?: string | null;
}

export interface ProvenanceDto {
  raw_event_ref: string;
  adapter_version: string;
  source_file?: string | null;
  source_offset?: number | null;
  dedup_key: string;
}

export interface CanonicalEventDto {
  id: string;
  schema_version: string;
  timestamp: string;
  source_time_raw: string;
  ingested_at: string;
  source: EventSourceDto;
  event_type: EventType;
  evidence_type: EvidenceType;
  asset_id?: string | null;
  session_id?: string | null;
  command_id?: string | null;
  network?: NetworkInfoDto | null;
  process?: ProcessInfoDto | null;
  rule?: RuleInfoDto | null;
  data: Record<string, unknown>;
  quality?: Record<string, unknown>;
  provenance: ProvenanceDto;
}

export interface InvestigationSummaryDto {
  id: string;
  title: string;
  status: 'open' | 'closed';
  preserved: boolean;
  created_at: string;
  updated_at: string;
  event_count: number;
  risk_score: number | null;
  risk_level: RiskLevel | null;
  confidence: number | null;
}

export interface DashboardOverviewDto {
  events_last_24h: number;
  quarantined_last_24h: number;
  open_investigations: number;
  actions_last_24h: number;
  sensors: SensorSummaryDto[];
  active_investigations: InvestigationSummaryDto[];
}

export interface SessionSummaryDto {
  id: string;
  sensor_id: string;
  external_session_id: string;
  src_ip: string | null;
  started_at: string;
  ended_at: string;
  asset_id: string | null;
  event_count: number;
}

export interface GraphNodeDto {
  id: string;
  kind: GraphNodeKind;
  label: string;
  evidence_type?: EvidenceType;
  event_type?: EventType;
}

export interface GraphEdgeDto {
  id: string;
  source: string;
  target: string;
  relation: GraphRelation;
  method: string;
  confidence?: number;
  supporting_event_ids: string[];
  limitations?: string;
}

export interface InvestigationGraphDto {
  nodes: GraphNodeDto[];
  edges: GraphEdgeDto[];
}

export interface RuleContributionDto {
  rule_id: string;
  description: string;
  weight: number;
  evidence_value: number;
  points: number;
  event_ids: string[];
}

export interface RiskAssessmentDto {
  id: string;
  investigation_id: string;
  score: number;
  level: RiskLevel;
  confidence: number;
  confidence_tier: ConfidenceTier;
  rules_version: string;
  contributions: RuleContributionDto[];
  confidence_factors: string[];
  assessed_at: string;
}

export interface EnrichmentDto {
  id: string;
  event_id: string;
  indicator: string;
  indicator_type: string;
  provider: string;
  matched: boolean;
  misp_event_ids: string[];
  tags: string[];
  looked_up_at: string;
  expires_at: string | null;
}

export interface PcapRefDto {
  community_id: string;
  start_time: string;
  end_time: string;
  arkime_node: string | null;
}

export interface AssetDto {
  id: string;
  org_id: string | null;
  kind: AssetKind;
  name: string;
  address: string | null;
  profile: string | null;
  state: string | null;
  synthetic: boolean;
}

export interface AssetRelationshipDto {
  id: string;
  from_asset_id: string;
  to_asset_id: string;
  kind: string;
  created_at: string;
}

export interface FirewallStateDto {
  asset_id: string;
  profile_id: string | null;
  profile_version: number | null;
  applied_by_execution_id: string | null;
  verified_at: string | null;
  verification: Record<string, unknown>;
}

export interface EnvironmentStateDto {
  assets: AssetDto[];
  firewall: FirewallStateDto[];
}

export type TargetSelectorDto =
  { type: 'asset'; asset_id: string } | { type: 'investigation_asset' };

export type ActionSpecDto =
  | { type: 'activate_decoy'; target: TargetSelectorDto }
  | { type: 'switch_decoy_profile'; target: TargetSelectorDto; profile: string }
  | { type: 'increase_monitoring'; target: TargetSelectorDto }
  | {
      type: 'apply_firewall_profile';
      target: TargetSelectorDto;
      profile_id: string;
      profile_version: number;
    }
  | { type: 'preserve_evidence' };

export type ResolvedActionDto =
  | { type: 'activate_decoy'; asset_id: string }
  | { type: 'switch_decoy_profile'; asset_id: string; profile: string }
  | { type: 'increase_monitoring'; asset_id: string }
  | {
      type: 'apply_firewall_profile';
      asset_id: string;
      profile_id: string;
      profile_version: number;
    }
  | { type: 'preserve_evidence'; investigation_id: string };

export interface PolicyConditionDto {
  min_risk_level?: RiskLevel | null;
  min_confidence?: number | null;
  requires_event_types?: EventType[];
}

export interface PolicyDto {
  id: string;
  version: number;
  name: string;
  condition: PolicyConditionDto;
  action: ActionSpecDto;
  cooldown_secs: number;
  max_executions: number;
  enabled: boolean;
  created_by: string;
  created_at: string;
}

export interface PolicyCreateRequestDto {
  id?: string | null;
  name: string;
  condition: PolicyConditionDto;
  action: ActionSpecDto;
  cooldown_secs: number;
  max_executions: number;
  enabled: boolean;
}

export interface SafetyCheckDto {
  name: string;
  passed: boolean;
  detail: string;
}

export interface PolicyExecutionDto {
  id: string;
  policy_id: string;
  policy_version: number;
  investigation_id: string;
  idempotency_key: string;
  trigger_event_ids: string[];
  action: ResolvedActionDto | null;
  status: ExecutionStatus;
  safety_result: {
    checks?: SafetyCheckDto[];
  } & Record<string, unknown>;
  verification_result:
    | ({
        result?: string;
        detail?: Record<string, unknown>;
      } & Record<string, unknown>)
    | null;
  started_at: string;
  finished_at: string | null;
}

export interface AuditRecordDto {
  id: string;
  at: string;
  actor: string;
  action: string;
  target: string;
  details: Record<string, unknown>;
}

export interface NotificationDto {
  seq: number;
  type: string;
  ref: Record<string, unknown>;
  at: string;
}

export interface ReportEpistemicCountsDto {
  observed: number;
  inferred: number;
  predicted: number;
}

export interface ReportSummaryClaimDto {
  id: string;
  evidence_type: EvidenceType;
  claim: string;
  supporting_event_ids: string[];
  note?: string | null;
}

export interface InvestigationReportDto {
  schema_version: string;
  generated_at: string;
  investigation: InvestigationSummaryDto;
  epistemic_counts: ReportEpistemicCountsDto;
  summary_claims: ReportSummaryClaimDto[];
  events: CanonicalEventDto[];
  graph: InvestigationGraphDto;
  risk: RiskAssessmentDto | null;
  enrichments: EnrichmentDto[];
  executions: PolicyExecutionDto[];
  sensors: SensorSummaryDto[];
  quarantined_last_24h: number;
}
