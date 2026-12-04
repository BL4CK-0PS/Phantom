import type {
  AssetItem,
  AssetRelationshipItem,
  AuditRecordItem,
  DashboardOverviewData,
  Enrichment,
  EventQuality,
  FirewallStateItem,
  Investigation,
  InvestigationGraph,
  InvestigationSummaryItem,
  PcapRef,
  PhantomEvent,
  PolicyExecutionItem,
  PolicyItem,
  RiskAssessment,
  SafetyCheckItem,
  SensorHealth,
  UserSession,
} from '../lib/types';
import { EVIDENCE_LABELS, eventHeadline } from '../lib/format';
import type { AttackContextItem, ReportSummaryItem } from '../features/preview/previewScreens';
import type {
  ActionSpecDto,
  AssetDto,
  AssetRelationshipDto,
  AuditRecordDto,
  CanonicalEventDto,
  DashboardOverviewDto,
  EnrichmentDto,
  FirewallStateDto,
  InvestigationGraphDto,
  InvestigationReportDto,
  InvestigationSummaryDto,
  MeDto,
  PcapRefDto,
  PolicyDto,
  PolicyExecutionDto,
  ResolvedActionDto,
  RiskAssessmentDto,
  SensorSummaryDto,
  TargetSelectorDto,
} from './dto';

export function mapMe(dto: MeDto): UserSession {
  return {
    id: dto.id,
    username: dto.username,
    role: dto.role,
  };
}

export function mapEvent(dto: CanonicalEventDto): PhantomEvent {
  return {
    id: dto.id,
    schemaVersion: dto.schema_version,
    timestamp: dto.timestamp,
    sourceTimeRaw: dto.source_time_raw,
    ingestedAt: dto.ingested_at,
    source: {
      sensor: dto.source.sensor,
      sensorId: dto.source.sensor_id,
    },
    eventType: dto.event_type,
    evidenceType: dto.evidence_type,
    assetId: dto.asset_id ?? undefined,
    sessionId: dto.session_id ?? undefined,
    commandId: dto.command_id ?? undefined,
    network: dto.network
      ? {
          srcIp: dto.network.src_ip ?? undefined,
          srcPort: dto.network.src_port ?? undefined,
          dstIp: dto.network.dst_ip ?? undefined,
          dstPort: dto.network.dst_port ?? undefined,
          proto: dto.network.proto ?? undefined,
          communityId: dto.network.community_id ?? undefined,
        }
      : undefined,
    process: dto.process
      ? {
          pid: dto.process.pid ?? undefined,
          name: dto.process.name ?? undefined,
          exe: dto.process.exe ?? undefined,
          cmdline: dto.process.cmdline ?? undefined,
          guid: dto.process.guid ?? undefined,
          containerId: dto.process.container_id ?? undefined,
        }
      : undefined,
    rule: dto.rule
      ? {
          id: dto.rule.id ?? undefined,
          name: dto.rule.name ?? 'Unnamed rule',
          version: dto.rule.version ?? undefined,
          severity: dto.rule.severity ?? undefined,
          authorSource: dto.rule.author_source ?? undefined,
        }
      : undefined,
    data: dto.data ?? {},
    quality: dto.quality as EventQuality | undefined,
    provenance: {
      rawEventRef: dto.provenance.raw_event_ref,
      adapterVersion: dto.provenance.adapter_version,
      sourceFile: dto.provenance.source_file ?? undefined,
      sourceOffset: dto.provenance.source_offset ?? undefined,
      dedupKey: dto.provenance.dedup_key,
    },
  };
}

export function mapSensor(dto: SensorSummaryDto): SensorHealth {
  return {
    sensorId: dto.id,
    sensor: dto.kind,
    status: dto.status,
    lastSeen: dto.last_event_at ?? undefined,
    instanceName: dto.instance_name ?? undefined,
    adapterVersion: dto.adapter_version ?? undefined,
    lastHealthAt: dto.last_health_at ?? undefined,
  };
}

export function mapInvestigationSummary(dto: InvestigationSummaryDto): InvestigationSummaryItem {
  return {
    id: dto.id,
    title: dto.title,
    status: dto.status,
    preserved: dto.preserved,
    createdAt: dto.created_at,
    updatedAt: dto.updated_at,
    eventCount: dto.event_count,
    riskScore: dto.risk_score,
    riskLevel: dto.risk_level,
    confidence: dto.confidence,
  };
}

export function mapInvestigation(dto: InvestigationSummaryDto): Investigation {
  return {
    id: dto.id,
    title: dto.title,
    status: dto.status,
    createdAt: dto.created_at,
    updatedAt: dto.updated_at,
  };
}

export function mapDashboardOverview(dto: DashboardOverviewDto): DashboardOverviewData {
  return {
    eventsLast24h: dto.events_last_24h,
    quarantinedLast24h: dto.quarantined_last_24h,
    openInvestigations: dto.open_investigations,
    actionsLast24h: dto.actions_last_24h,
    sensors: dto.sensors.map(mapSensor),
    activeInvestigations: dto.active_investigations.map(mapInvestigationSummary),
  };
}

export function mapGraph(
  dto: InvestigationGraphDto,
  events: PhantomEvent[] = [],
  sensors: SensorHealth[] = [],
): InvestigationGraph {
  const eventById = new Map(events.map((event) => [event.id, event]));
  const sensorStatusById = new Map(
    sensors.map((sensor) => [`sensor:${sensor.sensorId}`, sensor.status]),
  );

  return {
    nodes: dto.nodes.map((node) => {
      const event = node.kind === 'event' ? eventById.get(node.id) : undefined;
      return {
        id: node.id,
        kind: node.kind,
        label: node.label,
        timestamp: event?.timestamp,
        evidenceType: node.evidence_type ?? event?.evidenceType,
        eventType: node.event_type ?? event?.eventType,
        status: node.kind === 'sensor' ? sensorStatusById.get(node.id) : undefined,
      };
    }),
    edges: dto.edges.map((edge) => ({
      id: edge.id,
      source: edge.source,
      target: edge.target,
      relation: edge.relation,
      method: edge.method,
      confidence: edge.confidence,
      supportingEventIds: edge.supporting_event_ids,
      limitations: edge.limitations,
    })),
  };
}

export function mapRiskAssessment(dto: RiskAssessmentDto): RiskAssessment {
  return {
    score: dto.score,
    level: dto.level,
    rules: dto.contributions.map((contribution) => ({
      ruleId: contribution.rule_id,
      rule: contribution.description,
      evidenceIds: contribution.event_ids,
      weight: contribution.weight,
      points: contribution.points,
    })),
    confidence: dto.confidence,
    confidenceTier: dto.confidence_tier,
    confidenceFactors: dto.confidence_factors,
    rulesVersion: dto.rules_version,
    assessedAt: dto.assessed_at,
  };
}

export function mapEnrichment(dto: EnrichmentDto): Enrichment {
  return {
    provider: dto.provider,
    matched: dto.matched,
    mispEventIds: dto.misp_event_ids,
    tags: dto.tags,
    lookedUpAt: dto.looked_up_at,
  };
}

export function mapPcapRef(dto: PcapRefDto): PcapRef {
  return {
    communityId: dto.community_id,
    startTime: dto.start_time,
    endTime: dto.end_time,
    arkimeNode: dto.arkime_node ?? undefined,
  };
}

export function mapAsset(dto: AssetDto): AssetItem {
  return {
    id: dto.id,
    orgId: dto.org_id ?? undefined,
    kind: dto.kind,
    name: dto.name,
    address: dto.address ?? undefined,
    profile: dto.profile ?? undefined,
    state: dto.state ?? undefined,
    synthetic: dto.synthetic,
  };
}

export function mapAssetRelationship(dto: AssetRelationshipDto): AssetRelationshipItem {
  return {
    id: dto.id,
    fromAssetId: dto.from_asset_id,
    toAssetId: dto.to_asset_id,
    kind: dto.kind,
    createdAt: dto.created_at,
  };
}

export function mapFirewallState(dto: FirewallStateDto): FirewallStateItem {
  return {
    assetId: dto.asset_id,
    profileId: dto.profile_id ?? undefined,
    profileVersion: dto.profile_version ?? undefined,
    appliedByExecutionId: dto.applied_by_execution_id ?? undefined,
    verifiedAt: dto.verified_at ?? undefined,
    verification: dto.verification ?? {},
  };
}

function formatTargetSelector(target: TargetSelectorDto): string {
  return target.type === 'asset' ? target.asset_id : 'investigation_asset';
}

export function formatActionSummary(action: ActionSpecDto | ResolvedActionDto | null): string {
  if (!action) return 'Unresolved action';
  if (action.type === 'preserve_evidence') {
    return 'investigation_id' in action
      ? `preserve_evidence(${action.investigation_id})`
      : 'preserve_evidence';
  }
  const targetLabel = 'target' in action ? formatTargetSelector(action.target) : action.asset_id;
  switch (action.type) {
    case 'activate_decoy':
      return `activate_decoy(${targetLabel})`;
    case 'switch_decoy_profile':
      return `switch_decoy_profile(${targetLabel}, profile=${action.profile})`;
    case 'increase_monitoring':
      return `increase_monitoring(${targetLabel})`;
    case 'apply_firewall_profile':
      return `apply_firewall_profile(${targetLabel}, ${action.profile_id} v${action.profile_version})`;
  }
}

export function mapPolicy(dto: PolicyDto): PolicyItem {
  return {
    id: dto.id,
    version: dto.version,
    name: dto.name,
    condition: {
      minRiskLevel: dto.condition.min_risk_level ?? undefined,
      minConfidence: dto.condition.min_confidence ?? undefined,
      requiresEventTypes: dto.condition.requires_event_types ?? [],
    },
    actionSummary: formatActionSummary(dto.action),
    cooldownSecs: dto.cooldown_secs,
    maxExecutions: dto.max_executions,
    enabled: dto.enabled,
    createdBy: dto.created_by,
    createdAt: dto.created_at,
  };
}

function mapSafetyChecks(raw: PolicyExecutionDto['safety_result']): SafetyCheckItem[] {
  if (!raw || !Array.isArray(raw.checks)) return [];
  return raw.checks.filter(
    (check): check is SafetyCheckItem =>
      typeof check?.name === 'string' &&
      typeof check?.passed === 'boolean' &&
      typeof check?.detail === 'string',
  );
}

function mapVerificationResult(
  raw: PolicyExecutionDto['verification_result'],
): PolicyExecutionItem['verificationResult'] {
  if (!raw || typeof raw !== 'object') return undefined;
  const result = typeof raw.result === 'string' ? raw.result : undefined;
  if (!result) return undefined;
  const detail =
    raw.detail && typeof raw.detail === 'object' && !Array.isArray(raw.detail)
      ? (raw.detail as Record<string, unknown>)
      : {};
  return { result, detail };
}

export function mapPolicyExecution(dto: PolicyExecutionDto): PolicyExecutionItem {
  return {
    id: dto.id,
    policyId: dto.policy_id,
    policyVersion: dto.policy_version,
    investigationId: dto.investigation_id,
    idempotencyKey: dto.idempotency_key,
    triggerEventIds: dto.trigger_event_ids,
    actionSummary: formatActionSummary(dto.action),
    status: dto.status,
    safetyChecks: mapSafetyChecks(dto.safety_result),
    verificationResult: mapVerificationResult(dto.verification_result),
    startedAt: dto.started_at,
    finishedAt: dto.finished_at ?? undefined,
  };
}

export function mapAuditRecord(dto: AuditRecordDto): AuditRecordItem {
  return {
    id: dto.id,
    at: dto.at,
    actor: dto.actor,
    action: dto.action,
    target: dto.target,
    details: dto.details ?? {},
  };
}

export interface MappedInvestigationReport {
  schemaVersion: string;
  generatedAt: string;
  investigation: Investigation;
  epistemicCounts: {
    observed: number;
    inferred: number;
    predicted: number;
  };
  summaryItems: ReportSummaryItem[];
  attackContext: AttackContextItem[];
  graph: InvestigationGraph;
  events: PhantomEvent[];
  risk: RiskAssessment | null;
  enrichments: Enrichment[];
  executions: PolicyExecutionItem[];
  sensors: SensorHealth[];
  quarantinedCount: number;
}

export function mapInvestigationReport(dto: InvestigationReportDto): MappedInvestigationReport {
  const events = dto.events.map(mapEvent);
  const sensors = dto.sensors.map(mapSensor);
  return {
    schemaVersion: dto.schema_version,
    generatedAt: dto.generated_at,
    investigation: mapInvestigation(dto.investigation),
    epistemicCounts: dto.epistemic_counts,
    summaryItems: dto.summary_claims.map((claim) => ({
      id: claim.id,
      evidenceKind: claim.evidence_type,
      claim: claim.claim,
      supportingEventIds: claim.supporting_event_ids,
      note: claim.note ?? undefined,
    })),
    attackContext: buildAttackContextItems(events),
    graph: mapGraph(dto.graph, events, sensors),
    events,
    risk: dto.risk ? mapRiskAssessment(dto.risk) : null,
    enrichments: dto.enrichments.map(mapEnrichment),
    executions: dto.executions.map(mapPolicyExecution),
    sensors,
    quarantinedCount: dto.quarantined_last_24h,
  };
}

/**
 * Derives grounded report summary claims directly from investigation events
 * when synthesizing client-side from separate queries. Never promotes
 * predicted or inferred records to observed status.
 */
export function buildReportSummaryItems(events: PhantomEvent[]): ReportSummaryItem[] {
  const items: ReportSummaryItem[] = [];
  const observed = events.filter((event) => event.evidenceType === 'observed');
  const inferred = events.filter((event) => event.evidenceType === 'inferred');
  const predicted = events.filter((event) => event.evidenceType === 'predicted');

  if (observed.length > 0) {
    const sampleHeadlines = observed
      .slice(0, 3)
      .map((event) => eventHeadline(event))
      .join('; ');
    items.push({
      id: 'rep-observed',
      evidenceKind: 'observed',
      claim: `${observed.length} observed sensor event${observed.length === 1 ? '' : 's'} recorded (${sampleHeadlines}).`,
      supportingEventIds: observed.map((event) => event.id),
    });
  }

  for (const event of inferred) {
    items.push({
      id: `rep-inferred-${event.id}`,
      evidenceKind: 'inferred',
      claim: eventHeadline(event),
      supportingEventIds: [event.id],
      note: `${EVIDENCE_LABELS.inferred}: sensor rule-based conclusion from underlying observations.`,
    });
  }

  for (const event of predicted) {
    const tactic = typeof event.data.tactic === 'string' ? event.data.tactic : undefined;
    items.push({
      id: `rep-predicted-${event.id}`,
      evidenceKind: 'predicted',
      claim: tactic ? `Model predicted possible tactic: ${tactic}.` : eventHeadline(event),
      supportingEventIds: [event.id],
      note: 'Model output — not an observed fact.',
    });
  }

  return items;
}

/**
 * Extracts explicit ATT&CK tactic context from event metadata (`tactic`, `mitre`).
 */
export function buildAttackContextItems(events: PhantomEvent[]): AttackContextItem[] {
  const byKey = new Map<string, AttackContextItem>();

  const pushEntry = (
    key: string,
    tactic: string,
    evidenceKind: PhantomEvent['evidenceType'],
    source: string,
    eventId: string,
  ) => {
    const existing = byKey.get(key);
    if (existing) {
      if (!existing.supportingEventIds.includes(eventId)) {
        existing.supportingEventIds.push(eventId);
      }
      return;
    }
    byKey.set(key, {
      tactic,
      evidenceKind,
      source,
      supportingEventIds: [eventId],
    });
  };

  for (const event of events) {
    const tactic = typeof event.data.tactic === 'string' ? event.data.tactic : undefined;
    if (tactic) {
      pushEntry(
        `${event.evidenceType}:${tactic}`,
        tactic,
        event.evidenceType,
        `${event.source.sensor} (${event.source.sensorId})`,
        event.id,
      );
    }
    const mitre = event.data.mitre;
    if (mitre && typeof mitre === 'object' && !Array.isArray(mitre)) {
      const tactics = (mitre as Record<string, unknown>).tactic;
      if (Array.isArray(tactics)) {
        for (const entry of tactics) {
          if (typeof entry === 'string') {
            pushEntry(
              `${event.evidenceType}:${entry}`,
              entry,
              event.evidenceType,
              `${event.source.sensor} rule metadata`,
              event.id,
            );
          }
        }
      }
    }
  }

  return [...byKey.values()];
}
