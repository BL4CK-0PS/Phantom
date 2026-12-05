/**
 * PREVIEW FIXTURES — synthetic data, not live telemetry or API responses.
 *
 * Shapes mirror `crates/phantom-api-contracts/src/dto.rs`,
 * `crates/phantom-domain/src/policy.rs`, and `crates/phantom-domain/src/asset.rs`
 * using only documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
 */
import type {
  AssetItem,
  AssetRelationshipItem,
  AuditRecordItem,
  DashboardOverviewData,
  FirewallStateItem,
  InvestigationSummaryItem,
  PhantomEvent,
  PolicyExecutionItem,
  PolicyItem,
} from '../../lib/types';
import {
  previewEnrichment,
  previewEvents,
  previewGraph,
  previewInvestigation,
  previewRisk,
  previewSensors,
} from '../investigation/__fixtures__/previewScenario';

export const previewDashboard: DashboardOverviewData = {
  eventsLast24h: previewEvents.length,
  quarantinedLast24h: 1,
  openInvestigations: 1,
  actionsLast24h: 3,
  sensors: [
    ...previewSensors.map((sensor) => ({
      ...sensor,
      instanceName: `${sensor.sensor} on lab-gw`,
      adapterVersion: '0.1.0',
      lastHealthAt: '2026-12-04T06:01:00.000Z',
    })),
    {
      sensorId: 'wz-01',
      sensor: 'wazuh',
      status: 'unknown',
      instanceName: 'wazuh on lab-gw (awaiting live telemetry)',
      adapterVersion: '0.1.0',
    },
    {
      sensorId: 'oq-01',
      sensor: 'osquery',
      status: 'unknown',
      instanceName: 'osquery on lab-vm-01 (awaiting live telemetry)',
      adapterVersion: '0.1.0',
    },
    {
      sensorId: 'fl-01',
      sensor: 'falco',
      status: 'unknown',
      instanceName: 'falco on lab-vm-01 (awaiting live telemetry)',
      adapterVersion: '0.1.0',
    },
    {
      sensorId: 'sm-01',
      sensor: 'sysmon',
      status: 'unknown',
      instanceName: 'sysmon on lab-vm-01 (awaiting live telemetry)',
      adapterVersion: '0.1.0',
    },
  ],
  activeInvestigations: [
    {
      id: previewInvestigation.id,
      title: previewInvestigation.title,
      status: previewInvestigation.status,
      preserved: false,
      createdAt: previewInvestigation.createdAt,
      updatedAt: previewInvestigation.updatedAt,
      eventCount: previewEvents.length,
      riskScore: previewRisk.score,
      riskLevel: previewRisk.level,
      confidence: previewRisk.confidence,
    },
  ],
};

export const previewInvestigations: InvestigationSummaryItem[] = [
  ...previewDashboard.activeInvestigations,
  {
    id: 'inv_01JQ8K1A2B3C4D5E6F7G8H9J01',
    title: 'Closed brute-force probe in SSH decoy (resolved preview case)',
    status: 'closed',
    preserved: false,
    createdAt: '2026-12-03T18:10:00.000Z',
    updatedAt: '2026-12-03T18:24:00.000Z',
    eventCount: 4,
    riskScore: 44,
    riskLevel: 'medium',
    confidence: 0.88,
  },
];

export const previewAssets: AssetItem[] = [
  {
    id: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D01',
    orgId: 'org_01JQ8K3M4N5P6R7S8T9V0W1O01',
    kind: 'decoy',
    name: 'decoy-shell-01',
    address: '192.0.2.10',
    profile: 'ubuntu-ssh-decoy',
    state: 'isolated',
    synthetic: true,
  },
  {
    id: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D02',
    orgId: 'org_01JQ8K3M4N5P6R7S8T9V0W1O01',
    kind: 'service',
    name: 'internal-payroll-mock',
    address: '192.0.2.25',
    profile: 'http-decoy-v1',
    state: 'active',
    synthetic: true,
  },
  {
    id: 'ast_01JQ8K3M4N5P6R7S8T9V0W1H01',
    orgId: 'org_01JQ8K3M4N5P6R7S8T9V0W1O01',
    kind: 'host',
    name: 'lab-gw-01',
    address: '192.0.2.1',
    profile: 'sensor-bridge',
    state: 'active',
    synthetic: true,
  },
];

export const previewAssetRelationships: AssetRelationshipItem[] = [
  {
    id: 'rel_01JQ8K3M4N5P6R7S8T9V0W1R01',
    fromAssetId: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D01',
    toAssetId: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D02',
    kind: 'CAN_REACH_DECOY_SERVICE',
    createdAt: '2026-12-04T05:55:00.000Z',
  },
  {
    id: 'rel_01JQ8K3M4N5P6R7S8T9V0W1R02',
    fromAssetId: 'ast_01JQ8K3M4N5P6R7S8T9V0W1H01',
    toAssetId: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D01',
    kind: 'MONITORS_BRIDGE',
    createdAt: '2026-12-04T05:55:00.000Z',
  },
];

export const previewFirewallStates: FirewallStateItem[] = [
  {
    assetId: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D01',
    profileId: 'isolate-host',
    profileVersion: 1,
    appliedByExecutionId: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E01',
    verifiedAt: '2026-12-04T06:00:49.000Z',
    verification: {
      default_outgoing: 'deny',
      sensor_telemetry_path: 'open',
    },
  },
  {
    assetId: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D02',
    profileId: 'baseline',
    profileVersion: 1,
    verifiedAt: '2026-12-04T05:58:00.000Z',
    verification: {
      default_outgoing: 'deny',
      inbound_decoy_ports: '2222, 8080',
    },
  },
];

export const previewBlockedEvents: PhantomEvent[] = previewEvents.filter(
  (event) => event.eventType === 'firewall_block' || event.eventType === 'network_attempt',
);

export const previewPolicies: PolicyItem[] = [
  {
    id: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P01',
    version: 1,
    name: 'Isolate decoy on high risk egress',
    condition: {
      minRiskLevel: 'high',
      minConfidence: 0.7,
      requiresEventTypes: ['network_attempt'],
    },
    actionSummary: 'apply_firewall_profile (isolate-host v1 -> investigation_asset)',
    cooldownSecs: 300,
    maxExecutions: 3,
    enabled: true,
    createdBy: 'usr_admin_01',
    createdAt: '2026-12-03T06:00:00.000Z',
  },
  {
    id: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P02',
    version: 1,
    name: 'Preserve evidence on credential access',
    condition: {
      minRiskLevel: 'medium',
      minConfidence: 0.65,
      requiresEventTypes: ['behavior_detection'],
    },
    actionSummary: 'preserve_evidence (investigation)',
    cooldownSecs: 600,
    maxExecutions: 1,
    enabled: true,
    createdBy: 'usr_admin_01',
    createdAt: '2026-12-03T06:05:00.000Z',
  },
];

export const previewExecutions: PolicyExecutionItem[] = [
  {
    id: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E01',
    policyId: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P01',
    policyVersion: 1,
    investigationId: previewInvestigation.id,
    idempotencyKey: 'sha256:8f4e2a1b90c3',
    triggerEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2G', 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2J'],
    actionSummary: 'apply_firewall_profile (isolate-host v1 -> ast_01JQ8K3M4N5P6R7S8T9V0W1D01)',
    status: 'success',
    safetyChecks: [
      {
        name: 'global_rate_limit',
        passed: true,
        detail: '0 executions in the last minute (limit 5)',
      },
      {
        name: 'target_synthetic',
        passed: true,
        detail: 'ast_01JQ8K3M4N5P6R7S8T9V0W1D01 synthetic=true',
      },
    ],
    verificationResult: {
      result: 'confirmed',
      detail: { default_outgoing: 'deny', sensor_telemetry_path: 'open' },
    },
    startedAt: '2026-12-04T06:00:47.000Z',
    finishedAt: '2026-12-04T06:00:49.000Z',
  },
  {
    id: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E02',
    policyId: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P02',
    policyVersion: 1,
    investigationId: previewInvestigation.id,
    idempotencyKey: 'sha256:1b9d77cc301a',
    triggerEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2F'],
    actionSummary: 'preserve_evidence (inv_01JQ8K3M4N5P6R7S8T9V0W1X30)',
    status: 'rejected',
    safetyChecks: [
      {
        name: 'cooldown_window',
        passed: false,
        detail: 'Policy cooldown active (remaining 240s)',
      },
    ],
    startedAt: '2026-12-04T06:00:52.000Z',
    finishedAt: '2026-12-04T06:00:52.000Z',
  },
];

export const previewAuditRecords: AuditRecordItem[] = [
  {
    id: 'aud_01JQ8K3M4N5P6R7S8T9V0W1A01',
    at: '2026-12-04T06:00:47.000Z',
    actor: 'system:controller',
    action: 'execution.started',
    target: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E01',
    details: {
      investigation_id: previewInvestigation.id,
      policy_id: 'pol_01JQ8K3M4N5P6R7S8T9V0W1P01',
    },
  },
  {
    id: 'aud_01JQ8K3M4N5P6R7S8T9V0W1A02',
    at: '2026-12-04T06:00:49.000Z',
    actor: 'system:controller',
    action: 'execution.verified',
    target: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E01',
    details: { result: 'confirmed', default_outgoing: 'deny' },
  },
  {
    id: 'aud_01JQ8K3M4N5P6R7S8T9V0W1A03',
    at: '2026-12-04T06:00:52.000Z',
    actor: 'system:controller',
    action: 'execution.rejected',
    target: 'exe_01JQ8K3M4N5P6R7S8T9V0W1E02',
    details: { reason: 'cooldown_window' },
  },
];

export interface ReportSummaryItem {
  id: string;
  claim: string;
  evidenceKind: 'observed' | 'inferred' | 'predicted';
  supportingEventIds: string[];
  note?: string;
}

export interface AttackContextItem {
  tactic: string;
  source: string;
  evidenceKind: 'observed' | 'inferred' | 'predicted';
  supportingEventIds: string[];
}

export const previewReportSummary: ReportSummaryItem[] = [
  {
    id: 'sum_01',
    claim:
      'Interactive SSH session opened on decoy-shell-01 after a failed authentication attempt.',
    evidenceKind: 'observed',
    supportingEventIds: [
      'evt_01JQ8K3M4N5P6R7S8T9V0W1X2A',
      'evt_01JQ8K3M4N5P6R7S8T9V0W1X2B',
      'evt_01JQ8K3M4N5P6R7S8T9V0W1X2C',
    ],
  },
  {
    id: 'sum_02',
    claim:
      'BlackSpider behaviour rule flagged sensitive file read (/etc/shadow) following session commands.',
    evidenceKind: 'inferred',
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2E', 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2F'],
    note: 'Rule-based inference derived from observed command events.',
  },
  {
    id: 'sum_03',
    claim:
      'Outbound TCP:443 connection attempt to 198.51.100.7 was blocked by the egress firewall and matched Suricata signature 2010935.',
    evidenceKind: 'observed',
    supportingEventIds: [
      'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G',
      'evt_01JQ8K3M4N5P6R7S8T9V0W1X2H',
      'evt_01JQ8K3M4N5P6R7S8T9V0W1X2J',
      'evt_01JQ8K3M4N5P6R7S8T9V0W1X2K',
    ],
  },
  {
    id: 'sum_04',
    claim: 'Intent model predicted possible command-and-control follow-on tactic.',
    evidenceKind: 'predicted',
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2M'],
    note: 'Model output only — not an observed fact.',
  },
];

export const previewAttackContext: AttackContextItem[] = [
  {
    tactic: 'ET POLICY Outbound TLS to uncommon destination (Suricata rule 2010935)',
    source: 'Suricata ET Open rule metadata',
    evidenceKind: 'observed',
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2J'],
  },
  {
    tactic: 'Possible tactic: command-and-control (intent model output)',
    source: 'BlackSpider intent model',
    evidenceKind: 'predicted',
    supportingEventIds: ['evt_01JQ8K3M4N5P6R7S8T9V0W1X2M'],
  },
];

export { previewEnrichment, previewEvents, previewGraph, previewInvestigation, previewRisk };
