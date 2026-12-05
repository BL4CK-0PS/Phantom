import { describe, expect, it } from 'vitest';
import {
  buildAttackContextItems,
  buildReportSummaryItems,
  formatActionSummary,
  mapEvent,
  mapGraph,
  mapPolicyExecution,
  mapRiskAssessment,
  mapSensor,
} from './mappers';
import {
  mockEvents,
  mockExecutions,
  mockInvestigationGraph,
  mockRiskAssessment,
  mockSensors,
} from './mocks/data';

describe('API DTO mappers', () => {
  it('formats both ActionSpecDto and ResolvedActionDto targets safely', () => {
    expect(
      formatActionSummary({
        type: 'apply_firewall_profile',
        target: { type: 'investigation_asset' },
        profile_id: 'isolate-host',
        profile_version: 1,
      }),
    ).toBe('apply_firewall_profile(investigation_asset, isolate-host v1)');

    expect(
      formatActionSummary({
        type: 'apply_firewall_profile',
        asset_id: 'ast_01',
        profile_id: 'isolate-host',
        profile_version: 2,
      }),
    ).toBe('apply_firewall_profile(ast_01, isolate-host v2)');

    expect(formatActionSummary({ type: 'preserve_evidence' })).toBe('preserve_evidence');
    expect(formatActionSummary({ type: 'preserve_evidence', investigation_id: 'inv_01' })).toBe(
      'preserve_evidence(inv_01)',
    );
    expect(formatActionSummary(null)).toBe('Unresolved action');
  });

  it('builds AttackContextItem entries with deduplicated supportingEventIds', () => {
    const base = mapEvent(mockEvents[0]);
    const items = buildAttackContextItems([
      {
        ...base,
        id: 'evt_a',
        evidenceType: 'predicted',
        data: { tactic: 'command-and-control' },
      },
      {
        ...base,
        id: 'evt_b',
        evidenceType: 'predicted',
        data: { tactic: 'command-and-control', mitre: { tactic: ['execution'] } },
      },
    ]);

    expect(items).toEqual([
      {
        tactic: 'command-and-control',
        evidenceKind: 'predicted',
        source: `${base.source.sensor} (${base.source.sensorId})`,
        supportingEventIds: ['evt_a', 'evt_b'],
      },
      {
        tactic: 'execution',
        evidenceKind: 'predicted',
        source: `${base.source.sensor} rule metadata`,
        supportingEventIds: ['evt_b'],
      },
    ]);
  });

  it('maps mock DTO payloads cleanly without conflating evidence types or risk/confidence', () => {
    const events = mockEvents.map(mapEvent);
    const sensors = mockSensors.map(mapSensor);
    const graph = mapGraph(mockInvestigationGraph, events, sensors);
    const risk = mapRiskAssessment(mockRiskAssessment);
    const executions = mockExecutions.map(mapPolicyExecution);
    const summaries = buildReportSummaryItems(events);

    expect(events.length).toBeGreaterThan(0);
    expect(graph.nodes.length).toBe(mockInvestigationGraph.nodes.length);
    expect(risk.score).toBe(mockRiskAssessment.score);
    expect(risk.confidence).toBe(mockRiskAssessment.confidence);
    expect(executions.length).toBe(mockExecutions.length);
    expect(summaries.some((item) => item.evidenceKind === 'observed')).toBe(true);
  });
});
