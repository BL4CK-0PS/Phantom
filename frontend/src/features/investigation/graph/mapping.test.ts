import { MarkerType } from '@xyflow/react';
import { describe, expect, it } from 'vitest';
import type { InvestigationGraph } from '../../../lib/types';
import { edgeVisualSpec, toGraphElements } from './mapping';

const fullKindGraph: InvestigationGraph = {
  nodes: [
    {
      id: 'inv_1',
      kind: 'investigation',
      label: 'Case inv_1',
    },
    {
      id: 'ident_1',
      kind: 'identity',
      label: 'Attacker SSH identity',
    },
    {
      id: 'sess_1',
      kind: 'session',
      label: 'SSH session s-1',
    },
    {
      id: 'asset_1',
      kind: 'asset',
      label: 'decoy-shell-01',
    },
    {
      id: 'evt_obs',
      kind: 'event',
      label: 'Command received',
      timestamp: '2026-12-04T06:00:06.000Z',
      evidenceType: 'observed',
    },
    {
      id: 'evt_inf',
      kind: 'event',
      label: 'Sensor rule flagged',
      timestamp: '2026-12-04T06:00:09.000Z',
      evidenceType: 'inferred',
    },
    {
      id: 'evt_pred',
      kind: 'event',
      label: 'Model predicted tactic',
      timestamp: '2026-12-04T06:00:13.000Z',
      evidenceType: 'predicted',
    },
    {
      id: 'sensor_bs',
      kind: 'sensor',
      label: 'BlackSpider bs-01',
      status: 'ok',
    },
    {
      id: 'pol_1',
      kind: 'policy',
      label: 'Isolate decoy',
    },
    {
      id: 'act_1',
      kind: 'action',
      label: 'apply_firewall_profile',
      actionStatus: 'success',
    },
  ],
  edges: [
    {
      id: 'e_obs_by',
      source: 'evt_obs',
      target: 'sensor_bs',
      relation: 'OBSERVED_BY',
      supportingEventIds: ['evt_obs'],
    },
    {
      id: 'e_interacted',
      source: 'sess_1',
      target: 'asset_1',
      relation: 'INTERACTED_WITH',
      supportingEventIds: [],
    },
    {
      id: 'e_assoc',
      source: 'ident_1',
      target: 'sess_1',
      relation: 'ASSOCIATED_WITH',
      supportingEventIds: [],
    },
    {
      id: 'e_belongs',
      source: 'sess_1',
      target: 'inv_1',
      relation: 'BELONGS_TO',
      supportingEventIds: [],
    },
    {
      id: 'e_derived',
      source: 'evt_inf',
      target: 'evt_obs',
      relation: 'DERIVED_FROM',
      method: 'behaviour_rule',
      confidence: 0.78,
      supportingEventIds: ['evt_obs'],
    },
    {
      id: 'e_strong',
      source: 'evt_obs',
      target: 'evt_inf',
      relation: 'CORRELATED_WITH',
      method: 'community_id',
      confidence: 0.97,
      supportingEventIds: ['evt_obs', 'evt_inf'],
    },
    {
      id: 'e_window',
      source: 'evt_inf',
      target: 'evt_pred',
      relation: 'CORRELATED_WITH',
      method: 'destination_time_window',
      confidence: 0.56,
      supportingEventIds: ['evt_inf', 'evt_pred'],
    },
    {
      id: 'e_predicts',
      source: 'evt_pred',
      target: 'evt_obs',
      relation: 'PREDICTS',
      method: 'intent_model',
      confidence: 0.62,
      supportingEventIds: ['evt_obs'],
    },
    {
      id: 'e_trig',
      source: 'evt_obs',
      target: 'pol_1',
      relation: 'TRIGGERED_POLICY',
      supportingEventIds: ['evt_obs'],
    },
    {
      id: 'e_act',
      source: 'pol_1',
      target: 'act_1',
      relation: 'ACTIONED_BY',
      supportingEventIds: ['evt_obs'],
    },
  ],
};

describe('toGraphElements and edgeVisualSpec', () => {
  it('lays out all eight node types across deterministic columns with accessible labels', () => {
    const { nodes } = toGraphElements(fullKindGraph, 'evt_inf');
    const byId = new Map(nodes.map((node) => [node.id, node]));

    // Context column
    expect(byId.get('inv_1')?.position.x).toBe(0);
    expect(byId.get('ident_1')?.position.x).toBe(0);
    expect(byId.get('sess_1')?.position.x).toBe(0);
    expect(byId.get('asset_1')?.position.x).toBe(0);

    // Events column ordered chronologically
    expect(byId.get('evt_obs')?.position).toEqual({ x: 340, y: 0 });
    expect(byId.get('evt_inf')?.position).toEqual({ x: 340, y: 122 });
    expect(byId.get('evt_pred')?.position).toEqual({ x: 340, y: 244 });

    // Sensors and Controller columns
    expect(byId.get('sensor_bs')?.position.x).toBe(700);
    expect(byId.get('pol_1')?.position.x).toBe(1040);
    expect(byId.get('act_1')?.position.x).toBe(1040);

    // Accessible labels carry kind, evidence/status and degree
    expect(byId.get('evt_pred')?.ariaLabel).toContain('Predicted (model output)');
    expect(byId.get('sensor_bs')?.ariaLabel).toContain('sensor status Healthy');
    expect(byId.get('act_1')?.ariaLabel).toContain('action status Verified success');
  });

  it('encodes all nine edge relations with distinct strokes, dashes and arrowheads', () => {
    const { edges } = toGraphElements(fullKindGraph, undefined, 'e_window');
    const byId = new Map(edges.map((edge) => [edge.id, edge]));

    expect(byId.get('e_strong')?.style?.strokeDasharray).toBeUndefined();
    expect(byId.get('e_strong')?.markerEnd).toMatchObject({ type: MarkerType.ArrowClosed });
    expect(byId.get('e_strong')?.ariaLabel).toContain('strong correlation');

    expect(byId.get('e_window')?.style?.strokeDasharray).toBe('6 4');
    expect(byId.get('e_window')?.markerEnd).toMatchObject({ type: MarkerType.Arrow });
    expect(byId.get('e_window')?.ariaLabel).toContain('time-window match');
    expect(byId.get('e_window')?.selected).toBe(true);

    expect(byId.get('e_predicts')?.style?.strokeDasharray).toBe('3 3');
    expect(byId.get('e_predicts')?.markerEnd).toMatchObject({ type: MarkerType.Arrow });
    expect(byId.get('e_predicts')?.label).toContain('PREDICTS (model)');

    expect(byId.get('e_derived')?.style?.strokeDasharray).toBeUndefined();
    expect(byId.get('e_trig')?.style?.strokeDasharray).toBe('8 3');
    expect(byId.get('e_act')?.style?.strokeWidth).toBeGreaterThan(1.5);

    const spec = edgeVisualSpec(fullKindGraph.edges.find((e) => e.id === 'e_obs_by')!);
    expect(spec.label).toBe('OBSERVED BY');
    expect(spec.markerType).toBe(MarkerType.ArrowClosed);
  });

  it('highlights connected nodes and dims unrelated nodes when a node or edge is selected', () => {
    const { nodes, edges } = toGraphElements(fullKindGraph, undefined, undefined, 'pol_1');
    const nodeById = new Map(nodes.map((node) => [node.id, node]));
    const edgeById = new Map(edges.map((edge) => [edge.id, edge]));

    expect(nodeById.get('pol_1')?.data.selected).toBe(true);
    expect(nodeById.get('pol_1')?.data.dimmed).toBe(false);
    expect(nodeById.get('evt_obs')?.data.connected).toBe(true);
    expect(nodeById.get('act_1')?.data.connected).toBe(true);
    expect(nodeById.get('inv_1')?.data.dimmed).toBe(true);

    expect(edgeById.get('e_trig')?.style?.opacity).toBe(1);
    expect(edgeById.get('e_act')?.style?.opacity).toBe(1);
    expect(edgeById.get('e_belongs')?.style?.opacity).toBe(0.35);
  });
});
