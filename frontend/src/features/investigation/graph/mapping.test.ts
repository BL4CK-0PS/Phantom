import { describe, expect, it } from 'vitest';
import type { InvestigationGraph } from '../../../lib/types';
import { toGraphElements } from './mapping';

const sampleGraph: InvestigationGraph = {
  nodes: [
    {
      id: 'evt_b',
      kind: 'event',
      label: 'Outbound connection attempt',
      timestamp: '2026-12-04T06:00:12.000Z',
      evidenceType: 'observed',
    },
    {
      id: 'evt_a',
      kind: 'event',
      label: 'Command received',
      timestamp: '2026-12-04T06:00:06.000Z',
      evidenceType: 'observed',
    },
    {
      id: 'evt_pred',
      kind: 'event',
      label: 'Model predicted tactic',
      timestamp: '2026-12-04T06:00:13.000Z',
      evidenceType: 'predicted',
    },
    {
      id: 'session_1',
      kind: 'session',
      label: 'SSH session s-1',
    },
    {
      id: 'sensor_bs',
      kind: 'sensor',
      label: 'BlackSpider bs-01',
      status: 'ok',
    },
  ],
  edges: [
    {
      id: 'edge_strong',
      source: 'evt_a',
      target: 'evt_b',
      relation: 'CORRELATED_WITH',
      method: 'community_id',
      confidence: 0.97,
      supportingEventIds: ['evt_a', 'evt_b'],
    },
    {
      id: 'edge_window',
      source: 'evt_b',
      target: 'evt_pred',
      relation: 'CORRELATED_WITH',
      method: 'destination_time_window',
      confidence: 0.56,
      supportingEventIds: ['evt_b', 'evt_pred'],
    },
  ],
};

describe('toGraphElements', () => {
  it('lays out context on the left, events in the middle, sensors on the right', () => {
    const { nodes } = toGraphElements(sampleGraph, 'evt_b');

    const byId = new Map(nodes.map((node) => [node.id, node]));
    expect(byId.get('session_1')?.position.x).toBe(0);
    expect(byId.get('evt_a')?.position).toEqual({ x: 280, y: 0 });
    expect(byId.get('evt_b')?.position).toEqual({ x: 280, y: 104 });
    expect(byId.get('evt_pred')?.position).toEqual({ x: 280, y: 208 });
    expect(byId.get('sensor_bs')?.position.x).toBe(560);

    expect(byId.get('evt_b')?.selected).toBe(true);
    expect(byId.get('evt_b')?.data.selected).toBe(true);
    expect(byId.get('evt_pred')?.ariaLabel).toContain('evidence type predicted');
  });

  it('distinguishes strong correlation edges from time-window matches', () => {
    const { edges } = toGraphElements(sampleGraph, undefined, 'edge_window');

    const strong = edges.find((edge) => edge.id === 'edge_strong');
    const timeWindow = edges.find((edge) => edge.id === 'edge_window');

    expect(strong?.style?.strokeDasharray).toBeUndefined();
    expect(strong?.ariaLabel).toContain('strong correlation');
    expect(strong?.selected).toBe(false);

    expect(timeWindow?.style?.strokeDasharray).toBe('6 4');
    expect(timeWindow?.ariaLabel).toContain('time-window match');
    expect(timeWindow?.selected).toBe(true);
  });
});
