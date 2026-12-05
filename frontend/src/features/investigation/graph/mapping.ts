import { MarkerType, type Edge, type Node } from '@xyflow/react';
import type {
  GraphEdgeModel,
  GraphNodeKind,
  GraphNodeModel,
  GraphRelation,
  InvestigationGraph,
} from '../../../lib/types';
import {
  ACTION_STATUS_LABELS,
  EVIDENCE_LABELS,
  NODE_KIND_LABELS,
  SENSOR_STATUS_LABELS,
  formatConfidence,
  isTimeWindowMethod,
} from '../../../lib/format';

export interface PhantomNodeData extends Record<string, unknown> {
  node: GraphNodeModel;
  /** True when this node represents the currently selected graph item. */
  selected: boolean;
  /** True when directly connected to the current selection. */
  connected: boolean;
  /** True when another item is selected and this node is not connected to it. */
  dimmed: boolean;
  /** Number of edges incident to this node. */
  degree: number;
}

export type PhantomFlowNode = Node<PhantomNodeData, 'phantom'>;

/** Left-to-right reading order: context entities -> events -> sensors -> controller. */
export const COLUMN_X: Record<GraphNodeKind, number> = {
  investigation: 0,
  identity: 0,
  session: 0,
  asset: 0,
  event: 340,
  sensor: 700,
  policy: 1040,
  action: 1040,
};

const ROW_HEIGHT = 122;

function compareNodes(a: GraphNodeModel, b: GraphNodeModel): number {
  if (a.kind === 'event' && b.kind === 'event' && a.timestamp && b.timestamp) {
    const cmp = a.timestamp.localeCompare(b.timestamp);
    if (cmp !== 0) return cmp;
  }
  return a.id.localeCompare(b.id);
}

/** Deterministic layout so the same investigation always renders the same way. */
function layout(graph: InvestigationGraph): Map<string, { x: number; y: number }> {
  const positions = new Map<string, { x: number; y: number }>();
  const rowsByColumn = new Map<number, number>();
  const ordered = [...graph.nodes].sort(compareNodes);

  for (const node of ordered) {
    const x = COLUMN_X[node.kind];
    const row = rowsByColumn.get(x) ?? 0;
    positions.set(node.id, { x, y: row * ROW_HEIGHT });
    rowsByColumn.set(x, row + 1);
  }
  return positions;
}

export interface EdgeVisualSpec {
  stroke: string;
  strokeDasharray?: string;
  strokeWidth: number;
  markerType: MarkerType;
  label: string;
  certaintyCue: string;
}

/**
 * Semantic visual styling for every documented `GraphRelation`.
 *
 * Confirmed/structural relationships use solid lines and closed arrowheads;
 * time-window correlations and model predictions use dashed/dotted lines and
 * open arrowheads so they can never be mistaken for confirmed observations.
 */
export function edgeVisualSpec(edge: GraphEdgeModel): EdgeVisualSpec {
  const relationLabel = edge.relation.replace(/_/g, ' ');
  const isTimeWindow = Boolean(edge.method && isTimeWindowMethod(edge.method));

  switch (edge.relation) {
    case 'PREDICTS':
      return {
        stroke: 'var(--evidence-predicted)',
        strokeDasharray: '3 3',
        strokeWidth: 1.8,
        markerType: MarkerType.Arrow,
        label:
          typeof edge.confidence === 'number'
            ? `PREDICTS (model) · ${edge.confidence.toFixed(2)}`
            : 'PREDICTS (model output)',
        certaintyCue: 'model prediction, not observed fact',
      };
    case 'DERIVED_FROM':
      return {
        stroke: 'var(--evidence-inferred)',
        strokeWidth: 1.8,
        markerType: MarkerType.ArrowClosed,
        label:
          typeof edge.confidence === 'number'
            ? `DERIVED FROM · ${edge.confidence.toFixed(2)}`
            : 'DERIVED FROM',
        certaintyCue: 'rule-based inference derived from evidence',
      };
    case 'CORRELATED_WITH':
      if (isTimeWindow) {
        return {
          stroke: 'var(--evidence-correlated)',
          strokeDasharray: '6 4',
          strokeWidth: 1.8,
          markerType: MarkerType.Arrow,
          label:
            typeof edge.confidence === 'number'
              ? `Time-window · ${edge.confidence.toFixed(2)}`
              : 'Time-window correlation',
          certaintyCue: 'time-window match (weaker than explicit identifier)',
        };
      }
      return {
        stroke: 'var(--evidence-correlated)',
        strokeWidth: 2,
        markerType: MarkerType.ArrowClosed,
        label: edge.method
          ? `${edge.method}${typeof edge.confidence === 'number' ? ` · ${edge.confidence.toFixed(2)}` : ''}`
          : relationLabel,
        certaintyCue: 'strong correlation on explicit identifier',
      };
    case 'TRIGGERED_POLICY':
      return {
        stroke: 'var(--risk-high)',
        strokeDasharray: '8 3',
        strokeWidth: 1.8,
        markerType: MarkerType.ArrowClosed,
        label: 'TRIGGERED POLICY',
        certaintyCue: 'evidence caused policy evaluation',
      };
    case 'ACTIONED_BY':
      return {
        stroke: 'var(--action-success)',
        strokeWidth: 2.2,
        markerType: MarkerType.ArrowClosed,
        label: 'ACTIONED BY',
        certaintyCue: 'policy execution performed bounded action',
      };
    case 'OBSERVED_BY':
    case 'INTERACTED_WITH':
    case 'ASSOCIATED_WITH':
    case 'BELONGS_TO':
    default:
      return {
        stroke: 'var(--border)',
        strokeWidth: 1.5,
        markerType: MarkerType.ArrowClosed,
        label: relationLabel,
        certaintyCue: 'structural observation relationship',
      };
  }
}

export const RELATION_DESCRIPTIONS: Record<GraphRelation, string> = {
  OBSERVED_BY: 'Event was recorded directly by a sensor',
  INTERACTED_WITH: 'Session interacted with a synthetic asset or decoy',
  ASSOCIATED_WITH: 'Explicitly supported structural association',
  CORRELATED_WITH: 'Events linked by a documented correlation method',
  DERIVED_FROM: 'Inference derived from supporting observations',
  PREDICTS: 'Model output predicting a possible behavior (not observed)',
  BELONGS_TO: 'Entity belongs to a session, investigation, or organization',
  TRIGGERED_POLICY: 'Supported evidence triggered a policy evaluation',
  ACTIONED_BY: 'Policy execution performed a bounded lab action',
};

export interface SelectionConnectivity {
  activeNodeId?: string;
  activeEdgeId?: string;
  connectedNodeIds: Set<string>;
  connectedEdgeIds: Set<string>;
}

export function computeConnectivity(
  graph: InvestigationGraph,
  selectedEventId?: string,
  selectedNodeId?: string,
  selectedEdgeId?: string,
): SelectionConnectivity {
  const activeNodeId = selectedEventId ?? selectedNodeId;
  const connectedNodeIds = new Set<string>();
  const connectedEdgeIds = new Set<string>();

  if (selectedEdgeId) {
    const edge = graph.edges.find((candidate) => candidate.id === selectedEdgeId);
    if (edge) {
      connectedEdgeIds.add(edge.id);
      connectedNodeIds.add(edge.source);
      connectedNodeIds.add(edge.target);
      for (const supportingId of edge.supportingEventIds) {
        connectedNodeIds.add(supportingId);
      }
    }
    return { activeEdgeId: selectedEdgeId, connectedNodeIds, connectedEdgeIds };
  }

  if (activeNodeId) {
    connectedNodeIds.add(activeNodeId);
    for (const edge of graph.edges) {
      if (edge.source === activeNodeId || edge.target === activeNodeId) {
        connectedEdgeIds.add(edge.id);
        connectedNodeIds.add(edge.source);
        connectedNodeIds.add(edge.target);
      }
    }
  }

  return { activeNodeId, connectedNodeIds, connectedEdgeIds };
}

export function toGraphElements(
  graph: InvestigationGraph,
  selectedEventId?: string,
  selectedEdgeId?: string,
  selectedNodeId?: string,
): { nodes: PhantomFlowNode[]; edges: Edge[]; connectivity: SelectionConnectivity } {
  const positions = layout(graph);
  const connectivity = computeConnectivity(graph, selectedEventId, selectedNodeId, selectedEdgeId);
  const hasSelection = Boolean(connectivity.activeNodeId || connectivity.activeEdgeId);

  const degrees = new Map<string, number>();
  for (const edge of graph.edges) {
    degrees.set(edge.source, (degrees.get(edge.source) ?? 0) + 1);
    degrees.set(edge.target, (degrees.get(edge.target) ?? 0) + 1);
  }

  const nodes: PhantomFlowNode[] = graph.nodes.map((node) => {
    const selected = node.id === connectivity.activeNodeId;
    const connected = !selected && connectivity.connectedNodeIds.has(node.id);
    const dimmed = hasSelection && !selected && !connected;
    const degree = degrees.get(node.id) ?? 0;

    return {
      id: node.id,
      type: 'phantom',
      position: positions.get(node.id) ?? { x: 0, y: 0 },
      data: { node, selected, connected, dimmed, degree },
      draggable: false,
      selected,
      ariaLabel: nodeAriaLabel(node, degree),
    };
  });

  const edges: Edge[] = graph.edges.map((edge) => {
    const spec = edgeVisualSpec(edge);
    const selected = edge.id === selectedEdgeId;
    const connected = !selected && connectivity.connectedEdgeIds.has(edge.id);
    const dimmed = hasSelection && !selected && !connected;

    const stroke = selected ? 'var(--focus)' : spec.stroke;
    const strokeWidth = selected
      ? spec.strokeWidth + 1.2
      : connected
        ? spec.strokeWidth + 0.5
        : spec.strokeWidth;

    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: spec.label,
      type: 'smoothstep',
      animated: false,
      selected,
      interactionWidth: 24,
      markerEnd: {
        type: spec.markerType,
        color: stroke,
        width: 16,
        height: 16,
      },
      style: {
        stroke,
        strokeWidth,
        strokeDasharray: spec.strokeDasharray,
        opacity: dimmed ? 0.35 : 1,
      },
      labelStyle: {
        fill: selected ? 'var(--text)' : 'var(--text-muted)',
        fontSize: 10,
        fontWeight: selected || connected ? 600 : 500,
        opacity: dimmed ? 0.45 : 1,
      },
      labelBgStyle: {
        fill: 'var(--surface-raised)',
        fillOpacity: dimmed ? 0.55 : 0.92,
      },
      labelBgPadding: [4, 2],
      labelBgBorderRadius: 3,
      ariaLabel: edgeAriaLabel(edge, spec.certaintyCue),
    };
  });

  return { nodes, edges, connectivity };
}

export function nodeAriaLabel(node: GraphNodeModel, degree: number): string {
  const parts = [`${NODE_KIND_LABELS[node.kind]}: ${node.label}`];
  if (node.evidenceType) {
    parts.push(`evidence type ${EVIDENCE_LABELS[node.evidenceType]}`);
  }
  if (node.status) {
    parts.push(`sensor status ${SENSOR_STATUS_LABELS[node.status]}`);
  }
  if (node.actionStatus) {
    parts.push(`action status ${ACTION_STATUS_LABELS[node.actionStatus]}`);
  }
  parts.push(`${degree} connected link${degree === 1 ? '' : 's'}`);
  return parts.join(', ');
}

export function edgeAriaLabel(edge: GraphEdgeModel, certaintyCue: string): string {
  const parts = [edge.relation.replace(/_/g, ' ')];
  if (edge.method) parts.push(`method ${edge.method}`);
  if (typeof edge.confidence === 'number')
    parts.push(`confidence ${formatConfidence(edge.confidence)}`);
  parts.push(certaintyCue);
  parts.push(
    `${edge.supportingEventIds.length} supporting event${edge.supportingEventIds.length === 1 ? '' : 's'}`,
  );
  return parts.join(', ');
}
