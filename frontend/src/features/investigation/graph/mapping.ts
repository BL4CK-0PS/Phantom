import type { Edge, Node } from '@xyflow/react';
import type {
  GraphEdgeModel,
  GraphNodeKind,
  GraphNodeModel,
  InvestigationGraph,
} from '../../../lib/types';
import { NODE_KIND_LABELS, isTimeWindowMethod } from '../../../lib/format';

export interface PhantomNodeData extends Record<string, unknown> {
  node: GraphNodeModel;
  /** True when this node represents the event selected elsewhere in the workspace. */
  selected: boolean;
}

export type PhantomFlowNode = Node<PhantomNodeData, 'phantom'>;

/** Left-to-right reading order: context, then events, then what observed them. */
const COLUMN_X: Record<GraphNodeKind, number> = {
  session: 0,
  asset: 0,
  identity: 0,
  policy: 0,
  action: 280,
  event: 280,
  sensor: 560,
};

const ROW_HEIGHT = 104;

function compareEvents(a: GraphNodeModel, b: GraphNodeModel): number {
  if (a.kind === 'event' && b.kind === 'event' && a.timestamp && b.timestamp) {
    return a.timestamp.localeCompare(b.timestamp);
  }
  return a.id.localeCompare(b.id);
}

/** Deterministic layout so the same investigation always renders the same way. */
function layout(graph: InvestigationGraph): Map<string, { x: number; y: number }> {
  const positions = new Map<string, { x: number; y: number }>();
  const rowsByColumn = new Map<number, number>();
  const ordered = [...graph.nodes].sort(compareEvents);

  for (const node of ordered) {
    const x = COLUMN_X[node.kind];
    const row = rowsByColumn.get(x) ?? 0;
    positions.set(node.id, { x, y: row * ROW_HEIGHT });
    rowsByColumn.set(x, row + 1);
  }
  return positions;
}

export function toGraphElements(
  graph: InvestigationGraph,
  selectedEventId?: string,
  selectedEdgeId?: string,
): { nodes: PhantomFlowNode[]; edges: Edge[] } {
  const positions = layout(graph);

  const nodes: PhantomFlowNode[] = graph.nodes.map((node) => ({
    id: node.id,
    type: 'phantom',
    position: positions.get(node.id) ?? { x: 0, y: 0 },
    data: { node, selected: node.id === selectedEventId },
    draggable: false,
    selected: node.id === selectedEventId,
    ariaLabel: `${NODE_KIND_LABELS[node.kind]}: ${node.label}${
      node.evidenceType ? `, evidence type ${node.evidenceType}` : ''
    }`,
  }));

  const edges: Edge[] = graph.edges.map((edge) => {
    const strong = edge.method ? !isTimeWindowMethod(edge.method) : true;
    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.relation,
      type: 'smoothstep',
      animated: false,
      selected: edge.id === selectedEdgeId,
      interactionWidth: 24,
      style: {
        stroke: edge.id === selectedEdgeId ? 'var(--focus)' : 'var(--border)',
        strokeWidth: edge.id === selectedEdgeId ? 2 : 1.4,
        strokeDasharray: strong ? undefined : '6 4',
      },
      labelStyle: { fill: 'var(--text-muted)', fontSize: 10 },
      labelBgStyle: { fill: 'var(--surface)' },
      ariaLabel: edgeAriaLabel(edge, strong),
    };
  });

  return { nodes, edges };
}

function edgeAriaLabel(edge: GraphEdgeModel, strong: boolean): string {
  const parts = [edge.relation.replace(/_/g, ' ')];
  if (edge.method) parts.push(`method ${edge.method}`);
  if (typeof edge.confidence === 'number') parts.push(`confidence ${edge.confidence.toFixed(2)}`);
  parts.push(strong ? 'strong correlation' : 'time-window match');
  return parts.join(', ');
}
