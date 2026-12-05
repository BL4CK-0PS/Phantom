import { useMemo, type KeyboardEvent } from 'react';
import { Background, Controls, ReactFlow, type Edge } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { InvestigationGraph } from '../../../lib/types';
import { EmptyState } from '../../../components/EmptyState';
import { EvidenceNode } from './EvidenceNode';
import { GraphLegend } from './GraphLegend';
import { toGraphElements, type PhantomFlowNode } from './mapping';

const nodeTypes = { phantom: EvidenceNode };

export interface EvidenceGraphProps {
  graph: InvestigationGraph;
  selectedEventId?: string;
  selectedEdgeId?: string;
  onSelectEvent: (eventId: string) => void;
  onSelectEdge: (edgeId: string) => void;
}

/**
 * Evidence graph for the investigation workspace.
 *
 * It renders only the `{ nodes, edges }` the API supplies; correlation itself
 * stays in the backend. Edge line style shows correlation strength, and
 * selecting an edge opens its method, confidence and supporting events in the
 * details panel.
 */
export function EvidenceGraph({
  graph,
  selectedEventId,
  selectedEdgeId,
  onSelectEvent,
  onSelectEdge,
}: EvidenceGraphProps) {
  const { nodes, edges } = useMemo(
    () => toGraphElements(graph, selectedEventId, selectedEdgeId),
    [graph, selectedEventId, selectedEdgeId],
  );

  if (graph.nodes.length === 0) {
    return (
      <EmptyState title="No evidence graph yet">
        This investigation has no graph nodes. Evidence appears here once the backend links it.
      </EmptyState>
    );
  }

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    const target = event.target as HTMLElement | null;
    if (!target) return;

    const nodeElement = target.closest('.react-flow__node');
    const nodeId = nodeElement?.getAttribute('data-id');
    if (nodeId) {
      const matchingNode = graph.nodes.find((candidate) => candidate.id === nodeId);
      if (matchingNode?.kind === 'event') {
        event.preventDefault();
        onSelectEvent(nodeId);
      }
      return;
    }

    const edgeElement = target.closest('.react-flow__edge');
    const edgeId = edgeElement?.getAttribute('data-id');
    if (edgeId) {
      event.preventDefault();
      onSelectEdge(edgeId);
    }
  };

  return (
    <div className="border-border-subtle flex h-full min-h-0 flex-col overflow-hidden rounded-md border">
      <div
        className="h-full min-h-[22rem] flex-1"
        data-testid="evidence-graph"
        onKeyDown={handleKeyDown}
      >
        <ReactFlow<PhantomFlowNode, Edge>
          className="graph-canvas"
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          minZoom={0.25}
          maxZoom={1.6}
          nodesDraggable={false}
          nodesConnectable={false}
          edgesFocusable
          nodesFocusable
          onNodeClick={(_, node) => {
            if (node.data.node.kind === 'event') onSelectEvent(node.id);
          }}
          onEdgeClick={(_, edge) => onSelectEdge(edge.id)}
          ariaLabelConfig={{
            'node.a11yDescription.default': 'Press Enter to select this graph item.',
            'edge.a11yDescription.default': 'Press Enter to inspect this evidence link.',
          }}
        >
          <Background color="var(--border-subtle)" gap={18} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <GraphLegend />
    </div>
  );
}
