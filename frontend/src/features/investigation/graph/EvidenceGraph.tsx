import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Background, Controls, ReactFlow, type Edge, type ReactFlowInstance } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import type { GraphEdgeModel, GraphNodeKind, InvestigationGraph } from '../../../lib/types';
import {
  ACTION_STATUS_LABELS,
  EVIDENCE_LABELS,
  NODE_KIND_LABELS,
  SENSOR_STATUS_LABELS,
  formatConfidence,
} from '../../../lib/format';
import { CorrelationBadge } from '../../../components/CorrelationBadge';
import { EmptyState } from '../../../components/EmptyState';
import { EvidenceBadge } from '../../../components/EvidenceBadge';
import { EvidenceNode } from './EvidenceNode';
import { GraphLegend } from './GraphLegend';
import {
  COLUMN_X,
  RELATION_DESCRIPTIONS,
  edgeVisualSpec,
  toGraphElements,
  type PhantomFlowNode,
} from './mapping';

const nodeTypes = { phantom: EvidenceNode };

export interface EvidenceGraphProps {
  graph: InvestigationGraph;
  selectedEventId?: string;
  selectedNodeId?: string;
  selectedEdgeId?: string;
  onSelectEvent: (eventId: string) => void;
  onSelectNode?: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onClearSelection?: () => void;
}

type GraphViewMode = 'canvas' | 'outline';

const KIND_ORDER: GraphNodeKind[] = [
  'investigation',
  'identity',
  'session',
  'asset',
  'event',
  'sensor',
  'policy',
  'action',
];

function nodeLabel(graph: InvestigationGraph, id: string): string {
  return graph.nodes.find((node) => node.id === id)?.label ?? id;
}

/**
 * Evidence graph for the investigation workspace.
 *
 * Renders only `{ nodes, edges }` supplied by the backend. Supports both an
 * interactive React Flow canvas (with column-aware keyboard navigation,
 * connected-evidence highlighting, Enter/Space selection and Escape clearing)
 * and a linear Accessible Outline view for screen-reader / keyboard inspection.
 */
export function EvidenceGraph({
  graph,
  selectedEventId,
  selectedNodeId,
  selectedEdgeId,
  onSelectEvent,
  onSelectNode,
  onSelectEdge,
  onClearSelection,
}: EvidenceGraphProps) {
  const [viewMode, setViewMode] = useState<GraphViewMode>('canvas');
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [announcement, setAnnouncement] = useState<string>('');
  const containerRef = useRef<HTMLDivElement>(null);
  const flowInstanceRef = useRef<ReactFlowInstance<PhantomFlowNode, Edge> | null>(null);
  const hadSelectionRef = useRef(false);

  const { nodes, edges, connectivity } = useMemo(
    () => toGraphElements(graph, selectedEventId, selectedEdgeId, selectedNodeId),
    [graph, selectedEventId, selectedEdgeId, selectedNodeId],
  );

  useEffect(() => {
    if (viewMode !== 'canvas') return;
    const container = containerRef.current;
    const fit = () => {
      void flowInstanceRef.current?.fitView({ padding: 0.16, maxZoom: 1 });
    };
    const rafId = window.requestAnimationFrame(fit);
    if (!container || typeof ResizeObserver === 'undefined') {
      return () => window.cancelAnimationFrame(rafId);
    }
    const observer = new ResizeObserver(() => {
      fit();
    });
    observer.observe(container);
    return () => {
      window.cancelAnimationFrame(rafId);
      observer.disconnect();
    };
  }, [nodes.length, edges.length, viewMode]);

  const hasSelection = Boolean(selectedEventId || selectedNodeId || selectedEdgeId);

  useEffect(() => {
    if (selectedEdgeId) {
      hadSelectionRef.current = true;
      const edge = graph.edges.find((candidate) => candidate.id === selectedEdgeId);
      if (edge) {
        const parts = [`Selected link ${edge.relation.replace(/_/g, ' ')}`];
        if (edge.method) parts.push(`method ${edge.method}`);
        if (typeof edge.confidence === 'number') {
          parts.push(`confidence ${formatConfidence(edge.confidence)}`);
        }
        parts.push(
          `${edge.supportingEventIds.length} supporting event${edge.supportingEventIds.length === 1 ? '' : 's'}`,
        );
        setAnnouncement(parts.join(', ') + '.');
      }
      return;
    }

    const activeNodeId = selectedEventId ?? selectedNodeId;
    if (activeNodeId) {
      hadSelectionRef.current = true;
      const node = graph.nodes.find((candidate) => candidate.id === activeNodeId);
      if (node) {
        const linkedCount = connectivity.connectedEdgeIds.size;
        const evidencePart = node.evidenceType ? `, ${EVIDENCE_LABELS[node.evidenceType]}` : '';
        setAnnouncement(
          `Selected ${NODE_KIND_LABELS[node.kind]}: ${node.label}${evidencePart}. ${linkedCount} connected link${linkedCount === 1 ? '' : 's'}.`,
        );
      }
      return;
    }

    if (hadSelectionRef.current) {
      hadSelectionRef.current = false;
      setAnnouncement('Graph selection cleared.');
    }
  }, [
    connectivity.connectedEdgeIds.size,
    graph.edges,
    graph.nodes,
    selectedEdgeId,
    selectedEventId,
    selectedNodeId,
  ]);

  if (graph.nodes.length === 0) {
    return (
      <EmptyState title="No evidence graph yet">
        This investigation has no graph nodes. Evidence appears here once the backend links it.
      </EmptyState>
    );
  }

  const activateNode = (nodeId: string) => {
    const matchingNode = graph.nodes.find((candidate) => candidate.id === nodeId);
    if (!matchingNode) return;
    if (matchingNode.kind === 'event') {
      onSelectEvent(nodeId);
    } else {
      onSelectNode?.(nodeId);
    }
  };

  const focusNodeElement = (nodeId: string) => {
    const el = containerRef.current?.querySelector<HTMLElement>(
      `.react-flow__node[data-id="${CSS.escape(nodeId)}"]`,
    );
    el?.focus();
  };

  const focusEdgeElement = (edgeId: string) => {
    const el = containerRef.current?.querySelector<HTMLElement>(
      `.react-flow__edge[data-id="${CSS.escape(edgeId)}"]`,
    );
    el?.focus();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Escape') {
      if (hasSelection && onClearSelection) {
        event.preventDefault();
        event.stopPropagation();
        onClearSelection();
      }
      return;
    }

    const target = event.target as HTMLElement | null;
    if (!target) return;

    const nodeElement = target.closest<HTMLElement>('.react-flow__node');
    const edgeElement = target.closest<HTMLElement>('.react-flow__edge');
    const focusedNodeId = nodeElement?.getAttribute('data-id') ?? null;
    const focusedEdgeId = edgeElement?.getAttribute('data-id') ?? null;

    if (event.key === 'Enter' || event.key === ' ') {
      if (focusedNodeId) {
        event.preventDefault();
        event.stopPropagation();
        activateNode(focusedNodeId);
        return;
      }
      if (focusedEdgeId) {
        event.preventDefault();
        event.stopPropagation();
        onSelectEdge(focusedEdgeId);
      }
      return;
    }

    const navKeys = ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End'];
    if (!navKeys.includes(event.key) || (!focusedNodeId && !focusedEdgeId)) return;

    event.preventDefault();
    event.stopPropagation();

    // Group node IDs by visual column, sorted top-to-bottom within each column.
    const columnKeys = Array.from(new Set(nodes.map((n) => n.position.x))).sort((a, b) => a - b);
    const columns = columnKeys.map((x) =>
      nodes
        .filter((n) => n.position.x === x)
        .sort((a, b) => a.position.y - b.position.y)
        .map((n) => n.id),
    );
    const orderedEdgeIds = edges.map((e) => e.id);

    if (event.key === 'Home') {
      if (columns[0]?.[0]) focusNodeElement(columns[0][0]);
      return;
    }

    if (event.key === 'End') {
      if (orderedEdgeIds.length > 0) {
        focusEdgeElement(orderedEdgeIds[orderedEdgeIds.length - 1]);
      } else {
        const lastCol = columns[columns.length - 1];
        if (lastCol?.length) focusNodeElement(lastCol[lastCol.length - 1]);
      }
      return;
    }

    if (focusedNodeId) {
      const colIndex = columns.findIndex((col) => col.includes(focusedNodeId));
      if (colIndex === -1) return;
      const col = columns[colIndex];
      const rowIndex = col.indexOf(focusedNodeId);

      if (event.key === 'ArrowDown') {
        const nextId = col[(rowIndex + 1) % col.length];
        focusNodeElement(nextId);
      } else if (event.key === 'ArrowUp') {
        const prevId = col[(rowIndex - 1 + col.length) % col.length];
        focusNodeElement(prevId);
      } else if (event.key === 'ArrowRight') {
        if (colIndex + 1 < columns.length) {
          const nextCol = columns[colIndex + 1];
          focusNodeElement(nextCol[Math.min(rowIndex, nextCol.length - 1)]);
        } else if (orderedEdgeIds.length > 0) {
          focusEdgeElement(orderedEdgeIds[0]);
        }
      } else if (event.key === 'ArrowLeft') {
        if (colIndex > 0) {
          const prevCol = columns[colIndex - 1];
          focusNodeElement(prevCol[Math.min(rowIndex, prevCol.length - 1)]);
        }
      }
      return;
    }

    if (focusedEdgeId) {
      const edgeIdx = orderedEdgeIds.indexOf(focusedEdgeId);
      if (edgeIdx === -1) return;
      if (event.key === 'ArrowDown' || event.key === 'ArrowRight') {
        focusEdgeElement(orderedEdgeIds[(edgeIdx + 1) % orderedEdgeIds.length]);
      } else if (event.key === 'ArrowUp') {
        focusEdgeElement(
          orderedEdgeIds[(edgeIdx - 1 + orderedEdgeIds.length) % orderedEdgeIds.length],
        );
      } else if (event.key === 'ArrowLeft') {
        const lastCol = columns[columns.length - 1];
        if (lastCol?.length) focusNodeElement(lastCol[0]);
      }
    }
  };

  const hoveredEdge = hoveredEdgeId
    ? graph.edges.find((candidate) => candidate.id === hoveredEdgeId)
    : undefined;

  return (
    <div
      className="border-border-subtle flex h-full min-h-0 flex-col overflow-hidden rounded-md border"
      onKeyDown={(event) => {
        if (event.key === 'Escape' && hasSelection && onClearSelection) {
          event.preventDefault();
          event.stopPropagation();
          onClearSelection();
        }
      }}
    >
      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="sr-only"
        data-testid="graph-announcer"
      >
        {announcement}
      </div>

      <div className="border-border-subtle flex flex-wrap items-center justify-between gap-2 border-b px-3 py-1.5 text-[0.6875rem]">
        <div className="flex items-center gap-1" role="group" aria-label="Graph view mode">
          <button
            type="button"
            aria-pressed={viewMode === 'canvas'}
            className={`rounded px-2 py-0.5 font-medium ${
              viewMode === 'canvas'
                ? 'bg-surface-inset text-text border-border border'
                : 'text-text-muted hover:text-text border border-transparent'
            }`}
            onClick={() => {
              setViewMode('canvas');
              setAnnouncement('Switched to interactive graph canvas.');
            }}
          >
            Canvas
          </button>
          <button
            type="button"
            aria-pressed={viewMode === 'outline'}
            className={`rounded px-2 py-0.5 font-medium ${
              viewMode === 'outline'
                ? 'bg-surface-inset text-text border-border border'
                : 'text-text-muted hover:text-text border border-transparent'
            }`}
            onClick={() => {
              setViewMode('outline');
              setAnnouncement('Switched to accessible graph outline.');
            }}
          >
            Accessible outline
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {hasSelection ? (
            <>
              <span className="text-text-muted">
                {connectivity.connectedNodeIds.size} connected node
                {connectivity.connectedNodeIds.size === 1 ? '' : 's'}
              </span>
              {onClearSelection ? (
                <button
                  type="button"
                  className="border-border-subtle text-text hover:border-border rounded border px-2 py-0.5 font-medium"
                  onClick={onClearSelection}
                >
                  Clear selection (Esc)
                </button>
              ) : null}
            </>
          ) : (
            <span className="text-text-muted hidden sm:inline">
              Keys: Tab / Arrows navigate · Enter / Space select · Esc clear
            </span>
          )}
        </div>
      </div>

      {viewMode === 'outline' ? (
        <AccessibleGraphOutline
          graph={graph}
          connectivity={connectivity}
          selectedEventId={selectedEventId}
          selectedNodeId={selectedNodeId}
          selectedEdgeId={selectedEdgeId}
          onSelectNode={activateNode}
          onSelectEdge={onSelectEdge}
        />
      ) : (
        <div
          ref={containerRef}
          className="relative h-[22rem] min-h-[22rem] lg:h-full lg:min-h-0 lg:flex-1"
          data-testid="evidence-graph"
          onKeyDown={handleKeyDown}
        >
          <ReactFlow<PhantomFlowNode, Edge>
            className="graph-canvas"
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            fitView
            fitViewOptions={{ padding: 0.16, maxZoom: 1 }}
            onInit={(instance) => {
              flowInstanceRef.current = instance;
              window.requestAnimationFrame(() => {
                void instance.fitView({ padding: 0.16, maxZoom: 1 });
              });
            }}
            minZoom={0.25}
            maxZoom={1.6}
            nodesDraggable={false}
            nodesConnectable={false}
            edgesFocusable
            nodesFocusable
            onNodeClick={(_, node) => activateNode(node.id)}
            onEdgeClick={(_, edge) => onSelectEdge(edge.id)}
            onEdgeMouseEnter={(_, edge) => setHoveredEdgeId(edge.id)}
            onEdgeMouseLeave={() => setHoveredEdgeId(null)}
            ariaLabelConfig={{
              'node.a11yDescription.default':
                'Press Enter or Space to select. Use Arrow keys to move across nodes, Escape to clear.',
              'edge.a11yDescription.default':
                'Press Enter or Space to inspect this link. Use Arrow keys to navigate, Escape to clear.',
            }}
          >
            <Background color="var(--border-subtle)" gap={18} size={1} />
            <Controls showInteractive={false} />
          </ReactFlow>

          {hoveredEdge ? (
            <div
              className="border-border-subtle bg-surface-raised text-text pointer-events-none absolute right-2 bottom-2 max-w-sm rounded border px-2.5 py-1.5 text-[0.6875rem] shadow-sm"
              data-testid="edge-hover-hint"
            >
              <span className="font-semibold">{hoveredEdge.relation.replace(/_/g, ' ')}</span>
              {hoveredEdge.method ? (
                <span className="text-text-muted"> · {hoveredEdge.method}</span>
              ) : null}
              {typeof hoveredEdge.confidence === 'number' ? (
                <span className="text-text-muted">
                  {' '}
                  · {formatConfidence(hoveredEdge.confidence)}
                </span>
              ) : null}
              <span className="text-text-muted block">
                {nodeLabel(graph, hoveredEdge.source)} → {nodeLabel(graph, hoveredEdge.target)}
              </span>
            </div>
          ) : null}
        </div>
      )}

      <GraphLegend />
    </div>
  );
}

function AccessibleGraphOutline({
  graph,
  connectivity,
  selectedEventId,
  selectedNodeId,
  selectedEdgeId,
  onSelectNode,
  onSelectEdge,
}: {
  graph: InvestigationGraph;
  connectivity: ReturnType<typeof toGraphElements>['connectivity'];
  selectedEventId?: string;
  selectedNodeId?: string;
  selectedEdgeId?: string;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
}) {
  const activeNodeId = selectedEventId ?? selectedNodeId;
  const grouped = KIND_ORDER.map((kind) => ({
    kind,
    items: graph.nodes
      .filter((node) => node.kind === kind)
      .sort((a, b) => (COLUMN_X[a.kind] !== COLUMN_X[b.kind] ? 0 : a.id.localeCompare(b.id))),
  })).filter((group) => group.items.length > 0);

  return (
    <div
      className="flex max-h-[24rem] min-h-[16rem] flex-1 flex-col gap-4 overflow-y-auto p-3 lg:max-h-none"
      data-testid="graph-accessible-outline"
      aria-label="Accessible graph outline"
    >
      <section aria-labelledby="outline-nodes-heading" className="flex flex-col gap-3">
        <h3
          id="outline-nodes-heading"
          className="text-text-muted text-xs font-semibold tracking-wide uppercase"
        >
          Graph nodes ({graph.nodes.length})
        </h3>
        {grouped.map((group) => (
          <div key={group.kind} className="flex flex-col gap-1.5">
            <h4 className="text-text-muted text-[0.6875rem] font-semibold uppercase">
              {NODE_KIND_LABELS[group.kind]} ({group.items.length})
            </h4>
            <ul className="flex flex-col gap-1.5">
              {group.items.map((node) => {
                const selected = node.id === activeNodeId;
                const connected = !selected && connectivity.connectedNodeIds.has(node.id);
                return (
                  <li key={node.id}>
                    <button
                      type="button"
                      aria-pressed={selected}
                      onClick={() => onSelectNode(node.id)}
                      className={[
                        'flex w-full flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-left text-xs',
                        node.evidenceType === 'predicted'
                          ? 'border-evidence-predicted border-dashed'
                          : 'border-border-subtle',
                        selected ? 'ring-focus bg-surface-inset ring-2' : 'bg-surface-raised',
                        connected ? 'border-border' : '',
                      ]
                        .filter(Boolean)
                        .join(' ')}
                    >
                      <span className="font-medium">{node.label}</span>
                      <span className="flex flex-wrap items-center gap-2">
                        {node.evidenceType ? <EvidenceBadge kind={node.evidenceType} /> : null}
                        {node.status ? (
                          <span className="text-text-muted text-[0.6875rem]">
                            {SENSOR_STATUS_LABELS[node.status]}
                          </span>
                        ) : null}
                        {node.actionStatus ? (
                          <span className="text-text-muted text-[0.6875rem]">
                            {ACTION_STATUS_LABELS[node.actionStatus]}
                          </span>
                        ) : null}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </section>

      <section aria-labelledby="outline-edges-heading" className="flex flex-col gap-2">
        <h3
          id="outline-edges-heading"
          className="text-text-muted text-xs font-semibold tracking-wide uppercase"
        >
          Relationships ({graph.edges.length})
        </h3>
        <ul className="flex flex-col gap-1.5">
          {graph.edges.map((edge: GraphEdgeModel) => {
            const spec = edgeVisualSpec(edge);
            const selected = edge.id === selectedEdgeId;
            return (
              <li key={edge.id}>
                <button
                  type="button"
                  aria-pressed={selected}
                  onClick={() => onSelectEdge(edge.id)}
                  className={[
                    'bg-surface-raised flex w-full flex-col gap-1 rounded border px-2.5 py-1.5 text-left text-xs',
                    spec.strokeDasharray ? 'border-dashed' : '',
                    selected ? 'ring-focus bg-surface-inset ring-2' : 'border-border-subtle',
                  ]
                    .filter(Boolean)
                    .join(' ')}
                >
                  <span className="font-medium">
                    {nodeLabel(graph, edge.source)} → {edge.relation.replace(/_/g, ' ')} →{' '}
                    {nodeLabel(graph, edge.target)}
                  </span>
                  <span className="text-text-muted text-[0.6875rem]">
                    {RELATION_DESCRIPTIONS[edge.relation]}
                  </span>
                  {edge.method && typeof edge.confidence === 'number' ? (
                    <span>
                      <CorrelationBadge method={edge.method} confidence={edge.confidence} />
                    </span>
                  ) : null}
                </button>
              </li>
            );
          })}
        </ul>
      </section>
    </div>
  );
}
