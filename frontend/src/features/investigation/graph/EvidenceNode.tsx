import { Handle, Position, type NodeProps } from '@xyflow/react';
import type { ExecutionStatus, EvidenceType, GraphNodeKind } from '../../../lib/types';
import { ACTION_STATUS_LABELS, NODE_KIND_LABELS, SENSOR_STATUS_LABELS } from '../../../lib/format';
import { EvidenceBadge } from '../../../components/EvidenceBadge';
import type { PhantomFlowNode } from './mapping';

const SHAPE: Record<GraphNodeKind, string> = {
  event: 'circle',
  asset: 'square',
  identity: 'identity',
  session: 'session',
  investigation: 'investigation',
  sensor: 'hexagon',
  policy: 'diamond',
  action: 'octagon',
};

function actionStatusClass(status?: ExecutionStatus): string {
  if (!status) return '';
  if (status === 'success') return 'node-glyph--action-success';
  if (status === 'failed') return 'node-glyph--action-failed';
  if (status === 'uncertain') return 'node-glyph--action-uncertain';
  if (status === 'rejected') return 'node-glyph--action-rejected';
  return '';
}

function NodeGlyphIcon({
  kind,
  evidenceType,
}: {
  kind: GraphNodeKind;
  evidenceType?: EvidenceType;
}) {
  if (kind === 'event') {
    if (evidenceType === 'observed') {
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <circle cx="8" cy="8" r="4" fill="currentColor" />
        </svg>
      );
    }
    if (evidenceType === 'inferred') {
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <path
            d="M2.5 4.5h4a3.5 3.5 0 0 1 3.5 3.5v1.5"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
          />
          <path d="M7.3 7.5 10 10.2l2.7-2.7" fill="none" stroke="currentColor" strokeWidth="1.6" />
        </svg>
      );
    }
    if (evidenceType === 'predicted') {
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <path d="M8 4v8M4 8h8" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
      );
    }
  }

  switch (kind) {
    case 'identity':
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <circle cx="8" cy="5" r="2.6" fill="currentColor" />
          <path d="M2.8 14a5.2 5.2 0 0 1 10.4 0" fill="currentColor" />
        </svg>
      );
    case 'asset':
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <rect
            x="3"
            y="3.5"
            width="10"
            height="4"
            rx="0.7"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <rect
            x="3"
            y="9"
            width="10"
            height="4"
            rx="0.7"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.4"
          />
        </svg>
      );
    case 'session':
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <path
            d="M4 5.5 7 8 4 10.5M8.2 10.5H12"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      );
    case 'investigation':
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <path
            d="M3 5.5h10v7H3zM3 5.5V4h4l1.2 1.5"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
        </svg>
      );
    case 'sensor':
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <circle cx="8" cy="8" r="2" fill="currentColor" />
          <path
            d="M4.8 4.8a4.5 4.5 0 0 0 0 6.4M11.2 4.8a4.5 4.5 0 0 1 0 6.4"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      );
    case 'policy':
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <path
            d="M8 2.8 12.5 5v3.3c0 2.7-1.9 4.5-4.5 5.2-2.6-.7-4.5-2.5-4.5-5.2V5z"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
        </svg>
      );
    case 'action':
      return (
        <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
          <path d="M9 2.5 4.5 8.5H8L7 13.5l4.5-6H8z" fill="currentColor" />
        </svg>
      );
    default:
      return null;
  }
}

/**
 * Graph node. Shape, inner glyph, border style and text label identify every
 * node kind without relying on colour alone. React Flow's focusable node
 * wrapper handles keyboard focus and activation so there are no nested
 * interactive elements.
 */
export function EvidenceNode({ data }: NodeProps<PhantomFlowNode>) {
  const { node, selected, connected, dimmed } = data;
  const isEvent = node.kind === 'event';
  const evidenceClass = isEvent && node.evidenceType ? `graph-node--${node.evidenceType}` : '';

  const glyphClass = [
    'node-glyph',
    `node-glyph--${SHAPE[node.kind]}`,
    isEvent && node.evidenceType ? `node-glyph--${node.evidenceType}` : '',
    node.kind === 'action' ? actionStatusClass(node.actionStatus) : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div
      className={[
        'graph-node',
        evidenceClass,
        selected ? 'graph-node--selected' : '',
        connected ? 'graph-node--connected' : '',
        dimmed ? 'graph-node--dimmed' : '',
      ]
        .filter(Boolean)
        .join(' ')}
      data-node-kind={node.kind}
      data-selected={selected ? 'true' : 'false'}
      data-connected={connected ? 'true' : 'false'}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!border-surface-raised !bg-border"
      />
      <div className="flex w-full items-center gap-2">
        <span className={glyphClass} aria-hidden="true">
          <NodeGlyphIcon kind={node.kind} evidenceType={node.evidenceType} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="text-text-muted block text-[0.6875rem] tracking-wide uppercase">
            {NODE_KIND_LABELS[node.kind]}
          </span>
          <span className="text-text block truncate text-xs font-medium" title={node.label}>
            {node.label}
          </span>
          {isEvent && node.evidenceType ? (
            <span className="mt-0.5 block">
              <EvidenceBadge kind={node.evidenceType} />
            </span>
          ) : null}
          {!isEvent && node.status ? (
            <span className="text-text-muted block text-[0.6875rem]">
              {SENSOR_STATUS_LABELS[node.status]}
            </span>
          ) : null}
          {node.kind === 'action' && node.actionStatus ? (
            <span className="text-text-muted block text-[0.6875rem]">
              {ACTION_STATUS_LABELS[node.actionStatus]}
            </span>
          ) : null}
        </span>
      </div>
      <Handle
        type="source"
        position={Position.Right}
        className="!border-surface-raised !bg-border"
      />
    </div>
  );
}
