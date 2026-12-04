import { Handle, Position, type NodeProps } from '@xyflow/react';
import type { GraphNodeKind } from '../../../lib/types';
import { NODE_KIND_LABELS, SENSOR_STATUS_LABELS } from '../../../lib/format';
import { EvidenceBadge } from '../../../components/EvidenceBadge';
import type { PhantomFlowNode } from './mapping';

const SHAPE: Record<GraphNodeKind, string> = {
  event: 'circle',
  asset: 'square',
  identity: 'identity',
  session: 'session',
  sensor: 'hexagon',
  policy: 'diamond',
  action: 'octagon',
};

function IdentityGlyph() {
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
      <circle cx="8" cy="5" r="2.6" fill="currentColor" />
      <path d="M2.8 14a5.2 5.2 0 0 1 10.4 0" fill="currentColor" />
    </svg>
  );
}

/**
 * Graph node. Shape and text always identify the node kind; evidence colour is
 * only reinforcement. Event nodes are buttons, so they are reachable by
 * keyboard and activate with Enter or Space.
 */
export function EvidenceNode({ data }: NodeProps<PhantomFlowNode>) {
  const { node, selected } = data;
  const isEvent = node.kind === 'event';
  const predicted = node.evidenceType === 'predicted';

  const glyphClass = [
    'node-glyph',
    `node-glyph--${SHAPE[node.kind]}`,
    isEvent && node.evidenceType ? `node-glyph--${node.evidenceType}` : '',
  ]
    .filter(Boolean)
    .join(' ');

  const body = (
    <>
      <span className={glyphClass}>
        {node.kind === 'identity' ? <IdentityGlyph /> : null}
      </span>
      <span className="min-w-0">
        <span className="block text-[0.6875rem] tracking-wide text-text-muted uppercase">
          {NODE_KIND_LABELS[node.kind]}
        </span>
        <span className="block truncate text-xs font-medium text-text" title={node.label}>
          {node.label}
        </span>
        {isEvent && node.evidenceType ? (
          <span className="mt-0.5 block">
            <EvidenceBadge kind={node.evidenceType} />
          </span>
        ) : null}
        {!isEvent && node.status ? (
          <span className="block text-[0.6875rem] text-text-muted">
            {SENSOR_STATUS_LABELS[node.status]}
          </span>
        ) : null}
      </span>
    </>
  );

  return (
    <div
      className={[
        'graph-node',
        selected ? 'graph-node--selected' : '',
        predicted ? 'graph-node--predicted' : '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      <Handle type="target" position={Position.Left} className="!bg-border !border-surface-raised" />
      {isEvent ? (
        <button
          type="button"
          className="flex w-full cursor-pointer items-center gap-2 rounded text-left focus-visible:outline-2 focus-visible:outline-focus"
          aria-pressed={selected}
          aria-label={`Select graph event: ${node.label}. Evidence type ${node.evidenceType ?? 'unknown'}.`}
        >
          {body}
        </button>
      ) : (
        <div className="flex w-full items-center gap-2">{body}</div>
      )}
      <Handle type="source" position={Position.Right} className="!bg-border !border-surface-raised" />
    </div>
  );
}
