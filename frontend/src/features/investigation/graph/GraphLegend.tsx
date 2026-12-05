import type { GraphNodeKind } from '../../../lib/types';
import { NODE_KIND_LABELS } from '../../../lib/format';

const KINDS: { kind: GraphNodeKind; shape: string }[] = [
  { kind: 'event', shape: 'circle' },
  { kind: 'asset', shape: 'square' },
  { kind: 'identity', shape: 'identity' },
  { kind: 'session', shape: 'session' },
  { kind: 'investigation', shape: 'investigation' },
  { kind: 'sensor', shape: 'hexagon' },
  { kind: 'policy', shape: 'diamond' },
  { kind: 'action', shape: 'octagon' },
];

/**
 * Compact reference legend for graph node shapes and relationship line styles.
 * Shapes, borders and labels identify nodes/edges directly in the graph; the
 * legend serves as a quick reference.
 */
export function GraphLegend() {
  return (
    <div
      className="border-border-subtle bg-surface-inset/40 border-t px-3 py-2"
      data-testid="graph-legend"
    >
      <ul
        className="text-text-muted flex flex-wrap items-center gap-x-3.5 gap-y-1.5 text-[0.6875rem]"
        aria-label="Graph node and edge legend"
      >
        {KINDS.map(({ kind, shape }) => (
          <li key={kind} className="flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className={`node-glyph node-glyph--${shape} !h-3 !w-3 !border`}
            />
            <span>{NODE_KIND_LABELS[kind]}</span>
          </li>
        ))}
        <li aria-hidden="true" className="bg-border-subtle hidden h-3 w-px sm:inline-block" />
        <li className="flex items-center gap-1.5">
          <span aria-hidden="true" className="border-border inline-block h-0 w-5 border-t-2" />
          Confirmed / strong link
        </li>
        <li className="flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className="border-evidence-correlated inline-block h-0 w-5 border-t-2 border-dashed"
          />
          Time-window match
        </li>
        <li className="flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className="border-evidence-predicted inline-block h-0 w-5 border-t-2 border-dotted"
          />
          Predicted (model)
        </li>
      </ul>
    </div>
  );
}
