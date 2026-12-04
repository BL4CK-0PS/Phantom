import type { GraphNodeKind } from '../../../lib/types';
import { NODE_KIND_LABELS } from '../../../lib/format';

const KINDS: { kind: GraphNodeKind; shape: string }[] = [
  { kind: 'event', shape: 'circle' },
  { kind: 'asset', shape: 'square' },
  { kind: 'identity', shape: 'identity' },
  { kind: 'session', shape: 'session' },
  { kind: 'sensor', shape: 'hexagon' },
  { kind: 'policy', shape: 'diamond' },
  { kind: 'action', shape: 'octagon' },
];

/**
 * Explains the graph's shape and line language. It is static documentation for
 * the analyst, not data.
 */
export function GraphLegend() {
  return (
    <div className="border-border-subtle border-t px-3 py-2" data-testid="graph-legend">
      <ul className="text-text-muted flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[0.6875rem]">
        {KINDS.map(({ kind, shape }) => (
          <li key={kind} className="flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className={`node-glyph node-glyph--${shape} !h-3 !w-3 !border`}
            />
            {NODE_KIND_LABELS[kind]}
          </li>
        ))}
        <li className="flex items-center gap-1.5">
          <span aria-hidden="true" className="border-border inline-block h-0 w-5 border-t-2" />
          Strong method
        </li>
        <li className="flex items-center gap-1.5">
          <span
            aria-hidden="true"
            className="border-border inline-block h-0 w-5 border-t-2 border-dashed"
          />
          Time-window match
        </li>
      </ul>
    </div>
  );
}
