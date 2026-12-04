import type { EvidenceType } from '../lib/types';
import { EVIDENCE_LABELS } from '../lib/format';

export interface EvidenceBadgeProps {
  /** Evidence carried by an event. `correlated` is an edge property, not an event type. */
  kind: EvidenceType;
}

const DEFINITIONS: Record<EvidenceType, string> = {
  observed: 'Directly recorded by a sensor.',
  inferred: "A sensor's rule-based conclusion drawn from observations.",
  predicted: 'Model-generated possibility. Not an observed fact.',
};

function EvidenceGlyph({ kind }: { kind: EvidenceType }) {
  if (kind === 'observed') {
    return (
      <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
        <circle cx="8" cy="8" r="4.5" fill="currentColor" />
      </svg>
    );
  }
  if (kind === 'inferred') {
    return (
      <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
        <path d="M2 4h4a4 4 0 0 1 4 4v1" fill="none" stroke="currentColor" strokeWidth="1.6" />
        <path d="M7.2 6.8 10 9.6l2.8-2.8" fill="none" stroke="currentColor" strokeWidth="1.6" />
      </svg>
    );
  }
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
      <rect
        x="2"
        y="2"
        width="12"
        height="12"
        rx="2.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeDasharray="3 2"
      />
      <path d="M8 5.5v5M5.5 8h5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
    </svg>
  );
}

/**
 * The only sanctioned way to state an event's evidence type.
 *
 * Encoding is redundant on purpose: border style, glyph and text label all
 * differ, so the kind survives grayscale, colour-vision deficiency and screen
 * readers. Predicted evidence never renders in the observed style.
 */
export function EvidenceBadge({ kind }: EvidenceBadgeProps) {
  return (
    <span
      className={`evidence-badge evidence-badge--${kind}`}
      title={DEFINITIONS[kind]}
      data-evidence-kind={kind}
    >
      <EvidenceGlyph kind={kind} />
      <span className="sr-only">Evidence type: </span>
      <span className="evidence-badge__label">{EVIDENCE_LABELS[kind]}</span>
    </span>
  );
}
