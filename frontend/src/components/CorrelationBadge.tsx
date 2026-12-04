import type { ConfidenceTier } from '../lib/types';
import { CONFIDENCE_TIER_LABELS, confidenceTier } from '../lib/format';

export interface CorrelationBadgeProps {
  /** Correlation method exactly as supplied by the backend link. */
  method: string;
  /** Link confidence, 0–1. */
  confidence: number;
}

function humanizeMethod(method: string): string {
  const words = method.replace(/[_-]+/g, ' ').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/**
 * Correlation encoding for evidence links. Strong methods (session, Community
 * ID) use a solid border; time-window matches use a dashed border and the word
 * "Time-window". Method and confidence are always spelled out.
 */
export function CorrelationBadge({ method, confidence }: CorrelationBadgeProps) {
  const timeWindow = /time[\s_-]?window/i.test(method);
  const tier: ConfidenceTier = confidenceTier(confidence);

  return (
    <span
      className={
        timeWindow ? 'correlation-badge correlation-badge--time-window' : 'correlation-badge'
      }
      data-correlation-strength={timeWindow ? 'time-window' : 'strong'}
    >
      <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
        <path
          d="M6 4h4M6 12h4M4.5 4.5l-2 2v3l2 2M11.5 4.5l2 2v3l-2 2"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
      </svg>
      <span className="sr-only">Correlated evidence, method:</span>
      {humanizeMethod(method)}
      <span aria-hidden="true">·</span>
      <span className="sr-only">confidence</span>
      {CONFIDENCE_TIER_LABELS[tier]} ({confidence.toFixed(2)})
    </span>
  );
}
