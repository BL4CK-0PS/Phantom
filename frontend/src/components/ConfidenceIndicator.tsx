import type { ConfidenceTier } from '../lib/types';
import { CONFIDENCE_TIER_LABELS, confidenceTier } from '../lib/format';

export interface ConfidenceIndicatorProps {
  /** 0–1 as supplied by the assessment. `null` when not reported. */
  value: number | null;
  /** Backend tier, if supplied. Otherwise derived from the documented thresholds. */
  tier?: ConfidenceTier | null;
  /** Plain-language explanation factors from the backend assessment, when present. */
  factors?: string[];
  /** DOM id for the heading; override when several instances share a page. */
  headingId?: string;
}

/**
 * Confidence in the supporting evidence, displayed on its own.
 *
 * Strength is carried by the word and the number; the meter is a single hue and
 * never doubles as a risk gauge. This component is never merged with
 * `RiskPanel` into a combined score.
 */
export function ConfidenceIndicator({
  value,
  tier,
  factors,
  headingId = 'confidence-heading',
}: ConfidenceIndicatorProps) {
  const resolvedTier = value === null ? (tier ?? null) : (tier ?? confidenceTier(value));
  const clamped = value === null ? null : Math.min(1, Math.max(0, value));

  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-2">
      <h3 id={headingId} className="text-text-muted text-xs font-semibold tracking-wide uppercase">
        Confidence
      </h3>

      {clamped === null ? (
        <p className="text-text-muted text-xs">{missingValueMessage(resolvedTier)}</p>
      ) : (
        <>
          <p className="flex items-baseline gap-2">
            <span
              className="text-confidence text-2xl font-semibold tabular-nums"
              data-testid="confidence-value"
            >
              {clamped.toFixed(2)}
            </span>
            <span className="text-confidence text-xs font-medium" data-testid="confidence-tier">
              {CONFIDENCE_TIER_LABELS[resolvedTier ?? confidenceTier(clamped)]}
            </span>
          </p>
          <div
            className="bg-surface-inset h-1.5 w-full overflow-hidden rounded-full"
            aria-hidden="true"
          >
            <div
              className="bg-confidence h-full rounded-full"
              style={{ width: `${Math.round(clamped * 100)}%` }}
            />
          </div>
          {factors && factors.length > 0 ? (
            <ul
              className="text-text-muted flex flex-col gap-1 text-[0.6875rem]"
              aria-label="Confidence factors"
            >
              {factors.map((factor) => (
                <li key={factor}>{factor}</li>
              ))}
            </ul>
          ) : null}
          <p className="text-text-muted text-[0.6875rem]">
            Evidence strength only. Not a risk score.
          </p>
        </>
      )}
    </section>
  );
}

function missingValueMessage(tier: ConfidenceTier | null): string {
  if (tier) return `${CONFIDENCE_TIER_LABELS[tier]} (value not reported).`;
  return 'Not reported. No confidence value is available.';
}
