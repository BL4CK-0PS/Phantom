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
          <div className="border-border-subtle bg-surface-inset/70 rounded-md border px-2.5 py-2">
            <p className="flex items-baseline justify-between gap-2">
              <span
                className="text-confidence text-2xl font-semibold tabular-nums"
                data-testid="confidence-value"
              >
                {clamped.toFixed(2)}
              </span>
              <span
                className="border-border-subtle bg-surface-raised text-confidence rounded border px-2 py-0.5 text-xs font-semibold"
                data-testid="confidence-tier"
              >
                {CONFIDENCE_TIER_LABELS[resolvedTier ?? confidenceTier(clamped)]}
              </span>
            </p>
            <div
              className="bg-surface-raised border-border-subtle relative mt-2 h-2 w-full overflow-hidden rounded-full border"
              aria-hidden="true"
            >
              <div
                className="bg-confidence h-full rounded-full transition-[width] duration-200"
                style={{ width: `${Math.round(clamped * 100)}%` }}
              />
              <span className="bg-border/70 absolute inset-y-0 left-[70%] w-px" />
              <span className="bg-border/70 absolute inset-y-0 left-[85%] w-px" />
            </div>
          </div>
          {factors && factors.length > 0 ? (
            <ul
              className="text-text-muted flex flex-col gap-1 text-[0.6875rem]"
              aria-label="Confidence factors"
            >
              {factors.map((factor) => (
                <li key={factor} className="flex items-start gap-1.5">
                  <span aria-hidden="true" className="text-confidence mt-0.5">
                    •
                  </span>
                  <span>{factor}</span>
                </li>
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
