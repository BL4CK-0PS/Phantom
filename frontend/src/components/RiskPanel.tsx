import type { RiskAssessment, RiskLevel } from '../lib/types';
import { RISK_LEVEL_LABELS, formatDateTime } from '../lib/format';

export interface RiskPanelProps {
  /** Deterministic risk score from the risk assessment. `null` when not assessed. */
  score: number | null;
  level: RiskLevel | null;
  /** Rules that contributed, each with the evidence IDs that support it. */
  rules: RiskAssessment['rules'];
  /** When the assessment was produced (documented `assessed_at`). */
  assessedAt?: string;
  /** Optional handler so supporting evidence can be selected from the panel. */
  onSelectEvidence?: (eventId: string) => void;
}

/**
 * Risk only. Confidence is a separate measurement and is never folded into
 * this display; use `ConfidenceIndicator` next to it.
 */
export function RiskPanel({ score, level, rules, assessedAt, onSelectEvidence }: RiskPanelProps) {
  const assessed = score !== null || level !== null;

  return (
    <section aria-labelledby="risk-panel-heading" className="flex flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <h3 id="risk-panel-heading" className="text-xs font-semibold tracking-wide text-text-muted uppercase">
          Risk
        </h3>
        {level ? (
          <span className={`risk-level risk-level--${level}`} data-risk-level={level}>
            <span aria-hidden="true">◆</span>
            <span className="sr-only">Risk level: </span>
            {RISK_LEVEL_LABELS[level]}
          </span>
        ) : null}
      </div>

      {assessed ? (
        <>
          <p className="flex items-baseline gap-2">
            <span className="text-2xl font-semibold tabular-nums" data-testid="risk-score">
              {score === null ? '—' : score}
            </span>
            <span className="text-xs text-text-muted">risk score</span>
          </p>
          {rules.length > 0 ? (
            <div>
              <p className="mb-1 text-xs text-text-muted">Contributing rules</p>
              <ul className="flex flex-col gap-1.5">
                {rules.map((contribution) => (
                  <li key={contribution.rule} className="rounded border border-border-subtle px-2 py-1.5">
                    <p className="text-xs font-medium">{contribution.rule}</p>
                    <p className="mt-0.5 text-[0.6875rem] text-text-muted">
                      {contribution.weight === undefined ? null : (
                        <span className="mr-2 font-mono">weight {contribution.weight}</span>
                      )}
                      Evidence:{' '}
                      {contribution.evidenceIds.length === 0 ? (
                        'none listed'
                      ) : (
                        contribution.evidenceIds.map((eventId, index) => (
                          <span key={eventId}>
                            {index > 0 ? ', ' : null}
                            {onSelectEvidence ? (
                              <button
                                type="button"
                                className="font-mono text-[0.6875rem] underline underline-offset-2 hover:text-text"
                                onClick={() => onSelectEvidence(eventId)}
                              >
                                {eventId}
                              </button>
                            ) : (
                              <span className="font-mono">{eventId}</span>
                            )}
                          </span>
                        ))
                      )}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-xs text-text-muted">No rule contribution details were provided.</p>
          )}
          {assessedAt ? (
            <p className="text-[0.6875rem] text-text-muted">Assessed {formatDateTime(assessedAt)}</p>
          ) : null}
        </>
      ) : (
        <p className="text-xs text-text-muted">Not assessed. No risk assessment is available for this investigation.</p>
      )}
    </section>
  );
}
