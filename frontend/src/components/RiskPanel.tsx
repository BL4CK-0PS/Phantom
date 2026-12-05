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
  /** Ruleset version from the assessment, when provided. */
  rulesVersion?: string;
  /** Optional handler so supporting evidence can be selected from the panel. */
  onSelectEvidence?: (eventId: string) => void;
}

/**
 * Risk only. Confidence is a separate measurement and is never folded into
 * this display; use `ConfidenceIndicator` next to it.
 */
export function RiskPanel({
  score,
  level,
  rules,
  assessedAt,
  rulesVersion,
  onSelectEvidence,
}: RiskPanelProps) {
  const assessed = score !== null || level !== null;

  return (
    <section aria-labelledby="risk-panel-heading" className="flex min-w-0 flex-col gap-2">
      <div className="flex items-center justify-between gap-2">
        <h3
          id="risk-panel-heading"
          className="text-text-muted text-xs font-semibold tracking-wide uppercase"
        >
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
          <div className="border-border-subtle bg-surface-inset/70 flex items-baseline justify-between gap-2 rounded-md border px-2.5 py-2">
            <p className="flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums" data-testid="risk-score">
                {score === null ? '—' : score}
              </span>
              <span className="text-text-muted text-xs">risk score</span>
            </p>
            {rules.length > 0 ? (
              <span className="text-text-muted text-[0.6875rem] tabular-nums">
                {rules.length} rule{rules.length === 1 ? '' : 's'}
              </span>
            ) : null}
          </div>
          {rules.length > 0 ? (
            <div>
              <p className="text-text-muted mb-1.5 text-[0.6875rem] font-medium">
                Contributing rules
              </p>
              <ul className="flex flex-col gap-1.5">
                {rules.map((contribution) => (
                  <li
                    key={contribution.ruleId ?? contribution.rule}
                    className="border-border-subtle bg-surface-raised rounded-md border px-2.5 py-2"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <p className="text-xs leading-snug font-medium">
                        {contribution.rule}
                        {contribution.ruleId ? (
                          <span className="text-text-muted ml-1.5 font-mono text-[0.6875rem]">
                            ({contribution.ruleId})
                          </span>
                        ) : null}
                      </p>
                      {contribution.points === undefined ? null : (
                        <span className="border-border-subtle bg-surface-inset text-text shrink-0 rounded border px-1.5 py-0.5 font-mono text-[0.6875rem] font-semibold tabular-nums">
                          +{contribution.points} pts
                        </span>
                      )}
                    </div>
                    <p className="text-text-muted mt-1 text-[0.6875rem]">
                      {contribution.weight === undefined ? null : (
                        <span className="mr-2 font-mono">weight {contribution.weight}</span>
                      )}
                      Evidence:{' '}
                      {contribution.evidenceIds.length === 0
                        ? 'none listed'
                        : contribution.evidenceIds.map((eventId, index) => (
                            <span key={eventId}>
                              {index > 0 ? ', ' : null}
                              {onSelectEvidence ? (
                                <button
                                  type="button"
                                  className="text-text hover:text-focus cursor-pointer font-mono text-[0.6875rem] break-all underline underline-offset-2"
                                  onClick={() => onSelectEvidence(eventId)}
                                >
                                  {eventId}
                                </button>
                              ) : (
                                <span className="font-mono break-all">{eventId}</span>
                              )}
                            </span>
                          ))}
                    </p>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-text-muted text-xs">No rule contribution details were provided.</p>
          )}
          {assessedAt || rulesVersion ? (
            <p className="text-text-muted text-[0.6875rem]">
              {assessedAt ? `Assessed ${formatDateTime(assessedAt)}` : null}
              {assessedAt && rulesVersion ? ' · ' : null}
              {rulesVersion ? <span className="font-mono">{rulesVersion}</span> : null}
            </p>
          ) : null}
        </>
      ) : (
        <p className="text-text-muted text-xs">
          Not assessed. No risk assessment is available for this investigation.
        </p>
      )}
    </section>
  );
}
