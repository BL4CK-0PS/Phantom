import type {
  AuditRecordItem,
  PolicyExecutionItem,
  PolicyItem,
  ScreenStatus,
} from '../../lib/types';
import { formatDateTime } from '../../lib/format';
import { ActionStatus } from '../../components/ActionStatus';
import { EmptyState } from '../../components/EmptyState';
import { LoadingState } from '../../components/LoadingState';
import { Panel } from '../../components/Panel';

export interface ControllerScreenProps {
  status?: ScreenStatus;
  errorMessage?: string;
  policies: PolicyItem[];
  executions: PolicyExecutionItem[];
  auditRecords: AuditRecordItem[];
  isSyntheticPreview?: boolean;
  onSelectEvidence?: (eventId: string) => void;
  onNavigate?: (view: 'environment' | 'reports') => void;
}

/**
 * Screen 4 — Adaptive Controller (architecture §5.7, §10.1).
 *
 * Shows predefined allowlisted policies, triggering evidence, safety
 * evaluations, bounded action execution status, verification results and
 * append-only audit history.
 */
export function ControllerScreen({
  status = 'ready',
  errorMessage,
  policies,
  executions,
  auditRecords,
  isSyntheticPreview = false,
  onSelectEvidence,
  onNavigate,
}: ControllerScreenProps) {
  return (
    <div className="flex flex-col gap-3" data-testid="controller-screen">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
            Adaptive controller
          </p>
          <h1 className="text-xl font-semibold tracking-tight">
            Bounded policies, executions & audit
          </h1>
          <p className="text-text-muted mt-0.5 text-xs">
            Typed allowlist actions only — every evaluation is safety-checked, verified and audited.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {onNavigate ? (
            <button
              type="button"
              className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs font-medium"
              onClick={() => onNavigate('reports')}
            >
              View report
            </button>
          ) : null}
          {isSyntheticPreview ? (
            <span className="border-border-subtle bg-surface-raised text-text-muted rounded border border-dashed px-2.5 py-1 text-[0.6875rem]">
              Synthetic preview fixture · not live executions
            </span>
          ) : null}
        </div>
      </header>

      {status === 'loading' ? (
        <Panel title="Loading controller state" headingId="ctrl-loading-heading">
          <LoadingState label="Loading policies, executions and audit trail" />
        </Panel>
      ) : status === 'error' ? (
        <Panel title="Controller data unavailable" headingId="ctrl-error-heading">
          <div role="alert" className="text-xs">
            <p className="font-medium">Unable to load adaptive controller history.</p>
            <p className="text-text-muted mt-1">
              {errorMessage ?? 'Action verification and audit history could not be fetched.'}
            </p>
          </div>
        </Panel>
      ) : (
        <>
          <Panel title="Policy definitions" headingId="ctrl-policies-heading">
            {policies.length === 0 ? (
              <EmptyState title="No policies configured">
                Versioned allowlist policies appear here once created by an administrator.
              </EmptyState>
            ) : (
              <ul className="grid gap-2 lg:grid-cols-2">
                {policies.map((policy) => (
                  <li
                    key={`${policy.id}-v${policy.version}`}
                    className="border-border-subtle flex flex-col gap-1.5 rounded-md border p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-medium">{policy.name}</span>
                      <span className="border-border-subtle rounded border px-1.5 py-0.5 font-mono text-[0.6875rem]">
                        v{policy.version} · {policy.enabled ? 'enabled' : 'disabled'}
                      </span>
                    </div>
                    <p className="text-text-muted font-mono text-[0.6875rem]">
                      {policy.id} · cooldown {policy.cooldownSecs}s · max {policy.maxExecutions}{' '}
                      runs
                    </p>
                    <p className="text-xs">
                      <span className="text-text-muted">Condition: </span>
                      {policy.condition.minRiskLevel
                        ? `risk ≥ ${policy.condition.minRiskLevel}`
                        : 'any risk'}
                      {policy.condition.minConfidence !== undefined
                        ? `, confidence ≥ ${policy.condition.minConfidence.toFixed(2)}`
                        : ''}
                      {policy.condition.requiresEventTypes.length > 0
                        ? `, events: ${policy.condition.requiresEventTypes.join(', ')}`
                        : ''}
                    </p>
                    <p className="font-mono text-[0.6875rem]">
                      <span className="text-text-muted font-sans">Action: </span>
                      {policy.actionSummary}
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title="Policy evaluations & action executions" headingId="ctrl-executions-heading">
            {executions.length === 0 ? (
              <EmptyState title="No policy executions yet">
                Triggering evidence, safety guard checks and verification results appear here.
              </EmptyState>
            ) : (
              <ul className="flex flex-col gap-3">
                {executions.map((exec) => (
                  <li
                    key={exec.id}
                    className="border-border-subtle flex flex-col gap-2 rounded-md border p-3 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="font-mono font-medium">{exec.actionSummary}</p>
                        <p className="text-text-muted font-mono text-[0.6875rem]">
                          {exec.id} · policy {exec.policyId} v{exec.policyVersion} · key{' '}
                          {exec.idempotencyKey}
                        </p>
                      </div>
                      <ActionStatus status={exec.status} verifiedAt={exec.finishedAt} />
                    </div>

                    <div>
                      <p className="text-text-muted mb-1 font-medium">Triggering evidence</p>
                      <div className="flex flex-wrap gap-2">
                        {exec.triggerEventIds.map((eventId) =>
                          onSelectEvidence ? (
                            <button
                              key={eventId}
                              type="button"
                              className="hover:text-focus font-mono underline underline-offset-2"
                              onClick={() => onSelectEvidence(eventId)}
                            >
                              {eventId}
                            </button>
                          ) : (
                            <span key={eventId} className="font-mono">
                              {eventId}
                            </span>
                          ),
                        )}
                      </div>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="border-border-subtle bg-surface-inset rounded border p-2">
                        <p className="text-text-muted mb-1 text-[0.6875rem] font-semibold uppercase">
                          Safety evaluation
                        </p>
                        <ul className="flex flex-col gap-1">
                          {exec.safetyChecks.map((check) => (
                            <li key={check.name}>
                              <span className="font-mono font-medium">
                                [{check.passed ? 'PASS' : 'FAIL'}] {check.name}
                              </span>
                              <span className="text-text-muted block text-[0.6875rem]">
                                {check.detail}
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="border-border-subtle bg-surface-inset rounded border p-2">
                        <p className="text-text-muted mb-1 text-[0.6875rem] font-semibold uppercase">
                          Verification result
                        </p>
                        {exec.verificationResult ? (
                          <dl className="grid grid-cols-[auto_1fr] gap-x-2 gap-y-0.5 text-[0.6875rem]">
                            <dt className="text-text-muted">Outcome</dt>
                            <dd className="font-mono font-medium">
                              {exec.verificationResult.result}
                            </dd>
                            {Object.entries(exec.verificationResult.detail).map(([key, value]) => (
                              <div key={key} className="contents">
                                <dt className="text-text-muted font-mono">{key}</dt>
                                <dd className="font-mono">{String(value)}</dd>
                              </div>
                            ))}
                          </dl>
                        ) : (
                          <p className="text-text-muted text-[0.6875rem]">
                            Not verified — execution was rejected or did not complete.
                          </p>
                        )}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title="Audit history (append-only)" headingId="ctrl-audit-heading">
            {auditRecords.length === 0 ? (
              <EmptyState title="No audit records">
                Every policy decision and action execution writes an append-only audit record.
              </EmptyState>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-border-subtle text-text-muted border-b">
                      <th className="py-1.5 pr-3 font-semibold">Timestamp</th>
                      <th className="py-1.5 pr-3 font-semibold">Actor</th>
                      <th className="py-1.5 pr-3 font-semibold">Action</th>
                      <th className="py-1.5 pr-3 font-semibold">Target</th>
                      <th className="py-1.5 font-semibold">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditRecords.map((record) => (
                      <tr key={record.id} className="border-border-subtle border-b last:border-b-0">
                        <td className="py-2 pr-3 font-mono whitespace-nowrap">
                          {formatDateTime(record.at)}
                        </td>
                        <td className="py-2 pr-3 font-mono">{record.actor}</td>
                        <td className="py-2 pr-3 font-mono font-medium">{record.action}</td>
                        <td className="py-2 pr-3 font-mono">{record.target}</td>
                        <td className="py-2 font-mono text-[0.6875rem]">
                          {JSON.stringify(record.details)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
}
