import type { ExecutionStatus } from '../lib/types';
import { ACTION_STATUS_LABELS, formatDateTime, formatRelativeTime } from '../lib/format';

export interface ActionStatusProps {
  /** Execution status from `policy_executions.status`. */
  status: ExecutionStatus;
  /** RFC 3339 timestamp when post-action verification completed, when available. */
  verifiedAt?: string;
}

function ActionGlyph({ status }: { status: ExecutionStatus }) {
  if (status === 'success') {
    return (
      <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
        <path
          d="M3.2 8.4 6.4 11.4 12.8 4.8"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  if (status === 'failed') {
    return (
      <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
        <path
          d="M4.2 4.2 11.8 11.8M11.8 4.2 4.2 11.8"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  if (status === 'uncertain') {
    return (
      <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
        <circle
          cx="8"
          cy="8"
          r="5.5"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeDasharray="3 2"
        />
        <path
          d="M8 5v3.5M8 10.8v.6"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  if (status === 'rejected') {
    return (
      <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
        <circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        <path
          d="M4.5 11.5 11.5 4.5"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" focusable="false">
      <circle
        cx="8"
        cy="8"
        r="4.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeDasharray="2 2"
      />
    </svg>
  );
}

/**
 * Status of a bounded controller action.
 *
 * Verified success, failure, uncertainty and policy rejection differ by glyph,
 * border style and label — never by colour alone. Failed or unverifiable
 * actions are never reported as successful.
 */
export function ActionStatus({ status, verifiedAt }: ActionStatusProps) {
  return (
    <span className={`action-status action-status--${status}`} data-action-status={status}>
      <ActionGlyph status={status} />
      <span className="sr-only">Action status: </span>
      <span>{ACTION_STATUS_LABELS[status]}</span>
      {verifiedAt ? (
        <>
          <span aria-hidden="true">·</span>
          <span className="text-text-muted font-normal" title={formatDateTime(verifiedAt)}>
            verified {formatRelativeTime(verifiedAt)}
          </span>
        </>
      ) : status === 'pending' || status === 'executing' || status === 'uncertain' ? (
        <span className="text-text-muted font-normal">· not verified</span>
      ) : null}
    </span>
  );
}
