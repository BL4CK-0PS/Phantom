import type { QualityFlagItem } from '../lib/format';

export interface QualityFlagProps {
  /** Flags derived from the event's `quality` object. Empty means no known issues. */
  flags: QualityFlagItem[];
}

/**
 * Shows degraded evidence instead of hiding it: truncated traces, capture
 * drops and future sensor flags stay visible on the event.
 */
export function QualityFlag({ flags }: QualityFlagProps) {
  if (flags.length === 0) return null;

  return (
    <ul className="flex flex-wrap gap-1.5" aria-label="Evidence quality flags">
      {flags.map((flag) => (
        <li key={flag.code} className="quality-flag">
          <span aria-hidden="true">!</span>
          <span>
            <span className="sr-only">Quality flag: </span>
            {flag.label}
            {flag.detail ? <span>: {flag.detail}</span> : null}
          </span>
        </li>
      ))}
    </ul>
  );
}
