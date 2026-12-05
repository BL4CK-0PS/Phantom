import type { ReactNode } from 'react';

export interface PanelProps {
  /** Visible panel heading; also the accessible name of the region. */
  title: string;
  /** DOM id for the heading, so the section can be labelled by it. */
  headingId: string;
  /** Optional controls rendered beside the heading. */
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  /** Adds vertical scrolling to the body (timeline and details panels). */
  scroll?: boolean;
}

/**
 * A labelled surface used by the three workspace panels. Layout only; it never
 * fetches or transforms data.
 */
export function Panel({
  title,
  headingId,
  action,
  children,
  className = '',
  scroll = false,
}: PanelProps) {
  return (
    <section
      aria-labelledby={headingId}
      className={`workspace-panel border-border-subtle bg-surface-raised flex min-h-0 min-w-0 flex-col overflow-x-clip rounded-lg border ${className}`}
    >
      <div className="border-border-subtle bg-surface-inset/50 flex flex-wrap items-center justify-between gap-3 border-b px-3.5 py-2.5">
        <h2 id={headingId} className="text-text text-xs font-semibold tracking-wide uppercase">
          {title}
        </h2>
        {action}
      </div>
      <div
        className={`min-h-0 min-w-0 flex-1 px-3.5 py-3 ${scroll ? 'overflow-y-auto' : 'flex flex-col'}`}
      >
        {children}
      </div>
    </section>
  );
}
