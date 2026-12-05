import type { ReactNode } from 'react';

export interface EmptyStateProps {
  title: string;
  children: ReactNode;
}

/** Honest empty state: says what is missing and what the analyst can do next. */
export function EmptyState({ title, children }: EmptyStateProps) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-2 px-5 py-8 text-center">
      <span
        aria-hidden="true"
        className="border-border-subtle bg-surface-inset text-text-muted flex h-8 w-8 items-center justify-center rounded-full border"
      >
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" focusable="false">
          <circle cx="7" cy="7" r="4.5" stroke="currentColor" strokeWidth="1.4" />
          <path
            d="M10.5 10.5 14 14"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinecap="round"
          />
        </svg>
      </span>
      <p className="text-text text-sm font-semibold">{title}</p>
      <div className="text-text-muted max-w-xs text-xs leading-relaxed">{children}</div>
    </div>
  );
}
