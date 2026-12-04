import type { ReactNode } from 'react';

export interface EmptyStateProps {
  title: string;
  children: ReactNode;
}

/** Honest empty state: says what is missing and what the analyst can do next. */
export function EmptyState({ title, children }: EmptyStateProps) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-1 px-4 py-8 text-center">
      <p className="text-sm font-medium text-text">{title}</p>
      <div className="max-w-xs text-xs text-text-muted">{children}</div>
    </div>
  );
}
