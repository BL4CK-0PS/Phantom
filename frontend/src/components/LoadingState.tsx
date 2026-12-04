export interface LoadingStateProps {
  /** What is loading, for the accessible status message. */
  label: string;
}

/**
 * Loading placeholder. Announces politely, respects reduced motion through the
 * global animation rule, and never claims data that has not arrived.
 */
export function LoadingState({ label }: LoadingStateProps) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex flex-col gap-2"
      data-testid="loading-state"
    >
      <span className="sr-only">{label}</span>
      {[0, 1, 2].map((index) => (
        <span
          key={index}
          aria-hidden="true"
          className="border-border-subtle bg-surface-inset block h-12 animate-pulse rounded-md border"
        />
      ))}
    </div>
  );
}
