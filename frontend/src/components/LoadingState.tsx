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
      className="flex flex-col gap-2.5"
      data-testid="loading-state"
    >
      <span className="sr-only">{label}</span>
      {[0, 1, 2].map((index) => (
        <div
          key={index}
          aria-hidden="true"
          className="border-border-subtle bg-surface-inset/70 flex animate-pulse flex-col gap-2 rounded-md border p-3"
        >
          <span className="bg-border-subtle block h-2.5 w-1/3 rounded" />
          <span className="bg-border-subtle block h-3 w-4/5 rounded" />
        </div>
      ))}
    </div>
  );
}
