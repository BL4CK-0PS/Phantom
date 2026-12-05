import { formatDateTime } from '../lib/format';

export interface EnrichmentNoteProps {
  provider: string;
  mispEventIds: string[];
  tags: string[];
  lookedUpAt: string;
}

/**
 * MISP enrichment is context, not evidence. It is visually secondary, marked
 * "Context", and never merged into the event's evidence type.
 */
export function EnrichmentNote({ provider, mispEventIds, tags, lookedUpAt }: EnrichmentNoteProps) {
  const matched = mispEventIds.length > 0;

  return (
    <aside
      aria-labelledby="enrichment-heading"
      className="border-context/60 bg-surface-inset/70 rounded-md border border-dashed px-3 py-2.5"
      data-testid="enrichment-note"
    >
      <h3
        id="enrichment-heading"
        className="text-context text-[0.6875rem] font-semibold tracking-wide uppercase"
      >
        Context · {provider} enrichment
      </h3>
      <p className="text-text-muted mt-1 text-xs">
        {matched
          ? 'Matched known intelligence. Context only; it does not change the evidence.'
          : 'No matching intelligence was found.'}
      </p>
      {matched ? (
        <p className="mt-1 text-xs">
          <span className="text-text-muted">MISP events: </span>
          <span className="font-mono">{mispEventIds.join(', ')}</span>
        </p>
      ) : null}
      {tags.length > 0 ? (
        <ul className="mt-1.5 flex flex-wrap gap-1" aria-label="Enrichment tags">
          {tags.map((tag) => (
            <li
              key={tag}
              className="border-border-subtle text-text-muted rounded border px-1.5 py-0.5 text-[0.6875rem]"
            >
              {tag}
            </li>
          ))}
        </ul>
      ) : null}
      <p className="text-text-muted mt-1.5 text-[0.6875rem]">
        Looked up {formatDateTime(lookedUpAt)}
      </p>
    </aside>
  );
}
