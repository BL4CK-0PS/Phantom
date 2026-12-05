import type { PhantomEvent } from '../lib/types';
import {
  SENSOR_LABELS,
  eventCommand,
  eventHeadline,
  formatClock,
  formatDateTime,
  qualityFlagItems,
} from '../lib/format';
import { CommandText } from './CommandText';
import { EvidenceBadge } from './EvidenceBadge';
import { QualityFlag } from './QualityFlag';

export interface EventCardProps {
  event: PhantomEvent;
  selected?: boolean;
  onSelect: (eventId: string) => void;
}

function networkLine(event: PhantomEvent): string | null {
  const { srcIp, srcPort, dstIp, dstPort, proto } = event.network ?? {};
  if (!srcIp && !dstIp) return null;
  const source = srcIp ? `${srcIp}${srcPort === undefined ? '' : `:${srcPort}`}` : 'source unknown';
  const target = dstIp
    ? `${dstIp}${dstPort === undefined ? '' : `:${dstPort}`}`
    : 'destination unknown';
  return `${source} → ${target}${proto ? ` ${proto.toUpperCase()}` : ''}`;
}

/**
 * One timeline event. Selecting it drives the graph and details panels.
 *
 * The card repeats the evidence encoding (badge, border style) and never
 * presents a predicted event in the observed style.
 */
export function EventCard({ event, selected = false, onSelect }: EventCardProps) {
  const command = eventCommand(event);
  const headline = eventHeadline(event);
  const flags = qualityFlagItems(event.quality);
  const network = networkLine(event);
  const sensorLabel = SENSOR_LABELS[event.source.sensor];
  const predicted = event.evidenceType === 'predicted';

  const leftAccent =
    event.evidenceType === 'predicted'
      ? 'border-evidence-predicted border-dashed'
      : event.evidenceType === 'inferred'
        ? 'border-border-subtle border-l-[3px] border-l-evidence-inferred'
        : 'border-border-subtle border-l-[3px] border-l-evidence-observed';

  return (
    <article
      className={[
        'event-card bg-surface-raised rounded-md border transition-colors',
        leftAccent,
        selected ? 'event-card--selected ring-focus border-focus ring-2' : 'hover:border-border',
      ].join(' ')}
      data-testid="event-card"
      data-event-id={event.id}
      data-selected={selected ? 'true' : 'false'}
    >
      <button
        type="button"
        className="block w-full cursor-pointer rounded-md px-3 py-2.5 text-left"
        aria-pressed={selected}
        aria-label={`Select event at ${formatClock(event.timestamp)}: ${headline}. Evidence type: ${event.evidenceType}. Sensor: ${sensorLabel}.`}
        onClick={() => onSelect(event.id)}
      >
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <time
            className="text-text-muted font-mono text-xs tabular-nums"
            dateTime={event.timestamp}
            title={formatDateTime(event.timestamp)}
          >
            {formatClock(event.timestamp)}
          </time>
          <EvidenceBadge kind={event.evidenceType} />
          <span className="text-text-muted ml-auto text-[0.6875rem] font-medium">
            {sensorLabel}
          </span>
        </span>

        <span className="text-text mt-1.5 block text-sm leading-snug font-medium">
          {command ? 'Command received' : headline}
        </span>

        {command ? (
          <span className="border-border-subtle bg-surface-inset mt-1.5 flex items-start gap-1.5 rounded border px-2 py-1">
            <span className="text-text-muted font-mono text-xs select-none" aria-hidden="true">
              $
            </span>
            <CommandText text={command} />
          </span>
        ) : null}

        {event.rule ? (
          <span className="text-text-muted mt-1.5 block text-xs">
            {sensorLabel} rule: <span className="text-text font-medium">{event.rule.name}</span>
            {event.rule.id ? <span className="font-mono"> ({event.rule.id})</span> : null}
          </span>
        ) : null}

        {predicted ? (
          <span className="text-evidence-predicted mt-1.5 block text-xs italic">
            Model output — not an observed fact.
          </span>
        ) : null}

        {network ? (
          <span className="text-text-muted mt-1.5 block font-mono text-[0.6875rem] break-words">
            {network}
          </span>
        ) : null}

        {event.sessionId || event.commandId ? (
          <span className="text-text-muted mt-1.5 flex flex-wrap gap-1.5 font-mono text-[0.6875rem]">
            {event.sessionId ? (
              <span className="bg-surface-inset rounded px-1.5 py-0.5">
                session {event.sessionId}
              </span>
            ) : null}
            {event.commandId ? (
              <span className="bg-surface-inset rounded px-1.5 py-0.5">
                command {event.commandId}
              </span>
            ) : null}
          </span>
        ) : null}
      </button>

      {flags.length > 0 ? (
        <div className="border-border-subtle/70 border-t px-3 py-1.5">
          <QualityFlag flags={flags} />
        </div>
      ) : null}
    </article>
  );
}
