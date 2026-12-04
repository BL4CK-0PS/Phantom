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
  const target = dstIp ? `${dstIp}${dstPort === undefined ? '' : `:${dstPort}`}` : 'destination unknown';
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

  return (
    <article
      className={[
        'rounded-md border bg-surface-raised transition-colors',
        predicted ? 'border-dashed border-evidence-predicted' : 'border-border-subtle',
        selected ? 'ring-2 ring-focus' : 'hover:border-border',
      ].join(' ')}
      data-testid="event-card"
      data-event-id={event.id}
      data-selected={selected ? 'true' : 'false'}
    >
      <button
        type="button"
        className="block w-full cursor-pointer rounded-md px-3 py-2 text-left"
        aria-pressed={selected}
        aria-label={`Select event at ${formatClock(event.timestamp)}: ${headline}. Evidence type: ${event.evidenceType}. Sensor: ${sensorLabel}.`}
        onClick={() => onSelect(event.id)}
      >
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <time className="font-mono text-xs text-text-muted" dateTime={event.timestamp} title={formatDateTime(event.timestamp)}>
            {formatClock(event.timestamp)}
          </time>
          <EvidenceBadge kind={event.evidenceType} />
          <span className="ml-auto text-[0.6875rem] text-text-muted">{sensorLabel}</span>
        </span>

        <span className="mt-1 block text-sm font-medium text-text">
          {command ? 'Command received' : headline}
        </span>

        {command ? (
          <span className="mt-1 block rounded bg-surface-inset px-2 py-1">
            <CommandText text={command} />
          </span>
        ) : null}

        {event.rule ? (
          <span className="mt-1 block text-xs text-text-muted">
            {sensorLabel} rule: <span className="text-text">{event.rule.name}</span>
            {event.rule.id ? <span className="font-mono"> ({event.rule.id})</span> : null}
          </span>
        ) : null}

        {predicted ? (
          <span className="mt-1 block text-xs italic text-evidence-predicted">
            Model output — not an observed fact.
          </span>
        ) : null}

        {network ? (
          <span className="mt-1 block font-mono text-[0.6875rem] break-words text-text-muted">{network}</span>
        ) : null}

        {event.sessionId || event.commandId ? (
          <span className="mt-1 flex flex-wrap gap-x-3 font-mono text-[0.6875rem] text-text-muted">
            {event.sessionId ? <span>session {event.sessionId}</span> : null}
            {event.commandId ? <span>command {event.commandId}</span> : null}
          </span>
        ) : null}
      </button>

      {flags.length > 0 ? (
        <div className="px-3 pb-2">
          <QualityFlag flags={flags} />
        </div>
      ) : null}
    </article>
  );
}
