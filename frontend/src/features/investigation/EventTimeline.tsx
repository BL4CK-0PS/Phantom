import type { PhantomEvent } from '../../lib/types';
import { EventCard } from '../../components/EventCard';
import { EmptyState } from '../../components/EmptyState';

export interface EventTimelineProps {
  /** Events in the timeline order supplied by the API. */
  events: PhantomEvent[];
  selectedEventId?: string;
  onSelectEvent: (eventId: string) => void;
}

/**
 * Investigation timeline. It renders evidence as supplied and never sorts or
 * reclassifies it; the backend's timeline order is the order of record.
 */
export function EventTimeline({ events, selectedEventId, onSelectEvent }: EventTimelineProps) {
  if (events.length === 0) {
    return (
      <EmptyState title="No evidence in this investigation">
        The timeline stays empty until the backend associates an event with this investigation.
      </EmptyState>
    );
  }

  return (
    <ol className="flex flex-col gap-2" aria-label="Investigation event timeline">
      {events.map((event) => (
        <li key={event.id}>
          <EventCard
            event={event}
            selected={event.id === selectedEventId}
            onSelect={onSelectEvent}
          />
        </li>
      ))}
    </ol>
  );
}
