import type { SensorHealthStatus } from '../lib/types';
import { SENSOR_STATUS_LABELS, formatDateTime, formatRelativeTime } from '../lib/format';

export interface SensorHealthChipProps {
  status: SensorHealthStatus;
  /** RFC 3339 timestamp of the sensor's last event, when known. */
  lastSeen?: string;
}

/**
 * Sensor status. The dot shape differs per state (filled, half-filled, hollow)
 * in addition to its colour, and the status is always written out.
 */
export function SensorHealthChip({ status, lastSeen }: SensorHealthChipProps) {
  return (
    <span className={`sensor-status sensor-status--${status}`} data-sensor-status={status}>
      <span className="sensor-status__dot" aria-hidden="true" />
      <span className="sr-only">Sensor status: </span>
      <span className="font-medium">{SENSOR_STATUS_LABELS[status]}</span>
      {lastSeen ? (
        <>
          <span aria-hidden="true">·</span>
          <span className="text-text-muted" title={formatDateTime(lastSeen)}>
            last seen {formatRelativeTime(lastSeen)}
          </span>
        </>
      ) : (
        <span className="text-text-muted">· last seen unknown</span>
      )}
    </span>
  );
}
