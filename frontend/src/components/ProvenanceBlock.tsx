import type { SensorKind } from '../lib/types';
import { SENSOR_LABELS } from '../lib/format';

export interface ProvenanceBlockProps {
  sensor: SensorKind;
  sensorId: string;
  adapterVersion: string;
  /** Reference to the stored raw record; required by the event schema. */
  rawEventRef: string;
  sourceFile?: string;
  sourceOffset?: number;
}

function Value({ children }: { children: string }) {
  return <dd className="text-text font-mono text-xs">{children}</dd>;
}

function Missing() {
  return <dd className="text-text-muted text-xs italic">Not recorded</dd>;
}

/**
 * Provenance for the selected evidence: which sensor recorded it, through
 * which adapter, and where the raw record lives. Missing optional fields are
 * stated explicitly rather than omitted.
 */
export function ProvenanceBlock({
  sensor,
  sensorId,
  adapterVersion,
  rawEventRef,
  sourceFile,
  sourceOffset,
}: ProvenanceBlockProps) {
  return (
    <dl
      className="border-border-subtle bg-surface-inset/50 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 rounded-md border px-2.5 py-2 text-xs"
      data-testid="provenance-block"
    >
      <dt className="text-text-muted">Sensor</dt>
      <Value>{SENSOR_LABELS[sensor]}</Value>

      <dt className="text-text-muted">Sensor ID</dt>
      <Value>{sensorId}</Value>

      <dt className="text-text-muted">Adapter</dt>
      <Value>{adapterVersion}</Value>

      <dt className="text-text-muted">Raw event</dt>
      <Value>{rawEventRef}</Value>

      <dt className="text-text-muted">Source file</dt>
      {sourceFile ? <Value>{sourceFile}</Value> : <Missing />}

      <dt className="text-text-muted">Source offset</dt>
      {sourceOffset === undefined ? <Missing /> : <Value>{`byte ${sourceOffset}`}</Value>}
    </dl>
  );
}
