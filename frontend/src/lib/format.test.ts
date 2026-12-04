import { describe, expect, it } from 'vitest';
import {
  confidenceTier,
  eventCommand,
  eventHeadline,
  formatClock,
  formatConfidence,
  formatDateTime,
  formatRelativeTime,
  isTimeWindowMethod,
  qualityFlagItems,
} from './format';
import type { PhantomEvent } from './types';

function baseEvent(overrides: Partial<PhantomEvent> = {}): PhantomEvent {
  return {
    id: 'evt_test_01',
    schemaVersion: '1.0',
    timestamp: '2026-12-04T06:00:02.100Z',
    sourceTimeRaw: '2026-12-04T06:00:02.100000Z',
    ingestedAt: '2026-12-04T06:00:02.410Z',
    source: { sensor: 'blackspider', sensorId: 'bs-01' },
    eventType: 'command_observation',
    evidenceType: 'observed',
    data: {},
    provenance: {
      rawEventRef: 'raw_test_01',
      adapterVersion: '0.1.0',
    },
    ...overrides,
  };
}

describe('confidenceTier and formatConfidence', () => {
  it('classifies documented BlackSpider confidence thresholds', () => {
    expect(confidenceTier(0.69)).toBe('tentative');
    expect(confidenceTier(0.7)).toBe('moderate');
    expect(confidenceTier(0.84)).toBe('moderate');
    expect(confidenceTier(0.85)).toBe('high');
  });

  it('formats confidence as both a word and a two-decimal number', () => {
    expect(formatConfidence(0.56)).toBe('Tentative (0.56)');
    expect(formatConfidence(0.74)).toBe('Moderate (0.74)');
    expect(formatConfidence(0.97)).toBe('High (0.97)');
  });
});

describe('isTimeWindowMethod', () => {
  it('distinguishes time-window methods from strong correlation methods', () => {
    expect(isTimeWindowMethod('time_window')).toBe(true);
    expect(isTimeWindowMethod('destination_time_window')).toBe(true);
    expect(isTimeWindowMethod('Time-Window')).toBe(true);
    expect(isTimeWindowMethod('community_id')).toBe(false);
    expect(isTimeWindowMethod('same_session')).toBe(false);
  });
});

describe('time formatting helpers', () => {
  it('formats UTC clock and full date-time strings', () => {
    expect(formatClock('2026-12-04T06:00:02.100Z')).toBe('06:00:02');
    expect(formatDateTime('2026-12-04T06:00:02.100Z')).toBe('04 Dec 2026, 06:00:02 UTC');
  });

  it('handles invalid timestamps without throwing', () => {
    expect(formatClock('not-a-date')).toBe('Invalid timestamp');
    expect(formatDateTime('not-a-date')).toBe('Invalid timestamp');
  });

  it('formats deterministic relative times against an injected clock', () => {
    const now = Date.parse('2026-12-04T06:05:00.000Z');
    expect(formatRelativeTime('2026-12-04T06:04:45.000Z', now)).toBe('15s ago');
    expect(formatRelativeTime('2026-12-04T06:00:00.000Z', now)).toBe('5 min ago');
    expect(formatRelativeTime('2026-12-04T04:05:00.000Z', now)).toBe('2h ago');
    expect(formatRelativeTime('invalid', now)).toBe('unknown time');
  });
});

describe('qualityFlagItems', () => {
  it('maps documented and unknown quality flags while ignoring falsey entries', () => {
    const items = qualityFlagItems({
      trace_truncated: true,
      trace_status: 'partial',
      captureDropped: 12,
      ignored_false: false,
      ignored_null: null,
      custom_sensor_flag: 'buffer-wrap',
    });

    expect(items).toEqual([
      { code: 'traceTruncated', label: 'Trace truncated' },
      { code: 'traceStatus', label: 'Trace status', detail: 'partial' },
      { code: 'captureDropped', label: 'Capture drops', detail: '12' },
      { code: 'customSensorFlag', label: 'custom_sensor_flag', detail: 'buffer-wrap' },
    ]);
  });

  it('returns an empty list when quality is absent', () => {
    expect(qualityFlagItems(undefined)).toEqual([]);
  });
});

describe('eventHeadline and eventCommand', () => {
  it('reads commands and sensor-claimed rule names cleanly', () => {
    const cmdEvent = baseEvent({ data: { command: 'whoami' } });
    expect(eventCommand(cmdEvent)).toBe('whoami');
    expect(eventHeadline(cmdEvent)).toBe('Command received in decoy session');

    const idsEvent = baseEvent({
      source: { sensor: 'suricata', sensorId: 'sr-01' },
      eventType: 'ids_alert',
      rule: { id: '2010935', name: 'ET POLICY Outbound TLS' },
    });
    expect(eventCommand(idsEvent)).toBeUndefined();
    expect(eventHeadline(idsEvent)).toBe('Signature matched: ET POLICY Outbound TLS');
  });
});
