import { useMemo, useState } from 'react';
import type {
  DashboardOverviewData,
  EvidenceType,
  InvestigationSummaryItem,
  PhantomEvent,
  PolicyExecutionItem,
  RiskLevel,
  ScreenStatus,
  SensorHealthStatus,
  SensorKind,
} from '../../lib/types';
import {
  CONFIDENCE_TIER_LABELS,
  EVIDENCE_LABELS,
  RISK_LEVEL_LABELS,
  SENSOR_LABELS,
  SENSOR_STATUS_LABELS,
  confidenceTier,
  formatDateTime,
} from '../../lib/format';
import { ActionStatus } from '../../components/ActionStatus';
import { EmptyState } from '../../components/EmptyState';
import { EventCard } from '../../components/EventCard';
import { LoadingState } from '../../components/LoadingState';
import { Panel } from '../../components/Panel';
import { SensorHealthChip } from '../../components/SensorHealthChip';

export interface DashboardScreenProps {
  status?: ScreenStatus;
  errorMessage?: string;
  overview: DashboardOverviewData;
  /** Optional full investigation list for Total / Closed / Risk breakdowns. */
  investigations?: InvestigationSummaryItem[];
  recentEvents: PhantomEvent[];
  recentExecutions: PolicyExecutionItem[];
  /** True when showing local synthetic preview fixtures instead of live API data. */
  isSyntheticPreview?: boolean;
  onOpenInvestigation: (eventId?: string) => void;
  onSelectInvestigation?: (investigationId: string, view?: 'investigation' | 'reports') => void;
  onNavigate?: (view: 'environment' | 'controller' | 'reports') => void;
}

type SensorFilter = 'all' | 'healthy' | 'issues' | 'unknown';
type InvestigationFilter = 'open' | 'all' | 'closed';
type TimeSliceFilter = 'all' | 'last_10s' | 'last_60s';

const RISK_LEVELS_ORDER: RiskLevel[] = ['critical', 'high', 'medium', 'low'];

function RiskChip({ level, score }: { level: RiskLevel | null; score: number | null }) {
  if (!level && score === null) {
    return <span className="text-text-muted text-xs">Risk: not assessed</span>;
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs">
      {level ? (
        <span className={`risk-level risk-level--${level}`}>
          <span aria-hidden="true">◆</span>
          <span className="sr-only">Risk level: </span>
          {RISK_LEVEL_LABELS[level]}
        </span>
      ) : null}
      {score !== null ? <span className="font-mono tabular-nums">score {score}</span> : null}
    </span>
  );
}

function sensorMatchesFilter(status: SensorHealthStatus, filter: SensorFilter): boolean {
  if (filter === 'all') return true;
  if (filter === 'healthy') return status === 'ok';
  if (filter === 'issues') return status === 'degraded' || status === 'down';
  return status === 'unknown';
}

function filterButtonClass(active: boolean): string {
  return [
    'rounded border px-2 py-0.5 text-[0.6875rem] transition-colors',
    active
      ? 'border-focus bg-surface-inset text-text font-medium'
      : 'border-border-subtle text-text-muted hover:border-border hover:text-text',
  ].join(' ');
}

/**
 * Screen 1 — Operations Dashboard (architecture §10.1, P3 metrics view).
 *
 * Presents investigation totals, sensor health and availability, loaded sample
 * event metrics by sensor and evidence type, separated risk and confidence
 * distributions, active investigations, policy activity, and filterable recent
 * events. Never fabricates unmeasured rates or combines risk with confidence.
 */
export function DashboardScreen({
  status = 'ready',
  errorMessage,
  overview,
  investigations,
  recentEvents,
  recentExecutions,
  isSyntheticPreview = false,
  onOpenInvestigation,
  onSelectInvestigation,
  onNavigate,
}: DashboardScreenProps) {
  const [sensorFilter, setSensorFilter] = useState<SensorFilter>('all');
  const [invFilter, setInvFilter] = useState<InvestigationFilter>('open');
  const [activitySensor, setActivitySensor] = useState<SensorKind | 'all'>('all');
  const [activityEvidence, setActivityEvidence] = useState<EvidenceType | 'all'>('all');
  const [timeSlice, setTimeSlice] = useState<TimeSliceFilter>('all');

  const allInvestigations = useMemo(() => {
    if (!investigations || investigations.length === 0) {
      return overview.activeInvestigations;
    }
    const seen = new Set(investigations.map((item) => item.id));
    return [
      ...investigations,
      ...overview.activeInvestigations.filter((item) => !seen.has(item.id)),
    ];
  }, [investigations, overview.activeInvestigations]);

  const totalInvestigationsCount = Math.max(allInvestigations.length, overview.openInvestigations);
  const closedCount = allInvestigations.filter((inv) => inv.status === 'closed').length;
  const healthySensors = overview.sensors.filter((s) => s.status === 'ok').length;
  const issueSensors = overview.sensors.filter(
    (s) => s.status === 'degraded' || s.status === 'down',
  ).length;
  const unknownSensors = overview.sensors.filter((s) => s.status === 'unknown').length;

  const filteredSensors = useMemo(
    () => overview.sensors.filter((sensor) => sensorMatchesFilter(sensor.status, sensorFilter)),
    [overview.sensors, sensorFilter],
  );

  const filteredInvestigations = useMemo(() => {
    if (invFilter === 'all') return allInvestigations;
    return allInvestigations.filter((inv) => inv.status === invFilter);
  }, [allInvestigations, invFilter]);

  const eventsBySensor = useMemo(() => {
    const counts = new Map<SensorKind, number>();
    for (const event of recentEvents) {
      counts.set(event.source.sensor, (counts.get(event.source.sensor) ?? 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [recentEvents]);

  const evidenceCounts = useMemo(() => {
    const counts: Record<EvidenceType, number> = { observed: 0, inferred: 0, predicted: 0 };
    for (const event of recentEvents) {
      counts[event.evidenceType] += 1;
    }
    return counts;
  }, [recentEvents]);

  const riskDistribution = useMemo(() => {
    const counts: Record<RiskLevel | 'unassessed', number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      unassessed: 0,
    };
    for (const inv of allInvestigations) {
      if (inv.riskLevel) counts[inv.riskLevel] += 1;
      else counts.unassessed += 1;
    }
    return counts;
  }, [allInvestigations]);

  const confidenceDistribution = useMemo(() => {
    const counts = { high: 0, moderate: 0, tentative: 0, unreported: 0 };
    for (const inv of allInvestigations) {
      if (inv.confidence === null) counts.unreported += 1;
      else counts[confidenceTier(inv.confidence)] += 1;
    }
    return counts;
  }, [allInvestigations]);

  const latestEventMs = useMemo(() => {
    let maxMs = Number.NEGATIVE_INFINITY;
    for (const event of recentEvents) {
      const ts = Date.parse(event.timestamp);
      if (!Number.isNaN(ts) && ts > maxMs) maxMs = ts;
    }
    return Number.isFinite(maxMs) ? maxMs : null;
  }, [recentEvents]);

  const filteredRecentEvents = useMemo(() => {
    const windowMs = timeSlice === 'last_10s' ? 10_000 : timeSlice === 'last_60s' ? 60_000 : null;
    return recentEvents.filter((event) => {
      if (activitySensor !== 'all' && event.source.sensor !== activitySensor) return false;
      if (activityEvidence !== 'all' && event.evidenceType !== activityEvidence) return false;
      if (windowMs !== null && latestEventMs !== null) {
        const ts = Date.parse(event.timestamp);
        if (Number.isNaN(ts) || latestEventMs - ts > windowMs) return false;
      }
      return true;
    });
  }, [activityEvidence, activitySensor, latestEventMs, recentEvents, timeSlice]);

  const activeFiltersApplied =
    activitySensor !== 'all' || activityEvidence !== 'all' || timeSlice !== 'all';

  return (
    <div className="flex flex-col gap-3" data-testid="dashboard-screen">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
            Operations dashboard
          </p>
          <h1 className="text-xl font-semibold tracking-tight">
            Environment &amp; metrics overview
          </h1>
          <p className="text-text-muted mt-0.5 text-xs">
            Investigation volume, sensor availability, evidence provenance mix, risk distribution
            and bounded controller activity.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {onNavigate ? (
            <button
              type="button"
              className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs font-medium"
              onClick={() => onNavigate('reports')}
            >
              View case report
            </button>
          ) : null}
          {isSyntheticPreview ? (
            <span className="border-border-subtle bg-surface-raised text-text-muted rounded border border-dashed px-2.5 py-1 text-[0.6875rem]">
              Synthetic preview fixture · not live telemetry
            </span>
          ) : null}
        </div>
      </header>

      {status === 'loading' ? (
        <div className="grid gap-3 lg:grid-cols-2" data-testid="dashboard-loading">
          <Panel title="Loading overview" headingId="dash-loading-overview">
            <LoadingState label="Loading ingestion and investigation counts" />
          </Panel>
          <Panel title="Loading sensors" headingId="dash-loading-sensors">
            <LoadingState label="Loading sensor health status" />
          </Panel>
        </div>
      ) : status === 'error' ? (
        <Panel title="Telemetry unavailable" headingId="dash-error-heading">
          <div role="alert" className="flex flex-col gap-1.5 text-xs">
            <p className="font-medium">Unable to load operations dashboard data.</p>
            <p className="text-text-muted">
              {errorMessage ??
                'Verify phantom-api connectivity and PostgreSQL status. No synthetic fallback values are substituted on live error.'}
            </p>
          </div>
        </Panel>
      ) : (
        <>
          <section
            aria-label="Ingestion and processing status"
            className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5"
          >
            <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
              <p className="text-text-muted text-xs">Total investigations</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums">{totalInvestigationsCount}</p>
              <p className="text-text-muted mt-0.5 text-[0.6875rem]">
                {overview.openInvestigations} open · {closedCount} closed
              </p>
            </div>
            <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
              <p className="text-text-muted text-xs">Open investigations</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums">
                {overview.openInvestigations}
              </p>
              <p className="text-text-muted mt-0.5 text-[0.6875rem]">
                Active evidence-linked cases
              </p>
            </div>
            <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
              <p className="text-text-muted text-xs">Events (24h)</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums">{overview.eventsLast24h}</p>
              <p className="text-text-muted mt-0.5 text-[0.6875rem]">Normalized &amp; persisted</p>
            </div>
            <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
              <p className="text-text-muted text-xs">Quarantined (24h)</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums">
                {overview.quarantinedLast24h}
              </p>
              <p className="text-text-muted mt-0.5 text-[0.6875rem]">Malformed inputs isolated</p>
            </div>
            <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
              <p className="text-text-muted text-xs">Policy actions (24h)</p>
              <p className="mt-1 text-2xl font-semibold tabular-nums">{overview.actionsLast24h}</p>
              <p className="text-text-muted mt-0.5 text-[0.6875rem]">Lab-scoped allowlist only</p>
            </div>
          </section>

          <div className="grid gap-3 lg:grid-cols-3">
            <Panel
              title="Environment health"
              headingId="dash-env-heading"
              action={
                onNavigate ? (
                  <button
                    type="button"
                    className="text-text-muted hover:text-text text-xs underline underline-offset-2"
                    onClick={() => onNavigate('environment')}
                  >
                    Inspect environment
                  </button>
                ) : null
              }
            >
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
                <dt className="text-text-muted">Lab perimeter</dt>
                <dd className="font-medium">Isolated synthetic enterprise (default-deny egress)</dd>
                <dt className="text-text-muted">Reporting sensors</dt>
                <dd className="font-mono">
                  {healthySensors} healthy · {issueSensors} degraded/down · {unknownSensors} unknown
                </dd>
                <dt className="text-text-muted">Ingestion pipeline</dt>
                <dd>Quarantined malformed inputs: {overview.quarantinedLast24h} (24h window)</dd>
              </dl>
            </Panel>

            <Panel
              title="Sensor health & availability"
              headingId="dash-sensors-heading"
              className="lg:col-span-2"
              action={
                <div className="flex flex-wrap gap-1" role="group" aria-label="Filter sensors">
                  {(
                    [
                      ['all', `All (${overview.sensors.length})`],
                      ['healthy', `Healthy (${healthySensors})`],
                      ['issues', `Issues (${issueSensors})`],
                      ['unknown', `Unknown (${unknownSensors})`],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      aria-pressed={sensorFilter === key}
                      className={filterButtonClass(sensorFilter === key)}
                      onClick={() => setSensorFilter(key)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              }
            >
              {overview.sensors.length === 0 ? (
                <EmptyState title="No sensors registered">
                  Sensors appear here once `phantom-worker` registers them.
                </EmptyState>
              ) : filteredSensors.length === 0 ? (
                <EmptyState title="No sensors match filter">
                  No registered sensors match status filter &ldquo;{sensorFilter}&rdquo;.
                </EmptyState>
              ) : (
                <ul className="grid gap-2 sm:grid-cols-2" aria-label="Registered sensors">
                  {filteredSensors.map((sensor) => (
                    <li
                      key={sensor.sensorId}
                      className="border-border-subtle flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2"
                    >
                      <div>
                        <p className="text-xs font-medium">
                          {SENSOR_LABELS[sensor.sensor]}{' '}
                          <span className="text-text-muted font-mono">{sensor.sensorId}</span>
                        </p>
                        <p className="text-text-muted text-[0.6875rem]">
                          {sensor.instanceName ?? 'Registered sensor'}
                          {sensor.adapterVersion ? ` · adapter ${sensor.adapterVersion}` : ''}
                        </p>
                        <p className="text-text-muted text-[0.6875rem]">
                          {sensor.lastHealthAt
                            ? `Health check: ${formatDateTime(sensor.lastHealthAt)}`
                            : sensor.lastSeen
                              ? `Last event: ${formatDateTime(sensor.lastSeen)}`
                              : `Status ${SENSOR_STATUS_LABELS[sensor.status].toLowerCase()} · no telemetry received yet`}
                        </p>
                      </div>
                      <SensorHealthChip status={sensor.status} lastSeen={sensor.lastSeen} />
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <Panel
              title="Events by sensor & evidence type"
              headingId="dash-metrics-events-heading"
              action={
                <span className="text-text-muted text-[0.6875rem]">
                  Sample: {recentEvents.length} loaded events
                </span>
              }
            >
              {recentEvents.length === 0 ? (
                <EmptyState title="No loaded events">
                  Sensor and evidence-type distributions appear once events are loaded.
                </EmptyState>
              ) : (
                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <p className="text-text-muted mb-2 text-xs font-semibold tracking-wide uppercase">
                      By sensor source
                    </p>
                    <ul className="flex flex-col gap-1.5 text-xs">
                      {eventsBySensor.map(([sensor, count]) => {
                        const pct = Math.round((count / recentEvents.length) * 100);
                        return (
                          <li key={sensor} className="flex flex-col gap-0.5">
                            <div className="flex items-center justify-between gap-2">
                              <span>{SENSOR_LABELS[sensor]}</span>
                              <span className="font-mono tabular-nums">
                                {count} ({pct}%)
                              </span>
                            </div>
                            <div
                              className="bg-surface-inset h-1.5 overflow-hidden rounded-full"
                              aria-hidden="true"
                            >
                              <div
                                className="bg-border h-full rounded-full"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  </div>

                  <div>
                    <p className="text-text-muted mb-2 text-xs font-semibold tracking-wide uppercase">
                      Observed vs. inferred vs. predicted
                    </p>
                    <ul className="flex flex-col gap-1.5 text-xs">
                      {(['observed', 'inferred', 'predicted'] as EvidenceType[]).map((kind) => (
                        <li
                          key={kind}
                          className={[
                            'flex items-center justify-between gap-2 rounded border px-2.5 py-1.5',
                            kind === 'predicted'
                              ? 'border-evidence-predicted border-dashed'
                              : 'border-border-subtle',
                          ].join(' ')}
                        >
                          <span className={kind === 'predicted' ? 'italic' : 'font-medium'}>
                            {EVIDENCE_LABELS[kind]}
                          </span>
                          <span className="font-mono tabular-nums">{evidenceCounts[kind]}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </Panel>

            <Panel
              title="Risk distribution & confidence"
              headingId="dash-metrics-risk-heading"
              action={
                <span className="text-text-muted text-[0.6875rem]">
                  Separate metrics (never combined)
                </span>
              }
            >
              {allInvestigations.length === 0 ? (
                <EmptyState title="No investigations assessed">
                  Risk and confidence distributions appear once investigations exist.
                </EmptyState>
              ) : (
                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <p className="text-text-muted mb-2 text-xs font-semibold tracking-wide uppercase">
                      Risk levels ({allInvestigations.length} cases)
                    </p>
                    <ul className="flex flex-col gap-1.5 text-xs">
                      {RISK_LEVELS_ORDER.map((level) => {
                        const count = riskDistribution[level];
                        return (
                          <li
                            key={level}
                            className="border-border-subtle flex items-center justify-between gap-2 rounded border px-2.5 py-1"
                          >
                            <span className={`risk-level risk-level--${level}`}>
                              <span aria-hidden="true">◆</span>
                              {RISK_LEVEL_LABELS[level]}
                            </span>
                            <span className="font-mono tabular-nums">{count}</span>
                          </li>
                        );
                      })}
                      {riskDistribution.unassessed > 0 ? (
                        <li className="border-border-subtle flex items-center justify-between gap-2 rounded border px-2.5 py-1">
                          <span className="text-text-muted">Not assessed</span>
                          <span className="font-mono tabular-nums">
                            {riskDistribution.unassessed}
                          </span>
                        </li>
                      ) : null}
                    </ul>
                  </div>

                  <div>
                    <p className="text-text-muted mb-2 text-xs font-semibold tracking-wide uppercase">
                      Confidence tiers (evidence strength)
                    </p>
                    <ul className="flex flex-col gap-1.5 text-xs">
                      {(['high', 'moderate', 'tentative'] as const).map((tier) => (
                        <li
                          key={tier}
                          className="border-border-subtle flex items-center justify-between gap-2 rounded border px-2.5 py-1"
                        >
                          <span className="text-confidence font-medium">
                            {CONFIDENCE_TIER_LABELS[tier]}
                          </span>
                          <span className="font-mono tabular-nums">
                            {confidenceDistribution[tier]}
                          </span>
                        </li>
                      ))}
                      {confidenceDistribution.unreported > 0 ? (
                        <li className="border-border-subtle flex items-center justify-between gap-2 rounded border px-2.5 py-1">
                          <span className="text-text-muted">Not reported</span>
                          <span className="font-mono tabular-nums">
                            {confidenceDistribution.unreported}
                          </span>
                        </li>
                      ) : null}
                    </ul>
                    <p className="text-text-muted mt-2 text-[0.6875rem]">
                      Confidence measures evidence completeness only and is never merged with risk.
                    </p>
                  </div>
                </div>
              )}
            </Panel>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <Panel
              title="Active & recent investigations"
              headingId="dash-investigations-heading"
              action={
                <div
                  className="flex flex-wrap gap-1"
                  role="group"
                  aria-label="Filter investigations by status"
                >
                  {(
                    [
                      [
                        'open',
                        `Open (${allInvestigations.filter((i) => i.status === 'open').length})`,
                      ],
                      ['all', `All (${allInvestigations.length})`],
                      ['closed', `Closed (${closedCount})`],
                    ] as const
                  ).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      aria-pressed={invFilter === key}
                      className={filterButtonClass(invFilter === key)}
                      onClick={() => setInvFilter(key)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              }
            >
              {filteredInvestigations.length === 0 ? (
                <EmptyState title="No investigations in filter">
                  {invFilter === 'open'
                    ? 'Open investigations appear here when correlated evidence arrives.'
                    : `No ${invFilter} investigations found in the loaded list.`}
                </EmptyState>
              ) : (
                <ul className="flex flex-col gap-2">
                  {filteredInvestigations.map((inv) => (
                    <li
                      key={inv.id}
                      className="border-border-subtle flex flex-col gap-2 rounded-md border p-3"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div>
                          <div className="flex flex-wrap items-center gap-2">
                            <p className="text-sm font-medium">{inv.title}</p>
                            <span className="border-border-subtle rounded border px-1.5 py-0.5 text-[0.6875rem] uppercase">
                              {inv.status}
                            </span>
                          </div>
                          <p className="text-text-muted font-mono text-[0.6875rem]">
                            {inv.id} · {inv.eventCount} events · updated{' '}
                            {formatDateTime(inv.updatedAt)}
                          </p>
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          <button
                            type="button"
                            className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs font-medium"
                            onClick={() => {
                              if (onSelectInvestigation) {
                                onSelectInvestigation(inv.id, 'investigation');
                              } else {
                                onOpenInvestigation();
                              }
                            }}
                          >
                            {inv.status === 'open' ? 'Open workspace' : 'Inspect case'}
                          </button>
                          {onNavigate || onSelectInvestigation ? (
                            <button
                              type="button"
                              className="border-border-subtle hover:border-border text-text-muted hover:text-text rounded border px-2 py-1 text-xs"
                              onClick={() => {
                                if (onSelectInvestigation) {
                                  onSelectInvestigation(inv.id, 'reports');
                                } else {
                                  onNavigate?.('reports');
                                }
                              }}
                            >
                              Report
                            </button>
                          ) : null}
                        </div>
                      </div>
                      <div className="border-border-subtle flex flex-wrap items-center gap-4 border-t pt-2">
                        <RiskChip level={inv.riskLevel} score={inv.riskScore} />
                        <span className="text-confidence text-xs font-medium">
                          Confidence:{' '}
                          {inv.confidence === null
                            ? 'not reported'
                            : `${CONFIDENCE_TIER_LABELS[confidenceTier(inv.confidence)]} (${inv.confidence.toFixed(2)})`}
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel
              title="Policy activity"
              headingId="dash-policy-heading"
              action={
                onNavigate ? (
                  <button
                    type="button"
                    className="text-text-muted hover:text-text text-xs underline underline-offset-2"
                    onClick={() => onNavigate('controller')}
                  >
                    Open controller
                  </button>
                ) : null
              }
            >
              {recentExecutions.length === 0 ? (
                <EmptyState title="No controller executions">
                  Bounded policy executions and verification states appear here.
                </EmptyState>
              ) : (
                <ul className="flex flex-col gap-2">
                  {recentExecutions.map((exec) => (
                    <li
                      key={exec.id}
                      className="border-border-subtle flex flex-col gap-1.5 rounded-md border p-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs font-medium">{exec.actionSummary}</span>
                        <ActionStatus status={exec.status} verifiedAt={exec.finishedAt} />
                      </div>
                      <p className="text-text-muted text-[0.6875rem]">
                        Execution <span className="font-mono">{exec.id}</span> · started{' '}
                        {formatDateTime(exec.startedAt)}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>

          <Panel
            title="Recent activity"
            headingId="dash-recent-heading"
            action={
              <div className="flex flex-wrap items-center gap-2">
                <label className="text-text-muted flex items-center gap-1 text-[0.6875rem]">
                  <span>Sensor</span>
                  <select
                    aria-label="Filter recent events by sensor"
                    className="border-border-subtle bg-surface-raised text-text rounded border px-1.5 py-0.5 text-[0.6875rem]"
                    value={activitySensor}
                    onChange={(e) => setActivitySensor(e.target.value as SensorKind | 'all')}
                  >
                    <option value="all">All sensors</option>
                    {eventsBySensor.map(([sensor]) => (
                      <option key={sensor} value={sensor}>
                        {SENSOR_LABELS[sensor]}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="text-text-muted flex items-center gap-1 text-[0.6875rem]">
                  <span>Evidence</span>
                  <select
                    aria-label="Filter recent events by evidence type"
                    className="border-border-subtle bg-surface-raised text-text rounded border px-1.5 py-0.5 text-[0.6875rem]"
                    value={activityEvidence}
                    onChange={(e) => setActivityEvidence(e.target.value as EvidenceType | 'all')}
                  >
                    <option value="all">All types</option>
                    <option value="observed">Observed</option>
                    <option value="inferred">Inferred</option>
                    <option value="predicted">Predicted</option>
                  </select>
                </label>

                <label className="text-text-muted flex items-center gap-1 text-[0.6875rem]">
                  <span>Window</span>
                  <select
                    aria-label="Filter recent events by time window"
                    className="border-border-subtle bg-surface-raised text-text rounded border px-1.5 py-0.5 text-[0.6875rem]"
                    value={timeSlice}
                    onChange={(e) => setTimeSlice(e.target.value as TimeSliceFilter)}
                  >
                    <option value="all">All loaded ({recentEvents.length})</option>
                    <option value="last_60s">Latest 60s</option>
                    <option value="last_10s">Latest 10s</option>
                  </select>
                </label>
              </div>
            }
          >
            {recentEvents.length === 0 ? (
              <EmptyState title="No recent events">
                Normalized sensor observations appear here once ingested.
              </EmptyState>
            ) : filteredRecentEvents.length === 0 ? (
              <EmptyState title="No events match current filters">
                <span>
                  Adjust the sensor, evidence type or window filter to view loaded
                  observations.{' '}
                </span>
                {activeFiltersApplied ? (
                  <button
                    type="button"
                    className="text-text underline underline-offset-2"
                    onClick={() => {
                      setActivitySensor('all');
                      setActivityEvidence('all');
                      setTimeSlice('all');
                    }}
                  >
                    Clear filters
                  </button>
                ) : null}
              </EmptyState>
            ) : (
              <div className="flex flex-col gap-2">
                {activeFiltersApplied ? (
                  <p className="text-text-muted text-[0.6875rem]">
                    Showing {Math.min(filteredRecentEvents.length, 6)} of{' '}
                    {filteredRecentEvents.length} matching events (from {recentEvents.length}{' '}
                    loaded).{' '}
                    <button
                      type="button"
                      className="hover:text-text underline underline-offset-2"
                      onClick={() => {
                        setActivitySensor('all');
                        setActivityEvidence('all');
                        setTimeSlice('all');
                      }}
                    >
                      Clear filters
                    </button>
                  </p>
                ) : null}
                <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
                  {filteredRecentEvents.slice(0, 6).map((event) => (
                    <EventCard
                      key={event.id}
                      event={event}
                      onSelect={(eventId) => onOpenInvestigation(eventId)}
                    />
                  ))}
                </div>
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
}
