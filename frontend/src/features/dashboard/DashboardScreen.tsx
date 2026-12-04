import type {
  DashboardOverviewData,
  PhantomEvent,
  PolicyExecutionItem,
  RiskLevel,
} from '../../lib/types';
import {
  RISK_LEVEL_LABELS,
  SENSOR_LABELS,
  confidenceTier,
  CONFIDENCE_TIER_LABELS,
  formatDateTime,
} from '../../lib/format';
import { ActionStatus } from '../../components/ActionStatus';
import { EmptyState } from '../../components/EmptyState';
import { EventCard } from '../../components/EventCard';
import { Panel } from '../../components/Panel';
import { SensorHealthChip } from '../../components/SensorHealthChip';

export interface DashboardScreenProps {
  overview: DashboardOverviewData;
  recentEvents: PhantomEvent[];
  recentExecutions: PolicyExecutionItem[];
  /** True when showing local synthetic preview fixtures instead of live API data. */
  isSyntheticPreview?: boolean;
  onOpenInvestigation: (eventId?: string) => void;
  onNavigate?: (view: 'environment' | 'controller' | 'reports') => void;
}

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

/**
 * Screen 1 — Operations Dashboard (architecture §10.1).
 *
 * Presents environment health, sensor health, active investigations, recent
 * activity, policy activity and ingestion status. Risk and confidence remain
 * visually separate on every investigation summary.
 */
export function DashboardScreen({
  overview,
  recentEvents,
  recentExecutions,
  isSyntheticPreview = false,
  onOpenInvestigation,
  onNavigate,
}: DashboardScreenProps) {
  const healthySensors = overview.sensors.filter((s) => s.status === 'ok').length;

  return (
    <div className="flex flex-col gap-3" data-testid="dashboard-screen">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
            Operations dashboard
          </p>
          <h1 className="text-xl font-semibold tracking-tight">Environment & ingestion overview</h1>
          <p className="text-text-muted mt-0.5 text-xs">
            Live sensor health, ingestion counters, active investigations and bounded controller
            activity.
          </p>
        </div>
        {isSyntheticPreview ? (
          <span className="border-border-subtle bg-surface-raised text-text-muted rounded border border-dashed px-2.5 py-1 text-[0.6875rem]">
            Synthetic preview fixture · not live telemetry
          </span>
        ) : null}
      </header>

      <section
        aria-label="Ingestion and processing status"
        className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
          <p className="text-text-muted text-xs">Events (24h)</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums">{overview.eventsLast24h}</p>
          <p className="text-text-muted mt-0.5 text-[0.6875rem]">Normalized & persisted</p>
        </div>
        <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
          <p className="text-text-muted text-xs">Quarantined (24h)</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums">{overview.quarantinedLast24h}</p>
          <p className="text-text-muted mt-0.5 text-[0.6875rem]">Malformed inputs isolated</p>
        </div>
        <div className="border-border-subtle bg-surface-raised rounded-lg border p-3">
          <p className="text-text-muted text-xs">Open investigations</p>
          <p className="mt-1 text-2xl font-semibold tabular-nums">{overview.openInvestigations}</p>
          <p className="text-text-muted mt-0.5 text-[0.6875rem]">Evidence-linked cases</p>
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
              {healthySensors} / {overview.sensors.length} healthy
            </dd>
            <dt className="text-text-muted">Ingestion pipeline</dt>
            <dd>Active · malformed payloads quarantined ({overview.quarantinedLast24h})</dd>
          </dl>
        </Panel>

        <Panel title="Sensor health" headingId="dash-sensors-heading" className="lg:col-span-2">
          {overview.sensors.length === 0 ? (
            <EmptyState title="No sensors registered">
              Sensors appear here once `phantom-worker` registers them.
            </EmptyState>
          ) : (
            <ul className="grid gap-2 sm:grid-cols-2" aria-label="Registered sensors">
              {overview.sensors.map((sensor) => (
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
                  </div>
                  <SensorHealthChip status={sensor.status} lastSeen={sensor.lastSeen} />
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <div className="grid gap-3 lg:grid-cols-2">
        <Panel title="Active investigations" headingId="dash-investigations-heading">
          {overview.activeInvestigations.length === 0 ? (
            <EmptyState title="No active investigations">
              Open investigations appear here when correlated evidence arrives.
            </EmptyState>
          ) : (
            <ul className="flex flex-col gap-2">
              {overview.activeInvestigations.map((inv) => (
                <li
                  key={inv.id}
                  className="border-border-subtle flex flex-col gap-2 rounded-md border p-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <p className="text-sm font-medium">{inv.title}</p>
                      <p className="text-text-muted font-mono text-[0.6875rem]">
                        {inv.id} · {inv.eventCount} events · updated {formatDateTime(inv.updatedAt)}
                      </p>
                    </div>
                    <button
                      type="button"
                      className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs font-medium"
                      onClick={() => onOpenInvestigation()}
                    >
                      Open workspace
                    </button>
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

      <Panel title="Recent activity" headingId="dash-recent-heading">
        {recentEvents.length === 0 ? (
          <EmptyState title="No recent events">
            Normalized sensor observations appear here once ingested.
          </EmptyState>
        ) : (
          <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
            {recentEvents.slice(0, 6).map((event) => (
              <EventCard
                key={event.id}
                event={event}
                onSelect={(eventId) => onOpenInvestigation(eventId)}
              />
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}
