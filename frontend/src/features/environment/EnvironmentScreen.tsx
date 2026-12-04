import type {
  AssetItem,
  AssetRelationshipItem,
  FirewallStateItem,
  PhantomEvent,
  ScreenStatus,
} from '../../lib/types';
import { formatDateTime } from '../../lib/format';
import { EmptyState } from '../../components/EmptyState';
import { EventCard } from '../../components/EventCard';
import { LoadingState } from '../../components/LoadingState';
import { Panel } from '../../components/Panel';

export interface EnvironmentScreenProps {
  status?: ScreenStatus;
  errorMessage?: string;
  assets: AssetItem[];
  relationships: AssetRelationshipItem[];
  firewallStates: FirewallStateItem[];
  blockedEvents: PhantomEvent[];
  isSyntheticPreview?: boolean;
  onSelectEvent?: (eventId: string) => void;
  onNavigate?: (view: 'dashboard' | 'controller') => void;
}

/**
 * Screen 3 — Deception Environment (architecture §10.1).
 *
 * Displays synthetic assets, decoy profiles, asset relationships, active
 * firewall profiles, recent blocked connections and isolation health.
 */
export function EnvironmentScreen({
  status = 'ready',
  errorMessage,
  assets,
  relationships,
  firewallStates,
  blockedEvents,
  isSyntheticPreview = false,
  onSelectEvent,
  onNavigate,
}: EnvironmentScreenProps) {
  const decoys = assets.filter((asset) => asset.kind === 'decoy');
  const assetName = (id: string) => assets.find((asset) => asset.id === id)?.name ?? id;

  return (
    <div className="flex flex-col gap-3" data-testid="environment-screen">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-text-muted text-[0.6875rem] font-semibold tracking-wide uppercase">
            Deception environment
          </p>
          <h1 className="text-xl font-semibold tracking-tight">
            Synthetic assets, decoys & firewall state
          </h1>
          <p className="text-text-muted mt-0.5 text-xs">
            Explicit synthetic enterprise inventory, decoy profiles and verified host isolation.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {onNavigate ? (
            <button
              type="button"
              className="border-border-subtle hover:border-border rounded border px-2.5 py-1 text-xs font-medium"
              onClick={() => onNavigate('controller')}
            >
              Open controller
            </button>
          ) : null}
          {isSyntheticPreview ? (
            <span className="border-border-subtle bg-surface-raised text-text-muted rounded border border-dashed px-2.5 py-1 text-[0.6875rem]">
              Synthetic preview fixture · not live lab state
            </span>
          ) : null}
        </div>
      </header>

      {status === 'loading' ? (
        <Panel title="Loading environment" headingId="env-loading-heading">
          <LoadingState label="Loading synthetic assets and firewall state" />
        </Panel>
      ) : status === 'error' ? (
        <Panel title="Environment state unavailable" headingId="env-error-heading">
          <div role="alert" className="text-xs">
            <p className="font-medium">Unable to load deception environment state.</p>
            <p className="text-text-muted mt-1">
              {errorMessage ??
                'Verify phantom-api connectivity before relying on host isolation state.'}
            </p>
          </div>
        </Panel>
      ) : (
        <>
          <div className="grid gap-3 lg:grid-cols-3">
            <Panel title="Environment health" headingId="env-health-heading">
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-xs">
                <dt className="text-text-muted">Synthetic assets</dt>
                <dd className="font-mono">
                  {assets.filter((a) => a.synthetic).length} / {assets.length} marked synthetic
                </dd>
                <dt className="text-text-muted">Active decoys</dt>
                <dd className="font-mono">{decoys.length}</dd>
                <dt className="text-text-muted">Firewall verified</dt>
                <dd className="font-mono">
                  {firewallStates.filter((fw) => Boolean(fw.verifiedAt)).length} /{' '}
                  {firewallStates.length} hosts
                </dd>
                <dt className="text-text-muted">Containment rule</dt>
                <dd>Sensor telemetry path remains open during isolation</dd>
              </dl>
            </Panel>

            <Panel title="Decoy profiles" headingId="env-decoys-heading" className="lg:col-span-2">
              {decoys.length === 0 ? (
                <EmptyState title="No decoys configured">
                  Synthetic decoys appear here once registered in the environment model.
                </EmptyState>
              ) : (
                <ul className="grid gap-2 sm:grid-cols-2">
                  {decoys.map((decoy) => (
                    <li
                      key={decoy.id}
                      className="border-border-subtle flex flex-col gap-1 rounded-md border p-3"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-sm font-medium">{decoy.name}</span>
                        <span className="border-border-subtle rounded border px-1.5 py-0.5 font-mono text-[0.6875rem]">
                          {decoy.state ?? 'unknown'}
                        </span>
                      </div>
                      <p className="text-text-muted font-mono text-xs">
                        profile: {decoy.profile ?? 'unspecified'} · addr:{' '}
                        {decoy.address ?? 'not recorded'}
                      </p>
                      <p className="text-text-muted font-mono text-[0.6875rem]">{decoy.id}</p>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <Panel title="Synthetic asset inventory" headingId="env-assets-heading">
              {assets.length === 0 ? (
                <EmptyState title="No assets recorded">
                  No synthetic hosts, services or decoys are registered yet.
                </EmptyState>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-border-subtle text-text-muted border-b">
                        <th className="py-1.5 pr-3 font-semibold">Asset</th>
                        <th className="py-1.5 pr-3 font-semibold">Kind</th>
                        <th className="py-1.5 pr-3 font-semibold">Address</th>
                        <th className="py-1.5 pr-3 font-semibold">Profile</th>
                        <th className="py-1.5 font-semibold">Targetable</th>
                      </tr>
                    </thead>
                    <tbody>
                      {assets.map((asset) => (
                        <tr
                          key={asset.id}
                          className="border-border-subtle border-b last:border-b-0"
                        >
                          <td className="py-2 pr-3 font-medium">
                            {asset.name}
                            <span className="text-text-muted block font-mono text-[0.6875rem]">
                              {asset.id}
                            </span>
                          </td>
                          <td className="py-2 pr-3 font-mono">{asset.kind}</td>
                          <td className="py-2 pr-3 font-mono">{asset.address ?? 'not recorded'}</td>
                          <td className="py-2 pr-3 font-mono">{asset.profile ?? 'none'}</td>
                          <td className="py-2">
                            {asset.synthetic ? 'Synthetic only' : 'Protected (non-targetable)'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            <Panel title="Asset relationships" headingId="env-rel-heading">
              {relationships.length === 0 ? (
                <EmptyState title="No explicit relationships">
                  Asset relationships are declared explicitly and never inferred from IPs alone.
                </EmptyState>
              ) : (
                <ul className="flex flex-col gap-2">
                  {relationships.map((rel) => (
                    <li
                      key={rel.id}
                      className="border-border-subtle flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-medium">{assetName(rel.fromAssetId)}</span>{' '}
                        <span className="text-text-muted font-mono">→ {rel.kind} →</span>{' '}
                        <span className="font-medium">{assetName(rel.toAssetId)}</span>
                      </div>
                      <span className="text-text-muted text-[0.6875rem]">
                        {formatDateTime(rel.createdAt)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>
          </div>

          <div className="grid gap-3 lg:grid-cols-2">
            <Panel title="Firewall profiles per lab host" headingId="env-fw-heading">
              {firewallStates.length === 0 ? (
                <EmptyState title="No firewall state recorded">
                  Active UFW / DOCKER-USER profiles appear once verified.
                </EmptyState>
              ) : (
                <ul className="flex flex-col gap-2">
                  {firewallStates.map((fw) => (
                    <li
                      key={fw.assetId}
                      className="border-border-subtle flex flex-col gap-1.5 rounded-md border p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-medium">{assetName(fw.assetId)}</span>
                        <span className="border-border-subtle rounded border px-1.5 py-0.5 font-mono text-[0.6875rem]">
                          {fw.profileId ?? 'unassigned'}
                          {fw.profileVersion === undefined ? '' : ` v${fw.profileVersion}`}
                        </span>
                      </div>
                      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[0.6875rem]">
                        <dt className="text-text-muted">Verified</dt>
                        <dd>{fw.verifiedAt ? formatDateTime(fw.verifiedAt) : 'Not verified'}</dd>
                        {Object.entries(fw.verification).map(([key, value]) => (
                          <div key={key} className="contents">
                            <dt className="text-text-muted font-mono">{key}</dt>
                            <dd className="font-mono">{String(value)}</dd>
                          </div>
                        ))}
                      </dl>
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            <Panel title="Recent blocked & egress attempts" headingId="env-blocked-heading">
              {blockedEvents.length === 0 ? (
                <EmptyState title="No blocked connections">
                  Firewall block and egress attempt observations appear here.
                </EmptyState>
              ) : (
                <div className="flex flex-col gap-2">
                  {blockedEvents.map((event) => (
                    <EventCard
                      key={event.id}
                      event={event}
                      onSelect={(eventId) => onSelectEvent?.(eventId)}
                    />
                  ))}
                </div>
              )}
            </Panel>
          </div>
        </>
      )}
    </div>
  );
}
