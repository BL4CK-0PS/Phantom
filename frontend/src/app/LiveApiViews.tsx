import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { ApiClientError, subscribeUnauthorized } from '../api/client';
import { mapGraph } from '../api/mappers';
import {
  queryKeys,
  useActions,
  useAssetRelationships,
  useAudit,
  useDashboardOverview,
  useEnvironment,
  useEventEnrichments,
  useEventPcap,
  useEvents,
  useInvestigation,
  useInvestigationEvidence,
  useInvestigationGraphDto,
  useInvestigationReport,
  useInvestigationRisk,
  useInvestigations,
  useLogin,
  useLogout,
  useMe,
  usePolicies,
  useSensors,
} from '../api/queries';
import type {
  DashboardOverviewData,
  Investigation,
  InvestigationGraph,
  UserSession,
} from '../lib/types';
import { PhantomNotificationSocket, invalidateQueriesForNotification } from '../lib/ws';
import type { WorkspaceSelection, WorkspaceView } from './useWorkspaceSelection';
import { EmptyState } from '../components/EmptyState';
import { LoadingState } from '../components/LoadingState';
import { Panel } from '../components/Panel';
import { ControllerScreen } from '../features/controller/ControllerScreen';
import { DashboardScreen } from '../features/dashboard/DashboardScreen';
import { EnvironmentScreen } from '../features/environment/EnvironmentScreen';
import { InvestigationWorkspace } from '../features/investigation/InvestigationWorkspace';
import { ReportsScreen } from '../features/reports/ReportsScreen';

const EMPTY_DASHBOARD: DashboardOverviewData = {
  eventsLast24h: 0,
  quarantinedLast24h: 0,
  openInvestigations: 0,
  actionsLast24h: 0,
  sensors: [],
  activeInvestigations: [],
};

const EMPTY_GRAPH: InvestigationGraph = { nodes: [], edges: [] };

const PLACEHOLDER_INVESTIGATION: Investigation = {
  id: 'pending',
  title: 'Investigation report',
  status: 'open',
  createdAt: new Date(0).toISOString(),
  updatedAt: new Date(0).toISOString(),
};

function errorText(error: unknown, fallback: string): string {
  if (error instanceof ApiClientError) {
    return `${error.message} (${error.code}, HTTP ${error.status})`;
  }
  if (error instanceof Error && error.message.trim()) {
    return error.message;
  }
  return fallback;
}

export interface LiveApiViewsProps {
  selection: WorkspaceSelection;
  onShowView: (view: WorkspaceView) => void;
  onSelectInvestigation: (investigationId: string) => void;
  onSelectEvent: (eventId: string) => void;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onClearSelection: () => void;
  onSwitchToPreview: () => void;
}

/**
 * Live REST + WebSocket container backing all five PHANTOM screens.
 *
 * Uses `src/api/queries.ts` (REST is source of truth) and
 * `PhantomNotificationSocket` (invalidation-only updates with `seq` resume).
 * Never substitutes synthetic fixtures silently on error or unauthenticated state.
 */
export function LiveApiViews({
  selection,
  onShowView,
  onSelectInvestigation,
  onSelectEvent,
  onSelectNode,
  onSelectEdge,
  onClearSelection,
  onSwitchToPreview,
}: LiveApiViewsProps) {
  const queryClient = useQueryClient();
  const meQuery = useMe(true);
  const loginMutation = useLogin();
  const logoutMutation = useLogout();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [wsState, setWsState] = useState<'connecting' | 'open' | 'reconnecting' | 'closed'>(
    'closed',
  );

  useEffect(() => {
    return subscribeUnauthorized(() => {
      queryClient.setQueryData(queryKeys.me, null);
    });
  }, [queryClient]);

  const authenticatedUser = meQuery.data ?? null;

  useEffect(() => {
    if (!authenticatedUser) return;
    const socket = new PhantomNotificationSocket({
      onNotification: (notification) => invalidateQueriesForNotification(queryClient, notification),
      onStateChange: (nextState) => setWsState(nextState),
    });
    socket.connect();
    return () => socket.close();
  }, [authenticatedUser, queryClient]);

  if (meQuery.isLoading) {
    return (
      <Panel title="Connecting to PHANTOM API" headingId="api-auth-loading">
        <LoadingState label="Checking active analyst session" />
      </Panel>
    );
  }

  if (meQuery.isError) {
    return (
      <div className="mx-auto flex w-full max-w-2xl flex-col gap-3 py-4" data-testid="api-error">
        <Panel title="PHANTOM API unavailable" headingId="api-connect-error">
          <div role="alert" className="flex flex-col gap-3 text-xs">
            <p className="font-medium">
              Could not verify session with <code className="font-mono">/api/v1/me</code>.
            </p>
            <p className="text-text-muted">{errorText(meQuery.error, 'Network request failed.')}</p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className="border-border-subtle hover:border-border rounded border px-3 py-1.5 font-medium"
                onClick={() => void meQuery.refetch()}
              >
                Retry connection
              </button>
              <button
                type="button"
                className="border-evidence-predicted text-text hover:bg-surface-inset rounded border border-dashed px-3 py-1.5 font-medium"
                onClick={onSwitchToPreview}
              >
                Open offline synthetic preview (not live telemetry)
              </button>
            </div>
          </div>
        </Panel>
      </div>
    );
  }

  if (!authenticatedUser) {
    const handleSubmit = (event: FormEvent) => {
      event.preventDefault();
      if (!username.trim() || !password) return;
      loginMutation.mutate({ username: username.trim(), password });
    };

    return (
      <div className="mx-auto flex w-full max-w-md flex-col gap-3 py-4" data-testid="login-screen">
        <Panel title="Sign in to PHANTOM" headingId="login-heading">
          <form onSubmit={handleSubmit} className="flex flex-col gap-3 text-xs">
            <p className="text-text-muted">
              Sign in with your analyst or administrator credentials. Sessions use HttpOnly cookies
              with CSRF protection.
            </p>

            {loginMutation.isError ? (
              <div
                role="alert"
                className="border-action-failed bg-surface-inset text-text rounded border px-2.5 py-2"
              >
                {errorText(loginMutation.error, 'Sign-in failed.')}
              </div>
            ) : null}

            <label className="flex flex-col gap-1">
              <span className="font-medium">Username</span>
              <input
                type="text"
                autoComplete="username"
                required
                className="border-border-subtle bg-surface text-text rounded border px-2.5 py-1.5 text-sm"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </label>

            <label className="flex flex-col gap-1">
              <span className="font-medium">Password</span>
              <input
                type="password"
                autoComplete="current-password"
                required
                className="border-border-subtle bg-surface text-text rounded border px-2.5 py-1.5 text-sm"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </label>

            <button
              type="submit"
              disabled={loginMutation.isPending}
              className="border-border bg-surface-inset hover:border-focus rounded border px-3 py-1.5 font-semibold"
            >
              {loginMutation.isPending ? 'Signing in…' : 'Sign in'}
            </button>
          </form>
        </Panel>

        <Panel title="Offline demonstration fallback" headingId="preview-fallback-heading">
          <div className="flex flex-col gap-2 text-xs">
            <p className="text-text-muted">
              No analyst credentials or live stack available? Inspect the synthetic fixture scenario
              instead (clearly labeled as preview data).
            </p>
            <button
              type="button"
              className="border-border-subtle hover:border-border self-start rounded border border-dashed px-3 py-1.5 font-medium"
              onClick={onSwitchToPreview}
            >
              Open offline synthetic preview (not live telemetry)
            </button>
          </div>
        </Panel>
      </div>
    );
  }

  return (
    <AuthenticatedLiveWorkspace
      user={authenticatedUser}
      wsState={wsState}
      signingOut={logoutMutation.isPending}
      onSignOut={() => logoutMutation.mutate()}
      selection={selection}
      onShowView={onShowView}
      onSelectInvestigation={onSelectInvestigation}
      onSelectEvent={onSelectEvent}
      onSelectNode={onSelectNode}
      onSelectEdge={onSelectEdge}
      onClearSelection={onClearSelection}
      onSwitchToPreview={onSwitchToPreview}
    />
  );
}

function AuthenticatedLiveWorkspace({
  user,
  wsState,
  signingOut,
  onSignOut,
  selection,
  onShowView,
  onSelectInvestigation,
  onSelectEvent,
  onSelectNode,
  onSelectEdge,
  onClearSelection,
  onSwitchToPreview,
}: {
  user: UserSession;
  wsState: 'connecting' | 'open' | 'reconnecting' | 'closed';
  signingOut: boolean;
  onSignOut: () => void;
  selection: WorkspaceSelection;
  onShowView: (view: WorkspaceView) => void;
  onSelectInvestigation: (investigationId: string) => void;
  onSelectEvent: (eventId: string) => void;
  onSelectNode: (nodeId: string) => void;
  onSelectEdge: (edgeId: string) => void;
  onClearSelection: () => void;
  onSwitchToPreview: () => void;
}) {
  const isDashboard = selection.view === 'dashboard';
  const isEnvironment = selection.view === 'environment';
  const isController = selection.view === 'controller';
  const isReports = selection.view === 'reports';
  const isInvestigation = selection.view === 'investigation';

  const overviewQuery = useDashboardOverview(isDashboard);
  const investigationsQuery = useInvestigations(undefined, true);
  const recentEventsQuery = useEvents({ limit: 50 }, isDashboard || isEnvironment);
  const actionsQuery = useActions(isDashboard || isController);

  const environmentQuery = useEnvironment(isEnvironment);
  const assetIds = useMemo(
    () => environmentQuery.data?.assets.map((asset) => asset.id) ?? [],
    [environmentQuery.data],
  );
  const relationshipsQuery = useAssetRelationships(assetIds, isEnvironment && assetIds.length > 0);

  const policiesQuery = usePolicies(isController);
  const auditQuery = useAudit(isController && user.role === 'admin');

  const activeInvestigationId = selection.investigationId ?? investigationsQuery.data?.[0]?.id;

  const invSummaryQuery = useInvestigation(activeInvestigationId, isInvestigation);
  const invEvidenceQuery = useInvestigationEvidence(activeInvestigationId, isInvestigation);
  const invGraphQuery = useInvestigationGraphDto(activeInvestigationId, isInvestigation);
  const invRiskQuery = useInvestigationRisk(activeInvestigationId, isInvestigation);
  const sensorsQuery = useSensors(isInvestigation);
  const eventEnrichmentsQuery = useEventEnrichments(
    selection.eventId,
    isInvestigation && Boolean(selection.eventId),
  );
  const eventPcapQuery = useEventPcap(
    selection.eventId,
    isInvestigation && Boolean(selection.eventId),
  );

  const reportQuery = useInvestigationReport(activeInvestigationId, isReports);

  const mappedGraph = useMemo(() => {
    if (!invGraphQuery.data) return EMPTY_GRAPH;
    return mapGraph(invGraphQuery.data, invEvidenceQuery.data ?? [], sensorsQuery.data ?? []);
  }, [invGraphQuery.data, invEvidenceQuery.data, sensorsQuery.data]);

  const investigationModel: Investigation | null = useMemo(() => {
    if (!invSummaryQuery.data) return null;
    return {
      id: invSummaryQuery.data.id,
      title: invSummaryQuery.data.title,
      status: invSummaryQuery.data.status,
      createdAt: invSummaryQuery.data.createdAt,
      updatedAt: invSummaryQuery.data.updatedAt,
    };
  }, [invSummaryQuery.data]);

  const blockedEvents = useMemo(
    () =>
      (recentEventsQuery.data ?? []).filter(
        (event) => event.eventType === 'firewall_block' || event.eventType === 'network_attempt',
      ),
    [recentEventsQuery.data],
  );

  const openInvestigation = (eventId?: string) => {
    if (eventId) onSelectEvent(eventId);
    else onShowView('investigation');
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3" data-testid="live-api-workspace">
      <div className="no-print border-border-subtle bg-surface-raised flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-1.5 text-[0.6875rem]">
        <div className="flex flex-wrap items-center gap-3">
          <span>
            Signed in as <strong className="font-mono">{user.username}</strong> ({user.role})
          </span>
          <span className="text-text-muted">
            Live stream: <span className="text-text font-mono">{wsState}</span>
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className="text-text-muted hover:text-text underline underline-offset-2"
            onClick={onSwitchToPreview}
          >
            Preview fixture mode
          </button>
          <button
            type="button"
            disabled={signingOut}
            className="border-border-subtle hover:border-border rounded border px-2 py-0.5"
            onClick={onSignOut}
          >
            {signingOut ? 'Signing out…' : 'Sign out'}
          </button>
        </div>
      </div>

      {isDashboard ? (
        <DashboardScreen
          status={overviewQuery.isLoading ? 'loading' : overviewQuery.isError ? 'error' : 'ready'}
          errorMessage={
            overviewQuery.isError
              ? errorText(overviewQuery.error, 'Failed to load /api/v1/dashboard/overview.')
              : undefined
          }
          overview={overviewQuery.data ?? EMPTY_DASHBOARD}
          investigations={investigationsQuery.data}
          recentEvents={recentEventsQuery.data ?? []}
          recentExecutions={actionsQuery.data ?? []}
          isSyntheticPreview={false}
          onOpenInvestigation={openInvestigation}
          onSelectInvestigation={(id, targetView) => {
            onSelectInvestigation(id);
            onShowView(targetView ?? 'investigation');
          }}
          onNavigate={(view) => onShowView(view)}
        />
      ) : isEnvironment ? (
        <EnvironmentScreen
          status={
            environmentQuery.isLoading ? 'loading' : environmentQuery.isError ? 'error' : 'ready'
          }
          errorMessage={
            environmentQuery.isError
              ? errorText(environmentQuery.error, 'Failed to load /api/v1/environment.')
              : undefined
          }
          assets={environmentQuery.data?.assets ?? []}
          relationships={relationshipsQuery.data ?? []}
          firewallStates={environmentQuery.data?.firewallStates ?? []}
          blockedEvents={blockedEvents}
          isSyntheticPreview={false}
          onSelectEvent={onSelectEvent}
          onNavigate={(view) => onShowView(view)}
        />
      ) : isController ? (
        <div className="flex flex-col gap-3">
          {user.role !== 'admin' ? (
            <p className="border-border-subtle bg-surface-raised text-text-muted rounded border px-3 py-2 text-xs">
              Signed in with role <span className="font-mono">analyst</span>: policy audit records
              require the <span className="font-mono">admin</span> role.
            </p>
          ) : null}
          <ControllerScreen
            status={
              policiesQuery.isLoading || actionsQuery.isLoading
                ? 'loading'
                : policiesQuery.isError || actionsQuery.isError
                  ? 'error'
                  : 'ready'
            }
            errorMessage={
              policiesQuery.isError
                ? errorText(policiesQuery.error, 'Failed to load /api/v1/policies.')
                : actionsQuery.isError
                  ? errorText(actionsQuery.error, 'Failed to load /api/v1/actions.')
                  : undefined
            }
            policies={policiesQuery.data ?? []}
            executions={actionsQuery.data ?? []}
            auditRecords={auditQuery.data?.items ?? []}
            isSyntheticPreview={false}
            onSelectEvidence={onSelectEvent}
            onNavigate={(view) => onShowView(view)}
          />
        </div>
      ) : isReports ? (
        reportQuery.isError &&
        reportQuery.error instanceof ApiClientError &&
        reportQuery.error.status === 404 ? (
          <Panel title="Intelligence & reporting" headingId="rep-empty-heading">
            <EmptyState title="No investigation report available yet">
              No investigations exist in PostgreSQL yet. Once sensor events create an investigation,
              <code className="font-mono"> /api/v1/reports</code> renders the grounded report here.
            </EmptyState>
          </Panel>
        ) : (
          <ReportsScreen
            status={reportQuery.isLoading ? 'loading' : reportQuery.isError ? 'error' : 'ready'}
            errorMessage={
              reportQuery.isError
                ? errorText(reportQuery.error, 'Failed to load /api/v1/reports.')
                : undefined
            }
            investigation={reportQuery.data?.investigation ?? PLACEHOLDER_INVESTIGATION}
            summaryItems={reportQuery.data?.summaryItems ?? []}
            attackContext={reportQuery.data?.attackContext ?? []}
            graph={reportQuery.data?.graph ?? EMPTY_GRAPH}
            events={reportQuery.data?.events ?? []}
            sensors={reportQuery.data?.sensors ?? []}
            risk={reportQuery.data?.risk ?? null}
            enrichment={reportQuery.data?.enrichments[0] ?? null}
            executions={reportQuery.data?.executions ?? []}
            quarantinedCount={reportQuery.data?.quarantinedCount ?? 0}
            isSyntheticPreview={false}
            reportSource="api"
            onSelectEvent={onSelectEvent}
            onNavigate={(view) => onShowView(view)}
          />
        )
      ) : invSummaryQuery.isError || invEvidenceQuery.isError || invGraphQuery.isError ? (
        <Panel title="Investigation workspace" headingId="inv-error-heading">
          <div role="alert" className="text-xs">
            <p className="font-medium">Unable to load investigation data from phantom-api.</p>
            <p className="text-text-muted mt-1">
              {errorText(
                invSummaryQuery.error ?? invEvidenceQuery.error ?? invGraphQuery.error,
                'Investigation query failed.',
              )}
            </p>
          </div>
        </Panel>
      ) : (
        <InvestigationWorkspace
          status={
            investigationsQuery.isLoading ||
            (Boolean(activeInvestigationId) &&
              (invSummaryQuery.isLoading || invEvidenceQuery.isLoading || invGraphQuery.isLoading))
              ? 'loading'
              : !activeInvestigationId || (invEvidenceQuery.data?.length ?? 0) === 0
                ? 'empty'
                : 'ready'
          }
          investigation={investigationModel}
          investigations={investigationsQuery.data}
          onSelectInvestigation={onSelectInvestigation}
          events={invEvidenceQuery.data ?? []}
          graph={mappedGraph}
          sensors={sensorsQuery.data ?? []}
          risk={invRiskQuery.data ?? null}
          enrichment={selection.eventId ? (eventEnrichmentsQuery.data?.[0] ?? null) : null}
          pcapRef={selection.eventId ? (eventPcapQuery.data ?? null) : undefined}
          pcapLoading={Boolean(selection.eventId) && eventPcapQuery.isLoading}
          selectedEventId={selection.eventId}
          selectedNodeId={selection.nodeId}
          selectedEdgeId={selection.edgeId}
          onSelectEvent={onSelectEvent}
          onSelectNode={onSelectNode}
          onSelectEdge={onSelectEdge}
          onClearSelection={onClearSelection}
          onOpenReports={() => onShowView('reports')}
        />
      )}
    </div>
  );
}
