import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import { ControllerScreen } from './controller/ControllerScreen';
import { DashboardScreen } from './dashboard/DashboardScreen';
import { EnvironmentScreen } from './environment/EnvironmentScreen';
import {
  previewAssetRelationships,
  previewAssets,
  previewAttackContext,
  previewAuditRecords,
  previewBlockedEvents,
  previewDashboard,
  previewEnrichment,
  previewEvents,
  previewExecutions,
  previewFirewallStates,
  previewGraph,
  previewInvestigation,
  previewInvestigations,
  previewPolicies,
  previewReportSummary,
  previewRisk,
} from './preview/previewScreens';
import { ReportsScreen } from './reports/ReportsScreen';

describe('Remaining P0 & P3 screens', () => {
  it('renders Operations Dashboard with separate risk/confidence, metrics breakdown and filters', async () => {
    const user = userEvent.setup();
    const onOpenInvestigation = vi.fn();

    render(
      <DashboardScreen
        overview={previewDashboard}
        investigations={previewInvestigations}
        recentEvents={previewEvents}
        recentExecutions={previewExecutions}
        isSyntheticPreview
        onOpenInvestigation={onOpenInvestigation}
      />,
    );

    expect(screen.getByTestId('dashboard-screen')).toBeInTheDocument();
    expect(screen.getByText(/Synthetic preview fixture/i)).toBeInTheDocument();
    expect(screen.getByText('Total investigations')).toBeInTheDocument();
    expect(screen.getByText('1 open · 1 closed')).toBeInTheDocument();
    expect(screen.getByText('Events (24h)')).toBeInTheDocument();
    expect(screen.getByText('Quarantined (24h)')).toBeInTheDocument();
    expect(screen.getByText('Events by sensor & evidence type')).toBeInTheDocument();
    expect(screen.getByText('Risk distribution & confidence')).toBeInTheDocument();
    expect(screen.getByText('Confidence: Moderate (0.74)')).toBeInTheDocument();

    // Filter investigations to closed
    await user.click(screen.getByRole('button', { name: 'Closed (1)' }));
    expect(screen.getByText(/Closed brute-force probe/i)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Open (1)' }));

    // Filter recent events to empty combination and clear cleanly
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Filter recent events by sensor' }),
      'zeek',
    );
    await user.selectOptions(
      screen.getByRole('combobox', { name: 'Filter recent events by evidence type' }),
      'predicted',
    );
    expect(screen.getByText('No events match current filters')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Clear filters' }));
    expect(screen.queryByText('No events match current filters')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Open workspace' }));
    expect(onOpenInvestigation).toHaveBeenCalled();
  });

  it('renders understandable loading and error states across screens without inventing metrics', () => {
    const { rerender } = render(
      <DashboardScreen
        status="loading"
        overview={previewDashboard}
        recentEvents={[]}
        recentExecutions={[]}
        onOpenInvestigation={vi.fn()}
      />,
    );
    expect(screen.getByTestId('dashboard-loading')).toBeInTheDocument();

    rerender(
      <DashboardScreen
        status="error"
        errorMessage="API timeout on /dashboard/overview"
        overview={previewDashboard}
        recentEvents={[]}
        recentExecutions={[]}
        onOpenInvestigation={vi.fn()}
      />,
    );
    expect(screen.getByRole('alert')).toHaveTextContent('API timeout on /dashboard/overview');
  });

  it('renders Deception Environment with synthetic assets, decoys, relationships and firewall state', () => {
    render(
      <EnvironmentScreen
        assets={previewAssets}
        relationships={previewAssetRelationships}
        firewallStates={previewFirewallStates}
        blockedEvents={previewBlockedEvents}
        isSyntheticPreview
      />,
    );

    expect(screen.getByTestId('environment-screen')).toBeInTheDocument();
    expect(screen.getAllByText('decoy-shell-01').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/CAN_REACH_DECOY_SERVICE/i)).toBeInTheDocument();
    expect(screen.getByText(/isolate-host v1/i)).toBeInTheDocument();
    expect(screen.getByText(/Firewall blocked outbound traffic/i)).toBeInTheDocument();
  });

  it('renders Adaptive Controller with policies, safety checks, ActionStatus and audit records', async () => {
    const user = userEvent.setup();
    const onSelectEvidence = vi.fn();

    render(
      <ControllerScreen
        policies={previewPolicies}
        executions={previewExecutions}
        auditRecords={previewAuditRecords}
        isSyntheticPreview
        onSelectEvidence={onSelectEvidence}
      />,
    );

    expect(screen.getByTestId('controller-screen')).toBeInTheDocument();
    expect(screen.getByText('Isolate decoy on high risk egress')).toBeInTheDocument();
    expect(screen.getByText('Verified success')).toBeInTheDocument();
    expect(screen.getByText('Rejected')).toBeInTheDocument();
    expect(screen.getByText(/\[FAIL\] cooldown_window/i)).toBeInTheDocument();
    expect(screen.getByText('execution.verified')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2G' }));
    expect(onSelectEvidence).toHaveBeenCalledWith('evt_01JQ8K3M4N5P6R7S8T9V0W1X2G');
  });

  it('renders Intelligence & Reporting with grounded evidence, event provenance, graph links, and verified actions', async () => {
    const user = userEvent.setup();
    const onSelectEvent = vi.fn();

    render(
      <ReportsScreen
        investigation={previewInvestigation}
        summaryItems={previewReportSummary}
        attackContext={previewAttackContext}
        graph={previewGraph}
        events={previewEvents}
        sensors={previewDashboard.sensors}
        risk={previewRisk}
        enrichment={previewEnrichment}
        executions={previewExecutions}
        quarantinedCount={1}
        isSyntheticPreview
        onSelectEvent={onSelectEvent}
      />,
    );

    const screenEl = screen.getByTestId('reports-screen');
    expect(within(screenEl).getByText(/Evidence-grounded summary/i)).toBeInTheDocument();
    expect(within(screenEl).getAllByText('Predicted (model output)').length).toBeGreaterThanOrEqual(
      1,
    );
    expect(within(screenEl).getByText(/Context · MISP enrichment/i)).toBeInTheDocument();
    expect(
      within(screenEl).getByText(/Timeline of relevant events & provenance/i),
    ).toBeInTheDocument();
    expect(
      within(screenEl).getByText(/Correlation quality & graph relationships/i),
    ).toBeInTheDocument();
    expect(
      within(screenEl).getByText(/Entity, sensor & controller relationships/i),
    ).toBeInTheDocument();
    expect(within(screenEl).getByText(/Actions & verification status/i)).toBeInTheDocument();
    expect(within(screenEl).getByText('Verified success')).toBeInTheDocument();
    expect(within(screenEl).getByText('Rejected')).toBeInTheDocument();
    expect(within(screenEl).getByText(/Quarantined inputs:/i)).toBeInTheDocument();

    const timelineTable = within(screenEl).getByRole('table');
    await user.click(
      within(timelineTable).getByRole('button', { name: 'evt_01JQ8K3M4N5P6R7S8T9V0W1X2A' }),
    );
    expect(onSelectEvent).toHaveBeenCalledWith('evt_01JQ8K3M4N5P6R7S8T9V0W1X2A');
  });
});

describe('App five-screen navigation', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
    document.documentElement.dataset.theme = 'light';
    window.localStorage.clear();
  });

  it('navigates across all five screens and component gallery via URL state', async () => {
    const user = userEvent.setup();
    render(<App />);

    const nav = screen.getByRole('navigation', { name: 'Sections' });

    await user.click(within(nav).getByRole('link', { name: 'Dashboard' }));
    expect(screen.getByTestId('dashboard-screen')).toBeInTheDocument();
    expect(window.location.search).toContain('view=dashboard');

    await user.click(within(nav).getByRole('link', { name: 'Environment' }));
    expect(screen.getByTestId('environment-screen')).toBeInTheDocument();
    expect(window.location.search).toContain('view=environment');

    await user.click(within(nav).getByRole('link', { name: 'Controller' }));
    expect(screen.getByTestId('controller-screen')).toBeInTheDocument();
    expect(window.location.search).toContain('view=controller');

    await user.click(within(nav).getByRole('link', { name: 'Reports' }));
    expect(screen.getByTestId('reports-screen')).toBeInTheDocument();
    expect(window.location.search).toContain('view=reports');

    await user.click(within(nav).getByRole('link', { name: 'Component gallery' }));
    expect(screen.getByTestId('component-gallery')).toBeInTheDocument();
    expect(screen.getByText('Controller action status')).toBeInTheDocument();

    await user.click(within(nav).getByRole('link', { name: 'Investigation' }));
    expect(screen.getByTestId('investigation-preview')).toBeInTheDocument();
  });
});
